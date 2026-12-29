from __future__ import annotations

import json
import os
import socket
import ssl
import tempfile
import unittest
import uuid
from unittest.mock import MagicMock, patch

import crawler.security as crawler_security
from crawler.config import (
    CRAWLER_BLOCKED_DB_HOSTS_ENV,
    CRAWLER_DATABASE_URL_ENV,
    CRAWLER_EXPECTED_BRANCH_ID_ENV,
    CRAWLER_EXPECTED_DB_HOST_ENV,
    CRAWLER_EXPECTED_DB_USER_ENV,
    CRAWLER_EXPECTED_PROJECT_ID_ENV,
    CrawlerDatabaseIsolationError,
    resolve_postgres_dsn_from_env,
    validate_crawler_postgres_dsn,
    verify_crawler_server_identity,
)
from crawler.dedup import sha256_hex
from crawler.security import (
    _PinnedHTTPSConnection,
    resolve_and_validate_public_ips,
    safe_http_fetch,
)
from crawler.storage.sqlite_adapter import SqliteTemporaryStorageAdapter
from crawler.worker import CrawlerWorkerService

with patch('crawler.storage.postgres_adapter.HAS_PSYCOPG', True):
    from crawler.storage.postgres_adapter import PostgresStorageAdapter


def _valid_crawler_env() -> dict[str, str]:
    return {
        CRAWLER_EXPECTED_DB_HOST_ENV: 'ep-test-branch.us-east-2.aws.neon.tech',
        CRAWLER_EXPECTED_PROJECT_ID_ENV: 'proj-test-abc',
        CRAWLER_EXPECTED_BRANCH_ID_ENV: 'br-test-xyz',
        CRAWLER_BLOCKED_DB_HOSTS_ENV: 'ep-main-live.us-east-2.aws.neon.tech',
    }


def _valid_crawler_dsn(
    *,
    user: str = 'veriq_crawler_rw',
    host: str = 'ep-test-branch.us-east-2.aws.neon.tech',
    db: str = 'neondb',
    query: str = 'sslmode=verify-full',
) -> str:
    return f'postgresql://{user}:TestSecretPass!@{host}:5432/{db}?{query}'


class TestPhase13ACrawlerDbIsolation(unittest.TestCase):
    def test_requires_crawler_database_url_without_fallback(self) -> None:
        env = {
            'DATABASE_URL': _valid_crawler_dsn(host='ep-prod-main.us-east-2.aws.neon.tech'),
            'PGHOST': 'ep-test-branch.us-east-2.aws.neon.tech',
            'PGDATABASE': 'neondb',
            'PGUSER': 'veriq_crawler_rw',
        }
        self.assertEqual(resolve_postgres_dsn_from_env(env), '')
        with self.assertRaises(CrawlerDatabaseIsolationError):
            validate_crawler_postgres_dsn('', env=env)

    def test_accepts_valid_isolated_crawler_dsn_without_leaking_secret(self) -> None:
        target = validate_crawler_postgres_dsn(_valid_crawler_dsn(), env=_valid_crawler_env())
        self.assertEqual(target.hostname, 'ep-test-branch.us-east-2.aws.neon.tech')
        self.assertEqual(target.username, 'veriq_crawler_rw')
        self.assertEqual(target.expected_branch_id, 'br-test-xyz')
        self.assertNotIn('TestSecretPass!', repr(target))

    def test_rejects_prod_unexpected_blocked_loopback_non_neon_and_missing_ids(self) -> None:
        # Missing project/branch IDs fail closed
        for missing_key in (
            CRAWLER_EXPECTED_DB_HOST_ENV,
            CRAWLER_EXPECTED_PROJECT_ID_ENV,
            CRAWLER_EXPECTED_BRANCH_ID_ENV,
        ):
            env = _valid_crawler_env()
            env.pop(missing_key)
            with self.assertRaises(CrawlerDatabaseIsolationError):
                validate_crawler_postgres_dsn(_valid_crawler_dsn(), env=env)

        # Production hostname token blocked
        env_prod = _valid_crawler_env()
        env_prod[CRAWLER_EXPECTED_DB_HOST_ENV] = 'ep-prod-branch.us-east-2.aws.neon.tech'
        with self.assertRaises(CrawlerDatabaseIsolationError):
            validate_crawler_postgres_dsn(
                _valid_crawler_dsn(host='ep-prod-branch.us-east-2.aws.neon.tech'),
                env=env_prod,
            )

        # Blocked host denied
        with self.assertRaises(CrawlerDatabaseIsolationError):
            validate_crawler_postgres_dsn(
                _valid_crawler_dsn(host='ep-main-live.us-east-2.aws.neon.tech'),
                env=_valid_crawler_env(),
            )

        # Unexpected host denied
        with self.assertRaises(CrawlerDatabaseIsolationError):
            validate_crawler_postgres_dsn(
                _valid_crawler_dsn(host='ep-other-branch.us-east-2.aws.neon.tech'),
                env=_valid_crawler_env(),
            )

        # Loopback and non-Neon hosts denied
        for bad_host in ('127.0.0.1', 'localhost', 'db.example.com'):
            env_bad = _valid_crawler_env()
            env_bad[CRAWLER_EXPECTED_DB_HOST_ENV] = bad_host
            with self.assertRaises(CrawlerDatabaseIsolationError):
                validate_crawler_postgres_dsn(_valid_crawler_dsn(host=bad_host), env=env_bad)

    def test_rejects_privileged_roles_and_insecure_tls_or_host_override(self) -> None:
        for role in ('neondb_owner', 'NEONDB_OWNER', 'postgres', 'neon_superuser', 'cloud_admin'):
            with self.assertRaises(CrawlerDatabaseIsolationError):
                validate_crawler_postgres_dsn(_valid_crawler_dsn(user=role), env=_valid_crawler_env())

            env_role = _valid_crawler_env()
            env_role[CRAWLER_EXPECTED_DB_USER_ENV] = role
            with self.assertRaises(CrawlerDatabaseIsolationError):
                validate_crawler_postgres_dsn(_valid_crawler_dsn(user=role), env=env_role)

        for bad_query in (
            '',
            'sslmode=require',
            'sslmode=verify-ca',
            'sslmode=disable',
            'sslmode=verify-full&host=evil.neon.tech',
            'sslmode=verify-full&hostaddr=1.2.3.4',
            'sslmode=verify-full&service=prod',
            'sslmode=verify-full&ssl=false',
            'sslmode=verify-full&uselibpqcompat=true',
        ):
            with self.assertRaises(CrawlerDatabaseIsolationError):
                validate_crawler_postgres_dsn(_valid_crawler_dsn(query=bad_query), env=_valid_crawler_env())

        env_bad_ssl = _valid_crawler_env()
        env_bad_ssl['PGSSLMODE'] = 'prefer'
        with self.assertRaises(CrawlerDatabaseIsolationError):
            validate_crawler_postgres_dsn(_valid_crawler_dsn(), env=env_bad_ssl)

    def test_server_side_identity_verification_and_pool_close_on_mismatch(self) -> None:
        target = validate_crawler_postgres_dsn(_valid_crawler_dsn(), env=_valid_crawler_env())
        good_row = {
            'db_name': 'neondb',
            'db_user': 'veriq_crawler_rw',
            'schema_name': 'public',
            'server_version_num': 160004,
            'neon_project_id': 'proj-test-abc',
            'neon_branch_id': 'br-test-xyz',
            'ssl_active': True,
            'ssl_version': 'TLSv1.3',
            'rolcanlogin': True,
            'rolsuper': False,
            'rolcreatedb': False,
            'rolcreaterole': False,
            'rolreplication': False,
            'rolbypassrls': False,
            'rolinherit': False,
            'has_privileged_membership': False,
        }
        cur = MagicMock()
        cur.fetchone.return_value = good_row
        res = verify_crawler_server_identity(cur, target)
        self.assertTrue(res['project_verified'])
        self.assertTrue(res['branch_verified'])

        for bad_patch in (
            {'neon_project_id': ''},
            {'neon_project_id': 'proj-prod-999'},
            {'neon_branch_id': ''},
            {'neon_branch_id': 'br-prod-999'},
            {'ssl_active': False},
            {'db_user': 'neondb_owner'},
            {'db_user': 'postgres'},
            {'db_user': 'neon_superuser'},
            {'rolsuper': True},
            {'rolcreatedb': True},
            {'rolcreaterole': True},
            {'rolbypassrls': True},
            {'has_privileged_membership': True},
        ):
            bad_row = dict(good_row)
            bad_row.update(bad_patch)
            cur.fetchone.return_value = bad_row
            with self.assertRaises(CrawlerDatabaseIsolationError):
                verify_crawler_server_identity(cur, target)

        # PostgresStorageAdapter.initialize() closes the pool immediately on mismatch
        mock_pool = MagicMock()
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_cur.fetchone.return_value = dict(good_row, neon_branch_id='br-wrong-prod')
        mock_pool.connection.return_value.__enter__.return_value = mock_conn
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur
        with (
            patch('crawler.storage.postgres_adapter.HAS_PSYCOPG', True),
            patch('crawler.storage.postgres_adapter.ConnectionPool', create=True, return_value=mock_pool),
        ):
            adapter = PostgresStorageAdapter(_valid_crawler_dsn(), isolation_target=target)
            with self.assertRaises(CrawlerDatabaseIsolationError):
                adapter.initialize()
            mock_pool.close.assert_called_once()


class TestPhase13AIdleWorkerTimeoutRecovery(unittest.TestCase):
    def test_idle_maintenance_tick_reconciles_timeouts_and_preserves_cancel_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, 'idle_recovery.sqlite3')
            setup = SqliteTemporaryStorageAdapter(db_path)
            setup.initialize()

            timeout_job = str(uuid.uuid4())
            cancel_job = str(uuid.uuid4())
            active_job = str(uuid.uuid4())
            past_started = '2020-01-01T00:00:00Z'
            future_started = '2099-01-01T00:00:00Z'

            for jid, status, started_at, timeout_sec in (
                (timeout_job, 'running', past_started, 60),
                (cancel_job, 'cancel_requested', past_started, 60),
                (active_job, 'running', future_started, 300),
            ):
                setup._conn.execute(
                    """
                    INSERT INTO crawl_jobs (
                      id, run_label, status, seed_urls_json, urls_hash,
                      max_documents, max_depth, follow_links, timeout_sec,
                      requested_by, started_at
                    ) VALUES (?, ?, ?, '["https://www.who.int/"]', ?, 5, 0, 0, ?, 'veriq_admin', ?);
                    """,
                    (jid, f'run-{jid[:6]}', status, sha256_hex(jid), timeout_sec, started_at),
                )
            setup._conn.commit()
            setup.close()

            svc = CrawlerWorkerService(
                host='127.0.0.1',
                port=0,
                hmac_secret='s' * 40,
                storage_backend='sqlite',
                sqlite_path=db_path,
            )
            try:
                svc._run_startup_and_maintenance_tick()
                self.assertTrue(svc._last_maintenance_ok)
                self.assertEqual(svc._last_reconciled_timeouts, 2)
                code, health = svc.get_health_status()
                self.assertEqual(code, 200)
                self.assertTrue(health['ok'])
            finally:
                svc.stop()

            verify = SqliteTemporaryStorageAdapter(db_path)
            verify.initialize()
            try:
                rows = {
                    r['id']: r
                    for r in verify._conn.execute(
                        'SELECT id, status, error_code FROM crawl_jobs;'
                    ).fetchall()
                }
                self.assertEqual(rows[timeout_job]['status'], 'failed')
                self.assertEqual(rows[timeout_job]['error_code'], 'JOB_TIMEOUT')
                self.assertEqual(rows[cancel_job]['status'], 'cancelled')
                self.assertEqual(rows[cancel_job]['error_code'], 'CANCELLED_BY_REQUEST')
                self.assertEqual(rows[active_job]['status'], 'running')

                audit_events = {
                    (r['target_id'], r['event_type'])
                    for r in verify._conn.execute(
                        'SELECT target_id, event_type FROM audit_logs;'
                    ).fetchall()
                }
                self.assertIn((timeout_job, 'job_timeout_reconciled'), audit_events)
                self.assertIn((cancel_job, 'job_cancelled'), audit_events)
            finally:
                verify.close()

    def test_reconcile_timeout_error_marks_worker_degraded(self) -> None:
        mock_adapter = MagicMock()
        mock_adapter.backend_name = 'postgres'
        mock_adapter.reconcile_timed_out_jobs.side_effect = RuntimeError('db timeout')
        with patch('crawler.worker.create_storage_adapter', return_value=mock_adapter):
            svc = CrawlerWorkerService(
                host='127.0.0.1',
                port=0,
                hmac_secret='d' * 40,
                storage_backend='postgres',
                postgres_dsn=_valid_crawler_dsn(),
            )
            try:
                svc._run_startup_and_maintenance_tick()
                self.assertFalse(svc._last_maintenance_ok)
                self.assertEqual(svc._last_maintenance_error_code, 'MAINTENANCE_RuntimeError')
                code, health = svc.get_health_status()
                self.assertEqual(code, 503)
                self.assertFalse(health['ok'])
                self.assertEqual(health['status'], 'degraded')
            finally:
                svc.stop()


class TestPhase13ADnsPinningAndTls(unittest.TestCase):
    def test_mixed_public_and_private_dns_response_fails_closed(self) -> None:
        mixed = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('169.254.169.254', 443)),
        ]
        with patch.object(crawler_security.socket, 'getaddrinfo', return_value=mixed):
            ips, reason = resolve_and_validate_public_ips('mixed.example.org', 443)
            self.assertEqual(ips, [])
            self.assertEqual(reason, 'dns_resolved_private_ip')
            with self.assertRaises(ValueError) as ctx:
                safe_http_fetch('https://mixed.example.org/data')
            self.assertIn('SSRF_BLOCKED:dns_resolved_private_ip', str(ctx.exception))

    def test_dns_rebinding_uses_pinned_public_ip_and_preserves_host_and_sni(self) -> None:
        call_count = {'dns': 0}

        def _rebinding_dns(host, port, *args, **kwargs):
            call_count['dns'] += 1
            if call_count['dns'] == 1:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', port or 443))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', port or 443))]

        raw_sock = MagicMock()
        tls_sock = MagicMock()
        fake_ctx = MagicMock(spec=ssl.SSLContext)
        fake_ctx.verify_mode = ssl.CERT_REQUIRED
        fake_ctx.check_hostname = True
        fake_ctx.wrap_socket.return_value = tls_sock

        captured_headers: dict[str, str] = {}

        class _FakeResp:
            status = 200

            def getheaders(self):
                return [('Content-Type', 'text/plain')]

            def read(self, _n=-1):
                return b'ok-pinned'

        def _fake_request(self, method, target, body=None, headers=None):
            nonlocal captured_headers
            self.connect()
            captured_headers = dict(headers or {})

        with (
            patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_rebinding_dns),
            patch.object(crawler_security.ssl, 'create_default_context', return_value=fake_ctx),
            patch.object(crawler_security.socket, 'create_connection', return_value=raw_sock) as mock_connect,
            patch.object(_PinnedHTTPSConnection, 'request', _fake_request),
            patch.object(_PinnedHTTPSConnection, 'getresponse', return_value=_FakeResp()),
        ):
            resp = safe_http_fetch('https://www.who.int/health', timeout_sec=7)

        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.body, b'ok-pinned')
        # DNS called exactly once; TCP dialed strictly the validated public IP
        self.assertEqual(call_count['dns'], 1)
        mock_connect.assert_called_once_with(('93.184.216.34', 443), 7.0, None)
        # TLS SNI & hostname check preserved against original hostname
        fake_ctx.wrap_socket.assert_called_once_with(raw_sock, server_hostname='www.who.int')
        self.assertEqual(captured_headers.get('Host'), 'www.who.int')

    def test_pinned_https_rejects_unverified_ssl_context(self) -> None:
        bad_ctx = MagicMock(spec=ssl.SSLContext)
        bad_ctx.verify_mode = ssl.CERT_NONE
        bad_ctx.check_hostname = False
        with self.assertRaises(ValueError) as ctx:
            _PinnedHTTPSConnection(
                'www.who.int',
                443,
                pinned_ip='93.184.216.34',
                timeout=5.0,
                context=bad_ctx,
            )
        self.assertEqual(str(ctx.exception), 'TLS_VERIFICATION_REQUIRED')

    def test_redirect_hop_revalidates_dns_and_blocks_private_target(self) -> None:
        def _hop_dns(host, port, *args, **kwargs):
            if host == 'www.who.int':
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', port or 443))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('10.1.2.3', port or 443))]

        class _RedirectResp:
            status = 302

            def getheaders(self):
                return [('Location', 'https://rebind-target.example/secret')]

            def read(self, _n=-1):
                return b''

        with (
            patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_hop_dns),
            patch.object(_PinnedHTTPSConnection, 'request', lambda self, *a, **kw: None),
            patch.object(_PinnedHTTPSConnection, 'getresponse', return_value=_RedirectResp()),
        ):
            with self.assertRaises(ValueError) as ctx:
                safe_http_fetch('https://www.who.int/redirect-test')
            self.assertIn('SSRF_BLOCKED:dns_resolved_private_ip', str(ctx.exception))


if __name__ == '__main__':
    unittest.main()
