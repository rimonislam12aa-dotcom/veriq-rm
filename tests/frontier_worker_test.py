from __future__ import annotations

import hashlib
import hmac
import http.client
import inspect
import json
import os
import random
import socket
import sqlite3
import ssl
import tempfile
import threading
import time
import unittest
import urllib.error
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock, patch

import crawler.security as crawler_security
from crawler.dedup import sha256_hex
from crawler.engine import VeriqBasicCrawler
from crawler.models import CrawlDomain, CrawlUrl
from crawler.retry import (
    RetryPolicy,
    classify_failure,
    compute_backoff_delay_sec,
    parse_retry_after_sec,
    utc_now_iso,
)
from crawler.redaction import (
    redact_sensitive_text,
    sanitize_audit_actor,
    sanitize_audit_target_id,
)
from crawler.security import HttpResponseData
from crawler.storage.postgres_adapter import PostgresConfigurationError
from crawler.storage.sqlite_adapter import SqliteTemporaryStorageAdapter
from crawler.worker import CrawlerWorkerService, _append_audit_log, run_crawl_job


def _mock_public_dns(host, port, *args, **kwargs):
    if host in ('who.int', 'www.who.int', 'worldbank.org', 'example.org', 'bn.wikipedia.org'):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', port or 443))]
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', port or 80))]


def _who_domain() -> CrawlDomain:
    return CrawlDomain(
        domain='who.int',
        display_name='World Health Organization',
        base_url='https://www.who.int',
        category_hint='International Organization',
        crawl_delay_ms=500,
    )


def _signed_headers(secret: str, raw_body: bytes) -> dict[str, str]:
    ts = str(int(time.time()))
    payload = f'{ts}.'.encode('utf-8') + raw_body
    sig = hmac.new(secret.encode('utf-8'), payload, hashlib.sha256).hexdigest()
    return {
        'Content-Type': 'application/json',
        'Content-Length': str(len(raw_body)),
        'X-VERIQ-Timestamp': ts,
        'X-VERIQ-Signature': sig,
    }


class TestPersistentFrontierAndWorker(unittest.TestCase):
    def test_persistent_frontier_dedup_bounded_claim_and_completed_preservation(self) -> None:
        storage = SqliteTemporaryStorageAdapter(':memory:')
        storage.initialize()
        try:
            dom_id = storage.upsert_domain(_who_domain())
            items = [
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url=f'https://www.who.int/news/item-{i}',
                    url_hash=sha256_hex(f'https://www.who.int/news/item-{i}'),
                    depth=0,
                    status='pending',
                    priority=100 - i,
                )
                for i in range(4)
            ]
            # Duplicate item in same enqueue call
            items.append(
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url='https://www.who.int/news/item-0',
                    url_hash=sha256_hex('https://www.who.int/news/item-0'),
                    depth=0,
                    status='pending',
                )
            )
            res1 = storage.enqueue_frontier_urls(items)
            self.assertEqual(res1['inserted'], 4)
            self.assertEqual(res1['already_existing'], 1)

            claimed = storage.claim_frontier_batch('w1', limit=2, lease_sec=30.0)
            self.assertEqual(len(claimed), 2)
            # Highest priority (lowest numeric priority value = 97 -> item-3, then item-2)
            self.assertEqual(claimed[0].canonical_url, 'https://www.who.int/news/item-3')
            self.assertEqual(claimed[1].canonical_url, 'https://www.who.int/news/item-2')
            self.assertEqual(claimed[0].status, 'processing')
            self.assertEqual(claimed[0].attempt_count, 1)
            self.assertEqual(claimed[0].lease_owner, 'w1')

            assert claimed[0].id is not None
            ok_done = storage.complete_frontier_url(claimed[0].id, 'w1', final_status='fetched', http_status=200)
            self.assertTrue(ok_done)

            # Re-enqueue completed URL must preserve completed state and count already_completed
            res2 = storage.enqueue_frontier_urls([
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url='https://www.who.int/news/item-3',
                    url_hash=sha256_hex('https://www.who.int/news/item-3'),
                    depth=0,
                    status='pending',
                )
            ])
            self.assertEqual(res2['inserted'], 0)
            self.assertEqual(res2['already_completed'], 1)

            row = storage._conn.execute(
                'SELECT status, lease_owner FROM crawl_urls WHERE id = ?',
                (claimed[0].id,),
            ).fetchone()
            self.assertEqual(row['status'], 'fetched')
            self.assertIsNone(row['lease_owner'])
        finally:
            storage.close()

    def test_retry_policy_classification_backoff_jitter_and_max_attempts(self) -> None:
        policy = RetryPolicy(max_attempts=3, base_delay_sec=2.0, max_delay_sec=10.0, jitter_ratio=0.25)

        # Transient failures
        c503 = classify_failure(http_status=503)
        self.assertTrue(c503.retryable)
        self.assertEqual(c503.category, 'transient_server_error')

        c429 = classify_failure(http_status=429)
        self.assertTrue(c429.retryable)
        self.assertEqual(c429.category, 'transient_rate_limit')

        c_timeout = classify_failure(exception=TimeoutError('timed out'))
        self.assertTrue(c_timeout.retryable)
        self.assertEqual(c_timeout.category, 'transient_timeout')

        # Permanent failures (never retried)
        c404 = classify_failure(http_status=404)
        self.assertFalse(c404.retryable)
        self.assertEqual(c404.category, 'permanent_http_client_error')

        c_ssl_chain = classify_failure(
            exception=urllib.error.URLError(
                ssl.SSLCertVerificationError(1, 'certificate verify failed: unable to get local issuer certificate')
            )
        )
        self.assertFalse(c_ssl_chain.retryable)
        self.assertEqual(c_ssl_chain.error_code, 'ssl_incomplete_cert_chain')

        c_ssl = classify_failure(
            exception=urllib.error.URLError(ssl.SSLCertVerificationError(1, 'certificate verify failed'))
        )
        self.assertFalse(c_ssl.retryable)
        self.assertEqual(c_ssl.error_code, 'ssl_cert_verify_failed')

        c_ssrf = classify_failure(exception=ValueError('SSRF_BLOCKED: private IP'))
        self.assertFalse(c_ssrf.retryable)
        self.assertEqual(c_ssrf.terminal_status, 'blocked_ssrf')

        # Bounded exponential backoff with jitter & Retry-After cap
        rng = random.Random(42)
        d1 = compute_backoff_delay_sec(1, policy, rng=rng)
        d2 = compute_backoff_delay_sec(2, policy, rng=rng)
        d_cap = compute_backoff_delay_sec(8, policy, rng=rng)
        self.assertTrue(1.5 <= d1 <= 2.5)
        self.assertTrue(3.0 <= d2 <= 5.0)
        self.assertLessEqual(d_cap, 10.0)
        self.assertEqual(parse_retry_after_sec({'Retry-After': '120'}), 120.0)
        d_retry_after = compute_backoff_delay_sec(1, policy, retry_after_sec=120.0, rng=rng)
        self.assertTrue(7.5 <= d_retry_after <= 10.0)

        # Retry state machine & max_attempts termination + no immediate retry loop
        storage = SqliteTemporaryStorageAdapter(':memory:')
        storage.initialize()
        try:
            dom_id = storage.upsert_domain(_who_domain())
            url = 'https://www.who.int/news/transient-1'
            storage.enqueue_frontier_urls([
                CrawlUrl(domain_id=dom_id, canonical_url=url, url_hash=sha256_hex(url))
            ])

            t0 = '2026-12-16T10:00:00Z'
            t1 = '2026-12-16T10:00:01Z'
            t2 = '2026-12-16T10:00:10Z'
            t3 = '2026-12-16T10:00:30Z'

            # Attempt 1 -> fails 503 -> retry_scheduled for t2
            c1 = storage.claim_frontier_batch('w1', limit=1, now_iso=t0)
            self.assertEqual(len(c1), 1)
            ok, st1 = storage.fail_frontier_url(
                c1[0].id,  # type: ignore[arg-type]
                'w1',
                retryable=True,
                max_attempts=3,
                error_code='http_503',
                error_category='transient_http',
                next_retry_at=t2,
                http_status=503,
                now_iso=t0,
            )
            self.assertTrue(ok)
            self.assertEqual(st1, 'retry_scheduled')

            # Immediate re-claim at t1 (< t2) must return empty (prevents retry loop)
            self.assertEqual(storage.claim_frontier_batch('w1', limit=1, now_iso=t1), [])

            # Claim at t2 -> fails attempt 2 -> retry_scheduled for t3
            c2 = storage.claim_frontier_batch('w1', limit=1, now_iso=t2)
            self.assertEqual(len(c2), 1)
            self.assertEqual(c2[0].attempt_count, 2)
            ok2, st2 = storage.fail_frontier_url(
                c2[0].id,  # type: ignore[arg-type]
                'w1',
                retryable=True,
                max_attempts=3,
                error_code='http_503',
                error_category='transient_http',
                next_retry_at=t3,
                http_status=503,
                now_iso=t2,
            )
            self.assertTrue(ok2)
            self.assertEqual(st2, 'retry_scheduled')

            # Attempt 3 -> hits max_attempts=3 -> terminal failed
            c3 = storage.claim_frontier_batch('w1', limit=1, now_iso=t3)
            self.assertEqual(len(c3), 1)
            self.assertEqual(c3[0].attempt_count, 3)
            ok3, st3 = storage.fail_frontier_url(
                c3[0].id,  # type: ignore[arg-type]
                'w1',
                retryable=True,
                max_attempts=3,
                error_code='http_503',
                error_category='transient_http',
                next_retry_at=t3,
                http_status=503,
                now_iso=t3,
            )
            self.assertTrue(ok3)
            self.assertEqual(st3, 'failed')

            final_row = storage._conn.execute(
                'SELECT status, attempt_count, error_category FROM crawl_urls WHERE id = ?',
                (c3[0].id,),
            ).fetchone()
            self.assertEqual(final_row['status'], 'failed')
            self.assertEqual(final_row['attempt_count'], 3)
            self.assertEqual(final_row['error_category'], 'max_attempts_exceeded')
        finally:
            storage.close()

    def test_expired_lease_recovery_and_stale_worker_fencing(self) -> None:
        storage = SqliteTemporaryStorageAdapter(':memory:')
        storage.initialize()
        try:
            dom_id = storage.upsert_domain(_who_domain())
            url = 'https://www.who.int/news/crashed-item'
            storage.enqueue_frontier_urls([
                CrawlUrl(domain_id=dom_id, canonical_url=url, url_hash=sha256_hex(url))
            ])

            t0 = '2026-12-16T10:00:00Z'
            t_after_expiry = '2026-12-16T10:02:00Z'

            # Worker A claims with 30s lease and "crashes"
            claimed_a = storage.claim_frontier_batch('worker-A', limit=1, lease_sec=30.0, now_iso=t0)
            self.assertEqual(len(claimed_a), 1)
            item_id = claimed_a[0].id
            assert item_id is not None

            # Before lease expiry, another claim does not steal item
            self.assertEqual(
                storage.claim_frontier_batch('worker-B', limit=1, lease_sec=30.0, now_iso='2026-12-16T10:00:15Z'),
                [],
            )

            # After lease expiry, worker B recovers and claims it
            claimed_b = storage.claim_frontier_batch(
                'worker-B', limit=1, lease_sec=60.0, max_attempts=3, now_iso=t_after_expiry
            )
            self.assertEqual(len(claimed_b), 1)
            self.assertEqual(claimed_b[0].lease_owner, 'worker-B')
            self.assertEqual(claimed_b[0].attempt_count, 2)

            # Stale Worker A wakes up and attempts to renew/fail/complete -> must be fenced (False)
            self.assertFalse(storage.renew_frontier_lease(item_id, 'worker-A', now_iso=t_after_expiry))
            self.assertFalse(storage.complete_frontier_url(item_id, 'worker-A', now_iso=t_after_expiry))
            ok_stale_fail, _ = storage.fail_frontier_url(
                item_id,
                'worker-A',
                retryable=False,
                max_attempts=3,
                error_code='stale',
                error_category='permanent_http',
                now_iso=t_after_expiry,
            )
            self.assertFalse(ok_stale_fail)

            # Active Worker B completes cleanly
            self.assertTrue(storage.complete_frontier_url(item_id, 'worker-B', http_status=200, now_iso=t_after_expiry))
        finally:
            storage.close()

    def test_concurrent_workers_never_duplicate_claim_same_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = str(Path(tmp_dir) / 'concurrent_frontier.sqlite3')
            seed_storage = SqliteTemporaryStorageAdapter(db_path)
            seed_storage.initialize()
            dom_id = seed_storage.upsert_domain(_who_domain())
            seed_storage.enqueue_frontier_urls([
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url=f'https://www.who.int/news/doc-{i}',
                    url_hash=sha256_hex(f'https://www.who.int/news/doc-{i}'),
                )
                for i in range(16)
            ])
            seed_storage.close()

            claimed_ids_by_worker: dict[str, list[int]] = {'w-0': [], 'w-1': [], 'w-2': [], 'w-3': []}
            start_barrier = threading.Barrier(4)

            def worker_claim_loop(idx: int) -> None:
                wid = f'w-{idx}'
                s = SqliteTemporaryStorageAdapter(db_path)
                try:
                    start_barrier.wait(timeout=5.0)
                    while True:
                        batch = s.claim_frontier_batch(wid, limit=2, lease_sec=60.0)
                        if not batch:
                            break
                        for item in batch:
                            assert item.id is not None
                            claimed_ids_by_worker[wid].append(item.id)
                            s.complete_frontier_url(item.id, wid, http_status=200)
                finally:
                    s.close()

            with ThreadPoolExecutor(max_workers=4) as pool:
                futs = [pool.submit(worker_claim_loop, i) for i in range(4)]
                for f in futs:
                    f.result()

            all_claimed = [uid for ids in claimed_ids_by_worker.values() for uid in ids]
            self.assertEqual(len(all_claimed), 16)
            self.assertEqual(len(set(all_claimed)), 16)

    def test_restart_recovery_resumes_pending_and_abandoned_frontier_work(self) -> None:
        with (
            patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_mock_public_dns),
            tempfile.TemporaryDirectory() as tmp_dir,
        ):
            db_path = str(Path(tmp_dir) / 'restart_recovery.sqlite3')
            pages = {
                'https://www.who.int/robots.txt': HttpResponseData(
                    final_url='https://www.who.int/robots.txt',
                    status=200,
                    headers={'content-type': 'text/plain'},
                    body=b'User-agent: *\nAllow: /\n',
                ),
                'https://www.who.int/news/one': HttpResponseData(
                    final_url='https://www.who.int/news/one',
                    status=200,
                    headers={'content-type': 'text/html'},
                    body=b'<title>WHO One</title><body><main><p>First clean air report for urban districts.</p></main></body>',
                ),
                'https://www.who.int/news/two': HttpResponseData(
                    final_url='https://www.who.int/news/two',
                    status=200,
                    headers={'content-type': 'text/html'},
                    body=b'<title>WHO Two</title><body><main><p>Second water sanitation policy document for rural centers.</p></main></body>',
                ),
                'https://www.who.int/news/three': HttpResponseData(
                    final_url='https://www.who.int/news/three',
                    status=200,
                    headers={'content-type': 'text/html'},
                    body=b'<title>WHO Three</title><body><main><p>Third maternal nutrition assessment update for hospitals.</p></main></body>',
                ),
            }

            def mock_fetch(url: str, _t: int) -> HttpResponseData:
                return pages[url]

            # Run 1 stops after max_documents=1, leaving items 2 and 3 persisted in frontier
            s1 = SqliteTemporaryStorageAdapter(db_path)
            s1.initialize()
            try:
                c1 = VeriqBasicCrawler(storage=s1, fetcher=mock_fetch, enforce_rate_limit=False, max_workers=1)
                c1.register_domains([_who_domain()])
                stats1 = c1.crawl_urls(
                    [
                        'https://www.who.int/news/one',
                        'https://www.who.int/news/two',
                        'https://www.who.int/news/three',
                    ],
                    max_documents=1,
                )
                self.assertEqual(stats1.documents_inserted, 1)
                metrics1 = s1.get_frontier_metrics()
                self.assertEqual(metrics1.completed, 1)
                self.assertEqual(metrics1.pending, 2)

                # Simulate an abandoned crashed-worker processing lease on item two
                s1._conn.execute(
                    """
                    UPDATE crawl_urls SET
                      status = 'processing',
                      lease_owner = 'crashed-worker-99',
                      lease_expires_at = '2020-01-01T00:00:00Z'
                    WHERE canonical_url = 'https://www.who.int/news/two';
                    """
                )
                s1._conn.commit()
            finally:
                s1.close()

            # Restarted worker on same SQLite DB resumes without re-crawling item one
            s2 = SqliteTemporaryStorageAdapter(db_path)
            s2.initialize()
            try:
                c2 = VeriqBasicCrawler(storage=s2, fetcher=mock_fetch, enforce_rate_limit=False, max_workers=2)
                stats2 = c2.crawl_urls([], max_documents=10, resume_frontier=True)
                self.assertEqual(stats2.documents_inserted, 2)
                metrics2 = s2.get_frontier_metrics()
                self.assertEqual(metrics2.completed, 3)
                self.assertEqual(metrics2.pending, 0)
                self.assertEqual(metrics2.active_leases, 0)
            finally:
                s2.close()

    def test_legacy_sqlite_crawl_urls_table_upgrades_without_data_loss(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = str(Path(tmp_dir) / 'legacy_frontier.sqlite3')
            conn = sqlite3.connect(db_path)
            conn.executescript(
                """
                CREATE TABLE crawl_domains (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  domain TEXT NOT NULL UNIQUE,
                  display_name TEXT NOT NULL,
                  base_url TEXT NOT NULL,
                  category_hint TEXT NOT NULL
                );
                CREATE TABLE crawl_urls (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  domain_id INTEGER NOT NULL REFERENCES crawl_domains(id) ON DELETE RESTRICT,
                  canonical_url TEXT NOT NULL UNIQUE,
                  url_hash TEXT NOT NULL UNIQUE,
                  discovered_from_url TEXT,
                  depth INTEGER NOT NULL DEFAULT 0,
                  status TEXT NOT NULL DEFAULT 'pending' CHECK (
                    status IN ('pending', 'queued', 'fetched', 'skipped_robots', 'skipped_policy', 'failed', 'blocked_ssrf')
                  ),
                  http_status INTEGER,
                  content_type TEXT,
                  etag TEXT,
                  last_modified_header TEXT,
                  retry_count INTEGER NOT NULL DEFAULT 0,
                  last_error_code TEXT,
                  last_crawled_at TEXT,
                  created_at TEXT NOT NULL DEFAULT (datetime('now')),
                  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                );
                """
            )
            conn.execute(
                "INSERT INTO crawl_domains (id, domain, display_name, base_url, category_hint) VALUES (1, 'who.int', 'WHO', 'https://www.who.int', 'International Organization')"
            )
            conn.execute(
                "INSERT INTO crawl_urls (domain_id, canonical_url, url_hash, status, retry_count) VALUES (1, 'https://www.who.int/legacy', ?, 'pending', 1)",
                (sha256_hex('https://www.who.int/legacy'),),
            )
            conn.commit()
            conn.close()

            adapter = SqliteTemporaryStorageAdapter(db_path)
            adapter.initialize()
            try:
                batch = adapter.claim_frontier_batch('upgrade-worker', limit=5)
                self.assertEqual(len(batch), 1)
                self.assertEqual(batch[0].canonical_url, 'https://www.who.int/legacy')
                # Legacy retry_count=1 preserved in attempt_count and incremented on claim -> 2
                self.assertEqual(batch[0].attempt_count, 2)
                self.assertEqual(batch[0].status, 'processing')
            finally:
                adapter.close()

    def test_worker_service_bounded_concurrency_overload_and_graceful_shutdown(self) -> None:
        secret = 'z' * 40
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = str(Path(tmp_dir) / 'worker_svc.sqlite3')

            # Seed an expired processing lease to verify startup reclamation
            seed = SqliteTemporaryStorageAdapter(db_path)
            seed.initialize()
            dom_id = seed.upsert_domain(_who_domain())
            seed.enqueue_frontier_urls([
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url='https://www.who.int/news/abandoned-on-boot',
                    url_hash=sha256_hex('https://www.who.int/news/abandoned-on-boot'),
                )
            ])
            seed.claim_frontier_batch('old-dead-worker', limit=1, lease_sec=1.0, now_iso='2020-01-01T00:00:00Z')
            seed.close()

            in_flight_gate = threading.Event()
            first_started = threading.Event()
            max_concurrent_observed = [0]
            active_now = [0]
            obs_lock = threading.Lock()
            finished_jobs: list[str] = []

            def fake_job_runner(job_id: str, **_kwargs):
                with obs_lock:
                    active_now[0] += 1
                    if active_now[0] > max_concurrent_observed[0]:
                        max_concurrent_observed[0] = active_now[0]
                first_started.set()
                in_flight_gate.wait(timeout=3.0)
                with obs_lock:
                    active_now[0] -= 1
                    finished_jobs.append(job_id)
                return {'ok': True, 'job_id': job_id, 'status': 'completed'}

            service = CrawlerWorkerService(
                host='127.0.0.1',
                port=0,
                hmac_secret=secret,
                storage_backend='sqlite',
                sqlite_path=db_path,
                max_workers=1,
                max_queued=2,
                heartbeat_interval_sec=0.1,
                job_runner=fake_job_runner,
            )
            srv_thread = threading.Thread(target=service.serve_forever, daemon=True)
            srv_thread.start()

            try:
                # Wait briefly for startup maintenance tick (heartbeat + lease recovery)
                deadline = time.time() + 3.0
                while time.time() < deadline:
                    check = SqliteTemporaryStorageAdapter(db_path)
                    try:
                        m = check.get_frontier_metrics()
                        if m.active_workers >= 1 and m.retry_scheduled >= 1:
                            break
                    finally:
                        check.close()
                    time.sleep(0.05)

                check = SqliteTemporaryStorageAdapter(db_path)
                try:
                    metrics = check.get_frontier_metrics()
                    self.assertEqual(metrics.retry_scheduled, 1)
                    self.assertGreaterEqual(metrics.active_workers, 1)
                finally:
                    check.close()

                def post_job(jid: str) -> tuple[int, dict]:
                    body = json.dumps({'jobId': jid}).encode('utf-8')
                    conn = http.client.HTTPConnection('127.0.0.1', service.bound_port, timeout=3.0)
                    try:
                        conn.request('POST', '/worker/jobs/start', body=body, headers=_signed_headers(secret, body))
                        resp = conn.getresponse()
                        data = json.loads(resp.read().decode('utf-8'))
                        return resp.status, data
                    finally:
                        conn.close()

                j1 = str(uuid.uuid4())
                j2 = str(uuid.uuid4())
                j3 = str(uuid.uuid4())

                s1, d1 = post_job(j1)
                self.assertEqual(s1, 202)
                self.assertTrue(first_started.wait(timeout=2.0))

                # Duplicate submission for active job deduplicates cleanly
                s_dup, d_dup = post_job(j1)
                self.assertEqual(s_dup, 202)
                self.assertTrue(d_dup.get('deduplicated'))

                # Second queued job accepted up to max_queued=2
                s2, _ = post_job(j2)
                self.assertEqual(s2, 202)

                # Third queued job rejected with 503 WORKER_BUSY (bounded capacity)
                s3, d3 = post_job(j3)
                self.assertEqual(s3, 503)
                self.assertEqual(d3['code'], 'WORKER_BUSY')

                # Release jobs and initiate graceful shutdown
                in_flight_gate.set()
                service.stop()
                srv_thread.join(timeout=3.0)

                self.assertEqual(max_concurrent_observed[0], 1)
                self.assertEqual(set(finished_jobs), {j1, j2})

                # Heartbeat marked stopped in SQLite
                final_check = SqliteTemporaryStorageAdapter(db_path)
                try:
                    wrow = final_check._conn.execute(
                        'SELECT status FROM crawler_workers WHERE worker_id = ?',
                        (service.worker_id,),
                    ).fetchone()
                    self.assertIsNotNone(wrow)
                    self.assertEqual(wrow['status'], 'stopped')
                finally:
                    final_check.close()
            finally:
                in_flight_gate.set()
                service.stop()
                srv_thread.join(timeout=2.0)

    def test_ssrf_and_redirect_blocking_preserved_with_persistent_frontier(self) -> None:
        with (
            patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_mock_public_dns),
        ):
            storage = SqliteTemporaryStorageAdapter(':memory:')
            storage.initialize()
            try:
                crawler = VeriqBasicCrawler(
                    storage=storage,
                    fetcher=lambda u, _t: (_ for _ in ()).throw(ValueError('SSRF_BLOCKED: redirect to loopback')),
                    enforce_rate_limit=False,
                    max_workers=2,
                )
                crawler.register_domains([_who_domain()])
                # Mock robots.txt ok cleanly
                crawler.robots.can_fetch = lambda _u: (True, None)  # type: ignore[method-assign]
                stats = crawler.crawl_urls([
                    'http://127.0.0.1:8080/internal',
                    'https://www.who.int/redirect-ssrf',
                ])
                self.assertEqual(stats.ssrf_blocked, 2)
                rows = storage._conn.execute('SELECT status, error_category FROM crawl_urls').fetchall()
                self.assertTrue(all(r['status'] == 'blocked_ssrf' for r in rows))
                self.assertTrue(all(r['error_category'] == 'permanent_ssrf' for r in rows))
            finally:
                storage.close()

    def test_python_audit_helper_sanitizes_secrets_preserves_safe_values_and_handles_hostile_inputs(self) -> None:
        storage = SqliteTemporaryStorageAdapter(':memory:')
        storage.initialize()
        try:
            syn_google = ''.join(['AIza', 'SyPyAuditSecretKey1234567890abcd'])
            syn_openai = ''.join(['sk-', 'proj-PyAuditSecret9876543210'])
            syn_jwt = '.'.join([
                'eyJhbGciOiJIUzI1NiJ9',
                'eyJzdWIiOiJweV9hZG1pbiJ9',
                'PySigValue123456',
            ])
            dsn_actor = 'postgresql://py_user:PySecretPass!@db.example.invalid/veriq?token=pgTok'
            email_actor = 'worker.ops@example.org'
            route_target = f'https://who.int/api/admin/jobs?token=urlTok99&api_key={syn_google}&q=health#fragSec'
            raw_detail = (
                f'Authorization: Bearer {syn_jwt}\n'
                f'x-api-key: {syn_google}\n'
                f'payload={{"token":"{syn_openai}"}}\n'
                'peer=203.0.113.77 url=https://op_u:op_p@internal.example.invalid/cb?q=ok\n'
                'Traceback (most recent call last):\n'
                '  File "/home/alice/veriq/crawler/worker.py", line 187, in run_crawl_job\n'
                '    _append_audit_log(conn)\n'
                'safe_metric=ok'
            )

            class _HostileObj:
                def __str__(self) -> str:
                    raise RuntimeError('hostile __str__ boom')

            # 1. Secret-bearing values across actor, target_id, and detail are redacted at boundary
            _append_audit_log(
                storage._conn,
                event_type='py_secret_probe',
                actor=dsn_actor,
                role='crawler_admin',
                target_type='route',
                target_id=route_target,
                status='blocked',
                detail=raw_detail,
            )

            # 2. Email actor, colon actor fallback, and hostile objects never leak or crash
            _append_audit_log(
                storage._conn,
                event_type='py_email_probe',
                actor=email_actor,
                role='crawler_admin',
                target_type='crawl_job',
                target_id='11111111-2222-4333-8444-555555555555',
                status='failure',
                detail=f'x-api-key: {syn_openai}',
            )
            _append_audit_log(
                storage._conn,
                event_type='py_hostile_probe',
                actor=_HostileObj(),
                role='crawler_admin',
                target_type='crawl_job',
                target_id=_HostileObj(),  # type: ignore[arg-type]
                status='failure',
                detail=_HostileObj(),  # type: ignore[arg-type]
            )

            # 3. Safe operator attribution, UUID target, and already-redacted markers stay intact
            _append_audit_log(
                storage._conn,
                event_type='py_safe_probe',
                actor='veriq_admin',
                role='crawler_admin',
                target_type='crawl_job',
                target_id='22222222-3333-4444-8555-666666666666',
                status='success',
                detail='worker_pid=4321',
            )
            storage._conn.commit()

            rows = {
                r['event_type']: r
                for r in storage._conn.execute('SELECT * FROM audit_logs').fetchall()
            }

            secret_row = rows['py_secret_probe']
            self.assertEqual(secret_row['actor'], '[REDACTED_DSN]')
            self.assertEqual(secret_row['target_id'], 'https://who.int/api/admin/jobs')
            self.assertIsNotNone(secret_row['detail'])
            self.assertLessEqual(len(secret_row['detail']), 500)
            for forbidden in (
                'py_user', 'PySecretPass', 'urlTok99', 'fragSec', syn_google,
                syn_openai, syn_jwt, '203.0.113.77', 'op_u', 'op_p',
                'internal.example.invalid', '/home/alice', 'worker.py',
            ):
                self.assertNotIn(forbidden, secret_row['detail'])
                self.assertNotIn(forbidden, secret_row['actor'])
                self.assertNotIn(forbidden, secret_row['target_id'])
            self.assertIn('safe_metric=ok', secret_row['detail'])

            email_row = rows['py_email_probe']
            self.assertEqual(email_row['actor'], '[REDACTED_EMAIL]')
            self.assertEqual(email_row['target_id'], '11111111-2222-4333-8444-555555555555')
            self.assertNotIn(syn_openai, email_row['detail'])

            hostile_row = rows['py_hostile_probe']
            self.assertEqual(hostile_row['actor'], 'anonymous')
            self.assertIsNone(hostile_row['target_id'])
            self.assertIsNone(hostile_row['detail'])

            safe_row = rows['py_safe_probe']
            self.assertEqual(safe_row['actor'], 'veriq_admin')
            self.assertEqual(safe_row['target_id'], '22222222-3333-4444-8555-666666666666')
            self.assertEqual(safe_row['detail'], 'worker_pid=4321')

            # Idempotency on already-redacted values
            self.assertEqual(sanitize_audit_actor('[REDACTED_DSN]'), '[REDACTED_DSN]')
            self.assertEqual(sanitize_audit_actor('[REDACTED_EMAIL]'), '[REDACTED_EMAIL]')
            self.assertEqual(redact_sensitive_text(secret_row['detail']), secret_row['detail'])
            self.assertEqual(
                sanitize_audit_target_id('https://who.int/cb?token=sec1&q=climate#frag', 'route'),
                'https://who.int/cb',
            )
        finally:
            storage.close()

    def test_run_crawl_job_sanitizes_audit_actor_while_preserving_job_events_and_safe_attribution(self) -> None:
        with (
            patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_mock_public_dns),
            tempfile.TemporaryDirectory() as tmp_dir,
        ):
            db_path = str(Path(tmp_dir) / 'worker_audit_closure.sqlite3')
            pages = {
                'https://www.who.int/robots.txt': HttpResponseData(
                    final_url='https://www.who.int/robots.txt',
                    status=200,
                    headers={'content-type': 'text/plain'},
                    body=b'User-agent: *\nAllow: /\n',
                ),
                'https://www.who.int/news/audit-1': HttpResponseData(
                    final_url='https://www.who.int/news/audit-1',
                    status=200,
                    headers={'content-type': 'text/html'},
                    body=b'<title>WHO Audit 1</title><body><main><p>Clean water report for South Asia.</p></main></body>',
                ),
                'https://www.who.int/news/audit-2': HttpResponseData(
                    final_url='https://www.who.int/news/audit-2',
                    status=200,
                    headers={'content-type': 'text/html'},
                    body=b'<title>WHO Audit 2</title><body><main><p>Clean air guidance for municipalities.</p></main></body>',
                ),
            }

            storage = SqliteTemporaryStorageAdapter(db_path)
            storage.initialize()
            try:
                storage.upsert_domain(_who_domain())
                job_secret_id = str(uuid.uuid4())
                job_safe_id = str(uuid.uuid4())
                secret_actor = 'postgresql://job_u:JobSecretPass!@db.example.invalid/veriq'

                storage._conn.execute(
                    """
                    INSERT INTO crawl_jobs (
                      id, run_label, status, seed_urls_json, urls_hash,
                      max_documents, max_depth, follow_links, timeout_sec, requested_by
                    ) VALUES (?, ?, 'queued', ?, ?, 2, 0, 0, 60, ?);
                    """,
                    (
                        job_secret_id,
                        'audit-secret-job',
                        json.dumps(['https://www.who.int/news/audit-1']),
                        sha256_hex('audit-1'),
                        secret_actor,
                    ),
                )
                storage._conn.execute(
                    """
                    INSERT INTO crawl_jobs (
                      id, run_label, status, seed_urls_json, urls_hash,
                      max_documents, max_depth, follow_links, timeout_sec, requested_by
                    ) VALUES (?, ?, 'queued', ?, ?, 2, 0, 0, 60, ?);
                    """,
                    (
                        job_safe_id,
                        'audit-safe-job',
                        json.dumps(['https://www.who.int/news/audit-2']),
                        sha256_hex('audit-2'),
                        'veriq_admin',
                    ),
                )
                storage._conn.commit()
            finally:
                storage.close()

            res1 = run_crawl_job(
                job_secret_id,
                storage_backend='sqlite',
                sqlite_path=db_path,
                fetcher=lambda u, _t: pages[u],
                enforce_rate_limit=False,
                seed_domains_path='/nonexistent-seed-path.json',
            )
            self.assertTrue(res1['ok'])
            self.assertEqual(res1['status'], 'completed')

            res2 = run_crawl_job(
                job_safe_id,
                storage_backend='sqlite',
                sqlite_path=db_path,
                fetcher=lambda u, _t: pages[u],
                enforce_rate_limit=False,
                seed_domains_path='/nonexistent-seed-path.json',
            )
            self.assertTrue(res2['ok'])
            self.assertEqual(res2['status'], 'completed')

            verify = SqliteTemporaryStorageAdapter(db_path)
            try:
                logs = verify._conn.execute(
                    'SELECT event_type, actor, target_type, target_id, status, detail FROM audit_logs'
                ).fetchall()
                secret_logs = [r for r in logs if r['target_id'] == job_secret_id]
                safe_logs = [r for r in logs if r['target_id'] == job_safe_id]

                self.assertEqual({r['event_type'] for r in secret_logs}, {'job_started', 'job_completed'})
                for r in secret_logs:
                    self.assertEqual(r['actor'], '[REDACTED_DSN]')
                    self.assertNotIn('job_u', r['actor'])
                    self.assertNotIn('JobSecretPass', r['actor'])
                    self.assertEqual(r['target_type'], 'crawl_job')
                    self.assertEqual(r['status'], 'success')

                self.assertEqual({r['event_type'] for r in safe_logs}, {'job_started', 'job_completed'})
                for r in safe_logs:
                    self.assertEqual(r['actor'], 'veriq_admin')
                    self.assertEqual(r['target_type'], 'crawl_job')
                    self.assertEqual(r['status'], 'success')
            finally:
                verify.close()

    def test_worker_routes_through_storage_factory_and_runs_postgres_lifecycle(self) -> None:
        # 1. VERIQ_STORAGE_BACKEND=postgres without DATABASE_URL must fail closed (never fall back to SQLite)
        with patch.dict(
            os.environ,
            {
                'VERIQ_STORAGE_BACKEND': 'postgres',
                'DATABASE_URL': '',
                'PGHOST': '',
                'PGDATABASE': '',
                'CRAWLER_DATABASE_URL': '',
            },
            clear=False,
        ):
            with self.assertRaises(PostgresConfigurationError):
                run_crawl_job(str(uuid.uuid4()))

            with self.assertRaises(PostgresConfigurationError):
                CrawlerWorkerService(
                    host='127.0.0.1',
                    port=0,
                    hmac_secret='k' * 40,
                )

        # 2. Explicit Postgres adapter returned by create_storage_adapter:
        #    - run_crawl_job uses unified lifecycle methods (claim_job, is_cancel_requested, finish_job)
        #    - Handles JSONB list seed_urls_json and closes adapter cleanly
        job_id = str(uuid.uuid4())
        run_id = str(uuid.uuid4())
        fake_pg = MagicMock()
        fake_pg.backend_name = 'postgres'
        fake_pg.claim_job.return_value = {
            'ok': True,
            'status': 'running',
            'job': {
                'id': job_id,
                'run_label': 'pg-lifecycle-test',
                'status': 'running',
                'seed_urls_json': ['https://www.who.int/news/item-pg'],
                'max_documents': 5,
                'max_depth': 0,
                'follow_links': False,
                'timeout_sec': 60,
                'requested_by': 'veriq_admin',
                'crawl_run_id': None,
                'worker_pid': 4242,
            },
        }
        fake_pg.is_cancel_requested.return_value = False
        fake_pg.finish_job.return_value = (True, 'completed')

        from crawler.models import CrawlRunStats

        fake_stats = CrawlRunStats(run_id=run_id, pages_fetched=1, documents_inserted=1)
        with (
            patch('crawler.worker.create_storage_adapter', return_value=fake_pg) as factory_mock,
            patch('crawler.worker.VeriqBasicCrawler') as crawler_cls,
        ):
            crawler_cls.return_value.crawl_urls.return_value = fake_stats
            pg_dsn = 'postgresql://pg_u:PgSecretPass@db.example.invalid:5432/veriq?sslmode=require'
            res = run_crawl_job(
                job_id,
                storage_backend='postgres',
                postgres_dsn=pg_dsn,
                seed_domains_path='/nonexistent/seed_domains.json',
            )
            self.assertTrue(res['ok'])
            self.assertEqual(res['status'], 'completed')
            self.assertEqual(res['crawl_run_id'], run_id)
            self.assertIsNone(res['error_code'])
            factory_mock.assert_called_once()
            fake_pg.initialize.assert_called_once()
            fake_pg.claim_job.assert_called_once()
            fake_pg.finish_job.assert_called_once()
            fake_pg.close.assert_called_once()

            # 3. Cancel/completion race returned by finish_job is respected
            fake_pg.reset_mock()
            fake_pg.claim_job.return_value = {
                'ok': True,
                'status': 'running',
                'job': {
                    'id': job_id,
                    'run_label': 'pg-race-test',
                    'status': 'running',
                    'seed_urls_json': ['https://www.who.int/news/item-pg'],
                    'max_documents': 5,
                    'max_depth': 0,
                    'follow_links': False,
                    'timeout_sec': 60,
                    'requested_by': 'veriq_admin',
                    'crawl_run_id': None,
                    'worker_pid': 4242,
                },
            }
            fake_pg.is_cancel_requested.return_value = False
            fake_pg.finish_job.return_value = (False, 'cancelled')
            res_race = run_crawl_job(
                job_id,
                storage_backend='postgres',
                postgres_dsn=pg_dsn,
                seed_domains_path='/nonexistent/seed_domains.json',
            )
            self.assertTrue(res_race['ok'])
            self.assertEqual(res_race['status'], 'cancelled')
            self.assertEqual(res_race['error_code'], 'CANCELLED_BY_REQUEST')
            fake_pg.close.assert_called_once()

            # 4. Worker exception preserves cancelled if mark_job_failed detects cancel race
            fake_pg.reset_mock()
            fake_pg.claim_job.return_value = {
                'ok': True,
                'status': 'running',
                'job': {
                    'id': job_id,
                    'run_label': 'pg-exc-race',
                    'status': 'running',
                    'seed_urls_json': ['https://www.who.int/news/item-pg'],
                    'max_documents': 5,
                    'max_depth': 0,
                    'follow_links': False,
                    'timeout_sec': 60,
                    'requested_by': 'veriq_admin',
                    'crawl_run_id': None,
                    'worker_pid': 4242,
                },
            }
            crawler_cls.return_value.crawl_urls.side_effect = RuntimeError('boom')
            fake_pg.mark_job_failed.return_value = (False, 'cancelled')
            res_exc = run_crawl_job(
                job_id,
                storage_backend='postgres',
                postgres_dsn=pg_dsn,
                seed_domains_path='/nonexistent/seed_domains.json',
            )
            self.assertFalse(res_exc['ok'])
            self.assertEqual(res_exc['status'], 'cancelled')
            self.assertEqual(res_exc['error_code'], 'CANCELLED_BY_REQUEST')
            fake_pg.mark_job_failed.assert_called_once()
            fake_pg.close.assert_called_once()

            # 5. CrawlerWorkerService creates a single maintenance adapter and closes on stop()
            fake_pg.reset_mock()
            factory_mock.reset_mock()
            svc = CrawlerWorkerService(
                host='127.0.0.1',
                port=0,
                hmac_secret='m' * 40,
                storage_backend='postgres',
                postgres_dsn=pg_dsn,
                heartbeat_interval_sec=0.5,
            )
            try:
                factory_mock.assert_called_once()
                svc._run_startup_and_maintenance_tick()
                svc._run_startup_and_maintenance_tick()
                factory_mock.assert_called_once()
                fake_pg.initialize.assert_called_once()
                self.assertEqual(fake_pg.reclaim_expired_leases.call_count, 2)
                self.assertEqual(fake_pg.reconcile_timed_out_jobs.call_count, 2)
                self.assertEqual(fake_pg.upsert_worker_heartbeat.call_count, 2)
            finally:
                svc.stop()
            fake_pg.close.assert_called_once()

    def test_sqlite_concurrent_job_claiming_and_cancel_completion_race(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = str(Path(tmp_dir) / 'concurrent_jobs.sqlite3')
            setup = SqliteTemporaryStorageAdapter(db_path)
            setup.initialize()
            job_a = str(uuid.uuid4())
            job_b = str(uuid.uuid4())
            for jid, uhash in ((job_a, 'a' * 64), (job_b, 'b' * 64)):
                setup._conn.execute(
                    """
                    INSERT INTO crawl_jobs (
                      id, run_label, status, seed_urls_json, urls_hash,
                      max_documents, max_depth, follow_links, timeout_sec, requested_by
                    ) VALUES (?, ?, 'queued', ?, ?, 5, 0, 0, 60, 'veriq_admin');
                    """,
                    (jid, f'job-{jid[:6]}', json.dumps(['https://www.who.int/news/x']), uhash),
                )
            setup._conn.commit()
            setup.close()

            # Two workers race to claim job_a simultaneously -> exactly one wins
            results: list[dict] = []
            barrier = threading.Barrier(2)

            def _claim_same() -> None:
                s = SqliteTemporaryStorageAdapter(db_path)
                try:
                    barrier.wait()
                    results.append(s.claim_job(job_a))
                finally:
                    s.close()

            t1 = threading.Thread(target=_claim_same)
            t2 = threading.Thread(target=_claim_same)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)

            winners = [r for r in results if r['ok']]
            losers = [r for r in results if not r['ok']]
            self.assertEqual(len(winners), 1)
            self.assertEqual(len(losers), 1)
            self.assertEqual(losers[0]['status'], 'running')

            # Second job cannot be claimed while job_a is running
            checker = SqliteTemporaryStorageAdapter(db_path)
            try:
                blocked = checker.claim_job(job_b)
                self.assertFalse(blocked['ok'])
                self.assertEqual(blocked['error_code'], 'CONCURRENT_JOB_ACTIVE')

                # Simulate admin marking job_a as cancel_requested right before finish_job()
                checker._conn.execute(
                    "UPDATE crawl_jobs SET status = 'cancel_requested' WHERE id = ?",
                    (job_a,),
                )
                checker._conn.commit()

                ok_fin, st_fin = checker.finish_job(
                    job_a,
                    stats_json=json.dumps({'documents_inserted': 1, 'pages_fetched': 1}),
                )
                self.assertFalse(ok_fin)
                self.assertEqual(st_fin, 'cancelled')
                row = checker._conn.execute(
                    'SELECT status, error_code FROM crawl_jobs WHERE id = ?',
                    (job_a,),
                ).fetchone()
                self.assertEqual(row['status'], 'cancelled')
                self.assertEqual(row['error_code'], 'CANCELLED_BY_REQUEST')

                # Now that job_a is cancelled, job_b can be claimed and completed
                claimed_b = checker.claim_job(job_b)
                self.assertTrue(claimed_b['ok'])
                ok_b, st_b = checker.finish_job(job_b)
                self.assertTrue(ok_b)
                self.assertEqual(st_b, 'completed')

                # mark_job_cancelled must never overwrite completed
                ok_cc, st_cc = checker.mark_job_cancelled(job_b)
                self.assertFalse(ok_cc)
                self.assertEqual(st_cc, 'completed')
            finally:
                checker.close()

    def test_worker_health_endpoint_method_handling_and_zero_secret_leakage(self) -> None:
        secret = 'h' * 40
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = str(Path(tmp_dir) / 'health_probe.sqlite3')
            mock_adapter = MagicMock()
            mock_adapter.backend_name = 'postgres'
            # First tick succeeds; second tick fails to simulate degraded DB connectivity
            mock_adapter.initialize.side_effect = [
                None,
                RuntimeError(
                    'postgresql://health_u:HealthSecretPass!@db.example.invalid/veriq failed at /home/alice/worker.py'
                ),
            ]
            mock_adapter.reclaim_expired_leases.side_effect = [None, RuntimeError('lease failure')]

            with patch('crawler.worker.create_storage_adapter', return_value=mock_adapter):
                service = CrawlerWorkerService(
                    host='127.0.0.1',
                    port=0,
                    hmac_secret=secret,
                    sqlite_path=db_path,
                    storage_backend='postgres',
                    postgres_dsn='postgresql://health_u:HealthSecretPass!@db.example.invalid/veriq',
                )
                # Use direct _httpd.serve_forever to control maintenance ticks deterministically
                def _serve_http_only() -> None:
                    service._serving = True
                    try:
                        service._httpd.serve_forever()
                    finally:
                        service._serving = False

                srv_thread = threading.Thread(target=_serve_http_only, daemon=True)
                srv_thread.start()

                def req(method: str, req_path: str) -> tuple[int, dict[str, str], str]:
                    conn = http.client.HTTPConnection('127.0.0.1', service.bound_port, timeout=3.0)
                    try:
                        conn.request(method, req_path)
                        resp = conn.getresponse()
                        headers = {k.lower(): v for k, v in resp.getheaders()}
                        raw = resp.read().decode('utf-8')
                        return resp.status, headers, raw
                    finally:
                        conn.close()

                try:
                    # 1. Healthy GET /health?probe=1 -> 200 JSON, zero DB calls performed by /health handler
                    init_calls_before = mock_adapter.method_calls.copy()
                    status, hdrs, raw = req('GET', '/health?probe=1')
                    self.assertEqual(status, 200)
                    self.assertEqual(hdrs.get('content-type'), 'application/json')
                    body = json.loads(raw)
                    self.assertTrue(body['ok'])
                    self.assertEqual(body['status'], 'ok')
                    self.assertTrue(body['acceptingJobs'])
                    self.assertEqual(mock_adapter.method_calls, init_calls_before)

                    # 2. Method / unknown path handling returns clean JSON without 501 tracebacks
                    s_post_health, h_post_health, raw_post_health = req('POST', '/health')
                    self.assertEqual(s_post_health, 405)
                    self.assertEqual(h_post_health.get('allow'), 'GET')
                    self.assertEqual(json.loads(raw_post_health)['code'], 'METHOD_NOT_ALLOWED')

                    s_get_start, h_get_start, raw_get_start = req('GET', '/worker/jobs/start')
                    self.assertEqual(s_get_start, 405)
                    self.assertEqual(h_get_start.get('allow'), 'POST')
                    self.assertEqual(json.loads(raw_get_start)['code'], 'METHOD_NOT_ALLOWED')

                    s_unknown, _, raw_unknown = req('GET', '/unknown')
                    self.assertEqual(s_unknown, 404)
                    self.assertEqual(json.loads(raw_unknown)['code'], 'NOT_FOUND')

                    # 3. Degraded maintenance state -> 503 without leaking DSN, secrets, or paths
                    service._run_startup_and_maintenance_tick()
                    service._maintenance_initialized = False
                    service._run_startup_and_maintenance_tick()
                    s_deg, h_deg, raw_deg = req('GET', '/health')
                    self.assertEqual(s_deg, 503)
                    self.assertEqual(h_deg.get('retry-after'), '5')
                    deg_body = json.loads(raw_deg)
                    self.assertFalse(deg_body['ok'])
                    self.assertEqual(deg_body['status'], 'degraded')
                    for forbidden in ('HealthSecretPass', 'health_u', 'db.example.invalid', '/home/alice', secret, db_path):
                        self.assertNotIn(forbidden, raw_deg)

                    # 4. Shutting down state -> 503 shutting_down
                    service._shutting_down = True
                    s_shut, _, raw_shut = req('GET', '/health')
                    self.assertEqual(s_shut, 503)
                    self.assertEqual(json.loads(raw_shut)['status'], 'shutting_down')
                finally:
                    service.stop()
                    srv_thread.join(timeout=2.0)

    def test_engine_seed_frontier_return_annotation_and_value(self) -> None:
        sig = inspect.signature(VeriqBasicCrawler._seed_frontier)
        self.assertEqual(sig.return_annotation, 'set[str]')
        storage = SqliteTemporaryStorageAdapter(':memory:')
        storage.initialize()
        try:
            with patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_mock_public_dns):
                crawler = VeriqBasicCrawler(storage=storage, enforce_rate_limit=False)
                crawler.register_domains([_who_domain()])
                from crawler.models import CrawlRunStats
                stats = CrawlRunStats(run_id='r-ann-test')
                seeded = crawler._seed_frontier(['https://www.who.int/news/item-1'], stats, job_id=None)
                self.assertIsInstance(seeded, set)
                self.assertEqual(len(seeded), 1)
        finally:
            storage.close()


if __name__ == '__main__':
    unittest.main()
