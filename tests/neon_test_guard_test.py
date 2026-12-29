from __future__ import annotations

from pathlib import Path
import unittest
from unittest.mock import MagicMock

from tests.neon_test_guard import (
    EXPECTED_ALLOWED_HOST_ENV,
    EXPECTED_BLOCKED_HOSTS_ENV,
    EXPECTED_BRANCH_ID_ENV,
    EXPECTED_PROJECT_ID_ENV,
    FIXTURE_DSN_ENV,
    FORBIDDEN_FIXTURE_ROLES,
    REQUIRED_RUNTIME_ROLE,
    TEST_DSN_ENV,
    NeonTestGuardError,
    validate_remote_neon_test_target,
    verify_server_identity,
)


def _valid_env() -> dict[str, str]:
    return {
        EXPECTED_PROJECT_ID_ENV: 'proj-test-123',
        EXPECTED_BRANCH_ID_ENV: 'br-migration-test-456',
        EXPECTED_ALLOWED_HOST_ENV: 'ep-test-branch.us-east-2.aws.neon.tech',
        EXPECTED_BLOCKED_HOSTS_ENV: 'ep-main-live.us-east-2.aws.neon.tech',
    }


def _valid_dsn(
    *,
    user: str = REQUIRED_RUNTIME_ROLE,
    host: str = 'ep-test-branch.us-east-2.aws.neon.tech',
    db: str = 'neondb',
    query: str = 'sslmode=verify-full',
) -> str:
    return f'postgresql://{user}:SecretTestPass123@{host}:5432/{db}?{query}'


class TestNeonTestGuard(unittest.TestCase):
    def test_valid_target_passes_without_leaking_credentials(self) -> None:
        target = validate_remote_neon_test_target(
            dsn=_valid_dsn(),
            dsn_label=TEST_DSN_ENV,
            env=_valid_env(),
            expected_username=REQUIRED_RUNTIME_ROLE,
        )
        self.assertEqual(target.hostname, 'ep-test-branch.us-east-2.aws.neon.tech')
        self.assertEqual(target.database_name, 'neondb')
        self.assertEqual(target.username, 'veriq_crawler_rw')
        self.assertEqual(target.expected_project_id, 'proj-test-123')
        self.assertEqual(target.expected_branch_id, 'br-migration-test-456')
        self.assertNotIn('SecretTestPass123', repr(target))

    def test_missing_required_vars_or_dsn_fail_closed(self) -> None:
        for key in (EXPECTED_PROJECT_ID_ENV, EXPECTED_BRANCH_ID_ENV, EXPECTED_ALLOWED_HOST_ENV):
            env = _valid_env()
            env.pop(key)
            with self.assertRaises(NeonTestGuardError):
                validate_remote_neon_test_target(dsn=_valid_dsn(), env=env)

        with self.assertRaises(NeonTestGuardError):
            validate_remote_neon_test_target(dsn='', env=_valid_env())
        with self.assertRaises(NeonTestGuardError):
            validate_remote_neon_test_target(
                dsn='postgresql://veriq_crawler_rw:CHANGE_ME@ep-test-branch.us-east-2.aws.neon.tech/neondb?sslmode=verify-full',
                env=_valid_env(),
            )

    def test_rejects_non_verify_full_tls_and_host_overrides(self) -> None:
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
            with self.assertRaises(NeonTestGuardError):
                validate_remote_neon_test_target(
                    dsn=_valid_dsn(query=bad_query),
                    env=_valid_env(),
                )

        env_bad_pgssl = _valid_env()
        env_bad_pgssl['PGSSLMODE'] = 'require'
        with self.assertRaises(NeonTestGuardError):
            validate_remote_neon_test_target(dsn=_valid_dsn(), env=env_bad_pgssl)

    def test_rejects_prod_blocked_loopback_non_neon_and_wrong_role(self) -> None:
        # Loopback forbidden for remote Neon verification
        env_loop = _valid_env()
        env_loop[EXPECTED_ALLOWED_HOST_ENV] = '127.0.0.1'
        with self.assertRaises(NeonTestGuardError):
            validate_remote_neon_test_target(dsn=_valid_dsn(host='127.0.0.1'), env=env_loop)

        # Non-Neon host forbidden
        env_other = _valid_env()
        env_other[EXPECTED_ALLOWED_HOST_ENV] = 'db.example.com'
        with self.assertRaises(NeonTestGuardError):
            validate_remote_neon_test_target(dsn=_valid_dsn(host='db.example.com'), env=env_other)

        # Production hostname token forbidden even if allowed host matches
        env_prod = _valid_env()
        env_prod[EXPECTED_ALLOWED_HOST_ENV] = 'ep-prod-main.us-east-2.aws.neon.tech'
        with self.assertRaises(NeonTestGuardError):
            validate_remote_neon_test_target(
                dsn=_valid_dsn(host='ep-prod-main.us-east-2.aws.neon.tech'),
                env=env_prod,
            )

        # Mismatched host against allowed host
        with self.assertRaises(NeonTestGuardError):
            validate_remote_neon_test_target(
                dsn=_valid_dsn(host='ep-other-branch.us-east-2.aws.neon.tech'),
                env=_valid_env(),
            )

        # Blocked host explicitly denied
        with self.assertRaises(NeonTestGuardError):
            validate_remote_neon_test_target(
                dsn=_valid_dsn(host='ep-main-live.us-east-2.aws.neon.tech'),
                env=_valid_env(),
            )

        # Wrong runtime username rejected
        with self.assertRaises(NeonTestGuardError):
            validate_remote_neon_test_target(
                dsn=_valid_dsn(user='neondb_owner'),
                env=_valid_env(),
                expected_username=REQUIRED_RUNTIME_ROLE,
            )

        # Fixture DSN cannot reuse restricted runtime roles or privileged admin roles
        for forbidden_role in (
            'veriq_crawler_rw',
            'veriq_api_history',
            'neondb_owner',
            'NEONDB_OWNER',
            'postgres',
            'neon_superuser',
            'cloud_admin',
        ):
            with self.assertRaises(NeonTestGuardError):
                validate_remote_neon_test_target(
                    dsn=_valid_dsn(user=forbidden_role),
                    dsn_label=FIXTURE_DSN_ENV,
                    env=_valid_env(),
                    expected_username=None,
                    forbidden_usernames=FORBIDDEN_FIXTURE_ROLES,
                )

    def test_verify_server_identity_checks_project_branch_tls_and_role_flags(self) -> None:
        target = validate_remote_neon_test_target(dsn=_valid_dsn(), env=_valid_env())
        good_row = {
            'db_name': 'neondb',
            'db_user': 'veriq_crawler_rw',
            'schema_name': 'public',
            'server_version_num': 160004,
            'neon_project_id': 'proj-test-123',
            'neon_branch_id': 'br-migration-test-456',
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
        ident = verify_server_identity(cur, target, require_non_superuser=True)
        self.assertEqual(ident.neon_branch_id, 'br-migration-test-456')
        self.assertTrue(ident.ssl_active)

        # Fails closed on missing/wrong branch_id, project_id, TLS off, superuser, elevated flags,
        # privileged role membership, or wrong/privileged role
        for bad_patch in (
            {'neon_branch_id': ''},
            {'neon_branch_id': 'br-production-999'},
            {'neon_project_id': 'proj-wrong'},
            {'ssl_active': False},
            {'rolsuper': True},
            {'rolcreatedb': True},
            {'rolcreaterole': True},
            {'rolreplication': True},
            {'rolbypassrls': True},
            {'has_privileged_membership': True},
            {'rolcanlogin': False},
            {'db_user': ''},
            {'db_user': 'neondb_owner'},
            {'db_user': 'postgres'},
            {'db_user': 'neon_superuser'},
            {'db_name': 'otherdb'},
            {'schema_name': 'private'},
        ):
            bad_row = dict(good_row)
            bad_row.update(bad_patch)
            cur.fetchone.return_value = bad_row
            with self.assertRaises(NeonTestGuardError):
                verify_server_identity(cur, target, require_non_superuser=True)

        # Fixture identity verification also rejects privileged roles & forbidden roles
        fixture_target = validate_remote_neon_test_target(
            dsn=_valid_dsn(user='veriq_test_fixture'),
            dsn_label=FIXTURE_DSN_ENV,
            env=_valid_env(),
            expected_username=None,
            forbidden_usernames=FORBIDDEN_FIXTURE_ROLES,
        )
        fixture_good = dict(good_row, db_user='veriq_test_fixture')
        cur.fetchone.return_value = fixture_good
        verify_server_identity(
            cur,
            fixture_target,
            require_non_superuser=True,
            forbidden_usernames=FORBIDDEN_FIXTURE_ROLES,
        )
        for bad_fixture_patch in (
            {'db_user': 'neondb_owner'},
            {'db_user': 'postgres'},
            {'db_user': 'neon_superuser'},
            {'db_user': 'veriq_crawler_rw'},
            {'db_user': 'different_fixture_role'},
            {'rolsuper': True},
            {'rolcreatedb': True},
            {'has_privileged_membership': True},
        ):
            bad_row = dict(fixture_good)
            bad_row.update(bad_fixture_patch)
            cur.fetchone.return_value = bad_row
            with self.assertRaises(NeonTestGuardError):
                verify_server_identity(
                    cur,
                    fixture_target,
                    require_non_superuser=True,
                    forbidden_usernames=FORBIDDEN_FIXTURE_ROLES,
                )

    def test_workflow_file_enforces_required_safety_invariants(self) -> None:
        wf_path = Path('.github/workflows/crawler-neon-test-integration.yml')
        self.assertTrue(wf_path.exists())
        text = wf_path.read_text(encoding='utf-8')
        self.assertIn('workflow_dispatch:', text)
        self.assertNotIn('push:', text)
        self.assertNotIn('pull_request:', text)
        self.assertIn('environment: migration-test', text)
        self.assertIn('contents: read', text)
        self.assertIn('persist-credentials: false', text)
        self.assertIn('timeout-minutes: 15', text)
        self.assertIn('concurrency:', text)
        self.assertIn('VERIQ_CRAWLER_TEST_DSN', text)
        self.assertIn('VERIQ_EXPECTED_NEON_PROJECT_ID', text)
        self.assertIn('VERIQ_EXPECTED_NEON_BRANCH_ID', text)
        self.assertIn('VERIQ_EXPECTED_NEON_ALLOWED_HOST', text)
        self.assertIn('::add-mask::', text)
        self.assertIn('-u DATABASE_URL', text)
        self.assertIn('-u DATABASE_URL_HISTORY', text)
        self.assertIn('-u ADMIN_DIRECT_DATABASE_URL', text)
        self.assertIn('RUN_NEON_MIGRATION_TEST_INTEGRATION', text)


if __name__ == '__main__':
    unittest.main()
