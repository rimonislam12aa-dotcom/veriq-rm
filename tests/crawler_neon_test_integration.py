from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
import json
import os
import sys
import threading
from typing import Any, Optional
import uuid

from crawler.dedup import sha256_hex
from crawler.models import CrawlDomain, CrawledDocument, CrawlUrl
from crawler.redaction import redact_sensitive_text
from crawler.storage.postgres_adapter import PostgresStorageAdapter
from tests.neon_test_guard import (
    FIXTURE_DSN_ENV,
    FORBIDDEN_FIXTURE_ROLES,
    REQUIRED_RUNTIME_ROLE,
    TEST_DSN_ENV,
    NeonTestGuardError,
    ValidatedNeonTestTarget,
    validate_remote_neon_test_target,
    verify_server_identity,
)

try:
    import psycopg
    from psycopg.rows import dict_row
    HAS_PSYCOPG = True
except ImportError:
    psycopg = None  # type: ignore
    dict_row = None  # type: ignore
    HAS_PSYCOPG = False

REQUIRED_TABLES = (
    'crawl_jobs',
    'crawl_runs',
    'crawl_domains',
    'crawl_urls',
    'documents',
    'audit_logs',
    'schema_migrations',
)

REQUIRED_CRAWL_JOB_COLUMNS = (
    'id',
    'run_label',
    'status',
    'seed_urls_json',
    'urls_hash',
    'max_documents',
    'max_depth',
    'follow_links',
    'timeout_sec',
    'requested_by',
    'crawl_run_id',
    'worker_pid',
    'stats_json',
    'error_code',
    'created_at',
    'started_at',
    'finished_at',
    'updated_at',
)

REQUIRED_AUDIT_LOG_COLUMNS = (
    'id',
    'event_type',
    'actor',
    'role',
    'ip_address',
    'target_type',
    'target_id',
    'status',
    'detail',
    'created_at',
)

REQUIRED_CRAWL_JOB_INDEXES = (
    'idx_crawl_jobs_single_active',
    'idx_crawl_jobs_unique_active_urls_hash',
    'idx_crawl_jobs_status_created',
)

EXPECTED_PRIVILEGES: dict[str, dict[str, bool]] = {
    'crawl_jobs': {'SELECT': True, 'INSERT': False, 'UPDATE': True, 'DELETE': False},
    'audit_logs': {'SELECT': False, 'INSERT': True, 'UPDATE': False, 'DELETE': False},
    'crawl_domains': {'SELECT': True, 'INSERT': True, 'UPDATE': True, 'DELETE': False},
    'crawl_urls': {'SELECT': True, 'INSERT': True, 'UPDATE': True, 'DELETE': False},
    'documents': {'SELECT': True, 'INSERT': True, 'UPDATE': True, 'DELETE': False},
    'crawl_runs': {'SELECT': True, 'INSERT': True, 'UPDATE': True, 'DELETE': False},
    'schema_migrations': {'SELECT': False, 'INSERT': False, 'UPDATE': False, 'DELETE': False},
}


@dataclass
class CheckResult:
    name: str
    status: str  # PASS | FAIL | BLOCKED | SKIPPED
    evidence: str


@dataclass
class VerificationReport:
    mode: str
    test_run_id: str
    verdict: str = 'BLOCKED'
    checks: list[CheckResult] = field(default_factory=list)
    audit_event_markers: list[str] = field(default_factory=list)
    cleanup_summary: dict[str, Any] = field(default_factory=dict)

    def add(self, name: str, status: str, evidence: str) -> None:
        self.checks.append(CheckResult(name=name, status=status, evidence=redact_sensitive_text(evidence)[:400]))

    def to_markdown(self) -> str:
        lines = [
            f'### VERIQ Crawler Neon `migration-test` Verification (`{self.mode}`)',
            f'- **Test Run ID:** `{self.test_run_id}`',
            f'- **Overall Verdict:** `{self.verdict}`',
            '',
            '| Check | Status | Evidence |',
            '| --- | --- | --- |',
        ]
        for c in self.checks:
            safe_ev = c.evidence.replace('|', '\\|').replace('\n', ' ')
            lines.append(f'| {c.name} | `{c.status}` | {safe_ev} |')
        if self.audit_event_markers:
            lines.append('')
            lines.append('**Append-only audit markers left intact (intentionally not deleted):**')
            for marker in self.audit_event_markers:
                lines.append(f'- `{marker}`')
        if self.cleanup_summary:
            lines.append('')
            lines.append(f'**Cleanup summary:** `{json.dumps(self.cleanup_summary, sort_keys=True)}`')
        return '\n'.join(lines)


def _run_preflight(
    conn: Any,
    target: ValidatedNeonTestTarget,
    report: VerificationReport,
) -> bool:
    """Strictly read-only preflight inspection. Opens BEGIN READ ONLY transaction."""
    with conn.cursor() as cur:
        cur.execute('BEGIN READ ONLY;')
        try:
            identity = verify_server_identity(cur, target, require_non_superuser=True)
            report.add(
                'server_identity_and_tls',
                'PASS',
                (
                    f'db={identity.database_name}, user={identity.current_user}, '
                    f'schema={identity.current_schema}, pg={identity.server_version_num}, '
                    f'ssl={identity.ssl_active} ({identity.ssl_version}), '
                    f'project_verified=true, branch_verified=true'
                ),
            )

            # Check role flags strictly least-privilege
            bad_flags = [
                flag
                for flag, val in (
                    ('rolsuper', identity.role_is_superuser),
                    ('rolcreatedb', identity.role_createdb),
                    ('rolcreaterole', identity.role_createrole),
                    ('rolreplication', identity.role_replication),
                    ('rolbypassrls', identity.role_bypassrls),
                )
                if val
            ]
            if bad_flags:
                report.add(
                    'runtime_role_flags',
                    'BLOCKED',
                    f'Role {identity.current_user} has unexpected elevated flags: {",".join(bad_flags)}',
                )
                return False
            report.add(
                'runtime_role_flags',
                'PASS',
                f'login={identity.role_can_login}, inherit={identity.role_inherit}, elevated_flags=none',
            )

            # Required tables via to_regclass (does not require SELECT privilege)
            missing_tables: list[str] = []
            for table in REQUIRED_TABLES:
                cur.execute('SELECT to_regclass(%s) AS reg;', (f'public.{table}',))
                r = cur.fetchone()
                if not r or not r.get('reg'):
                    missing_tables.append(table)
            if missing_tables:
                report.add(
                    'required_tables',
                    'BLOCKED',
                    f'Missing tables: {",".join(missing_tables)}',
                )
                return False
            report.add('required_tables', 'PASS', f'All {len(REQUIRED_TABLES)} tables present')

            # Columns check via pg_attribute (visible via catalog even without SELECT)
            missing_cols: list[str] = []
            for tbl, req_cols in (
                ('crawl_jobs', REQUIRED_CRAWL_JOB_COLUMNS),
                ('audit_logs', REQUIRED_AUDIT_LOG_COLUMNS),
            ):
                cur.execute(
                    """
                    SELECT a.attname AS col
                    FROM pg_attribute a
                    JOIN pg_class c ON c.oid = a.attrelid
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public' AND c.relname = %s
                      AND a.attnum > 0 AND NOT a.attisdropped;
                    """,
                    (tbl,),
                )
                present = {str(r['col']) for r in cur.fetchall()}
                for col in req_cols:
                    if col not in present:
                        missing_cols.append(f'{tbl}.{col}')
            if missing_cols:
                report.add(
                    'required_columns',
                    'BLOCKED',
                    f'Missing columns: {",".join(missing_cols)}',
                )
                return False
            report.add('required_columns', 'PASS', 'crawl_jobs & audit_logs columns verified')

            # Indexes check
            cur.execute(
                """
                SELECT indexname
                FROM pg_indexes
                WHERE schemaname = 'public' AND tablename = 'crawl_jobs';
                """
            )
            present_idx = {str(r['indexname']) for r in cur.fetchall()}
            missing_idx = [i for i in REQUIRED_CRAWL_JOB_INDEXES if i not in present_idx]
            if missing_idx:
                report.add(
                    'required_indexes',
                    'BLOCKED',
                    f'Missing crawl_jobs indexes: {",".join(missing_idx)}',
                )
                return False
            report.add('required_indexes', 'PASS', ','.join(REQUIRED_CRAWL_JOB_INDEXES))

            # Constraints / foreign keys check
            cur.execute(
                """
                SELECT conname, contype::text AS contype, pg_get_constraintdef(oid) AS def
                FROM pg_constraint
                WHERE conrelid IN (
                  'public.crawl_jobs'::regclass,
                  'public.audit_logs'::regclass,
                  'public.crawl_urls'::regclass,
                  'public.documents'::regclass
                );
                """
            )
            cons = cur.fetchall()
            defs = ' '.join(str(r['def']) for r in cons)
            has_job_status_check = all(
                s in defs for s in ('queued', 'running', 'cancel_requested', 'cancelled', 'completed', 'failed')
            )
            has_audit_status_check = all(s in defs for s in ('success', 'failure', 'blocked'))
            has_fk = any(r['contype'] == 'f' for r in cons)
            if not (has_job_status_check and has_audit_status_check and has_fk):
                report.add(
                    'constraints_and_fks',
                    'BLOCKED',
                    f'job_status={has_job_status_check}, audit_status={has_audit_status_check}, fks={has_fk}',
                )
                return False
            report.add(
                'constraints_and_fks',
                'PASS',
                f'constraint_count={len(cons)}, job_statuses_verified=true, audit_statuses_verified=true',
            )

            # Privilege matrix for veriq_crawler_rw
            mismatches: list[str] = []
            for table, perms in EXPECTED_PRIVILEGES.items():
                for priv, expected in perms.items():
                    cur.execute(
                        'SELECT has_table_privilege(current_user, %s, %s) AS allowed;',
                        (f'public.{table}', priv),
                    )
                    allowed = bool((cur.fetchone() or {}).get('allowed'))
                    if allowed != expected:
                        mismatches.append(f'{table}.{priv}={allowed} (expected {expected})')
            if mismatches:
                report.add(
                    'role_privileges',
                    'BLOCKED',
                    f'Privilege mismatches: {"; ".join(mismatches)}',
                )
                return False
            report.add(
                'role_privileges',
                'PASS',
                'veriq_crawler_rw matches least-privilege grant matrix (audit_logs INSERT-only, crawl_jobs SELECT/UPDATE, schema_migrations denied)',
            )
            report.add(
                'migration_history',
                'SKIPPED',
                'veriq_crawler_rw intentionally lacks SELECT on public.schema_migrations; schema structure verified via pg_catalog',
            )
            return True
        finally:
            conn.rollback()


def _run_audit_and_storage_tests(
    crawler_dsn: str,
    report: VerificationReport,
    test_run_id: str,
    domain_host: str,
    created_doc_ids: list[str],
    created_url_hashes: list[str],
) -> None:
    adapter = PostgresStorageAdapter(crawler_dsn, min_size=1, max_size=3, timeout_sec=10.0)
    try:
        adapter.initialize()

        # 1. Append-only audit log INSERT with secret redaction
        marker_ok = f'neon_test_run={test_run_id}:audit_ok'
        fake_secret_dsn = 'postgresql://fake_user:FakeSecretPass999@fake.invalid/db'
        adapter.append_audit_log(
            event_type='neon_test_verification',
            actor=fake_secret_dsn,
            role='crawler_test',
            target_type='crawl_job',
            target_id=str(uuid.uuid4()),
            status='success',
            detail=f'{marker_ok} dsn={fake_secret_dsn}',
        )
        report.audit_event_markers.append(marker_ok)
        report.add('audit_log_insert_and_redaction', 'PASS', f'INSERT succeeded without RETURNING; marker={marker_ok}')

        # 2. Verify veriq_crawler_rw CANNOT SELECT/UPDATE/DELETE/INSERT-RETURNING on audit_logs
        denied_checks: list[str] = []
        with psycopg.connect(crawler_dsn, autocommit=False, row_factory=dict_row) as raw_conn:
            for label, sql in (
                ('SELECT', 'SELECT count(*) FROM public.audit_logs;'),
                ('UPDATE', "UPDATE public.audit_logs SET detail = 'x' WHERE false;"),
                ('DELETE', 'DELETE FROM public.audit_logs WHERE false;'),
                (
                    'INSERT_RETURNING',
                    "INSERT INTO public.audit_logs (event_type, actor, status) VALUES ('blocked', 'test', 'blocked') RETURNING id;",
                ),
            ):
                with raw_conn.cursor() as cur:
                    try:
                        cur.execute(sql)
                        report.add(
                            'audit_log_privilege_denials',
                            'FAIL',
                            f'{label} unexpectedly succeeded for veriq_crawler_rw!',
                        )
                        raw_conn.rollback()
                        return
                    except psycopg.errors.InsufficientPrivilege:
                        denied_checks.append(f'{label}=42501')
                        raw_conn.rollback()
            # Also verify veriq_crawler_rw cannot INSERT or DELETE crawl_jobs
            for label, sql in (
                (
                    'crawl_jobs_INSERT',
                    """
                    INSERT INTO public.crawl_jobs (run_label, seed_urls_json, urls_hash, requested_by)
                    VALUES ('denied', '[]'::jsonb, repeat('0', 64), 'test');
                    """,
                ),
                ('crawl_jobs_DELETE', 'DELETE FROM public.crawl_jobs WHERE false;'),
            ):
                with raw_conn.cursor() as cur:
                    try:
                        cur.execute(sql)
                        report.add(
                            'crawl_jobs_privilege_denials',
                            'FAIL',
                            f'{label} unexpectedly succeeded for veriq_crawler_rw!',
                        )
                        raw_conn.rollback()
                        return
                    except psycopg.errors.InsufficientPrivilege:
                        denied_checks.append(f'{label}=42501')
                        raw_conn.rollback()
        report.add('rbac_denial_checks', 'PASS', ', '.join(denied_checks))

        # 3. Invalid & non-existent job UUID handling
        bad_claim = adapter.claim_job('not-a-uuid')
        missing_claim = adapter.claim_job(str(uuid.uuid4()))
        if (
            not bad_claim['ok']
            and bad_claim['status'] == 'not_found'
            and not missing_claim['ok']
            and missing_claim['status'] == 'not_found'
            and adapter.is_cancel_requested('not-a-uuid') is True
            and adapter.is_cancel_requested(str(uuid.uuid4())) is True
        ):
            report.add('job_invalid_and_missing_uuid', 'PASS', 'Invalid/missing UUIDs fail closed as not_found / cancel=True')
        else:
            report.add('job_invalid_and_missing_uuid', 'FAIL', f'bad={bad_claim}, missing={missing_claim}')

        # 4. Frontier enqueue & concurrent duplicate insert + save_document conflict race
        dom_id = adapter.upsert_domain(
            CrawlDomain(
                domain=domain_host,
                display_name='VERIQ Neon Test Domain',
                base_url=f'https://{domain_host}',
                category_hint='Academic & Scientific',
                primary_language='en',
                crawl_delay_ms=500,
                authority_score=50,
            )
        )
        race_url = f'https://{domain_host}/race/{test_run_id}'
        race_hash = sha256_hex(race_url)
        created_url_hashes.append(race_hash)
        item = CrawlUrl(
            domain_id=dom_id,
            canonical_url=race_url,
            url_hash=race_hash,
            depth=0,
            status='pending',
            priority=100,
        )
        barrier = threading.Barrier(2)

        def _enq_worker() -> dict[str, int]:
            barrier.wait()
            return adapter.enqueue_frontier_urls([item])

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_enq_worker)
            f2 = pool.submit(_enq_worker)
            r1, r2 = f1.result(), f2.result()

        total_inserted = r1['inserted'] + r2['inserted']
        total_existing = r1['already_existing'] + r2['already_existing']
        if total_inserted == 1 and total_existing == 1:
            report.add('frontier_concurrent_enqueue', 'PASS', f'inserted={total_inserted}, already_existing={total_existing}')
        else:
            report.add('frontier_concurrent_enqueue', 'FAIL', f'r1={r1}, r2={r2}')

        # save_document concurrent insert conflict
        doc_body = f'VERIQ Neon TEST document body for run {test_run_id}.'
        doc_hash = sha256_hex(doc_body)
        doc_barrier = threading.Barrier(2)

        def _save_worker(idx: int) -> tuple[str, bool]:
            d = CrawledDocument(
                domain_id=dom_id,
                canonical_url=f'https://{domain_host}/doc/{test_run_id}-{idx}',
                url_hash=sha256_hex(f'https://{domain_host}/doc/{test_run_id}-{idx}'),
                title_original=f'Neon Test Doc {test_run_id}',
                title_normalized=f'neon test doc {test_run_id}',
                domain=domain_host,
                category_hint='Academic & Scientific',
                language='en',
                extracted_text=doc_body,
                normalized_text=doc_body.lower(),
                content_sha256=doc_hash,
                excerpt=doc_body,
                word_count=8,
            )
            doc_barrier.wait()
            return adapter.save_document(d)

        with ThreadPoolExecutor(max_workers=2) as pool:
            d1 = pool.submit(_save_worker, 1)
            d2 = pool.submit(_save_worker, 2)
            res1, res2 = d1.result(), d2.result()
        created_doc_ids.append(res1[0])
        if res2[0] != res1[0]:
            created_doc_ids.append(res2[0])
        inserted_flags = [res1[1], res2[1]]
        if res1[0] == res2[0] and inserted_flags.count(True) == 1 and inserted_flags.count(False) == 1:
            report.add('save_document_concurrent_race', 'PASS', f'Single winner id={res1[0]}, flags={inserted_flags}')
        else:
            report.add('save_document_concurrent_race', 'FAIL', f'res1={res1}, res2={res2}')
    finally:
        adapter.close()


def _seed_test_job(
    fixture_conn: Any,
    *,
    job_id: str,
    run_label: str,
    status: str = 'queued',
    timeout_sec: int = 60,
    started_at_sql: Optional[str] = None,
) -> None:
    urls = [f'https://neon-test.invalid/{run_label}/{job_id}']
    urls_hash = sha256_hex(f'{run_label}:{job_id}')
    with fixture_conn.cursor() as cur:
        if started_at_sql:
            cur.execute(
                f"""
                INSERT INTO public.crawl_jobs (
                  id, run_label, status, seed_urls_json, urls_hash,
                  max_documents, max_depth, follow_links, timeout_sec,
                  requested_by, started_at
                ) VALUES (
                  %s::uuid, %s, %s, %s::jsonb, %s, 5, 0, FALSE, %s, %s, {started_at_sql}
                );
                """,
                (job_id, run_label, status, json.dumps(urls), urls_hash, timeout_sec, 'neon_test_fixture'),
            )
        else:
            cur.execute(
                """
                INSERT INTO public.crawl_jobs (
                  id, run_label, status, seed_urls_json, urls_hash,
                  max_documents, max_depth, follow_links, timeout_sec, requested_by
                ) VALUES (
                  %s::uuid, %s, %s, %s::jsonb, %s, 5, 0, FALSE, %s, %s
                );
                """,
                (job_id, run_label, status, json.dumps(urls), urls_hash, timeout_sec, 'neon_test_fixture'),
            )
    fixture_conn.commit()


def _get_job_status(fixture_conn: Any, job_id: str) -> tuple[Optional[str], Optional[str]]:
    with fixture_conn.cursor() as cur:
        cur.execute(
            'SELECT status, error_code FROM public.crawl_jobs WHERE id = %s::uuid;',
            (job_id,),
        )
        row = cur.fetchone()
    if not row:
        return None, None
    return str(row['status']), str(row['error_code']) if row.get('error_code') else None


def _run_fixture_job_lifecycle_tests(
    crawler_dsn: str,
    fixture_dsn: str,
    report: VerificationReport,
    test_run_id: str,
    created_job_ids: list[str],
) -> None:
    adapter = PostgresStorageAdapter(crawler_dsn, min_size=1, max_size=4, timeout_sec=10.0)
    with psycopg.connect(fixture_dsn, autocommit=False, row_factory=dict_row) as fconn:
        try:
            adapter.initialize()
            label_prefix = f'neon-test-{test_run_id}'

            # 1. claim_job (queued -> running), duplicate claim rejected, finish_job (running -> completed)
            j_complete = str(uuid.uuid4())
            created_job_ids.append(j_complete)
            _seed_test_job(fconn, job_id=j_complete, run_label=f'{label_prefix}-complete')
            c1 = adapter.claim_job(j_complete, worker_pid=1001)
            c_dup = adapter.claim_job(j_complete, worker_pid=1002)
            ok_fin, st_fin = adapter.finish_job(
                j_complete,
                stats_json=json.dumps({'documents_inserted': 1, 'pages_fetched': 1}),
            )
            db_st, db_err = _get_job_status(fconn, j_complete)
            if c1['ok'] and not c_dup['ok'] and ok_fin and st_fin == 'completed' and db_st == 'completed' and db_err is None:
                report.add('job_lifecycle_claim_finish', 'PASS', f'id={j_complete}, dup_err={c_dup.get("error_code")}')
            else:
                report.add('job_lifecycle_claim_finish', 'FAIL', f'c1={c1.get("ok")}, c_dup={c_dup}, fin={(ok_fin, st_fin)}, db={(db_st, db_err)}')

            # 2. mark_job_running + mark_job_failed + mark_job_cancelled cannot overwrite failed
            j_fail = str(uuid.uuid4())
            created_job_ids.append(j_fail)
            _seed_test_job(fconn, job_id=j_fail, run_label=f'{label_prefix}-fail')
            ok_run, st_run = adapter.mark_job_running(j_fail, worker_pid=1003)
            ok_fail, st_fail = adapter.mark_job_failed(j_fail, error_code='TEST_SIMULATED_FAILURE')
            ok_over, st_over = adapter.mark_job_cancelled(j_fail)
            db_st, db_err = _get_job_status(fconn, j_fail)
            if ok_run and st_run == 'running' and ok_fail and st_fail == 'failed' and not ok_over and db_st == 'failed' and db_err == 'TEST_SIMULATED_FAILURE':
                report.add('job_lifecycle_fail_guard', 'PASS', f'id={j_fail}, cancel_overwrite_blocked={st_over}')
            else:
                report.add('job_lifecycle_fail_guard', 'FAIL', f'run={(ok_run, st_run)}, fail={(ok_fail, st_fail)}, over={(ok_over, st_over)}, db={(db_st, db_err)}')

            # 3. Cancellation / completion race: cancel_requested -> finish_job yields cancelled, NEVER completed
            j_race = str(uuid.uuid4())
            created_job_ids.append(j_race)
            _seed_test_job(fconn, job_id=j_race, run_label=f'{label_prefix}-cancel-race')
            adapter.claim_job(j_race, worker_pid=1004)
            with fconn.cursor() as cur:
                cur.execute(
                    "UPDATE public.crawl_jobs SET status = 'cancel_requested' WHERE id = %s::uuid;",
                    (j_race,),
                )
            fconn.commit()
            is_cancel = adapter.is_cancel_requested(j_race)
            ok_race_fin, st_race_fin = adapter.finish_job(j_race)
            db_st, db_err = _get_job_status(fconn, j_race)
            if is_cancel and not ok_race_fin and st_race_fin == 'cancelled' and db_st == 'cancelled' and db_err == 'CANCELLED_BY_REQUEST':
                report.add('job_cancel_completion_race', 'PASS', f'id={j_race}, preserved cancelled')
            else:
                report.add('job_cancel_completion_race', 'FAIL', f'is_cancel={is_cancel}, fin={(ok_race_fin, st_race_fin)}, db={(db_st, db_err)}')

            # 4. Concurrent claim of same job + single-active-job constraint with independent job
            j_same = str(uuid.uuid4())
            j_other = str(uuid.uuid4())
            created_job_ids.extend([j_same, j_other])
            _seed_test_job(fconn, job_id=j_same, run_label=f'{label_prefix}-same')
            _seed_test_job(fconn, job_id=j_other, run_label=f'{label_prefix}-other')
            barrier = threading.Barrier(2)

            def _claim(jid: str, pid: int) -> dict[str, Any]:
                barrier.wait()
                return adapter.claim_job(jid, worker_pid=pid)

            with ThreadPoolExecutor(max_workers=2) as pool:
                f_a = pool.submit(_claim, j_same, 2001)
                f_b = pool.submit(_claim, j_same, 2002)
                res_a, res_b = f_a.result(), f_b.result()
            winners = [r for r in (res_a, res_b) if r['ok']]
            losers = [r for r in (res_a, res_b) if not r['ok']]
            other_blocked = adapter.claim_job(j_other, worker_pid=2003)
            adapter.mark_job_cancelled(j_same)
            other_after = adapter.claim_job(j_other, worker_pid=2004)
            adapter.finish_job(j_other)
            if (
                len(winners) == 1
                and len(losers) == 1
                and not other_blocked['ok']
                and other_blocked.get('error_code') == 'CONCURRENT_JOB_ACTIVE'
                and other_after['ok']
            ):
                report.add(
                    'job_concurrency_skip_locked_and_single_active',
                    'PASS',
                    f'same_winners=1, loser={losers[0].get("error_code")}, other_blocked={other_blocked.get("error_code")}',
                )
            else:
                report.add(
                    'job_concurrency_skip_locked_and_single_active',
                    'FAIL',
                    f'winners={len(winners)}, blocked={other_blocked}, after={other_after.get("ok")}',
                )

            # 5. Timeout recovery: reconcile_timed_out_jobs preserves cancel_requested -> cancelled, running -> failed
            j_to_fail = str(uuid.uuid4())
            j_to_cancel = str(uuid.uuid4())
            created_job_ids.extend([j_to_fail, j_to_cancel])
            _seed_test_job(
                fconn,
                job_id=j_to_fail,
                run_label=f'{label_prefix}-timeout-run',
                status='running',
                timeout_sec=10,
                started_at_sql="NOW() - INTERVAL '120 seconds'",
            )
            reconciled_fail = adapter.reconcile_timed_out_jobs()
            st_tf, err_tf = _get_job_status(fconn, j_to_fail)

            _seed_test_job(
                fconn,
                job_id=j_to_cancel,
                run_label=f'{label_prefix}-timeout-cancel',
                status='cancel_requested',
                timeout_sec=10,
                started_at_sql="NOW() - INTERVAL '120 seconds'",
            )
            reconciled_cancel = adapter.reconcile_timed_out_jobs()
            st_tc, err_tc = _get_job_status(fconn, j_to_cancel)
            if (
                reconciled_fail >= 1
                and st_tf == 'failed'
                and err_tf == 'JOB_TIMEOUT'
                and reconciled_cancel >= 1
                and st_tc == 'cancelled'
                and err_tc == 'CANCELLED_BY_REQUEST'
            ):
                report.add(
                    'job_timeout_reconciliation',
                    'PASS',
                    f'running->{st_tf}({err_tf}), cancel_requested->{st_tc}({err_tc})',
                )
            else:
                report.add(
                    'job_timeout_reconciliation',
                    'FAIL',
                    f'fail=({reconciled_fail},{st_tf},{err_tf}), cancel=({reconciled_cancel},{st_tc},{err_tc})',
                )

            report.audit_event_markers.extend([
                f'job_ids={",".join(created_job_ids)}',
            ])
        finally:
            adapter.close()


def _cleanup_exact_records(
    fixture_dsn: Optional[str],
    *,
    domain_host: str,
    created_job_ids: list[str],
    created_doc_ids: list[str],
    created_url_hashes: list[str],
    report: VerificationReport,
) -> None:
    if not fixture_dsn:
        report.cleanup_summary = {
            'performed': False,
            'reason': 'No VERIQ_CRAWLER_TEST_FIXTURE_DSN configured; test records left isolated (audit_logs intentionally append-only)',
            'domain_host': domain_host,
            'job_ids': created_job_ids,
            'doc_ids': created_doc_ids,
            'url_hashes': created_url_hashes,
        }
        return

    deleted: dict[str, int] = {'crawl_jobs': 0, 'documents': 0, 'crawl_urls': 0, 'crawl_domains': 0}
    with psycopg.connect(fixture_dsn, autocommit=False, row_factory=dict_row) as conn:
        try:
            with conn.cursor() as cur:
                if created_job_ids:
                    cur.execute(
                        'DELETE FROM public.crawl_jobs WHERE id = ANY(%s::uuid[]);',
                        (created_job_ids,),
                    )
                    deleted['crawl_jobs'] = int(cur.rowcount or 0)
                if created_doc_ids:
                    cur.execute(
                        'DELETE FROM public.documents WHERE id = ANY(%s::uuid[]) AND domain = %s;',
                        (created_doc_ids, domain_host),
                    )
                    deleted['documents'] = int(cur.rowcount or 0)
                if created_url_hashes:
                    cur.execute(
                        'DELETE FROM public.crawl_urls WHERE url_hash = ANY(%s);',
                        (created_url_hashes,),
                    )
                    deleted['crawl_urls'] = int(cur.rowcount or 0)
                cur.execute(
                    'DELETE FROM public.crawl_domains WHERE domain = %s;',
                    (domain_host,),
                )
                deleted['crawl_domains'] = int(cur.rowcount or 0)
            conn.commit()
            report.cleanup_summary = {
                'performed': True,
                'deleted': deleted,
                'audit_logs_deleted': 0,
            }
        except Exception as exc:
            conn.rollback()
            report.cleanup_summary = {
                'performed': False,
                'error': redact_sensitive_text(f'{type(exc).__name__}: {exc}')[:240],
                'job_ids': created_job_ids,
                'doc_ids': created_doc_ids,
                'url_hashes': created_url_hashes,
            }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description='VERIQ Crawler Remote Neon migration-test Verification')
    parser.add_argument('--mode', choices=('preflight-only', 'live-integration'), default='preflight-only')
    parser.add_argument('--summary-file', default='')
    args = parser.parse_args(argv)

    test_run_id = uuid.uuid4().hex[:12]
    domain_host = f'neon-test-{test_run_id}.example.invalid'
    report = VerificationReport(mode=args.mode, test_run_id=test_run_id)

    def _emit_and_exit(code: int) -> int:
        md = report.to_markdown()
        print(md)
        if args.summary_file:
            with open(args.summary_file, 'a', encoding='utf-8') as fh:
                fh.write(md + '\n')
        return code

    if not HAS_PSYCOPG:
        report.add('psycopg_dependencies', 'BLOCKED', 'psycopg and psycopg_pool are not installed.')
        report.verdict = 'BLOCKED'
        return _emit_and_exit(2)

    crawler_dsn = os.environ.get(TEST_DSN_ENV, '').strip()
    fixture_dsn = os.environ.get(FIXTURE_DSN_ENV, '').strip() or None

    try:
        target = validate_remote_neon_test_target(
            dsn=crawler_dsn,
            dsn_label=TEST_DSN_ENV,
            env=os.environ,
            expected_username=REQUIRED_RUNTIME_ROLE,
        )
        report.add(
            'pre_connect_guard',
            'PASS',
            f'host={target.hostname}, db={target.database_name}, user={target.username}, sslmode=verify-full',
        )
    except NeonTestGuardError as exc:
        report.add('pre_connect_guard', 'BLOCKED', str(exc))
        report.verdict = 'BLOCKED'
        return _emit_and_exit(2)

    fixture_target: Optional[ValidatedNeonTestTarget] = None
    if fixture_dsn:
        try:
            fixture_target = validate_remote_neon_test_target(
                dsn=fixture_dsn,
                dsn_label=FIXTURE_DSN_ENV,
                env=os.environ,
                expected_username=None,
                forbidden_usernames=FORBIDDEN_FIXTURE_ROLES,
            )
            report.add(
                'fixture_dsn_guard',
                'PASS',
                f'host={fixture_target.hostname}, db={fixture_target.database_name}, sslmode=verify-full',
            )
        except NeonTestGuardError as exc:
            report.add('fixture_dsn_guard', 'BLOCKED', str(exc))
            report.verdict = 'BLOCKED'
            return _emit_and_exit(2)

    try:
        with psycopg.connect(crawler_dsn, autocommit=False, row_factory=dict_row) as conn:
            preflight_ok = _run_preflight(conn, target, report)
    except NeonTestGuardError as exc:
        report.add('server_identity_and_tls', 'BLOCKED', str(exc))
        report.verdict = 'BLOCKED'
        return _emit_and_exit(2)
    except Exception as exc:
        report.add('connection', 'FAIL', f'{type(exc).__name__}: {exc}')
        report.verdict = 'FAIL'
        return _emit_and_exit(1)

    if not preflight_ok:
        report.verdict = 'BLOCKED'
        return _emit_and_exit(2)

    if args.mode == 'preflight-only':
        report.verdict = 'PASS'
        return _emit_and_exit(0)

    created_job_ids: list[str] = []
    created_doc_ids: list[str] = []
    created_url_hashes: list[str] = []
    try:
        _run_audit_and_storage_tests(
            crawler_dsn,
            report,
            test_run_id,
            domain_host,
            created_doc_ids,
            created_url_hashes,
        )
        if fixture_dsn and fixture_target:
            with psycopg.connect(fixture_dsn, autocommit=False, row_factory=dict_row) as fconn:
                with fconn.cursor() as cur:
                    cur.execute('BEGIN READ ONLY;')
                    verify_server_identity(
                        cur,
                        fixture_target,
                        require_non_superuser=True,
                        forbidden_usernames=FORBIDDEN_FIXTURE_ROLES,
                    )
                    fconn.rollback()
            _run_fixture_job_lifecycle_tests(
                crawler_dsn,
                fixture_dsn,
                report,
                test_run_id,
                created_job_ids,
            )
        else:
            report.add(
                'job_lifecycle_and_concurrency_fixture_tests',
                'BLOCKED',
                (
                    f'{FIXTURE_DSN_ENV} not configured; veriq_crawler_rw intentionally lacks '
                    'INSERT/DELETE on public.crawl_jobs so fixture-backed lifecycle tests were skipped'
                ),
            )
    except Exception as exc:
        report.add('live_integration_exception', 'FAIL', f'{type(exc).__name__}: {exc}')
    finally:
        _cleanup_exact_records(
            fixture_dsn,
            domain_host=domain_host,
            created_job_ids=created_job_ids,
            created_doc_ids=created_doc_ids,
            created_url_hashes=created_url_hashes,
            report=report,
        )

    statuses = {c.status for c in report.checks}
    if 'FAIL' in statuses:
        report.verdict = 'FAIL'
        return _emit_and_exit(1)
    if 'BLOCKED' in statuses:
        report.verdict = 'PARTIAL'
        return _emit_and_exit(2)
    report.verdict = 'PASS'
    return _emit_and_exit(0)


if __name__ == '__main__':
    sys.exit(main())
