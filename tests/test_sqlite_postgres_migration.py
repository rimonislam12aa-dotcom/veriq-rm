from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import unittest
import uuid

from crawler.models import CrawlDomain, CrawledDocument, CrawlUrl
from crawler.storage.sqlite_adapter import SqliteTemporaryStorageAdapter
from scripts.sqlite_to_postgres_migration import (
    ALLOW_TRANSFER_TOKEN,
    CLI_CONFIRM_TOKEN,
    ENV_ALLOW_TRANSFER,
    ENV_BACKUP_VERIFIED_REF,
    ENV_BLOCKED_HOSTS,
    ENV_EXPECTED_HOST,
    ENV_EXPECTED_NEON_BRANCH_ID,
    ENV_EXPECTED_NEON_PROJECT_ID,
    ENV_EXPECTED_PG_DB,
    ENV_TARGET_LABEL,
    MIGRATION_ORDER,
    REQUIRED_PG_TABLES,
    TABLE_SPECS,
    RowConversionError,
    build_rollback_plan,
    build_transfer_plan,
    convert_bool,
    convert_char64_hex,
    convert_date,
    convert_json,
    convert_timestamptz,
    convert_uuid,
    execute_transfer,
    inspect_sqlite_schema,
    main as migration_main,
    open_sqlite_readonly,
    parse_target_dsn_info,
    redact_secrets,
    validate_live_safety_gates,
    verify_source_vs_target,
)
from scripts.verify_sqlite_postgres_parity import run_parity_checks


class FakePgCursor:
    """In-memory mock PostgreSQL cursor supporting exact SQL patterns used by migration & parity scripts."""

    def __init__(self, db: 'FakePgDatabase') -> None:
        self._db = db
        self._rows: list[tuple] = []

    def __enter__(self) -> 'FakePgCursor':
        return self

    def __exit__(self, *args) -> None:
        return None

    def fetchone(self):
        return self._rows.pop(0) if self._rows else None

    def fetchall(self):
        rows = list(self._rows)
        self._rows.clear()
        return rows

    def execute(self, sql: str, params=None) -> None:
        params = tuple(params or ())
        q = ' '.join(sql.strip().split())
        self._rows = []

        if q.startswith('SELECT current_database()'):
            self._rows = [('veriq_test', 'public', 'migrator', 'proj-test-1', 'br-test-1', '18.7')]
            return

        if 'FROM information_schema.columns' in q:
            rows = []
            for t in REQUIRED_PG_TABLES:
                if t == 'schema_migrations':
                    for c in ('version', 'filename', 'description', 'applied_at', 'applied_by'):
                        rows.append((t, c, 'text', 'text', 'NO', 'NEVER'))
                    continue
                spec = TABLE_SPECS[t]
                for c in spec.columns:
                    rows.append((t, c.name, c.pg_type, c.pg_type, 'YES' if c.nullable else 'NO', 'NEVER'))
                for g in spec.pg_generated_omitted:
                    rows.append((t, g, 'tsvector', 'tsvector', 'YES', 'ALWAYS'))
            self._rows = rows
            return

        if "tc.constraint_type = 'PRIMARY KEY'" in q:
            self._rows = [(t, TABLE_SPECS[t].pk) for t in MIGRATION_ORDER]
            return

        if "tc.constraint_type = 'FOREIGN KEY'" in q:
            self._rows = [
                (t, c, rt, rc)
                for t in MIGRATION_ORDER
                for (c, rt, rc) in TABLE_SPECS[t].foreign_keys
            ]
            return

        if "tc.constraint_type = 'UNIQUE'" in q:
            self._rows = [
                (t, c)
                for t in MIGRATION_ORDER
                for c in TABLE_SPECS[t].unique_cols
            ]
            return

        if 'FROM pg_indexes' in q:
            idxs = [
                'idx_crawl_urls_status_next', 'idx_crawl_urls_domain_status',
                'idx_crawl_urls_frontier_eligible', 'idx_crawl_urls_processing_lease',
                'idx_crawl_urls_job_id', 'idx_documents_search_en',
                'idx_documents_search_simple', 'idx_documents_title_norm_trgm',
                'idx_documents_domain_id', 'idx_documents_language',
                'idx_documents_publication_date', 'idx_documents_simhash64',
                'idx_documents_doi', 'idx_documents_indexable',
                'idx_crawl_runs_started_at', 'idx_crawl_jobs_status_created',
                'idx_crawl_jobs_urls_hash', 'idx_crawl_jobs_single_active',
                'idx_crawl_jobs_unique_active_urls_hash', 'idx_revoked_tokens_expires',
                'idx_audit_logs_created_at', 'idx_crawler_workers_heartbeat',
            ]
            self._rows = [('public', i) for i in idxs]
            return

        if q.startswith('SELECT version FROM public.schema_migrations'):
            self._rows = [(v,) for v in ('001', '002', '003', '004', '005')]
            return

        m_seq = re.match(r'^SELECT setval\(', q)
        if m_seq:
            seq_name = params[0]
            self._db.sequences[seq_name] = max(self._db.sequences.get(seq_name, 0), 1)
            self._rows = [(self._db.sequences[seq_name],)]
            return

        # INSERT INTO public."<table>" (...) VALUES (...);
        m_ins = re.match(r'^INSERT INTO public\."(\w+)" \((.+?)\) VALUES', q)
        if m_ins:
            tbl = m_ins.group(1)
            cols = [c.strip().strip('"') for c in m_ins.group(2).split(',')]
            row_dict = {}
            spec = TABLE_SPECS[tbl]
            col_types = {c.name: c.pg_type for c in spec.columns}
            for col, val in zip(cols, params):
                if val is not None and col_types.get(col, '').startswith('jsonb') and isinstance(val, str):
                    row_dict[col] = json.loads(val)
                else:
                    row_dict[col] = val
            self._db.stage_insert(tbl, row_dict)
            return

        # Single active crawl_jobs check
        if "FROM public.crawl_jobs WHERE status IN ('running', 'cancel_requested') LIMIT 1" in q:
            for r in self._db.tables['crawl_jobs']:
                if r['status'] in ('running', 'cancel_requested'):
                    self._rows = [(r['id'],)]
                    return
            return

        if 'FROM public.crawl_jobs WHERE urls_hash = %s' in q:
            for r in self._db.tables['crawl_jobs']:
                if r['urls_hash'] == params[0] and r['status'] in ('queued', 'running', 'cancel_requested'):
                    self._rows = [(r['id'],)]
                    return
            return

        # FK orphan check
        m_fk = re.match(
            r'^SELECT COUNT\(\*\) FROM public\."(\w+)" child LEFT JOIN public\."(\w+)" parent ON parent\."(\w+)" = child\."(\w+)"',
            q,
        )
        if m_fk:
            child_tbl, parent_tbl, parent_col, child_col = m_fk.groups()
            parent_vals = {r[parent_col] for r in self._db.tables[parent_tbl]}
            orphans = sum(
                1 for r in self._db.tables[child_tbl]
                if r.get(child_col) is not None and r.get(child_col) not in parent_vals
            )
            self._rows = [(orphans,)]
            return

        # Duplicate unique check
        m_dup = re.match(
            r'^SELECT COUNT\(\*\) FROM \(SELECT "(\w+)" FROM public\."(\w+)" WHERE "\w+" IS NOT NULL GROUP BY "\w+" HAVING COUNT\(\*\) > 1\)',
            q,
        )
        if m_dup:
            col, tbl = m_dup.groups()
            seen: dict = {}
            for r in self._db.tables[tbl]:
                v = r.get(col)
                if v is not None:
                    seen[v] = seen.get(v, 0) + 1
            self._rows = [(sum(1 for c in seen.values() if c > 1),)]
            return

        # COUNT(*) with optional IS NULL
        m_cnt_null = re.match(r'^SELECT COUNT\(\*\) FROM public\."(\w+)" WHERE "(\w+)" IS NULL;$', q)
        if m_cnt_null:
            tbl, col = m_cnt_null.groups()
            self._rows = [(sum(1 for r in self._db.tables[tbl] if r.get(col) is None),)]
            return

        m_cnt = re.match(r'^SELECT COUNT\(\*\) FROM public\."(\w+)";$', q)
        if m_cnt:
            tbl = m_cnt.group(1)
            self._rows = [(len(self._db.tables[tbl]),)]
            return

        # SELECT <cols> FROM public."<table>" WHERE "<col>" = %s;
        m_sel_where = re.match(r'^SELECT (.+?) FROM public\."(\w+)" WHERE "(\w+)" = %s;$', q)
        if m_sel_where:
            cols_raw, tbl, wcol = m_sel_where.groups()
            cols = [c.strip().strip('"') for c in cols_raw.split(',')]
            matches = [r for r in self._db.tables[tbl] if r.get(wcol) == params[0]]
            self._rows = [tuple(r.get(c) for c in cols) for r in matches]
            return

        # SELECT <cols> FROM public."<table>" ORDER BY "<pk>" ASC;
        m_sel_all = re.match(r'^SELECT (.+?) FROM public\."(\w+)" ORDER BY "(\w+)" ASC;$', q)
        if m_sel_all:
            cols_raw, tbl, order_col = m_sel_all.groups()
            cols = [c.strip().strip('"') for c in cols_raw.split(',')]
            ordered = sorted(self._db.tables[tbl], key=lambda r: str(r.get(order_col)))
            self._rows = [tuple(r.get(c) for c in cols) for r in ordered]
            return

        raise AssertionError(f'FakePgCursor received unhandled SQL: {q}')


class FakePgDatabase:
    def __init__(self) -> None:
        self.tables: dict[str, list[dict]] = {t: [] for t in MIGRATION_ORDER}
        self._snapshot: dict[str, list[dict]] | None = None
        self.sequences: dict[str, int] = {}

    def _ensure_snapshot(self) -> None:
        if self._snapshot is None:
            self._snapshot = {t: [dict(r) for r in rows] for t, rows in self.tables.items()}

    def stage_insert(self, tbl: str, row: dict) -> None:
        self._ensure_snapshot()
        self.tables[tbl].append(row)

    def cursor(self) -> FakePgCursor:
        return FakePgCursor(self)

    def commit(self) -> None:
        self._snapshot = None

    def rollback(self) -> None:
        if self._snapshot is not None:
            self.tables = self._snapshot
            self._snapshot = None

    def close(self) -> None:
        return None


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _hex64(label: str) -> str:
    return hashlib.sha256(label.encode('utf-8')).hexdigest()


class SqliteToPostgresMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.sqlite_path = Path(self.tmpdir.name) / 'source.sqlite3'
        self.checkpoint_path = Path(self.tmpdir.name) / 'checkpoint.json'

        adapter = SqliteTemporaryStorageAdapter(db_path=str(self.sqlite_path))
        adapter.initialize()
        dom_id = adapter.upsert_domain(
            CrawlDomain(
                domain='example.org',
                display_name='Example Org',
                base_url='https://example.org',
                category_hint='Academic & Scientific',
                primary_language='en',
                is_enabled=True,
                crawl_delay_ms=2000,
                max_pages_per_run=50,
                robots_allowed=True,
                authority_score=80,
                notes='Seeded test domain',
            )
        )
        url1_id = adapter.record_url_state(
            CrawlUrl(
                domain_id=dom_id,
                canonical_url='https://example.org/doc-1',
                url_hash=_hex64('https://example.org/doc-1'),
                depth=0,
                status='fetched',
                http_status=200,
            )
        )
        adapter.record_url_state(
            CrawlUrl(
                domain_id=dom_id,
                canonical_url='https://example.org/doc-2',
                url_hash=_hex64('https://example.org/doc-2'),
                depth=1,
                status='pending',
            )
        )
        self.doc_id = str(uuid.uuid4())
        adapter.save_document(
            CrawledDocument(
                id=self.doc_id,
                domain_id=dom_id,
                crawl_url_id=url1_id,
                canonical_url='https://example.org/doc-1',
                url_hash=_hex64('https://example.org/doc-1'),
                fetched_url='https://example.org/doc-1',
                title_original='Sample Climate Report',
                title_normalized='sample climate report',
                publisher='Example Press',
                authors=['Dr. A. Rahman'],
                metadata_provenance={'title_source': 'html_title'},
                domain='example.org',
                category_hint='Academic & Scientific',
                language='en',
                publication_date='2025-01-15',
                publication_date_raw='2025-01-15',
                publication_date_source='meta_tag',
                excerpt='Short verified excerpt.',
                extracted_text='Full extracted climate report text for verification.',
                normalized_text='full extracted climate report text for verification',
                content_depth='full_text',
                content_format='html_article',
                word_count=7,
                content_sha256=_hex64('doc-1-content'),
                simhash64=1234567890,
                authority_tier=85,
                is_indexable=True,
            )
        )
        run_id = adapter.start_crawl_run('test-run', 50)
        self.job_id = str(uuid.uuid4())
        self.audit_id = str(uuid.uuid4())
        adapter._conn.execute(
            """
            INSERT INTO crawl_jobs (
              id, run_label, status, seed_urls_json, urls_hash, max_documents,
              max_depth, follow_links, timeout_sec, requested_by, crawl_run_id, stats_json
            ) VALUES (?, 'job-1', 'completed', ?, ?, 10, 0, 1, 120, 'admin', ?, ?);
            """,
            (
                self.job_id,
                json.dumps(['https://example.org/doc-1']),
                _hex64('job-1-urls'),
                run_id,
                json.dumps({'pages_fetched': 1}),
            ),
        )
        adapter._conn.execute(
            "INSERT INTO revoked_tokens (jti, expires_at) VALUES (?, '2030-01-01T00:00:00+00:00');",
            ('jti-abc-123',),
        )
        adapter._conn.execute(
            """
            INSERT INTO audit_logs (id, event_type, actor, role, status, detail)
            VALUES (?, 'job_completed', 'admin', 'crawler_admin', 'success', 'ok');
            """,
            (self.audit_id,),
        )
        adapter._conn.commit()
        adapter.upsert_worker_heartbeat(
            'worker-test-1',
            pid=12345,
            status='idle',
            active_tasks=0,
            max_concurrency=2,
        )
        adapter.close()
        self.source_hash_before = _sha256_file(self.sqlite_path)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_type_conversions_and_validation(self) -> None:
        self.assertTrue(convert_bool(1, 'flag'))
        self.assertFalse(convert_bool(0, 'flag'))
        with self.assertRaises(RowConversionError):
            convert_bool(2, 'flag')

        self.assertEqual(convert_uuid(self.doc_id.upper(), 'id'), self.doc_id)
        with self.assertRaises(RowConversionError):
            convert_uuid('not-a-uuid', 'id')

        self.assertEqual(convert_char64_hex(_hex64('x').upper(), 'hash'), _hex64('x'))
        with self.assertRaises(RowConversionError):
            convert_char64_hex('abc', 'hash')

        self.assertEqual(convert_timestamptz('2025-05-01 12:30:45', 'ts'), '2025-05-01T12:30:45+00:00')
        self.assertEqual(convert_date('2025-05-01', 'd'), '2025-05-01')

        self.assertEqual(convert_json('["a", "b"]', 'authors_json', 'jsonb_array'), ['a', 'b'])
        self.assertEqual(convert_json('{"k": 1}', 'metadata_json', 'jsonb_object'), {'k': 1})
        with self.assertRaises(RowConversionError):
            convert_json('{"not": "array"}', 'authors_json', 'jsonb_array')
        with self.assertRaises(RowConversionError):
            convert_json('["not_obj"]', 'metadata_json', 'jsonb_object')

    def test_schema_inspection_and_dry_run_preserve_source(self) -> None:
        conn = open_sqlite_readonly(self.sqlite_path)
        try:
            info = inspect_sqlite_schema(conn)
            self.assertTrue(info['compatible'])
            self.assertIn('documents_fts', info['skipped_tables'])
            self.assertEqual(info['missing_tables'], [])
            self.assertEqual(info['fk_violations'], {})

            plan = build_transfer_plan(conn)
            self.assertTrue(plan['ready_for_dry_run_ok'])
            self.assertEqual(plan['table_plans']['documents']['valid_rows'], 1)
        finally:
            conn.close()
        self.assertEqual(_sha256_file(self.sqlite_path), self.source_hash_before)

    def test_transfer_fk_preservation_and_parity_pass(self) -> None:
        pg = FakePgDatabase()
        conn = open_sqlite_readonly(self.sqlite_path)
        try:
            stats = execute_transfer(conn, pg, batch_size=2, checkpoint_path=self.checkpoint_path)
            self.assertEqual(stats['status'], 'completed')
            self.assertEqual(stats['total_inserted'], 9)
            self.assertEqual(stats['total_conflicts'], 0)

            verify = verify_source_vs_target(conn, pg)
            self.assertEqual(verify['overall_status'], 'PASS')
            self.assertEqual(verify['fk_orphans'], [])

            parity = run_parity_checks(conn, pg)
            self.assertEqual(parity['overall_status'], 'PASS')
            self.assertEqual(parity['summary_counts']['FAIL'], 0)
            self.assertEqual(parity['summary_counts']['BLOCKED'], 0)

            # Re-running is idempotent: all 9 rows safely skipped
            rerun = execute_transfer(conn, pg, batch_size=2, checkpoint_path=self.checkpoint_path)
            self.assertEqual(rerun['total_inserted'], 0)
            self.assertEqual(rerun['total_skipped'], 9)
        finally:
            conn.close()
        self.assertEqual(_sha256_file(self.sqlite_path), self.source_hash_before)

    def test_interrupted_transfer_and_resumability(self) -> None:
        pg = FakePgDatabase()
        conn = open_sqlite_readonly(self.sqlite_path)
        try:
            with self.assertRaisesRegex(RuntimeError, 'Simulated interruption'):
                execute_transfer(
                    conn,
                    pg,
                    batch_size=1,
                    checkpoint_path=self.checkpoint_path,
                    fail_after_inserts=3,
                )
            self.assertTrue(self.checkpoint_path.exists())
            total_after_interrupt = sum(len(v) for v in pg.tables.values())
            self.assertEqual(total_after_interrupt, 3)

            resumed = execute_transfer(conn, pg, batch_size=2, checkpoint_path=self.checkpoint_path)
            self.assertEqual(resumed['status'], 'completed')
            self.assertEqual(resumed['total_skipped'], 3)
            self.assertEqual(resumed['total_inserted'], 6)
            self.assertEqual(verify_source_vs_target(conn, pg)['overall_status'], 'PASS')
        finally:
            conn.close()

    def test_target_conflict_blocks_without_overwriting(self) -> None:
        pg = FakePgDatabase()
        # Pre-seed conflicting crawl_domains row with same PK=1 but different domain
        pg.tables['crawl_domains'].append({
            'id': 1,
            'domain': 'existing-other.org',
            'display_name': 'Existing',
            'base_url': 'https://existing-other.org',
            'category_hint': 'Other Web Source',
            'primary_language': 'en',
            'is_enabled': True,
            'crawl_delay_ms': 2000,
            'max_pages_per_run': 10,
            'robots_checked_at': None,
            'robots_allowed': True,
            'copyright_policy': 'excerpt_and_index_only',
            'authority_score': 50,
            'notes': None,
            'created_at': '2025-01-01T00:00:00+00:00',
            'updated_at': '2025-01-01T00:00:00+00:00',
        })
        conn = open_sqlite_readonly(self.sqlite_path)
        try:
            res = execute_transfer(conn, pg, batch_size=10, stop_on_conflict=True)
            self.assertEqual(res['status'], 'blocked_conflict')
            self.assertEqual(res['total_conflicts'], 1)
            # Confirm existing row was NOT overwritten
            self.assertEqual(pg.tables['crawl_domains'][0]['domain'], 'existing-other.org')
        finally:
            conn.close()

    def test_duplicate_detection_and_verification_failure(self) -> None:
        pg = FakePgDatabase()
        conn = open_sqlite_readonly(self.sqlite_path)
        try:
            execute_transfer(conn, pg)
            # Corrupt target doc title & remove revoked_tokens row
            pg.tables['documents'][0]['title_original'] = 'Tampered Title'
            pg.tables['revoked_tokens'].clear()
            verify = verify_source_vs_target(conn, pg)
            self.assertEqual(verify['overall_status'], 'FAIL')
            self.assertEqual(verify['tables']['documents']['mismatched_digest_count'], 1)
            self.assertEqual(verify['tables']['revoked_tokens']['missing_in_target_count'], 1)

            parity = run_parity_checks(conn, pg)
            self.assertEqual(parity['overall_status'], 'FAIL')
            self.assertGreater(parity['summary_counts']['FAIL'], 0)
        finally:
            conn.close()

    def test_sqlite_only_parity_marks_pg_checks_blocked(self) -> None:
        conn = open_sqlite_readonly(self.sqlite_path)
        try:
            res = run_parity_checks(conn, None)
            self.assertEqual(res['overall_status'], 'BLOCKED')
            self.assertEqual(res['summary_counts']['PASS'], 4)
            self.assertEqual(res['summary_counts']['BLOCKED'], 11)
        finally:
            conn.close()

    def test_safety_gates_block_unsafe_targets(self) -> None:
        good_env = {
            ENV_ALLOW_TRANSFER: ALLOW_TRANSFER_TOKEN,
            ENV_TARGET_LABEL: 'migration_test',
            ENV_EXPECTED_HOST: 'ep-test-123.us-east-2.aws.neon.tech',
            ENV_BLOCKED_HOSTS: 'ep-prod-999.us-east-2.aws.neon.tech',
            ENV_EXPECTED_PG_DB: 'veriq_test',
            ENV_EXPECTED_NEON_PROJECT_ID: 'proj-test-1',
            ENV_EXPECTED_NEON_BRANCH_ID: 'br-test-1',
            ENV_BACKUP_VERIFIED_REF: 'snap-2026-12-23',
        }
        good_info = parse_target_dsn_info(
            'postgresql://migrator:supersecret@ep-test-123.us-east-2.aws.neon.tech:5432/veriq_test?sslmode=verify-full'
        )
        pg_ident = {'database': 'veriq_test', 'neon_project_id': 'proj-test-1', 'neon_branch_id': 'br-test-1'}
        self.assertEqual(
            validate_live_safety_gates(good_env, confirm_flag=CLI_CONFIRM_TOKEN, target_info=good_info, pg_identity=pg_ident),
            [],
        )

        # Reject production hostname, pooler, missing backup, missing confirmation, weak sslmode
        bad_env = dict(good_env)
        bad_env[ENV_TARGET_LABEL] = 'production'
        bad_env[ENV_BACKUP_VERIFIED_REF] = ''
        bad_info = parse_target_dsn_info(
            'postgresql://migrator:supersecret@ep-prod-pooler.us-east-2.aws.neon.tech:5432/veriq_test?sslmode=require'
        )
        errs = validate_live_safety_gates(bad_env, confirm_flag='WRONG', target_info=bad_info, pg_identity=pg_ident)
        self.assertGreaterEqual(len(errs), 5)

    def test_secret_redaction_and_rollback_plan(self) -> None:
        raw = 'Error connecting to postgresql://alice:TopSecret123@ep-test.neon.tech/db password=MyPass'
        redacted = redact_secrets(raw)
        self.assertNotIn('TopSecret123', redacted)
        self.assertNotIn('MyPass', redacted)
        self.assertIn('[REDACTED]', redacted)

        plan = build_rollback_plan(str(self.sqlite_path))
        self.assertFalse(plan['automatic_deletion'])
        self.assertTrue(any('PITR' in s for s in plan['steps']))

    def test_cli_dry_run_and_rollback_plan(self) -> None:
        rc = migration_main(['--dry-run', '--sqlite-path', str(self.sqlite_path)])
        self.assertEqual(rc, 0)
        rc2 = migration_main(['--rollback-plan', '--sqlite-path', str(self.sqlite_path)])
        self.assertEqual(rc2, 0)


if __name__ == '__main__':
    unittest.main()
