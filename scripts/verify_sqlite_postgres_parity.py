#!/usr/bin/env python3
"""
VERIQ — Standalone Read-Only SQLite vs PostgreSQL Parity Verification Utility.

Compares:
  - Table inventory
  - Column inventory
  - Primary keys
  - Foreign keys
  - Unique constraints
  - Indexes
  - Row counts
  - Null counts
  - Duplicate keys
  - Relationship integrity (orphan checks)
  - Canonical content hashes (where applicable)

Every check emits one of: PASS, FAIL, PENDING, BLOCKED.
Never writes to either database and never exposes credentials or DSNs.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any, Optional, Sequence

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR.parent) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR.parent))

from scripts.sqlite_to_postgres_migration import (
    ENV_TARGET_DSN,
    MIGRATION_ORDER,
    REQUIRED_PG_TABLES,
    TABLE_SPECS,
    convert_sqlite_row,
    inspect_postgres_schema,
    inspect_sqlite_schema,
    open_postgres_connection,
    open_sqlite_readonly,
    parse_target_dsn_info,
    redact_secrets,
    row_digest,
)

STATUS_ORDER = ('PASS', 'FAIL', 'PENDING', 'BLOCKED')


def _check(name: str, status: str, detail: Any) -> dict[str, Any]:
    assert status in STATUS_ORDER
    return {'check': name, 'status': status, 'detail': detail}


def run_parity_checks(
    sqlite_conn: Any,
    pg_conn: Optional[Any],
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    sqlite_info = inspect_sqlite_schema(sqlite_conn)

    # 1. Source-only structural & integrity checks
    checks.append(
        _check(
            'sqlite_table_inventory',
            'PASS' if not sqlite_info['missing_tables'] else 'FAIL',
            {
                'present': sqlite_info['present_tables'],
                'missing': sqlite_info['missing_tables'],
                'skipped_virtual': sqlite_info['skipped_tables'],
                'extra': sqlite_info['extra_tables'],
            },
        )
    )
    checks.append(
        _check(
            'sqlite_column_inventory',
            'PASS' if not sqlite_info['column_issues'] else 'FAIL',
            {'issues': sqlite_info['column_issues']},
        )
    )
    checks.append(
        _check(
            'sqlite_duplicate_keys',
            'PASS' if not sqlite_info['duplicate_warnings'] and not sqlite_info['active_job_conflicts'] else 'FAIL',
            {
                'duplicates': sqlite_info['duplicate_warnings'],
                'active_job_conflicts': sqlite_info['active_job_conflicts'],
            },
        )
    )
    checks.append(
        _check(
            'sqlite_relationship_integrity',
            'PASS' if not sqlite_info['fk_violations'] else 'FAIL',
            {'fk_violations': sqlite_info['fk_violations']},
        )
    )

    if pg_conn is None:
        for pending_name in (
            'postgres_table_inventory',
            'postgres_column_inventory',
            'postgres_primary_keys',
            'postgres_foreign_keys',
            'postgres_unique_constraints',
            'postgres_indexes',
            'row_count_parity',
            'null_count_parity',
            'duplicate_key_parity',
            'postgres_relationship_integrity',
            'content_hash_parity',
        ):
            checks.append(
                _check(
                    pending_name,
                    'BLOCKED',
                    {'reason': f'No target PostgreSQL connection provided ({ENV_TARGET_DSN} unset or --sqlite-only).'},
                )
            )
        return _summarize(checks, sqlite_info['row_counts'])

    pg_info = inspect_postgres_schema(pg_conn)
    checks.append(
        _check(
            'postgres_table_inventory',
            'PASS' if not pg_info['missing_tables'] else 'FAIL',
            {'missing': pg_info['missing_tables'], 'applied_migrations': pg_info['applied_migrations']},
        )
    )
    checks.append(
        _check(
            'postgres_column_inventory',
            'PASS' if not pg_info['column_issues'] else 'FAIL',
            {'issues': pg_info['column_issues']},
        )
    )

    with pg_conn.cursor() as cur:
        # Primary keys
        cur.execute(
            """
            SELECT tc.table_name, kcu.column_name
            FROM information_schema.table_constraints tc
            JOIN information_schema.key_column_usage kcu
              ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
            WHERE tc.table_schema = 'public' AND tc.constraint_type = 'PRIMARY KEY';
            """
        )
        pg_pks: dict[str, set[str]] = {}
        for t, c in cur.fetchall():
            pg_pks.setdefault(t, set()).add(c)
        pk_mismatches = [
            f'{t}: expected {TABLE_SPECS[t].pk}, got {sorted(pg_pks.get(t, set()))}'
            for t in MIGRATION_ORDER
            if TABLE_SPECS[t].pk not in pg_pks.get(t, set())
        ]
        checks.append(_check('postgres_primary_keys', 'PASS' if not pk_mismatches else 'FAIL', {'mismatches': pk_mismatches}))

        # Foreign keys
        cur.execute(
            """
            SELECT tc.table_name, kcu.column_name, ccu.table_name, ccu.column_name
            FROM information_schema.table_constraints tc
            JOIN information_schema.key_column_usage kcu
              ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
            JOIN information_schema.constraint_column_usage ccu
              ON tc.constraint_name = ccu.constraint_name AND tc.table_schema = ccu.table_schema
            WHERE tc.table_schema = 'public' AND tc.constraint_type = 'FOREIGN KEY';
            """
        )
        pg_fks = {(t, c, rt, rc) for t, c, rt, rc in cur.fetchall()}
        fk_missing = [
            f'{t}.{c}->{rt}.{rc}'
            for t in MIGRATION_ORDER
            for (c, rt, rc) in TABLE_SPECS[t].foreign_keys
            if (t, c, rt, rc) not in pg_fks
        ]
        checks.append(_check('postgres_foreign_keys', 'PASS' if not fk_missing else 'FAIL', {'missing': fk_missing}))

        # Unique constraints
        cur.execute(
            """
            SELECT tc.table_name, kcu.column_name
            FROM information_schema.table_constraints tc
            JOIN information_schema.key_column_usage kcu
              ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
            WHERE tc.table_schema = 'public' AND tc.constraint_type = 'UNIQUE';
            """
        )
        pg_uniques = {(t, c) for t, c in cur.fetchall()}
        uq_missing = [
            f'{t}.{c}'
            for t in MIGRATION_ORDER
            for c in TABLE_SPECS[t].unique_cols
            if (t, c) not in pg_uniques
        ]
        checks.append(_check('postgres_unique_constraints', 'PASS' if not uq_missing else 'FAIL', {'missing': uq_missing}))

        # Indexes presence
        cur.execute("SELECT tablename, indexname FROM pg_indexes WHERE schemaname = 'public';")
        pg_indexes = {idx for _, idx in cur.fetchall()}
        expected_indexes = {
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
        }
        missing_idx = sorted(expected_indexes - pg_indexes)
        checks.append(_check('postgres_indexes', 'PASS' if not missing_idx else 'FAIL', {'missing': missing_idx}))

        # Row count, null count, duplicate keys, orphan checks, content hashes
        row_diffs: dict[str, Any] = {}
        null_diffs: dict[str, Any] = {}
        dup_pg: list[str] = []
        hash_diffs: dict[str, Any] = {}
        fk_orphans: list[str] = []

        for tbl_name in MIGRATION_ORDER:
            if tbl_name in sqlite_info['missing_tables'] or tbl_name in pg_info['missing_tables']:
                row_diffs[tbl_name] = {'status': 'PENDING'}
                continue
            spec = TABLE_SPECS[tbl_name]
            available_cols = {c['name'] for c in sqlite_info['tables'][tbl_name]['columns']}
            src_rows = sqlite_conn.execute(f'SELECT * FROM "{tbl_name}" ORDER BY "{spec.pk}" ASC;').fetchall()
            src_count = len(src_rows)
            tgt_count = pg_info['row_counts'].get(tbl_name, 0)
            if src_count != tgt_count:
                row_diffs[tbl_name] = {'source': src_count, 'target': tgt_count}

            # Null counts for shared columns
            for c in spec.columns:
                if c.name not in available_cols:
                    continue
                s_nulls = int(sqlite_conn.execute(f'SELECT COUNT(*) FROM "{tbl_name}" WHERE "{c.name}" IS NULL;').fetchone()[0])
                cur.execute(f'SELECT COUNT(*) FROM public."{tbl_name}" WHERE "{c.name}" IS NULL;')
                t_nulls = int(cur.fetchone()[0])
                if s_nulls != t_nulls:
                    null_diffs[f'{tbl_name}.{c.name}'] = {'source_nulls': s_nulls, 'target_nulls': t_nulls}

            # Duplicate unique values in target
            for ucol in spec.unique_cols:
                cur.execute(
                    f'SELECT COUNT(*) FROM (SELECT "{ucol}" FROM public."{tbl_name}" WHERE "{ucol}" IS NOT NULL GROUP BY "{ucol}" HAVING COUNT(*) > 1) d;'
                )
                d_cnt = int(cur.fetchone()[0])
                if d_cnt > 0:
                    dup_pg.append(f'{tbl_name}.{ucol}: {d_cnt}')

            # Orphan FK check in target
            for fk_col, ref_tbl, ref_col in spec.foreign_keys:
                cur.execute(
                    f"""
                    SELECT COUNT(*) FROM public."{tbl_name}" child
                    LEFT JOIN public."{ref_tbl}" parent ON parent."{ref_col}" = child."{fk_col}"
                    WHERE child."{fk_col}" IS NOT NULL AND parent."{ref_col}" IS NULL;
                    """
                )
                o_cnt = int(cur.fetchone()[0])
                if o_cnt > 0:
                    fk_orphans.append(f'{tbl_name}.{fk_col}->{ref_tbl}.{ref_col}: {o_cnt}')

            # Content hash parity
            src_digests = {}
            for sr in src_rows:
                conv = convert_sqlite_row(spec, dict(sr), available_cols)
                src_digests[str(conv[spec.pk])] = row_digest(spec, conv)
            cols_sql = ', '.join(f'"{c.name}"' for c in spec.columns)
            cur.execute(f'SELECT {cols_sql} FROM public."{tbl_name}" ORDER BY "{spec.pk}" ASC;')
            tgt_digests = {}
            for tr in cur.fetchall():
                tdict = {c.name: tr[idx] for idx, c in enumerate(spec.columns)}
                tgt_digests[str(tdict[spec.pk])] = row_digest(spec, tdict)
            missing_pks = sorted(set(src_digests.keys()) - set(tgt_digests.keys()))
            mismatched = sorted(
                pk for pk in set(src_digests.keys()) & set(tgt_digests.keys())
                if src_digests[pk] != tgt_digests[pk]
            )
            if missing_pks or mismatched:
                hash_diffs[tbl_name] = {'missing_in_target': len(missing_pks), 'mismatched': len(mismatched)}

        checks.append(_check('row_count_parity', 'PASS' if not row_diffs else 'FAIL', {'diffs': row_diffs}))
        checks.append(_check('null_count_parity', 'PASS' if not null_diffs else 'FAIL', {'diffs': null_diffs}))
        checks.append(_check('duplicate_key_parity', 'PASS' if not dup_pg else 'FAIL', {'duplicates': dup_pg}))
        checks.append(_check('postgres_relationship_integrity', 'PASS' if not fk_orphans else 'FAIL', {'orphans': fk_orphans}))
        checks.append(_check('content_hash_parity', 'PASS' if not hash_diffs else 'FAIL', {'diffs': hash_diffs}))

    return _summarize(checks, sqlite_info['row_counts'])


def _summarize(checks: list[dict[str, Any]], sqlite_row_counts: dict[str, int]) -> dict[str, Any]:
    statuses = {c['status'] for c in checks}
    if 'FAIL' in statuses:
        overall = 'FAIL'
    elif 'BLOCKED' in statuses:
        overall = 'BLOCKED'
    elif 'PENDING' in statuses:
        overall = 'PENDING'
    else:
        overall = 'PASS'
    return {
        'overall_status': overall,
        'summary_counts': {s: sum(1 for c in checks if c['status'] == s) for s in STATUS_ORDER},
        'sqlite_row_counts': sqlite_row_counts,
        'checks': checks,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description='VERIQ read-only SQLite vs PostgreSQL parity verifier.')
    parser.add_argument('--sqlite-path', required=True, help='Path to local source SQLite file (read-only).')
    parser.add_argument('--sqlite-only', action='store_true', help='Skip target PG checks (marks them BLOCKED).')
    args = parser.parse_args(argv)

    sqlite_conn = open_sqlite_readonly(args.sqlite_path)
    pg_conn = None
    try:
        if not args.sqlite_only:
            dsn = os.environ.get(ENV_TARGET_DSN, '').strip()
            if dsn:
                parse_target_dsn_info(dsn)
                pg_conn = open_postgres_connection(dsn, readonly=True)
        result = run_parity_checks(sqlite_conn, pg_conn)
        print(redact_secrets(json.dumps(result, indent=2, sort_keys=True, default=str)))
        return 0 if result['overall_status'] == 'PASS' else 1
    finally:
        if pg_conn is not None:
            try:
                pg_conn.close()
            except Exception:
                pass
        sqlite_conn.close()


if __name__ == '__main__':
    sys.exit(main())
