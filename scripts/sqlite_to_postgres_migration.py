#!/usr/bin/env python3
"""
VERIQ — Safe, Resumable, Non-Destructive SQLite-to-PostgreSQL Migration Utility.

Design guarantees:
  - Reads the source SQLite database strictly in read-only URI mode by default (?mode=ro).
  - Never hardcodes database URLs and never prints passwords, DSNs, or tokens.
  - Never executes DDL against PostgreSQL and never modifies migrations 001..005.
  - Never deletes source SQLite rows and never overwrites existing PostgreSQL rows.
  - Fails closed on schema mismatch, ambiguous mappings, invalid types/CHECK values,
    missing backup confirmation, missing target identity confirmation, or conflicts.
  - Supports resumable bounded-batch transfers with a local JSON checkpoint file.
  - Uses Python 3.11+ standard library for offline modes (--inspect without PG,
    --dry-run, --export-report, --rollback-plan) and lazily imports `psycopg`
    (already listed in requirements.txt) only for live PostgreSQL connections.

Supported modes:
  --inspect        Read-only source (and optional target) compatibility inspection
  --dry-run        Plan transfer and validate every row without writing to either DB
  --export-report  Generate a secret-free JSON/Markdown readiness report
  --migrate        Perform bounded-batch INSERT transfer only when ALL safety gates pass
  --verify         Compare source and target row counts, PKs, relationships, and hashes
  --rollback-plan  Generate a non-destructive recovery & remediation plan
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any, Mapping, Optional, Sequence
from urllib.parse import quote, urlsplit, urlunsplit
import uuid

# ---------------------------------------------------------------------------
# Authoritative schema mapping derived strictly from:
#   - crawler/storage/sqlite_adapter.py
#   - db/migrations/001_init_hybrid_schema.sql
#   - db/migrations/002_phase2_jobs_audit.sql
#   - db/migrations/003_phase1b_hardening_and_fts.sql
#   - db/migrations/004_phase23a_persistent_frontier.sql
#   - db/migrations/005_phase23b_metadata_enrichment.sql
# ---------------------------------------------------------------------------

REQUIRED_PG_TABLES = (
    'crawl_domains',
    'crawl_urls',
    'documents',
    'crawl_runs',
    'crawl_jobs',
    'revoked_tokens',
    'audit_logs',
    'crawler_workers',
    'schema_migrations',
)

# SQLite virtual table intentionally skipped (recomputed by PG generated TSVECTOR columns).
SKIPPED_SQLITE_TABLES = ('documents_fts', 'sqlite_sequence')

# Strictly ordered by foreign-key dependency graph (parents before children).
MIGRATION_ORDER = (
    'crawl_domains',
    'crawl_urls',
    'documents',
    'crawl_runs',
    'crawl_jobs',
    'revoked_tokens',
    'audit_logs',
    'crawler_workers',
)

# Environment variables for explicit fail-closed safety gates (no defaults for secrets).
ENV_TARGET_DSN = 'VERIQ_TARGET_POSTGRES_URL'
ENV_TARGET_LABEL = 'VERIQ_MIGRATION_TARGET_ENV'  # e.g. 'staging' or 'test' (blocks 'production')
ENV_ALLOW_TRANSFER = 'VERIQ_ALLOW_SQLITE_DATA_MIGRATION'
ALLOW_TRANSFER_TOKEN = 'YES_MIGRATE_LOCAL_SQLITE'
CLI_CONFIRM_TOKEN = 'CONFIRM_NON_DESTRUCTIVE_TRANSFER'
ENV_EXPECTED_HOST = 'VERIQ_MIGRATION_ALLOWED_HOST'
ENV_BLOCKED_HOSTS = 'VERIQ_MIGRATION_BLOCKED_HOSTS'
ENV_EXPECTED_PG_DB = 'VERIQ_MIGRATION_EXPECTED_DATABASE'
ENV_EXPECTED_NEON_PROJECT_ID = 'VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID'
ENV_EXPECTED_NEON_BRANCH_ID = 'VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID'
ENV_BACKUP_VERIFIED_REF = 'VERIQ_MIGRATION_BACKUP_REF'

PROD_HOST_TOKEN_RE = re.compile(r'(?:^|[.\-_])(prod|production)(?:$|[.\-_])', re.IGNORECASE)
NEON_POOLER_HOST_RE = re.compile(r'(?:^|[.-])pooler\.', re.IGNORECASE)
HEX64_RE = re.compile(r'^[0-9a-f]{64}$')
HTTP_URL_RE = re.compile(r'^https?://', re.IGNORECASE)
BASE_URL_RE = re.compile(r'^https?://[^/]+', re.IGNORECASE)
DSN_SECRET_RE = re.compile(r'(postgres(?:ql)?://[^:\s/@]+:)[^@\s]+(@)', re.IGNORECASE)
TOKEN_SECRET_RE = re.compile(r'((?:password|passwd|secret|token|api[_-]?key)\s*[=:]\s*)[^\s,;]+', re.IGNORECASE)
BIGINT_MIN = -(2**63)
BIGINT_MAX = 2**63 - 1
SMALLINT_MIN = -32768
SMALLINT_MAX = 32767
INT32_MIN = -(2**31)
INT32_MAX = 2**31 - 1

CATEGORY_HINTS = frozenset({
    'Government & Official',
    'Academic & Scientific',
    'International Organization',
    'Reputable Journalism',
    'Policy & Think Tank',
    'Other Web Source',
})
PRIMARY_LANGUAGES = frozenset({'bn', 'en', 'bilingual'})
DOC_LANGUAGES = frozenset({'bn', 'en', 'mixed'})
PUB_DATE_SOURCES = frozenset({
    'meta_tag', 'json_ld', 'rss_feed', 'html_time', 'http_header', 'doi_metadata',
})
CONTENT_DEPTHS = frozenset({'full_text', 'snippet'})
CONTENT_FORMATS = frozenset({'html_article', 'pdf_document'})
CRAWL_URL_STATUSES = frozenset({
    'pending', 'queued', 'processing', 'retry_scheduled',
    'fetched', 'completed', 'skipped_robots', 'skipped_policy',
    'failed', 'blocked_ssrf',
})
CRAWL_RUN_STATUSES = frozenset({'running', 'completed', 'aborted', 'failed'})
CRAWL_JOB_STATUSES = frozenset({
    'queued', 'running', 'cancel_requested', 'cancelled', 'completed', 'failed',
})
WORKER_STATUSES = frozenset({'starting', 'idle', 'running', 'stopping', 'stopped'})
AUDIT_STATUSES = frozenset({'success', 'failure', 'blocked'})
ACTIVE_JOB_STATUSES = frozenset({'running', 'cancel_requested'})
ACTIVE_OR_QUEUED_JOB_STATUSES = frozenset({'queued', 'running', 'cancel_requested'})


@dataclass(frozen=True)
class ColumnSpec:
    name: str
    pg_type: str  # bigint|integer|smallint|text|char64|boolean|uuid|timestamptz|date|jsonb_array|jsonb_object|jsonb_any
    nullable: bool = True
    sqlite_optional: bool = False  # True for columns absent in older SQLite databases
    default_if_missing: Any = None


@dataclass(frozen=True)
class TableSpec:
    name: str
    pk: str
    columns: tuple[ColumnSpec, ...]
    unique_cols: tuple[str, ...] = ()
    foreign_keys: tuple[tuple[str, str, str], ...] = ()  # (col, ref_table, ref_col)
    pg_generated_omitted: tuple[str, ...] = ()
    pg_extra_nullable: tuple[str, ...] = ()
    sequence_name: Optional[str] = None
    hash_cols: tuple[str, ...] = ()


TABLE_SPECS: dict[str, TableSpec] = {
    'crawl_domains': TableSpec(
        name='crawl_domains',
        pk='id',
        unique_cols=('domain',),
        sequence_name='public.crawl_domains_id_seq',
        hash_cols=('id', 'domain', 'base_url', 'category_hint', 'primary_language', 'authority_score'),
        columns=(
            ColumnSpec('id', 'bigint', nullable=False),
            ColumnSpec('domain', 'text', nullable=False),
            ColumnSpec('display_name', 'text', nullable=False),
            ColumnSpec('base_url', 'text', nullable=False),
            ColumnSpec('category_hint', 'text', nullable=False),
            ColumnSpec('primary_language', 'text', nullable=False),
            ColumnSpec('is_enabled', 'boolean', nullable=False),
            ColumnSpec('crawl_delay_ms', 'integer', nullable=False),
            ColumnSpec('max_pages_per_run', 'integer', nullable=False),
            ColumnSpec('robots_checked_at', 'timestamptz', nullable=True),
            ColumnSpec('robots_allowed', 'boolean', nullable=False),
            ColumnSpec('copyright_policy', 'text', nullable=False),
            ColumnSpec('authority_score', 'smallint', nullable=False),
            ColumnSpec('notes', 'text', nullable=True),
            ColumnSpec('created_at', 'timestamptz', nullable=False),
            ColumnSpec('updated_at', 'timestamptz', nullable=False),
        ),
    ),
    'crawl_urls': TableSpec(
        name='crawl_urls',
        pk='id',
        unique_cols=('canonical_url', 'url_hash'),
        foreign_keys=(('domain_id', 'crawl_domains', 'id'),),
        pg_extra_nullable=('next_crawl_after',),
        sequence_name='public.crawl_urls_id_seq',
        hash_cols=('id', 'domain_id', 'canonical_url', 'url_hash', 'status', 'attempt_count', 'priority'),
        columns=(
            ColumnSpec('id', 'bigint', nullable=False),
            ColumnSpec('domain_id', 'bigint', nullable=False),
            ColumnSpec('canonical_url', 'text', nullable=False),
            ColumnSpec('url_hash', 'char64', nullable=False),
            ColumnSpec('discovered_from_url', 'text', nullable=True),
            ColumnSpec('depth', 'smallint', nullable=False),
            ColumnSpec('status', 'text', nullable=False),
            ColumnSpec('http_status', 'smallint', nullable=True),
            ColumnSpec('content_type', 'text', nullable=True),
            ColumnSpec('etag', 'text', nullable=True),
            ColumnSpec('last_modified_header', 'text', nullable=True),
            ColumnSpec('retry_count', 'smallint', nullable=False),
            ColumnSpec('attempt_count', 'smallint', nullable=False, sqlite_optional=True, default_if_missing=0),
            ColumnSpec('last_error_code', 'text', nullable=True),
            ColumnSpec('error_category', 'text', nullable=True, sqlite_optional=True, default_if_missing=None),
            ColumnSpec('last_crawled_at', 'timestamptz', nullable=True),
            ColumnSpec('last_attempt_at', 'timestamptz', nullable=True, sqlite_optional=True, default_if_missing=None),
            ColumnSpec('next_retry_at', 'timestamptz', nullable=True, sqlite_optional=True, default_if_missing=None),
            ColumnSpec('lease_owner', 'text', nullable=True, sqlite_optional=True, default_if_missing=None),
            ColumnSpec('lease_expires_at', 'timestamptz', nullable=True, sqlite_optional=True, default_if_missing=None),
            ColumnSpec('last_heartbeat_at', 'timestamptz', nullable=True, sqlite_optional=True, default_if_missing=None),
            ColumnSpec('job_id', 'uuid', nullable=True, sqlite_optional=True, default_if_missing=None),
            ColumnSpec('priority', 'smallint', nullable=False, sqlite_optional=True, default_if_missing=100),
            ColumnSpec('created_at', 'timestamptz', nullable=False),
            ColumnSpec('updated_at', 'timestamptz', nullable=False),
        ),
    ),
    'documents': TableSpec(
        name='documents',
        pk='id',
        unique_cols=('crawl_url_id', 'canonical_url', 'url_hash', 'content_sha256'),
        foreign_keys=(
            ('domain_id', 'crawl_domains', 'id'),
            ('crawl_url_id', 'crawl_urls', 'id'),
        ),
        pg_generated_omitted=('search_vector_en', 'search_vector_simple'),
        hash_cols=('id', 'domain_id', 'canonical_url', 'url_hash', 'content_sha256', 'title_original', 'language'),
        columns=(
            ColumnSpec('id', 'uuid', nullable=False),
            ColumnSpec('domain_id', 'bigint', nullable=False),
            ColumnSpec('crawl_url_id', 'bigint', nullable=True),
            ColumnSpec('canonical_url', 'text', nullable=False),
            ColumnSpec('url_hash', 'char64', nullable=False),
            ColumnSpec('doi', 'text', nullable=True),
            ColumnSpec('fetched_url', 'text', nullable=True, sqlite_optional=True, default_if_missing=None),
            ColumnSpec('title_original', 'text', nullable=False),
            ColumnSpec('title_normalized', 'text', nullable=False),
            ColumnSpec('publisher', 'text', nullable=True),
            ColumnSpec('authors_json', 'jsonb_array', nullable=False, sqlite_optional=True, default_if_missing=[]),
            ColumnSpec('metadata_json', 'jsonb_object', nullable=True, sqlite_optional=True, default_if_missing=None),
            ColumnSpec('domain', 'text', nullable=False),
            ColumnSpec('category_hint', 'text', nullable=False),
            ColumnSpec('language', 'text', nullable=False),
            ColumnSpec('publication_date', 'date', nullable=True),
            ColumnSpec('publication_date_raw', 'text', nullable=True),
            ColumnSpec('publication_date_source', 'text', nullable=True),
            ColumnSpec('excerpt', 'text', nullable=False),
            ColumnSpec('extracted_text', 'text', nullable=False),
            ColumnSpec('normalized_text', 'text', nullable=False),
            ColumnSpec('content_depth', 'text', nullable=False),
            ColumnSpec('content_format', 'text', nullable=False),
            ColumnSpec('word_count', 'integer', nullable=False),
            ColumnSpec('content_sha256', 'char64', nullable=False),
            ColumnSpec('simhash64', 'bigint', nullable=True),
            ColumnSpec('authority_tier', 'smallint', nullable=False),
            ColumnSpec('is_indexable', 'boolean', nullable=False),
            ColumnSpec('fetched_at', 'timestamptz', nullable=False),
            ColumnSpec('created_at', 'timestamptz', nullable=False),
            ColumnSpec('updated_at', 'timestamptz', nullable=False),
        ),
    ),
    'crawl_runs': TableSpec(
        name='crawl_runs',
        pk='id',
        hash_cols=('id', 'run_label', 'status', 'max_documents_limit', 'pages_fetched', 'documents_inserted'),
        columns=(
            ColumnSpec('id', 'uuid', nullable=False),
            ColumnSpec('run_label', 'text', nullable=False),
            ColumnSpec('status', 'text', nullable=False),
            ColumnSpec('max_documents_limit', 'integer', nullable=False),
            ColumnSpec('pages_fetched', 'integer', nullable=False),
            ColumnSpec('documents_inserted', 'integer', nullable=False),
            ColumnSpec('documents_updated', 'integer', nullable=False),
            ColumnSpec('duplicates_skipped', 'integer', nullable=False),
            ColumnSpec('robots_skipped', 'integer', nullable=False),
            ColumnSpec('disallowed_domains_skipped', 'integer', nullable=False, sqlite_optional=True, default_if_missing=0),
            ColumnSpec('ssrf_blocked', 'integer', nullable=False),
            ColumnSpec('skipped_urls_count', 'integer', nullable=False, sqlite_optional=True, default_if_missing=0),
            ColumnSpec('errors_count', 'integer', nullable=False),
            ColumnSpec('notes', 'text', nullable=True),
            ColumnSpec('started_at', 'timestamptz', nullable=False),
            ColumnSpec('finished_at', 'timestamptz', nullable=True),
        ),
    ),
    'crawl_jobs': TableSpec(
        name='crawl_jobs',
        pk='id',
        foreign_keys=(('crawl_run_id', 'crawl_runs', 'id'),),
        hash_cols=('id', 'run_label', 'status', 'urls_hash', 'requested_by'),
        columns=(
            ColumnSpec('id', 'uuid', nullable=False),
            ColumnSpec('run_label', 'text', nullable=False),
            ColumnSpec('status', 'text', nullable=False),
            ColumnSpec('seed_urls_json', 'jsonb_any', nullable=False),
            ColumnSpec('urls_hash', 'char64', nullable=False),
            ColumnSpec('max_documents', 'integer', nullable=False),
            ColumnSpec('max_depth', 'smallint', nullable=False),
            ColumnSpec('follow_links', 'boolean', nullable=False),
            ColumnSpec('timeout_sec', 'integer', nullable=False),
            ColumnSpec('requested_by', 'text', nullable=False),
            ColumnSpec('crawl_run_id', 'uuid', nullable=True),
            ColumnSpec('worker_pid', 'integer', nullable=True),
            ColumnSpec('stats_json', 'jsonb_any', nullable=True),
            ColumnSpec('error_code', 'text', nullable=True),
            ColumnSpec('created_at', 'timestamptz', nullable=False),
            ColumnSpec('started_at', 'timestamptz', nullable=True),
            ColumnSpec('finished_at', 'timestamptz', nullable=True),
            ColumnSpec('updated_at', 'timestamptz', nullable=False),
        ),
    ),
    'revoked_tokens': TableSpec(
        name='revoked_tokens',
        pk='jti',
        hash_cols=('jti', 'expires_at'),
        columns=(
            ColumnSpec('jti', 'text', nullable=False),
            ColumnSpec('expires_at', 'timestamptz', nullable=False),
            ColumnSpec('revoked_at', 'timestamptz', nullable=False),
        ),
    ),
    'audit_logs': TableSpec(
        name='audit_logs',
        pk='id',
        hash_cols=('id', 'event_type', 'actor', 'status', 'created_at'),
        columns=(
            ColumnSpec('id', 'uuid', nullable=False),
            ColumnSpec('event_type', 'text', nullable=False),
            ColumnSpec('actor', 'text', nullable=False),
            ColumnSpec('role', 'text', nullable=True),
            ColumnSpec('ip_address', 'text', nullable=True),
            ColumnSpec('target_type', 'text', nullable=True),
            ColumnSpec('target_id', 'text', nullable=True),
            ColumnSpec('status', 'text', nullable=False),
            ColumnSpec('detail', 'text', nullable=True),
            ColumnSpec('created_at', 'timestamptz', nullable=False),
        ),
    ),
    'crawler_workers': TableSpec(
        name='crawler_workers',
        pk='worker_id',
        hash_cols=('worker_id', 'status', 'active_tasks', 'max_concurrency'),
        columns=(
            ColumnSpec('worker_id', 'text', nullable=False),
            ColumnSpec('pid', 'integer', nullable=True),
            ColumnSpec('status', 'text', nullable=False),
            ColumnSpec('active_tasks', 'integer', nullable=False),
            ColumnSpec('max_concurrency', 'integer', nullable=False),
            ColumnSpec('last_heartbeat_at', 'timestamptz', nullable=False),
            ColumnSpec('last_successful_processing_at', 'timestamptz', nullable=True),
            ColumnSpec('started_at', 'timestamptz', nullable=False),
            ColumnSpec('updated_at', 'timestamptz', nullable=False),
        ),
    ),
}


class MigrationSafetyError(RuntimeError):
    """Raised when a safety gate blocks inspection or migration."""


class RowConversionError(ValueError):
    """Raised when a source SQLite row cannot safely convert to PostgreSQL types."""


class SchemaCompatibilityError(RuntimeError):
    """Raised when source or target schema fails fail-closed validation."""


def redact_secrets(text: str) -> str:
    if not text:
        return ''
    out = DSN_SECRET_RE.sub(r'\1[REDACTED]\2', str(text))
    out = TOKEN_SECRET_RE.sub(r'\1[REDACTED]', out)
    return out


def parse_target_dsn_info(dsn: str) -> dict[str, str]:
    """Extract non-secret routing metadata from a PostgreSQL URI without exposing credentials."""
    cleaned = (dsn or '').strip()
    if not cleaned or 'CHANGE_ME' in cleaned:
        raise MigrationSafetyError('Target PostgreSQL DSN is missing or contains a placeholder.')
    parsed = urlsplit(cleaned)
    if parsed.scheme not in ('postgresql', 'postgres'):
        raise MigrationSafetyError('Invalid PostgreSQL DSN scheme; expected postgresql:// or postgres://.')
    if not parsed.hostname:
        raise MigrationSafetyError('Target PostgreSQL DSN is missing hostname.')
    db_name = parsed.path.lstrip('/').strip()
    if not db_name:
        raise MigrationSafetyError('Target PostgreSQL DSN is missing database name.')
    return {
        'scheme': parsed.scheme,
        'hostname': parsed.hostname.lower(),
        'port': str(parsed.port or 5432),
        'database': db_name,
        'query': parsed.query,
    }


def open_sqlite_readonly(sqlite_path: str | Path) -> sqlite3.Connection:
    """Open SQLite strictly in read-only mode so source files are never modified."""
    path = Path(sqlite_path).expanduser()
    if not path.exists() or not path.is_file():
        raise MigrationSafetyError(f'Source SQLite database file does not exist: {path}')
    resolved = path.resolve()
    uri = f'file:{quote(str(resolved))}?mode=ro'
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA query_only = ON;')
    return conn


# ---------------------------------------------------------------------------
# Strict Type Conversion & CHECK Constraint Validation
# ---------------------------------------------------------------------------

def convert_bool(val: Any, col: str) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    raise RowConversionError(f'{col}: expected SQLite boolean 0/1, got {val!r}')


def convert_int(val: Any, col: str, min_val: int, max_val: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        try:
            if isinstance(val, str) and re.fullmatch(r'-?\d+', val.strip()):
                val = int(val.strip())
            else:
                raise RowConversionError(f'{col}: expected integer, got {type(val).__name__}')
        except ValueError as exc:
            raise RowConversionError(f'{col}: invalid integer {val!r}') from exc
    if val < min_val or val > max_val:
        raise RowConversionError(f'{col}: value {val} out of PostgreSQL bounds [{min_val}, {max_val}]')
    return val


def convert_uuid(val: Any, col: str) -> str:
    raw = str(val).strip()
    try:
        return str(uuid.UUID(raw))
    except Exception as exc:
        raise RowConversionError(f'{col}: invalid UUID string {raw!r}') from exc


def convert_char64_hex(val: Any, col: str) -> str:
    raw = str(val).strip().lower()
    if not HEX64_RE.fullmatch(raw):
        raise RowConversionError(f'{col}: expected 64-char lowercase hex string')
    return raw


def convert_timestamptz(val: Any, col: str) -> str:
    """Normalize SQLite UTC datetime strings ('YYYY-MM-DD HH:MM:SS' or ISO-8601) to UTC ISO-8601."""
    if isinstance(val, datetime):
        dt = val if val.tzinfo is not None else val.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    raw = str(val).strip()
    if not raw:
        raise RowConversionError(f'{col}: empty timestamp string')
    normalized = raw[:-1] + '+00:00' if raw.endswith('Z') else raw
    # Handle SQLite datetime('now') space separator
    if ' ' in normalized and 'T' not in normalized:
        normalized = normalized.replace(' ', 'T', 1)
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise RowConversionError(f'{col}: invalid timestamp {raw!r}') from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def convert_date(val: Any, col: str) -> str:
    if isinstance(val, date) and not isinstance(val, datetime):
        return val.isoformat()
    raw = str(val).strip()
    try:
        return date.fromisoformat(raw[:10] if len(raw) == 10 else raw).isoformat()
    except ValueError as exc:
        raise RowConversionError(f'{col}: invalid DATE value {raw!r}') from exc


def convert_json(val: Any, col: str, mode: str) -> Any:
    if isinstance(val, (dict, list)):
        parsed = val
    elif isinstance(val, str):
        try:
            parsed = json.loads(val)
        except json.JSONDecodeError as exc:
            raise RowConversionError(f'{col}: invalid JSON payload ({exc.msg})') from exc
    else:
        raise RowConversionError(f'{col}: expected JSON text/object/array, got {type(val).__name__}')

    if mode == 'jsonb_array' and not isinstance(parsed, list):
        raise RowConversionError(f'{col}: expected JSON array per chk_documents_authors_json_array')
    if mode == 'jsonb_object' and not isinstance(parsed, dict):
        raise RowConversionError(f'{col}: expected JSON object per chk_documents_metadata_json_object')
    return parsed


def convert_value(spec: ColumnSpec, raw: Any) -> Any:
    if raw is None:
        if not spec.nullable:
            raise RowConversionError(f'{spec.name}: unexpected NULL for NOT NULL column')
        return None
    kind = spec.pg_type
    if kind == 'text':
        return str(raw)
    if kind == 'char64':
        return convert_char64_hex(raw, spec.name)
    if kind == 'boolean':
        return convert_bool(raw, spec.name)
    if kind == 'bigint':
        return convert_int(raw, spec.name, BIGINT_MIN, BIGINT_MAX)
    if kind == 'integer':
        return convert_int(raw, spec.name, INT32_MIN, INT32_MAX)
    if kind == 'smallint':
        return convert_int(raw, spec.name, SMALLINT_MIN, SMALLINT_MAX)
    if kind == 'uuid':
        return convert_uuid(raw, spec.name)
    if kind == 'timestamptz':
        return convert_timestamptz(raw, spec.name)
    if kind == 'date':
        return convert_date(raw, spec.name)
    if kind in ('jsonb_array', 'jsonb_object', 'jsonb_any'):
        return convert_json(raw, spec.name, kind)
    raise RowConversionError(f'{spec.name}: unsupported column type {kind!r}')


def validate_row_constraints(table_name: str, row: Mapping[str, Any]) -> None:
    """Enforce PostgreSQL CHECK constraints from migrations 001..005 before attempting transfer."""
    if table_name == 'crawl_domains':
        if not BASE_URL_RE.match(str(row['base_url'])):
            raise RowConversionError('crawl_domains.base_url must match ^https?://[^/]+')
        if row['category_hint'] not in CATEGORY_HINTS:
            raise RowConversionError(f"crawl_domains.category_hint invalid: {row['category_hint']!r}")
        if row['primary_language'] not in PRIMARY_LANGUAGES:
            raise RowConversionError(f"crawl_domains.primary_language invalid: {row['primary_language']!r}")
        if row['crawl_delay_ms'] < 500:
            raise RowConversionError('crawl_domains.crawl_delay_ms must be >= 500')
        if not (1 <= row['max_pages_per_run'] <= 1000):
            raise RowConversionError('crawl_domains.max_pages_per_run must be in 1..1000')
        if not (0 <= row['authority_score'] <= 100):
            raise RowConversionError('crawl_domains.authority_score must be in 0..100')

    elif table_name == 'crawl_urls':
        if not HTTP_URL_RE.match(str(row['canonical_url'])):
            raise RowConversionError('crawl_urls.canonical_url must match ^https?://')
        if not (0 <= row['depth'] <= 10):
            raise RowConversionError('crawl_urls.depth must be in 0..10')
        if row['status'] not in CRAWL_URL_STATUSES:
            raise RowConversionError(f"crawl_urls.status invalid: {row['status']!r}")
        if row['retry_count'] < 0:
            raise RowConversionError('crawl_urls.retry_count must be >= 0')
        if row['attempt_count'] < 0:
            raise RowConversionError('crawl_urls.attempt_count must be >= 0')

    elif table_name == 'documents':
        if not HTTP_URL_RE.match(str(row['canonical_url'])):
            raise RowConversionError('documents.canonical_url must match ^https?://')
        if row['fetched_url'] is not None and not HTTP_URL_RE.match(str(row['fetched_url'])):
            raise RowConversionError('documents.fetched_url must match ^https?://')
        if not str(row['title_original']).strip():
            raise RowConversionError('documents.title_original must be non-empty')
        if not str(row['title_normalized']).strip():
            raise RowConversionError('documents.title_normalized must be non-empty')
        if row['category_hint'] not in CATEGORY_HINTS:
            raise RowConversionError(f"documents.category_hint invalid: {row['category_hint']!r}")
        if row['language'] not in DOC_LANGUAGES:
            raise RowConversionError(f"documents.language invalid: {row['language']!r}")
        if row['publication_date_source'] is not None and row['publication_date_source'] not in PUB_DATE_SOURCES:
            raise RowConversionError(f"documents.publication_date_source invalid: {row['publication_date_source']!r}")
        if row['publication_date'] is not None and row['publication_date_source'] is None:
            raise RowConversionError('documents.publication_date requires publication_date_source')
        if len(str(row['excerpt'])) > 1000:
            raise RowConversionError('documents.excerpt exceeds 1000 chars')
        if not (1 <= len(str(row['extracted_text'])) <= 25000):
            raise RowConversionError('documents.extracted_text length must be in 1..25000')
        if not (1 <= len(str(row['normalized_text'])) <= 25000):
            raise RowConversionError('documents.normalized_text length must be in 1..25000')
        if row['content_depth'] not in CONTENT_DEPTHS:
            raise RowConversionError(f"documents.content_depth invalid: {row['content_depth']!r}")
        if row['content_format'] not in CONTENT_FORMATS:
            raise RowConversionError(f"documents.content_format invalid: {row['content_format']!r}")
        if row['word_count'] < 0:
            raise RowConversionError('documents.word_count must be >= 0')
        if not (0 <= row['authority_tier'] <= 100):
            raise RowConversionError('documents.authority_tier must be in 0..100')

    elif table_name == 'crawl_runs':
        if row['status'] not in CRAWL_RUN_STATUSES:
            raise RowConversionError(f"crawl_runs.status invalid: {row['status']!r}")
        if not (1 <= row['max_documents_limit'] <= 1000):
            raise RowConversionError('crawl_runs.max_documents_limit must be in 1..1000')
        for cnt_col in (
            'pages_fetched', 'documents_inserted', 'documents_updated',
            'duplicates_skipped', 'robots_skipped', 'disallowed_domains_skipped',
            'ssrf_blocked', 'skipped_urls_count', 'errors_count',
        ):
            if row[cnt_col] < 0:
                raise RowConversionError(f'crawl_runs.{cnt_col} must be >= 0')

    elif table_name == 'crawl_jobs':
        if row['status'] not in CRAWL_JOB_STATUSES:
            raise RowConversionError(f"crawl_jobs.status invalid: {row['status']!r}")
        if not (1 <= row['max_documents'] <= 1000):
            raise RowConversionError('crawl_jobs.max_documents must be in 1..1000')
        if not (0 <= row['max_depth'] <= 2):
            raise RowConversionError('crawl_jobs.max_depth must be in 0..2')
        if not (10 <= row['timeout_sec'] <= 600):
            raise RowConversionError('crawl_jobs.timeout_sec must be in 10..600')

    elif table_name == 'audit_logs':
        if row['status'] not in AUDIT_STATUSES:
            raise RowConversionError(f"audit_logs.status invalid: {row['status']!r}")

    elif table_name == 'crawler_workers':
        if row['status'] not in WORKER_STATUSES:
            raise RowConversionError(f"crawler_workers.status invalid: {row['status']!r}")
        if row['active_tasks'] < 0:
            raise RowConversionError('crawler_workers.active_tasks must be >= 0')
        if row['max_concurrency'] < 1:
            raise RowConversionError('crawler_workers.max_concurrency must be >= 1')


def convert_sqlite_row(spec: TableSpec, row: Mapping[str, Any], available_cols: set[str]) -> dict[str, Any]:
    converted: dict[str, Any] = {}
    for col in spec.columns:
        if col.name in available_cols:
            converted[col.name] = convert_value(col, row[col.name])
        elif col.sqlite_optional:
            val = list(col.default_if_missing) if isinstance(col.default_if_missing, list) else col.default_if_missing
            converted[col.name] = val
        else:
            raise SchemaCompatibilityError(f'Missing required column {spec.name}.{col.name} in SQLite source.')
    validate_row_constraints(spec.name, converted)
    return converted


def row_digest(spec: TableSpec, row: Mapping[str, Any]) -> str:
    payload = {col: row.get(col) for col in spec.hash_cols}
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str).encode('utf-8')
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# Source & Target Inspection
# ---------------------------------------------------------------------------

def inspect_sqlite_schema(conn: sqlite3.Connection) -> dict[str, Any]:
    tables_rows = conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type='table' ORDER BY name ASC;"
    ).fetchall()
    tables: dict[str, Any] = {}
    missing_tables: list[str] = []
    column_issues: list[str] = []
    row_counts: dict[str, int] = {}
    fk_violations: dict[str, int] = {}
    duplicate_warnings: list[str] = []
    active_job_conflicts: list[str] = []

    present_names = {str(r['name']) for r in tables_rows}

    for tbl_name in MIGRATION_ORDER:
        spec = TABLE_SPECS[tbl_name]
        if tbl_name not in present_names:
            missing_tables.append(tbl_name)
            row_counts[tbl_name] = 0
            continue

        col_rows = conn.execute(f'PRAGMA table_info("{tbl_name}");').fetchall()
        cols = [
            {
                'name': str(r['name']),
                'type': str(r['type']),
                'notnull': bool(r['notnull']),
                'default': r['dflt_value'],
                'pk': int(r['pk']),
            }
            for r in col_rows
        ]
        col_names = {c['name'] for c in cols}
        required_missing = [
            c.name for c in spec.columns if not c.sqlite_optional and c.name not in col_names
        ]
        optional_missing = [
            c.name for c in spec.columns if c.sqlite_optional and c.name not in col_names
        ]
        unexpected_cols = sorted(col_names - {c.name for c in spec.columns})
        if required_missing:
            column_issues.append(f'{tbl_name}: missing required columns {required_missing}')
        if unexpected_cols:
            column_issues.append(f'{tbl_name}: unmapped extra columns {unexpected_cols}')

        cnt = int(conn.execute(f'SELECT COUNT(*) FROM "{tbl_name}";').fetchone()[0])
        row_counts[tbl_name] = cnt

        fks = [
            {
                'from': str(r['from']),
                'table': str(r['table']),
                'to': str(r['to']),
                'on_delete': str(r['on_delete']),
            }
            for r in conn.execute(f'PRAGMA foreign_key_list("{tbl_name}");').fetchall()
        ]
        idxs = [
            {'name': str(r['name']), 'unique': bool(r['unique'])}
            for r in conn.execute(f'PRAGMA index_list("{tbl_name}");').fetchall()
        ]

        # Check duplicate unique values inside source
        for ucol in spec.unique_cols:
            if ucol in col_names:
                dup = conn.execute(
                    f'SELECT COUNT(*) FROM (SELECT "{ucol}" FROM "{tbl_name}" WHERE "{ucol}" IS NOT NULL GROUP BY "{ucol}" HAVING COUNT(*) > 1);'
                ).fetchone()[0]
                if int(dup) > 0:
                    duplicate_warnings.append(f'{tbl_name}.{ucol}: {dup} duplicate value group(s)')

        if tbl_name == 'crawl_jobs' and 'status' in col_names and 'urls_hash' in col_names:
            active_cnt = int(
                conn.execute(
                    "SELECT COUNT(*) FROM crawl_jobs WHERE status IN ('running', 'cancel_requested');"
                ).fetchone()[0]
            )
            if active_cnt > 1:
                active_job_conflicts.append(
                    f'crawl_jobs has {active_cnt} rows in running/cancel_requested (violates PG idx_crawl_jobs_single_active)'
                )
            dup_active_hash = int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM (
                      SELECT urls_hash FROM crawl_jobs
                      WHERE status IN ('queued', 'running', 'cancel_requested')
                      GROUP BY urls_hash HAVING COUNT(*) > 1
                    );
                    """
                ).fetchone()[0]
            )
            if dup_active_hash > 0:
                active_job_conflicts.append(
                    f'crawl_jobs has {dup_active_hash} duplicate active/queued urls_hash group(s) (violates PG idx_crawl_jobs_unique_active_urls_hash)'
                )

        tables[tbl_name] = {
            'columns': cols,
            'optional_missing_columns': optional_missing,
            'unexpected_columns': unexpected_cols,
            'foreign_keys': fks,
            'indexes': idxs,
            'row_count': cnt,
        }

    # Global FK integrity check on SQLite source
    fk_check_rows = conn.execute('PRAGMA foreign_key_check;').fetchall()
    for r in fk_check_rows:
        tbl = str(r['table'])
        fk_violations[tbl] = fk_violations.get(tbl, 0) + 1

    extra_tables = sorted(present_names - set(MIGRATION_ORDER) - set(SKIPPED_SQLITE_TABLES))
    skipped_present = sorted(present_names & set(SKIPPED_SQLITE_TABLES))

    return {
        'present_tables': sorted(present_names),
        'skipped_tables': skipped_present,
        'missing_tables': missing_tables,
        'extra_tables': extra_tables,
        'column_issues': column_issues,
        'row_counts': row_counts,
        'fk_violations': fk_violations,
        'duplicate_warnings': duplicate_warnings,
        'active_job_conflicts': active_job_conflicts,
        'tables': tables,
        'compatible': not missing_tables and not column_issues and not fk_violations and not duplicate_warnings and not active_job_conflicts,
    }


def inspect_postgres_schema(pg_conn: Any) -> dict[str, Any]:
    """Read-only inspection of the target PostgreSQL schema & migration ledger."""
    with pg_conn.cursor() as cur:
        cur.execute(
            """
            SELECT current_database(), current_schema(), current_user,
                   current_setting('neon.project_id', true),
                   current_setting('neon.branch_id', true),
                   current_setting('server_version');
            """
        )
        ident = cur.fetchone()
        identity = {
            'database': ident[0],
            'schema': ident[1],
            'user': ident[2],
            'neon_project_id': ident[3],
            'neon_branch_id': ident[4],
            'server_version': ident[5],
        }

        cur.execute(
            """
            SELECT table_name, column_name, data_type, udt_name, is_nullable, is_generated
            FROM information_schema.columns
            WHERE table_schema = 'public'
            ORDER BY table_name, ordinal_position;
            """
        )
        pg_cols: dict[str, dict[str, dict[str, Any]]] = {}
        for tname, cname, dtype, udt, is_null, is_gen in cur.fetchall():
            pg_cols.setdefault(tname, {})[cname] = {
                'data_type': dtype,
                'udt_name': udt,
                'is_nullable': is_null == 'YES',
                'is_generated': is_gen == 'ALWAYS',
            }

        missing_tables = [t for t in REQUIRED_PG_TABLES if t not in pg_cols]
        column_issues: list[str] = []
        row_counts: dict[str, int] = {}
        applied_migrations: list[str] = []

        for tname in MIGRATION_ORDER:
            if tname not in pg_cols:
                continue
            spec = TABLE_SPECS[tname]
            expected_insert_cols = {c.name for c in spec.columns}
            actual_cols = set(pg_cols[tname].keys())
            missing_cols = sorted(expected_insert_cols - actual_cols)
            if missing_cols:
                column_issues.append(f'{tname}: missing target columns {missing_cols}')
            for gen_col in spec.pg_generated_omitted:
                if gen_col not in actual_cols:
                    column_issues.append(f'{tname}: missing expected generated column {gen_col}')
            cur.execute(f'SELECT COUNT(*) FROM public."{tname}";')
            row_counts[tname] = int(cur.fetchone()[0])

        if 'schema_migrations' in pg_cols:
            cur.execute('SELECT version FROM public.schema_migrations ORDER BY version ASC;')
            applied_migrations = [str(r[0]).strip() for r in cur.fetchall()]

        missing_migrations = [
            v for v in ('001', '002', '003', '004', '005') if v not in applied_migrations
        ]

    return {
        'identity': identity,
        'present_tables': sorted(pg_cols.keys()),
        'missing_tables': missing_tables,
        'column_issues': column_issues,
        'row_counts': row_counts,
        'applied_migrations': applied_migrations,
        'missing_migrations': missing_migrations,
        'compatible': not missing_tables and not column_issues and not missing_migrations,
    }


def open_postgres_connection(dsn: str, *, readonly: bool = True) -> Any:
    """Lazily import psycopg 3 and connect with explicit SSL & read-only defaults."""
    try:
        import psycopg  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "psycopg 3 is required for live PostgreSQL operations. "
            "Install dependencies from requirements.txt: pip install -r requirements.txt"
        ) from exc

    info = parse_target_dsn_info(dsn)
    if 'sslmode=' not in info['query'].lower():
        raise MigrationSafetyError(
            'Refusing PostgreSQL connection without explicit sslmode (expected sslmode=verify-full).'
        )
    conn = psycopg.connect(dsn, autocommit=False)
    with conn.cursor() as cur:
        cur.execute("SET lock_timeout = '5000ms';")
        cur.execute("SET statement_timeout = '60000ms';")
        if readonly:
            cur.execute('SET default_transaction_read_only = on;')
    return conn


# ---------------------------------------------------------------------------
# Safety Gate Validation
# ---------------------------------------------------------------------------

def validate_live_safety_gates(
    env: Mapping[str, str],
    *,
    confirm_flag: str,
    target_info: dict[str, str],
    pg_identity: Mapping[str, Any],
) -> list[str]:
    """Fail-closed validation before any PostgreSQL write."""
    errors: list[str] = []

    if confirm_flag != CLI_CONFIRM_TOKEN:
        errors.append(f'Missing or invalid --confirm token (expected {CLI_CONFIRM_TOKEN}).')
    if env.get(ENV_ALLOW_TRANSFER, '').strip() != ALLOW_TRANSFER_TOKEN:
        errors.append(f'Environment variable {ENV_ALLOW_TRANSFER} must equal {ALLOW_TRANSFER_TOKEN}.')

    target_env = env.get(ENV_TARGET_LABEL, '').strip().lower()
    if target_env not in ('test', 'staging', 'migration_test'):
        errors.append(
            f'{ENV_TARGET_LABEL} must explicitly identify a non-production target (test, staging, or migration_test).'
        )

    hostname = target_info['hostname']
    if PROD_HOST_TOKEN_RE.search(hostname):
        errors.append('Target hostname contains a production token; transfer blocked.')
    if NEON_POOLER_HOST_RE.search(hostname):
        errors.append('Target hostname is a Neon pooler endpoint; use direct endpoint.')
    if 'sslmode=verify-full' not in target_info['query'].lower():
        errors.append('Target DSN must explicitly enforce sslmode=verify-full.')

    allowed_host = env.get(ENV_EXPECTED_HOST, '').strip().lower()
    if not allowed_host or hostname != allowed_host:
        errors.append(f'Target hostname does not match {ENV_EXPECTED_HOST}.')

    blocked_raw = env.get(ENV_BLOCKED_HOSTS, '').strip().lower()
    blocked_hosts = {h.strip() for h in blocked_raw.split(',') if h.strip()}
    if not blocked_hosts:
        errors.append(f'{ENV_BLOCKED_HOSTS} must list blocked production hostnames.')
    elif hostname in blocked_hosts:
        errors.append(f'Target hostname is explicitly blocked by {ENV_BLOCKED_HOSTS}.')

    expected_db = env.get(ENV_EXPECTED_PG_DB, '').strip()
    if not expected_db or str(pg_identity.get('database')) != expected_db:
        errors.append(f'Connected database does not match {ENV_EXPECTED_PG_DB}.')

    expected_proj = env.get(ENV_EXPECTED_NEON_PROJECT_ID, '').strip()
    if not expected_proj or str(pg_identity.get('neon_project_id') or '') != expected_proj:
        errors.append(f'Connected Neon project ID does not match {ENV_EXPECTED_NEON_PROJECT_ID}.')

    expected_branch = env.get(ENV_EXPECTED_NEON_BRANCH_ID, '').strip()
    if not expected_branch or str(pg_identity.get('neon_branch_id') or '') != expected_branch:
        errors.append(f'Connected Neon branch ID does not match {ENV_EXPECTED_NEON_BRANCH_ID}.')

    if not env.get(ENV_BACKUP_VERIFIED_REF, '').strip():
        errors.append(f'{ENV_BACKUP_VERIFIED_REF} is required to confirm a verified pre-migration backup/snapshot.')

    return errors


# ---------------------------------------------------------------------------
# Checkpoint Management (Resumable Bounded Batches)
# ---------------------------------------------------------------------------

def load_checkpoint(path: Optional[Path]) -> dict[str, Any]:
    if path is None or not path.exists():
        return {'completed_pks': {}, 'updated_at': None}
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or not isinstance(data.get('completed_pks'), dict):
        raise MigrationSafetyError(f'Corrupt checkpoint file: {path}')
    return data


def save_checkpoint(path: Optional[Path], state: dict[str, Any]) -> None:
    if path is None:
        return
    state['updated_at'] = datetime.now(timezone.utc).isoformat()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True), encoding='utf-8')
    tmp.replace(path)


# ---------------------------------------------------------------------------
# Dry-Run & Bounded-Batch Transfer Engine
# ---------------------------------------------------------------------------

def build_transfer_plan(sqlite_conn: sqlite3.Connection) -> dict[str, Any]:
    """Validate every source row offline and produce a secret-free execution plan."""
    inspection = inspect_sqlite_schema(sqlite_conn)
    table_plans: dict[str, Any] = {}
    validation_errors: list[dict[str, Any]] = []

    for tbl_name in MIGRATION_ORDER:
        if tbl_name in inspection['missing_tables']:
            table_plans[tbl_name] = {'source_rows': 0, 'valid_rows': 0, 'invalid_rows': 0}
            continue
        spec = TABLE_SPECS[tbl_name]
        available_cols = {c['name'] for c in inspection['tables'][tbl_name]['columns']}
        valid = 0
        invalid = 0
        rows = sqlite_conn.execute(f'SELECT * FROM "{tbl_name}" ORDER BY "{spec.pk}" ASC;').fetchall()
        for r in rows:
            try:
                convert_sqlite_row(spec, dict(r), available_cols)
                valid += 1
            except (RowConversionError, SchemaCompatibilityError) as exc:
                invalid += 1
                if len(validation_errors) < 50:
                    validation_errors.append({
                        'table': tbl_name,
                        'pk': str(r[spec.pk]),
                        'error': redact_secrets(str(exc)),
                    })
        table_plans[tbl_name] = {
            'source_rows': len(rows),
            'valid_rows': valid,
            'invalid_rows': invalid,
        }

    return {
        'schema_inspection': inspection,
        'table_plans': table_plans,
        'validation_errors': validation_errors,
        'ready_for_dry_run_ok': bool(inspection['compatible']) and not validation_errors,
    }


def _find_target_conflict(
    cur: Any,
    spec: TableSpec,
    converted: Mapping[str, Any],
) -> tuple[str, Optional[dict[str, Any]]]:
    """
    Classify target state for a row WITHOUT overwriting existing PostgreSQL rows:
      - ('none', None): safe to insert
      - ('identical', row_dict): PK already exists with identical canonical digest -> skip safely
      - ('conflict', detail): PK or UNIQUE column collides with different data -> conflict (abort/skip per policy)
    """
    cols_sql = ', '.join(f'"{c.name}"' for c in spec.columns)
    cur.execute(
        f'SELECT {cols_sql} FROM public."{spec.name}" WHERE "{spec.pk}" = %s;',
        (converted[spec.pk],),
    )
    existing_pk = cur.fetchone()
    if existing_pk is not None:
        existing_map = {c.name: existing_pk[idx] for idx, c in enumerate(spec.columns)}
        if row_digest(spec, existing_map) == row_digest(spec, converted):
            return 'identical', None
        return 'conflict', {'reason': 'pk_value_mismatch', 'pk': str(converted[spec.pk])}

    for ucol in spec.unique_cols:
        uval = converted.get(ucol)
        if uval is None:
            continue
        cur.execute(
            f'SELECT "{spec.pk}" FROM public."{spec.name}" WHERE "{ucol}" = %s;',
            (uval,),
        )
        other = cur.fetchone()
        if other is not None:
            return 'conflict', {
                'reason': f'unique_collision:{ucol}',
                'pk': str(converted[spec.pk]),
                'existing_pk': str(other[0]),
            }

    if spec.name == 'crawl_jobs':
        status = converted['status']
        if status in ACTIVE_JOB_STATUSES:
            cur.execute(
                "SELECT id FROM public.crawl_jobs WHERE status IN ('running', 'cancel_requested') LIMIT 1;"
            )
            active = cur.fetchone()
            if active is not None:
                return 'conflict', {
                    'reason': 'single_active_job_constraint',
                    'pk': str(converted[spec.pk]),
                    'existing_pk': str(active[0]),
                }
        if status in ACTIVE_OR_QUEUED_JOB_STATUSES:
            cur.execute(
                "SELECT id FROM public.crawl_jobs WHERE urls_hash = %s AND status IN ('queued', 'running', 'cancel_requested') LIMIT 1;",
                (converted['urls_hash'],),
            )
            dup_hash = cur.fetchone()
            if dup_hash is not None:
                return 'conflict', {
                    'reason': 'active_urls_hash_constraint',
                    'pk': str(converted[spec.pk]),
                    'existing_pk': str(dup_hash[0]),
                }

    return 'none', None


def _format_pg_param(col: ColumnSpec, val: Any) -> Any:
    if val is None:
        return None
    if col.pg_type in ('jsonb_array', 'jsonb_object', 'jsonb_any'):
        return json.dumps(val, ensure_ascii=False)
    return val


def execute_transfer(
    sqlite_conn: sqlite3.Connection,
    pg_conn: Any,
    *,
    batch_size: int = 100,
    checkpoint_path: Optional[Path] = None,
    stop_on_conflict: bool = True,
    fail_after_inserts: Optional[int] = None,
) -> dict[str, Any]:
    """
    Non-destructive bounded-batch transfer into PostgreSQL.
    Never updates or deletes existing PostgreSQL rows; never modifies SQLite source.
    `fail_after_inserts` exists solely for deterministic interruption/resumability testing.
    """
    if batch_size < 1 or batch_size > 1000:
        raise MigrationSafetyError('batch_size must be between 1 and 1000.')

    plan = build_transfer_plan(sqlite_conn)
    if not plan['ready_for_dry_run_ok']:
        raise SchemaCompatibilityError(
            'Source SQLite schema or rows failed pre-transfer validation; aborting before writes.'
        )

    checkpoint = load_checkpoint(checkpoint_path)
    completed_map: dict[str, list[str]] = checkpoint.setdefault('completed_pks', {})

    stats: dict[str, Any] = {
        'started_at': datetime.now(timezone.utc).isoformat(),
        'tables': {},
        'conflicts': [],
        'total_inserted': 0,
        'total_skipped': 0,
        'total_conflicts': 0,
        'status': 'completed',
    }

    inserted_counter = 0

    for tbl_name in MIGRATION_ORDER:
        spec = TABLE_SPECS[tbl_name]
        available_cols = {c['name'] for c in plan['schema_inspection']['tables'][tbl_name]['columns']}
        done_pks = set(str(x) for x in completed_map.get(tbl_name, []))
        tbl_stats = {'inserted': 0, 'skipped': 0, 'conflicts': 0, 'failed': 0}

        col_names = [c.name for c in spec.columns]
        placeholders = [
            f'%s::jsonb' if c.pg_type.startswith('jsonb') else ('%s::uuid' if c.pg_type == 'uuid' else '%s')
            for c in spec.columns
        ]
        insert_sql = (
            f'INSERT INTO public."{spec.name}" ({", ".join(chr(34) + n + chr(34) for n in col_names)}) '
            f'VALUES ({", ".join(placeholders)});'
        )

        rows = sqlite_conn.execute(f'SELECT * FROM "{tbl_name}" ORDER BY "{spec.pk}" ASC;').fetchall()
        for start in range(0, len(rows), batch_size):
            batch = rows[start:start + batch_size]
            batch_done_pks: list[str] = []
            try:
                with pg_conn.cursor() as cur:
                    for raw_row in batch:
                        pk_str = str(raw_row[spec.pk])
                        if pk_str in done_pks:
                            tbl_stats['skipped'] += 1
                            stats['total_skipped'] += 1
                            continue

                        converted = convert_sqlite_row(spec, dict(raw_row), available_cols)
                        state, detail = _find_target_conflict(cur, spec, converted)
                        if state == 'identical':
                            tbl_stats['skipped'] += 1
                            stats['total_skipped'] += 1
                            batch_done_pks.append(pk_str)
                            continue
                        if state == 'conflict':
                            tbl_stats['conflicts'] += 1
                            stats['total_conflicts'] += 1
                            stats['conflicts'].append({'table': tbl_name, **(detail or {})})
                            if stop_on_conflict:
                                pg_conn.rollback()
                                stats['status'] = 'blocked_conflict'
                                stats['tables'][tbl_name] = tbl_stats
                                stats['finished_at'] = datetime.now(timezone.utc).isoformat()
                                save_checkpoint(checkpoint_path, checkpoint)
                                return stats
                            continue

                        params = [_format_pg_param(c, converted[c.name]) for c in spec.columns]
                        cur.execute(insert_sql, params)
                        tbl_stats['inserted'] += 1
                        stats['total_inserted'] += 1
                        inserted_counter += 1
                        batch_done_pks.append(pk_str)

                        if fail_after_inserts is not None and inserted_counter >= fail_after_inserts:
                            pg_conn.commit()
                            done_pks.update(batch_done_pks)
                            completed_map[tbl_name] = sorted(done_pks)
                            save_checkpoint(checkpoint_path, checkpoint)
                            stats['status'] = 'interrupted'
                            stats['tables'][tbl_name] = tbl_stats
                            stats['finished_at'] = datetime.now(timezone.utc).isoformat()
                            raise RuntimeError(
                                f'Simulated interruption after {inserted_counter} inserted row(s).'
                            )

                pg_conn.commit()
                done_pks.update(batch_done_pks)
                completed_map[tbl_name] = sorted(done_pks)
                save_checkpoint(checkpoint_path, checkpoint)
            except Exception:
                try:
                    pg_conn.rollback()
                except Exception:
                    pass
                raise

        # Advance BIGSERIAL sequence safely after preserving explicit BIGINT IDs
        if spec.sequence_name and (tbl_stats['inserted'] > 0 or tbl_stats['skipped'] > 0):
            with pg_conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT setval(
                      %s,
                      COALESCE((SELECT MAX("{spec.pk}") FROM public."{spec.name}"), 1),
                      EXISTS (SELECT 1 FROM public."{spec.name}")
                    );
                    """,
                    (spec.sequence_name,),
                )
            pg_conn.commit()

        stats['tables'][tbl_name] = tbl_stats

    stats['finished_at'] = datetime.now(timezone.utc).isoformat()
    return stats


# ---------------------------------------------------------------------------
# Verification & Rollback Plan
# ---------------------------------------------------------------------------

def verify_source_vs_target(sqlite_conn: sqlite3.Connection, pg_conn: Any) -> dict[str, Any]:
    """Compare row counts, primary keys, relationship integrity, and canonical row digests."""
    results: dict[str, Any] = {'tables': {}, 'overall_status': 'PASS'}
    sqlite_info = inspect_sqlite_schema(sqlite_conn)

    with pg_conn.cursor() as cur:
        for tbl_name in MIGRATION_ORDER:
            if tbl_name in sqlite_info['missing_tables']:
                results['tables'][tbl_name] = {'status': 'FAIL', 'reason': 'missing_in_sqlite'}
                results['overall_status'] = 'FAIL'
                continue
            spec = TABLE_SPECS[tbl_name]
            available_cols = {c['name'] for c in sqlite_info['tables'][tbl_name]['columns']}
            src_rows = sqlite_conn.execute(f'SELECT * FROM "{tbl_name}" ORDER BY "{spec.pk}" ASC;').fetchall()
            src_map: dict[str, str] = {}
            for r in src_rows:
                conv = convert_sqlite_row(spec, dict(r), available_cols)
                src_map[str(conv[spec.pk])] = row_digest(spec, conv)

            cols_sql = ', '.join(f'"{c.name}"' for c in spec.columns)
            cur.execute(f'SELECT {cols_sql} FROM public."{tbl_name}" ORDER BY "{spec.pk}" ASC;')
            tgt_map: dict[str, str] = {}
            for tr in cur.fetchall():
                tdict = {c.name: tr[idx] for idx, c in enumerate(spec.columns)}
                tgt_map[str(tdict[spec.pk])] = row_digest(spec, tdict)

            missing_pks = sorted(set(src_map.keys()) - set(tgt_map.keys()))
            mismatched_digests = sorted(
                pk for pk in set(src_map.keys()) & set(tgt_map.keys())
                if src_map[pk] != tgt_map[pk]
            )
            extra_target_pks = sorted(set(tgt_map.keys()) - set(src_map.keys()))

            status = 'PASS'
            if missing_pks or mismatched_digests:
                status = 'FAIL'
                results['overall_status'] = 'FAIL'

            results['tables'][tbl_name] = {
                'status': status,
                'source_count': len(src_map),
                'target_count': len(tgt_map),
                'missing_in_target_count': len(missing_pks),
                'mismatched_digest_count': len(mismatched_digests),
                'extra_in_target_count': len(extra_target_pks),
            }

        # Verify FK integrity in target
        fk_errors: list[str] = []
        for tbl_name, spec in TABLE_SPECS.items():
            for fk_col, ref_tbl, ref_col in spec.foreign_keys:
                cur.execute(
                    f"""
                    SELECT COUNT(*) FROM public."{tbl_name}" child
                    LEFT JOIN public."{ref_tbl}" parent ON parent."{ref_col}" = child."{fk_col}"
                    WHERE child."{fk_col}" IS NOT NULL AND parent."{ref_col}" IS NULL;
                    """
                )
                orphans = int(cur.fetchone()[0])
                if orphans > 0:
                    fk_errors.append(f'{tbl_name}.{fk_col} -> {ref_tbl}.{ref_col}: {orphans} orphan(s)')
        results['fk_orphans'] = fk_errors
        if fk_errors:
            results['overall_status'] = 'FAIL'

    return results


def build_rollback_plan(sqlite_path: str, checkpoint_path: Optional[Path] = None) -> dict[str, Any]:
    """Generate a non-destructive recovery plan. Never deletes migrated data automatically."""
    checkpoint_summary = {}
    if checkpoint_path and checkpoint_path.exists():
        cp = load_checkpoint(checkpoint_path)
        checkpoint_summary = {
            t: len(pks) for t, pks in cp.get('completed_pks', {}).items()
        }
    return {
        'mode': 'non_destructive_recovery_plan',
        'source_sqlite_path': str(sqlite_path),
        'checkpoint_recorded_pks': checkpoint_summary,
        'automatic_deletion': False,
        'steps': [
            '1. Stop any running crawler or migration process targeting the database.',
            '2. Keep the source SQLite database untouched (it was opened read-only and never altered).',
            '3. Compare post-migration row counts using verify_sqlite_postgres_parity.py.',
            '4. Prefer Neon Point-in-Time Restore (PITR) or restoring the pre-migration branch snapshot created before transfer.',
            '5. If restoring a single table is required, create a fresh Neon branch from the pre-migration snapshot and validate before switching any DSN.',
            '6. Never run TRUNCATE, DROP TABLE, or unreviewed DELETE commands against Production.',
            '7. Retain the migration report and checkpoint JSON as audit evidence.',
        ],
    }


def _print_json(payload: dict[str, Any]) -> None:
    print(redact_secrets(json.dumps(payload, indent=2, sort_keys=True, default=str)))


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='VERIQ safe, non-destructive SQLite-to-PostgreSQL migration utility.'
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--inspect', action='store_true', help='Read-only source/target inspection.')
    mode.add_argument('--dry-run', action='store_true', help='Validate all rows without writes.')
    mode.add_argument('--export-report', action='store_true', help='Export secret-free readiness report.')
    mode.add_argument('--migrate', action='store_true', help='Run guarded non-destructive transfer.')
    mode.add_argument('--verify', action='store_true', help='Verify source vs target parity.')
    mode.add_argument('--rollback-plan', action='store_true', help='Output non-destructive recovery plan.')

    parser.add_argument('--sqlite-path', required=True, help='Path to local source SQLite file (read-only).')
    parser.add_argument('--checkpoint', default=None, help='Optional JSON checkpoint file for resumable transfer.')
    parser.add_argument('--report-out', default=None, help='Optional path to write JSON readiness report.')
    parser.add_argument('--batch-size', type=int, default=100, help='Rows per transaction batch (1..1000).')
    parser.add_argument('--confirm', default='', help=f'Explicit confirmation token: {CLI_CONFIRM_TOKEN}')
    parser.add_argument('--check-target', action='store_true', help='Also inspect target PG (read-only) during --inspect/--export-report.')
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    checkpoint_path = Path(args.checkpoint) if args.checkpoint else None

    if args.rollback_plan:
        _print_json(build_rollback_plan(args.sqlite_path, checkpoint_path))
        return 0

    sqlite_conn = open_sqlite_readonly(args.sqlite_path)
    pg_conn = None
    try:
        if args.inspect:
            report: dict[str, Any] = {'mode': 'inspect', 'sqlite': inspect_sqlite_schema(sqlite_conn)}
            if args.check_target:
                dsn = os.environ.get(ENV_TARGET_DSN, '')
                info = parse_target_dsn_info(dsn)
                pg_conn = open_postgres_connection(dsn, readonly=True)
                report['target_routing'] = {k: info[k] for k in ('hostname', 'port', 'database')}
                report['postgres'] = inspect_postgres_schema(pg_conn)
            _print_json(report)
            return 0 if report['sqlite']['compatible'] else 1

        if args.dry_run or args.export_report:
            plan = build_transfer_plan(sqlite_conn)
            payload: dict[str, Any] = {
                'mode': 'export-report' if args.export_report else 'dry-run',
                'generated_at': datetime.now(timezone.utc).isoformat(),
                'source_sqlite_path': str(args.sqlite_path),
                'writes_performed': False,
                'browser_local_storage_note': (
                    'Browser localStorage key veriq_local_history_v1 is NOT part of SQLite '
                    'and is intentionally excluded from crawler table transfers.'
                ),
                **plan,
            }
            if args.check_target:
                dsn = os.environ.get(ENV_TARGET_DSN, '')
                info = parse_target_dsn_info(dsn)
                pg_conn = open_postgres_connection(dsn, readonly=True)
                payload['target_routing'] = {k: info[k] for k in ('hostname', 'port', 'database')}
                payload['postgres'] = inspect_postgres_schema(pg_conn)
            if args.report_out:
                out_path = Path(args.report_out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(
                    redact_secrets(json.dumps(payload, indent=2, sort_keys=True, default=str)),
                    encoding='utf-8',
                )
            _print_json(payload)
            return 0 if plan['ready_for_dry_run_ok'] else 1

        if args.verify:
            dsn = os.environ.get(ENV_TARGET_DSN, '')
            parse_target_dsn_info(dsn)
            pg_conn = open_postgres_connection(dsn, readonly=True)
            result = verify_source_vs_target(sqlite_conn, pg_conn)
            _print_json({'mode': 'verify', **result})
            return 0 if result['overall_status'] == 'PASS' else 1

        if args.migrate:
            dsn = os.environ.get(ENV_TARGET_DSN, '')
            info = parse_target_dsn_info(dsn)
            pg_conn = open_postgres_connection(dsn, readonly=False)
            pg_info = inspect_postgres_schema(pg_conn)
            gate_errors = validate_live_safety_gates(
                os.environ,
                confirm_flag=args.confirm,
                target_info=info,
                pg_identity=pg_info['identity'],
            )
            if not pg_info['compatible']:
                gate_errors.append('Target PostgreSQL schema or migration ledger 001..005 is incomplete.')
            if gate_errors:
                pg_conn.rollback()
                _print_json({'mode': 'migrate', 'status': 'BLOCKED', 'errors': gate_errors})
                return 2
            stats = execute_transfer(
                sqlite_conn,
                pg_conn,
                batch_size=args.batch_size,
                checkpoint_path=checkpoint_path,
                stop_on_conflict=True,
            )
            _print_json({'mode': 'migrate', **stats})
            return 0 if stats['status'] == 'completed' else 1

        return 1
    except Exception as exc:
        _print_json({'status': 'ERROR', 'error': redact_secrets(str(exc))})
        return 1
    finally:
        if pg_conn is not None:
            try:
                pg_conn.close()
            except Exception:
                pass
        sqlite_conn.close()


if __name__ == '__main__':
    sys.exit(main())
