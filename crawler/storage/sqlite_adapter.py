from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Optional

from crawler.models import (
    MAX_PILOT_CONTENT_CHARS,
    MAX_PILOT_DOCUMENTS,
    MAX_PUBLIC_EXCERPT_CHARS,
    CrawlDomain,
    CrawledDocument,
    CrawlRunStats,
    CrawlUrl,
    CrawlUrlStatus,
    FrontierMetrics,
    SearchHit,
)
from crawler.normalization import normalize_for_search
from crawler.redaction import (
    sanitize_audit_actor,
    sanitize_audit_target_id,
    sanitize_audit_text_field,
)
from crawler.retry import utc_now, utc_now_iso
from crawler.storage.base import CrawlerStorageAdapter


def _format_sqlite_job_stats_detail(stats_json_str: Optional[str], error_code: Optional[str]) -> str:
    inserted = 0
    fetched = 0
    if stats_json_str:
        try:
            parsed = json.loads(stats_json_str)
            if isinstance(parsed, dict):
                inserted = int(parsed.get('documents_inserted', 0) or 0)
                fetched = int(parsed.get('pages_fetched', 0) or 0)
        except Exception:
            pass
    return f'inserted={inserted},fetched={fetched},error={error_code or "none"}'


def _validate_document_invariants(doc: CrawledDocument) -> None:
    if not doc.extracted_text or len(doc.extracted_text) > MAX_PILOT_CONTENT_CHARS:
        raise ValueError(
            f'extracted_text length must be between 1 and {MAX_PILOT_CONTENT_CHARS} characters'
        )
    if not doc.normalized_text or len(doc.normalized_text) > MAX_PILOT_CONTENT_CHARS:
        raise ValueError(
            f'normalized_text length must be between 1 and {MAX_PILOT_CONTENT_CHARS} characters'
        )
    if len(doc.excerpt) > MAX_PUBLIC_EXCERPT_CHARS:
        raise ValueError(
            f'excerpt length must be <= {MAX_PUBLIC_EXCERPT_CHARS} characters'
        )
    if doc.publication_date is not None and not doc.publication_date_source:
        raise ValueError('publication_date requires publication_date_source metadata')


def _row_to_crawl_url(row: sqlite3.Row) -> CrawlUrl:
    keys = row.keys()
    return CrawlUrl(
        id=int(row['id']),
        domain_id=int(row['domain_id']),
        canonical_url=str(row['canonical_url']),
        url_hash=str(row['url_hash']),
        discovered_from_url=row['discovered_from_url'],
        depth=int(row['depth']),
        status=row['status'],
        http_status=int(row['http_status']) if row['http_status'] is not None else None,
        content_type=row['content_type'],
        etag=row['etag'],
        last_modified_header=row['last_modified_header'],
        retry_count=int(row['retry_count']),
        attempt_count=int(row['attempt_count']) if 'attempt_count' in keys and row['attempt_count'] is not None else int(row['retry_count']),
        last_error_code=row['last_error_code'],
        error_category=row['error_category'] if 'error_category' in keys else None,
        last_crawled_at=row['last_crawled_at'],
        last_attempt_at=row['last_attempt_at'] if 'last_attempt_at' in keys else None,
        next_retry_at=row['next_retry_at'] if 'next_retry_at' in keys else None,
        lease_owner=row['lease_owner'] if 'lease_owner' in keys else None,
        lease_expires_at=row['lease_expires_at'] if 'lease_expires_at' in keys else None,
        last_heartbeat_at=row['last_heartbeat_at'] if 'last_heartbeat_at' in keys else None,
        job_id=row['job_id'] if 'job_id' in keys else None,
        priority=int(row['priority']) if 'priority' in keys and row['priority'] is not None else 100,
    )


class SqliteTemporaryStorageAdapter(CrawlerStorageAdapter):
    """
    Temporary local SQLite adapter for Phase 1/2 testing without PostgreSQL credentials.
    Mirrors the PostgreSQL schema (crawl_domains, crawl_urls, documents, crawl_runs,
    crawl_jobs, crawler_workers) and supports local file paths or ':memory:'.
    """

    backend_name = 'sqlite-temporary'

    def __init__(self, db_path: str = 'data/veriq_crawler_temp.sqlite3') -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        if db_path != ':memory:':
            parent = Path(db_path).parent
            if str(parent):
                os.makedirs(parent, exist_ok=True)
        self._conn = sqlite3.connect(db_path, timeout=10.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute('PRAGMA foreign_keys = ON;')
        if db_path != ':memory:':
            self._conn.execute('PRAGMA journal_mode = WAL;')
            self._conn.execute('PRAGMA busy_timeout = 5000;')
        self._fts5_enabled = False

    def _begin_immediate(self) -> None:
        for attempt in range(30):
            try:
                self._conn.execute('BEGIN IMMEDIATE;')
                return
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if ('locked' in msg or 'busy' in msg) and attempt < 29:
                    time.sleep(min(0.05, 0.004 * (attempt + 1)))
                    continue
                raise

    def initialize(self) -> None:
        with self._lock:
            self._conn.executescript(
                f"""
                CREATE TABLE IF NOT EXISTS crawl_domains (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  domain TEXT NOT NULL UNIQUE,
                  display_name TEXT NOT NULL,
                  base_url TEXT NOT NULL,
                  category_hint TEXT NOT NULL CHECK (
                    category_hint IN (
                      'Government & Official',
                      'Academic & Scientific',
                      'International Organization',
                      'Reputable Journalism',
                      'Policy & Think Tank',
                      'Other Web Source'
                    )
                  ),
                  primary_language TEXT NOT NULL DEFAULT 'en' CHECK (primary_language IN ('bn', 'en', 'bilingual')),
                  is_enabled INTEGER NOT NULL DEFAULT 1,
                  crawl_delay_ms INTEGER NOT NULL DEFAULT 2000 CHECK (crawl_delay_ms >= 500),
                  max_pages_per_run INTEGER NOT NULL DEFAULT 100 CHECK (max_pages_per_run BETWEEN 1 AND {MAX_PILOT_DOCUMENTS}),
                  robots_checked_at TEXT,
                  robots_allowed INTEGER NOT NULL DEFAULT 1,
                  copyright_policy TEXT NOT NULL DEFAULT 'excerpt_and_index_only',
                  authority_score INTEGER NOT NULL DEFAULT 50 CHECK (authority_score BETWEEN 0 AND 100),
                  notes TEXT,
                  created_at TEXT NOT NULL DEFAULT (datetime('now')),
                  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                );

                CREATE TABLE IF NOT EXISTS crawl_urls (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  domain_id INTEGER NOT NULL REFERENCES crawl_domains(id) ON DELETE RESTRICT,
                  canonical_url TEXT NOT NULL UNIQUE,
                  url_hash TEXT NOT NULL UNIQUE CHECK (length(url_hash) = 64),
                  discovered_from_url TEXT,
                  depth INTEGER NOT NULL DEFAULT 0 CHECK (depth >= 0 AND depth <= 10),
                  status TEXT NOT NULL DEFAULT 'pending' CHECK (
                    status IN (
                      'pending', 'queued', 'processing', 'retry_scheduled',
                      'fetched', 'completed', 'skipped_robots',
                      'skipped_policy', 'failed', 'blocked_ssrf'
                    )
                  ),
                  http_status INTEGER,
                  content_type TEXT,
                  etag TEXT,
                  last_modified_header TEXT,
                  retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
                  attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
                  last_error_code TEXT,
                  error_category TEXT,
                  last_crawled_at TEXT,
                  last_attempt_at TEXT,
                  next_retry_at TEXT,
                  lease_owner TEXT,
                  lease_expires_at TEXT,
                  last_heartbeat_at TEXT,
                  job_id TEXT,
                  priority INTEGER NOT NULL DEFAULT 100,
                  created_at TEXT NOT NULL DEFAULT (datetime('now')),
                  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                );

                CREATE INDEX IF NOT EXISTS idx_sqlite_crawl_urls_domain_status
                  ON crawl_urls (domain_id, status);

                CREATE TABLE IF NOT EXISTS crawler_workers (
                  worker_id TEXT PRIMARY KEY,
                  pid INTEGER,
                  status TEXT NOT NULL DEFAULT 'idle' CHECK (status IN ('starting', 'idle', 'running', 'stopping', 'stopped')),
                  active_tasks INTEGER NOT NULL DEFAULT 0 CHECK (active_tasks >= 0),
                  max_concurrency INTEGER NOT NULL DEFAULT 1 CHECK (max_concurrency >= 1),
                  last_heartbeat_at TEXT NOT NULL DEFAULT (datetime('now')),
                  last_successful_processing_at TEXT,
                  started_at TEXT NOT NULL DEFAULT (datetime('now')),
                  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                );
                """
            )
            self._migrate_crawl_urls_table_if_needed()
            self._conn.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_sqlite_crawl_urls_frontier_eligible
                  ON crawl_urls (status, next_retry_at, priority, created_at);

                CREATE INDEX IF NOT EXISTS idx_sqlite_crawl_urls_processing_lease
                  ON crawl_urls (status, lease_expires_at, lease_owner);

                CREATE INDEX IF NOT EXISTS idx_sqlite_crawl_urls_job_id
                  ON crawl_urls (job_id);
                """
            )

            self._conn.executescript(
                f"""
                CREATE TABLE IF NOT EXISTS documents (
                  id TEXT PRIMARY KEY,
                  domain_id INTEGER NOT NULL REFERENCES crawl_domains(id) ON DELETE RESTRICT,
                  crawl_url_id INTEGER UNIQUE REFERENCES crawl_urls(id) ON DELETE SET NULL,
                  canonical_url TEXT NOT NULL UNIQUE,
                  url_hash TEXT NOT NULL UNIQUE CHECK (length(url_hash) = 64),
                  doi TEXT,
                  fetched_url TEXT,
                  title_original TEXT NOT NULL CHECK (length(trim(title_original)) >= 1),
                  title_normalized TEXT NOT NULL CHECK (length(trim(title_normalized)) >= 1),
                  publisher TEXT,
                  authors_json TEXT NOT NULL DEFAULT '[]',
                  metadata_json TEXT,
                  domain TEXT NOT NULL,
                  category_hint TEXT NOT NULL CHECK (
                    category_hint IN (
                      'Government & Official',
                      'Academic & Scientific',
                      'International Organization',
                      'Reputable Journalism',
                      'Policy & Think Tank',
                      'Other Web Source'
                    )
                  ),
                  language TEXT NOT NULL CHECK (language IN ('bn', 'en', 'mixed')),
                  publication_date TEXT,
                  publication_date_raw TEXT,
                  publication_date_source TEXT CHECK (
                    publication_date_source IS NULL OR
                    publication_date_source IN (
                      'meta_tag', 'json_ld', 'rss_feed', 'html_time', 'http_header', 'doi_metadata'
                    )
                  ),
                  excerpt TEXT NOT NULL DEFAULT '' CHECK (length(excerpt) <= {MAX_PUBLIC_EXCERPT_CHARS}),
                  extracted_text TEXT NOT NULL CHECK (length(extracted_text) BETWEEN 1 AND {MAX_PILOT_CONTENT_CHARS}),
                  normalized_text TEXT NOT NULL CHECK (length(normalized_text) BETWEEN 1 AND {MAX_PILOT_CONTENT_CHARS}),
                  content_depth TEXT NOT NULL DEFAULT 'full_text' CHECK (content_depth IN ('full_text', 'snippet')),
                  content_format TEXT NOT NULL DEFAULT 'html_article' CHECK (content_format IN ('html_article', 'pdf_document')),
                  word_count INTEGER NOT NULL DEFAULT 0 CHECK (word_count >= 0),
                  content_sha256 TEXT NOT NULL UNIQUE CHECK (length(content_sha256) = 64),
                  simhash64 INTEGER,
                  authority_tier INTEGER NOT NULL DEFAULT 50 CHECK (authority_tier BETWEEN 0 AND 100),
                  is_indexable INTEGER NOT NULL DEFAULT 1,
                  fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
                  created_at TEXT NOT NULL DEFAULT (datetime('now')),
                  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                  CHECK (publication_date IS NULL OR publication_date_source IS NOT NULL)
                );

                CREATE INDEX IF NOT EXISTS idx_sqlite_documents_domain
                  ON documents (domain_id);

                CREATE INDEX IF NOT EXISTS idx_sqlite_documents_language
                  ON documents (language);

                CREATE TABLE IF NOT EXISTS crawl_runs (
                  id TEXT PRIMARY KEY,
                  run_label TEXT NOT NULL DEFAULT 'pilot',
                  status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'aborted', 'failed')),
                  max_documents_limit INTEGER NOT NULL DEFAULT {MAX_PILOT_DOCUMENTS} CHECK (max_documents_limit BETWEEN 1 AND {MAX_PILOT_DOCUMENTS}),
                  pages_fetched INTEGER NOT NULL DEFAULT 0 CHECK (pages_fetched >= 0),
                  documents_inserted INTEGER NOT NULL DEFAULT 0 CHECK (documents_inserted >= 0),
                  documents_updated INTEGER NOT NULL DEFAULT 0 CHECK (documents_updated >= 0),
                  duplicates_skipped INTEGER NOT NULL DEFAULT 0 CHECK (duplicates_skipped >= 0),
                  robots_skipped INTEGER NOT NULL DEFAULT 0 CHECK (robots_skipped >= 0),
                  disallowed_domains_skipped INTEGER NOT NULL DEFAULT 0 CHECK (disallowed_domains_skipped >= 0),
                  ssrf_blocked INTEGER NOT NULL DEFAULT 0 CHECK (ssrf_blocked >= 0),
                  skipped_urls_count INTEGER NOT NULL DEFAULT 0 CHECK (skipped_urls_count >= 0),
                  errors_count INTEGER NOT NULL DEFAULT 0 CHECK (errors_count >= 0),
                  notes TEXT,
                  started_at TEXT NOT NULL DEFAULT (datetime('now')),
                  finished_at TEXT
                );

                CREATE TABLE IF NOT EXISTS crawl_jobs (
                  id TEXT PRIMARY KEY,
                  run_label TEXT NOT NULL DEFAULT 'admin-job',
                  status TEXT NOT NULL DEFAULT 'queued' CHECK (
                    status IN ('queued', 'running', 'cancel_requested', 'cancelled', 'completed', 'failed')
                  ),
                  seed_urls_json TEXT NOT NULL,
                  urls_hash TEXT NOT NULL,
                  max_documents INTEGER NOT NULL DEFAULT 25 CHECK (max_documents BETWEEN 1 AND {MAX_PILOT_DOCUMENTS}),
                  max_depth INTEGER NOT NULL DEFAULT 0 CHECK (max_depth BETWEEN 0 AND 2),
                  follow_links INTEGER NOT NULL DEFAULT 0,
                  timeout_sec INTEGER NOT NULL DEFAULT 120 CHECK (timeout_sec BETWEEN 10 AND 600),
                  requested_by TEXT NOT NULL,
                  crawl_run_id TEXT REFERENCES crawl_runs(id) ON DELETE SET NULL,
                  worker_pid INTEGER,
                  stats_json TEXT,
                  error_code TEXT,
                  created_at TEXT NOT NULL DEFAULT (datetime('now')),
                  started_at TEXT,
                  finished_at TEXT,
                  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                );

                CREATE INDEX IF NOT EXISTS idx_sqlite_crawl_jobs_status
                  ON crawl_jobs (status, created_at DESC);

                CREATE TABLE IF NOT EXISTS revoked_tokens (
                  jti TEXT PRIMARY KEY,
                  expires_at TEXT NOT NULL,
                  revoked_at TEXT NOT NULL DEFAULT (datetime('now'))
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                  id TEXT PRIMARY KEY,
                  event_type TEXT NOT NULL,
                  actor TEXT NOT NULL,
                  role TEXT,
                  ip_address TEXT,
                  target_type TEXT,
                  target_id TEXT,
                  status TEXT NOT NULL CHECK (status IN ('success', 'failure', 'blocked')),
                  detail TEXT,
                  created_at TEXT NOT NULL DEFAULT (datetime('now'))
                );

                CREATE INDEX IF NOT EXISTS idx_sqlite_audit_logs_created
                  ON audit_logs (created_at DESC);
                """
            )

            # Safe additive migration for pre-existing Phase 1 SQLite crawl_runs tables
            run_cols = {
                r['name'] for r in self._conn.execute('PRAGMA table_info(crawl_runs)').fetchall()
            }
            if 'disallowed_domains_skipped' not in run_cols:
                self._conn.execute(
                    'ALTER TABLE crawl_runs ADD COLUMN disallowed_domains_skipped INTEGER NOT NULL DEFAULT 0'
                )
            if 'skipped_urls_count' not in run_cols:
                self._conn.execute(
                    'ALTER TABLE crawl_runs ADD COLUMN skipped_urls_count INTEGER NOT NULL DEFAULT 0'
                )

            # Safe additive migration for pre-existing Phase 1/2.3A SQLite documents tables
            doc_cols = {
                r['name'] for r in self._conn.execute('PRAGMA table_info(documents)').fetchall()
            }
            if 'fetched_url' not in doc_cols:
                self._conn.execute('ALTER TABLE documents ADD COLUMN fetched_url TEXT;')
            if 'authors_json' not in doc_cols:
                self._conn.execute(
                    "ALTER TABLE documents ADD COLUMN authors_json TEXT NOT NULL DEFAULT '[]';"
                )
            if 'metadata_json' not in doc_cols:
                self._conn.execute('ALTER TABLE documents ADD COLUMN metadata_json TEXT;')

            try:
                fts_cols = [
                    r['name'] for r in self._conn.execute('PRAGMA table_info(documents_fts)').fetchall()
                ]
                if fts_cols and 'excerpt_normalized' not in fts_cols:
                    self._conn.execute('DROP TABLE documents_fts;')

                self._conn.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS documents_fts USING fts5(
                      doc_id UNINDEXED,
                      title_normalized,
                      excerpt_normalized,
                      normalized_text,
                      tokenize = 'unicode61'
                    );
                    """
                )
                self._fts5_enabled = True
                if fts_cols and 'excerpt_normalized' not in fts_cols:
                    existing_docs = self._conn.execute(
                        'SELECT id, title_normalized, excerpt, normalized_text FROM documents'
                    ).fetchall()
                    for row in existing_docs:
                        self._sync_fts(
                            str(row['id']),
                            str(row['title_normalized']),
                            normalize_for_search(str(row['excerpt'] or '')),
                            str(row['normalized_text']),
                        )
            except sqlite3.OperationalError:
                self._fts5_enabled = False
            self._conn.commit()

    def _migrate_crawl_urls_table_if_needed(self) -> None:
        ddl_row = self._conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'crawl_urls'"
        ).fetchone()
        if ddl_row is None:
            return
        ddl_sql = str(ddl_row['sql'] or '')
        existing_cols = {
            r['name'] for r in self._conn.execute('PRAGMA table_info(crawl_urls)').fetchall()
        }
        needs_check_upgrade = 'retry_scheduled' not in ddl_sql
        if needs_check_upgrade:
            self._conn.commit()
            self._conn.execute('PRAGMA foreign_keys = OFF;')
            try:
                self._begin_immediate()
                self._conn.execute(
                    """
                    CREATE TABLE crawl_urls_phase23a_new (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      domain_id INTEGER NOT NULL REFERENCES crawl_domains(id) ON DELETE RESTRICT,
                      canonical_url TEXT NOT NULL UNIQUE,
                      url_hash TEXT NOT NULL UNIQUE CHECK (length(url_hash) = 64),
                      discovered_from_url TEXT,
                      depth INTEGER NOT NULL DEFAULT 0 CHECK (depth >= 0 AND depth <= 10),
                      status TEXT NOT NULL DEFAULT 'pending' CHECK (
                        status IN (
                          'pending', 'queued', 'processing', 'retry_scheduled',
                          'fetched', 'completed', 'skipped_robots',
                          'skipped_policy', 'failed', 'blocked_ssrf'
                        )
                      ),
                      http_status INTEGER,
                      content_type TEXT,
                      etag TEXT,
                      last_modified_header TEXT,
                      retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
                      attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
                      last_error_code TEXT,
                      error_category TEXT,
                      last_crawled_at TEXT,
                      last_attempt_at TEXT,
                      next_retry_at TEXT,
                      lease_owner TEXT,
                      lease_expires_at TEXT,
                      last_heartbeat_at TEXT,
                      job_id TEXT,
                      priority INTEGER NOT NULL DEFAULT 100,
                      created_at TEXT NOT NULL DEFAULT (datetime('now')),
                      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                    );
                    """
                )
                attempt_expr = 'attempt_count' if 'attempt_count' in existing_cols else 'retry_count'
                self._conn.execute(
                    f"""
                    INSERT INTO crawl_urls_phase23a_new (
                      id, domain_id, canonical_url, url_hash, discovered_from_url, depth,
                      status, http_status, content_type, etag, last_modified_header,
                      retry_count, attempt_count, last_error_code, last_crawled_at, created_at, updated_at
                    )
                    SELECT
                      id, domain_id, canonical_url, url_hash, discovered_from_url, depth,
                      status, http_status, content_type, etag, last_modified_header,
                      retry_count, {attempt_expr}, last_error_code, last_crawled_at, created_at, updated_at
                    FROM crawl_urls;
                    """
                )
                self._conn.execute('DROP TABLE crawl_urls;')
                self._conn.execute('ALTER TABLE crawl_urls_phase23a_new RENAME TO crawl_urls;')
                self._conn.execute(
                    'CREATE INDEX IF NOT EXISTS idx_sqlite_crawl_urls_domain_status ON crawl_urls (domain_id, status);'
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
            finally:
                self._conn.execute('PRAGMA foreign_keys = ON;')
            return

        additive_columns = {
            'attempt_count': 'INTEGER NOT NULL DEFAULT 0',
            'last_attempt_at': 'TEXT',
            'next_retry_at': 'TEXT',
            'error_category': 'TEXT',
            'lease_owner': 'TEXT',
            'lease_expires_at': 'TEXT',
            'last_heartbeat_at': 'TEXT',
            'job_id': 'TEXT',
            'priority': 'INTEGER NOT NULL DEFAULT 100',
        }
        for col, col_def in additive_columns.items():
            if col not in existing_cols:
                self._conn.execute(f'ALTER TABLE crawl_urls ADD COLUMN {col} {col_def};')

    def upsert_domain(self, domain: CrawlDomain) -> int:
        host = domain.domain.lower().removeprefix('www.')
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO crawl_domains (
                  domain, display_name, base_url, category_hint, primary_language,
                  is_enabled, crawl_delay_ms, max_pages_per_run, robots_checked_at,
                  robots_allowed, copyright_policy, authority_score, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                  display_name = excluded.display_name,
                  base_url = excluded.base_url,
                  category_hint = excluded.category_hint,
                  primary_language = excluded.primary_language,
                  is_enabled = excluded.is_enabled,
                  crawl_delay_ms = excluded.crawl_delay_ms,
                  max_pages_per_run = excluded.max_pages_per_run,
                  robots_checked_at = COALESCE(excluded.robots_checked_at, crawl_domains.robots_checked_at),
                  robots_allowed = excluded.robots_allowed,
                  copyright_policy = excluded.copyright_policy,
                  authority_score = excluded.authority_score,
                  notes = COALESCE(excluded.notes, crawl_domains.notes),
                  updated_at = datetime('now');
                """,
                (
                    host,
                    domain.display_name,
                    domain.base_url,
                    domain.category_hint,
                    domain.primary_language,
                    1 if domain.is_enabled else 0,
                    max(500, domain.crawl_delay_ms),
                    min(MAX_PILOT_DOCUMENTS, max(1, domain.max_pages_per_run)),
                    domain.robots_checked_at,
                    1 if domain.robots_allowed else 0,
                    domain.copyright_policy,
                    domain.authority_score,
                    domain.notes,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                'SELECT id FROM crawl_domains WHERE domain = ?',
                (host,),
            ).fetchone()
            assert row is not None
            return int(row['id'])

    def get_domain_by_host(self, domain: str) -> Optional[CrawlDomain]:
        host = domain.lower().removeprefix('www.')
        with self._lock:
            row = self._conn.execute(
                'SELECT * FROM crawl_domains WHERE domain = ?',
                (host,),
            ).fetchone()
            if row is None:
                return None
            return CrawlDomain(
                id=int(row['id']),
                domain=row['domain'],
                display_name=row['display_name'],
                base_url=row['base_url'],
                category_hint=row['category_hint'],
                primary_language=row['primary_language'],
                is_enabled=bool(row['is_enabled']),
                crawl_delay_ms=int(row['crawl_delay_ms']),
                max_pages_per_run=int(row['max_pages_per_run']),
                robots_checked_at=row['robots_checked_at'],
                robots_allowed=bool(row['robots_allowed']),
                copyright_policy=row['copyright_policy'],
                authority_score=int(row['authority_score']),
                notes=row['notes'],
            )

    def record_url_state(self, url_record: CrawlUrl) -> int:
        now_iso = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO crawl_urls (
                  domain_id, canonical_url, url_hash, discovered_from_url, depth,
                  status, http_status, content_type, etag, last_modified_header,
                  retry_count, attempt_count, last_error_code, error_category,
                  last_crawled_at, last_attempt_at, next_retry_at, lease_owner,
                  lease_expires_at, job_id, priority, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, ?), ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(url_hash) DO UPDATE SET
                  status = excluded.status,
                  http_status = excluded.http_status,
                  content_type = COALESCE(excluded.content_type, crawl_urls.content_type),
                  etag = COALESCE(excluded.etag, crawl_urls.etag),
                  last_modified_header = COALESCE(excluded.last_modified_header, crawl_urls.last_modified_header),
                  retry_count = excluded.retry_count,
                  attempt_count = MAX(crawl_urls.attempt_count, excluded.attempt_count),
                  last_error_code = excluded.last_error_code,
                  error_category = COALESCE(excluded.error_category, crawl_urls.error_category),
                  last_crawled_at = ?,
                  next_retry_at = excluded.next_retry_at,
                  lease_owner = excluded.lease_owner,
                  lease_expires_at = excluded.lease_expires_at,
                  updated_at = ?;
                """,
                (
                    url_record.domain_id,
                    url_record.canonical_url,
                    url_record.url_hash,
                    url_record.discovered_from_url,
                    url_record.depth,
                    url_record.status,
                    url_record.http_status,
                    url_record.content_type,
                    url_record.etag,
                    url_record.last_modified_header,
                    url_record.retry_count,
                    max(url_record.attempt_count, url_record.retry_count),
                    url_record.last_error_code,
                    url_record.error_category,
                    url_record.last_crawled_at,
                    now_iso,
                    url_record.last_attempt_at,
                    url_record.next_retry_at,
                    url_record.lease_owner,
                    url_record.lease_expires_at,
                    url_record.job_id,
                    url_record.priority,
                    now_iso,
                    now_iso,
                    now_iso,
                    now_iso,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                'SELECT id FROM crawl_urls WHERE url_hash = ?',
                (url_record.url_hash,),
            ).fetchone()
            assert row is not None
            return int(row['id'])

    def enqueue_frontier_urls(self, items: list[CrawlUrl]) -> dict[str, int]:
        counts = {'inserted': 0, 'already_completed': 0, 'already_existing': 0}
        if not items:
            return counts
        now_iso = utc_now_iso()
        with self._lock:
            self._begin_immediate()
            try:
                for item in items:
                    existing = self._conn.execute(
                        'SELECT id, status FROM crawl_urls WHERE url_hash = ? LIMIT 1',
                        (item.url_hash,),
                    ).fetchone()
                    if existing is not None:
                        st = str(existing['status'])
                        if st in ('fetched', 'completed'):
                            counts['already_completed'] += 1
                        else:
                            counts['already_existing'] += 1
                            if st in ('pending', 'queued') and item.job_id:
                                self._conn.execute(
                                    'UPDATE crawl_urls SET job_id = COALESCE(job_id, ?), updated_at = ? WHERE id = ?',
                                    (item.job_id, now_iso, int(existing['id'])),
                                )
                        continue

                    self._conn.execute(
                        """
                        INSERT INTO crawl_urls (
                          domain_id, canonical_url, url_hash, discovered_from_url, depth,
                          status, retry_count, attempt_count, next_retry_at, job_id, priority,
                          created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            item.domain_id,
                            item.canonical_url,
                            item.url_hash,
                            item.discovered_from_url,
                            item.depth,
                            item.status if item.status in ('pending', 'queued', 'retry_scheduled') else 'pending',
                            item.retry_count,
                            item.attempt_count,
                            item.next_retry_at,
                            item.job_id,
                            item.priority,
                            now_iso,
                            now_iso,
                        ),
                    )
                    counts['inserted'] += 1
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
        return counts

    def _reclaim_expired_leases_tx(self, now_iso: str, max_attempts: int) -> int:
        expired_rows = self._conn.execute(
            """
            SELECT id, attempt_count
            FROM crawl_urls
            WHERE status = 'processing'
              AND lease_expires_at IS NOT NULL
              AND julianday(lease_expires_at) <= julianday(?);
            """,
            (now_iso,),
        ).fetchall()
        reclaimed = 0
        for row in expired_rows:
            attempts = int(row['attempt_count'])
            if attempts >= max_attempts:
                self._conn.execute(
                    """
                    UPDATE crawl_urls SET
                      status = 'failed',
                      last_error_code = 'lease_expired_max_attempts',
                      error_category = 'worker_lease_expired',
                      lease_owner = NULL,
                      lease_expires_at = NULL,
                      next_retry_at = NULL,
                      updated_at = ?
                    WHERE id = ? AND status = 'processing';
                    """,
                    (now_iso, int(row['id'])),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE crawl_urls SET
                      status = 'retry_scheduled',
                      last_error_code = 'lease_expired_recovered',
                      error_category = 'worker_lease_expired',
                      lease_owner = NULL,
                      lease_expires_at = NULL,
                      next_retry_at = ?,
                      updated_at = ?
                    WHERE id = ? AND status = 'processing';
                    """,
                    (now_iso, now_iso, int(row['id'])),
                )
            reclaimed += 1
        return reclaimed

    def reclaim_expired_leases(
        self,
        *,
        max_attempts: int = 3,
        now_iso: Optional[str] = None,
    ) -> int:
        now_str = now_iso or utc_now_iso()
        with self._lock:
            self._begin_immediate()
            try:
                reclaimed = self._reclaim_expired_leases_tx(now_str, max_attempts)
                self._conn.commit()
                return reclaimed
            except Exception:
                self._conn.rollback()
                raise

    def claim_frontier_batch(
        self,
        worker_id: str,
        limit: int = 1,
        *,
        lease_sec: float = 60.0,
        max_attempts: int = 3,
        job_id: Optional[str] = None,
        now_iso: Optional[str] = None,
        include_global_pending: bool = True,
    ) -> list[CrawlUrl]:
        safe_limit = max(1, min(limit, 50))
        base_dt = utc_now() if now_iso is None else datetime.fromisoformat(now_iso.replace('Z', '+00:00'))
        now_str = utc_now_iso(0.0, base=base_dt)
        expires_str = utc_now_iso(max(0.01, lease_sec), base=base_dt)

        with self._lock:
            self._begin_immediate()
            try:
                self._reclaim_expired_leases_tx(now_str, max_attempts)

                sql = """
                    SELECT id
                    FROM crawl_urls
                    WHERE (
                      status IN ('pending', 'queued')
                      OR (
                        status = 'retry_scheduled'
                        AND (next_retry_at IS NULL OR julianday(next_retry_at) <= julianday(?))
                      )
                    )
                """
                params: list[Any] = [now_str]
                if not include_global_pending and job_id is not None:
                    sql += ' AND job_id = ?'
                    params.append(job_id)

                sql += """
                    ORDER BY
                      CASE WHEN ? IS NOT NULL AND job_id = ? THEN 0 ELSE 1 END ASC,
                      priority ASC,
                      COALESCE(next_retry_at, created_at) ASC,
                      id ASC
                    LIMIT ?;
                """
                params.extend([job_id, job_id, safe_limit])
                candidate_rows = self._conn.execute(sql, params).fetchall()

                claimed: list[CrawlUrl] = []
                for crow in candidate_rows:
                    uid = int(crow['id'])
                    cur = self._conn.execute(
                        """
                        UPDATE crawl_urls SET
                          status = 'processing',
                          attempt_count = attempt_count + 1,
                          last_attempt_at = ?,
                          lease_owner = ?,
                          lease_expires_at = ?,
                          last_heartbeat_at = ?,
                          next_retry_at = NULL,
                          updated_at = ?
                        WHERE id = ?
                          AND status IN ('pending', 'queued', 'retry_scheduled');
                        """,
                        (now_str, worker_id, expires_str, now_str, now_str, uid),
                    )
                    if cur.rowcount == 1:
                        updated_row = self._conn.execute(
                            'SELECT * FROM crawl_urls WHERE id = ?',
                            (uid,),
                        ).fetchone()
                        if updated_row is not None:
                            claimed.append(_row_to_crawl_url(updated_row))

                self._conn.commit()
                return claimed
            except Exception:
                self._conn.rollback()
                raise

    def renew_frontier_lease(
        self,
        url_id: int,
        worker_id: str,
        *,
        lease_sec: float = 60.0,
        now_iso: Optional[str] = None,
    ) -> bool:
        base_dt = utc_now() if now_iso is None else datetime.fromisoformat(now_iso.replace('Z', '+00:00'))
        now_str = utc_now_iso(0.0, base=base_dt)
        expires_str = utc_now_iso(max(0.01, lease_sec), base=base_dt)
        with self._lock:
            self._begin_immediate()
            try:
                cur = self._conn.execute(
                    """
                    UPDATE crawl_urls SET
                      lease_expires_at = ?,
                      last_heartbeat_at = ?,
                      updated_at = ?
                    WHERE id = ? AND status = 'processing' AND lease_owner = ?;
                    """,
                    (expires_str, now_str, now_str, url_id, worker_id),
                )
                self._conn.commit()
                return cur.rowcount == 1
            except Exception:
                self._conn.rollback()
                raise

    def release_frontier_lease(
        self,
        url_id: int,
        worker_id: str,
        *,
        now_iso: Optional[str] = None,
    ) -> bool:
        now_str = now_iso or utc_now_iso()
        with self._lock:
            self._begin_immediate()
            try:
                cur = self._conn.execute(
                    """
                    UPDATE crawl_urls SET
                      status = 'pending',
                      attempt_count = CASE WHEN attempt_count > 0 THEN attempt_count - 1 ELSE 0 END,
                      lease_owner = NULL,
                      lease_expires_at = NULL,
                      updated_at = ?
                    WHERE id = ? AND status = 'processing' AND lease_owner = ?;
                    """,
                    (now_str, url_id, worker_id),
                )
                self._conn.commit()
                return cur.rowcount == 1
            except Exception:
                self._conn.rollback()
                raise

    def complete_frontier_url(
        self,
        url_id: int,
        worker_id: str,
        *,
        final_status: CrawlUrlStatus = 'fetched',
        http_status: Optional[int] = None,
        content_type: Optional[str] = None,
        etag: Optional[str] = None,
        last_modified_header: Optional[str] = None,
        last_error_code: Optional[str] = None,
        error_category: Optional[str] = None,
        now_iso: Optional[str] = None,
    ) -> bool:
        now_str = now_iso or utc_now_iso()
        with self._lock:
            self._begin_immediate()
            try:
                cur = self._conn.execute(
                    """
                    UPDATE crawl_urls SET
                      status = ?,
                      http_status = COALESCE(?, http_status),
                      content_type = COALESCE(?, content_type),
                      etag = COALESCE(?, etag),
                      last_modified_header = COALESCE(?, last_modified_header),
                      last_error_code = ?,
                      error_category = ?,
                      last_crawled_at = ?,
                      next_retry_at = NULL,
                      lease_owner = NULL,
                      lease_expires_at = NULL,
                      updated_at = ?
                    WHERE id = ? AND status = 'processing' AND lease_owner = ?;
                    """,
                    (
                        final_status,
                        http_status,
                        content_type,
                        etag,
                        last_modified_header,
                        last_error_code,
                        error_category,
                        now_str,
                        now_str,
                        url_id,
                        worker_id,
                    ),
                )
                self._conn.commit()
                return cur.rowcount == 1
            except Exception:
                self._conn.rollback()
                raise

    def fail_frontier_url(
        self,
        url_id: int,
        worker_id: str,
        *,
        retryable: bool,
        max_attempts: int,
        error_code: str,
        error_category: str,
        next_retry_at: Optional[str] = None,
        http_status: Optional[int] = None,
        content_type: Optional[str] = None,
        terminal_status: CrawlUrlStatus = 'failed',
        now_iso: Optional[str] = None,
    ) -> tuple[bool, CrawlUrlStatus]:
        now_str = now_iso or utc_now_iso()
        with self._lock:
            self._begin_immediate()
            try:
                row = self._conn.execute(
                    "SELECT attempt_count FROM crawl_urls WHERE id = ? AND status = 'processing' AND lease_owner = ?",
                    (url_id, worker_id),
                ).fetchone()
                if row is None:
                    self._conn.rollback()
                    return False, terminal_status

                attempts = int(row['attempt_count'])
                if retryable and attempts < max_attempts:
                    new_status: CrawlUrlStatus = 'retry_scheduled'
                    effective_next_retry = next_retry_at or utc_now_iso(1.0)
                    effective_category = error_category
                else:
                    new_status = terminal_status
                    effective_next_retry = None
                    effective_category = (
                        'max_attempts_exceeded'
                        if retryable and attempts >= max_attempts
                        else error_category
                    )

                cur = self._conn.execute(
                    """
                    UPDATE crawl_urls SET
                      status = ?,
                      http_status = COALESCE(?, http_status),
                      content_type = COALESCE(?, content_type),
                      retry_count = ?,
                      last_error_code = ?,
                      error_category = ?,
                      next_retry_at = ?,
                      last_crawled_at = ?,
                      lease_owner = NULL,
                      lease_expires_at = NULL,
                      updated_at = ?
                    WHERE id = ? AND status = 'processing' AND lease_owner = ?;
                    """,
                    (
                        new_status,
                        http_status,
                        content_type,
                        attempts,
                        error_code[:120],
                        effective_category,
                        effective_next_retry,
                        now_str,
                        now_str,
                        url_id,
                        worker_id,
                    ),
                )
                self._conn.commit()
                return cur.rowcount == 1, new_status
            except Exception:
                self._conn.rollback()
                raise

    def upsert_worker_heartbeat(
        self,
        worker_id: str,
        *,
        pid: int,
        status: str,
        active_tasks: int,
        max_concurrency: int,
        last_successful_processing_at: Optional[str] = None,
        now_iso: Optional[str] = None,
    ) -> None:
        now_str = now_iso or utc_now_iso()
        with self._lock:
            self._begin_immediate()
            try:
                self._conn.execute(
                    """
                    INSERT INTO crawler_workers (
                      worker_id, pid, status, active_tasks, max_concurrency,
                      last_heartbeat_at, last_successful_processing_at, started_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(worker_id) DO UPDATE SET
                      pid = excluded.pid,
                      status = excluded.status,
                      active_tasks = excluded.active_tasks,
                      max_concurrency = excluded.max_concurrency,
                      last_heartbeat_at = excluded.last_heartbeat_at,
                      last_successful_processing_at = COALESCE(
                        excluded.last_successful_processing_at,
                        crawler_workers.last_successful_processing_at
                      ),
                      updated_at = excluded.updated_at;
                    """,
                    (
                        worker_id,
                        pid,
                        status,
                        max(0, active_tasks),
                        max(1, max_concurrency),
                        now_str,
                        last_successful_processing_at,
                        now_str,
                        now_str,
                    ),
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def get_frontier_metrics(
        self,
        *,
        active_window_sec: float = 120.0,
        now_iso: Optional[str] = None,
    ) -> FrontierMetrics:
        base_dt = utc_now() if now_iso is None else datetime.fromisoformat(now_iso.replace('Z', '+00:00'))
        cutoff_iso = utc_now_iso(-abs(active_window_sec), base=base_dt)
        with self._lock:
            rows = self._conn.execute(
                'SELECT status, COUNT(*) AS cnt FROM crawl_urls GROUP BY status'
            ).fetchall()
            counts = {str(r['status']): int(r['cnt']) for r in rows}

            last_row = self._conn.execute(
                "SELECT MAX(last_crawled_at) AS ts FROM crawl_urls WHERE status IN ('fetched', 'completed')"
            ).fetchone()
            worker_row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM crawler_workers
                WHERE status IN ('starting', 'idle', 'running', 'stopping')
                  AND julianday(last_heartbeat_at) >= julianday(?);
                """,
                (cutoff_iso,),
            ).fetchone()
            lease_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM crawl_urls WHERE status = 'processing' AND lease_owner IS NOT NULL"
            ).fetchone()

            return FrontierMetrics(
                pending=counts.get('pending', 0) + counts.get('queued', 0),
                processing=counts.get('processing', 0),
                completed=counts.get('fetched', 0) + counts.get('completed', 0),
                failed=counts.get('failed', 0),
                retry_scheduled=counts.get('retry_scheduled', 0),
                active_workers=int(worker_row['cnt']) if worker_row is not None else 0,
                active_leases=int(lease_row['cnt']) if lease_row is not None else 0,
                last_successful_processing_at=str(last_row['ts']) if last_row and last_row['ts'] else None,
            )

    def is_url_fetched(self, url_hash: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM crawl_urls WHERE url_hash = ? AND status IN ('fetched', 'completed')",
                (url_hash,),
            ).fetchone()
            return row is not None

    def has_content_hash(self, content_sha256: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                'SELECT 1 FROM documents WHERE content_sha256 = ?',
                (content_sha256,),
            ).fetchone()
            return row is not None

    def get_recent_simhashes(self, limit: int = 500) -> list[tuple[str, int]]:
        with self._lock:
            rows = self._conn.execute(
                'SELECT id, simhash64 FROM documents WHERE simhash64 IS NOT NULL ORDER BY created_at DESC LIMIT ?',
                (limit,),
            ).fetchall()
            return [(str(r['id']), int(r['simhash64'])) for r in rows]

    def save_document(self, doc: CrawledDocument) -> tuple[str, bool]:
        _validate_document_invariants(doc)
        with self._lock:
            existing_by_url = self._conn.execute(
                'SELECT id, content_sha256 FROM documents WHERE canonical_url = ?',
                (doc.canonical_url,),
            ).fetchone()

            authors_json = json.dumps(doc.authors or [], ensure_ascii=False)
            metadata_json = (
                json.dumps(doc.metadata_provenance, ensure_ascii=False)
                if doc.metadata_provenance is not None
                else None
            )

            if existing_by_url is not None:
                doc_id = str(existing_by_url['id'])
                dup_hash_owner = self._conn.execute(
                    'SELECT id FROM documents WHERE content_sha256 = ? AND id != ?',
                    (doc.content_sha256, doc_id),
                ).fetchone()
                if dup_hash_owner is not None:
                    return str(dup_hash_owner['id']), False

                self._conn.execute(
                    """
                    UPDATE documents SET
                      crawl_url_id = COALESCE(?, crawl_url_id),
                      doi = COALESCE(?, doi),
                      fetched_url = COALESCE(?, fetched_url),
                      title_original = ?,
                      title_normalized = ?,
                      publisher = COALESCE(?, publisher),
                      authors_json = CASE WHEN ? != '[]' THEN ? ELSE authors_json END,
                      metadata_json = COALESCE(?, metadata_json),
                      category_hint = ?,
                      language = ?,
                      publication_date = COALESCE(?, publication_date),
                      publication_date_raw = COALESCE(?, publication_date_raw),
                      publication_date_source = COALESCE(?, publication_date_source),
                      excerpt = ?,
                      extracted_text = ?,
                      normalized_text = ?,
                      content_depth = ?,
                      content_format = ?,
                      word_count = ?,
                      content_sha256 = ?,
                      simhash64 = ?,
                      authority_tier = ?,
                      is_indexable = ?,
                      fetched_at = datetime('now'),
                      updated_at = datetime('now')
                    WHERE id = ?;
                    """,
                    (
                        doc.crawl_url_id,
                        doc.doi,
                        doc.fetched_url,
                        doc.title_original,
                        doc.title_normalized,
                        doc.publisher,
                        authors_json,
                        authors_json,
                        metadata_json,
                        doc.category_hint,
                        doc.language,
                        doc.publication_date,
                        doc.publication_date_raw,
                        doc.publication_date_source,
                        doc.excerpt,
                        doc.extracted_text,
                        doc.normalized_text,
                        doc.content_depth,
                        doc.content_format,
                        doc.word_count,
                        doc.content_sha256,
                        doc.simhash64,
                        doc.authority_tier,
                        1 if doc.is_indexable else 0,
                        doc_id,
                    ),
                )
                excerpt_norm = normalize_for_search(doc.excerpt)
                self._sync_fts(doc_id, doc.title_normalized, excerpt_norm, doc.normalized_text)
                self._conn.commit()
                return doc_id, False

            existing_by_hash = self._conn.execute(
                'SELECT id FROM documents WHERE content_sha256 = ?',
                (doc.content_sha256,),
            ).fetchone()
            if existing_by_hash is not None:
                return str(existing_by_hash['id']), False

            doc_id = doc.id or str(uuid.uuid4())
            self._conn.execute(
                """
                INSERT INTO documents (
                  id, domain_id, crawl_url_id, canonical_url, url_hash, doi, fetched_url,
                  title_original, title_normalized, publisher, authors_json, metadata_json,
                  domain, category_hint, language, publication_date, publication_date_raw,
                  publication_date_source, excerpt, extracted_text, normalized_text,
                  content_depth, content_format, word_count, content_sha256, simhash64,
                  authority_tier, is_indexable
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    doc_id,
                    doc.domain_id,
                    doc.crawl_url_id,
                    doc.canonical_url,
                    doc.url_hash,
                    doc.doi,
                    doc.fetched_url,
                    doc.title_original,
                    doc.title_normalized,
                    doc.publisher,
                    authors_json,
                    metadata_json,
                    doc.domain,
                    doc.category_hint,
                    doc.language,
                    doc.publication_date,
                    doc.publication_date_raw,
                    doc.publication_date_source,
                    doc.excerpt,
                    doc.extracted_text,
                    doc.normalized_text,
                    doc.content_depth,
                    doc.content_format,
                    doc.word_count,
                    doc.content_sha256,
                    doc.simhash64,
                    doc.authority_tier,
                    1 if doc.is_indexable else 0,
                ),
            )
            excerpt_norm = normalize_for_search(doc.excerpt)
            self._sync_fts(doc_id, doc.title_normalized, excerpt_norm, doc.normalized_text)
            self._conn.commit()
            return doc_id, True

    def _sync_fts(self, doc_id: str, title_norm: str, excerpt_norm: str, body_norm: str) -> None:
        if not self._fts5_enabled:
            return
        self._conn.execute('DELETE FROM documents_fts WHERE doc_id = ?', (doc_id,))
        self._conn.execute(
            'INSERT INTO documents_fts (doc_id, title_normalized, excerpt_normalized, normalized_text) VALUES (?, ?, ?, ?)',
            (doc_id, title_norm, excerpt_norm, body_norm),
        )

    def search_documents(
        self,
        query: str,
        limit: int = 10,
        language: Optional[str] = None,
    ) -> list[SearchHit]:
        normalized_q = normalize_for_search(query)
        terms = [t for t in normalized_q.split() if len(t) >= 2]
        if not terms:
            return []

        safe_limit = max(1, min(limit, 50))
        with self._lock:
            if self._fts5_enabled:
                fts_expr = ' OR '.join('"' + t.replace('"', '') + '"' for t in terms[:8])
                sql = """
                    SELECT d.id, d.canonical_url, d.title_original, d.domain, d.category_hint,
                           d.language, d.publication_date, d.excerpt, d.content_depth,
                           d.word_count, (-bm25(documents_fts, 3.0, 2.0, 1.0)) AS rank_score
                    FROM documents_fts
                    JOIN documents d ON d.id = documents_fts.doc_id
                    WHERE documents_fts MATCH ?
                      AND d.is_indexable = 1
                """
                params: list[object] = [fts_expr]
                if language in ('bn', 'en', 'mixed'):
                    sql += ' AND d.language = ?'
                    params.append(language)
                sql += ' ORDER BY rank_score DESC, d.authority_tier DESC LIMIT ?'
                params.append(safe_limit)
                rows = self._conn.execute(sql, params).fetchall()
                return [
                    SearchHit(
                        id=str(r['id']),
                        canonical_url=r['canonical_url'],
                        title_original=r['title_original'],
                        domain=r['domain'],
                        category_hint=r['category_hint'],
                        language=r['language'],
                        publication_date=r['publication_date'],
                        excerpt=r['excerpt'],
                        content_depth=r['content_depth'],
                        word_count=int(r['word_count']),
                        score=float(r['rank_score']),
                    )
                    for r in rows
                ]

            like_clauses = ' OR '.join(
                '(d.title_normalized LIKE ? OR d.excerpt LIKE ? OR d.normalized_text LIKE ?)'
                for _ in terms[:6]
            )
            params = []
            for t in terms[:6]:
                pat = f'%{t}%'
                params.extend([pat, pat, pat])
            sql = f"""
                SELECT d.id, d.canonical_url, d.title_original, d.domain, d.category_hint,
                       d.language, d.publication_date, d.excerpt, d.content_depth, d.word_count,
                       d.authority_tier
                FROM documents d
                WHERE d.is_indexable = 1 AND ({like_clauses})
            """
            if language in ('bn', 'en', 'mixed'):
                sql += ' AND d.language = ?'
                params.append(language)
            sql += ' ORDER BY d.authority_tier DESC LIMIT ?'
            params.append(safe_limit)
            rows = self._conn.execute(sql, params).fetchall()
            return [
                SearchHit(
                    id=str(r['id']),
                    canonical_url=r['canonical_url'],
                    title_original=r['title_original'],
                    domain=r['domain'],
                    category_hint=r['category_hint'],
                    language=r['language'],
                    publication_date=r['publication_date'],
                    excerpt=r['excerpt'],
                    content_depth=r['content_depth'],
                    word_count=int(r['word_count']),
                    score=float(r['authority_tier']) / 100.0,
                )
                for r in rows
            ]

    def start_crawl_run(self, run_label: str, max_documents_limit: int) -> str:
        run_id = str(uuid.uuid4())
        bounded_limit = min(MAX_PILOT_DOCUMENTS, max(1, max_documents_limit))
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO crawl_runs (id, run_label, status, max_documents_limit)
                VALUES (?, ?, 'running', ?);
                """,
                (run_id, run_label, bounded_limit),
            )
            self._conn.commit()
        return run_id

    def finish_crawl_run(
        self,
        run_id: str,
        stats: CrawlRunStats,
        status: str = 'completed',
        notes: Optional[str] = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE crawl_runs SET
                  status = ?,
                  pages_fetched = ?,
                  documents_inserted = ?,
                  documents_updated = ?,
                  duplicates_skipped = ?,
                  robots_skipped = ?,
                  disallowed_domains_skipped = ?,
                  ssrf_blocked = ?,
                  skipped_urls_count = ?,
                  errors_count = ?,
                  notes = ?,
                  finished_at = datetime('now')
                WHERE id = ?;
                """,
                (
                    status,
                    stats.pages_fetched,
                    stats.documents_inserted,
                    stats.documents_updated,
                    stats.duplicates_skipped,
                    stats.robots_skipped,
                    stats.disallowed_domains_skipped,
                    stats.ssrf_blocked,
                    stats.skipped_urls_count,
                    stats.errors_count,
                    notes,
                    run_id,
                ),
            )
            self._conn.commit()

    def get_stats(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        with self._lock:
            for table in ('crawl_domains', 'crawl_urls', 'documents', 'crawl_runs'):
                row = self._conn.execute(f'SELECT COUNT(*) AS cnt FROM {table}').fetchone()
                counts[table] = int(row['cnt']) if row is not None else 0
        return counts

    def _append_audit_log_tx(
        self,
        *,
        event_type: str,
        actor: Any,
        role: Optional[str],
        target_type: Optional[str],
        target_id: Optional[str],
        status: str,
        detail: Optional[str] = None,
    ) -> None:
        safe_event_type = (
            sanitize_audit_text_field(event_type, max_length=128, strip_control_chars=True)
            or 'audit_event'
        )
        safe_actor = sanitize_audit_actor(actor)
        safe_role = sanitize_audit_text_field(role, max_length=64, strip_control_chars=True)
        safe_target_type = sanitize_audit_text_field(
            target_type, max_length=64, strip_control_chars=True
        )
        safe_target_id = sanitize_audit_target_id(target_id, safe_target_type)
        safe_status = status if status in ('success', 'failure', 'blocked') else 'failure'
        safe_detail = sanitize_audit_text_field(detail, max_length=500)

        self._conn.execute(
            """
            INSERT INTO audit_logs (
              id, event_type, actor, role, ip_address, target_type, target_id, status, detail
            ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?);
            """,
            (
                str(uuid.uuid4()),
                safe_event_type,
                safe_actor,
                safe_role,
                safe_target_type,
                safe_target_id,
                safe_status,
                safe_detail,
            ),
        )

    def append_audit_log(
        self,
        *,
        event_type: str,
        actor: Any,
        role: Optional[str],
        target_type: Optional[str],
        target_id: Optional[str],
        status: str,
        detail: Optional[str] = None,
    ) -> None:
        with self._lock:
            self._begin_immediate()
            try:
                self._append_audit_log_tx(
                    event_type=event_type,
                    actor=actor,
                    role=role,
                    target_type=target_type,
                    target_id=target_id,
                    status=status,
                    detail=detail,
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def _reconcile_timed_out_jobs_tx(self, *, now_iso: Optional[str] = None) -> int:
        ref_expr = now_iso if now_iso is not None else utc_now_iso()
        rows = self._conn.execute(
            """
            SELECT id, requested_by, status
            FROM crawl_jobs
            WHERE status IN ('running', 'cancel_requested')
              AND started_at IS NOT NULL
              AND (julianday(?) - julianday(started_at)) * 86400.0 > (timeout_sec + 5);
            """,
            (ref_expr,),
        ).fetchall()
        count = 0
        for row in rows:
            row_id = str(row['id'])
            row_actor = row['requested_by']
            row_status = str(row['status'])
            if row_status == 'cancel_requested':
                cur = self._conn.execute(
                    """
                    UPDATE crawl_jobs SET
                      status = 'cancelled',
                      error_code = 'CANCELLED_BY_REQUEST',
                      finished_at = ?,
                      updated_at = ?
                    WHERE id = ? AND status = 'cancel_requested';
                    """,
                    (ref_expr, ref_expr, row_id),
                )
                if cur.rowcount and cur.rowcount > 0:
                    self._append_audit_log_tx(
                        event_type='job_cancelled',
                        actor=row_actor,
                        role='crawler_admin',
                        target_type='crawl_job',
                        target_id=row_id,
                        status='success',
                        detail='Marked cancelled after exceeding timeout_sec',
                    )
                    count += 1
            else:
                cur = self._conn.execute(
                    """
                    UPDATE crawl_jobs SET
                      status = 'failed',
                      error_code = 'JOB_TIMEOUT',
                      finished_at = ?,
                      updated_at = ?
                    WHERE id = ? AND status = 'running';
                    """,
                    (ref_expr, ref_expr, row_id),
                )
                if cur.rowcount and cur.rowcount > 0:
                    self._append_audit_log_tx(
                        event_type='job_timeout_reconciled',
                        actor=row_actor,
                        role='crawler_admin',
                        target_type='crawl_job',
                        target_id=row_id,
                        status='failure',
                        detail='Marked failed after exceeding timeout_sec',
                    )
                    count += 1
        return count

    def reconcile_timed_out_jobs(
        self,
        *,
        now_iso: Optional[str] = None,
    ) -> int:
        with self._lock:
            self._begin_immediate()
            try:
                count = self._reconcile_timed_out_jobs_tx(now_iso=now_iso)
                self._conn.commit()
                return count
            except Exception:
                self._conn.rollback()
                raise

    def claim_job(
        self,
        job_id: str,
        *,
        worker_pid: Optional[int] = None,
        actor: Optional[str] = None,
        now_iso: Optional[str] = None,
    ) -> dict[str, Any]:
        pid = os.getpid() if worker_pid is None else int(worker_pid)
        ref_ts = now_iso or utc_now_iso()
        with self._lock:
            self._begin_immediate()
            try:
                self._reconcile_timed_out_jobs_tx(now_iso=ref_ts)

                job_row = self._conn.execute(
                    'SELECT * FROM crawl_jobs WHERE id = ?',
                    (job_id,),
                ).fetchone()
                if job_row is None:
                    self._conn.rollback()
                    return {'ok': False, 'status': 'not_found', 'error_code': 'JOB_NOT_FOUND'}

                current_status = str(job_row['status'])
                if current_status != 'queued':
                    self._conn.rollback()
                    return {
                        'ok': False,
                        'status': current_status,
                        'error_code': f'JOB_NOT_QUEUED:{current_status}',
                    }

                active_other = self._conn.execute(
                    "SELECT id FROM crawl_jobs WHERE id != ? AND status IN ('running', 'cancel_requested') LIMIT 1",
                    (job_id,),
                ).fetchone()
                if active_other is not None:
                    self._conn.rollback()
                    return {
                        'ok': False,
                        'status': 'conflict',
                        'error_code': 'CONCURRENT_JOB_ACTIVE',
                    }

                requested_by = (
                    str(job_row['requested_by'])
                    if job_row['requested_by'] is not None
                    else None
                )
                cur = self._conn.execute(
                    """
                    UPDATE crawl_jobs SET
                      status = 'running',
                      worker_pid = ?,
                      started_at = COALESCE(started_at, datetime('now')),
                      updated_at = datetime('now')
                    WHERE id = ? AND status = 'queued';
                    """,
                    (pid, job_id),
                )
                if not cur.rowcount or cur.rowcount <= 0:
                    self._conn.rollback()
                    return {
                        'ok': False,
                        'status': 'conflict',
                        'error_code': 'JOB_CLAIM_CONFLICT',
                    }

                self._append_audit_log_tx(
                    event_type='job_started',
                    actor=actor if actor is not None else requested_by,
                    role='crawler_admin',
                    target_type='crawl_job',
                    target_id=job_id,
                    status='success',
                    detail=f'worker_pid={pid}',
                )
                self._conn.commit()
                seed_raw = str(job_row['seed_urls_json'])
                seed_urls = json.loads(seed_raw)
                return {
                    'ok': True,
                    'status': 'running',
                    'job': {
                        'id': str(job_row['id']),
                        'run_label': str(job_row['run_label']),
                        'status': 'running',
                        'seed_urls_json': seed_urls if isinstance(seed_urls, list) else [],
                        'max_documents': int(job_row['max_documents']),
                        'max_depth': int(job_row['max_depth']),
                        'follow_links': bool(job_row['follow_links']),
                        'timeout_sec': int(job_row['timeout_sec']),
                        'requested_by': requested_by,
                        'crawl_run_id': job_row['crawl_run_id'],
                        'worker_pid': pid,
                    },
                }
            except Exception:
                self._conn.rollback()
                raise

    def mark_job_running(
        self,
        job_id: str,
        *,
        worker_pid: Optional[int] = None,
        actor: Optional[str] = None,
        now_iso: Optional[str] = None,
    ) -> tuple[bool, str]:
        result = self.claim_job(job_id, worker_pid=worker_pid, actor=actor, now_iso=now_iso)
        if result['ok']:
            return True, 'running'
        return False, str(result.get('error_code') or result.get('status') or 'conflict')

    def is_cancel_requested(self, job_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                'SELECT status FROM crawl_jobs WHERE id = ?',
                (job_id,),
            ).fetchone()
        if row is None:
            return True
        return str(row['status']) in ('cancel_requested', 'cancelled')

    def _transition_job_cancelled_tx(
        self,
        *,
        job_id: str,
        error_code: str,
        crawl_run_id: Optional[str],
        stats_json_str: Optional[str],
        audit_actor: Any,
    ) -> bool:
        cur = self._conn.execute(
            """
            UPDATE crawl_jobs SET
              status = 'cancelled',
              crawl_run_id = COALESCE(?, crawl_run_id),
              stats_json = COALESCE(?, stats_json),
              error_code = ?,
              finished_at = datetime('now'),
              updated_at = datetime('now')
            WHERE id = ? AND status IN ('queued', 'running', 'cancel_requested');
            """,
            (crawl_run_id, stats_json_str, error_code, job_id),
        )
        applied = bool(cur.rowcount and cur.rowcount > 0)
        if applied:
            self._append_audit_log_tx(
                event_type='job_cancelled',
                actor=audit_actor,
                role='crawler_admin',
                target_type='crawl_job',
                target_id=job_id,
                status='success',
                detail=_format_sqlite_job_stats_detail(stats_json_str, error_code),
            )
        return applied

    def finish_job(
        self,
        job_id: str,
        *,
        crawl_run_id: Optional[str] = None,
        stats_json: Optional[str] = None,
        actor: Optional[str] = None,
        now_iso: Optional[str] = None,
    ) -> tuple[bool, str]:
        del now_iso
        stats_str = (
            stats_json
            if isinstance(stats_json, str) or stats_json is None
            else json.dumps(stats_json, ensure_ascii=False)
        )
        with self._lock:
            self._begin_immediate()
            try:
                row = self._conn.execute(
                    'SELECT status, requested_by FROM crawl_jobs WHERE id = ?',
                    (job_id,),
                ).fetchone()
                if row is None:
                    self._conn.rollback()
                    return False, 'not_found'
                current_status = str(row['status'])
                audit_actor = actor if actor is not None else row['requested_by']
                if current_status == 'cancelled':
                    self._conn.rollback()
                    return False, 'cancelled'
                if current_status == 'cancel_requested':
                    self._transition_job_cancelled_tx(
                        job_id=job_id,
                        error_code='CANCELLED_BY_REQUEST',
                        crawl_run_id=crawl_run_id,
                        stats_json_str=stats_str,
                        audit_actor=audit_actor,
                    )
                    self._conn.commit()
                    return False, 'cancelled'
                if current_status != 'running':
                    self._conn.rollback()
                    return False, current_status

                cur = self._conn.execute(
                    """
                    UPDATE crawl_jobs SET
                      status = 'completed',
                      crawl_run_id = COALESCE(?, crawl_run_id),
                      stats_json = COALESCE(?, stats_json),
                      error_code = NULL,
                      finished_at = datetime('now'),
                      updated_at = datetime('now')
                    WHERE id = ? AND status = 'running';
                    """,
                    (crawl_run_id, stats_str, job_id),
                )
                if not cur.rowcount or cur.rowcount <= 0:
                    self._conn.rollback()
                    return False, 'conflict'
                self._append_audit_log_tx(
                    event_type='job_completed',
                    actor=audit_actor,
                    role='crawler_admin',
                    target_type='crawl_job',
                    target_id=job_id,
                    status='success',
                    detail=_format_sqlite_job_stats_detail(stats_str, None),
                )
                self._conn.commit()
                return True, 'completed'
            except Exception:
                self._conn.rollback()
                raise

    def mark_job_failed(
        self,
        job_id: str,
        *,
        error_code: str,
        crawl_run_id: Optional[str] = None,
        stats_json: Optional[str] = None,
        actor: Optional[str] = None,
        now_iso: Optional[str] = None,
    ) -> tuple[bool, str]:
        del now_iso
        stats_str = (
            stats_json
            if isinstance(stats_json, str) or stats_json is None
            else json.dumps(stats_json, ensure_ascii=False)
        )
        safe_error_code = (
            sanitize_audit_text_field(error_code, max_length=128, strip_control_chars=True)
            or 'WORKER_FAILURE'
        )
        with self._lock:
            self._begin_immediate()
            try:
                row = self._conn.execute(
                    'SELECT status, requested_by FROM crawl_jobs WHERE id = ?',
                    (job_id,),
                ).fetchone()
                if row is None:
                    self._conn.rollback()
                    return False, 'not_found'
                current_status = str(row['status'])
                audit_actor = actor if actor is not None else row['requested_by']
                if current_status == 'cancelled':
                    self._conn.rollback()
                    return False, 'cancelled'
                if current_status == 'cancel_requested':
                    self._transition_job_cancelled_tx(
                        job_id=job_id,
                        error_code='CANCELLED_BY_REQUEST',
                        crawl_run_id=crawl_run_id,
                        stats_json_str=stats_str,
                        audit_actor=audit_actor,
                    )
                    self._conn.commit()
                    return False, 'cancelled'
                if current_status not in ('queued', 'running'):
                    self._conn.rollback()
                    return False, current_status

                cur = self._conn.execute(
                    """
                    UPDATE crawl_jobs SET
                      status = 'failed',
                      crawl_run_id = COALESCE(?, crawl_run_id),
                      stats_json = COALESCE(?, stats_json),
                      error_code = ?,
                      finished_at = datetime('now'),
                      updated_at = datetime('now')
                    WHERE id = ? AND status IN ('queued', 'running');
                    """,
                    (crawl_run_id, stats_str, safe_error_code, job_id),
                )
                if not cur.rowcount or cur.rowcount <= 0:
                    self._conn.rollback()
                    return False, 'conflict'
                self._append_audit_log_tx(
                    event_type='job_failed',
                    actor=audit_actor,
                    role='crawler_admin',
                    target_type='crawl_job',
                    target_id=job_id,
                    status='failure',
                    detail=(
                        _format_sqlite_job_stats_detail(stats_str, safe_error_code)
                        if stats_str
                        else safe_error_code
                    ),
                )
                self._conn.commit()
                return True, 'failed'
            except Exception:
                self._conn.rollback()
                raise

    def mark_job_cancelled(
        self,
        job_id: str,
        *,
        error_code: str = 'CANCELLED_BY_REQUEST',
        crawl_run_id: Optional[str] = None,
        stats_json: Optional[str] = None,
        actor: Optional[str] = None,
        now_iso: Optional[str] = None,
    ) -> tuple[bool, str]:
        del now_iso
        stats_str = (
            stats_json
            if isinstance(stats_json, str) or stats_json is None
            else json.dumps(stats_json, ensure_ascii=False)
        )
        safe_error_code = (
            sanitize_audit_text_field(error_code, max_length=128, strip_control_chars=True)
            or 'CANCELLED_BY_REQUEST'
        )
        with self._lock:
            self._begin_immediate()
            try:
                row = self._conn.execute(
                    'SELECT status, requested_by FROM crawl_jobs WHERE id = ?',
                    (job_id,),
                ).fetchone()
                if row is None:
                    self._conn.rollback()
                    return False, 'not_found'
                current_status = str(row['status'])
                audit_actor = actor if actor is not None else row['requested_by']
                if current_status == 'cancelled':
                    self._conn.rollback()
                    return True, 'cancelled'
                if current_status in ('completed', 'failed'):
                    self._conn.rollback()
                    return False, current_status

                applied = self._transition_job_cancelled_tx(
                    job_id=job_id,
                    error_code=safe_error_code,
                    crawl_run_id=crawl_run_id,
                    stats_json_str=stats_str,
                    audit_actor=audit_actor,
                )
                if not applied:
                    self._conn.rollback()
                    return False, 'conflict'
                self._conn.commit()
                return True, 'cancelled'
            except Exception:
                self._conn.rollback()
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()
