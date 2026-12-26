from __future__ import annotations

from datetime import datetime
import json
import logging
import os
import uuid
from typing import Optional, Any
from urllib.parse import urlparse

from crawler.config import CrawlerDatabaseTarget, verify_crawler_server_identity
from crawler.models import (
    CrawlDomain,
    CrawledDocument,
    CrawlRunStats,
    CrawlUrl,
    CrawlUrlStatus,
    FrontierMetrics,
    SearchHit,
)
from crawler.normalization import (
    _TOKEN_SPLIT_RE,
    normalize_for_search,
    normalize_unicode_and_digits,
)
from crawler.redaction import (
    sanitize_audit_actor,
    sanitize_audit_target_id,
    sanitize_audit_text_field,
)
from crawler.retry import utc_now, utc_now_iso
from crawler.storage.base import CrawlerStorageAdapter

logger = logging.getLogger('veriq.crawler.postgres')


def _parse_uuid(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        return str(uuid.UUID(raw))
    except (ValueError, TypeError):
        return None


def _is_unique_violation(exc: BaseException) -> bool:
    return getattr(exc, 'sqlstate', None) == '23505' or type(exc).__name__ == 'UniqueViolation'


def _normalize_stats_json(stats_json: Optional[Any]) -> Optional[str]:
    if stats_json is None:
        return None
    if isinstance(stats_json, str):
        return stats_json
    return json.dumps(stats_json, ensure_ascii=False)


def _normalize_seed_urls(raw: Any) -> list[str]:
    if isinstance(raw, (list, tuple)):
        return [str(u) for u in raw]
    if isinstance(raw, str):
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(u) for u in parsed]
    return []


def _format_job_stats_detail(stats_json_str: Optional[str], error_code: Optional[str]) -> str:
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

try:
    import psycopg
    from psycopg.rows import dict_row
    from psycopg_pool import ConnectionPool
    HAS_PSYCOPG = True
except ImportError:
    HAS_PSYCOPG = False
    dict_row = None  # type: ignore
    ConnectionPool = None  # type: ignore


class PostgresConfigurationError(RuntimeError):
    """Raised when PostgreSQL backend is requested without a valid DSN or driver."""


class PostgresStorageAdapter(CrawlerStorageAdapter):
    """
    Production-oriented Python PostgreSQL 16 storage adapter.
    Implements the full CrawlerStorageAdapter contract using psycopg 3 with
    connection pooling, timeouts, parametrized queries, and transactions.
    """

    backend_name = 'postgres'

    def __init__(
        self,
        dsn: Optional[str] = None,
        *,
        min_size: int = 1,
        max_size: int = 4,
        timeout_sec: float = 10.0,
        isolation_target: Optional[CrawlerDatabaseTarget] = None,
    ) -> None:
        cleaned = (dsn or '').strip()
        if not cleaned or 'CHANGE_ME' in cleaned:
            raise PostgresConfigurationError(
                'PostgreSQL backend requires an explicit CRAWLER_DATABASE_URL environment variable.'
            )
        parsed = urlparse(cleaned)
        if parsed.scheme not in ('postgresql', 'postgres'):
            raise PostgresConfigurationError(
                'Invalid CRAWLER_DATABASE_URL scheme; expected postgresql:// or postgres://.'
            )
        if not HAS_PSYCOPG:
            raise ImportError(
                "PostgreSQL adapter requires the 'psycopg' and 'psycopg-pool' packages. "
                "Install via pip install 'psycopg[binary]>=3.2.0' 'psycopg-pool>=3.2.0'."
            )

        self.dsn = cleaned
        self._isolation_target = isolation_target
        self._pool: Optional[Any] = None
        self._min_size = max(1, min_size)
        self._max_size = max(self._min_size, max_size)
        self._timeout_sec = max(1.0, timeout_sec)

    def _get_pool(self) -> Any:
        if self._pool is None:
            try:
                self._pool = ConnectionPool(
                    conninfo=self.dsn,
                    min_size=self._min_size,
                    max_size=self._max_size,
                    timeout=self._timeout_sec,
                    kwargs={'row_factory': dict_row, 'autocommit': False},
                )
                self._pool.open(wait=True, timeout=self._timeout_sec)
            except Exception as exc:
                raise PostgresConfigurationError(
                    f'Failed to connect to PostgreSQL database: {type(exc).__name__}'
                ) from exc
        return self._pool

    def initialize(self) -> None:
        """Verify connection pool connectivity and, when configured, server-side isolation identity."""
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                if self._isolation_target is not None:
                    try:
                        cur.execute('BEGIN READ ONLY;')
                        verify_crawler_server_identity(cur, self._isolation_target)
                        conn.rollback()
                    except Exception:
                        try:
                            conn.rollback()
                        except Exception:
                            pass
                        self.close()
                        raise
                else:
                    cur.execute('SELECT 1;')

    def upsert_domain(self, domain: CrawlDomain) -> int:
        host = domain.domain.lower().removeprefix('www.')
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.crawl_domains (
                      domain, display_name, base_url, category_hint, primary_language,
                      is_enabled, crawl_delay_ms, max_pages_per_run, robots_allowed,
                      copyright_policy, authority_score, notes
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (domain) DO UPDATE SET
                      display_name = EXCLUDED.display_name,
                      base_url = EXCLUDED.base_url,
                      category_hint = EXCLUDED.category_hint,
                      primary_language = EXCLUDED.primary_language,
                      is_enabled = EXCLUDED.is_enabled,
                      crawl_delay_ms = EXCLUDED.crawl_delay_ms,
                      max_pages_per_run = EXCLUDED.max_pages_per_run,
                      robots_allowed = EXCLUDED.robots_allowed,
                      copyright_policy = EXCLUDED.copyright_policy,
                      authority_score = EXCLUDED.authority_score,
                      notes = COALESCE(EXCLUDED.notes, public.crawl_domains.notes),
                      updated_at = NOW()
                    RETURNING id;
                    """,
                    (
                        host,
                        domain.display_name,
                        domain.base_url,
                        domain.category_hint,
                        domain.primary_language,
                        domain.is_enabled,
                        max(500, domain.crawl_delay_ms),
                        max(1, domain.max_pages_per_run),
                        domain.robots_allowed,
                        domain.copyright_policy,
                        domain.authority_score,
                        domain.notes,
                    ),
                )
                row = cur.fetchone()
                conn.commit()
                assert row is not None
                return int(row['id'])

    def get_domain_by_host(self, domain: str) -> Optional[CrawlDomain]:
        host = domain.lower().removeprefix('www.')
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    'SELECT * FROM public.crawl_domains WHERE domain = %s;',
                    (host,),
                )
                row = cur.fetchone()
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
                    robots_checked_at=str(row['robots_checked_at']) if row['robots_checked_at'] else None,
                    robots_allowed=bool(row['robots_allowed']),
                    copyright_policy=row['copyright_policy'],
                    authority_score=int(row['authority_score']),
                    notes=row['notes'],
                )

    def record_url_state(self, url_record: CrawlUrl) -> int:
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.crawl_urls (
                      domain_id, canonical_url, url_hash, discovered_from_url, depth,
                      status, http_status, content_type, etag, last_modified_header,
                      retry_count, attempt_count, last_error_code, error_category,
                      last_crawled_at, next_retry_at, lease_owner, lease_expires_at,
                      job_id, priority
                    ) VALUES (
                      %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                      %s, %s, %s, %s, COALESCE(%s, NOW()), %s, %s, %s, %s::uuid, %s
                    )
                    ON CONFLICT (url_hash) DO UPDATE SET
                      status = EXCLUDED.status,
                      http_status = EXCLUDED.http_status,
                      content_type = COALESCE(EXCLUDED.content_type, public.crawl_urls.content_type),
                      etag = COALESCE(EXCLUDED.etag, public.crawl_urls.etag),
                      last_modified_header = COALESCE(EXCLUDED.last_modified_header, public.crawl_urls.last_modified_header),
                      retry_count = EXCLUDED.retry_count,
                      attempt_count = GREATEST(public.crawl_urls.attempt_count, EXCLUDED.attempt_count),
                      last_error_code = EXCLUDED.last_error_code,
                      error_category = COALESCE(EXCLUDED.error_category, public.crawl_urls.error_category),
                      last_crawled_at = NOW(),
                      next_retry_at = EXCLUDED.next_retry_at,
                      lease_owner = EXCLUDED.lease_owner,
                      lease_expires_at = EXCLUDED.lease_expires_at,
                      updated_at = NOW()
                    RETURNING id;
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
                        url_record.next_retry_at,
                        url_record.lease_owner,
                        url_record.lease_expires_at,
                        url_record.job_id,
                        url_record.priority,
                    ),
                )
                row = cur.fetchone()
                conn.commit()
                assert row is not None
                return int(row['id'])

    def enqueue_frontier_urls(self, items: list[CrawlUrl]) -> dict[str, int]:
        counts = {'inserted': 0, 'already_completed': 0, 'already_existing': 0}
        if not items:
            return counts
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                for item in items:
                    cur.execute(
                        'SELECT id, status FROM public.crawl_urls WHERE url_hash = %s;',
                        (item.url_hash,),
                    )
                    existing = cur.fetchone()
                    if existing is not None:
                        st = str(existing['status'])
                        if st in ('fetched', 'completed'):
                            counts['already_completed'] += 1
                        else:
                            counts['already_existing'] += 1
                            if st in ('pending', 'queued') and item.job_id:
                                cur.execute(
                                    'UPDATE public.crawl_urls SET job_id = COALESCE(job_id, %s::uuid), updated_at = NOW() WHERE id = %s;',
                                    (item.job_id, int(existing['id'])),
                                )
                        continue
                    cur.execute(
                        """
                        INSERT INTO public.crawl_urls (
                          domain_id, canonical_url, url_hash, discovered_from_url, depth,
                          status, retry_count, attempt_count, next_retry_at, job_id, priority
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::timestamptz, %s::uuid, %s)
                        ON CONFLICT (url_hash) DO NOTHING;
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
                        ),
                    )
                    if (cur.rowcount or 0) > 0:
                        counts['inserted'] += 1
                    else:
                        cur.execute(
                            'SELECT status FROM public.crawl_urls WHERE url_hash = %s;',
                            (item.url_hash,),
                        )
                        raced = cur.fetchone()
                        if raced is not None and str(raced['status']) in ('fetched', 'completed'):
                            counts['already_completed'] += 1
                        else:
                            counts['already_existing'] += 1
            conn.commit()
        return counts

    def reclaim_expired_leases(
        self,
        *,
        max_attempts: int = 3,
        now_iso: Optional[str] = None,
    ) -> int:
        now_str = now_iso or utc_now_iso()
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.crawl_urls SET
                      status = CASE WHEN attempt_count >= %s THEN 'failed' ELSE 'retry_scheduled' END,
                      last_error_code = CASE WHEN attempt_count >= %s THEN 'lease_expired_max_attempts' ELSE 'lease_expired_recovered' END,
                      error_category = 'worker_lease_expired',
                      next_retry_at = CASE WHEN attempt_count >= %s THEN NULL ELSE %s::timestamptz END,
                      lease_owner = NULL,
                      lease_expires_at = NULL,
                      updated_at = NOW()
                    WHERE status = 'processing'
                      AND lease_expires_at IS NOT NULL
                      AND lease_expires_at <= %s::timestamptz;
                    """,
                    (max_attempts, max_attempts, max_attempts, now_str, now_str),
                )
                reclaimed = cur.rowcount or 0
            conn.commit()
            return int(reclaimed)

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

        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.crawl_urls SET
                      status = CASE WHEN attempt_count >= %s THEN 'failed' ELSE 'retry_scheduled' END,
                      last_error_code = CASE WHEN attempt_count >= %s THEN 'lease_expired_max_attempts' ELSE 'lease_expired_recovered' END,
                      error_category = 'worker_lease_expired',
                      next_retry_at = CASE WHEN attempt_count >= %s THEN NULL ELSE %s::timestamptz END,
                      lease_owner = NULL,
                      lease_expires_at = NULL,
                      updated_at = NOW()
                    WHERE status = 'processing'
                      AND lease_expires_at IS NOT NULL
                      AND lease_expires_at <= %s::timestamptz;
                    """,
                    (max_attempts, max_attempts, max_attempts, now_str, now_str),
                )

                job_filter = ''
                # Build CTE parameters in SQL placeholder order
                cte_params: list[Any] = [now_str]
                if not include_global_pending and job_id is not None:
                    job_filter = 'AND job_id = %s::uuid'
                    cte_params.append(job_id)
                cte_params.extend([job_id, job_id, safe_limit])

                sql = f"""
                    WITH candidate AS (
                      SELECT id
                      FROM public.crawl_urls
                      WHERE (
                        status IN ('pending', 'queued')
                        OR (
                          status = 'retry_scheduled'
                          AND (next_retry_at IS NULL OR next_retry_at <= %s::timestamptz)
                        )
                      )
                      {job_filter}
                      ORDER BY
                        CASE WHEN %s::uuid IS NOT NULL AND job_id = %s::uuid THEN 0 ELSE 1 END ASC,
                        priority ASC,
                        COALESCE(next_retry_at, created_at) ASC,
                        id ASC
                      FOR UPDATE SKIP LOCKED
                      LIMIT %s
                    )
                    UPDATE public.crawl_urls u
                    SET
                      status = 'processing',
                      attempt_count = u.attempt_count + 1,
                      last_attempt_at = %s::timestamptz,
                      lease_owner = %s,
                      lease_expires_at = %s::timestamptz,
                      last_heartbeat_at = %s::timestamptz,
                      next_retry_at = NULL,
                      updated_at = NOW()
                    FROM candidate
                    WHERE u.id = candidate.id
                    RETURNING u.*;
                """
                full_params = [*cte_params, now_str, worker_id, expires_str, now_str]
                cur.execute(sql, full_params)
                rows = cur.fetchall()
            conn.commit()
            return [
                CrawlUrl(
                    id=int(r['id']),
                    domain_id=int(r['domain_id']),
                    canonical_url=str(r['canonical_url']),
                    url_hash=str(r['url_hash']),
                    discovered_from_url=r.get('discovered_from_url'),
                    depth=int(r['depth']),
                    status=r['status'],
                    http_status=int(r['http_status']) if r.get('http_status') is not None else None,
                    content_type=r.get('content_type'),
                    etag=r.get('etag'),
                    last_modified_header=r.get('last_modified_header'),
                    retry_count=int(r.get('retry_count', 0)),
                    attempt_count=int(r.get('attempt_count', 0)),
                    last_error_code=r.get('last_error_code'),
                    error_category=r.get('error_category'),
                    last_crawled_at=str(r['last_crawled_at']) if r.get('last_crawled_at') else None,
                    last_attempt_at=str(r['last_attempt_at']) if r.get('last_attempt_at') else None,
                    next_retry_at=str(r['next_retry_at']) if r.get('next_retry_at') else None,
                    lease_owner=r.get('lease_owner'),
                    lease_expires_at=str(r['lease_expires_at']) if r.get('lease_expires_at') else None,
                    last_heartbeat_at=str(r['last_heartbeat_at']) if r.get('last_heartbeat_at') else None,
                    job_id=str(r['job_id']) if r.get('job_id') else None,
                    priority=int(r.get('priority', 100)),
                )
                for r in rows
            ]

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
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.crawl_urls SET
                      lease_expires_at = %s::timestamptz,
                      last_heartbeat_at = %s::timestamptz,
                      updated_at = NOW()
                    WHERE id = %s AND status = 'processing' AND lease_owner = %s;
                    """,
                    (expires_str, now_str, url_id, worker_id),
                )
                updated = (cur.rowcount or 0) == 1
            conn.commit()
            return updated

    def release_frontier_lease(
        self,
        url_id: int,
        worker_id: str,
        *,
        now_iso: Optional[str] = None,
    ) -> bool:
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.crawl_urls SET
                      status = 'pending',
                      attempt_count = GREATEST(attempt_count - 1, 0),
                      lease_owner = NULL,
                      lease_expires_at = NULL,
                      updated_at = NOW()
                    WHERE id = %s AND status = 'processing' AND lease_owner = %s;
                    """,
                    (url_id, worker_id),
                )
                updated = (cur.rowcount or 0) == 1
            conn.commit()
            return updated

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
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.crawl_urls SET
                      status = %s,
                      http_status = COALESCE(%s, http_status),
                      content_type = COALESCE(%s, content_type),
                      etag = COALESCE(%s, etag),
                      last_modified_header = COALESCE(%s, last_modified_header),
                      last_error_code = %s,
                      error_category = %s,
                      last_crawled_at = %s::timestamptz,
                      next_retry_at = NULL,
                      lease_owner = NULL,
                      lease_expires_at = NULL,
                      updated_at = NOW()
                    WHERE id = %s AND status = 'processing' AND lease_owner = %s;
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
                        url_id,
                        worker_id,
                    ),
                )
                updated = (cur.rowcount or 0) == 1
            conn.commit()
            return updated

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
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT attempt_count FROM public.crawl_urls WHERE id = %s AND status = 'processing' AND lease_owner = %s;",
                    (url_id, worker_id),
                )
                row = cur.fetchone()
                if row is None:
                    conn.rollback()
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

                cur.execute(
                    """
                    UPDATE public.crawl_urls SET
                      status = %s,
                      http_status = COALESCE(%s, http_status),
                      content_type = COALESCE(%s, content_type),
                      retry_count = %s,
                      last_error_code = %s,
                      error_category = %s,
                      next_retry_at = %s::timestamptz,
                      last_crawled_at = %s::timestamptz,
                      lease_owner = NULL,
                      lease_expires_at = NULL,
                      updated_at = NOW()
                    WHERE id = %s AND status = 'processing' AND lease_owner = %s;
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
                        url_id,
                        worker_id,
                    ),
                )
                updated = (cur.rowcount or 0) == 1
            conn.commit()
            return updated, new_status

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
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.crawler_workers (
                      worker_id, pid, status, active_tasks, max_concurrency,
                      last_heartbeat_at, last_successful_processing_at
                    ) VALUES (%s, %s, %s, %s, %s, %s::timestamptz, %s::timestamptz)
                    ON CONFLICT (worker_id) DO UPDATE SET
                      pid = EXCLUDED.pid,
                      status = EXCLUDED.status,
                      active_tasks = EXCLUDED.active_tasks,
                      max_concurrency = EXCLUDED.max_concurrency,
                      last_heartbeat_at = EXCLUDED.last_heartbeat_at,
                      last_successful_processing_at = COALESCE(
                        EXCLUDED.last_successful_processing_at,
                        public.crawler_workers.last_successful_processing_at
                      ),
                      updated_at = NOW();
                    """,
                    (
                        worker_id,
                        pid,
                        status,
                        max(0, active_tasks),
                        max(1, max_concurrency),
                        now_str,
                        last_successful_processing_at,
                    ),
                )
            conn.commit()

    def get_frontier_metrics(
        self,
        *,
        active_window_sec: float = 120.0,
        now_iso: Optional[str] = None,
    ) -> FrontierMetrics:
        base_dt = utc_now() if now_iso is None else datetime.fromisoformat(now_iso.replace('Z', '+00:00'))
        cutoff_iso = utc_now_iso(-abs(active_window_sec), base=base_dt)
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute('SELECT status, COUNT(*) AS cnt FROM public.crawl_urls GROUP BY status;')
                counts = {str(r['status']): int(r['cnt']) for r in cur.fetchall()}

                cur.execute(
                    "SELECT MAX(last_crawled_at) AS ts FROM public.crawl_urls WHERE status IN ('fetched', 'completed');"
                )
                last_row = cur.fetchone()

                cur.execute(
                    """
                    SELECT COUNT(*) AS cnt
                    FROM public.crawler_workers
                    WHERE status IN ('starting', 'idle', 'running', 'stopping')
                      AND last_heartbeat_at >= %s::timestamptz;
                    """,
                    (cutoff_iso,),
                )
                worker_row = cur.fetchone()

                cur.execute(
                    "SELECT COUNT(*) AS cnt FROM public.crawl_urls WHERE status = 'processing' AND lease_owner IS NOT NULL;"
                )
                lease_row = cur.fetchone()

                return FrontierMetrics(
                    pending=counts.get('pending', 0) + counts.get('queued', 0),
                    processing=counts.get('processing', 0),
                    completed=counts.get('fetched', 0) + counts.get('completed', 0),
                    failed=counts.get('failed', 0),
                    retry_scheduled=counts.get('retry_scheduled', 0),
                    active_workers=int(worker_row['cnt']) if worker_row is not None else 0,
                    active_leases=int(lease_row['cnt']) if lease_row is not None else 0,
                    last_successful_processing_at=str(last_row['ts']) if last_row and last_row.get('ts') else None,
                )

    def is_url_fetched(self, url_hash: str) -> bool:
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT 1 FROM public.crawl_urls WHERE url_hash = %s AND status IN ('fetched', 'completed');",
                    (url_hash,),
                )
                return cur.fetchone() is not None

    def has_content_hash(self, content_sha256: str) -> bool:
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    'SELECT 1 FROM public.documents WHERE content_sha256 = %s;',
                    (content_sha256,),
                )
                return cur.fetchone() is not None

    def get_recent_simhashes(self, limit: int = 500) -> list[tuple[str, int]]:
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    'SELECT id::text, simhash64 FROM public.documents WHERE simhash64 IS NOT NULL ORDER BY created_at DESC LIMIT %s;',
                    (limit,),
                )
                return [(str(r['id']), int(r['simhash64'])) for r in cur.fetchall()]

    def save_document(self, doc: CrawledDocument) -> tuple[str, bool]:
        authors_json = json.dumps(doc.authors or [], ensure_ascii=False)
        metadata_json = (
            json.dumps(doc.metadata_provenance, ensure_ascii=False)
            if doc.metadata_provenance is not None
            else None
        )
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    'SELECT id::text, content_sha256 FROM public.documents WHERE canonical_url = %s;',
                    (doc.canonical_url,),
                )
                existing = cur.fetchone()
                if existing is not None:
                    doc_id = str(existing['id'])
                    cur.execute(
                        'SELECT id::text FROM public.documents WHERE content_sha256 = %s AND id::text != %s;',
                        (doc.content_sha256, doc_id),
                    )
                    dup = cur.fetchone()
                    if dup is not None:
                        conn.commit()
                        return str(dup['id']), False

                    cur.execute('SAVEPOINT sp_doc_update;')
                    try:
                        cur.execute(
                            """
                            UPDATE public.documents SET
                              crawl_url_id = COALESCE(%s, crawl_url_id),
                              doi = COALESCE(%s, doi),
                              fetched_url = COALESCE(%s, fetched_url),
                              title_original = %s,
                              title_normalized = %s,
                              publisher = COALESCE(%s, publisher),
                              authors_json = CASE WHEN %s != '[]' THEN %s::jsonb ELSE authors_json END,
                              metadata_json = COALESCE(%s::jsonb, metadata_json),
                              category_hint = %s,
                              language = %s,
                              publication_date = COALESCE(%s, publication_date),
                              publication_date_raw = COALESCE(%s, publication_date_raw),
                              publication_date_source = COALESCE(%s, publication_date_source),
                              excerpt = %s,
                              extracted_text = %s,
                              normalized_text = %s,
                              content_depth = %s,
                              content_format = %s,
                              word_count = %s,
                              content_sha256 = %s,
                              simhash64 = %s,
                              authority_tier = %s,
                              is_indexable = %s,
                              fetched_at = NOW(),
                              updated_at = NOW()
                            WHERE id::text = %s;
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
                                doc.is_indexable,
                                doc_id,
                            ),
                        )
                        cur.execute('RELEASE SAVEPOINT sp_doc_update;')
                    except Exception as exc:
                        if not _is_unique_violation(exc):
                            raise
                        cur.execute('ROLLBACK TO SAVEPOINT sp_doc_update;')
                        cur.execute('RELEASE SAVEPOINT sp_doc_update;')
                        cur.execute(
                            'SELECT id::text FROM public.documents WHERE content_sha256 = %s LIMIT 1;',
                            (doc.content_sha256,),
                        )
                        raced_dup = cur.fetchone()
                        conn.commit()
                        if raced_dup is not None:
                            return str(raced_dup['id']), False
                        return doc_id, False
                    conn.commit()
                    return doc_id, False

                cur.execute(
                    'SELECT id::text FROM public.documents WHERE content_sha256 = %s;',
                    (doc.content_sha256,),
                )
                existing_hash = cur.fetchone()
                if existing_hash is not None:
                    conn.commit()
                    return str(existing_hash['id']), False

                doc_id = doc.id or str(uuid.uuid4())
                cur.execute(
                    """
                    INSERT INTO public.documents (
                      id, domain_id, crawl_url_id, canonical_url, url_hash, doi, fetched_url,
                      title_original, title_normalized, publisher, authors_json, metadata_json,
                      domain, category_hint, language, publication_date, publication_date_raw,
                      publication_date_source, excerpt, extracted_text, normalized_text,
                      content_depth, content_format, word_count, content_sha256, simhash64,
                      authority_tier, is_indexable
                    ) VALUES (
                      %s::uuid, %s, %s, %s, %s, %s, %s,
                      %s, %s, %s, %s::jsonb, %s::jsonb,
                      %s, %s, %s, %s, %s,
                      %s, %s, %s, %s,
                      %s, %s, %s, %s, %s,
                      %s, %s
                    )
                    ON CONFLICT DO NOTHING
                    RETURNING id::text;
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
                        doc.is_indexable,
                    ),
                )
                inserted_row = cur.fetchone()
                if inserted_row is not None:
                    conn.commit()
                    return str(inserted_row['id']), True

                cur.execute(
                    """
                    SELECT id::text
                    FROM public.documents
                    WHERE canonical_url = %s OR url_hash = %s OR content_sha256 = %s
                    ORDER BY (canonical_url = %s) DESC, (content_sha256 = %s) DESC
                    LIMIT 1;
                    """,
                    (
                        doc.canonical_url,
                        doc.url_hash,
                        doc.content_sha256,
                        doc.canonical_url,
                        doc.content_sha256,
                    ),
                )
                winner = cur.fetchone()
                conn.commit()
                if winner is not None:
                    return str(winner['id']), False
                raise RuntimeError('DOCUMENT_INSERT_CONFLICT_UNRESOLVED')

    def search_documents(
        self,
        query: str,
        limit: int = 10,
        language: Optional[str] = None,
    ) -> list[SearchHit]:
        cleaned_q = normalize_unicode_and_digits(query)
        normalized_q = normalize_for_search(query)
        simple_terms = [t for t in normalized_q.split() if len(t) >= 2]
        if not simple_terms:
            return []

        safe_limit = max(1, min(limit, 50))
        simple_query = ' OR '.join(simple_terms[:8])
        raw_terms = [
            t.strip().lower()
            for t in _TOKEN_SPLIT_RE.split(cleaned_q)
            if len(t.strip()) >= 2
        ]
        en_query = ' OR '.join(raw_terms[:8]) if raw_terms else simple_query

        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                sql = """
                    SELECT id::text, canonical_url, title_original, domain, category_hint,
                           language, publication_date, excerpt, content_depth, word_count,
                           GREATEST(
                             ts_rank_cd(search_vector_en, websearch_to_tsquery('english', %s)),
                             ts_rank_cd(search_vector_simple, websearch_to_tsquery('simple', %s))
                           ) AS rank_score
                    FROM public.documents
                    WHERE (
                        search_vector_en @@ websearch_to_tsquery('english', %s)
                        OR search_vector_simple @@ websearch_to_tsquery('simple', %s)
                      )
                      AND is_indexable = TRUE
                """
                params: list[Any] = [en_query, simple_query, en_query, simple_query]
                if language in ('bn', 'en', 'mixed'):
                    sql += ' AND language = %s'
                    params.append(language)
                sql += ' ORDER BY rank_score DESC, authority_tier DESC LIMIT %s;'
                params.append(safe_limit)

                cur.execute(sql, params)
                rows = cur.fetchall()
                return [
                    SearchHit(
                        id=str(r['id']),
                        canonical_url=r['canonical_url'],
                        title_original=r['title_original'],
                        domain=r['domain'],
                        category_hint=r['category_hint'],
                        language=r['language'],
                        publication_date=str(r['publication_date']) if r['publication_date'] else None,
                        excerpt=r['excerpt'],
                        content_depth=r['content_depth'],
                        word_count=int(r['word_count']),
                        score=float(r['rank_score']),
                    )
                    for r in rows
                ]

    def start_crawl_run(self, run_label: str, max_documents_limit: int) -> str:
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.crawl_runs (run_label, status, max_documents_limit)
                    VALUES (%s, 'running', %s)
                    RETURNING id::text;
                    """,
                    (run_label, min(1000, max(1, max_documents_limit))),
                )
                row = cur.fetchone()
                conn.commit()
                assert row is not None
                return str(row['id'])

    def finish_crawl_run(
        self,
        run_id: str,
        stats: CrawlRunStats,
        status: str = 'completed',
        notes: Optional[str] = None,
    ) -> None:
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.crawl_runs SET
                      status = %s,
                      pages_fetched = %s,
                      documents_inserted = %s,
                      documents_updated = %s,
                      duplicates_skipped = %s,
                      robots_skipped = %s,
                      disallowed_domains_skipped = %s,
                      ssrf_blocked = %s,
                      skipped_urls_count = %s,
                      errors_count = %s,
                      notes = %s,
                      finished_at = NOW()
                    WHERE id::text = %s;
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
                conn.commit()

    def get_stats(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                for table in ('crawl_domains', 'crawl_urls', 'documents', 'crawl_runs'):
                    cur.execute(f'SELECT count(*) AS cnt FROM public.{table};')
                    row = cur.fetchone()
                    counts[table] = int(row['cnt']) if row is not None else 0
        return counts

    def _append_audit_log_cur(
        self,
        cur: Any,
        *,
        event_type: str,
        actor: Any,
        role: Optional[str],
        target_type: Optional[str],
        target_id: Optional[str],
        status: str,
        detail: Optional[str] = None,
    ) -> None:
        """
        Insert a redacted append-only audit log entry without RETURNING.
        Strictly complies with veriq_crawler_rw INSERT-only grant on public.audit_logs.
        """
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

        cur.execute(
            """
            INSERT INTO public.audit_logs (
              id, event_type, actor, role, ip_address, target_type, target_id, status, detail
            ) VALUES (%s::uuid, %s, %s, %s, NULL, %s, %s, %s, %s);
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
        pool = self._get_pool()
        with pool.connection() as conn:
            try:
                with conn.cursor() as cur:
                    self._append_audit_log_cur(
                        cur,
                        event_type=event_type,
                        actor=actor,
                        role=role,
                        target_type=target_type,
                        target_id=target_id,
                        status=status,
                        detail=detail,
                    )
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    def _reconcile_timed_out_jobs_cur(
        self,
        cur: Any,
        *,
        now_iso: Optional[str] = None,
    ) -> int:
        ref_ts = now_iso
        cur.execute(
            """
            UPDATE public.crawl_jobs SET
              status = CASE WHEN status = 'cancel_requested' THEN 'cancelled' ELSE 'failed' END,
              error_code = CASE WHEN status = 'cancel_requested' THEN 'CANCELLED_BY_REQUEST' ELSE 'JOB_TIMEOUT' END,
              finished_at = COALESCE(%s::timestamptz, NOW()),
              updated_at = COALESCE(%s::timestamptz, NOW())
            WHERE status IN ('running', 'cancel_requested')
              AND started_at IS NOT NULL
              AND (started_at + make_interval(secs => timeout_sec + 5)) < COALESCE(%s::timestamptz, NOW())
            RETURNING id::text, requested_by, status;
            """,
            (ref_ts, ref_ts, ref_ts),
        )
        rows = cur.fetchall()
        for row in rows:
            row_id = str(row['id'])
            row_actor = row.get('requested_by')
            row_status = str(row.get('status') or 'failed')
            if row_status == 'cancelled':
                self._append_audit_log_cur(
                    cur,
                    event_type='job_cancelled',
                    actor=row_actor,
                    role='crawler_admin',
                    target_type='crawl_job',
                    target_id=row_id,
                    status='success',
                    detail='Marked cancelled after exceeding timeout_sec',
                )
            else:
                self._append_audit_log_cur(
                    cur,
                    event_type='job_timeout_reconciled',
                    actor=row_actor,
                    role='crawler_admin',
                    target_type='crawl_job',
                    target_id=row_id,
                    status='failure',
                    detail='Marked failed after exceeding timeout_sec',
                )
        return len(rows)

    def reconcile_timed_out_jobs(
        self,
        *,
        now_iso: Optional[str] = None,
    ) -> int:
        pool = self._get_pool()
        with pool.connection() as conn:
            try:
                with conn.cursor() as cur:
                    count = self._reconcile_timed_out_jobs_cur(cur, now_iso=now_iso)
                conn.commit()
                return count
            except Exception:
                conn.rollback()
                raise

    def claim_job(
        self,
        job_id: str,
        *,
        worker_pid: Optional[int] = None,
        actor: Optional[str] = None,
        now_iso: Optional[str] = None,
    ) -> dict[str, Any]:
        parsed_id = _parse_uuid(job_id)
        if parsed_id is None:
            return {'ok': False, 'status': 'not_found', 'error_code': 'JOB_NOT_FOUND'}

        pid = os.getpid() if worker_pid is None else int(worker_pid)
        ref_ts = now_iso
        pool = self._get_pool()
        with pool.connection() as conn:
            try:
                with conn.cursor() as cur:
                    self._reconcile_timed_out_jobs_cur(cur, now_iso=ref_ts)

                    cur.execute(
                        """
                        SELECT id::text, run_label, status, seed_urls_json, max_documents,
                               max_depth, follow_links, timeout_sec, requested_by,
                               crawl_run_id::text AS crawl_run_id, worker_pid
                        FROM public.crawl_jobs
                        WHERE id = %s::uuid
                        FOR UPDATE SKIP LOCKED;
                        """,
                        (parsed_id,),
                    )
                    job_row = cur.fetchone()
                    if job_row is None:
                        cur.execute(
                            'SELECT status FROM public.crawl_jobs WHERE id = %s::uuid;',
                            (parsed_id,),
                        )
                        existing = cur.fetchone()
                        conn.rollback()
                        if existing is None:
                            return {
                                'ok': False,
                                'status': 'not_found',
                                'error_code': 'JOB_NOT_FOUND',
                            }
                        existing_status = str(existing['status'])
                        if existing_status == 'queued':
                            return {
                                'ok': False,
                                'status': 'conflict',
                                'error_code': 'JOB_LOCKED_BY_OTHER_WORKER',
                            }
                        return {
                            'ok': False,
                            'status': existing_status,
                            'error_code': f'JOB_NOT_QUEUED:{existing_status}',
                        }

                    current_status = str(job_row['status'])
                    if current_status != 'queued':
                        conn.rollback()
                        return {
                            'ok': False,
                            'status': current_status,
                            'error_code': f'JOB_NOT_QUEUED:{current_status}',
                        }

                    cur.execute(
                        """
                        SELECT id::text
                        FROM public.crawl_jobs
                        WHERE id != %s::uuid AND status IN ('running', 'cancel_requested')
                        LIMIT 1;
                        """,
                        (parsed_id,),
                    )
                    active_other = cur.fetchone()
                    if active_other is not None:
                        conn.rollback()
                        return {
                            'ok': False,
                            'status': 'conflict',
                            'error_code': 'CONCURRENT_JOB_ACTIVE',
                        }

                    cur.execute('SAVEPOINT sp_claim_job;')
                    try:
                        cur.execute(
                            """
                            UPDATE public.crawl_jobs SET
                              status = 'running',
                              worker_pid = %s,
                              started_at = COALESCE(started_at, COALESCE(%s::timestamptz, NOW())),
                              updated_at = COALESCE(%s::timestamptz, NOW())
                            WHERE id = %s::uuid AND status = 'queued';
                            """,
                            (pid, ref_ts, ref_ts, parsed_id),
                        )
                        updated_rows = cur.rowcount
                        if updated_rows is None or int(updated_rows) == 0:
                            cur.execute('ROLLBACK TO SAVEPOINT sp_claim_job;')
                            cur.execute('RELEASE SAVEPOINT sp_claim_job;')
                            conn.rollback()
                            return {
                                'ok': False,
                                'status': 'conflict',
                                'error_code': 'JOB_CLAIM_CONFLICT',
                            }
                        cur.execute('RELEASE SAVEPOINT sp_claim_job;')
                    except Exception as exc:
                        if _is_unique_violation(exc):
                            cur.execute('ROLLBACK TO SAVEPOINT sp_claim_job;')
                            cur.execute('RELEASE SAVEPOINT sp_claim_job;')
                            conn.rollback()
                            return {
                                'ok': False,
                                'status': 'conflict',
                                'error_code': 'CONCURRENT_JOB_ACTIVE',
                            }
                        raise

                    audit_actor = actor if actor is not None else job_row.get('requested_by')
                    self._append_audit_log_cur(
                        cur,
                        event_type='job_started',
                        actor=audit_actor,
                        role='crawler_admin',
                        target_type='crawl_job',
                        target_id=parsed_id,
                        status='success',
                        detail=f'worker_pid={pid}',
                    )
                    conn.commit()
                    return {
                        'ok': True,
                        'status': 'running',
                        'job': {
                            'id': str(job_row['id']),
                            'run_label': str(job_row['run_label']),
                            'status': 'running',
                            'seed_urls_json': _normalize_seed_urls(job_row['seed_urls_json']),
                            'max_documents': int(job_row['max_documents']),
                            'max_depth': int(job_row['max_depth']),
                            'follow_links': bool(job_row['follow_links']),
                            'timeout_sec': int(job_row['timeout_sec']),
                            'requested_by': (
                                str(job_row['requested_by'])
                                if job_row.get('requested_by') is not None
                                else None
                            ),
                            'crawl_run_id': job_row.get('crawl_run_id'),
                            'worker_pid': pid,
                        },
                    }
            except Exception:
                conn.rollback()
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
        parsed_id = _parse_uuid(job_id)
        if parsed_id is None:
            return True
        pool = self._get_pool()
        with pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    'SELECT status FROM public.crawl_jobs WHERE id = %s::uuid;',
                    (parsed_id,),
                )
                row = cur.fetchone()
        if row is None:
            return True
        return str(row['status']) in ('cancel_requested', 'cancelled')

    def _transition_job_cancelled_cur(
        self,
        cur: Any,
        *,
        parsed_id: str,
        error_code: str,
        crawl_run_id: Optional[str],
        stats_json_str: Optional[str],
        audit_actor: Any,
        ref_ts: Optional[str],
    ) -> bool:
        cur.execute(
            """
            UPDATE public.crawl_jobs SET
              status = 'cancelled',
              crawl_run_id = COALESCE(%s::uuid, crawl_run_id),
              stats_json = COALESCE(%s::jsonb, stats_json),
              error_code = %s,
              finished_at = COALESCE(%s::timestamptz, NOW()),
              updated_at = COALESCE(%s::timestamptz, NOW())
            WHERE id = %s::uuid AND status IN ('queued', 'running', 'cancel_requested');
            """,
            (crawl_run_id, stats_json_str, error_code, ref_ts, ref_ts, parsed_id),
        )
        applied = cur.rowcount is not None and int(cur.rowcount) > 0
        if applied:
            self._append_audit_log_cur(
                cur,
                event_type='job_cancelled',
                actor=audit_actor,
                role='crawler_admin',
                target_type='crawl_job',
                target_id=parsed_id,
                status='success',
                detail=_format_job_stats_detail(stats_json_str, error_code),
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
        parsed_id = _parse_uuid(job_id)
        if parsed_id is None:
            return False, 'not_found'
        parsed_run_id = _parse_uuid(crawl_run_id)
        stats_str = _normalize_stats_json(stats_json)
        ref_ts = now_iso

        pool = self._get_pool()
        with pool.connection() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT status, requested_by
                        FROM public.crawl_jobs
                        WHERE id = %s::uuid
                        FOR UPDATE;
                        """,
                        (parsed_id,),
                    )
                    row = cur.fetchone()
                    if row is None:
                        conn.rollback()
                        return False, 'not_found'

                    current_status = str(row['status'])
                    audit_actor = actor if actor is not None else row.get('requested_by')
                    if current_status == 'cancelled':
                        conn.rollback()
                        return False, 'cancelled'
                    if current_status == 'cancel_requested':
                        self._transition_job_cancelled_cur(
                            cur,
                            parsed_id=parsed_id,
                            error_code='CANCELLED_BY_REQUEST',
                            crawl_run_id=parsed_run_id,
                            stats_json_str=stats_str,
                            audit_actor=audit_actor,
                            ref_ts=ref_ts,
                        )
                        conn.commit()
                        return False, 'cancelled'
                    if current_status != 'running':
                        conn.rollback()
                        return False, current_status

                    cur.execute(
                        """
                        UPDATE public.crawl_jobs SET
                          status = 'completed',
                          crawl_run_id = COALESCE(%s::uuid, crawl_run_id),
                          stats_json = COALESCE(%s::jsonb, stats_json),
                          error_code = NULL,
                          finished_at = COALESCE(%s::timestamptz, NOW()),
                          updated_at = COALESCE(%s::timestamptz, NOW())
                        WHERE id = %s::uuid AND status = 'running';
                        """,
                        (parsed_run_id, stats_str, ref_ts, ref_ts, parsed_id),
                    )
                    if cur.rowcount is None or int(cur.rowcount) == 0:
                        conn.rollback()
                        return False, 'conflict'

                    self._append_audit_log_cur(
                        cur,
                        event_type='job_completed',
                        actor=audit_actor,
                        role='crawler_admin',
                        target_type='crawl_job',
                        target_id=parsed_id,
                        status='success',
                        detail=_format_job_stats_detail(stats_str, None),
                    )
                    conn.commit()
                    return True, 'completed'
            except Exception:
                conn.rollback()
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
        parsed_id = _parse_uuid(job_id)
        if parsed_id is None:
            return False, 'not_found'
        parsed_run_id = _parse_uuid(crawl_run_id)
        stats_str = _normalize_stats_json(stats_json)
        safe_error_code = (
            sanitize_audit_text_field(error_code, max_length=128, strip_control_chars=True)
            or 'WORKER_FAILURE'
        )
        ref_ts = now_iso

        pool = self._get_pool()
        with pool.connection() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT status, requested_by
                        FROM public.crawl_jobs
                        WHERE id = %s::uuid
                        FOR UPDATE;
                        """,
                        (parsed_id,),
                    )
                    row = cur.fetchone()
                    if row is None:
                        conn.rollback()
                        return False, 'not_found'

                    current_status = str(row['status'])
                    audit_actor = actor if actor is not None else row.get('requested_by')
                    if current_status == 'cancelled':
                        conn.rollback()
                        return False, 'cancelled'
                    if current_status == 'cancel_requested':
                        self._transition_job_cancelled_cur(
                            cur,
                            parsed_id=parsed_id,
                            error_code='CANCELLED_BY_REQUEST',
                            crawl_run_id=parsed_run_id,
                            stats_json_str=stats_str,
                            audit_actor=audit_actor,
                            ref_ts=ref_ts,
                        )
                        conn.commit()
                        return False, 'cancelled'
                    if current_status not in ('queued', 'running'):
                        conn.rollback()
                        return False, current_status

                    cur.execute(
                        """
                        UPDATE public.crawl_jobs SET
                          status = 'failed',
                          crawl_run_id = COALESCE(%s::uuid, crawl_run_id),
                          stats_json = COALESCE(%s::jsonb, stats_json),
                          error_code = %s,
                          finished_at = COALESCE(%s::timestamptz, NOW()),
                          updated_at = COALESCE(%s::timestamptz, NOW())
                        WHERE id = %s::uuid AND status IN ('queued', 'running');
                        """,
                        (parsed_run_id, stats_str, safe_error_code, ref_ts, ref_ts, parsed_id),
                    )
                    if cur.rowcount is None or int(cur.rowcount) == 0:
                        conn.rollback()
                        return False, 'conflict'

                    self._append_audit_log_cur(
                        cur,
                        event_type='job_failed',
                        actor=audit_actor,
                        role='crawler_admin',
                        target_type='crawl_job',
                        target_id=parsed_id,
                        status='failure',
                        detail=(
                            _format_job_stats_detail(stats_str, safe_error_code)
                            if stats_str
                            else safe_error_code
                        ),
                    )
                    conn.commit()
                    return True, 'failed'
            except Exception:
                conn.rollback()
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
        parsed_id = _parse_uuid(job_id)
        if parsed_id is None:
            return False, 'not_found'
        parsed_run_id = _parse_uuid(crawl_run_id)
        stats_str = _normalize_stats_json(stats_json)
        safe_error_code = (
            sanitize_audit_text_field(error_code, max_length=128, strip_control_chars=True)
            or 'CANCELLED_BY_REQUEST'
        )
        ref_ts = now_iso

        pool = self._get_pool()
        with pool.connection() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT status, requested_by
                        FROM public.crawl_jobs
                        WHERE id = %s::uuid
                        FOR UPDATE;
                        """,
                        (parsed_id,),
                    )
                    row = cur.fetchone()
                    if row is None:
                        conn.rollback()
                        return False, 'not_found'

                    current_status = str(row['status'])
                    audit_actor = actor if actor is not None else row.get('requested_by')
                    if current_status == 'cancelled':
                        conn.rollback()
                        return True, 'cancelled'
                    if current_status in ('completed', 'failed'):
                        conn.rollback()
                        return False, current_status

                    applied = self._transition_job_cancelled_cur(
                        cur,
                        parsed_id=parsed_id,
                        error_code=safe_error_code,
                        crawl_run_id=parsed_run_id,
                        stats_json_str=stats_str,
                        audit_actor=audit_actor,
                        ref_ts=ref_ts,
                    )
                    if not applied:
                        conn.rollback()
                        return False, 'conflict'
                    conn.commit()
                    return True, 'cancelled'
            except Exception:
                conn.rollback()
                raise

    def close(self) -> None:
        if self._pool is not None:
            try:
                self._pool.close()
            except Exception:
                pass
            self._pool = None
