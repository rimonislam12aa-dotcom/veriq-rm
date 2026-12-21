from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import sqlite3
import threading
import time
from typing import Any, Callable, Optional
from urllib.parse import urlsplit
import uuid

from crawler.config import DEFAULT_SQLITE_PATH, load_crawler_config
from crawler.dedup import normalize_domain_host
from crawler.engine import VeriqBasicCrawler
from crawler.models import CrawlDomain, CrawlRunStats
from crawler.redaction import (
    sanitize_audit_actor,
    sanitize_audit_target_id,
    sanitize_audit_text_field,
)
from crawler.security import HttpFetcherFn
from crawler.storage.base import CrawlerStorageAdapter
from crawler.storage.factory import create_storage_adapter
from crawler.storage.sqlite_adapter import SqliteTemporaryStorageAdapter

ACTIVE_JOB_STATUSES = ('running', 'cancel_requested')
MAX_WORKER_CONCURRENCY = 4


def load_seed_domains(path: str = 'crawler/seed_domains.json') -> list[CrawlDomain]:
    raw = json.loads(Path(path).read_text(encoding='utf-8'))
    return [
        CrawlDomain(
            domain=item['domain'],
            display_name=item['display_name'],
            base_url=item['base_url'],
            category_hint=item['category_hint'],
            primary_language=item.get('primary_language', 'en'),
            is_enabled=bool(item.get('is_enabled', True)),
            crawl_delay_ms=int(item.get('crawl_delay_ms', 2000)),
            max_pages_per_run=int(item.get('max_pages_per_run', 50)),
            authority_score=int(item.get('authority_score', 50)),
            notes=item.get('notes'),
        )
        for item in raw
    ]


def _append_audit_log(
    conn: sqlite3.Connection,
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

    conn.execute(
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


def _ensure_seed_domains_present(storage: SqliteTemporaryStorageAdapter) -> None:
    for domain in load_seed_domains():
        host = normalize_domain_host(domain.domain)
        if storage.get_domain_by_host(host) is None:
            storage.upsert_domain(domain)


def _is_cancel_requested(storage: SqliteTemporaryStorageAdapter, job_id: str) -> bool:
    with storage._lock:
        row = storage._conn.execute(
            'SELECT status FROM crawl_jobs WHERE id = ?',
            (job_id,),
        ).fetchone()
    if row is None:
        return True
    return str(row['status']) in ('cancel_requested', 'cancelled')


def _serialize_stats(stats: CrawlRunStats) -> str:
    payload = {
        'run_id': stats.run_id,
        'pages_fetched': stats.pages_fetched,
        'documents_inserted': stats.documents_inserted,
        'documents_updated': stats.documents_updated,
        'duplicates_skipped': stats.duplicates_skipped,
        'robots_skipped': stats.robots_skipped,
        'disallowed_domains_skipped': stats.disallowed_domains_skipped,
        'ssrf_blocked': stats.ssrf_blocked,
        'skipped_urls_count': stats.skipped_urls_count,
        'errors_count': stats.errors_count,
        'cancelled': stats.cancelled,
        'timed_out': stats.timed_out,
        'skipped_urls': stats.skipped_urls[:20],
    }
    return json.dumps(payload, ensure_ascii=False)


def _resolve_bounded_concurrency(explicit: Optional[int]) -> int:
    if explicit is not None:
        return max(1, min(MAX_WORKER_CONCURRENCY, int(explicit)))
    raw = os.environ.get('VERIQ_WORKER_MAX_CONCURRENCY', '').strip()
    if raw:
        try:
            return max(1, min(MAX_WORKER_CONCURRENCY, int(raw)))
        except ValueError:
            pass
    return 2


def run_crawl_job(
    job_id: str,
    *,
    sqlite_path: Optional[str] = None,
    storage_backend: Optional[str] = None,
    postgres_dsn: Optional[str] = None,
    fetcher: Optional[HttpFetcherFn] = None,
    enforce_rate_limit: bool = True,
    max_runtime_override: Optional[int] = None,
    seed_domains_path: str = 'crawler/seed_domains.json',
    max_workers: Optional[int] = None,
    worker_id: Optional[str] = None,
    stop_event: Optional[threading.Event] = None,
    lease_duration_sec: float = 60.0,
) -> dict[str, Any]:
    """
    Execute a queued crawl_jobs record using create_storage_adapter storage resolution.
    Worker confirms 'running' before crawling, reclaims stale URL leases,
    processes eligible frontier items with bounded concurrency, and atomically
    records 'completed', 'cancelled', or 'failed' upon completion.
    If a non-SQLite backend (e.g., postgres) is selected, fails closed because
    PostgresStorageAdapter does not yet implement crawl_jobs/audit_logs lifecycle methods.
    """
    cfg = load_crawler_config()
    resolved_backend = (storage_backend or cfg.storage_backend or 'postgres').strip().lower()
    resolved_path = sqlite_path or cfg.sqlite_path or DEFAULT_SQLITE_PATH
    resolved_pg_dsn = postgres_dsn if postgres_dsn is not None else cfg.postgres_dsn
    storage = create_storage_adapter(
        backend=resolved_backend,
        sqlite_path=resolved_path if resolved_backend in ('sqlite', 'temp', 'temporary') else None,
        postgres_dsn=resolved_pg_dsn,
    )

    try:
        if not isinstance(storage, SqliteTemporaryStorageAdapter):
            return {
                'ok': False,
                'job_id': job_id,
                'status': 'failed',
                'error_code': 'POSTGRES_JOB_LIFECYCLE_UNSUPPORTED',
                'backend': getattr(storage, 'backend_name', resolved_backend),
            }

        storage.initialize()
        conn = storage._conn

        with storage._lock:
            storage._begin_immediate()
            job_row = conn.execute(
                'SELECT * FROM crawl_jobs WHERE id = ?',
                (job_id,),
            ).fetchone()
            if job_row is None:
                conn.rollback()
                return {'ok': False, 'status': 'not_found', 'error_code': 'JOB_NOT_FOUND'}

            current_status = str(job_row['status'])
            if current_status != 'queued':
                conn.rollback()
                return {
                    'ok': False,
                    'status': current_status,
                    'error_code': f'JOB_NOT_QUEUED:{current_status}',
                }

            active_other = conn.execute(
                "SELECT id FROM crawl_jobs WHERE id != ? AND status IN ('running', 'cancel_requested') LIMIT 1",
                (job_id,),
            ).fetchone()
            if active_other is not None:
                conn.rollback()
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
            conn.execute(
                """
                UPDATE crawl_jobs SET
                  status = 'running',
                  worker_pid = ?,
                  started_at = COALESCE(started_at, datetime('now')),
                  updated_at = datetime('now')
                WHERE id = ? AND status = 'queued';
                """,
                (os.getpid(), job_id),
            )
            _append_audit_log(
                conn,
                event_type='job_started',
                actor=requested_by,
                role='crawler_admin',
                target_type='crawl_job',
                target_id=job_id,
                status='success',
                detail=f'worker_pid={os.getpid()}',
            )
            conn.commit()

        if Path(seed_domains_path).exists():
            for domain in load_seed_domains(seed_domains_path):
                host = normalize_domain_host(domain.domain)
                if storage.get_domain_by_host(host) is None:
                    storage.upsert_domain(domain)

        seed_urls = json.loads(str(job_row['seed_urls_json']))
        timeout_sec = (
            max_runtime_override
            if max_runtime_override is not None
            else int(job_row['timeout_sec'])
        )
        bounded_workers = _resolve_bounded_concurrency(max_workers)
        crawler = VeriqBasicCrawler(
            storage=storage,
            fetcher=fetcher,
            enforce_rate_limit=enforce_rate_limit,
            max_workers=bounded_workers,
            lease_duration_sec=lease_duration_sec,
            worker_id=worker_id,
            stop_event=stop_event,
        )

        def _should_cancel() -> bool:
            if stop_event is not None and stop_event.is_set():
                return True
            return _is_cancel_requested(storage, job_id)

        try:
            stats = crawler.crawl_urls(
                seed_urls,
                run_label=str(job_row['run_label']),
                max_documents=int(job_row['max_documents']),
                max_depth=int(job_row['max_depth']),
                follow_same_domain_links=bool(job_row['follow_links']),
                should_cancel=_should_cancel,
                max_runtime_sec=timeout_sec,
                max_workers=bounded_workers,
                job_id=job_id,
            )
            cancel_flag = stats.cancelled or _should_cancel()
            if cancel_flag:
                final_status = 'cancelled'
                error_code: Optional[str] = 'CANCELLED_BY_REQUEST'
                audit_event = 'job_cancelled'
                audit_status = 'success'
            elif stats.timed_out:
                final_status = 'failed'
                error_code = 'JOB_TIMEOUT'
                audit_event = 'job_failed'
                audit_status = 'failure'
            else:
                final_status = 'completed'
                error_code = None
                audit_event = 'job_completed'
                audit_status = 'success'

            stats_json = _serialize_stats(stats)
            with storage._lock:
                storage._begin_immediate()
                conn.execute(
                    """
                    UPDATE crawl_jobs SET
                      status = ?,
                      crawl_run_id = COALESCE(?, crawl_run_id),
                      stats_json = ?,
                      error_code = ?,
                      finished_at = datetime('now'),
                      updated_at = datetime('now')
                    WHERE id = ?;
                    """,
                    (final_status, stats.run_id, stats_json, error_code, job_id),
                )
                _append_audit_log(
                    conn,
                    event_type=audit_event,
                    actor=requested_by,
                    role='crawler_admin',
                    target_type='crawl_job',
                    target_id=job_id,
                    status=audit_status,
                    detail=f'inserted={stats.documents_inserted},fetched={stats.pages_fetched},error={error_code or "none"}',
                )
                conn.commit()
            return {
                'ok': final_status != 'failed',
                'job_id': job_id,
                'status': final_status,
                'error_code': error_code,
                'crawl_run_id': stats.run_id,
                'stats': json.loads(stats_json),
            }
        except Exception as exc:
            err_code = f'WORKER_EXCEPTION:{type(exc).__name__}'
            with storage._lock:
                storage._begin_immediate()
                conn.execute(
                    """
                    UPDATE crawl_jobs SET
                      status = 'failed',
                      error_code = ?,
                      finished_at = datetime('now'),
                      updated_at = datetime('now')
                    WHERE id = ?;
                    """,
                    (err_code, job_id),
                )
                _append_audit_log(
                    conn,
                    event_type='job_failed',
                    actor=requested_by,
                    role='crawler_admin',
                    target_type='crawl_job',
                    target_id=job_id,
                    status='failure',
                    detail=err_code,
                )
                conn.commit()
            return {
                'ok': False,
                'job_id': job_id,
                'status': 'failed',
                'error_code': err_code,
            }
    finally:
        storage.close()


def verify_worker_hmac(secret: str, timestamp: str, raw_body: bytes, signature: str) -> bool:
    if len(secret) < 32:
        return False
    try:
        ts_val = int(timestamp)
    except ValueError:
        return False
    now_sec = int(time.time())
    if abs(now_sec - ts_val) > 120:
        return False
    signed_payload = f'{ts_val}.'.encode('utf-8') + raw_body
    expected = hmac.new(secret.encode('utf-8'), signed_payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.strip().lower())


class CrawlerWorkerService:
    """
    Bounded-concurrency HTTP worker service with startup lease recovery,
    periodic heartbeats, duplicate job submission protection, health probe,
    and graceful shutdown.
    """

    def __init__(
        self,
        *,
        host: str = '127.0.0.1',
        port: int = 8787,
        hmac_secret: Optional[str] = None,
        sqlite_path: Optional[str] = None,
        storage_backend: Optional[str] = None,
        postgres_dsn: Optional[str] = None,
        max_workers: Optional[int] = None,
        max_queued: Optional[int] = None,
        heartbeat_interval_sec: float = 10.0,
        job_runner: Optional[Callable[..., dict[str, Any]]] = None,
    ) -> None:
        resolved_secret = (
            hmac_secret
            if hmac_secret is not None
            else os.environ.get('CRAWLER_WORKER_HMAC_SECRET', '').strip()
        )
        if len(resolved_secret) < 32:
            raise RuntimeError(
                'CRAWLER_WORKER_HMAC_SECRET (>= 32 characters) is required to run serve-worker.'
            )

        self.host = host
        self.port = port
        self._hmac_secret = resolved_secret
        cfg = load_crawler_config()
        self._explicit_storage_backend = storage_backend
        self._explicit_postgres_dsn = postgres_dsn
        self.storage_backend = (storage_backend or cfg.storage_backend or 'postgres').strip().lower()
        self.sqlite_path = (
            (sqlite_path or cfg.sqlite_path or DEFAULT_SQLITE_PATH)
            if self.storage_backend in ('sqlite', 'temp', 'temporary')
            else None
        )
        self._postgres_dsn = postgres_dsn if postgres_dsn is not None else cfg.postgres_dsn
        self.max_workers = _resolve_bounded_concurrency(max_workers)
        self.max_queued = max(self.max_workers, max_queued or (self.max_workers * 4))
        self.heartbeat_interval_sec = max(0.05, float(heartbeat_interval_sec))
        self.worker_id = f'worker-svc-{os.getpid()}-{uuid.uuid4().hex[:8]}'
        self._job_runner = job_runner or run_crawl_job

        self._lock = threading.Lock()
        self._maintenance_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._shutting_down = False
        self._stopped = False
        self._serving = False
        self._inflight_jobs: dict[str, Future[dict[str, Any]]] = {}
        self._maintenance_initialized = False
        self._last_maintenance_ok: Optional[bool] = None
        self._last_maintenance_error_code: Optional[str] = None
        self._maintenance_storage: Optional[CrawlerStorageAdapter] = create_storage_adapter(
            backend=self.storage_backend,
            sqlite_path=self.sqlite_path,
            postgres_dsn=self._postgres_dsn,
        )

        self._executor: Optional[ThreadPoolExecutor] = None
        try:
            self._executor = ThreadPoolExecutor(
                max_workers=self.max_workers,
                thread_name_prefix='veriq-worker-svc',
            )
            self._httpd = self._build_server()
            self.bound_port = int(self._httpd.server_address[1])
            self._maintenance_thread: Optional[threading.Thread] = None
        except Exception:
            if self._executor is not None:
                self._executor.shutdown(wait=False, cancel_futures=True)
            if self._maintenance_storage is not None:
                try:
                    self._maintenance_storage.close()
                finally:
                    self._maintenance_storage = None
            raise

    def get_health_status(self) -> tuple[int, dict[str, Any]]:
        """
        Return HTTP status code and secret-free JSON health status without
        performing any database writes or opening new database connections.
        """
        with self._lock:
            shutting_down = self._shutting_down or self._stopped or self._stop_event.is_set()
            active_jobs = sum(1 for fut in self._inflight_jobs.values() if not fut.done())
            queued_jobs = len(self._inflight_jobs)
        with self._maintenance_lock:
            maintenance_ok = self._last_maintenance_ok
            maintenance_err = self._last_maintenance_error_code
            has_storage = self._maintenance_storage is not None

        backend_label = getattr(self._maintenance_storage, 'backend_name', self.storage_backend)
        if shutting_down or not has_storage:
            return 503, {
                'ok': False,
                'status': 'shutting_down',
                'backend': backend_label,
                'acceptingJobs': False,
                'activeJobs': active_jobs,
            }
        if maintenance_ok is False:
            return 503, {
                'ok': False,
                'status': 'degraded',
                'backend': backend_label,
                'acceptingJobs': False,
                'activeJobs': active_jobs,
                'code': maintenance_err or 'MAINTENANCE_ERROR',
            }
        return 200, {
            'ok': True,
            'status': 'ok',
            'backend': backend_label,
            'acceptingJobs': True,
            'activeJobs': active_jobs,
            'queuedJobs': queued_jobs,
        }

    def _build_server(self) -> ThreadingHTTPServer:
        service = self

        class WorkerHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return  # Never log raw headers/secrets to stdout

            def _request_path(self) -> str:
                return urlsplit(self.path).path

            def _send_json(
                self,
                code: int,
                payload: dict[str, Any],
                extra_headers: Optional[dict[str, str]] = None,
                *,
                include_body: bool = True,
            ) -> None:
                raw = json.dumps(payload).encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                if extra_headers:
                    for hdr_k, hdr_v in extra_headers.items():
                        self.send_header(hdr_k, hdr_v)
                self.end_headers()
                if include_body:
                    self.wfile.write(raw)

            def _send_method_not_allowed(self, allowed: str, *, include_body: bool = True) -> None:
                self._send_json(
                    405,
                    {'ok': False, 'code': 'METHOD_NOT_ALLOWED'},
                    extra_headers={'Allow': allowed},
                    include_body=include_body,
                )

            def do_GET(self) -> None:  # noqa: N802
                req_path = self._request_path()
                if req_path == '/health':
                    code, payload = service.get_health_status()
                    extra = {'Retry-After': '5'} if code == 503 else None
                    self._send_json(code, payload, extra_headers=extra)
                    return
                if req_path == '/worker/jobs/start':
                    self._send_method_not_allowed('POST')
                    return
                self._send_json(404, {'ok': False, 'code': 'NOT_FOUND'})

            def do_HEAD(self) -> None:  # noqa: N802
                req_path = self._request_path()
                if req_path == '/health':
                    code, payload = service.get_health_status()
                    extra = {'Retry-After': '5'} if code == 503 else None
                    self._send_json(code, payload, extra_headers=extra, include_body=False)
                    return
                if req_path == '/worker/jobs/start':
                    self._send_method_not_allowed('POST', include_body=False)
                    return
                self._send_json(404, {'ok': False, 'code': 'NOT_FOUND'}, include_body=False)

            def do_POST(self) -> None:  # noqa: N802
                req_path = self._request_path()
                if req_path == '/health':
                    self._send_method_not_allowed('GET')
                    return
                if req_path != '/worker/jobs/start':
                    self._send_json(404, {'ok': False, 'code': 'NOT_FOUND'})
                    return

                length_hdr = self.headers.get('Content-Length', '0')
                try:
                    content_len = int(length_hdr)
                except ValueError:
                    self._send_json(400, {'ok': False, 'code': 'INVALID_LENGTH'})
                    return
                if content_len <= 0 or content_len > 16_384:
                    self._send_json(400, {'ok': False, 'code': 'INVALID_BODY_SIZE'})
                    return

                raw_body = self.rfile.read(content_len)
                ts = self.headers.get('X-VERIQ-Timestamp', '')
                sig = self.headers.get('X-VERIQ-Signature', '')
                if not verify_worker_hmac(service._hmac_secret, ts, raw_body, sig):
                    self._send_json(401, {'ok': False, 'code': 'INVALID_WORKER_SIGNATURE'})
                    return

                try:
                    body = json.loads(raw_body.decode('utf-8'))
                    job_id = str(body.get('jobId') or '').strip()
                    uuid.UUID(job_id)
                except Exception:
                    self._send_json(400, {'ok': False, 'code': 'INVALID_JOB_ID'})
                    return

                status_code, response_payload = service.submit_job(job_id)
                extra = {'Retry-After': '5'} if status_code == 503 else None
                self._send_json(status_code, response_payload, extra_headers=extra)

            def _handle_unsupported_method(self) -> None:
                req_path = self._request_path()
                if req_path == '/health':
                    self._send_method_not_allowed('GET')
                    return
                if req_path == '/worker/jobs/start':
                    self._send_method_not_allowed('POST')
                    return
                self._send_json(404, {'ok': False, 'code': 'NOT_FOUND'})

            do_PUT = _handle_unsupported_method
            do_DELETE = _handle_unsupported_method
            do_PATCH = _handle_unsupported_method
            do_OPTIONS = _handle_unsupported_method

        return ThreadingHTTPServer((self.host, self.port), WorkerHandler)

    def _run_startup_and_maintenance_tick(self, status: Optional[str] = None) -> None:
        with self._maintenance_lock:
            storage = self._maintenance_storage
            if storage is None:
                return
            try:
                if not self._maintenance_initialized:
                    storage.initialize()
                    self._maintenance_initialized = True
                storage.reclaim_expired_leases()
                with self._lock:
                    active_count = len(self._inflight_jobs)
                    shutting_down = self._shutting_down
                effective_status = status or (
                    'stopping' if shutting_down else ('running' if active_count > 0 else 'idle')
                )
                storage.upsert_worker_heartbeat(
                    self.worker_id,
                    pid=os.getpid(),
                    status=effective_status,
                    active_tasks=active_count,
                    max_concurrency=self.max_workers,
                )
                self._last_maintenance_ok = True
                self._last_maintenance_error_code = None
            except Exception as exc:
                # Maintenance ticks must never kill the HTTP listener loop
                self._maintenance_initialized = False
                self._last_maintenance_ok = False
                self._last_maintenance_error_code = f'MAINTENANCE_{type(exc).__name__}'

    def _maintenance_loop(self) -> None:
        self._run_startup_and_maintenance_tick()
        while not self._stop_event.wait(timeout=self.heartbeat_interval_sec):
            self._run_startup_and_maintenance_tick()

    def submit_job(self, job_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock:
            if self._shutting_down:
                return 503, {'ok': False, 'code': 'WORKER_SHUTTING_DOWN'}
            existing = self._inflight_jobs.get(job_id)
            if existing is not None and not existing.done():
                return 202, {
                    'ok': True,
                    'accepted': True,
                    'deduplicated': True,
                    'jobId': job_id,
                }
            if len(self._inflight_jobs) >= self.max_queued:
                return 503, {
                    'ok': False,
                    'code': 'WORKER_BUSY',
                    'message': 'Worker concurrency queue is full; retry shortly.',
                }

            assert self._executor is not None
            fut = self._executor.submit(self._execute_job, job_id)
            self._inflight_jobs[job_id] = fut

            def _cleanup(_done: Future[dict[str, Any]]) -> None:
                with self._lock:
                    if self._inflight_jobs.get(job_id) is _done:
                        self._inflight_jobs.pop(job_id, None)

            fut.add_done_callback(_cleanup)
            return 202, {'ok': True, 'accepted': True, 'jobId': job_id}

    def _execute_job(self, job_id: str) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            'max_workers': self.max_workers,
            'worker_id': f'{self.worker_id}:{job_id[:8]}',
            'stop_event': self._stop_event,
        }
        if self.sqlite_path is not None:
            kwargs['sqlite_path'] = self.sqlite_path
        if self._explicit_storage_backend is not None or self._explicit_postgres_dsn is not None:
            kwargs['storage_backend'] = self.storage_backend
            kwargs['postgres_dsn'] = self._postgres_dsn
        return self._job_runner(job_id, **kwargs)

    def start_background_maintenance(self) -> None:
        if self._maintenance_thread is None:
            self._run_startup_and_maintenance_tick(status='starting')
            self._maintenance_thread = threading.Thread(
                target=self._maintenance_loop,
                name='veriq-worker-heartbeat',
                daemon=True,
            )
            self._maintenance_thread.start()

    def serve_forever(self) -> None:
        self.start_background_maintenance()
        with self._lock:
            if self._stopped or self._shutting_down:
                return
            self._serving = True
        try:
            self._httpd.serve_forever()
        finally:
            with self._lock:
                self._serving = False
            self.stop()

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._shutting_down = True
            self._stop_event.set()
            self._stopped = True
            was_serving = self._serving

        self._run_startup_and_maintenance_tick(status='stopping')
        if was_serving:
            try:
                self._httpd.shutdown()
            except Exception:
                pass
        try:
            self._httpd.server_close()
        except Exception:
            pass
        if self._executor is not None:
            self._executor.shutdown(wait=True, cancel_futures=False)
        if self._maintenance_thread is not None and self._maintenance_thread.is_alive():
            self._maintenance_thread.join(timeout=2.0)
        self._run_startup_and_maintenance_tick(status='stopped')
        with self._maintenance_lock:
            if self._maintenance_storage is not None:
                try:
                    self._maintenance_storage.close()
                finally:
                    self._maintenance_storage = None
                    self._maintenance_initialized = False


def serve_worker(
    host: str = '127.0.0.1',
    port: int = 8787,
    *,
    sqlite_path: Optional[str] = None,
    storage_backend: Optional[str] = None,
    postgres_dsn: Optional[str] = None,
    max_workers: Optional[int] = None,
    max_queued: Optional[int] = None,
    heartbeat_interval_sec: float = 10.0,
) -> None:
    """
    Optional HMAC-authenticated HTTP endpoint for separated worker hosting.
    Requires CRAWLER_WORKER_HMAC_SECRET (>= 32 chars) in environment.
    """
    service = CrawlerWorkerService(
        host=host,
        port=port,
        sqlite_path=sqlite_path,
        storage_backend=storage_backend,
        postgres_dsn=postgres_dsn,
        max_workers=max_workers,
        max_queued=max_queued,
        heartbeat_interval_sec=heartbeat_interval_sec,
    )

    prev_sigint = None
    prev_sigterm = None
    install_signals = threading.current_thread() is threading.main_thread()
    if install_signals:
        def _handle_shutdown(_signum: int, _frame: Any) -> None:
            threading.Thread(target=service.stop, daemon=True).start()

        prev_sigint = signal.getsignal(signal.SIGINT)
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGINT, _handle_shutdown)
        signal.signal(signal.SIGTERM, _handle_shutdown)

    try:
        service.serve_forever()
    finally:
        service.stop()
        if install_signals:
            if prev_sigint is not None:
                signal.signal(signal.SIGINT, prev_sigint)
            if prev_sigterm is not None:
                signal.signal(signal.SIGTERM, prev_sigterm)
