from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Optional

from crawler.models import (
    CrawlDomain,
    CrawledDocument,
    CrawlRunStats,
    CrawlUrl,
    CrawlUrlStatus,
    FrontierMetrics,
    SearchHit,
)


class CrawlerStorageAdapter(ABC):
    """Abstract repository contract decoupling crawler logic from database engines."""

    backend_name: str = 'abstract'

    @abstractmethod
    def initialize(self) -> None:
        """Create tables/indexes if needed before crawling."""

    @abstractmethod
    def upsert_domain(self, domain: CrawlDomain) -> int:
        """Insert or update an allowed domain entry and return its domain ID."""

    @abstractmethod
    def get_domain_by_host(self, domain: str) -> Optional[CrawlDomain]:
        """Look up domain configuration by normalized hostname."""

    @abstractmethod
    def record_url_state(self, url_record: CrawlUrl) -> int:
        """Insert or update URL frontier state and return its ID."""

    @abstractmethod
    def enqueue_frontier_urls(self, items: list[CrawlUrl]) -> dict[str, int]:
        """
        Idempotently persist normalized frontier URLs without resetting completed,
        processing, or retry_scheduled rows. Returns counts:
          {'inserted': int, 'already_completed': int, 'already_existing': int}
        """

    @abstractmethod
    def reclaim_expired_leases(
        self,
        *,
        max_attempts: int = 3,
        now_iso: Optional[str] = None,
    ) -> int:
        """
        Recover processing rows whose lease_expires_at has passed.
        Rows under max_attempts return to retry_scheduled; others transition to failed.
        """

    @abstractmethod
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
        """Atomically claim up to `limit` eligible pending or due retry_scheduled URLs."""

    @abstractmethod
    def renew_frontier_lease(
        self,
        url_id: int,
        worker_id: str,
        *,
        lease_sec: float = 60.0,
        now_iso: Optional[str] = None,
    ) -> bool:
        """Extend lease_expires_at for an actively owned processing URL."""

    @abstractmethod
    def release_frontier_lease(
        self,
        url_id: int,
        worker_id: str,
        *,
        now_iso: Optional[str] = None,
    ) -> bool:
        """Cooperatively release a claimed URL back to pending on pre-fetch cancellation/shutdown."""

    @abstractmethod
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
        """Atomically mark a fenced processing URL as completed/fetched."""

    @abstractmethod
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
        """Atomically record failure on a fenced processing URL and schedule retry or terminal failure."""

    @abstractmethod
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
        """Register or update crawler worker liveness telemetry."""

    @abstractmethod
    def get_frontier_metrics(
        self,
        *,
        active_window_sec: float = 120.0,
        now_iso: Optional[str] = None,
    ) -> FrontierMetrics:
        """Return current persistent frontier queue and active worker metrics."""

    @abstractmethod
    def is_url_fetched(self, url_hash: str) -> bool:
        """Return True if a canonical URL hash was already fetched."""

    @abstractmethod
    def has_content_hash(self, content_sha256: str) -> bool:
        """Return True if an identical content SHA-256 already exists."""

    @abstractmethod
    def get_recent_simhashes(self, limit: int = 500) -> list[tuple[str, int]]:
        """Return recent (doc_id, simhash64) pairs for near-duplicate checks."""

    @abstractmethod
    def save_document(self, doc: CrawledDocument) -> tuple[str, bool]:
        """Persist a document safely; returns (doc_id, inserted_new)."""

    @abstractmethod
    def search_documents(
        self,
        query: str,
        limit: int = 10,
        language: Optional[str] = None,
    ) -> list[SearchHit]:
        """Search stored documents for testing and verification."""

    @abstractmethod
    def start_crawl_run(self, run_label: str, max_documents_limit: int) -> str:
        """Record start of a crawl run and return run ID."""

    @abstractmethod
    def finish_crawl_run(
        self,
        run_id: str,
        stats: CrawlRunStats,
        status: str = 'completed',
        notes: Optional[str] = None,
    ) -> None:
        """Finalize crawl run metrics."""

    @abstractmethod
    def get_stats(self) -> dict[str, int]:
        """Return aggregate row counts across storage tables."""

    @abstractmethod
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
        """Append a redacted, insert-only audit log record (no RETURNING/UPDATE/DELETE)."""

    @abstractmethod
    def reconcile_timed_out_jobs(
        self,
        *,
        now_iso: Optional[str] = None,
    ) -> int:
        """Transition expired running/cancel_requested jobs past timeout_sec + grace window."""

    @abstractmethod
    def claim_job(
        self,
        job_id: str,
        *,
        worker_pid: Optional[int] = None,
        actor: Optional[str] = None,
        now_iso: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        Atomically claim a queued crawl job for execution and transition it to 'running'.
        Respects single-active-job concurrency rules and records a 'job_started' audit log.
        """

    @abstractmethod
    def mark_job_running(
        self,
        job_id: str,
        *,
        worker_pid: Optional[int] = None,
        actor: Optional[str] = None,
        now_iso: Optional[str] = None,
    ) -> tuple[bool, str]:
        """Atomically transition a queued job to 'running', guarding against concurrent claims."""

    @abstractmethod
    def is_cancel_requested(self, job_id: str) -> bool:
        """Return True if the job does not exist or is in 'cancel_requested'/'cancelled' state."""

    @abstractmethod
    def finish_job(
        self,
        job_id: str,
        *,
        crawl_run_id: Optional[str] = None,
        stats_json: Optional[str] = None,
        actor: Optional[str] = None,
        now_iso: Optional[str] = None,
    ) -> tuple[bool, str]:
        """
        Atomically mark a running job 'completed'. Never overwrites 'cancel_requested'
        or 'cancelled' states (transitions 'cancel_requested' to 'cancelled' instead).
        """

    @abstractmethod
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
        """
        Atomically mark a queued/running job 'failed'. Never overwrites 'completed',
        'cancelled', or 'cancel_requested' (transitions 'cancel_requested' to 'cancelled').
        """

    @abstractmethod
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
        """
        Atomically mark a queued/running/cancel_requested job 'cancelled'.
        Never overwrites 'completed' or 'failed'.
        """

    @abstractmethod
    def close(self) -> None:
        """Release underlying connections cleanly."""
