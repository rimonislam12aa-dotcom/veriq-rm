# VERIQ — PostgreSQL Crawler Job Lifecycle Gap Report

**Guard Status:** Active and preserved (`crawler/worker.py:181-188` returns `POSTGRES_JOB_LIFECYCLE_UNSUPPORTED` for non-SQLite backends).  
**Important:** Do **not** remove this guard until every missing adapter operation below is implemented, role-verified, and tested against live PostgreSQL.

---

## 1. What Already Exists in `PostgresStorageAdapter` (`crawler/storage/postgres_adapter.py`)

`PostgresStorageAdapter` already implements the **frontier URL** and **worker heartbeat** contract:
- `upsert_domain`, `get_domain_by_host`
- `record_url_state`, `enqueue_frontier_urls`
- `reclaim_expired_leases`, `claim_frontier_batch` (`FOR UPDATE SKIP LOCKED`), `renew_frontier_lease`, `release_frontier_lease`
- `complete_frontier_url`, `fail_frontier_url`
- `upsert_worker_heartbeat`, `get_frontier_metrics`
- `save_document`, `search_documents`, `is_url_fetched`, `has_content_hash`, `get_recent_simhashes`
- `start_crawl_run`, `finish_crawl_run`, `get_stats`

## 2. Exact Missing Operations (Why `worker.py` Fails Closed)

`crawler/worker.py` directly accesses `storage._conn` and `storage._lock` on `SqliteTemporaryStorageAdapter` for all `crawl_jobs` and `audit_logs` operations. None of these exist on `CrawlerStorageAdapter` or `PostgresStorageAdapter`:

| Capability | SQLite Location (`crawler/worker.py`) | Required PostgreSQL Method | Key PostgreSQL & Concurrency Requirement |
| --- | --- | --- | --- |
| **Job claiming & transition to `running`** | Lines `193–250` (`BEGIN IMMEDIATE`, `SELECT`, active-other check, `UPDATE ... WHERE status='queued'`) | `claim_crawl_job(job_id, worker_pid, worker_id)` | Single transaction using `SELECT ... FOR UPDATE`, handling `idx_crawl_jobs_single_active` partial unique index (`UniqueViolation` → `CONCURRENT_JOB_ACTIVE`). Must check `status = 'queued'` atomically. |
| **Job fetch / metadata read** | Lines `195–198`, `258–289` | `get_crawl_job(job_id)` | Return typed dataclass with `seed_urls` (already `JSONB` list), `run_label`, `max_documents`, `max_depth`, `follow_links`, `timeout_sec`, `requested_by`, `status`. |
| **Cancellation polling** | Lines `105–113` (`_is_cancel_requested`) | `is_job_cancel_requested(job_id)` | Lightweight `SELECT status FROM public.crawl_jobs WHERE id = %s::uuid;` returning `True` if missing or in `('cancel_requested', 'cancelled')`. |
| **Job completion / cancellation / timeout finalization** | Lines `309–335` | `finalize_crawl_job(job_id, status, crawl_run_id, stats, error_code)` | Atomic `UPDATE` guarding terminal state transition (`WHERE id = %s::uuid AND status IN ('running', 'cancel_requested')`), casting `stats_json` as `::jsonb`, setting `finished_at = NOW()`. |
| **Exception failure handling** | Lines `344–370` | `fail_crawl_job(job_id, error_code)` | Same atomic state transition guard inside its own clean transaction (rollback any aborted transaction first!). |
| **Append-only audit logging** | Lines `55–95` (`_append_audit_log`) | `append_audit_log(...)` | **CRITICAL ROLE CONSTRAINT:** `veriq_crawler_rw` has **append-only `INSERT`** on `public.audit_logs` (NO `SELECT`, `UPDATE`, or `DELETE`). Must execute plain `INSERT INTO public.audit_logs (...) VALUES (...)` with **NO `RETURNING` clause**. |
| **Stale / crashed job recovery** | *(not implemented in SQLite either)* | `reclaim_stale_crawl_jobs(stale_after_sec)` | Detect `running`/`cancel_requested` jobs whose worker heartbeat in `crawler_workers` has expired and transition safely to `failed` with audit entry (prevents permanent lock of `idx_crawl_jobs_single_active`). |
| **Retry & idempotency coordination** | Partial (`crawl_urls` only) | Worker-level coordination | Reconcile `crawl_jobs.urls_hash` partial unique index (`idx_crawl_jobs_unique_active_urls_hash`) with `crawl_urls` retry state so retried jobs do not strand rows. |

## 3. Role Permission Alignment (`db/roles/002` & `db/roles/003`)

| Table | `veriq_crawler_rw` Grants | `veriq_api_admin` Grants | Compatibility Note |
| --- | --- | --- | --- |
| `public.crawl_jobs` | `SELECT, UPDATE` (no `INSERT`, no `DELETE`) | `SELECT, INSERT, UPDATE` | Matches separation: Admin API enqueues jobs; Python worker claims/updates them. |
| `public.audit_logs` | `INSERT` **only** (no `SELECT`/`UPDATE`/`DELETE`) | `SELECT, INSERT` | Worker **must never** use `RETURNING` or `SELECT` on `audit_logs`. |
| `public.crawler_workers` | `SELECT, INSERT, UPDATE` | `SELECT` | Compatible with heartbeat liveness monitoring. |
| `public.crawl_runs` | `SELECT, INSERT, UPDATE` | `SELECT` | Compatible. |
| `public.revoked_tokens` | **NONE** | `SELECT, INSERT, DELETE` | Worker must never touch JWT revocation. |
| `public.schema_migrations` | **NONE** | **NONE** | Migration runner only. |

## 4. Recommended Implementation Sequence (Future Phase — Not Implemented Here)

1. Add abstract job-lifecycle & audit methods to `CrawlerStorageAdapter` (or a dedicated `CrawlJobRepository` mixin) so `worker.py` stops touching `_conn`/`_lock`.
2. Implement those methods on both `SqliteTemporaryStorageAdapter` and `PostgresStorageAdapter` (explicitly preserving plain `INSERT` without `RETURNING` on `audit_logs`).
3. Verify concurrent double-claim, cancel race, crash recovery, and `veriq_crawler_rw` least-privilege behavior against a real PostgreSQL 18.7 test branch (CI `pg16-verify.yml`).
4. Only after all live PostgreSQL lifecycle tests pass, replace the `POSTGRES_JOB_LIFECYCLE_UNSUPPORTED` guard in `crawler/worker.py`.
