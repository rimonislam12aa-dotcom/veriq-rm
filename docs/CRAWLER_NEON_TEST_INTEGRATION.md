# VERIQ Crawler — Dedicated Neon `migration-test` Integration Workflow

Workflow file: `.github/workflows/crawler-neon-test-integration.yml`
Test modules: `tests/neon_test_guard.py`, `tests/crawler_neon_test_integration.py`, `tests/neon_test_guard_test.py`

## Purpose
Manually triggered (`workflow_dispatch` only) GitHub Actions verification targeting the isolated **Neon `migration-test` branch ONLY**. Never connects to Production, never reuses `DATABASE_URL` / `DATABASE_URL_HISTORY` / `ADMIN_DIRECT_DATABASE_URL`, never runs migrations, and never deploys or launches the crawler.

## Required GitHub `migration-test` Environment Configuration
- **Secret (required):**
  - `VERIQ_CRAWLER_TEST_DSN` — PostgreSQL connection URI for role `veriq_crawler_rw` targeting the `migration-test` Neon host with explicit `sslmode=verify-full`.
- **Variables (required):**
  - `VERIQ_EXPECTED_NEON_PROJECT_ID` — exact Neon project ID
  - `VERIQ_EXPECTED_NEON_BRANCH_ID` — exact `migration-test` Neon branch ID
  - `VERIQ_EXPECTED_NEON_ALLOWED_HOST` — exact `migration-test` `*.neon.tech` hostname
- **Optional (strictly opt-in):**
  - `VERIQ_EXPECTED_NEON_BLOCKED_HOSTS` — comma-separated list of Production/blocked `*.neon.tech` hostnames
  - Secret `VERIQ_CRAWLER_TEST_FIXTURE_DSN` — dedicated TEST-only role (must NOT be `veriq_crawler_rw`, `veriq_api_history`, `veriq_api_ro`, or `veriq_backup_ro`) used solely to seed and clean up exact UUID-scoped `crawl_jobs` rows for live lifecycle/concurrency/timeout tests, since `veriq_crawler_rw` intentionally lacks `INSERT`/`DELETE` on `public.crawl_jobs`.

If any required secret or variable is missing, the workflow reports `BLOCKED`, opens zero database connections, and exits non-zero.

## Modes
1. **`preflight-only` (default, zero writes):** Verifies pre-connect DSN/TLS/host guards, server-reported `current_database()`, `current_user`, `current_schema()`, `server_version_num`, `neon.project_id`, `neon.branch_id`, `pg_stat_ssl.ssl`, `veriq_crawler_rw` role flags, required tables/columns/indexes/constraints/FKs via `pg_catalog`, and the full `has_table_privilege` grant matrix.
2. **`live-integration` (requires input `confirm_live_integration=RUN_NEON_MIGRATION_TEST_INTEGRATION`):** Runs `preflight-only` first, then executes:
   - Append-only redacted `public.audit_logs` `INSERT` (no `RETURNING`) + `42501` denials for `SELECT`/`UPDATE`/`DELETE`/`INSERT ... RETURNING` and `crawl_jobs` `INSERT`/`DELETE`.
   - Invalid/missing UUID guards (`claim_job`, `is_cancel_requested`).
   - Concurrent `enqueue_frontier_urls()` and `save_document()` conflict races.
   - *(When `VERIQ_CRAWLER_TEST_FIXTURE_DSN` is configured)* Full live `crawl_jobs` lifecycle (`claim_job`, `mark_job_running`, `is_cancel_requested`, `finish_job`, `mark_job_failed`, `mark_job_cancelled`, `reconcile_timed_out_jobs`), `FOR UPDATE SKIP LOCKED` same-job competition, single-active-job constraint, and cancel/completion race tests.

## Cleanup Policy
- Only exact UUID/domain-scoped records created by the test run are deleted (never `TRUNCATE`, `DROP`, or broad `DELETE`).
- `public.audit_logs` is append-only; test audit events are intentionally left intact and reported by unique `neon_test_run=<id>` markers.

## Known Maintenance Gap (Out of Scope for Phase 1.2A)
`CrawlerWorkerService._run_startup_and_maintenance_tick()` in `crawler/worker.py:559-574` calls `storage.reclaim_expired_leases()` and `storage.upsert_worker_heartbeat()`, but does not call `storage.reconcile_timed_out_jobs()`. Timed-out jobs past `timeout_sec + 5s` are currently reconciled when `claim_job()` runs or by the Node admin API sweep.
