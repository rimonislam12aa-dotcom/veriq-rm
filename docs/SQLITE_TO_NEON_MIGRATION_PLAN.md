# VERIQ — Local SQLite to Neon PostgreSQL 18.7 Migration Plan

**Status:** Utility & documentation prepared (`PENDING` live Neon schema reconciliation & source SQLite export)  
**Target Branch:** `Migration_test` (do **not** modify `main`; no live Neon writes performed)  
**Authoritative Target Schema:** `db/migrations/001`–`005` (applied strictly via `scripts/run-migrations.ts`, never by the data-transfer utility)

---

## 1. Source Data Identification (Kept Strictly Separate)

| Source | Location / Key | Format | Status in This Workspace | Handled By |
| --- | --- | --- | --- | --- |
| **A. Crawler SQLite Database** | Default: `data/veriq_crawler_temp.sqlite3` (`VERIQ_SQLITE_PATH` / `CRAWLER_DATA_DIR`) defined in `crawler/config.py` and `server/phase2Db.ts` | Local SQLite 3 (WAL mode, 8 persistent tables + 1 FTS5 virtual table) | **Not present** in workspace (`0` `.sqlite`/`.sqlite3`/`.db` files found) | `scripts/sqlite_to_postgres_migration.py` |
| **B. Browser `localStorage` History** | `src/utils/storage.ts`, key `veriq_local_history_v1` (max `15` items; plus `veriq_ui_language_v1`) | Client-side JSON (`HistoryEntry[]`) | Browser-only; not on server filesystem | Excluded from crawler migration; see `docs/BROWSER_HISTORY_MIGRATION_ASSESSMENT.md` |

## 2. Target Database Identification

- **Engine:** Neon PostgreSQL 18.7 (direct endpoint only — pooler endpoints rejected).
- **Required TLS:** `sslmode=verify-full`.
- **Expected 9 Core Tables:**
  `crawl_domains`, `crawl_urls`, `documents`, `crawl_runs`, `crawl_jobs`, `revoked_tokens`, `audit_logs`, `crawler_workers`, `schema_migrations`.
- **Precondition:** Do **not** assume the live Neon database contains these tables or matches migrations `001`–`005`. Reconcile live schema and `public.schema_migrations` using read-only inspection first.

## 3. Exact SQLite-to-PostgreSQL Table & Column Mapping

| SQLite Table | PG Table | SQLite Cols | PG Cols | PK | Differences / Mapping Notes |
| --- | --- | --- | --- | --- | --- |
| `crawl_domains` | `public.crawl_domains` | 16 | 16 | `id` (`INTEGER` → `BIGSERIAL`) | `is_enabled`, `robots_allowed`: `0/1` → `BOOLEAN`; `base_url` must match `^https?://[^/]+`; advance `crawl_domains_id_seq` via `setval`. |
| `crawl_urls` | `public.crawl_urls` | 25 | 26 | `id` (`INTEGER` → `BIGSERIAL`) | PG has extra nullable `next_crawl_after TIMESTAMPTZ` (inserted as `NULL`); `url_hash` must be lowercase 64-char hex; `canonical_url` must match `^https?://`; `job_id` is nullable `UUID` (no SQL FK in `004`); advance `crawl_urls_id_seq`. |
| `documents` | `public.documents` | 31 | 33 | `id` (`TEXT` → `UUID`) | PG has 2 stored generated `TSVECTOR` cols (`search_vector_en`, `search_vector_simple`) — **omitted from INSERT** so PostgreSQL computes them automatically; `is_indexable` `0/1` → `BOOLEAN`; `authors_json` must be JSON array; `metadata_json` must be `NULL` or JSON object; `publication_date` `TEXT` → `DATE` (requires `publication_date_source`); `fetched_url` `NULL` or `^https?://`. |
| `crawl_runs` | `public.crawl_runs` | 16 | 16 | `id` (`TEXT` → `UUID`) | Exact column parity after migration `002`; older SQLite DBs missing `disallowed_domains_skipped` / `skipped_urls_count` default to `0`. |
| `crawl_jobs` | `public.crawl_jobs` | 18 | 18 | `id` (`TEXT` → `UUID`) | `follow_links` `0/1` → `BOOLEAN`; `urls_hash` must match `^[0-9a-f]{64}$`; `seed_urls_json` / `stats_json` → `JSONB`; PG migration `003` adds **partial unique indexes** not enforced in SQLite (`idx_crawl_jobs_single_active`, `idx_crawl_jobs_unique_active_urls_hash`). |
| `revoked_tokens` | `public.revoked_tokens` | 3 | 3 | `jti` (`TEXT` → `TEXT`) | Timestamps normalized to UTC `TIMESTAMPTZ`. Note: neither `veriq_crawler_rw` nor `veriq_api_ro` has access. |
| `audit_logs` | `public.audit_logs` | 10 | 10 | `id` (`TEXT` → `UUID`) | `status` CHECK `('success', 'failure', 'blocked')`; `created_at` → `TIMESTAMPTZ`. |
| `crawler_workers` | `public.crawler_workers` | 9 | 9 | `worker_id` (`TEXT` → `TEXT`) | Exact parity after migration `004`. |
| `documents_fts` | *(skipped)* | 4 (FTS5) | — | — | **Intentionally skipped.** Virtual FTS5 table; PostgreSQL maintains GIN indexes over generated `search_vector_en` & `search_vector_simple`. |
| *(absent)* | `public.schema_migrations` | — | 5 | `version` (`TEXT`) | **PostgreSQL-only.** Managed strictly by `scripts/run-migrations.ts` (`001`–`005`). Never written by the SQLite transfer utility. |

## 4. Type Conversion Rules

| SQLite Storage | PostgreSQL Target | Rule Enforced in `sqlite_to_postgres_migration.py` |
| --- | --- | --- |
| `INTEGER` (`0`/`1`) | `BOOLEAN` | Reject any value other than `0`, `1`, `True`, `False`. |
| `INTEGER` | `SMALLINT` / `INTEGER` / `BIGINT` | Validate exact bounds (`[-32768, 32767]`, `int32`, `int64`) and reject booleans/floats. |
| `TEXT` (UUID) | `UUID` | Parse and normalize via `uuid.UUID(...)`; cast with `%s::uuid`. |
| `TEXT` (SHA-256) | `CHAR(64)` | Lowercase & validate `^[0-9a-f]{64}$`. |
| `TEXT` (`datetime('now')` or ISO-8601) | `TIMESTAMPTZ` | Normalize space separator / trailing `Z`; assume UTC if naive; emit UTC ISO-8601. |
| `TEXT` (`YYYY-MM-DD`) | `DATE` | Parse via `datetime.date.fromisoformat(...)`; enforce `publication_date_source IS NOT NULL`. |
| `TEXT` (JSON) | `JSONB` | Parse via `json.loads`; enforce array for `authors_json`, object (or `NULL`) for `metadata_json`; cast `%s::jsonb`. |

## 5. Migration Order (Foreign-Key Safe)

1. `crawl_domains` (no FKs; advances `crawl_domains_id_seq`)
2. `crawl_urls` (FK `domain_id → crawl_domains.id ON DELETE RESTRICT`; advances `crawl_urls_id_seq`)
3. `documents` (FK `domain_id → crawl_domains.id RESTRICT`, `crawl_url_id → crawl_urls.id SET NULL`)
4. `crawl_runs` (no FKs)
5. `crawl_jobs` (FK `crawl_run_id → crawl_runs.id ON DELETE SET NULL`)
6. `revoked_tokens` (no FKs)
7. `audit_logs` (no FKs)
8. `crawler_workers` (no FKs)

## 6. Conflict Resolution & Non-Destructive Policy

- **Same PK + identical canonical row digest:** Safely **skipped** (idempotent re-run).
- **Same PK + different data:** Classified as **conflict** → batch rolled back and migration halts (`status: blocked_conflict`). Never overwrites existing Neon data.
- **UNIQUE column collision** (`domain`, `canonical_url`, `url_hash`, `crawl_url_id`, `content_sha256`): Classified as **conflict** → halt and report.
- **`crawl_jobs` partial unique index collision** (`idx_crawl_jobs_single_active`, `idx_crawl_jobs_unique_active_urls_hash`): Detected both in source audit and against target before insert.
- **Source SQLite preservation:** Always opened with `file:<path>?mode=ro` + `PRAGMA query_only = ON`. Never altered or deleted.

## 7. Least-Privilege Database Roles

| Role | Scope (from `db/roles/*.sql`) | Permitted for SQLite Data Transfer? |
| --- | --- | --- |
| `veriq_api_ro` | `SELECT` on `documents`, `crawl_domains` only (`default_transaction_read_only = on`) | **NO** |
| `veriq_crawler_rw` | `SELECT, INSERT, UPDATE` on crawler tables; `SELECT, UPDATE` on `crawl_jobs`; `INSERT`-only on `audit_logs`; **none** on `revoked_tokens` / `schema_migrations` | **NO** (cannot insert `crawl_jobs` / `revoked_tokens` or `SELECT` `audit_logs` for conflict checks) |
| `veriq_api_admin` | Admin API operations; `SELECT` only on `documents`, `crawl_runs`, `crawler_workers`; **none** on `crawl_urls` | **NO** |
| **Dedicated Migration Role / Test Branch Owner** | Short-lived env-only credential **never** placed in Render production env vars or GitHub repo | **YES** (for approved staging/test transfer only) |

## 8. Backup, Safety Gates & Failure Handling

Before running `--migrate` against an approved **non-production** Neon branch:
1. Create a Neon branch snapshot / backup and record its reference in `VERIQ_MIGRATION_BACKUP_REF`.
2. Confirm all required environment variables are set:
   - `VERIQ_TARGET_POSTGRES_URL` (direct endpoint, `sslmode=verify-full`)
   - `VERIQ_MIGRATION_TARGET_ENV` (`test`, `staging`, or `migration_test`)
   - `VERIQ_ALLOW_SQLITE_DATA_MIGRATION=YES_MIGRATE_LOCAL_SQLITE`
   - `VERIQ_MIGRATION_ALLOWED_HOST` (exact direct hostname)
   - `VERIQ_MIGRATION_BLOCKED_HOSTS` (comma-separated production hostnames)
   - `VERIQ_MIGRATION_EXPECTED_DATABASE`
   - `VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID`
   - `VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID`
   - `VERIQ_MIGRATION_BACKUP_REF`
3. Pass explicit CLI flag: `--confirm CONFIRM_NON_DESTRUCTIVE_TRANSFER`.
4. **Failure handling:** Each bounded batch (`--batch-size`, default `100`, max `1000`) executes in its own transaction. Any error rolls back the active batch and preserves the JSON `--checkpoint` file so re-running safely resumes from already-committed PKs.

## 9. Rollback & Recovery (Non-Destructive)

- The migration utility **never** deletes migrated data automatically and provides no destructive rollback command.
- Run `python3 scripts/sqlite_to_postgres_migration.py --rollback-plan --sqlite-path <path> --checkpoint <cp.json>` to generate an audit-safe recovery checklist.
- Primary recovery path: restore the pre-migration Neon snapshot or use Neon Point-in-Time Restore (PITR) onto a fresh branch, verify counts, then switch DSN only after sign-off.

## 10. Post-Migration Verification

1. Run `python3 scripts/verify_sqlite_postgres_parity.py --sqlite-path <path>` with `VERIQ_TARGET_POSTGRES_URL` (read-only session).
2. Confirm all 15 checks return `PASS` (tables, columns, PKs, FKs, unique constraints, indexes, row counts, null counts, duplicates, orphan checks, content digests).
3. Independently verify `search_vector_en` and `search_vector_simple` are populated and non-null on migrated `public.documents`.
4. Confirm `crawl_domains_id_seq` and `crawl_urls_id_seq` exceed current `MAX(id)`.
5. Record results using `docs/SQLITE_TO_NEON_MIGRATION_REPORT_TEMPLATE.md`.
