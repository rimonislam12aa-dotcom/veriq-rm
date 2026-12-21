# VERIQ — Phase 2.3C Neon Migration History Audit

**Audit Mode**: Strictly READ-ONLY (zero inserts, repairs, DDL, or `schema_migrations` mutations)
**Classification Standard**: `VERIFIED` | `MISSING` | `INFERRED` | `CONFLICTED` | `BLOCKED`

---

## 1. Repository Expected `schema_migrations` Baseline (`VERIFIED`)

| `version` (`TEXT PK`) | `filename` | Expected Prerequisites & Objects | Repo Source |
|---|---|---|---|
| `'001'` | `001_init_hybrid_schema.sql` | Extensions (`pgcrypto`, `pg_trgm`), `veriq_set_updated_at()`, `crawl_domains`, `crawl_urls`, `documents`, `crawl_runs`, `schema_migrations` | `VERIFIED` (`db/migrations/001`) |
| `'002'` | `002_phase2_jobs_audit.sql` | `crawl_runs` skip columns, `crawl_jobs`, `revoked_tokens`, `audit_logs` | `VERIFIED` (`db/migrations/002`) |
| `'003'` | `003_phase1b_hardening_and_fts.sql` | Hardened `veriq_set_updated_at()`, Title(A)/Excerpt(B)/Body(C) FTS, `idx_crawl_jobs_single_active`, `idx_crawl_jobs_unique_active_urls_hash` | `VERIFIED` (`db/migrations/003`) |
| `'004'` | `004_phase23a_persistent_frontier.sql` | Expanded `chk_crawl_urls_status`, frontier/lease columns, `crawler_workers` | `VERIFIED` (`db/migrations/004`) |
| `'005'` | `005_phase23b_metadata_enrichment.sql` | `documents.fetched_url`, `authors_json`, `metadata_json`, 3 `CHECK` constraints | `VERIFIED` (`db/migrations/005`) |

---

## 2. Live Neon `migration-test` Ledger Status (`BLOCKED`)

- **Ledger Inspection (`public.schema_migrations`)**: **`BLOCKED`** — No `psql` client or live Neon credentials exist in this workspace.
- **Unverified Items Requiring Live Output**:
  1. Whether `public.schema_migrations` exists on `migration-test` and its exact column types (`version TEXT`).
  2. Recorded versions (`'001'`..`'005'`, any `'006'` or unexpected versions), timestamps, and `applied_by` owners.
  3. Whether `schema_migrations` matches the reported **13 tables** on `migration-test` (consistent vs. drifted/untracked tables).

---

## 3. Read-Only Migration History Inspection SQL (Section 9)

```sql
BEGIN READ ONLY;

SELECT
  to_regclass('public.schema_migrations') AS schema_migrations_table,
  (SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname = 'public') AS public_table_count;

SELECT
  a.attname AS column_name,
  pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
  NOT a.attnotnull AS is_nullable
FROM pg_catalog.pg_attribute a
JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relname = 'schema_migrations'
  AND a.attnum > 0
  AND NOT a.attisdropped
ORDER BY a.attnum;

SELECT
  version,
  filename,
  description,
  applied_at,
  applied_by
FROM public.schema_migrations
ORDER BY version;

SELECT
  version,
  count(*) AS occurrences
FROM public.schema_migrations
GROUP BY version
HAVING count(*) > 1;

COMMIT;
```
