# VERIQ — Phase 2.3C Neon Reconciliation Final Report

**Audit Mode**: Strictly READ-ONLY (zero live execution, zero files outside `docs/` created/modified, zero secrets exposed)
**Classification Standard**: `VERIFIED` | `MISSING` | `INFERRED` | `CONFLICTED` | `BLOCKED`

---

## 1. `crawl_workers` vs. `crawler_workers` Discrepancy Investigation (Section 10)

| Aspect | `public.crawler_workers` | `public.crawl_workers` | Status |
|---|---|---|---|
| Repository migrations (`001`–`005`) | Created in `004_phase23a_persistent_frontier.sql` (`worker_id TEXT PK`, `pid`, `status`, `active_tasks`, `max_concurrency`, `last_heartbeat_at`, `last_successful_processing_at`, `started_at`, `updated_at`) | **Zero** occurrences anywhere in `db/` | **`VERIFIED`** |
| Application & test references | Referenced in `crawler/storage/postgres_adapter.py`, `crawler/storage/sqlite_adapter.py`, `server/phase2Db.ts` (SQLite), `tests/crawlerPhase2Api.test.ts`, `tests/frontier_worker_test.py`, `tests/postgres_adapter_test.py`, `tests/postgres_live_integration_test.py`, `db/roles/002`, `db/roles/003`, `scripts/verify-pg16.sh` | **Zero** occurrences anywhere in `server/`, `crawler/`, `tests/`, `scripts/`, or `docs/` | **`VERIFIED`** |
| Live Neon `migration-test` existence, owner, columns, constraints, indexes, dependencies | **`BLOCKED`** (not inspected) | **`BLOCKED`** (not inspected) | **`BLOCKED`** |

### Read-Only Dependency & Worker Discrepancy Query (For Manual Execution)
```sql
BEGIN READ ONLY;

SELECT
  n.nspname || '.' || c.relname AS table_name,
  pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
  c.relkind
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relname IN ('crawl_workers', 'crawler_workers', 'metadata_enrichment_workers')
ORDER BY c.relname;

SELECT
  con.conrelid::regclass AS source_table,
  con.conname,
  con.confrelid::regclass AS referenced_table,
  pg_catalog.pg_get_constraintdef(con.oid, true) AS definition
FROM pg_catalog.pg_constraint con
WHERE con.conrelid::regclass::text IN ('public.crawl_workers', 'public.crawler_workers')
   OR con.confrelid::regclass::text IN ('public.crawl_workers', 'public.crawler_workers');

SELECT
  d.classid::regclass AS dependent_catalog,
  d.objid,
  d.deptype,
  d.refobjid::regclass AS referenced_object
FROM pg_catalog.pg_depend d
WHERE d.refobjid IN (
  to_regclass('public.crawl_workers'),
  to_regclass('public.crawler_workers')
)
AND d.deptype IN ('n', 'a', 'i');

COMMIT;
```

---

## 2. Structured 4-Way Reconciliation Comparison (Section 11)

| Object / Metric | (A) Repo `001`–`005` Expected (`VERIFIED`) | (B) Actual Neon `migration-test` (`BLOCKED`) | (C) Historical `006` Target (`RECOVERED` / `MISSING`) | (D) Differences, Hypotheses & `006` Blocking Impact |
|---|---|---|---|---|
| Public table count | `9` tables (`VERIFIED`) | `13` tables reported (**`BLOCKED`** live proof) | `+5` tables (`14` total expected after `006`) | **`CONFLICTED` / `BLOCKED`**: `9` vs `13` (4 unexpected tables) and `14` vs `13`. Possible explanations (`INFERRED`): partial/older `006` draft, legacy table (`crawl_workers`), or manual test tables. **Blocks Phase 2.3C** until identified. |
| Worker tables | `public.crawler_workers` (`VERIFIED`) | `crawl_workers` reported (`BLOCKED`) | Preserves `crawler_workers` + adds `metadata_enrichment_workers` (`RECOVERED`) | **`CONFLICTED` / `BLOCKED`**: Either note typo or legacy table on `migration-test`. **Blocks** if legacy object conflicts with runtime expectations. |
| `public.documents` & `schema_migrations` | `documents.id UUID`; `schema_migrations.version TEXT` `'001'`..`'005'` (`VERIFIED`) | **`BLOCKED`** | `006` FKs reference `documents(id) UUID` (`RESTRICT`); ledger `'006'` appended | **Blocks** if `documents` owner mismatches migration executor or `'001'`–`'005'` are incomplete. |
| `veriq_set_updated_at()` & triggers | `1` trigger function (`SECURITY INVOKER`), `5` triggers (`VERIFIED`) | **`BLOCKED`** | Reused for `4` triggers + `4` new guard/history trigger functions = `8` triggers (`RECOVERED`, SQL **`MISSING`**) | **Blocks** `006` until exact trigger DDL & transition matrices are restored. |
| Indexes | `22` explicit `CREATE INDEX` statements + PK/UNIQUE (`VERIFIED`) | **`BLOCKED`** | `14` indexes (`MISSING` definitions) | **Blocks** `006` until all `14` index definitions are restored and `pg_index.indisvalid` checked. |
| Functions / RPCs | `0` `SECURITY DEFINER` functions (`VERIFIED`) | **`BLOCKED`** | `9` `SECURITY DEFINER` RPCs (`PARTIAL`: signatures/ACLs recovered; params/`RETURNS`/SQL **`MISSING`**) | **Blocks** `006` & CI until full RPC specs + `scripts/verify-pg16.sh` allowlist are finalized. |
| Runtime roles & ACLs | `veriq_crawler_rw`, `veriq_api_ro`, `veriq_api_admin` in `db/roles/*` (`VERIFIED`) | **`BLOCKED`** | Non-runtime owner + `PUBLIC` denied via `aclexplode(proacl)` + `002`/`003` rerun preservation (`RECOVERED`) | **Blocks** safe `006` execution if roles missing or non-runtime owner unclear on Neon. |

---

## 3. Phase 2.3C Compatibility & Readiness Assessment

- **Overall Readiness**: **`BLOCKED`** (Not ready to implement or execute Migration `006`).
- **Two Independent Blocking Classes**:
  1. **Specification Gaps (`MISSING`)**: Exact column/constraint DDL (`78` cols / `60` remaining constraints), all `14` index definitions, `4` trigger guard/history SQL bodies + `8` trigger names, and all `9` RPC parameter/return schemas + PL/pgSQL bodies are unavailable in the repo and post-compaction context.
  2. **Live Catalog Gaps (`BLOCKED`)**: Neon `migration-test` (`neondb`, PG 18.7) cannot be queried from this workspace; the 13-table count, `crawl_workers` presence, `documents` owner, and `schema_migrations` state remain unverified.
- **Runtime Claims Policy**: PostgreSQL `16` and PostgreSQL `18.7` runtime migration execution have **NOT** been executed in this session and remain **`BLOCKED`**.

---

## 4. Evidence Required Before Any Future Implementation
1. **Run all read-only SQL scripts** from `PHASE23C_NEON_CONNECTION_AND_TARGET_REPORT.md`, `PHASE23C_NEON_TABLE_AND_COLUMN_CATALOG.md`, `PHASE23C_NEON_INDEX_CATALOG.md`, `PHASE23C_NEON_FUNCTION_AND_RPC_CATALOG.md`, `PHASE23C_NEON_PERMISSION_AND_TRIGGER_AUDIT.md`, `PHASE23C_NEON_MIGRATION_HISTORY_AUDIT.md`, and Section 1 above against Neon `migration-test` (redacting any sensitive values, never sharing DSNs/passwords) and paste the catalog outputs.
2. **Provide/confirm the authoritative Phase 2.3C SQL specification** (or explicitly authorize reconstructing and reviewing a fresh spec artifact first) covering all 5 tables, 14 indexes, 4 trigger functions, 8 triggers, and 9 RPC contracts before Migration `006` SQL generation begins.
