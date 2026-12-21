# VERIQ — Phase 2.3C Neon `migration-test` Reconciliation Report

**Target Database**: Neon PostgreSQL 18.7, branch `migration-test`, database `neondb`
**Execution Mode**: Strictly READ-ONLY (zero DDL, zero DML, zero database modifications, zero secret exposure)
**Evidence Classification Standard**: `VERIFIED` | `RECOVERED` | `INFERRED` | `MISSING` | `BLOCKED`

---

## 1. Access & Verification Status (`BLOCKED`)

- **Database Connectivity (`BLOCKED`)**: No `psql` binary, `.env` file, Neon API key, or PostgreSQL DSN exists in this environment. Live read-only catalog queries against Neon `migration-test` (`neondb`) could **not** be executed.
- **Repository Baseline (`VERIFIED`)**: Migrations `db/migrations/001–005` create exactly **9 tables** in `public` (`scripts/verify-pg16.sh` asserts `TBL_COUNT = 9`).

---

## 2. Structural Discrepancy Analysis (`001–005` Expected vs. Reported Live State)

| Object / Metric | Repository Expected Baseline (`001–005`) | Status | Reported `migration-test` State | Reconciliation Finding |
|---|---|---|---|---|
| Total tables in `public` | **9 tables**: `crawl_domains`, `crawl_urls`, `documents`, `crawl_runs`, `crawl_jobs`, `revoked_tokens`, `audit_logs`, `crawler_workers`, `schema_migrations` | `VERIFIED` (repo) / `BLOCKED` (Neon) | **13 tables** reported | **4 unaccounted tables** exist on `migration-test` (9 + 4 = 13, or a subset missing + >4 extra). Cannot assume whether they came from an earlier `006` draft, partial migration, manual DDL, or another subsystem. |
| Worker table naming (`crawl_workers` vs `crawler_workers`) | `public.crawler_workers` created in `004_phase23a_persistent_frontier.sql`, referenced in `crawler/storage/postgres_adapter.py`, `tests/postgres_live_integration_test.py`, `db/roles/002_provision_roles.sql`, `003_phase2_admin_roles.sql`, `scripts/verify-pg16.sh`, and `server/phase2Db.ts` (SQLite parity). Zero `crawl_workers` occurrences in repo. | `VERIFIED` (repo) / `BLOCKED` (Neon) | `crawl_workers` referenced in live audit prompt | Either (a) `crawl_workers` is a typo in notes for `crawler_workers`, **or** (b) an older/manual `crawl_workers` table exists on `migration-test` alongside or instead of `crawler_workers` (`INFERRED` hypotheses — `BLOCKED` until catalog check). |
| `006` Phase 2.3C tables (`5` tables) | None created in `001–005` (`VERIFIED`) | `RECOVERED` (target) / `BLOCKED` (Neon) | Unknown | Note arithmetic: `9` (`001–005`) + `5` (`006`) = `14` tables, **not** `13`. Therefore `13` tables cannot simply be a complete `001–006` deployment; it strongly suggests either `9 + 4` partial `006` tables, `8 + 5` (e.g., missing `schema_migrations` or `crawler_workers`), or non-`006` tables (`INFERRED` — **must not be assumed**). |
| `crawl_urls.job_id` referential integrity | `004` adds `job_id UUID` + partial index `idx_crawl_urls_job_id` with **no** FK to `crawl_jobs(id)` | `VERIFIED` (repo) / `BLOCKED` (Neon) | Unknown | Must inspect live `pg_constraint` and `LEFT JOIN` orphan counts for `crawl_urls.job_id`. |

---

## 3. Classification of Potential Origin Hypotheses (`INFERRED` — Unverified)

Without live catalog evidence, the 4 additional tables (and any `crawl_workers` object) could originate from:
1. **Partial or prior Migration `006` draft (`INFERRED`)**: e.g., an older draft applied before all 5 tables or before `004`/`schema_migrations` parity.
2. **Legacy / superseded deployment (`INFERRED`)**: e.g., an earlier `crawl_workers` table before `004` standardized on `crawler_workers`.
3. **Manual DDL / Neon console testing or another subsystem (`INFERRED`)**: ad-hoc test tables or extension/framework tables created in `public`.

**Disposition Policy**: Never drop, truncate, rename, or reset `migration-test`. Require full read-only catalog evidence first.

---

## 4. Exact Read-Only SQL Queries for User Execution on Neon `migration-test`

*(Safe to execute in Neon SQL Editor or read-only `psql` session; contains zero DDL/DML and requests zero credentials.)*

```sql
-- A. Server version, database, current_user, and all tables with owners & row estimates
SELECT current_database() AS db, current_user AS exec_user, version() AS pg_version;

SELECT c.oid, n.nspname AS schema_name, c.relname AS table_name,
       pg_get_userbyid(c.relowner) AS owner_role, c.relkind,
       s.n_live_tup AS approx_rows
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND c.relkind IN ('r', 'p', 'v', 'm')
ORDER BY n.nspname, c.relname;

-- B. Migration tracking ledger (if present)
SELECT to_regclass('public.schema_migrations') AS schema_migrations_regclass;
SELECT version, filename, description, applied_by, applied_at
FROM public.schema_migrations
ORDER BY version;

-- C. All columns across public tables
SELECT table_name, ordinal_position, column_name, data_type, udt_name,
       is_nullable, column_default
FROM information_schema.columns
WHERE table_schema = 'public'
ORDER BY table_name, ordinal_position;

-- D. Primary Keys, Foreign Keys, Unique, and Check Constraints (including validation state)
SELECT c.conrelid::regclass AS table_name, c.conname, c.contype,
       c.condeferrable, c.condeferred, c.convalidated,
       c.confrelid::regclass AS ref_table, c.confdeltype, c.confupdtype,
       pg_get_constraintdef(c.oid, true) AS constraint_def
FROM pg_constraint c
JOIN pg_namespace n ON n.oid = c.connamespace
WHERE n.nspname = 'public'
ORDER BY table_name::text, c.contype, c.conname;

-- E. Indexes and validity status
SELECT t.relname AS table_name, i.relname AS index_name,
       idx.indisprimary, idx.indisunique, idx.indisvalid, idx.indisready,
       pg_get_indexdef(idx.indexrelid) AS index_def
FROM pg_index idx
JOIN pg_class t ON t.oid = idx.indrelid
JOIN pg_class i ON i.oid = idx.indexrelid
JOIN pg_namespace n ON n.oid = t.relnamespace
WHERE n.nspname = 'public'
ORDER BY t.relname, i.relname;

-- F. Triggers & Functions in public (ownership, SECURITY DEFINER, search_path, ACLs)
SELECT tg.tgrelid::regclass AS table_name, tg.tgname, tg.tgenabled,
       pg_get_triggerdef(tg.oid, true) AS trigger_def
FROM pg_trigger tg
JOIN pg_class c ON c.oid = tg.tgrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND NOT tg.tgisinternal
ORDER BY table_name::text, tg.tgname;

SELECT p.oid::regprocedure AS signature,
       pg_get_userbyid(p.proowner) AS owner_role,
       p.prosecdef AS is_security_definer,
       p.proconfig,
       (p.proacl IS NULL OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) a WHERE a.grantee = 0)) AS has_public_exec,
       p.proacl::text AS acl_raw
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
ORDER BY p.proname;

-- G. Runtime role existence, attributes, memberships, and table grants (non-secret)
SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolconfig
FROM pg_roles
WHERE rolname IN ('neondb_owner', 'veriq_crawler_rw', 'veriq_api_ro', 'veriq_api_admin')
ORDER BY rolname;

SELECT grantee, table_name, string_agg(privilege_type, ',' ORDER BY privilege_type) AS privs
FROM information_schema.role_table_grants
WHERE table_schema = 'public'
GROUP BY grantee, table_name
ORDER BY table_name, grantee;
```

---

## 5. Reconciliation Decision Gate
- **Current Disposition**: **`BLOCKED`** — Until Queries A–G are executed on `migration-test` and reviewed, the origin of the 4 unexpected tables and `crawl_workers` cannot be verified. No `006` DDL or cleanup SQL may target `migration-test`.
