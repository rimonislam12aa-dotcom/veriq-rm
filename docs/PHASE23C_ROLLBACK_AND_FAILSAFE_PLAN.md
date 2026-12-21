# VERIQ — Phase 2.3C Migration 006 Rollback & Fail-Safe Plan

**Scope**: Proposed engineering fail-safe and rollback architecture for future Migration `006` (`PostgreSQL 18.7` on Neon + `Render` backend).
**Evidence Classification Standard**: `VERIFIED` | `RECOVERED` | `INFERRED` | `MISSING` | `BLOCKED`
**Safety Notice**: Zero destructive SQL is executed or automated. All post-`COMMIT` rollback steps require explicit operator backup verification first.

---

## 1. Pre-Migration Backup & Recovery Prerequisites

| Prerequisite | Requirement | Status |
|---|---|---|
| 1. Neon branch snapshot / fork before rollout | Create an immutable Neon point-in-time branch (or pre-migration restore point) off production `neondb` immediately before executing `006` so instant branch rollback/PITR is available without relying solely on logical `DROP` statements. | `PROPOSED` (`VERIFIED` Neon capability / `BLOCKED` until executed) |
| 2. Logical custom-format backup (`pg_dump -Fc`) | Run `pg_dump --format=custom --compress=9` as documented in `docs/DATABASE_BACKUP_AND_RECOVERY.md` (`VERIFIED`) against the direct endpoint and verify archive TOC with `pg_restore --list`. | `VERIFIED` (strategy in docs) / `PROPOSED` (pre-`006` runbook gate) |
| 3. Prerequisite ledger & role order check | Verify `schema_migrations` has `'001'`..`'005'` (`VERIFIED` ledger type `TEXT`) and `veriq_crawler_rw`, `veriq_api_ro`, `veriq_api_admin` exist (`db/roles/provision_all_roles.sql` run before `006`). | `VERIFIED` (`001–005`) / `RECOVERED` (role order) |
| 4. Non-runtime migration owner verification | Execute `006` strictly via direct (non-`-pooler`) endpoint as the non-runtime owner matching `public.documents` ownership, never via runtime `veriq_*` roles. | `RECOVERED` |
| 5. `migration-test` dry-run & CI PG 16 pass | Pass `scripts/verify-pg16.sh` (`PG 16`) and Neon dry-run (`PG 18.7`) on a clean branch before touching production. | `BLOCKED` (awaiting `006` spec & live runs) |

---

## 2. Schema Dependency Inventory

| Layer | Objects | Dependency Role for Migration `006` | Status |
|---|---|---|---|
| Migrations `001`–`005` | `documents(id UUID)`, `veriq_set_updated_at()`, `schema_migrations(version TEXT)` | Hard prerequisites checked at start of `006` before DDL | `VERIFIED` (`001`–`005`) / `RECOVERED` (`006` guard) |
| `db/roles/provision_all_roles.sql` (`002`, `003`) | `veriq_crawler_rw`, `veriq_api_ro`, `veriq_api_admin` | Required prior to `006` so `006` grants/revocations target live roles; `002`/`003` must preserve `006` grants on rerun | `VERIFIED` (`002`/`003`) / `PROPOSED` (preservation patch) |
| Migration `006` internal graph | `metadata_enrichment_workers` -> `metadata_enrichment_jobs` (FK `documents(id)`) -> `metadata_enrichment_attempts` -> `metadata_conflicts` (self-FK `fk_mc_superseded_by`) -> `metadata_change_history` | Strict dependency hierarchy under `ON DELETE RESTRICT ON UPDATE RESTRICT`; dictates reverse non-`CASCADE` drop order | `RECOVERED` (graph & `RESTRICT`) / `MISSING` (exact column/FK DDL) |
| `server/` & `crawler/` runtime | Currently zero Phase 2.3C callers (`VERIFIED`) | Allows deploying `006` additively before Phase 2.3C application code; rolling back `006` while future app code still calls the 9 RPCs causes runtime `42883` (`undefined_function`) failures | `VERIFIED` (current) / `PROPOSED` (deploy ordering) |

---

## 3. Transaction Boundaries vs. Post-`COMMIT` Rollback

### 3.1 In-Transaction Atomic Rollback (During Migration `006` Execution)
- **Boundary (`RECOVERED` / `VERIFIED` pattern in `001`–`005`)**:
  - `BEGIN;`
  - `SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));`
  - Prerequisite, owner, and duplicate/partial-object verification (`DO $$ ... RAISE EXCEPTION ... END $$;`)
  - All `CREATE TABLE`, `ALTER TABLE`, `CREATE INDEX` (non-`CONCURRENTLY`), `CREATE FUNCTION`, `CREATE TRIGGER`, `REVOKE`/`GRANT`, and `INSERT INTO public.schema_migrations` (`'006'`)
  - `COMMIT;`
- **DDL Failure & Partial Deployment Handling**:
  - Invoked with `psql -X -v ON_ERROR_STOP=1` (or programmatic transaction runner). Any error triggers automatic PostgreSQL `ROLLBACK`, leaving **zero** partial `006` tables, constraints, indexes, triggers, functions, grants, or `'006'` ledger rows, while leaving `001`–`005` and existing `documents` rows completely untouched (`RECOVERED`).
  - **What PostgreSQL transaction rollback does NOT undo**:
    1. External CI/Render deployment state or Neon branch creation outside the SQL transaction (`PROPOSED`).
    2. Pre-existing conflicts or partial tables created outside the failed `006` run (which the pre-DDL guard detects and refuses rather than overwriting).
    3. Long-running lock wait / lock timeout impact on live readers if `ALTER TABLE` or `LOCK` contends with `documents` (mitigate with explicit `lock_timeout` and `statement_timeout` in the migration runner `PROPOSED`).

### 3.2 Post-`COMMIT` Rollback Strategy (After `'006'` Has Committed)
- **Critical Distinction**: Once `006` commits and Phase 2.3C workers/admins begin writing rows to `metadata_enrichment_*`, `metadata_conflicts`, or `metadata_change_history`, dropping `006` objects **destroys audit history and enrichment state**.
  - **Case A — Immediately post-deploy with zero new Phase 2.3C production rows** (verified by read-only `COUNT(*)` across all 5 tables): Execute exact **non-`CASCADE`** rollback inside a single `BEGIN; pg_advisory_xact_lock(...); ... COMMIT;` transaction in reverse dependency order (`RECOVERED`).
  - **Case B — Phase 2.3C production data already exists OR `documents` columns were enriched by `006` RPCs**: **Do NOT run destructive `DROP TABLE` rollback.** Switch application feature flags / workers off, preserve immutable `metadata_change_history`, and apply **forward-recovery** (hotfix migration `007` or Neon PITR/branch restore if full point-in-time rewind is approved) (`PROPOSED`).

---

## 4. Per-DDL Operation Rollback & Fail-Safe Matrix

| # | Forward DDL Group (`006`) | Dependencies | Failure Scenarios | Reversibility | Non-`CASCADE` Rollback Operation | Data-Loss Risk | Required Backup | Post-Rollback Verification Query |
|---|---|---|---|---|---|---|---|---|
| 1 | `INSERT INTO public.schema_migrations ('006', ...)` | `001`–`005` ledger + successful `006` DDL | Conflict/partial schema prior to insert | **Fully reversible** | `DELETE FROM public.schema_migrations WHERE version = '006';` | None | Neon snapshot + `pg_dump -Fc` | `SELECT version FROM public.schema_migrations ORDER BY version;` (`001`–`005` only) |
| 2 | `REVOKE ALL` / `GRANT SELECT` / `GRANT EXECUTE` ACLs | Roles `veriq_crawler_rw`, `veriq_api_ro`, `veriq_api_admin` (`provision_all_roles.sql`) | Missing role or later `002`/`003` rerun wiping grants | **Fully reversible** | Re-run `db/roles/provision_all_roles.sql` (`002` + `003`) after `006` objects are removed | None | Neon snapshot | Inspect `information_schema.role_table_grants` & `pg_proc.proacl` via `aclexplode()` |
| 3 | `9` `SECURITY DEFINER` RPC functions (`veriq_*`) | 5 `006` tables + `documents` + non-runtime owner | Signature mismatch, OUT-param shadowing, wrong owner, `PUBLIC` ACL leak | **Reversible** if no future app callers active | `DROP FUNCTION IF EXISTS public.<sig>;` (exact 9 signatures, no `CASCADE`) | None (code objects only); breaks callers if app already deployed `006` RPCs | `pg_dump -Fc` | `SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.prosecdef=true;` (`= 0`) |
| 4 | `8` triggers + `4` new `SECURITY INVOKER` trigger functions | 5 `006` tables + `public.veriq_set_updated_at()` (`001`/`003`) | Wrong trigger timing/table or `history` bypass defect | **Reversible** (must leave `veriq_set_updated_at()` intact for `001`–`004`!) | `DROP TRIGGER IF EXISTS ... ON public.<tbl>;` for all 8 triggers, then `DROP FUNCTION IF EXISTS` for the **4 new** `006` trigger functions only (**never** drop `veriq_set_updated_at()`) | Removes immutability guards if tables kept; safe when tables dropped next | `pg_dump -Fc` | Confirm `veriq_set_updated_at()` still exists (`001`–`004` triggers intact) |
| 5 | `14` indexes (incl. partial unique indexes) | Columns on the 5 `006` tables | Duplicate key data on preexisting rows (prevented if fresh `006` tables) or accidental `CONCURRENTLY` | **Reversible** (`DROP INDEX` inside rollback tx) | Automatically dropped with parent tables, or `DROP INDEX IF EXISTS public.<idx>;` (non-`CASCADE`) | None (recomputable), though removes uniqueness enforcement if tables kept | `pg_dump -Fc` | `SELECT indexname FROM pg_indexes WHERE schemaname='public';` |
| 6 | Self-FK `fk_mc_superseded_by` (`DEFERRABLE INITIALLY DEFERRED`) & `ON DELETE RESTRICT` FKs | `metadata_conflicts`, `documents(id)`, `metadata_enrichment_*` | FK ordering failure or `ON DELETE RESTRICT` blocking parent `documents` delete | **Reversible** cleanly when empty; requires reverse order without `CASCADE` | Drop FKs or drop child tables strictly before parents: `metadata_change_history` -> `metadata_conflicts` -> `metadata_enrichment_attempts` -> `metadata_enrichment_jobs` -> `metadata_enrichment_workers` | High if `006` tables contain live records (irreversible data loss on `DROP TABLE` unless Neon snapshot/PITR used) | Neon branch snapshot + `pg_dump -Fc` | `SELECT count(*) FROM pg_tables WHERE schemaname='public';` (`= 9`) |
| 7 | `5` tables (`metadata_change_history`, `metadata_conflicts`, `metadata_enrichment_attempts`, `metadata_enrichment_jobs`, `metadata_enrichment_workers`) | `public.documents(id UUID)` (`001`) | Table name collision (e.g., partial `006` on `migration-test`) | **Conditionally reversible (DATA LOSS IF POPULATED)** | `DROP TABLE IF EXISTS` in reverse FK order (no `CASCADE`); **if populated, use forward-recovery (`007`) or Neon PITR instead** | **High / Irreversible** for audit & conflict history once live writes occur | Mandatory Neon branch snapshot + `pg_dump -Fc` | Confirm all 9 `001–005` tables and `documents` row count match pre-migration baseline |
| 8 | Data side-effects from post-`006` RPC execution (`documents` metadata columns updated by `veriq_complete_metadata_job` / `veriq_resolve_metadata_conflict`) | Live Phase 2.3C workers / admins | Bad enrichment overwrite or conflict resolution | **NOT reversible by DDL rollback** | Requires Neon PITR/branch restore or forward-recovery replay from `metadata_change_history` | **High** if history table is dropped | Neon WAL PITR + pre-`006` snapshot | Compare `documents` checksums/counts vs pre-`006` snapshot |

---

## 5. Backend Compatibility, Render Failure & Neon Recovery Procedures

1. **Zero-Downtime Deployment Ordering (`PROPOSED`)**:
   - Deploy database migrations (`006`) **before** rolling out any backend (`server/`) or crawler (`crawler/`) code that queries the 5 new tables or invokes the 9 RPCs.
   - During rollout, existing `server/` (`SELECT 1` health check in `server.ts`, `veriq_api_ro` reads on `documents` / `crawl_domains`) and `crawler/` (`001`–`005` tables) remain 100% compatible because `006` is purely additive (`VERIFIED` in `server/` and `crawler/`).
2. **Render `plan: free` Deployment Failure Handling (`VERIFIED` constraint + `PROPOSED` mitigation)**:
   - `render.yaml` specifies `plan: free` (`VERIFIED`), which does **not** provide Render `preDeployCommand`.
   - `server.ts` (`npm start`) must **not** auto-execute DDL migrations using runtime roles (`veriq_api_ro` / `veriq_api_admin`).
   - If the pre-deploy GitHub Actions migration step fails, abort before calling the Render Deploy Hook (database rolls back atomically via `BEGIN ... COMMIT` and Render stays on the previous healthy revision).
   - If Render's Node build/start fails *after* `006` committed on Neon, leave `006` intact (backward-compatible/additive over `001`–`005`) and fix/redeploy Render without unnecessarily dropping `006` tables.
3. **Neon Recovery Procedures (`PROPOSED`)**:
   - **Pre-`006` Failure (in-transaction rollback)**: Confirm `schema_migrations` lacks `'006'` and zero partial `006` tables exist; fix blocker and re-run.
   - **Post-`006` Empty-Table Rollback**: Run verified non-`CASCADE` rollback script under `pg_advisory_xact_lock`, rerun `db/roles/provision_all_roles.sql`, and verify baseline.
   - **Post-`006` Populated Production Incident**: Do **not** drop `metadata_change_history`; freeze workers, prefer forward-recovery (`007`), or restore from pre-`006` Neon snapshot/PITR branch if full state rewind is explicitly approved.

---

## 6. Post-Rollback Verification Queries (`READ-ONLY`)

```sql
-- 1. Ledger restored to 001..005 only
SELECT string_agg(version, ',' ORDER BY version) AS versions FROM public.schema_migrations;

-- 2. Zero Phase 2.3C tables remain and all 9 baseline tables remain intact
SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename;

-- 3. Zero Phase 2.3C SECURITY DEFINER or trigger functions remain; veriq_set_updated_at() preserved
SELECT p.oid::regprocedure, p.prosecdef, p.proconfig
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
ORDER BY p.proname;

-- 4. Runtime roles retain exact 001..005 least-privilege grants
SELECT grantee, table_name, string_agg(privilege_type, ',' ORDER BY privilege_type) AS privs
FROM information_schema.role_table_grants
WHERE table_schema = 'public'
  AND grantee IN ('PUBLIC', 'veriq_api_ro', 'veriq_crawler_rw', 'veriq_api_admin')
GROUP BY grantee, table_name
ORDER BY grantee, table_name;
```
