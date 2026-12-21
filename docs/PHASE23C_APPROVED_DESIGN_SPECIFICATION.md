# VERIQ — Phase 2.3C Approved Design Specification & Recovery Audit

**Status Tags Used Throughout This Document**
- **`PASS`**: Directly verified in existing repository files (`db/migrations/001–005`, `db/roles/*`, `scripts/*`, `tests/*`, `.github/workflows/*`, `server/*`, `crawler/*`, `render.yaml`).
- **`RECOVERED`**: Confirmed architectural decision or exact signature fragment recovered from prior approved design context, not yet materialized on disk.
- **`PROPOSED`**: Coordinated infrastructure, CI, role-preservation, or deployment design update requiring explicit approval before editing repository files.
- **`MISSING`**: Required technical detail (exact columns, constraints, index predicates, trigger bodies, RPC parameter names/returns/bodies) lost prior to compaction and absent from the repository; **must not be invented**.
- **`BLOCKED`**: Verification that cannot run in this workspace (no `.git` branch history, no `psql`/Docker runtime, and no live Neon database credentials).

---

## 1. Evidence Recovery Summary (Step 1)

| Source Inspected | Status | Findings |
|---|---|---|
| Workspace Git branches / history | `BLOCKED` | The workspace root contains no `.git` directory (`fatal: not a git repository`). No branches, tags, stashes, or commit diffs exist locally. |
| Release manifest (`manifest.txt` / `veriq-release-5b21a4b.zip`) | `PASS` | Lists 112 files matching the current workspace through Phase 2.3B (`005_phase23b_metadata_enrichment.sql`). Zero Phase 2.3C files exist. |
| Existing migrations (`db/migrations/001`–`005`) | `PASS` | Confirms `public.documents.id` (`UUID`), `public.schema_migrations.version` (`TEXT PRIMARY KEY`), `public.veriq_set_updated_at()` (`SECURITY INVOKER`, `SET search_path = pg_catalog, public`), `pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0))`, and `public.crawler_workers` (`004`). |
| Role scripts (`db/roles/provision_all_roles.sql`, `002`, `003`) | `PASS` | Confirms `veriq_crawler_rw`, `veriq_api_ro`, `veriq_api_admin` provisioning, SCRAM-SHA-256 `\getenv` handling, and `REVOKE ALL ON ALL TABLES/SEQUENCES IN SCHEMA public` behavior on rerun. |
| Server, crawler, docs & tests (`server/`, `crawler/`, `docs/`, `tests/`) | `PASS` | Zero references to `006`, `phase23c`, `metadata_enrichment_*`, `metadata_conflicts`, `metadata_change_history`, or the 9 `veriq_*` metadata RPCs exist on disk. |
| Artifact workspace (`/.aistudio/artifacts/...`) | `PASS` | Directory does not exist on disk; no saved Phase 2.3C plan or SQL draft is stored there. |
| Prior session compaction record | `RECOVERED` / `MISSING` | Preserves high-level architecture, 5 table names, object counts, 4 trigger function names, 9 exact RPC argument type signatures, security rules, and coordinated patch targets; omits full DDL/SQL bodies. |

---

## 2. Confirmed Architecture & Object Inventory (Step 2)

### 2.1 High-Level Counts & Invariants
| Component | Specification | Status |
|---|---|---|
| Target tables | Exactly 5 tables in `public` (`78` total columns, `61` total constraints reported in prior architecture) | `RECOVERED` |
| Indexes | `14` indexes (including partial unique indexes and active-job uniqueness protections) | `RECOVERED` |
| Trigger functions | `4` `SECURITY INVOKER` guard/history trigger functions created in `006` + `public.veriq_set_updated_at()` reused from `001`/`003` (`SET search_path = pg_catalog, public`) | `RECOVERED` |
| Triggers | `8` triggers (`4` `updated_at` triggers + `4` lifecycle/conflict/immutability triggers) | `RECOVERED` |
| Workflow RPCs | `9` allowlisted `SECURITY DEFINER` RPC functions (`13` total functions created in `006`) | `RECOVERED` |
| Foreign key delete/update policy | `ON DELETE RESTRICT ON UPDATE RESTRICT` across Migration `006` relationships (preserving `documents` deletion boundaries and `metadata_change_history` retention) | `RECOVERED` |
| History bypass GUC | Explicitly prohibited: no `veriq.allow_history_mutation` or bypass GUC | `RECOVERED` |
| Transaction & lock pattern | Single transaction (`BEGIN; ... COMMIT;`) acquiring `SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));` before prerequisite checks and DDL; zero `CREATE INDEX CONCURRENTLY` | `PASS` / `RECOVERED` |
| Prerequisite & duplicate checks | Checks `schema_migrations` (`'001'–'005'`), refuses partial pre-existing `006` objects when `'006'` is absent, and performs exhaustive verification (5 tables, 78 columns, 61 constraints, 14 indexes, 8 triggers, 13 functions, ACLs) when `'006'` already exists | `RECOVERED` |
| Rollback strategy | Exact non-`CASCADE` post-`COMMIT` rollback SQL paired with atomic transaction rollback on failure | `RECOVERED` |

### 2.2 Table Inventory (Recoverable vs. Missing Definitions)

| Table Name | Recoverable Schema Details | Status | Missing Specifications (Do Not Invent) |
|---|---|---|---|
| `public.metadata_enrichment_workers` | Exists as one of 5 core Phase 2.3C tables; tracks worker registration, `active_tasks` accounting, and heartbeats; has `updated_at` trigger via `public.veriq_set_updated_at()`. Direct DML revoked from runtime roles (`SELECT` for `veriq_crawler_rw` & `veriq_api_admin`). | `RECOVERED` | Exact column names, data types, PK definition, defaults, `CHECK` constraints, and `UNIQUE` constraints. |
| `public.metadata_enrichment_jobs` | Exists as one of 5 core Phase 2.3C tables; references `public.documents(id)` (`UUID`, `ON DELETE RESTRICT ON UPDATE RESTRICT`); tracks job status, cancellation precedence, priority/attempts/lease fields, and `updated_at` trigger. Direct DML revoked (`SELECT` for `veriq_crawler_rw` & `veriq_api_admin`). | `RECOVERED` | Exact column names, types, status enum values, counters/bounds, `CHECK` constraints, lease columns, and FK details. |
| `public.metadata_enrichment_attempts` | Exists as one of 5 core Phase 2.3C tables; tracks attempt execution lifecycle, worker/job linkage (`ON DELETE RESTRICT ON UPDATE RESTRICT`), and `updated_at` trigger + transition guard trigger. Direct DML revoked (`SELECT` for `veriq_crawler_rw` & `veriq_api_admin`). | `RECOVERED` | Exact column names, types, attempt status enum values, error/telemetry columns, `CHECK` constraints, and FKs. |
| `public.metadata_conflicts` | Exists as one of 5 core Phase 2.3C tables; references `public.documents(id)` (`UUID`, `ON DELETE RESTRICT ON UPDATE RESTRICT`); includes `DEFERRABLE INITIALLY DEFERRED` composite self-FK `fk_mc_superseded_by` on `(superseded_by_conflict_id, document_id, field_name)`; has `updated_at` trigger + mutation guard trigger. Direct DML revoked (`SELECT` for `veriq_crawler_rw` & `veriq_api_admin`). | `RECOVERED` | Remaining column names (`superseded_by_conflict_id`, `document_id`, `field_name` confirmed via `fk_mc_superseded_by`), types, conflict status enum values, resolution/payload JSONB columns, `UNIQUE` constraints, and `CHECK` constraints. |
| `public.metadata_change_history` | Exists as one of 5 core Phase 2.3C tables; immutable append-only audit/history table (`ON DELETE RESTRICT ON UPDATE RESTRICT` on FKs); protected against `UPDATE`, `DELETE`, and `TRUNCATE` by triggers without any bypass GUC. Direct DML revoked (`SELECT` for `veriq_crawler_rw` & `veriq_api_admin`). | `RECOVERED` | Exact column names, data types, PK definition, actor/source/before-after payload columns, and `CHECK`/FK constraints. |

---

## 3. Index & Trigger Inventory

### 3.1 Index Inventory (`14` Indexes)
- **Recovered count & scope**: `14` indexes across the 5 Phase 2.3C tables, including partial unique indexes and active-job uniqueness protections (`RECOVERED`).
- **Exact definitions**: **All 14 index names, target tables, indexed columns/expressions, `UNIQUE` flags, and `WHERE` predicates are `MISSING`** from both disk and compaction summary (`MISSING` — requires approved spec).

### 3.2 Trigger Function & Trigger Inventory (`4` New Trigger Functions + `1` Reused = `8` Triggers)
| Function / Trigger | Type / Hardening | Recoverable Purpose | Status | Missing Details |
|---|---|---|---|---|
| `public.veriq_set_updated_at()` (4 triggers) | `SECURITY INVOKER`, `SET search_path = pg_catalog, public` (`PASS` in `001`/`003`) | `BEFORE UPDATE` triggers maintaining `updated_at` on the 4 mutable tables (`metadata_enrichment_workers`, `metadata_enrichment_jobs`, `metadata_enrichment_attempts`, `metadata_conflicts`) | `PASS` / `RECOVERED` | Exact trigger names (`trg_*_updated_at`) for the 4 tables (`MISSING`). |
| `public.veriq_guard_metadata_attempt_transition()` (1 trigger) | `SECURITY INVOKER`, fixed `search_path = pg_catalog, public` | Guards attempt lifecycle state transitions on `metadata_enrichment_attempts` | `RECOVERED` | Exact trigger name, timing/event (`BEFORE INSERT OR UPDATE` vs `BEFORE UPDATE`), and allowed transition matrix (`MISSING`). |
| `public.veriq_guard_metadata_conflict_mutation()` (1 trigger) | `SECURITY INVOKER`, fixed `search_path = pg_catalog, public` | Guards conflict lifecycle/resolution/supersession mutations on `metadata_conflicts` | `RECOVERED` | Exact trigger name, timing/event, immutable columns, and state transition rules (`MISSING`). |
| `public.veriq_reject_history_mutation()` (1 trigger) | `SECURITY INVOKER`, fixed `search_path = pg_catalog, public` | Rejects `UPDATE` and `DELETE` (`BEFORE UPDATE OR DELETE`) on `public.metadata_change_history` with no bypass GUC | `RECOVERED` | Exact trigger name, `FOR EACH ROW` vs `FOR EACH STATEMENT`, and exact exception message (`MISSING`). |
| `public.veriq_reject_history_truncate()` (1 trigger) | `SECURITY INVOKER`, fixed `search_path = pg_catalog, public` | Statement-level `BEFORE TRUNCATE` trigger rejecting `TRUNCATE` on `public.metadata_change_history` | `RECOVERED` | Exact trigger name and exact exception message (`MISSING`). |

---

## 4. RPC Function Inventory (`9` `SECURITY DEFINER` RPCs) (Step 3)

### 4.1 Shared Hardening & Concurrency Contract (`RECOVERED`)
- All 9 functions are `SECURITY DEFINER` with `SET search_path = pg_catalog, public`.
- All 9 functions are owned by a dedicated non-runtime owner matching `public.documents` ownership (never owned by `veriq_crawler_rw`, `veriq_api_ro`, or `veriq_api_admin`).
- `REVOKE ALL ON FUNCTION ... FROM PUBLIC`; `PUBLIC` denial verified via `p.proacl IS NULL OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) a WHERE a.grantee = 0)` (not `has_function_privilege('public', ...)`).
- Functions returning `RETURNS TABLE (...)` must use explicit table aliases (`j.`, `a.`, `w.`, `mc.`, `d.`) on all column references to prevent PL/pgSQL OUT-parameter shadowing.

### 4.2 Per-Function Inventory

| # | Exact Signature (`RECOVERED`) | Authorized Role(s) (`RECOVERED`) | Recoverable Role / Behavior (`RECOVERED`) | Missing Specifications (`MISSING` — Do Not Invent) |
|---|---|---|---|---|
| 1 | `veriq_register_metadata_worker(text,integer,text,integer,jsonb)` | `veriq_crawler_rw` | Registers or refreshes worker entry in `metadata_enrichment_workers`. | Parameter names, `RETURNS` type/columns, bounds checks (concurrency/PID/metadata JSONB), upsert/conflict logic, and error handling. |
| 2 | `veriq_enqueue_metadata_job(uuid,text,smallint,integer,text,jsonb)` | `veriq_api_admin` | Enqueues a new metadata enrichment job targeting a document (`uuid`). | Parameter names, `RETURNS` type/columns, deduplication/idempotency rules, priority/max_attempts bounds, document existence check, and error codes. |
| 3 | `veriq_request_cancel_metadata_job(uuid,text)` | `veriq_api_admin` | Requests cancellation of an active/queued job with cancellation precedence; table-aliased `RETURNS TABLE`. | Parameter names, exact `RETURNS TABLE(...)` columns, allowed source states (`queued` -> `cancelled` vs `running` -> `cancel_requested`), locking (`FOR UPDATE`), and error handling. |
| 4 | `veriq_recover_expired_metadata_jobs(integer)` | `veriq_crawler_rw`, `veriq_api_admin` | Reclaims/recovers expired job leases and reconciles worker `active_tasks` accounting; table-aliased `RETURNS TABLE`. | Parameter name (limit/grace), exact `RETURNS TABLE(...)` columns, retry/dead-letter/requeue rules, attempt status update, and `active_tasks` decrement logic. |
| 5 | `veriq_claim_metadata_job(text,integer,text,text)` | `veriq_crawler_rw` | Executes recovery-before-claim locking to atomically claim an eligible job, create an attempt, and increment worker `active_tasks`; table-aliased `RETURNS TABLE`. | Parameter names, exact `RETURNS TABLE(...)` columns, concurrency-limit enforcement, `FOR UPDATE SKIP LOCKED` order, lease duration bounds, and cancellation check. |
| 6 | `veriq_heartbeat_metadata_job(uuid,text,uuid,integer)` | `veriq_crawler_rw` | Extends lease on an active job/attempt if worker/attempt match and job is not cancelled; table-aliased `RETURNS TABLE`. | Parameter names, exact `RETURNS TABLE(...)` columns, cancellation-precedence return status, lease validation, and error handling. |
| 7 | `veriq_complete_metadata_job(uuid,text,uuid,jsonb,jsonb,jsonb,jsonb)` | `veriq_crawler_rw` | Completes job/attempt, reconciles worker `active_tasks`, records conflicts/change history, and handles cancellation race; table-aliased `RETURNS TABLE`. | Parameter names, exact `RETURNS TABLE(...)` columns, JSONB payload schemas, `documents` update vs conflict detection rules, `metadata_change_history` insertion, and cancel-race handling. |
| 8 | `veriq_fail_metadata_job(uuid,text,uuid,text,text,boolean,integer,jsonb)` | `veriq_crawler_rw` | Records attempt failure, decrements `active_tasks`, applies retry backoff vs terminal failure, and handles cancellation precedence; table-aliased `RETURNS TABLE`. | Parameter names, exact `RETURNS TABLE(...)` columns, retryable vs permanent error handling, backoff/schedule formula, and cancel-race behavior. |
| 9 | `veriq_resolve_metadata_conflict(uuid,text,text,jsonb,text,text)` | `veriq_api_admin` | Resolves or supersedes a conflict in `metadata_conflicts`, applies approved change to `documents` if applicable, and appends to `metadata_change_history`; table-aliased `RETURNS TABLE`. | Parameter names, exact `RETURNS TABLE(...)` columns, resolution actions, `fk_mc_superseded_by` deferred constraint handling, `documents` update rules, and error handling. |

---

## 5. Security, Ownership, State & Concurrency Model

- **Dedicated non-runtime ownership (`RECOVERED` / `PASS`)**:
  - Migration `006` checks that `current_user` is not a runtime role (`veriq_crawler_rw`, `veriq_api_ro`, `veriq_api_admin`), matches the owner of `public.documents`, and has no role membership path from runtime roles (`pg_has_role`).
  - All 5 tables, 4 new trigger functions, and 9 `SECURITY DEFINER` RPCs remain owned by that non-runtime owner.
- **Least-privilege table permission matrix (`RECOVERED`)**:
  - `PUBLIC`: Zero privileges on all 5 tables and all 13 functions; `schema_migrations` remains `REVOKE ALL` (`PASS` in `001`–`005`).
  - `veriq_api_ro`: Zero privileges (`REVOKE ALL`) on all 5 Phase 2.3C tables and all 9 RPCs (`default_transaction_read_only = on` preserved from `002_provision_roles.sql`).
  - `veriq_crawler_rw`: `SELECT` only (zero direct `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE`) on the 5 tables; `EXECUTE` only on RPCs `#1, #4, #5, #6, #7, #8`. Existing `audit_logs` `INSERT`-only rule (no `SELECT`, no `RETURNING id`) and `revoked_tokens` denial remain unchanged (`PASS`).
  - `veriq_api_admin`: `SELECT` only (zero direct `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE`) on the 5 tables; `EXECUTE` only on RPCs `#2, #3, #4, #9`. Existing `documents`/`audit_logs` `DELETE` denial and `crawl_urls` denial remain unchanged (`PASS`).
- **State transition, concurrency & recovery rules (`RECOVERED` design goals, detailed logic `MISSING`)**:
  - Recovery-before-claim locking (`veriq_claim_metadata_job` recovers expired leases before selecting next job).
  - Cancellation precedence over normal completion/failure/heartbeat races.
  - Consistent worker `active_tasks` accounting across claim, recover, complete, and fail.
  - Deferred composite self-FK `fk_mc_superseded_by` on `metadata_conflicts` allowing atomic conflict supersession within transaction boundaries.
  - `RESTRICT` retention preventing parent `documents` deletion when metadata enrichment jobs/conflicts/history exist.

---

## 6. Coordinated Infrastructure & Deployment Plan (Step 4)

All updates below are **`PROPOSED`** and must remain unapplied until the Migration `006` specification is approved:

| File | Current State (`PASS`) | Proposed Coordinated Change (`PROPOSED`) |
|---|---|---|
| `db/roles/002_provision_roles.sql` | Lines 98–99, 110–111 run `REVOKE ALL ON ALL TABLES/SEQUENCES IN SCHEMA public`. Tail `DO $$` preserves `002`–`004` tables only. | Add conditional `DO $$` preservation block for the 5 Migration `006` tables (`SELECT` to `veriq_crawler_rw`, `REVOKE ALL` from `veriq_api_ro`) and exact `EXECUTE` grants on RPCs `#1, #4, #5, #6, #7, #8` (revoking from `PUBLIC`/`veriq_api_ro`) when the `006` objects exist. |
| `db/roles/003_phase2_admin_roles.sql` | Lines 72–73 run `REVOKE ALL ON ALL TABLES/SEQUENCES IN SCHEMA public` for `veriq_api_admin` and explicitly manage `001`–`004` tables. | Add conditional `DO $$` preservation block for the 5 Migration `006` tables (`SELECT` to `veriq_api_admin`) and exact `EXECUTE` grants on RPCs `#2, #3, #4, #9` (plus preserving `crawler_rw` & `PUBLIC` boundaries) when the `006` objects exist. |
| `db/roles/provision_all_roles.sql` | Runs `\ir 002_provision_roles.sql` then `\ir 003_phase2_admin_roles.sql` (`\set ON_ERROR_STOP on`). | No structural change required; after updating `002` and `003`, rerunning `provision_all_roles.sql` preserves all `006` privileges. |
| `scripts/verify-pg16.sh` | Runs all `db/migrations/*.sql` before `provision_all_roles.sql`; asserts `SEC_DEF_COUNT = 0`, `TBL_COUNT = 9`, `MIG_VERSIONS = "001,002,003,004,005"`, `RESTORED_MIGS = "5"`. | Split fresh/integration execution order to `001–005` -> `db/roles/provision_all_roles.sql` -> `006`; update `MIG_VERSIONS` (`001..006`), `TBL_COUNT` (`14`), `RESTORED_MIGS` (`6`); replace `SEC_DEF_COUNT = 0` with exact `EXPECTED_SECDEF_SIGS` allowlist, `proowner`, `search_path`, and `aclexplode(proacl)` `PUBLIC` check; add `006` rerun + positive/negative RPC/history-immutability tests. |
| `tests/dbSchemaStatic.test.ts` | Asserts `001`–`005`, `002`/`003` role scripts, `verify-pg16.sh` assertions; `assertBalancedSqlTokens` strips full-line `--` comments only. | Add Phase 2.3C test block validating `006` lock/tables/triggers/RPCs/ACLs/non-`CASCADE` constraints, updated `002`/`003` preservation blocks, and updated `verify-pg16.sh` order & allowlist checks. (Ensure `006` avoids inline trailing `--` comments with apostrophes or unbalanced parens.) |
| `scripts/check-release-readiness.ts` | Checks 24 `requiredFiles` (`001`–`005` only). | Add `'db/migrations/006_phase23c_metadata_enrichment_pipeline.sql'` to `requiredFiles`. |
| Migration Runner (`scripts/run-pg-migrations.ts`) & `package.json` | Does not exist (`server.ts` only initializes `Phase2SqliteStore`; `render.yaml` uses `plan: free`, which lacks `preDeployCommand`). | Add standalone `scripts/run-pg-migrations.ts` (`db:migrate` script) using a dedicated non-runtime `DATABASE_MIGRATION_URL` (direct endpoint, strict TLS), lock/statement timeouts, and advisory locking. |
| Deployment / CI workflows (`.github/workflows/ci.yml`, `pg16-verify.yml`, Render deploy workflow) | `pg16-verify.yml` runs `scripts/verify-pg16.sh --mode ci`; no Neon migration/deploy workflow exists. | Keep `pg16-verify.yml` loopback-only (do not add `secrets.` to `pg16-verify.yml`, as `check-release-readiness.ts` rejects `secrets.` there). Add a separate release/pre-deploy workflow that takes a Neon branch backup, runs `db:migrate` + verification, and triggers the Render Deploy Hook. |

---

## 7. Database Environment Discrepancy (Step 5)

| Item | Repository / CI State (`PASS`) | Reported Neon `migration-test` State | Status |
|---|---|---|---|
| Expected table count after `001`–`005` | **9 tables** (`crawl_domains`, `crawl_urls`, `documents`, `crawl_runs`, `crawl_jobs`, `revoked_tokens`, `audit_logs`, `crawler_workers`, `schema_migrations`) | **13 tables** reported in `public` | `BLOCKED` (Discrepancy unresolved) |
| Worker table naming | `public.crawler_workers` (`004_phase23a_persistent_frontier.sql`) | `crawl_workers` referenced in audit prompt | `BLOCKED` (Discrepancy unresolved) |
| `crawl_urls.job_id` FK | `004` adds `job_id UUID` + partial index with **no** FK to `crawl_jobs(id)` | Unknown on live `migration-test` | `BLOCKED` |

**Mandatory Safety Rule (`BLOCKED`)**: Do **not** assume the 4 additional tables on Neon `migration-test` are benign or identical to Migration `006`. Live read-only catalog queries (`pg_tables`, `schema_migrations`, `pg_constraint`, `pg_index`, and orphan checks) are required before running or designing around `migration-test`.

---

## 8. Decisions Requiring Explicit User Approval Before Implementation

1. **Authoritative Phase 2.3C Specification (`MISSING` — Blocking)**: Provide or approve the complete column definitions (78 columns), constraints (61 constraints), 14 index definitions, 4 trigger guard/immutability implementations, and all 9 RPC parameter names, return schemas, and business/concurrency logic before generating `db/migrations/006_phase23c_metadata_enrichment_pipeline.sql`.
2. **Neon `migration-test` 13-Table Resolution (`BLOCKED`)**: Supply read-only catalog output from `migration-test` explaining the 4 extra tables and `crawl_workers` vs. `crawler_workers`, or confirm resetting/re-branching `migration-test` cleanly from `001`–`005`.
3. **Neon Non-Runtime Migration Owner Identity (`BLOCKED` / `PROPOSED`)**: Confirm the exact non-runtime schema/migration owner role in Neon (`neondb_owner` vs. dedicated migration role) that owns `public.documents` and will own all Migration `006` tables and `SECURITY DEFINER` RPCs.
4. **Coordinated Repo Patch Scope (`PROPOSED`)**: Approve updating `db/roles/002_provision_roles.sql`, `db/roles/003_phase2_admin_roles.sql`, `scripts/verify-pg16.sh`, `tests/dbSchemaStatic.test.ts`, and `scripts/check-release-readiness.ts` alongside Migration `006`.
5. **Render Free + Neon Automation Scope (`PROPOSED`)**: Confirm whether to add `scripts/run-pg-migrations.ts` (`db:migrate`) and a GitHub Actions pre-deploy workflow (`workflow_dispatch` dry-run + Neon-before-Render-hook deployment) in the next implementation turn.
