# VERIQ — Phase 2.3C Evidence & Gap Register

**Evidence Classification Standard**:
- **`VERIFIED`**: Directly confirmed from repository files inspected on disk.
- **`RECOVERED`**: Reconstructed from corroborating prior architectural decisions and repository conventions.
- **`INFERRED`**: Plausible correspondence only; **not** authoritatively confirmed.
- **`MISSING`**: Absent from repository and session recovery sources; must be supplied before Migration `006` authoring.
- **`BLOCKED`**: Requires inaccessible live Neon/PG16/Git environments.

---

## 1. Comprehensive Evidence & Gap Matrix

| ID | Category | Item | Classification | Evidence Source | Gap / Action Required Before Migration `006` |
|---|---|---|---|---|---|
| E-01 | Baseline Schema | Migrations `001`–`005`, `documents(id UUID)`, `schema_migrations(version TEXT)`, `veriq_set_updated_at()` (`SECURITY INVOKER`), `pg_advisory_xact_lock` | **`VERIFIED`** | `db/migrations/001`–`005` | None (prerequisites verified in repo). |
| E-02 | Role Scripts | `provision_all_roles.sql`, `002_provision_roles.sql`, `003_phase2_admin_roles.sql`, `REVOKE ALL` rerun behavior, `audit_logs` `INSERT`-only rule | **`VERIFIED`** | `db/roles/*`, `tests/dbSchemaStatic.test.ts` | Update `002` & `003` (`PROPOSED`) to preserve `006` table + RPC grants upon rerun. |
| E-03 | App Callers | Phase 2.3C calls/types in `server/`, `crawler/`, `src/`, `tests/` | **`VERIFIED`** | Full codebase search (`grep`) | Confirmed zero callers exist; `006` can be deployed additively before Phase 2.3C app code. |
| E-04 | Hosting & Runner | `render.yaml` (`plan: free`, no `preDeployCommand`), `server.ts` (SQLite-only startup, lazy PG `SELECT 1`), no PG migration runner | **`VERIFIED`** | `render.yaml`, `server.ts`, `package.json` | Add standalone `scripts/run-pg-migrations.ts` + CI pre-deploy step (`PROPOSED`). |
| E-05 | CI Baseline | `scripts/verify-pg16.sh` (`SEC_DEF_COUNT = 0`, `TBL_COUNT = 9`, `MIG_VERSIONS = "001..005"`, migrations-before-roles order), `check-release-readiness.ts` | **`VERIFIED`** | `scripts/verify-pg16.sh`, `scripts/check-release-readiness.ts`, `.github/workflows/pg16-verify.yml` | Update execution order (`001–005 -> roles -> 006`), counts, and `SECURITY DEFINER` allowlist + `aclexplode(proacl)` check (`PROPOSED`). |
| E-06 | Git History | Workspace `.git` directory, branches, tags, deleted-file recovery | **`BLOCKED`** | `git status` (`not a git repository`) | Unavailable locally; cannot recover deleted drafts from local Git. |
| E-07 | 2.3C Architecture | 5 table names (`metadata_enrichment_workers`, `metadata_enrichment_jobs`, `metadata_enrichment_attempts`, `metadata_conflicts`, `metadata_change_history`), totals (`78` cols, `61` constraints, `14` indexes, `13` functions, `8` triggers), `ON DELETE RESTRICT ON UPDATE RESTRICT`, deferred `fk_mc_superseded_by` on `(superseded_by_conflict_id, document_id, field_name)`, immutable history (no bypass GUC) | **`RECOVERED`** | Prior session compaction summary + `001`–`005` baseline | Re-supply/confirm authoritative DDL specification for all 5 tables. |
| E-08 | 2.3C Table Columns & Constraints | Exact column names, data types, defaults, `NOT NULL`, PKs, FKs, `UNIQUE`, and `CHECK` predicates across the 5 tables | **`MISSING`** | Not on disk; omitted in compaction | **Must be provided or authored from approved spec** before generating `006`. |
| E-09 | 2.3C Indexes | Exact definitions of all `14` indexes (table, columns, ordering, `UNIQUE`, `WHERE` partial predicates) | **`MISSING`** | Not on disk; omitted in compaction | **Must be provided or authored from approved spec** before generating `006`. |
| E-10 | 2.3C Triggers | 4 trigger function names (`veriq_guard_metadata_attempt_transition`, `veriq_guard_metadata_conflict_mutation`, `veriq_reject_history_mutation`, `veriq_reject_history_truncate`) + `veriq_set_updated_at()` = 8 triggers | **`RECOVERED`** (names/roles) / **`MISSING`** (SQL bodies, exact trigger names, transition matrices) | Compaction summary + `001`/`003` | Supply/confirm exact trigger DDL and transition rules before `006`. |
| E-11 | 2.3C RPC Signatures & Hardening | Exact 9 function names + arg types, role grants (`veriq_crawler_rw` / `veriq_api_admin`), `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime owner, `aclexplode(proacl)` `PUBLIC` denial, table-aliased `RETURNS TABLE` rule | **`RECOVERED`** | Compaction summary | Confirm exact parameter names and `RETURNS` signatures. |
| E-12 | 2.3C RPC Contracts & Bodies | Parameter names, defaults, `RETURNS` columns, validation bounds, SQL bodies, `FOR UPDATE SKIP LOCKED`, backoff math, error codes, and conflict-resolution logic for all 9 RPCs | **`MISSING`** | Not on disk; omitted in compaction | **Must be provided or authored from approved spec** before generating `006`. |
| E-13 | Neon `migration-test` State | Live 13-table discrepancy (vs 9 expected), `crawl_workers` vs `crawler_workers`, live owner (`neondb_owner`?), `schema_migrations`, live grants/indexes/orphans | **`BLOCKED`** | Reported prompt state vs repo `001`–`005` (`no psql`/no DSN in workspace) | Execute read-only queries A–G from `docs/PHASE23C_NEON_RECONCILIATION_REPORT.md` on `migration-test` and inspect results. |
| E-14 | Runtime Execution | PostgreSQL 16 (`scripts/verify-pg16.sh`) and PostgreSQL 18.7 (Neon) runtime migration/rollback tests | **`BLOCKED`** | No `psql`/Docker/Neon runtime available here | Execute `pg16-verify.yml` + Neon PG 18.7 ephemeral branch dry-run after `006` is finalized. |

---

## 2. Formal Readiness Gate for Migration `006`

Migration `006` authoring remains **STOPPED** until all seven gates are cleared:
1. Authoritative DDL specification provided/approved for all 5 tables (`78` columns, `61` constraints). (`MISSING`)
2. All `14` index definitions provided/approved. (`MISSING`)
3. All `4` trigger guard/immutability bodies and `8` trigger definitions provided/approved. (`MISSING`)
4. All `9` RPC parameter names, `RETURNS` schemas, validation, concurrency/locking, and SQL bodies provided/approved. (`MISSING`)
5. Neon `migration-test` 13-table and `crawl_workers` discrepancies resolved via read-only catalog evidence. (`BLOCKED`)
6. Non-runtime Neon migration owner role confirmed (`public.documents` owner). (`BLOCKED`)
7. Rollback/fail-safe plan (`docs/PHASE23C_ROLLBACK_AND_FAILSAFE_PLAN.md`) and coordinated repo patches reviewed and explicitly approved by the user. (`PROPOSED`)
