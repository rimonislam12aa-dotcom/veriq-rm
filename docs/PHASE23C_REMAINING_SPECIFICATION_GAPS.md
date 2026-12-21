# VERIQ — Phase 2.3C Remaining Specification Gaps & Neon Reconciliation Prep

**Evidence Classification Standard**: `VERIFIED` | `RECOVERED` | `PARTIAL` | `INFERRED` | `MISSING` | `CONFLICTED`

---

## 1. Complete Summary of Remaining Missing Definitions (`MISSING`)

Because historical pre-compaction SQL outputs, `.git` commits, and artifact files are unavailable in this environment, the following authoritative SQL definitions are **`MISSING`** and **must not be invented**:

1. **Five Table DDLs (`78` columns, `61` constraints — `MISSING` except recovered fragments)**:
   - Complete column lists, exact PostgreSQL types, `NOT NULL`, `DEFAULT`, `PRIMARY KEY`, `UNIQUE`, `CHECK` constraints, and `FOREIGN KEY` clauses for:
     - `public.metadata_enrichment_workers`
     - `public.metadata_enrichment_jobs`
     - `public.metadata_enrichment_attempts`
     - `public.metadata_conflicts` *(only `fk_mc_superseded_by` on `(superseded_by_conflict_id, document_id, field_name)` `DEFERRABLE INITIALLY DEFERRED` and `ON DELETE RESTRICT ON UPDATE RESTRICT` recovered)*
     - `public.metadata_change_history`
2. **Fourteen Index Definitions (`0 / 14` original SQL statements recovered — `MISSING`)**:
   - Exact index names, target tables, column orders, `ASC/DESC`/`NULLS`, access methods, `UNIQUE` flags, partial `WHERE` predicates, and `INCLUDE` clauses for all 14 indexes.
3. **Four New Trigger Functions & Eight Trigger DDLs (`PARTIAL` — names/roles recovered; bodies & trigger DDL `MISSING`)**:
   - Exact trigger names (`trg_*`) for all 8 triggers.
   - `veriq_guard_metadata_attempt_transition()` transition matrix, timing/event clause, and PL/pgSQL body.
   - `veriq_guard_metadata_conflict_mutation()` immutable column rules, transition matrix, timing/event clause, and PL/pgSQL body.
   - `veriq_reject_history_mutation()` row/statement granularity, exception text, and PL/pgSQL body.
   - `veriq_reject_history_truncate()` exception text and PL/pgSQL body.
4. **Nine `SECURITY DEFINER` RPC Definitions (`PARTIAL` — signatures & role grants recovered; contracts & SQL bodies `MISSING`)**:
   - Exact parameter names, defaults, `RETURNS` / `RETURNS TABLE(...)` columns, validation bounds, locking order (`FOR UPDATE SKIP LOCKED`), backoff/retry formulas, cancellation precedence SQL, `documents` update vs conflict rules, error codes, and full PL/pgSQL bodies for all 9 RPCs listed in `docs/PHASE23C_ORIGINAL_APPROVED_RPC_SQL.md`.
5. **Migration Ledger Description, Guard Checks & Non-`CASCADE` Rollback SQL (`PARTIAL` — pattern recovered; exact SQL `MISSING`)**:
   - Exact `schema_migrations.description` text for `'006'`, exact column/constraint/index/trigger/function names checked inside the exhaustive duplicate-migration block, and exact non-`CASCADE` rollback script.

---

## 2. Neon Reconciliation Preparation (`BLOCKED` Live Check — `VERIFIED` Repo Baseline)

Do **not** access or modify Neon during this task, and do **not** assume the reported 13-table database is valid or safe. Use the baseline expectations below when evaluating read-only Neon catalog outputs separately:

| Comparison Target | Expected State | Evidence Status | Reconciliation Requirement |
|---|---|---|---|
| Expected tables after `001`–`005` (`9` tables) | `crawl_domains`, `crawl_urls`, `documents`, `crawl_runs`, `crawl_jobs`, `revoked_tokens`, `audit_logs`, `crawler_workers`, `schema_migrations` | `VERIFIED` (`db/migrations/001–005`) | Any extra tables on `migration-test` (reported `13` tables) must be identified by name, owner, columns, constraints, and row count before any migration runs. |
| Expected Phase 2.3C tables (`5` tables) | `metadata_enrichment_workers`, `metadata_enrichment_jobs`, `metadata_enrichment_attempts`, `metadata_conflicts`, `metadata_change_history` | `RECOVERED` (Compaction summary) | Expected total after `001`–`006` is **`14` tables**, not `13`. If any of these 5 tables already exist on `migration-test` without `'006'` in `schema_migrations`, treat as a conflicted/partial state. |
| Expected `schema_migrations` state | `version` (`TEXT PRIMARY KEY`): `'001'`, `'002'`, `'003'`, `'004'`, `'005'` before `006`; `'006'` appended atomically on commit | `VERIFIED` (`001–005`) / `RECOVERED` (`006`) | Confirm exact rows present in `public.schema_migrations` on `migration-test`. |
| Migration owner requirements | Dedicated non-runtime role owning `public.documents` (e.g., `neondb_owner`), disjoint from `veriq_crawler_rw`, `veriq_api_ro`, `veriq_api_admin` (`pg_has_role` = false) | `RECOVERED` | Verify live `documents` owner (`pg_class.relowner`) and role memberships (`pg_auth_members`) on `migration-test`. |
| `crawl_workers` vs `crawler_workers` | Repo uses `public.crawler_workers` (`004` + adapters + tests); `crawl_workers` does not exist in repo | `VERIFIED` (Repo) / `CONFLICTED` (Prompt report) | Confirm via `pg_tables` / `pg_constraint` whether `migration-test` has `crawl_workers`, `crawler_workers`, or both, and inspect any FKs referencing it. |

---

## 3. Evidence Required From User for Final Approval & Next Phase

Before Migration `006` authoring can resume without inventing specifications:
1. **Authoritative Phase 2.3C SQL / Spec**: Provide the original Migration `006` SQL text (or full approved specification of all 5 tables, 78 columns, 61 constraints, 14 indexes, 4 trigger functions, 8 triggers, and 9 RPC parameter/return/body definitions) from your exported prompt/chat archive or repository backup.
2. **Neon `migration-test` Read-Only Catalog Output**: Execute Queries A–G from `docs/PHASE23C_NEON_RECONCILIATION_REPORT.md` (strictly read-only, zero credentials/URLs) to resolve the 13-table and `crawl_workers` discrepancies and confirm the `public.documents` owner role.
3. **Explicit Implementation Authorization**: Once missing specifications and Neon catalog evidence are reconciled, explicitly authorize creating `db/migrations/006_phase23c_metadata_enrichment_pipeline.sql` and applying the coordinated patches to `db/roles/*`, `scripts/verify-pg16.sh`, `tests/dbSchemaStatic.test.ts`, and `scripts/check-release-readiness.ts`.
