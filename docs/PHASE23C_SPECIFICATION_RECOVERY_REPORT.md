# VERIQ — Phase 2.3C Specification Recovery Report

**Document Scope**: Strictly read-only evidence recovery and architectural consolidation for Phase 2.3C (`Migration 006`). Zero database objects, application code files, or `db/migrations/001–005` were modified or executed.

**Evidence Classification Standard**:
- **`VERIFIED`**: Directly confirmed from repository files inspected on disk.
- **`RECOVERED`**: Confirmed across prior approved design context / compaction record corroborated by repository baseline conventions.
- **`INFERRED`**: Plausible architectural correspondence from existing `001–005` / `Phase 2.3A–2.3B` code, **not** authoritatively confirmed as approved Migration `006` SQL.
- **`MISSING`**: Absent from repository files, `.git` history, artifact store, and compaction record; **must not be invented**.
- **`BLOCKED`**: Requires live PostgreSQL 16 / Neon PostgreSQL 18.7 catalog or runtime access unavailable in this environment.

---

## 1. Phase 1 Source Inspection Inventory

| Inspection Order | Source Checked | Status | Evidence Summary |
|---|---|---|---|
| 1 | `db/migrations/001_init_hybrid_schema.sql` through `005_phase23b_metadata_enrichment.sql` | `VERIFIED` | All 5 migrations exist; `documents.id` is `UUID PRIMARY KEY DEFAULT gen_random_uuid()`, `schema_migrations.version` is `TEXT PRIMARY KEY`, `veriq_set_updated_at()` is `SECURITY INVOKER SET search_path = pg_catalog, public`, and every migration acquires `pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0))`. Zero `006` SQL exists. |
| 2 | `db/roles/provision_all_roles.sql`, `002_provision_roles.sql`, `003_phase2_admin_roles.sql` | `VERIFIED` | Provisions `veriq_crawler_rw`, `veriq_api_ro` (`default_transaction_read_only = on`), and `veriq_api_admin` using `\getenv` SCRAM-SHA-256 verifiers. Both `002` and `003` execute `REVOKE ALL ON ALL TABLES/SEQUENCES IN SCHEMA public` and require coordinated preservation blocks for future `006` objects. |
| 3 | `server/*` & `src/types/veriq.ts` | `VERIFIED` | Zero RPC calls (`veriq_*` metadata RPCs) and zero references to `metadata_enrichment_*`, `metadata_conflicts`, or `metadata_change_history`. `server/phase2Db.ts` manages SQLite `crawl_jobs`, `audit_logs`, `revoked_tokens`. `server/postgresAdapter.ts` runs parameterized queries + `healthCheck()`. |
| 4 | `crawler/*` (`models.py`, `worker.py`, `storage/base.py`, `storage/postgres_adapter.py`, `storage/sqlite_adapter.py`) | `VERIFIED` | Implements Phase 2.3A persistent frontier (`crawler_workers`, `crawl_urls` leases) and Phase 2.3B (`fetched_url`, `authors_json`, `metadata_json`). Zero Phase 2.3C tables or RPC calls exist. |
| 5 | `tests/*` & `scripts/verify-pg16.sh` & `scripts/check-release-readiness.ts` | `VERIFIED` | `verify-pg16.sh` asserts `SEC_DEF_COUNT = 0`, `TBL_COUNT = 9`, `MIG_VERSIONS = "001,002,003,004,005"`, `RESTORED_MIGS = "5"`, and runs all migrations before `provision_all_roles.sql`. `check-release-readiness.ts` lists `001`–`005` in `requiredFiles`. |
| 6 | `docs/*`, `README.md`, `manifest.txt`, `walkthrough.md`, `render.yaml`, `package.json` | `VERIFIED` | `manifest.txt` confirms 112 archive files matching disk through Phase 2.3B. `render.yaml` specifies `plan: free` (no `preDeployCommand`). Only `docs/PHASE23C_APPROVED_DESIGN_SPECIFICATION.md` reflects recovered Phase 2.3C metadata. |
| 7 | Git history, branches, tags, commits, deleted-file history | `BLOCKED` | No `.git` directory exists in the workspace (`fatal: not a git repository`). Deleted-file recovery and prior branch diffs are unavailable. |
| 8 | Stored Phase 2.3C design artifacts / prior session compaction record | `RECOVERED` / `MISSING` | Artifact directory does not exist on disk. Session compaction context preserves high-level counts, 5 table names, 4 trigger function names, 9 RPC argument type lists, and security invariants, but omits exact DDL/SQL bodies. |

---

## 2. Architecture Recovery Summary

### 2.1 Confirmed Structural Totals (`RECOVERED`)
- **Tables**: `5` (`public.metadata_enrichment_workers`, `public.metadata_enrichment_jobs`, `public.metadata_enrichment_attempts`, `public.metadata_conflicts`, `public.metadata_change_history`) — `RECOVERED` (session compaction record).
- **Columns & Constraints**: `78` total columns and `61` total constraints across the 5 tables — `RECOVERED` count only; individual definitions are **`MISSING`**.
- **Indexes**: `14` indexes across the 5 tables — `RECOVERED` count only; all `14` definitions are **`MISSING`** (see `docs/PHASE23C_INDEX_REFERENCE.md`).
- **Functions**: `13` functions created in Migration `006` (`4` new `SECURITY INVOKER` trigger functions + `9` `SECURITY DEFINER` RPCs), plus reuse of `public.veriq_set_updated_at()` from `001`/`003` (`VERIFIED` in `001`/`003`) — `RECOVERED`.
- **Triggers**: `8` triggers (`4` `updated_at` triggers + `4` lifecycle/conflict/immutability triggers) — `RECOVERED`.

### 2.2 Table-by-Table Schema Recovery

| Table | Known Structural Properties | Evidence Source | Status | Missing Information |
|---|---|---|---|---|
| `public.metadata_enrichment_workers` | Tracks enrichment worker registration, `active_tasks` counter, and `updated_at` trigger via `public.veriq_set_updated_at()`. Direct DML revoked; `SELECT` for `veriq_crawler_rw` & `veriq_api_admin`. | Compaction summary (`006` design & `veriq_register_metadata_worker`) + `004` `crawler_workers` baseline | `RECOVERED` (`updated_at`, `active_tasks` & ACLs) / `INFERRED` (similarity to `004` `crawler_workers`) | All exact column names, types, PK, defaults, `CHECK`s, `UNIQUE`s. **`MISSING`** |
| `public.metadata_enrichment_jobs` | References `public.documents(id)` (`UUID`, `ON DELETE RESTRICT ON UPDATE RESTRICT`); tracks job status, cancellation precedence, lease/attempt lifecycle, and `updated_at` trigger. | Compaction summary + `001` (`documents.id UUID`) | `RECOVERED` | Exact column names, types, PK, status enum values, retry/priority bounds, `CHECK`s, FKs. **`MISSING`** |
| `public.metadata_enrichment_attempts` | Links enrichment execution attempts to jobs/workers (`ON DELETE RESTRICT ON UPDATE RESTRICT`); has `updated_at` trigger and `veriq_guard_metadata_attempt_transition()` trigger. | Compaction summary (`veriq_guard_metadata_attempt_transition` & `ON DELETE RESTRICT`) | `RECOVERED` | Exact column names, types, PK, status enum values, attempt sequence rules, `CHECK`s, FKs. **`MISSING`** |
| `public.metadata_conflicts` | References `public.documents(id)` (`UUID`); includes `DEFERRABLE INITIALLY DEFERRED` composite self-FK `fk_mc_superseded_by` on `(superseded_by_conflict_id, document_id, field_name)`; has `updated_at` trigger and `veriq_guard_metadata_conflict_mutation()` trigger. | Compaction summary (`fk_mc_superseded_by` exact constraint & column tuple) + `001` (`documents.id`) | `RECOVERED` (`fk_mc_superseded_by`, `superseded_by_conflict_id`, `document_id`, `field_name`, `RESTRICT`) | PK/remaining column names, types, status/resolution enums, JSONB schema, `UNIQUE`/`CHECK`s. **`MISSING`** |
| `public.metadata_change_history` | Immutable append-only audit/history table; `ON DELETE RESTRICT ON UPDATE RESTRICT` FKs preserving history on document retention; `UPDATE`/`DELETE` blocked by `veriq_reject_history_mutation()`; `TRUNCATE` blocked by `veriq_reject_history_truncate()`; zero bypass GUCs. | Compaction summary (Defect A resolution & triggers) | `RECOVERED` | Exact column names, types, PK, actor/field/before-after JSONB columns, FKs, `CHECK`s. **`MISSING`** |

---

## 3. Trigger & Constraint Recovery (Phase 1)

### 3.1 Recovered Trigger Functions & Triggers (`8` Triggers Total)

| # | Trigger Function | Security & `search_path` | Attached Table(s) | Event / Timing / Level | Status |
|---|---|---|---|---|---|
| 1–4 | `public.veriq_set_updated_at()` (pre-existing in `001`/`003`) | `SECURITY INVOKER`, `SET search_path = pg_catalog, public` (`VERIFIED` in `001`/`003`) | `metadata_enrichment_workers`, `metadata_enrichment_jobs`, `metadata_enrichment_attempts`, `metadata_conflicts` | `BEFORE UPDATE` (`FOR EACH ROW` inferred from `001`/`002`/`004`); exact trigger names **`MISSING`** | `VERIFIED` (function) / `RECOVERED` (4 attachments) / `MISSING` (trigger names) |
| 5 | `public.veriq_guard_metadata_attempt_transition()` | `SECURITY INVOKER`, `SET search_path = pg_catalog, public` | `public.metadata_enrichment_attempts` | Exact trigger name, timing/events (`BEFORE UPDATE` vs `BEFORE INSERT OR UPDATE`), and transition matrix **`MISSING`** | `RECOVERED` (function name & purpose) / `MISSING` (body & trigger DDL) |
| 6 | `public.veriq_guard_metadata_conflict_mutation()` | `SECURITY INVOKER`, `SET search_path = pg_catalog, public` | `public.metadata_conflicts` | Exact trigger name, timing/events, immutable field rules, and transition matrix **`MISSING`** | `RECOVERED` (function name & purpose) / `MISSING` (body & trigger DDL) |
| 7 | `public.veriq_reject_history_mutation()` | `SECURITY INVOKER`, `SET search_path = pg_catalog, public` | `public.metadata_change_history` | `BEFORE UPDATE OR DELETE` (blocks all mutations; no `veriq.allow_history_mutation` bypass GUC). Exact trigger name & `ROW`/`STATEMENT` level **`MISSING`** | `RECOVERED` / `MISSING` (exact DDL text) |
| 8 | `public.veriq_reject_history_truncate()` | `SECURITY INVOKER`, `SET search_path = pg_catalog, public` | `public.metadata_change_history` | `BEFORE TRUNCATE` (`FOR EACH STATEMENT`). Exact trigger name & exception text **`MISSING`** | `RECOVERED` / `MISSING` (exact DDL text) |

### 3.2 Constraint Inventory Status
- **Recovered constraints (`RECOVERED`)**:
  - `fk_mc_superseded_by` on `public.metadata_conflicts (superseded_by_conflict_id, document_id, field_name)` referencing `public.metadata_conflicts` (self-FK, `DEFERRABLE INITIALLY DEFERRED`, `ON DELETE RESTRICT ON UPDATE RESTRICT`).
  - `ON DELETE RESTRICT ON UPDATE RESTRICT` enforced across Migration `006` foreign keys.
  - Exhaustive duplicate-migration check expects `61` total constraints across the 5 tables.
- **Missing constraints (`MISSING`)**: All other 60 constraint names, exact `PRIMARY KEY`, `FOREIGN KEY`, `UNIQUE`, and `CHECK` definitions cannot be recovered from existing workspace sources and **must not be invented**.

---

## 4. Security & Ownership Architecture Summary

| Security Control | Status | Evidence & Requirement |
|---|---|---|
| Dedicated non-runtime owner | `RECOVERED` / `VERIFIED` convention | `006` verifies `current_user` is not `veriq_crawler_rw`, `veriq_api_ro`, or `veriq_api_admin`, matches `public.documents` owner, and runtime roles hold no membership (`pg_has_role`) in the owner role. |
| `PUBLIC` ACL denial on functions | `RECOVERED` | Must inspect `pg_proc.proacl IS NULL OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) a WHERE a.grantee = 0)` rather than `has_function_privilege('public', ...)`. |
| `SECURITY DEFINER` allowlist & hardening | `RECOVERED` | All 9 RPCs must have exact signature, `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime owner, and restricted `EXECUTE` grants. |
| `veriq_api_ro` isolation | `RECOVERED` / `VERIFIED` (`002`) | Zero privileges (`REVOKE ALL`) on all 5 Phase 2.3C tables and all 9 RPCs; `default_transaction_read_only = on` preserved. |
| `veriq_crawler_rw` & `veriq_api_admin` DML isolation | `RECOVERED` | Direct `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE` revoked on all 5 Phase 2.3C tables; `SELECT` only + allowlisted RPC `EXECUTE` only. Existing `audit_logs` (`INSERT` only, no `RETURNING`) and `schema_migrations` (`REVOKE ALL`) boundaries preserved (`VERIFIED` in `002`/`003` role scripts). |
| No history bypass GUC | `RECOVERED` | Rejects `veriq.allow_history_mutation` or similar bypass GUCs; `metadata_change_history` is strictly append-only (`INSERT` only via `SECURITY DEFINER` RPCs). |
