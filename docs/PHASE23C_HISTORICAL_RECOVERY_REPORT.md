# VERIQ — Phase 2.3C Historical Specification Recovery Report

**Task Type**: Historical evidence recovery only (documentation-only; zero Migration `006` SQL invented, zero `001`–`005` or runtime modifications, zero Neon connections).

**Evidence Classification Standard**:
- **`VERIFIED`**: Directly confirmed by an authoritative repository source inspected on disk.
- **`RECOVERED`**: Found directly in a historical user-approved prompt or preserved compaction summary fragment corroborated by prompt history (strictly distinguished from full original SQL).
- **`PARTIAL`**: Some details (e.g., object name, type tuple, role grant, or architectural invariant) were found, while the complete original SQL definition is missing.
- **`INFERRED`**: Derived from indirect evidence (`001`–`005` / `004` patterns); **not** user-approved.
- **`MISSING`**: No accessible original SQL or authoritative source exists after compaction and repository inspection.
- **`CONFLICTED`**: Multiple historical versions, drafts, or environment states disagree.

---

## 1. Historical Sources Searched & Accessibility

| Historical Source | Accessed? | Classification | Findings |
|---|---|---|---|
| Repository files (`db/migrations/001–005`, `db/roles/*`, `scripts/*`, `tests/*`, `server/*`, `crawler/*`, `docs/*`) | Yes | `VERIFIED` | Baseline through Phase 2.3B (`005_phase23b_metadata_enrichment.sql`, 9 tables, `veriq_set_updated_at()`, `crawler_workers`) verified. **Zero** original Migration `006` DDL, RPC SQL, or Phase 2.3C index definitions exist in any source file. |
| Release archive (`veriq-release-5b21a4b.zip` & `manifest.txt`) | Yes | `VERIFIED` | Contains 112 files identical to workspace snapshot through `005`. Zero `006` or Phase 2.3C files inside archive. |
| Workspace Git history (`.git`, branches, tags, commits, deleted files) | **No** | `MISSING` | Workspace has no `.git` directory (`not a git repository`). Deleted drafts and commit history are inaccessible. |
| Artifact store (`/.aistudio/...`) | **No** | `MISSING` | Artifact directory does not exist in workspace filesystem. |
| Full pre-compaction AI Studio chat outputs (Turns 1–4) | **No** | `MISSING` | Conversation was compacted; full generated SQL blocks from earlier turns are no longer accessible. |
| Preserved User Requests #1–#3 & Compaction Summary | Yes | `PARTIAL` / `RECOVERED` | Preserves user-approved architectural directives (Section C approval, defect fixes A–E, exact 9 RPC argument type signatures, 5 table names, aggregate counts, and security invariants), **but is not equivalent to original SQL source**. |
| Live Neon `migration-test` database | **No** | `MISSING` (Catalog unavailable here) | Not accessed per strict rules; 13-table / `crawl_workers` claim cannot be checked without read-only SQL outputs. |

---

## 2. Recovery Status of Known Phase 2.3C Objects

### 2.1 Tables (`5` Tables, `78` Columns, `61` Constraints)

| Table Name | Original Source & Approval Status | Recovered / Partial Details | Missing Original SQL | Classification |
|---|---|---|---|---|
| `public.metadata_enrichment_workers` | Compaction summary & User Request #2/#3 (Section C architecture, user-approved in Request #3) | Name, `active_tasks` accounting role, `updated_at` trigger (`public.veriq_set_updated_at()`), direct DML revoked, `SELECT` granted to `veriq_crawler_rw` and `veriq_api_admin`, zero access to `veriq_api_ro` / `PUBLIC`. | Exact column names, data types, PK, defaults, `CHECK`s, `UNIQUE`s. | **`PARTIAL`** (Table identity/ACLs `RECOVERED`; DDL **`MISSING`**) |
| `public.metadata_enrichment_jobs` | Compaction summary & User Request #2/#3 (`001` `documents.id UUID` `VERIFIED`) | Name, references `documents(id)` (`UUID`, `ON DELETE RESTRICT ON UPDATE RESTRICT`), `updated_at` trigger, lease/cancellation precedence, direct DML revoked (`SELECT` to `veriq_crawler_rw` & `veriq_api_admin`). | Exact column names, data types, PK, status enum values, retry/priority bounds, `CHECK`s, FKs. | **`PARTIAL`** (Table identity/ACLs/`RESTRICT` `RECOVERED`; DDL **`MISSING`**) |
| `public.metadata_enrichment_attempts` | Compaction summary & User Request #2/#3 | Name, links job/worker (`ON DELETE RESTRICT ON UPDATE RESTRICT`), `updated_at` trigger, guarded by `veriq_guard_metadata_attempt_transition()`, direct DML revoked (`SELECT` to `veriq_crawler_rw` & `veriq_api_admin`). | Exact column names, data types, PK, attempt status values, `CHECK`s, FKs. | **`PARTIAL`** (Table identity/ACLs/`RESTRICT` `RECOVERED`; DDL **`MISSING`**) |
| `public.metadata_conflicts` | Compaction summary (`fk_mc_superseded_by` exact details) + `001` (`documents.id`) | Name, references `documents(id)` (`ON DELETE RESTRICT ON UPDATE RESTRICT`), `DEFERRABLE INITIALLY DEFERRED` composite self-FK `fk_mc_superseded_by` on `(superseded_by_conflict_id, document_id, field_name)`, `updated_at` trigger, guarded by `veriq_guard_metadata_conflict_mutation()`, direct DML revoked (`SELECT` to `veriq_crawler_rw` & `veriq_api_admin`). | Remaining column names, types, PK, conflict status/resolution values, JSONB checks, `UNIQUE`/`CHECK`s. | **`PARTIAL`** (`fk_mc_superseded_by` tuple `RECOVERED`; full DDL **`MISSING`**) |
| `public.metadata_change_history` | Compaction summary & User Request #1/#2/#3 (Defect A history protection approved) | Name, `ON DELETE RESTRICT ON UPDATE RESTRICT` FKs (retains history on document delete attempts), immutable via `veriq_reject_history_mutation()` (`UPDATE`/`DELETE`) & `veriq_reject_history_truncate()` (`TRUNCATE`), zero bypass GUC (`veriq.allow_history_mutation` forbidden), direct DML revoked (`SELECT` to `veriq_crawler_rw` & `veriq_api_admin`). | Exact column names, data types, PK, payload/actor columns, FKs, `CHECK`s. | **`PARTIAL`** (Immutability & `RESTRICT` `RECOVERED`; full DDL **`MISSING`**) |

### 2.2 Aggregate Column & Constraint Recovery
- **Recovered totals (`PARTIAL` — count only)**: `78` columns and `61` constraints across the 5 tables (from compaction summary of exhaustive duplicate-migration check).
- **Exact original column & constraint SQL (`MISSING`)**: `0` of `78` complete column definitions and `1` of `61` constraint specifics (`fk_mc_superseded_by` on `(superseded_by_conflict_id, document_id, field_name)`) were preserved; all remaining column and constraint SQL is **`MISSING`**.

### 2.3 Triggers & Trigger Functions (`4` New Trigger Functions + `1` Reused = `8` Triggers)

| Object | Original Source & Approval Status | Recovered Properties | Missing Details | Classification |
|---|---|---|---|---|
| `public.veriq_set_updated_at()` | `db/migrations/001_init_hybrid_schema.sql` & `003_phase1b_hardening_and_fts.sql` | `RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public` (`NEW.updated_at = NOW(); RETURN NEW;`). Reused for 4 `updated_at` triggers on the 4 mutable Phase 2.3C tables. | Exact trigger names (`trg_*_updated_at`) for the 4 `006` tables **`MISSING`**. | **`VERIFIED`** (function) / **`PARTIAL`** (4 `006` trigger attachments) |
| `public.veriq_guard_metadata_attempt_transition()` | Compaction summary (4 `006` trigger functions) | `SECURITY INVOKER`, `SET search_path = pg_catalog, public`; guards `metadata_enrichment_attempts` lifecycle state transitions (`1` trigger). | Exact trigger name, `BEFORE UPDATE` vs `BEFORE INSERT OR UPDATE`, transition guard matrix, and SQL body. | **`PARTIAL`** (name/purpose `RECOVERED`; SQL body & trigger DDL **`MISSING`**) |
| `public.veriq_guard_metadata_conflict_mutation()` | Compaction summary (4 `006` trigger functions) | `SECURITY INVOKER`, `SET search_path = pg_catalog, public`; guards `metadata_conflicts` mutations/resolutions (`1` trigger). | Exact trigger name, timing/events, immutable column checks, transition matrix, and SQL body. | **`PARTIAL`** (name/purpose `RECOVERED`; SQL body & trigger DDL **`MISSING`**) |
| `public.veriq_reject_history_mutation()` | User Request #1 (Defect A) + compaction summary | `SECURITY INVOKER`, `SET search_path = pg_catalog, public`; attached as `BEFORE UPDATE OR DELETE` on `metadata_change_history`; rejects all `UPDATE`/`DELETE` with zero bypass GUC (`veriq.allow_history_mutation` prohibited). | Exact trigger name, `FOR EACH ROW` vs `FOR EACH STATEMENT`, exception text, and SQL body. | **`PARTIAL`** (event/policy `RECOVERED`; SQL body **`MISSING`**) |
| `public.veriq_reject_history_truncate()` | User Request #1 (Defect A) + compaction summary | `SECURITY INVOKER`, `SET search_path = pg_catalog, public`; attached as statement-level `BEFORE TRUNCATE` on `metadata_change_history`. | Exact trigger name and SQL body. | **`PARTIAL`** (event/level `RECOVERED`; SQL body **`MISSING`**) |

### 2.4 Security, Ownership & Ledger Rules (`RECOVERED` / `VERIFIED`)
- **Explicit Approval Basis**: User Request #3 explicitly approved Section C architecture and Mandatory Corrections A–E (non-runtime owner verification, `pg_proc.proacl` + `aclexplode()`, role preservation blocks using exact signatures, exhaustive duplicate-migration verification, non-`CASCADE` rollback, `001–005 -> provision_all_roles.sql -> 006` CI order).
- **Important Distinction**: While those architectural rules are **`RECOVERED`** from User Request #3 and compaction summary, the **original generated Migration `006` SQL text** from Turns 3–4 is **`MISSING`** due to conversation compaction and absence of any file or Git commit in the workspace.
