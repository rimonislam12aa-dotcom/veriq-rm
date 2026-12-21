# VERIQ — Phase 2.3C Historical Version Comparison

**Evidence Classification Standard**: `VERIFIED` | `RECOVERED` | `PARTIAL` | `INFERRED` | `MISSING` | `CONFLICTED`

---

## 1. Historical Draft Revisions (`Pre-Section C Defective Draft` vs. `Section C Approved Design` vs. `Current Repository`)

| Dimension | Earlier Defective Migration `006` Draft (Referenced in User Requests #1 & #2) | Section C Approved Design (User Request #3 & Compaction Summary) | Current Repository State (`db/migrations/001–005`, `db/roles/*`, `scripts/verify-pg16.sh`) | Status / Comparison |
|---|---|---|---|---|
| History mutation protection | Allowed `veriq.allow_history_mutation` bypass GUC; lacked `TRUNCATE` trigger. | **No bypass GUC**; `veriq_reject_history_mutation()` blocks `UPDATE`/`DELETE`; `veriq_reject_history_truncate()` blocks `TRUNCATE` (`BEFORE TRUNCATE` statement-level). | `metadata_change_history` does not exist on disk. | **`CONFLICTED`** (Early draft rejected; Section C policy `RECOVERED`; exact SQL `MISSING`). |
| `PUBLIC` ACL verification | Used `has_function_privilege('public', ...)`. | Inspects `pg_proc.proacl IS NULL OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) a WHERE a.grantee = 0)`. | `verify-pg16.sh` checks table grants & schema `CREATE` on `PUBLIC` (`VERIFIED`); `006` function ACL checks not yet present. | **`CONFLICTED`** (Early draft rejected; `aclexplode(proacl)` method `RECOVERED`; SQL `MISSING`). |
| Function ownership & non-runtime isolation | Assumed `CURRENT_USER` was safe without explicit non-runtime checks. | Verifies `current_user` is non-runtime, matches `public.documents` owner, and runtime roles have no `pg_has_role` membership. | `001`–`005` have zero `SECURITY DEFINER` functions (`VERIFIED`). | **`CONFLICTED`** (Early draft rejected; Section C check `RECOVERED`). |
| PL/pgSQL `RETURNS TABLE` OUT-param aliasing | Unqualified `WHERE job_id = ...` / `WHERE id = ...` risked shadowing OUT parameters in `RETURNS TABLE` functions. | Explicit table aliases (`j.`, `a.`, `w.`, `mc.`, `d.`) required on all queries inside `RETURNS TABLE` RPCs. | Not applicable to `001`–`005` (`VERIFIED`). | **`CONFLICTED`** (Defect caught in review; aliasing rule `RECOVERED`; RPC bodies `MISSING`). |
| CI & `SECURITY DEFINER` policy | Blocked by `scripts/verify-pg16.sh` (`SEC_DEF_COUNT = 0`). | Coordinated CI update: exact `EXPECTED_SECDEF_SIGS` allowlist + owner + `search_path` + `aclexplode(proacl)` check. | `verify-pg16.sh` still enforces `SEC_DEF_COUNT = 0` (`VERIFIED`). | **`CONFLICTED`** (Existing CI blocks `006` until coordinated update approved). |
| Execution order (`migrations` vs `roles`) | `006` depended on runtime roles (`veriq_crawler_rw`, `veriq_api_admin`), conflicting with CI running all migrations before `provision_all_roles.sql`. | `001–005 -> db/roles/provision_all_roles.sql -> 006`. | `verify-pg16.sh` runs all `db/migrations/*.sql` before `provision_all_roles.sql` (`VERIFIED`). | **`CONFLICTED`** (Existing CI ordering must be updated for `006`). |
| Role script rerun preservation | Rerunning `002`/`003` (`REVOKE ALL ON ALL TABLES`) stripped `006` grants or used guessed function signatures. | Tail `DO $$` preservation blocks in `002` and `003` using exact `006` signatures. | `002` & `003` only preserve up to `004` (`crawler_workers`) (`VERIFIED`). | **`CONFLICTED`** (Existing role scripts wipe future `006` grants until patched). |
| Rollback SQL strategy | Earlier/naive draft risks `CASCADE` side-effects or missing exact reverse-drop verification. | Exact non-`CASCADE` rollback SQL required (or forward-recovery if live rows exist). | Not present in repo (`VERIFIED`). | **`RECOVERED`** (Policy) / **`MISSING`** (Exact rollback SQL). |
| Trigger function count wording | Compaction notes `4 SECURITY INVOKER trigger functions` + `8 triggers` (`4 updated_at` via `veriq_set_updated_at()` + `4` new guard/history trigger functions) and `13` total `006` functions (`4` new trigger functions + `9` RPCs). | `veriq_set_updated_at()` (`001`/`003`) is reused (not created anew by `006`, or kept `SECURITY INVOKER`), yielding `4` new trigger functions + `9` RPCs = `13` functions created in `006`, and `5` distinct trigger functions backing `8` triggers. | `public.veriq_set_updated_at()` verified in `001` & `003` (`VERIFIED`). | **`PARTIAL`** (Arithmetic reconciled from compaction summary; exact DDL `MISSING`). |

---

## 2. Environment State Conflict (`Repository Baseline` vs. `Neon migration-test`)

| Check | Repository `001`–`005` (`VERIFIED`) | Phase 2.3C Target (`RECOVERED`) | Reported Neon `migration-test` | Status |
|---|---|---|---|---|
| Public table count | `9` tables | `14` tables (`9` + `5`) | `13` tables reported | **`CONFLICTED`** *(Unexplained 4-table delta vs `001–005`; 1-table delta vs `001–006`)* |
| Worker table name | `public.crawler_workers` (`004`) | `public.crawler_workers` (`004`) + `public.metadata_enrichment_workers` (`006`) | `crawl_workers` reported in audit prompt | **`CONFLICTED`** *(Zero `crawl_workers` occurrences in repo)* |
| `schema_migrations` state | `'001'`..`'005'` (`005` last on disk) | `'001'`..`'006'` | Unknown (live catalog inaccessible) | **`MISSING`** (Live catalog evidence unavailable) |

---

## 3. Unavailable Historical Artifacts (`MISSING`)
- Pre-compaction assistant SQL outputs from Turns 3 & 4 (containing full replacement `006` SQL and standalone DDL/RPC/trigger/grant SQL) are **inaccessible** after compaction.
- Local `.git` history and `/.aistudio` artifact directories do not exist in the workspace.
- Therefore, historical summary fragments cannot be treated as recoverable original SQL (`MISSING`).
