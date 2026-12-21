# VERIQ — Phase 2.3C RPC Reference & Recovery Status

**Evidence Classification Standard**: `VERIFIED` | `RECOVERED` | `INFERRED` | `MISSING` | `BLOCKED`

**Codebase Caller Check (`VERIFIED`)**: A full repository search across `server/`, `crawler/`, `src/`, and `tests/` confirms **zero** existing TypeScript or Python callers, API endpoints, or integration tests invoke any of the 9 Phase 2.3C `veriq_*` metadata RPC functions.

---

## 1. Shared Security, Ownership & Implementation Contract

| Attribute | Specification | Status | Evidence Source |
|---|---|---|---|
| Schema qualification | `public.<function_name>` | `RECOVERED` | Compaction summary & `001`/`003` `public.veriq_set_updated_at()` convention (`VERIFIED`) |
| Volatility / Security | `SECURITY DEFINER` | `RECOVERED` | Compaction summary (9 allowlisted `SECURITY DEFINER` workflow RPCs) |
| Fixed `search_path` | `SET search_path = pg_catalog, public` | `RECOVERED` | Compaction summary + `001`/`003` hardened function pattern (`VERIFIED`) |
| Function Owner | Dedicated non-runtime owner matching `public.documents` owner (never `veriq_crawler_rw`, `veriq_api_ro`, `veriq_api_admin`; verified via `pg_has_role`) | `RECOVERED` | Compaction summary (Mandatory Correction B) |
| `PUBLIC` restriction | `REVOKE ALL ON FUNCTION ... FROM PUBLIC`; verified via `p.proacl IS NULL OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) a WHERE a.grantee = 0)` | `RECOVERED` | Compaction summary (Mandatory Correction A) |
| OUT-parameter shadowing prevention | PL/pgSQL functions using `RETURNS TABLE (...)` must qualify all table columns with explicit aliases (`j.`, `a.`, `w.`, `mc.`, `d.`) | `RECOVERED` | Compaction summary (Section 4 Errors & Fixes) |
| Parameter names, defaults, `RETURNS` schemas, SQL bodies | Exact definitions | `MISSING` | Absent from repository and not retained in compaction summary (**must not be invented**) |
| Backend callers & API contracts | `server/` and `crawler/` callers | `VERIFIED` (None exist) / `MISSING` (Planned callers) | `grep` across `server/` and `crawler/` confirms zero callers currently implemented |

---

## 2. Individual RPC Recovery Inventory (9 Functions)

### 2.1 `public.veriq_register_metadata_worker(text,integer,text,integer,jsonb)`
| Field | Status | Details / Evidence Source |
|---|---|---|
| Exact function name & arg types | `RECOVERED` | `public.veriq_register_metadata_worker(text, integer, text, integer, jsonb)` *(Compaction summary)* |
| Parameter names & defaults | `MISSING` | Not preserved in repository or compaction summary (`INFERRED` from `004` `crawler_workers` & types: worker id, pid, hostname/version/status, max_concurrency, metadata jsonb — **not authoritative**). |
| `RETURNS` type / columns | `MISSING` | Not preserved. |
| Security, owner, `search_path` | `RECOVERED` | `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime `documents` owner, `REVOKE ALL FROM PUBLIC`. |
| `EXECUTE` permissions | `RECOVERED` | Granted to `veriq_crawler_rw` only (`veriq_api_ro` and `veriq_api_admin` denied). |
| SQL body, validation, locking, FK & error handling | `MISSING` | Upserts worker registration in `metadata_enrichment_workers` (`RECOVERED` goal); exact bounds checks, conflict handling, locking, and errors are `MISSING`. |
| Backend callers | `VERIFIED` (None) | No caller exists in `crawler/` or `server/`. |

### 2.2 `public.veriq_enqueue_metadata_job(uuid,text,smallint,integer,text,jsonb)`
| Field | Status | Details / Evidence Source |
|---|---|---|
| Exact function name & arg types | `RECOVERED` | `public.veriq_enqueue_metadata_job(uuid, text, smallint, integer, text, jsonb)` *(Compaction summary)* |
| Parameter names & defaults | `MISSING` | Not preserved (`uuid` corresponds to `documents.id` `UUID` PK `VERIFIED` in `001`, remaining args `MISSING`). |
| `RETURNS` type / columns | `MISSING` | Not preserved. |
| Security, owner, `search_path` | `RECOVERED` | `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime `documents` owner, `REVOKE ALL FROM PUBLIC`. |
| `EXECUTE` permissions | `RECOVERED` | Granted to `veriq_api_admin` only (`veriq_crawler_rw` and `veriq_api_ro` denied). |
| SQL body, validation, locking, FK & error handling | `MISSING` | Enqueues job targeting `documents(id)` (`ON DELETE RESTRICT` `RECOVERED`); active-job deduplication, priority/max_attempts bounds, locking, and error codes are `MISSING`. |
| Backend callers | `VERIFIED` (None) | No caller exists in `server/` or `crawler/`. |

### 2.3 `public.veriq_request_cancel_metadata_job(uuid,text)`
| Field | Status | Details / Evidence Source |
|---|---|---|
| Exact function name & arg types | `RECOVERED` | `public.veriq_request_cancel_metadata_job(uuid, text)` *(Compaction summary)* |
| Parameter names & defaults | `MISSING` | Not preserved. |
| `RETURNS` type / columns | `MISSING` (shape: `RECOVERED` as `RETURNS TABLE`) | Confirmed `RETURNS TABLE (...)` requiring table-aliased SQL (`j.`, etc.), but exact output column list is `MISSING`. |
| Security, owner, `search_path` | `RECOVERED` | `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime `documents` owner, `REVOKE ALL FROM PUBLIC`. |
| `EXECUTE` permissions | `RECOVERED` | Granted to `veriq_api_admin` only. |
| State transition, locking & cancellation precedence | `RECOVERED` (principle) / `MISSING` (exact SQL) | Implements cancellation precedence (`RECOVERED`); exact allowed source states, row lock (`FOR UPDATE`), and error behavior are `MISSING`. |
| Backend callers | `VERIFIED` (None) | No caller exists in `server/` or `crawler/`. |

### 2.4 `public.veriq_recover_expired_metadata_jobs(integer)`
| Field | Status | Details / Evidence Source |
|---|---|---|
| Exact function name & arg types | `RECOVERED` | `public.veriq_recover_expired_metadata_jobs(integer)` *(Compaction summary)* |
| Parameter names & defaults | `MISSING` | Not preserved. |
| `RETURNS` type / columns | `MISSING` (shape: `RECOVERED` as `RETURNS TABLE`) | Confirmed `RETURNS TABLE (...)` using table-aliased queries; exact columns are `MISSING`. |
| Security, owner, `search_path` | `RECOVERED` | `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime `documents` owner, `REVOKE ALL FROM PUBLIC`. |
| `EXECUTE` permissions | `RECOVERED` | Granted to `veriq_crawler_rw` and `veriq_api_admin` (`veriq_api_ro` denied). |
| SQL body, lease expiration & `active_tasks` accounting | `RECOVERED` (requirements) / `MISSING` (exact SQL) | Reclaims expired leases and reconciles worker `active_tasks` accounting (`RECOVERED`); exact lock ordering (`SKIP LOCKED` vs ordered lock), batch limit, attempt transition, and requeue vs terminal fail rules are `MISSING`. |
| Backend callers | `VERIFIED` (None) | No caller exists in `crawler/` or `server/`. |

### 2.5 `public.veriq_claim_metadata_job(text,integer,text,text)`
| Field | Status | Details / Evidence Source |
|---|---|---|
| Exact function name & arg types | `RECOVERED` | `public.veriq_claim_metadata_job(text, integer, text, text)` *(Compaction summary)* |
| Parameter names & defaults | `MISSING` | Not preserved. |
| `RETURNS` type / columns | `MISSING` (shape: `RECOVERED` as `RETURNS TABLE`) | Confirmed `RETURNS TABLE (...)` using table-aliased queries; exact columns are `MISSING`. |
| Security, owner, `search_path` | `RECOVERED` | `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime `documents` owner, `REVOKE ALL FROM PUBLIC`. |
| `EXECUTE` permissions | `RECOVERED` | Granted to `veriq_crawler_rw` only. |
| Recovery-before-claim locking & SQL body | `RECOVERED` (principle) / `MISSING` (exact SQL) | Enforces recovery-before-claim locking (`RECOVERED`); exact claim query, `FOR UPDATE SKIP LOCKED`, attempt creation, worker `active_tasks` increment, and lease TTL bounds are `MISSING`. |
| Backend callers | `VERIFIED` (None) | No caller exists in `crawler/` or `server/`. |

### 2.6 `public.veriq_heartbeat_metadata_job(uuid,text,uuid,integer)`
| Field | Status | Details / Evidence Source |
|---|---|---|
| Exact function name & arg types | `RECOVERED` | `public.veriq_heartbeat_metadata_job(uuid, text, uuid, integer)` *(Compaction summary)* |
| Parameter names & defaults | `MISSING` | Not preserved. |
| `RETURNS` type / columns | `MISSING` (shape: `RECOVERED` as `RETURNS TABLE`) | Confirmed `RETURNS TABLE (job_id UUID, status TEXT, ...)` pattern in compaction error fix note, full column list `MISSING`. |
| Security, owner, `search_path` | `RECOVERED` | `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime `documents` owner, `REVOKE ALL FROM PUBLIC`. |
| `EXECUTE` permissions | `RECOVERED` | Granted to `veriq_crawler_rw` only. |
| Cancellation precedence & lease extension SQL | `RECOVERED` (principle) / `MISSING` (exact SQL) | Must return/observe cancellation status if cancellation requested (`RECOVERED`); exact lease validation, attempt fencing, and error handling are `MISSING`. |
| Backend callers | `VERIFIED` (None) | No caller exists in `crawler/` or `server/`. |

### 2.7 `public.veriq_complete_metadata_job(uuid,text,uuid,jsonb,jsonb,jsonb,jsonb)`
| Field | Status | Details / Evidence Source |
|---|---|---|
| Exact function name & arg types | `RECOVERED` | `public.veriq_complete_metadata_job(uuid, text, uuid, jsonb, jsonb, jsonb, jsonb)` *(Compaction summary)* |
| Parameter names & defaults | `MISSING` | Not preserved. |
| `RETURNS` type / columns | `MISSING` (shape: `RECOVERED` as `RETURNS TABLE`) | Confirmed `RETURNS TABLE (...)` using table-aliased queries; exact columns are `MISSING`. |
| Security, owner, `search_path` | `RECOVERED` | `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime `documents` owner, `REVOKE ALL FROM PUBLIC`. |
| `EXECUTE` permissions | `RECOVERED` | Granted to `veriq_crawler_rw` only. |
| Cancellation race, `documents` update, conflict & history writes | `RECOVERED` (requirements) / `MISSING` (exact SQL) | Must handle cancel/complete race, decrement `active_tasks`, update attempt status, record conflicts (`metadata_conflicts`) and history (`metadata_change_history`), and update `documents` where unconflicted (`RECOVERED`); exact JSONB schemas, conflict detection rules, and SQL implementation are `MISSING`. |
| Backend callers | `VERIFIED` (None) | No caller exists in `crawler/` or `server/`. |

### 2.8 `public.veriq_fail_metadata_job(uuid,text,uuid,text,text,boolean,integer,jsonb)`
| Field | Status | Details / Evidence Source |
|---|---|---|
| Exact function name & arg types | `RECOVERED` | `public.veriq_fail_metadata_job(uuid, text, uuid, text, text, boolean, integer, jsonb)` *(Compaction summary)* |
| Parameter names & defaults | `MISSING` | Not preserved. |
| `RETURNS` type / columns | `MISSING` (shape: `RECOVERED` as `RETURNS TABLE`) | Confirmed `RETURNS TABLE (...)` using table-aliased queries; exact columns are `MISSING`. |
| Security, owner, `search_path` | `RECOVERED` | `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime `documents` owner, `REVOKE ALL FROM PUBLIC`. |
| `EXECUTE` permissions | `RECOVERED` | Granted to `veriq_crawler_rw` only. |
| Retry/backoff, cancellation precedence & `active_tasks` | `RECOVERED` (requirements) / `MISSING` (exact SQL) | Reconciles `active_tasks`, marks attempt failed, schedules retry vs terminal failure, respects cancellation precedence (`RECOVERED`); exact backoff math, retry limits, and SQL implementation are `MISSING`. |
| Backend callers | `VERIFIED` (None) | No caller exists in `crawler/` or `server/`. |

### 2.9 `public.veriq_resolve_metadata_conflict(uuid,text,text,jsonb,text,text)`
| Field | Status | Details / Evidence Source |
|---|---|---|
| Exact function name & arg types | `RECOVERED` | `public.veriq_resolve_metadata_conflict(uuid, text, text, jsonb, text, text)` *(Compaction summary)* |
| Parameter names & defaults | `MISSING` | Not preserved. |
| `RETURNS` type / columns | `MISSING` (shape: `RECOVERED` as `RETURNS TABLE`) | Confirmed `RETURNS TABLE (...)` using table-aliased queries; exact columns are `MISSING`. |
| Security, owner, `search_path` | `RECOVERED` | `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime `documents` owner, `REVOKE ALL FROM PUBLIC`. |
| `EXECUTE` permissions | `RECOVERED` | Granted to `veriq_api_admin` only (`veriq_crawler_rw` and `veriq_api_ro` denied). |
| Conflict resolution, supersession (`fk_mc_superseded_by`) & history | `RECOVERED` (requirements) / `MISSING` (exact SQL) | Resolves conflicts, handles deferred composite self-FK `fk_mc_superseded_by` on `(superseded_by_conflict_id, document_id, field_name)`, writes `metadata_change_history`, and updates `documents` (`RECOVERED`); exact resolution actions, locking, and SQL implementation are `MISSING`. |
| Backend callers | `VERIFIED` (None) | No caller exists in `server/` or `crawler/`. |
