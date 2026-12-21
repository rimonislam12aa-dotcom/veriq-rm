# VERIQ — Phase 2.3C Original Approved RPC SQL Recovery

**Strict Honesty Rule**: Historical conversation summaries are **not** equivalent to original SQL source. No SQL body is reconstructed or invented here. Where the original `CREATE OR REPLACE FUNCTION` SQL text from pre-compaction outputs is unavailable, it is explicitly marked **`MISSING`**.

**Shared Hardening Rules (`RECOVERED` from User Request #3 & Compaction Summary)**:
- Schema & Type: `public.<name>`, `SECURITY DEFINER`, `SET search_path = pg_catalog, public`.
- Owner: Dedicated non-runtime owner matching `public.documents` owner (verified `current_user` is not a runtime role and runtime roles have no `pg_has_role` membership).
- Public ACLs: `REVOKE ALL ON FUNCTION ... FROM PUBLIC`; verified via `p.proacl IS NULL OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) a WHERE a.grantee = 0)`.
- `RETURNS TABLE` Functions: Explicit table aliases (`j.`, `a.`, `w.`, `mc.`, `d.`) required to prevent OUT-parameter shadowing.
- Backend Callers: **`VERIFIED` None** across `server/` and `crawler/`.

---

## 1. `public.veriq_register_metadata_worker(text, integer, text, integer, jsonb)`
- **Classification**: **`PARTIAL`** (Signature, security config & grant `RECOVERED`; parameter names, `RETURNS` & SQL body **`MISSING`**)
- **Original Source & Approval**: Signature and `veriq_crawler_rw` grant recovered from compaction summary (approved Section C architecture, User Request #3). Original SQL block unavailable post-compaction.
- **Recovered Attributes**:
  - Argument types: `(text, integer, text, integer, jsonb)` (`RECOVERED`)
  - Security: `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime owner, `REVOKE ALL FROM PUBLIC` (`RECOVERED`)
  - Authorized `EXECUTE`: `veriq_crawler_rw` (`RECOVERED`)
- **Original SQL Definition**: **`MISSING`** *(Unavailable post-compaction; absent from repository and Git).*

## 2. `public.veriq_enqueue_metadata_job(uuid, text, smallint, integer, text, jsonb)`
- **Classification**: **`PARTIAL`** (Signature, security config & grant `RECOVERED`; parameter names, `RETURNS` & SQL body **`MISSING`**)
- **Original Source & Approval**: Signature and `veriq_api_admin` grant recovered from compaction summary (approved Section C architecture, User Request #3).
- **Recovered Attributes**:
  - Argument types: `(uuid, text, smallint, integer, text, jsonb)` (`RECOVERED`)
  - Security: `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime owner, `REVOKE ALL FROM PUBLIC` (`RECOVERED`)
  - Authorized `EXECUTE`: `veriq_api_admin` (`RECOVERED`)
- **Original SQL Definition**: **`MISSING`** *(Unavailable post-compaction; absent from repository and Git).*

## 3. `public.veriq_request_cancel_metadata_job(uuid, text)`
- **Classification**: **`PARTIAL`** (Signature, `RETURNS TABLE` shape, cancel precedence, grant `RECOVERED`; param names, exact `RETURNS` cols & SQL body **`MISSING`**)
- **Original Source & Approval**: Signature, `veriq_api_admin` grant, cancellation precedence, and table-aliased `RETURNS TABLE` fix recovered from compaction summary (Section 3 & Section 4).
- **Recovered Attributes**:
  - Argument types: `(uuid, text)` (`RECOVERED`)
  - Return shape: `RETURNS TABLE (...)` using table aliases (`RECOVERED` — exact column names/types `MISSING`)
  - Security: `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime owner, `REVOKE ALL FROM PUBLIC` (`RECOVERED`)
  - Authorized `EXECUTE`: `veriq_api_admin` (`RECOVERED`)
- **Original SQL Definition**: **`MISSING`** *(Unavailable post-compaction; absent from repository and Git).*

## 4. `public.veriq_recover_expired_metadata_jobs(integer)`
- **Classification**: **`PARTIAL`** (Signature, `RETURNS TABLE` shape, lease/`active_tasks` design & grants `RECOVERED`; param name, exact `RETURNS` cols & SQL body **`MISSING`**)
- **Original Source & Approval**: Signature, `veriq_crawler_rw` + `veriq_api_admin` grants, lease expiration & `active_tasks` reconciliation, and table-aliased `RETURNS TABLE` fix recovered from compaction summary.
- **Recovered Attributes**:
  - Argument types: `(integer)` (`RECOVERED`)
  - Return shape: `RETURNS TABLE (...)` using table aliases (`RECOVERED` — exact column names/types `MISSING`)
  - Security: `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime owner, `REVOKE ALL FROM PUBLIC` (`RECOVERED`)
  - Authorized `EXECUTE`: `veriq_crawler_rw`, `veriq_api_admin` (`RECOVERED`)
- **Original SQL Definition**: **`MISSING`** *(Unavailable post-compaction; absent from repository and Git).*

## 5. `public.veriq_claim_metadata_job(text, integer, text, text)`
- **Classification**: **`PARTIAL`** (Signature, `RETURNS TABLE` shape, recovery-before-claim requirement & grant `RECOVERED`; param names, exact `RETURNS` cols & SQL body **`MISSING`**)
- **Original Source & Approval**: Signature, `veriq_crawler_rw` grant, recovery-before-claim locking requirement, and table-aliased `RETURNS TABLE` fix recovered from compaction summary.
- **Recovered Attributes**:
  - Argument types: `(text, integer, text, text)` (`RECOVERED`)
  - Return shape: `RETURNS TABLE (...)` using table aliases (`RECOVERED` — exact column names/types `MISSING`)
  - Concurrency design: Expired-job recovery occurs before claiming new jobs (`RECOVERED` — exact lock/SQL `MISSING`)
  - Security: `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime owner, `RECOVERED` `REVOKE ALL FROM PUBLIC`
  - Authorized `EXECUTE`: `veriq_crawler_rw` (`RECOVERED`)
- **Original SQL Definition**: **`MISSING`** *(Unavailable post-compaction; absent from repository and Git).*

## 6. `public.veriq_heartbeat_metadata_job(uuid, text, uuid, integer)`
- **Classification**: **`PARTIAL`** (Signature, `RETURNS TABLE (job_id UUID, status TEXT, ...)` partial shape, cancel precedence & grant `RECOVERED`; param names, remaining `RETURNS` cols & SQL body **`MISSING`**)
- **Original Source & Approval**: Signature, `veriq_crawler_rw` grant, cancellation precedence, and OUT-parameter aliasing fix (`job_id UUID, status TEXT, ...`) recovered from compaction summary.
- **Recovered Attributes**:
  - Argument types: `(uuid, text, uuid, integer)` (`RECOVERED`)
  - Return shape: `RETURNS TABLE (job_id UUID, status TEXT, ...)` (`PARTIAL` — remaining columns `MISSING`)
  - Security: `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime owner, `REVOKE ALL FROM PUBLIC` (`RECOVERED`)
  - Authorized `EXECUTE`: `veriq_crawler_rw` (`RECOVERED`)
- **Original SQL Definition**: **`MISSING`** *(Unavailable post-compaction; absent from repository and Git).*

## 7. `public.veriq_complete_metadata_job(uuid, text, uuid, jsonb, jsonb, jsonb, jsonb)`
- **Classification**: **`PARTIAL`** (Signature, `RETURNS TABLE` shape, cancel-race/conflict/history design & grant `RECOVERED`; param names, exact `RETURNS` cols & SQL body **`MISSING`**)
- **Original Source & Approval**: Signature, `veriq_crawler_rw` grant, cancellation/completion coordination with conflicts and immutable history recovered from compaction summary.
- **Recovered Attributes**:
  - Argument types: `(uuid, text, uuid, jsonb, jsonb, jsonb, jsonb)` (`RECOVERED`)
  - Return shape: `RETURNS TABLE (...)` using table aliases (`RECOVERED` — exact column names/types `MISSING`)
  - Security: `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime owner, `REVOKE ALL FROM PUBLIC` (`RECOVERED`)
  - Authorized `EXECUTE`: `veriq_crawler_rw` (`RECOVERED`)
- **Original SQL Definition**: **`MISSING`** *(Unavailable post-compaction; absent from repository and Git).*

## 8. `public.veriq_fail_metadata_job(uuid, text, uuid, text, text, boolean, integer, jsonb)`
- **Classification**: **`PARTIAL`** (Signature, `RETURNS TABLE` shape, `active_tasks`/retry/cancel design & grant `RECOVERED`; param names, exact `RETURNS` cols & SQL body **`MISSING`**)
- **Original Source & Approval**: Signature, `veriq_crawler_rw` grant, and `active_tasks`/retry/cancellation coordination recovered from compaction summary.
- **Recovered Attributes**:
  - Argument types: `(uuid, text, uuid, text, text, boolean, integer, jsonb)` (`RECOVERED`)
  - Return shape: `RETURNS TABLE (...)` using table aliases (`RECOVERED` — exact column names/types `MISSING`)
  - Security: `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime owner, `REVOKE ALL FROM PUBLIC` (`RECOVERED`)
  - Authorized `EXECUTE`: `veriq_crawler_rw` (`RECOVERED`)
- **Original SQL Definition**: **`MISSING`** *(Unavailable post-compaction; absent from repository and Git).*

## 9. `public.veriq_resolve_metadata_conflict(uuid, text, text, jsonb, text, text)`
- **Classification**: **`PARTIAL`** (Signature, `RETURNS TABLE` shape, deferred self-FK coordination & grant `RECOVERED`; param names, exact `RETURNS` cols & SQL body **`MISSING`**)
- **Original Source & Approval**: Signature, `veriq_api_admin` grant, and coordination with deferred composite self-FK `fk_mc_superseded_by` recovered from compaction summary.
- **Recovered Attributes**:
  - Argument types: `(uuid, text, text, jsonb, text, text)` (`RECOVERED`)
  - Return shape: `RETURNS TABLE (...)` using table aliases (`RECOVERED` — exact column names/types `MISSING`)
  - Security: `SECURITY DEFINER`, `SET search_path = pg_catalog, public`, non-runtime owner, `REVOKE ALL FROM PUBLIC` (`RECOVERED`)
  - Authorized `EXECUTE`: `veriq_api_admin` (`RECOVERED`)
- **Original SQL Definition**: **`MISSING`** *(Unavailable post-compaction; absent from repository and Git).*
