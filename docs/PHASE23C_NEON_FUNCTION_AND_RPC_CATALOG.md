# VERIQ — Phase 2.3C Neon Function & RPC Catalog

**Audit Mode**: Strictly READ-ONLY
**Classification Standard**: `VERIFIED` | `MISSING` | `INFERRED` | `CONFLICTED` | `BLOCKED`

---

## 1. Live Function & RPC Catalog Status (`BLOCKED`)

- **Neon `migration-test` `pg_proc` catalog audit**: **`BLOCKED`** — No `psql` client or Neon connection credentials exist in this environment.
- **Repository Baseline (`VERIFIED`)**: Only `public.veriq_set_updated_at()` (`SECURITY INVOKER`, `SET search_path = pg_catalog, public`, `RETURNS TRIGGER`) exists in `db/migrations/001–005`. `scripts/verify-pg16.sh` asserts `SEC_DEF_COUNT = 0` in `public`.

---

## 2. Historical RPC Target Checklist (`9` Recovered Signatures vs. Live Neon State)

| # | Target RPC Signature (`RECOVERED` Identity Args) | Expected `SECURITY DEFINER` & `search_path` (`RECOVERED`) | Expected Authorized Role(s) (`RECOVERED`) | Live Neon Status | Original SQL Body |
|---|---|---|---|---|---|
| 1 | `public.veriq_register_metadata_worker(text, integer, text, integer, jsonb)` | `true`, `pg_catalog, public` | `veriq_crawler_rw` | **`BLOCKED`** | **`MISSING`** |
| 2 | `public.veriq_enqueue_metadata_job(uuid, text, smallint, integer, text, jsonb)` | `true`, `pg_catalog, public` | `veriq_api_admin` | **`BLOCKED`** | **`MISSING`** |
| 3 | `public.veriq_request_cancel_metadata_job(uuid, text)` | `true`, `pg_catalog, public` | `veriq_api_admin` | **`BLOCKED`** | **`MISSING`** |
| 4 | `public.veriq_recover_expired_metadata_jobs(integer)` | `true`, `pg_catalog, public` | `veriq_crawler_rw`, `veriq_api_admin` | **`BLOCKED`** | **`MISSING`** |
| 5 | `public.veriq_claim_metadata_job(text, integer, text, text)` | `true`, `pg_catalog, public` | `veriq_crawler_rw` | **`BLOCKED`** | **`MISSING`** |
| 6 | `public.veriq_heartbeat_metadata_job(uuid, text, uuid, integer)` | `true`, `pg_catalog, public` | `veriq_crawler_rw` | **`BLOCKED`** | **`MISSING`** |
| 7 | `public.veriq_complete_metadata_job(uuid, text, uuid, jsonb, jsonb, jsonb, jsonb)` | `true`, `pg_catalog, public` | `veriq_crawler_rw` | **`BLOCKED`** | **`MISSING`** |
| 8 | `public.veriq_fail_metadata_job(uuid, text, uuid, text, text, boolean, integer, jsonb)` | `true`, `pg_catalog, public` | `veriq_crawler_rw` | **`BLOCKED`** | **`MISSING`** |
| 9 | `public.veriq_resolve_metadata_conflict(uuid, text, text, jsonb, text, text)` | `true`, `pg_catalog, public` | `veriq_api_admin` | **`BLOCKED`** | **`MISSING`** |

---

## 3. Read-Only Function & RPC Catalog SQL (Section 7)

*(Excludes extension-owned functions via `pg_depend` `deptype = 'e'` so application/custom functions in `public` and other non-system schemas stand out clearly.)*

```sql
BEGIN READ ONLY;

SELECT
  n.nspname AS schema_name,
  p.proname AS function_name,
  pg_catalog.pg_get_function_identity_arguments(p.oid) AS identity_args,
  pg_catalog.pg_get_function_arguments(p.oid) AS full_args_with_names_and_defaults,
  pg_catalog.pg_get_function_result(p.oid) AS return_type,
  p.prosecdef AS is_security_definer,
  pg_catalog.pg_get_userbyid(p.proowner) AS owner_role,
  p.proconfig,
  (
    p.proacl IS NULL
    OR EXISTS (
      SELECT 1 FROM pg_catalog.aclexplode(p.proacl) a WHERE a.grantee = 0
    )
  ) AS public_has_execute,
  ARRAY(
    SELECT
      CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END
      || ':' || a.privilege_type
      || CASE WHEN a.is_grantable THEN ' (GRANTABLE)' ELSE '' END
    FROM pg_catalog.aclexplode(
      coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))
    ) a
    ORDER BY 1
  ) AS execute_acls,
  CASE WHEN p.prokind IN ('f', 'p') THEN pg_catalog.pg_get_functiondef(p.oid) ELSE NULL END AS function_def
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
LEFT JOIN pg_catalog.pg_depend dep
  ON dep.objid = p.oid AND dep.classid = 'pg_catalog.pg_proc'::regclass AND dep.deptype = 'e'
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND dep.objid IS NULL
ORDER BY n.nspname, p.proname, identity_args;

COMMIT;
```
