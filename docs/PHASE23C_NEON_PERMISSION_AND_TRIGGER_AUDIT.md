# VERIQ — Phase 2.3C Neon Permission & Trigger Audit

**Audit Mode**: Strictly READ-ONLY
**Classification Standard**: `VERIFIED` | `MISSING` | `INFERRED` | `CONFLICTED` | `BLOCKED`

---

## 1. Live Trigger & Permission Audit Status (`BLOCKED`)

| Audit Target (Section 8) | Expected Baseline (`VERIFIED` in Repo / `RECOVERED` in 2.3C) | Live Neon `migration-test` Status |
|---|---|---|
| Triggers on `001`–`004` tables (`crawl_domains`, `crawl_urls`, `documents`, `crawl_jobs`, `crawler_workers` `BEFORE UPDATE` via `veriq_set_updated_at()`) | `5` triggers (`VERIFIED` in `001`, `002`, `004`) | **`BLOCKED`** |
| Triggers on `006` tables (`4` `updated_at` + `attempt_transition` + `conflict_mutation` + `history_mutation` `BEFORE UPDATE OR DELETE` + `history_truncate` `BEFORE TRUNCATE`) | `8` triggers (`RECOVERED` design; exact names **`MISSING`**) | **`BLOCKED`** |
| `metadata_change_history` immutability & `BEFORE TRUNCATE` protection | No bypass GUC; `UPDATE`/`DELETE`/`TRUNCATE` rejected (`RECOVERED`) | **`BLOCKED`** |
| `SECURITY INVOKER` trigger functions & `SECURITY DEFINER` RPC ownership | Dedicated non-runtime owner matching `public.documents` (`RECOVERED`) | **`BLOCKED`** |
| `PUBLIC` schema/table/sequence/function restrictions | `REVOKE CREATE ON SCHEMA public FROM PUBLIC`; zero table/seq grants to `PUBLIC`; zero `PUBLIC` `EXECUTE` on `006` RPCs via `aclexplode(proacl)` | **`BLOCKED`** |
| Table, sequence, schema grants & role memberships (`veriq_crawler_rw`, `veriq_api_ro`, `veriq_api_admin`) | Defined in `db/roles/002_provision_roles.sql` & `003_phase2_admin_roles.sql` (`VERIFIED`) | **`BLOCKED`** |

---

## 2. Read-Only Trigger, Permission & Role Audit SQL (Section 8)

```sql
BEGIN READ ONLY;

-- 1. All application triggers (timing, events, enabled status, deferrability, trigger function owner/security)
SELECT
  n.nspname || '.' || c.relname AS table_name,
  tg.tgname AS trigger_name,
  tg.tgenabled AS enabled_mode, -- O=origin, D=disabled, R=replica, A=always
  tg.tgisinternal AS is_internal,
  tg.tgconstraint <> 0 AS is_constraint_trigger,
  tg.tgdeferrable AS is_deferrable,
  tg.tginitdeferred AS is_initially_deferred,
  pn.nspname || '.' || p.proname AS trigger_function,
  pg_catalog.pg_get_userbyid(p.proowner) AS function_owner,
  p.prosecdef AS is_security_definer,
  p.proconfig AS function_proconfig,
  pg_catalog.pg_get_triggerdef(tg.oid, true) AS trigger_definition
FROM pg_catalog.pg_trigger tg
JOIN pg_catalog.pg_class c ON c.oid = tg.tgrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
JOIN pg_catalog.pg_proc p ON p.oid = tg.tgfoid
JOIN pg_catalog.pg_namespace pn ON pn.oid = p.pronamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND NOT tg.tgisinternal
ORDER BY table_name, tg.tgname;

-- 2. Effective Table ACLs using aclexplode() (detects explicit & PUBLIC permissions)
SELECT
  n.nspname || '.' || c.relname AS table_name,
  pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
  CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END AS grantee,
  string_agg(
    a.privilege_type || CASE WHEN a.is_grantable THEN ' (GRANTABLE)' ELSE '' END,
    ', ' ORDER BY a.privilege_type
  ) AS privileges
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN LATERAL pg_catalog.aclexplode(
  coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))
) a ON true
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\_toast%' ESCAPE '\'
  AND c.relkind IN ('r', 'p', 'f', 'v', 'm')
GROUP BY 1, 2, 3
ORDER BY 1, 3;

-- 3. Sequence ACLs
SELECT
  n.nspname || '.' || c.relname AS sequence_name,
  pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
  CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END AS grantee,
  string_agg(a.privilege_type, ', ' ORDER BY a.privilege_type) AS privileges
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN LATERAL pg_catalog.aclexplode(
  coalesce(c.relacl, pg_catalog.acldefault('s', c.relowner))
) a ON true
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND c.relkind = 'S'
GROUP BY 1, 2, 3
ORDER BY 1, 3;

-- 4. Schema Privileges (including PUBLIC CREATE check)
SELECT
  n.nspname AS schema_name,
  pg_catalog.pg_get_userbyid(n.nspowner) AS owner_role,
  CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END AS grantee,
  string_agg(a.privilege_type, ', ' ORDER BY a.privilege_type) AS privileges
FROM pg_catalog.pg_namespace n
LEFT JOIN LATERAL pg_catalog.aclexplode(
  coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner))
) a ON true
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\_%' ESCAPE '\'
GROUP BY 1, 2, 3
ORDER BY 1, 3;

-- 5. Role Memberships (verify runtime roles hold zero privileged/owner memberships)
SELECT
  g.rolname AS granted_role,
  m.rolname AS member_role,
  am.admin_option,
  am.inherit_option,
  am.set_option
FROM pg_catalog.pg_auth_members am
JOIN pg_catalog.pg_roles g ON g.oid = am.roleid
JOIN pg_catalog.pg_roles m ON m.oid = am.member
WHERE g.rolname IN ('neondb_owner', 'neon_superuser', 'veriq_crawler_rw', 'veriq_api_ro', 'veriq_api_admin')
   OR m.rolname IN ('neondb_owner', 'veriq_crawler_rw', 'veriq_api_ro', 'veriq_api_admin')
ORDER BY g.rolname, m.rolname;

COMMIT;
```
