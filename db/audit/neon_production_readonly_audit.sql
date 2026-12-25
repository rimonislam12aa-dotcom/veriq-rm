-- =============================================================================
-- VERIQ — Neon PostgreSQL 18.7 PRODUCTION Read-Only Catalog Audit SQL
-- =============================================================================
-- TARGET:   Neon Production Branch (VERIFY Project ID, Branch Name/ID, Compute
--           Endpoint, Database Name, and PostgreSQL 18.7 in Neon Console FIRST).
-- PURPOSE:  Read-only baseline inspection of schema ownership, tables, columns,
--           indexes, constraints, triggers, functions, roles, ACLs, default ACLs,
--           crawl_workers vs crawler_workers reconciliation, and schema_migrations
--           ledger status.
-- SAFETY:   100% READ-ONLY. Uses BEGIN READ ONLY ... ROLLBACK.
--           ZERO DDL, ZERO DML, ZERO role/grant changes, ZERO data mutation.
--           Resolves prior SQL audit defects SQL-01 through SQL-08:
--             - SQL-01: No inet_server_addr() exposure.
--             - SQL-02: Uses pg_catalog exclusively (no information_schema bias).
--             - SQL-03: Isolates schema_migrations row SELECT in Block B to avoid
--                       25P02 aborted-transaction errors if missing or restricted.
--             - SQL-04: Uses pg_get_indexdef(), attgenerated, convalidated, and
--                       PG 18 conenforced (no unnest(indkey, indoption) mismatch).
--             - SQL-05: Compares pg_class OIDs / pg_namespace joins directly
--                       (no ::regclass::text search_path stripping bug).
--             - SQL-06: Explicitly labels empty ACL '{}' vs NULL default ACL and
--                       inspects pg_default_acl.
--             - SQL-07: Never calls pg_get_functiondef() on C/internal functions.
--             - SQL-08: Inspects all non-pg_* roles and full pg_auth_members
--                       graph without querying pg_authid or credential hashes.
-- NOTE:     SQL alone CANNOT prove whether you are connected to Neon Production
--           vs a Test Branch. Confirm the branch in the Neon Console FIRST.
--           Do NOT share connection strings, passwords, or tokens in outputs.
-- =============================================================================

-- =============================================================================
-- BLOCK A: Read-Only Catalog Inspection (Safe for ANY read-only or owner role)
-- =============================================================================
BEGIN READ ONLY;

-- A1. Server version, database/session identity, and Neon metadata (if exposed)
SELECT
  current_setting('server_version') AS server_version,
  current_setting('server_version_num') AS server_version_num,
  current_database() AS database_name,
  current_schema() AS default_schema,
  current_setting('search_path') AS search_path,
  current_user AS session_current_user,
  session_user AS session_login_user,
  current_setting('neon.project_id', true) AS neon_project_id,
  current_setting('neon.branch_id', true) AS neon_branch_id,
  now() AT TIME ZONE 'UTC' AS audit_captured_at_utc;

-- A2. Active transaction & role read-only enforcement check
SELECT
  current_setting('transaction_read_only') AS tx_read_only_active,
  current_setting('default_transaction_read_only') AS default_tx_read_only,
  current_setting('ssl', true) AS ssl_active,
  current_setting('max_connections') AS max_connections;

-- A3. Installed extensions (expect pgcrypto, pg_trgm in addition to plpgsql)
SELECT
  e.extname AS extension_name,
  e.extversion AS extension_version,
  n.nspname AS extension_schema,
  pg_catalog.pg_get_userbyid(e.extowner) AS extension_owner
FROM pg_catalog.pg_extension e
JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
ORDER BY e.extname;

-- A4. Schema inventory & ownership
SELECT
  n.nspname AS schema_name,
  pg_catalog.pg_get_userbyid(n.nspowner) AS schema_owner,
  CASE
    WHEN n.nspacl IS NULL THEN 'DEFAULT_ACL_IMPLICIT'
    WHEN pg_catalog.cardinality(n.nspacl) = 0 THEN 'EMPTY_ACL_OWNER_ONLY'
    ELSE pg_catalog.array_to_string(n.nspacl, ', ')
  END AS raw_schema_acl
FROM pg_catalog.pg_namespace n
WHERE n.nspname NOT LIKE 'pg_%'
  AND n.nspname <> 'information_schema'
ORDER BY n.nspname;

-- A5. Complete relation inventory in non-system schemas (expected public tables: 9)
SELECT
  n.nspname AS schema_name,
  c.relname AS relation_name,
  c.relkind AS relation_kind,
  pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
  c.relrowsecurity AS rls_enabled,
  c.relforcerowsecurity AS rls_forced,
  c.reltuples::bigint AS est_row_count,
  c.relhasindex AS has_indexes,
  c.relchecks AS check_constraint_count,
  CASE
    WHEN n.nspname <> 'public' THEN 'NON_PUBLIC_SCHEMA_OBJECT'
    WHEN c.relkind NOT IN ('r', 'p') THEN 'NON_TABLE_OBJECT'
    WHEN c.relname IN (
      'crawl_domains', 'crawl_urls', 'documents', 'crawl_runs',
      'schema_migrations', 'crawl_jobs', 'revoked_tokens',
      'audit_logs', 'crawler_workers'
    ) THEN 'EXPECTED_001_005'
    WHEN c.relname = 'crawl_workers' THEN 'UNEXPECTED_LEGACY_NAME_CONFLICT'
    ELSE 'EXTRA_UNACCOUNTED_IN_001_005'
  END AS veriq_reconciliation_tag
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname NOT LIKE 'pg_%'
  AND n.nspname <> 'information_schema'
  AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
ORDER BY n.nspname, c.relkind, c.relname;

-- A6. Summary count of public base/partitioned tables (expected: 9 for 001..005)
SELECT
  count(*) FILTER (WHERE c.relkind IN ('r', 'p')) AS public_table_count,
  count(*) FILTER (WHERE c.relkind = 'v') AS public_view_count,
  count(*) FILTER (WHERE c.relkind = 'm') AS public_matview_count,
  count(*) FILTER (WHERE c.relkind = 'S') AS public_sequence_count,
  9 AS expected_001_005_table_count
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public';

-- A7. Exact column catalog via pg_catalog.pg_attribute (no information_schema bias)
SELECT
  n.nspname AS schema_name,
  c.relname AS table_name,
  a.attnum AS ordinal_position,
  a.attname AS column_name,
  pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
  a.attnotnull AS is_not_null,
  a.attidentity AS identity_kind,
  a.attgenerated AS generated_kind,
  pg_catalog.pg_get_expr(ad.adbin, ad.adrelid) AS default_or_generated_expr
FROM pg_catalog.pg_attribute a
JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_catalog.pg_attrdef ad
  ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
WHERE n.nspname = 'public'
  AND c.relkind IN ('r', 'p')
  AND a.attnum > 0
  AND NOT a.attisdropped
ORDER BY c.relname, a.attnum;

-- A8. Index catalog via pg_get_indexdef() (PG 18.7 safe — no unnest mismatch)
SELECT
  n.nspname AS schema_name,
  t.relname AS table_name,
  i.relname AS index_name,
  idx.indisprimary AS is_primary,
  idx.indisunique AS is_unique,
  idx.indisvalid AS is_valid,
  idx.indisready AS is_ready,
  idx.indislive AS is_live,
  idx.indnkeyatts AS key_column_count,
  idx.indnatts AS total_column_count_incl_include,
  (idx.indnatts > idx.indnkeyatts) AS has_include_columns,
  (idx.indpred IS NOT NULL) AS is_partial,
  pg_catalog.pg_get_indexdef(idx.indexrelid) AS index_definition
FROM pg_catalog.pg_index idx
JOIN pg_catalog.pg_class t ON t.oid = idx.indrelid
JOIN pg_catalog.pg_class i ON i.oid = idx.indexrelid
JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
WHERE n.nspname = 'public'
ORDER BY t.relname, i.relname;

-- A9. Constraint catalog (including convalidated & PG 18 conenforced)
SELECT
  n.nspname AS schema_name,
  c.relname AS table_name,
  con.conname AS constraint_name,
  con.contype AS constraint_type,
  con.convalidated AS is_validated,
  con.conenforced AS is_enforced,
  pg_catalog.pg_get_constraintdef(con.oid, true) AS constraint_definition
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
ORDER BY c.relname, con.contype, con.conname;

-- A10. OID-safe crawl_workers vs crawler_workers reconciliation (fixes SQL-05)
WITH target_tables AS (
  SELECT c.oid, n.nspname, c.relname, c.relkind,
         pg_catalog.pg_get_userbyid(c.relowner) AS owner_role
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public'
    AND c.relname IN ('crawl_workers', 'crawler_workers')
)
SELECT
  candidate.relname AS checked_name,
  (t.oid IS NOT NULL) AS exists_in_public,
  t.relkind,
  t.owner_role,
  (
    SELECT count(*)
    FROM pg_catalog.pg_constraint con
    WHERE t.oid IS NOT NULL
      AND (con.conrelid = t.oid OR con.confrelid = t.oid)
      AND con.contype = 'f'
  ) AS fk_constraint_count
FROM (VALUES ('crawler_workers'), ('crawl_workers')) AS candidate(relname)
LEFT JOIN target_tables t ON t.relname = candidate.relname
ORDER BY candidate.relname;

-- A11. Foreign keys referencing or defined on crawl_workers / crawler_workers / crawl_urls
SELECT
  con.conname AS constraint_name,
  src_ns.nspname || '.' || src.relname AS referencing_table,
  dst_ns.nspname || '.' || dst.relname AS referenced_table,
  con.convalidated AS is_validated,
  pg_catalog.pg_get_constraintdef(con.oid, true) AS constraint_definition
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class src ON src.oid = con.conrelid
JOIN pg_catalog.pg_namespace src_ns ON src_ns.oid = src.relnamespace
JOIN pg_catalog.pg_class dst ON dst.oid = con.confrelid
JOIN pg_catalog.pg_namespace dst_ns ON dst_ns.oid = dst.relnamespace
WHERE con.contype = 'f'
  AND (
    (src_ns.nspname = 'public' AND src.relname IN ('crawl_workers', 'crawler_workers', 'crawl_urls'))
    OR (dst_ns.nspname = 'public' AND dst.relname IN ('crawl_workers', 'crawler_workers', 'crawl_urls'))
  )
ORDER BY referencing_table, con.conname;

-- A12. Non-internal triggers in public schema
SELECT
  n.nspname AS schema_name,
  c.relname AS table_name,
  tg.tgname AS trigger_name,
  tg.tgenabled AS trigger_enabled_state,
  pg_catalog.pg_get_triggerdef(tg.oid, true) AS trigger_definition
FROM pg_catalog.pg_trigger tg
JOIN pg_catalog.pg_class c ON c.oid = tg.tgrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND NOT tg.tgisinternal
ORDER BY c.relname, tg.tgname;

-- A13. Non-extension functions & SECURITY DEFINER inventory (no pg_get_functiondef!)
SELECT
  n.nspname AS schema_name,
  p.proname AS function_name,
  pg_catalog.pg_get_function_identity_arguments(p.oid) AS identity_args,
  l.lanname AS language_name,
  pg_catalog.pg_get_userbyid(p.proowner) AS owner_role,
  p.prosecdef AS is_security_definer,
  p.proconfig AS function_config_settings,
  CASE
    WHEN p.proacl IS NULL THEN 'DEFAULT_ACL_IMPLICIT'
    WHEN pg_catalog.cardinality(p.proacl) = 0 THEN 'EMPTY_ACL_OWNER_ONLY'
    ELSE pg_catalog.array_to_string(p.proacl, ', ')
  END AS raw_function_acl
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
JOIN pg_catalog.pg_language l ON l.oid = p.prolang
WHERE n.nspname NOT LIKE 'pg_%'
  AND n.nspname <> 'information_schema'
  AND NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_depend dep
    WHERE dep.classid = 'pg_catalog.pg_proc'::regclass
      AND dep.objid = p.oid
      AND dep.deptype = 'e'
  )
ORDER BY n.nspname, p.proname, identity_args;

-- A14. All non-pg_* roles and attributes (excludes pg_authid / credential hashes)
SELECT
  r.rolname AS role_name,
  r.rolsuper AS is_superuser,
  r.rolinherit AS inherits_privileges,
  r.rolcreaterole AS can_create_role,
  r.rolcreatedb AS can_create_db,
  r.rolcanlogin AS can_login,
  r.rolreplication AS is_replication,
  r.rolbypassrls AS bypasses_rls,
  r.rolconnlimit AS connection_limit,
  r.rolconfig AS role_config_overrides
FROM pg_catalog.pg_roles r
WHERE r.rolname NOT LIKE 'pg_%'
ORDER BY r.rolname;

-- A15. Full non-system role membership graph (pg_auth_members)
SELECT
  role_parent.rolname AS granted_role,
  role_member.rolname AS member_role,
  role_grantor.rolname AS grantor_role,
  m.admin_option,
  m.inherit_option,
  m.set_option
FROM pg_catalog.pg_auth_members m
JOIN pg_catalog.pg_roles role_parent ON role_parent.oid = m.roleid
JOIN pg_catalog.pg_roles role_member ON role_member.oid = m.member
JOIN pg_catalog.pg_roles role_grantor ON role_grantor.oid = m.grantor
WHERE role_parent.rolname NOT LIKE 'pg_%'
   OR role_member.rolname NOT LIKE 'pg_%'
ORDER BY role_parent.rolname, role_member.rolname;

-- A16. Object-level ACLs on public tables/views/sequences via aclexplode (fixes SQL-02 & SQL-06)
SELECT
  n.nspname AS schema_name,
  c.relname AS object_name,
  c.relkind AS object_kind,
  pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
  CASE
    WHEN c.relacl IS NULL THEN 'DEFAULT_ACL_IMPLICIT'
    WHEN pg_catalog.cardinality(c.relacl) = 0 THEN 'EMPTY_ACL_OWNER_ONLY'
    WHEN acl.grantee = 0 THEN 'PUBLIC'
    ELSE pg_catalog.pg_get_userbyid(acl.grantee)
  END AS grantee_role,
  acl.privilege_type,
  acl.is_grantable
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN LATERAL pg_catalog.aclexplode(
  CASE
    WHEN c.relacl IS NULL OR pg_catalog.cardinality(c.relacl) = 0 THEN NULL
    ELSE c.relacl
  END
) AS acl ON true
WHERE n.nspname = 'public'
  AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
ORDER BY c.relname, grantee_role, acl.privilege_type;

-- A17. Function EXECUTE ACLs in public schema (non-extension)
SELECT
  n.nspname AS schema_name,
  p.proname AS function_name,
  pg_catalog.pg_get_function_identity_arguments(p.oid) AS identity_args,
  CASE
    WHEN p.proacl IS NULL THEN 'DEFAULT_ACL_IMPLICIT'
    WHEN pg_catalog.cardinality(p.proacl) = 0 THEN 'EMPTY_ACL_OWNER_ONLY'
    WHEN acl.grantee = 0 THEN 'PUBLIC'
    ELSE pg_catalog.pg_get_userbyid(acl.grantee)
  END AS grantee_role,
  acl.privilege_type,
  acl.is_grantable
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
LEFT JOIN LATERAL pg_catalog.aclexplode(
  CASE
    WHEN p.proacl IS NULL OR pg_catalog.cardinality(p.proacl) = 0 THEN NULL
    ELSE p.proacl
  END
) AS acl ON true
WHERE n.nspname = 'public'
  AND NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_depend dep
    WHERE dep.classid = 'pg_catalog.pg_proc'::regclass
      AND dep.objid = p.oid
      AND dep.deptype = 'e'
  )
ORDER BY p.proname, identity_args, grantee_role, acl.privilege_type;

-- A18. Default privileges (pg_default_acl — fixes SQL-06)
SELECT
  pg_catalog.pg_get_userbyid(d.defaclrole) AS owner_role,
  COALESCE(n.nspname, '<ALL_SCHEMAS>') AS schema_name,
  d.defaclobjtype AS object_type,
  CASE
    WHEN d.defaclacl IS NULL THEN 'DEFAULT_ACL_IMPLICIT'
    WHEN pg_catalog.cardinality(d.defaclacl) = 0 THEN 'EMPTY_ACL_OWNER_ONLY'
    WHEN acl.grantee = 0 THEN 'PUBLIC'
    ELSE pg_catalog.pg_get_userbyid(acl.grantee)
  END AS grantee_role,
  acl.privilege_type,
  acl.is_grantable
FROM pg_catalog.pg_default_acl d
LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace
LEFT JOIN LATERAL pg_catalog.aclexplode(
  CASE
    WHEN d.defaclacl IS NULL OR pg_catalog.cardinality(d.defaclacl) = 0 THEN NULL
    ELSE d.defaclacl
  END
) AS acl ON true
ORDER BY owner_role, schema_name, d.defaclobjtype, grantee_role, acl.privilege_type;

-- A19. Migration ledger existence & column shape ONLY (never reads rows — fixes SQL-03)
SELECT
  ledger_check.schema_migrations_exists,
  a.attnum AS ordinal_position,
  a.attname AS column_name,
  pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
  a.attnotnull AS is_not_null
FROM (
  SELECT (pg_catalog.to_regclass('public.schema_migrations') IS NOT NULL) AS schema_migrations_exists
) AS ledger_check
LEFT JOIN pg_catalog.pg_namespace n
  ON n.nspname = 'public'
 AND ledger_check.schema_migrations_exists
LEFT JOIN pg_catalog.pg_class c
  ON c.relnamespace = n.oid
 AND c.relname = 'schema_migrations'
LEFT JOIN pg_catalog.pg_attribute a
  ON a.attrelid = c.oid
 AND a.attnum > 0
 AND NOT a.attisdropped
ORDER BY a.attnum;

ROLLBACK;

-- =============================================================================
-- BLOCK B: Separate Read-Only Migration Ledger Row Audit (Conditional)
-- =============================================================================
-- IMPORTANT:
--   Run Block B ONLY AFTER Block A (Query A19) confirms:
--     1. public.schema_migrations EXISTS, AND
--     2. Your session role holds SELECT on public.schema_migrations
--        (e.g., database owner or veriq_backup_ro — NOT veriq_api_ro,
--         veriq_crawler_rw, or veriq_api_admin, which intentionally lack SELECT).
--   If Query A19 shows different column names than (version, filename,
--   description, applied_at, applied_by), adjust the SELECT column list first.
-- =============================================================================
/*
BEGIN READ ONLY;

SELECT
  version,
  filename,
  description,
  applied_at,
  applied_by
FROM public.schema_migrations
ORDER BY version ASC;

ROLLBACK;
*/
