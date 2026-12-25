-- =============================================================================
-- VERIQ — Neon PostgreSQL 18.7 TEST BRANCH Read-Only Catalog Audit SQL
-- =============================================================================
-- TARGET:   Neon Test Branch (e.g., migration-test / VERIQ RM — NOT Production).
--           VERIFY Project ID, Branch Name/ID, Compute Endpoint, Database Name,
--           and PostgreSQL 18.7 in Neon Console FIRST.
-- PURPOSE:  Pre-migration AND post-migration read-only catalog inspection for
--           the isolated Neon Test Branch, reconciling expected 001..005 state
--           (9 public tables, crawler_workers naming, FTS columns/indexes,
--           veriq_set_updated_at trigger function, roles, ACLs, default ACLs,
--           and schema_migrations ledger).
-- SAFETY:   100% READ-ONLY. Uses BEGIN READ ONLY ... ROLLBACK.
--           ZERO DDL, ZERO DML, ZERO role/grant changes, ZERO data mutation.
--           Resolves prior SQL audit defects SQL-01 through SQL-08.
-- NOTE:     SQL alone CANNOT prove branch identity. Confirm you are targeting
--           the Test Branch in the Neon Console BEFORE executing any query.
-- =============================================================================

-- =============================================================================
-- BLOCK A: Read-Only Pre/Post-Migration Catalog Audit (Safe for RO or owner)
-- =============================================================================
BEGIN READ ONLY;

-- A1. Server version, database/session identity, and Neon branch metadata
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
  current_setting('transaction_read_only') AS tx_read_only_active,
  current_setting('default_transaction_read_only') AS default_tx_read_only,
  current_setting('ssl', true) AS ssl_active,
  now() AT TIME ZONE 'UTC' AS audit_captured_at_utc;

-- A2. Required extensions (expected: pgcrypto, pg_trgm)
SELECT
  expected.ext_name,
  (e.oid IS NOT NULL) AS installed,
  e.extversion AS installed_version,
  n.nspname AS installed_schema
FROM (VALUES ('pgcrypto'), ('pg_trgm')) AS expected(ext_name)
LEFT JOIN pg_catalog.pg_extension e ON e.extname = expected.ext_name
LEFT JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
ORDER BY expected.ext_name;

-- A3. Expected 9 VERIQ public tables vs actual public tables (reconciles 9 vs 13)
WITH actual_tables AS (
  SELECT
    c.oid,
    c.relname,
    c.relkind,
    pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
    c.reltuples::bigint AS est_row_count
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public'
    AND c.relkind IN ('r', 'p')
),
expected_tables(relname, introduced_in) AS (
  VALUES
    ('crawl_domains', '001'),
    ('crawl_urls', '001'),
    ('documents', '001'),
    ('crawl_runs', '001'),
    ('schema_migrations', '001'),
    ('crawl_jobs', '002'),
    ('revoked_tokens', '002'),
    ('audit_logs', '002'),
    ('crawler_workers', '004')
)
SELECT
  COALESCE(e.relname, a.relname) AS table_name,
  e.introduced_in,
  (e.relname IS NOT NULL) AS expected_in_001_005,
  (a.oid IS NOT NULL) AS exists_in_test_branch,
  a.owner_role,
  a.est_row_count,
  CASE
    WHEN e.relname IS NOT NULL AND a.oid IS NOT NULL THEN 'PRESENT_EXPECTED'
    WHEN e.relname IS NOT NULL AND a.oid IS NULL THEN 'MISSING_EXPECTED'
    WHEN a.relname = 'crawl_workers' THEN 'UNEXPECTED_LEGACY_NAME_CONFLICT'
    ELSE 'EXTRA_UNACCOUNTED_TABLE'
  END AS reconciliation_status
FROM expected_tables e
FULL OUTER JOIN actual_tables a ON a.relname = e.relname
ORDER BY expected_in_001_005 DESC, table_name;

-- A4. Additive columns check for migrations 003, 004, and 005
WITH expected_cols(table_name, column_name, introduced_in) AS (
  VALUES
    ('documents', 'search_vector_en', '001/003'),
    ('documents', 'search_vector_simple', '001/003'),
    ('crawl_urls', 'job_id', '004'),
    ('crawl_urls', 'priority', '004'),
    ('crawl_urls', 'attempt_count', '004'),
    ('crawl_urls', 'next_attempt_at', '004'),
    ('crawl_urls', 'lease_owner', '004'),
    ('crawl_urls', 'lease_expires_at', '004'),
    ('crawl_urls', 'last_error', '004'),
    ('crawl_urls', 'depth', '004'),
    ('crawl_urls', 'discovered_from_url', '004'),
    ('documents', 'fetched_url', '005'),
    ('documents', 'authors_json', '005'),
    ('documents', 'metadata_json', '005')
)
SELECT
  ec.table_name,
  ec.column_name,
  ec.introduced_in,
  (a.attnum IS NOT NULL) AS column_exists,
  pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
  a.attnotnull AS is_not_null,
  a.attgenerated AS generated_kind
FROM expected_cols ec
LEFT JOIN pg_catalog.pg_namespace n ON n.nspname = 'public'
LEFT JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = ec.table_name
LEFT JOIN pg_catalog.pg_attribute a
  ON a.attrelid = c.oid AND a.attname = ec.column_name AND a.attnum > 0 AND NOT a.attisdropped
ORDER BY ec.introduced_in, ec.table_name, ec.column_name;

-- A5. Key index verification via pg_get_indexdef() (PG 18.7 safe — fixes SQL-04)
WITH expected_indexes(index_name, introduced_in) AS (
  VALUES
    ('idx_documents_search_en', '001/003'),
    ('idx_documents_search_simple', '001/003'),
    ('idx_crawl_jobs_single_active', '003'),
    ('idx_crawl_jobs_unique_active_urls_hash', '003'),
    ('idx_crawl_urls_frontier_eligible', '004'),
    ('idx_crawl_urls_lease_expiry', '004'),
    ('idx_crawl_urls_job_status', '004'),
    ('idx_crawler_workers_heartbeat', '004')
)
SELECT
  ei.index_name,
  ei.introduced_in,
  (i.oid IS NOT NULL) AS exists_in_public,
  idx.indisvalid AS is_valid,
  idx.indisready AS is_ready,
  idx.indisunique AS is_unique,
  pg_catalog.pg_get_indexdef(idx.indexrelid) AS index_definition
FROM expected_indexes ei
LEFT JOIN pg_catalog.pg_namespace n ON n.nspname = 'public'
LEFT JOIN pg_catalog.pg_class i ON i.relnamespace = n.oid AND i.relname = ei.index_name
LEFT JOIN pg_catalog.pg_index idx ON idx.indexrelid = i.oid
ORDER BY ei.introduced_in, ei.index_name;

-- A6. Expected 004/005 constraints & PG 18 conenforced/convalidated status
WITH expected_constraints(table_name, constraint_name, introduced_in) AS (
  VALUES
    ('crawl_urls', 'chk_crawl_urls_status', '004'),
    ('documents', 'chk_documents_fetched_url_valid', '005'),
    ('documents', 'chk_documents_authors_json_array', '005'),
    ('documents', 'chk_documents_metadata_json_object', '005')
)
SELECT
  ec.table_name,
  ec.constraint_name,
  ec.introduced_in,
  (con.oid IS NOT NULL) AS exists_in_public,
  con.convalidated AS is_validated,
  con.conenforced AS is_enforced,
  pg_catalog.pg_get_constraintdef(con.oid, true) AS constraint_definition
FROM expected_constraints ec
LEFT JOIN pg_catalog.pg_namespace n ON n.nspname = 'public'
LEFT JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = ec.table_name
LEFT JOIN pg_catalog.pg_constraint con
  ON con.conrelid = c.oid AND con.conname = ec.constraint_name
ORDER BY ec.introduced_in, ec.table_name, ec.constraint_name;

-- A7. OID-safe crawl_workers vs crawler_workers check (fixes SQL-05)
WITH target_tables AS (
  SELECT c.oid, c.relname, c.relkind, pg_catalog.pg_get_userbyid(c.relowner) AS owner_role
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public'
    AND c.relname IN ('crawl_workers', 'crawler_workers')
)
SELECT
  candidate.relname AS checked_name,
  (t.oid IS NOT NULL) AS exists_in_public,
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

-- A8. Trigger function veriq_set_updated_at() security check (no pg_get_functiondef!)
SELECT
  n.nspname AS schema_name,
  p.proname AS function_name,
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
WHERE n.nspname = 'public'
  AND NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_depend dep
    WHERE dep.classid = 'pg_catalog.pg_proc'::regclass
      AND dep.objid = p.oid
      AND dep.deptype = 'e'
  )
ORDER BY p.proname;

-- A9. All non-pg_* roles & memberships (fixes SQL-08; excludes pg_authid)
SELECT
  r.rolname AS role_name,
  r.rolsuper AS is_superuser,
  r.rolinherit AS inherits_privileges,
  r.rolcreaterole AS can_create_role,
  r.rolcreatedb AS can_create_db,
  r.rolcanlogin AS can_login,
  r.rolbypassrls AS bypasses_rls,
  r.rolconfig AS role_config_overrides
FROM pg_catalog.pg_roles r
WHERE r.rolname NOT LIKE 'pg_%'
ORDER BY r.rolname;

-- A9B. Full non-system role membership graph (pg_auth_members — excludes pg_authid)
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

-- A10. Table/sequence ACLs via aclexplode (fixes SQL-02 & SQL-06)
SELECT
  c.relname AS object_name,
  c.relkind AS object_kind,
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

-- A10B. Function EXECUTE ACLs in public schema (non-extension)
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

-- A11. Default privileges (pg_default_acl)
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
  acl.privilege_type
FROM pg_catalog.pg_default_acl d
LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace
LEFT JOIN LATERAL pg_catalog.aclexplode(
  CASE
    WHEN d.defaclacl IS NULL OR pg_catalog.cardinality(d.defaclacl) = 0 THEN NULL
    ELSE d.defaclacl
  END
) AS acl ON true
ORDER BY owner_role, schema_name, d.defaclobjtype, grantee_role, acl.privilege_type;

-- A12. Migration ledger existence & column shape ONLY (fixes SQL-03)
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
-- BLOCK B: Separate Read-Only Migration Ledger Row Check (Conditional)
-- =============================================================================
-- Run ONLY AFTER Query A12 confirms public.schema_migrations EXISTS AND your
-- current role holds SELECT on it (owner or veriq_backup_ro — NOT runtime roles).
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
