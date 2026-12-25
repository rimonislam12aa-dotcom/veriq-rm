-- =============================================================================
-- VERIQ — Read-Only History Role (veriq_api_history) Audit SQL
-- =============================================================================
-- TARGET:   Neon migration-test branch (confirm Project ID & Branch ID first).
-- SAFETY:   100% READ-ONLY (BEGIN READ ONLY; ... ROLLBACK;).
--           ZERO DDL, ZERO DML, ZERO role/privilege mutations.
-- PURPOSE:  Audits database/branch identity, veriq_api_history existence & flags,
--           runtime current_user, history/job/outbox grants, negative TRUNCATE /
--           CREATE checks, and zero privileges across all 9 unrelated tables.
-- =============================================================================

BEGIN READ ONLY;

-- 1. Current database, schema, caller role, and Neon project/branch identity
SELECT
  current_database() AS database_name,
  current_schema() AS default_schema,
  current_user AS active_current_user,
  session_user AS active_session_user,
  current_setting('neon.project_id', true) AS neon_project_id,
  current_setting('neon.branch_id', true) AS neon_branch_id,
  current_setting('ssl', true) AS ssl_active;

-- 2. Role existence check
SELECT EXISTS (
  SELECT 1
  FROM pg_catalog.pg_roles
  WHERE rolname = 'veriq_api_history'
) AS veriq_api_history_exists;

-- 3. Login & security attributes, role memberships, owned objects, session defaults
SELECT
  r.rolname,
  r.rolcanlogin,
  r.rolinherit,
  r.rolsuper,
  r.rolcreatedb,
  r.rolcreaterole,
  r.rolreplication,
  r.rolbypassrls,
  r.rolconfig,
  (SELECT COUNT(*) FROM pg_catalog.pg_auth_members am WHERE am.member = r.oid) AS role_memberships,
  (
    (SELECT COUNT(*) FROM pg_catalog.pg_database WHERE datdba = r.oid) +
    (SELECT COUNT(*) FROM pg_catalog.pg_namespace WHERE nspowner = r.oid) +
    (
      SELECT COUNT(*)
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE c.relowner = r.oid AND n.nspname = 'public'
    ) +
    (
      SELECT COUNT(*)
      FROM pg_catalog.pg_proc p
      JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
      WHERE p.proowner = r.oid AND n.nspname = 'public'
    ) +
    (
      SELECT COUNT(*)
      FROM pg_catalog.pg_type t
      JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
      WHERE t.typowner = r.oid AND n.nspname = 'public'
    )
  ) AS owned_objects
FROM pg_catalog.pg_roles r
WHERE r.rolname = 'veriq_api_history';

-- 4. Database & public schema CREATE denial checks (conditional on role existence)
SELECT
  EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_history') AS role_exists,
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_history')
      THEN has_database_privilege('veriq_api_history', current_database(), 'CONNECT')
    ELSE NULL
  END AS can_connect_db,
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_history')
      THEN has_database_privilege('veriq_api_history', current_database(), 'CREATE')
    ELSE NULL
  END AS can_create_db,
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_history')
      THEN has_schema_privilege('veriq_api_history', 'public', 'USAGE')
    ELSE NULL
  END AS can_use_public,
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_history')
      THEN has_schema_privilege('veriq_api_history', 'public', 'CREATE')
    ELSE NULL
  END AS can_create_public;

-- 5. Table privilege matrix (history + conditional 007/008 tables vs 9 unrelated tables)
SELECT
  t.tbl,
  to_regclass(t.tbl) IS NOT NULL AS exists_in_db,
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_history')
         AND to_regclass(t.tbl) IS NOT NULL
      THEN has_table_privilege('veriq_api_history', t.tbl, 'SELECT')
    ELSE NULL
  END AS can_select,
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_history')
         AND to_regclass(t.tbl) IS NOT NULL
      THEN has_table_privilege('veriq_api_history', t.tbl, 'INSERT')
    ELSE NULL
  END AS can_insert,
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_history')
         AND to_regclass(t.tbl) IS NOT NULL
      THEN has_table_privilege('veriq_api_history', t.tbl, 'UPDATE')
    ELSE NULL
  END AS can_update,
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_history')
         AND to_regclass(t.tbl) IS NOT NULL
      THEN has_table_privilege('veriq_api_history', t.tbl, 'DELETE')
    ELSE NULL
  END AS can_delete,
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_history')
         AND to_regclass(t.tbl) IS NOT NULL
      THEN has_table_privilege('veriq_api_history', t.tbl, 'TRUNCATE')
    ELSE NULL
  END AS can_truncate
FROM unnest(ARRAY[
  'public.client_sessions',
  'public.investigation_history',
  'public.background_jobs',
  'public.domain_events',
  'public.crawl_domains',
  'public.crawl_urls',
  'public.documents',
  'public.crawl_runs',
  'public.crawl_jobs',
  'public.revoked_tokens',
  'public.audit_logs',
  'public.crawler_workers',
  'public.schema_migrations'
]) AS t(tbl);

-- 6. Applied schema migrations ledger audit (safe if table does not yet exist)
DO $$
DECLARE
  v_rec RECORD;
BEGIN
  IF to_regclass('public.schema_migrations') IS NOT NULL THEN
    RAISE NOTICE '=== Applied Schema Migrations (public.schema_migrations) ===';
    FOR v_rec IN EXECUTE 'SELECT version, filename, applied_at, applied_by FROM public.schema_migrations ORDER BY version ASC' LOOP
      RAISE NOTICE 'Migration %: % (applied: %, by: %)', v_rec.version, v_rec.filename, v_rec.applied_at, v_rec.applied_by;
    END LOOP;
  ELSE
    RAISE NOTICE 'public.schema_migrations table does NOT exist in this database.';
  END IF;
END
$$;

ROLLBACK;
