-- =============================================================================
-- VERIQ Additive Distributed API Runtime Role Grants (veriq_api_gateway)
-- =============================================================================
-- STATUS:
--   OPTIONAL / STANDALONE — does NOT modify db/roles/002..006 or provision_all_roles.sql.
--   NOT executed automatically by migrations or CI.
--
-- DESIGN NOTE:
--   This script strictly EXTENDS the existing least-privilege `veriq_api_gateway`
--   role created by `db/roles/006_api_consumer_role_grants.sql`. It does NOT
--   rotate credentials, alter password verifiers, or expand control-plane rights.
--
-- SECURITY GUARANTEES:
--   - Fails closed if `veriq_api_gateway` or migration 013 tables are missing.
--   - Fails closed if `veriq_api_gateway` holds SUPERUSER, CREATEDB, CREATEROLE,
--     REPLICATION, BYPASSRLS, any role membership in pg_auth_members, or owns
--     the database, schema public, or any public object.
--   - Explicitly revokes all access from PUBLIC and unrelated existing roles on:
--       * public.api_rate_limit_buckets
--       * public.api_concurrency_leases
--       * public.api_usage_events
--   - Grants strictly scoped Batch 4C runtime permissions ONLY to veriq_api_gateway:
--       * public.api_rate_limit_buckets: SELECT, INSERT, UPDATE, DELETE (no TRUNCATE)
--       * public.api_concurrency_leases: SELECT, INSERT, UPDATE, DELETE (no TRUNCATE)
--       * public.api_usage_events:       SELECT, INSERT ONLY (append-only; no UPDATE/DELETE/TRUNCATE)
--   - Explicitly preserves 006 boundaries: NO control-plane writes on organizations,
--     api_consumers, or api_credentials (other than existing column-scoped last_used_at).
--   - Verifies positive and negative privilege checks before COMMIT.
--
-- EXECUTION REQUIREMENTS (psql CLI ONLY — do NOT paste into Neon web editor):
--   1. Apply migrations 001..013 (including 013_distributed_api_runtime_storage.sql).
--   2. Run db/roles/006_api_consumer_role_grants.sql to provision veriq_api_gateway.
--   3. Connect over TLS (`sslmode=verify-full`) to the DIRECT (non-pooler)
--      endpoint using the database owner / admin role.
--   4. Execute:
--        psql "$ADMIN_DIRECT_DATABASE_URL" -v ON_ERROR_STOP=1 \
--          -f db/roles/007_api_distributed_runtime_grants.sql
-- =============================================================================

\set ON_ERROR_STOP on
\set ECHO none

BEGIN;

SELECT pg_advisory_xact_lock(92837465007);

DO $$
DECLARE
  v_role_oid OID;
  v_memberships TEXT;
  v_owned_count BIGINT;
  v_is_privileged BOOLEAN;
BEGIN
  IF to_regclass('public.api_rate_limit_buckets') IS NULL
     OR to_regclass('public.api_concurrency_leases') IS NULL
     OR to_regclass('public.api_usage_events') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply db/migrations/013_distributed_api_runtime_storage.sql before 007_api_distributed_runtime_grants.sql.';
  END IF;

  SELECT oid,
         (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit)
    INTO v_role_oid, v_is_privileged
  FROM pg_catalog.pg_roles
  WHERE rolname = 'veriq_api_gateway';

  IF v_role_oid IS NULL THEN
    RAISE EXCEPTION
      'Prerequisite missing: provision veriq_api_gateway via db/roles/006_api_consumer_role_grants.sql first.';
  END IF;

  IF v_is_privileged THEN
    RAISE EXCEPTION
      'Security check failed: veriq_api_gateway must remain NOINHERIT, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION, NOBYPASSRLS.';
  END IF;

  SELECT string_agg(parent.rolname, ', ' ORDER BY parent.rolname)
    INTO v_memberships
  FROM pg_catalog.pg_auth_members am
  JOIN pg_catalog.pg_roles parent ON parent.oid = am.roleid
  WHERE am.member = v_role_oid;

  IF v_memberships IS NOT NULL THEN
    RAISE EXCEPTION
      'Security check failed: veriq_api_gateway must not belong to any other roles (found: %).',
      v_memberships;
  END IF;

  SELECT
    (SELECT COUNT(*) FROM pg_catalog.pg_database WHERE datdba = v_role_oid) +
    (SELECT COUNT(*) FROM pg_catalog.pg_namespace WHERE nspowner = v_role_oid) +
    (SELECT COUNT(*) FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       WHERE c.relowner = v_role_oid AND n.nspname = 'public') +
    (SELECT COUNT(*) FROM pg_catalog.pg_proc p
       JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
       WHERE p.proowner = v_role_oid AND n.nspname = 'public') +
    (SELECT COUNT(*) FROM pg_catalog.pg_type t
       JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
       WHERE t.typowner = v_role_oid AND n.nspname = 'public')
  INTO v_owned_count;

  IF v_owned_count > 0 THEN
    RAISE EXCEPTION
      'Security check failed: veriq_api_gateway must not own database, schema, or public objects (found: %).',
      v_owned_count;
  END IF;
END
$$;

-- Prevent permission escalation through PUBLIC
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Explicitly clear prior privileges on the three Batch 4C tables for PUBLIC, non-gateway roles, and gateway before re-granting exact scope
DO $$
DECLARE
  v_role TEXT;
  v_tbl TEXT;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY[
    'public.api_rate_limit_buckets',
    'public.api_concurrency_leases',
    'public.api_usage_events'
  ]
  LOOP
    EXECUTE format('REVOKE ALL ON TABLE %s FROM PUBLIC', v_tbl);
    EXECUTE format('REVOKE ALL ON TABLE %s FROM veriq_api_gateway', v_tbl);
    FOREACH v_role IN ARRAY ARRAY[
      'veriq_api_ro',
      'veriq_crawler_rw',
      'veriq_api_admin',
      'veriq_api_history',
      'veriq_backup_ro'
    ]
    LOOP
      IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_role) THEN
        EXECUTE format('REVOKE ALL ON TABLE %s FROM %I', v_tbl, v_role);
      END IF;
    END LOOP;
  END LOOP;
END
$$;

-- Additive least-privilege runtime grants for veriq_api_gateway ONLY
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.api_rate_limit_buckets,
  public.api_concurrency_leases
TO veriq_api_gateway;

GRANT SELECT, INSERT ON TABLE
  public.api_usage_events
TO veriq_api_gateway;

-- Post-grant defense-in-depth assertions
DO $$
DECLARE
  v_tbl TEXT;
  v_role TEXT;
BEGIN
  IF has_database_privilege('veriq_api_gateway', current_database(), 'CREATE') THEN
    RAISE EXCEPTION 'Post-grant check failed: veriq_api_gateway holds CREATE on database.';
  END IF;

  IF has_schema_privilege('veriq_api_gateway', 'public', 'CREATE') THEN
    RAISE EXCEPTION 'Post-grant check failed: veriq_api_gateway holds CREATE on schema public.';
  END IF;

  -- Buckets & leases: CRUD without TRUNCATE
  FOREACH v_tbl IN ARRAY ARRAY[
    'public.api_rate_limit_buckets',
    'public.api_concurrency_leases'
  ]
  LOOP
    IF NOT (
      has_table_privilege('veriq_api_gateway', v_tbl, 'SELECT')
      AND has_table_privilege('veriq_api_gateway', v_tbl, 'INSERT')
      AND has_table_privilege('veriq_api_gateway', v_tbl, 'UPDATE')
      AND has_table_privilege('veriq_api_gateway', v_tbl, 'DELETE')
    ) THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_gateway missing CRUD privileges on %.', v_tbl;
    END IF;

    IF has_table_privilege('veriq_api_gateway', v_tbl, 'TRUNCATE') THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_gateway must not hold TRUNCATE on %.', v_tbl;
    END IF;
  END LOOP;

  -- Usage events: strictly append-only (SELECT + INSERT only; no UPDATE/DELETE/TRUNCATE)
  IF NOT (
    has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'SELECT')
    AND has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'INSERT')
  ) THEN
    RAISE EXCEPTION 'Post-grant check failed: veriq_api_gateway missing SELECT or INSERT on public.api_usage_events.';
  END IF;

  IF has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'UPDATE')
     OR has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'DELETE')
     OR has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'TRUNCATE') THEN
    RAISE EXCEPTION 'Post-grant check failed: veriq_api_gateway must not hold UPDATE, DELETE, or TRUNCATE on public.api_usage_events.';
  END IF;

  -- Control-plane isolation must remain intact (no write escalation)
  IF to_regclass('public.organizations') IS NOT NULL THEN
    IF has_table_privilege('veriq_api_gateway', 'public.organizations', 'INSERT')
       OR has_table_privilege('veriq_api_gateway', 'public.organizations', 'UPDATE')
       OR has_table_privilege('veriq_api_gateway', 'public.organizations', 'DELETE') THEN
      RAISE EXCEPTION 'Post-grant check failed: control-plane privilege expansion detected on public.organizations.';
    END IF;
  END IF;

  IF to_regclass('public.api_consumers') IS NOT NULL THEN
    IF has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'INSERT')
       OR has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'UPDATE')
       OR has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'DELETE') THEN
      RAISE EXCEPTION 'Post-grant check failed: control-plane privilege expansion detected on public.api_consumers.';
    END IF;
  END IF;

  IF to_regclass('public.api_credentials') IS NOT NULL THEN
    IF has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'INSERT')
       OR has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'DELETE')
       OR has_column_privilege('veriq_api_gateway', 'public.api_credentials', 'secret_hmac_sha256', 'UPDATE') THEN
      RAISE EXCEPTION 'Post-grant check failed: control-plane privilege expansion detected on public.api_credentials.';
    END IF;
  END IF;

  -- Non-gateway roles must hold zero privileges on the three Batch 4C tables
  FOREACH v_role IN ARRAY ARRAY[
    'veriq_api_ro',
    'veriq_crawler_rw',
    'veriq_api_admin',
    'veriq_api_history',
    'veriq_backup_ro'
  ]
  LOOP
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_role) THEN
      FOREACH v_tbl IN ARRAY ARRAY[
        'public.api_rate_limit_buckets',
        'public.api_concurrency_leases',
        'public.api_usage_events'
      ]
      LOOP
        IF has_table_privilege(v_role, v_tbl, 'SELECT')
           OR has_table_privilege(v_role, v_tbl, 'INSERT')
           OR has_table_privilege(v_role, v_tbl, 'UPDATE')
           OR has_table_privilege(v_role, v_tbl, 'DELETE')
           OR has_table_privilege(v_role, v_tbl, 'TRUNCATE') THEN
          RAISE EXCEPTION 'Post-grant check failed: non-gateway role % has unintended privilege on %.', v_role, v_tbl;
        END IF;
      END LOOP;
    END IF;
  END LOOP;
END
$$;

COMMIT;
