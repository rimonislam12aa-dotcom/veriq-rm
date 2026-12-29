-- =============================================================================
-- VERIQ Dedicated Least-Privilege External API Gateway Role (veriq_api_gateway)
-- =============================================================================
-- STATUS:
--   OPTIONAL / STANDALONE — does NOT modify db/roles/002..005 or provision_all_roles.sql.
--   NOT executed automatically by migrations or CI.
--
-- SECURITY GUARANTEES:
--   - Requires SCRAM-SHA-256 verifier (never plaintext password).
--   - Enforces NOINHERIT, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION, NOBYPASSRLS.
--   - Fails closed if veriq_api_gateway holds ANY role membership in pg_auth_members.
--   - Fails closed if veriq_api_gateway owns the database, schema public, or any public object.
--   - Grants strictly scoped B2B API gateway permissions ONLY:
--       * public.organizations:            SELECT only
--       * public.api_consumers:            SELECT only
--       * public.api_credentials:          SELECT + column-scoped UPDATE (last_used_at) only
--                                          (NO INSERT, DELETE, TRUNCATE, or secret_hmac_sha256 UPDATE)
--       * public.api_idempotency_keys:     SELECT, INSERT, UPDATE, DELETE (no TRUNCATE)
--       * public.background_jobs:          SELECT, INSERT, UPDATE, DELETE (no TRUNCATE)
--       * public.tenant_evidence_records:  SELECT, INSERT, UPDATE, DELETE (no TRUNCATE)
--   - Explicitly revokes access to organization_members, browser history/session tables,
--     crawler internals, audit logs, revoked_tokens, domain_events, chat tables, and schema_migrations.
--   - Explicitly prevents CREATE on database/schema public and TRUNCATE on all granted tables.
--   - Verifies post-grant negative privilege checks before COMMIT.
--
-- EXECUTION REQUIREMENTS (psql CLI ONLY — do NOT paste into Neon web editor):
--   1. Apply migrations 001..012 (including 011 and 012) first.
--   2. Connect over TLS (`sslmode=verify-full`) to the DIRECT (non-pooler)
--      endpoint using the database owner / CREATEROLE admin role.
--   3. Export a pre-hashed SCRAM-SHA-256 verifier (never a plaintext password):
--        export VERIQ_API_GATEWAY_PG_VERIFIER="$(npx tsx scripts/hash-pg-scram.ts)"
--   4. Execute:
--        psql "$ADMIN_DIRECT_DATABASE_URL" -v ON_ERROR_STOP=1 \
--          -f db/roles/006_api_consumer_role_grants.sql
-- =============================================================================

\set ON_ERROR_STOP on
\set ECHO none

\getenv veriq_api_gateway_verifier VERIQ_API_GATEWAY_PG_VERIFIER

\if :{?veriq_api_gateway_verifier}
\else
  \warn 'ERROR: Missing VERIQ_API_GATEWAY_PG_VERIFIER (SCRAM-SHA-256 verifier). Generate via: npx tsx scripts/hash-pg-scram.ts'
  \quit 1
\endif

SELECT
  CASE
    WHEN :'veriq_api_gateway_verifier' = '' THEN false
    WHEN :'veriq_api_gateway_verifier' ~ '^SCRAM-SHA-256\$[1-9][0-9]*:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$' THEN true
    ELSE false
  END AS verifier_valid
\gset

\if :verifier_valid
\else
  \warn 'ERROR: VERIQ_API_GATEWAY_PG_VERIFIER must be set to a valid SCRAM-SHA-256 verifier (non-zero iteration count).'
  \quit 1
\endif

BEGIN;

SELECT pg_advisory_xact_lock(92837465006);

DO $$
BEGIN
  IF to_regclass('public.organizations') IS NULL
     OR to_regclass('public.organization_members') IS NULL
     OR to_regclass('public.api_consumers') IS NULL
     OR to_regclass('public.api_credentials') IS NULL
     OR to_regclass('public.api_idempotency_keys') IS NULL
     OR to_regclass('public.background_jobs') IS NULL
     OR to_regclass('public.tenant_evidence_records') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply db/migrations/011 and 012 before 006_api_consumer_role_grants.sql.';
  END IF;
END
$$;

-- Create or rotate veriq_api_gateway with explicit NOINHERIT and zero privileged flags
SELECT
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_gateway')
      THEN format(
        'ALTER ROLE veriq_api_gateway WITH LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
        :'veriq_api_gateway_verifier'
      )
    ELSE format(
      'CREATE ROLE veriq_api_gateway WITH LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
      :'veriq_api_gateway_verifier'
    )
  END
\gexec

-- Fail closed on ANY inherited/direct role membership or unintended object ownership
DO $$
DECLARE
  v_role_oid OID;
  v_memberships TEXT;
  v_owned_count BIGINT;
BEGIN
  SELECT oid INTO v_role_oid FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_gateway';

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

-- Hardened session defaults (all runtime queries schema-qualify public.*)
ALTER ROLE veriq_api_gateway SET search_path = pg_catalog;
ALTER ROLE veriq_api_gateway SET statement_timeout = '10s';
ALTER ROLE veriq_api_gateway SET lock_timeout = '3s';
ALTER ROLE veriq_api_gateway SET idle_in_transaction_session_timeout = '15s';

-- Ensure PUBLIC cannot create objects in schema public
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Reset prior privileges on database, schema, tables, sequences, and functions
SELECT format('REVOKE ALL PRIVILEGES ON DATABASE %I FROM veriq_api_gateway', current_database())
\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO veriq_api_gateway', current_database())
\gexec

REVOKE ALL ON SCHEMA public FROM veriq_api_gateway;
GRANT USAGE ON SCHEMA public TO veriq_api_gateway;

REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM veriq_api_gateway;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM veriq_api_gateway;
REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM veriq_api_gateway;

-- Ensure PUBLIC and existing non-gateway roles hold zero privileges on B2B tenant/credential tables
DO $$
DECLARE
  v_role TEXT;
  v_tbl TEXT;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY[
    'public.organizations',
    'public.organization_members',
    'public.api_consumers',
    'public.api_credentials',
    'public.tenant_evidence_records'
  ]
  LOOP
    EXECUTE format('REVOKE ALL ON TABLE %s FROM PUBLIC', v_tbl);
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

-- Minimal B2B API gateway grants:
-- 1. Read-only tenant/consumer lookup + credential verification + column-scoped last_used_at update
GRANT SELECT ON TABLE
  public.organizations,
  public.api_consumers,
  public.api_credentials
TO veriq_api_gateway;

GRANT UPDATE (last_used_at) ON TABLE public.api_credentials TO veriq_api_gateway;

-- 2. Tenant-isolated runtime state (idempotency ledger, job queue, isolated evidence records)
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.api_idempotency_keys,
  public.background_jobs,
  public.tenant_evidence_records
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

  -- Credential secret digests and metadata must never be mutated/inserted/deleted by gateway role
  IF NOT has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'SELECT')
     OR NOT has_column_privilege('veriq_api_gateway', 'public.api_credentials', 'last_used_at', 'UPDATE') THEN
    RAISE EXCEPTION 'Post-grant check failed: veriq_api_gateway missing SELECT or UPDATE(last_used_at) on public.api_credentials.';
  END IF;

  IF has_column_privilege('veriq_api_gateway', 'public.api_credentials', 'secret_hmac_sha256', 'UPDATE')
     OR has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'INSERT')
     OR has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'DELETE')
     OR has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'TRUNCATE') THEN
    RAISE EXCEPTION 'Post-grant check failed: veriq_api_gateway holds forbidden write privilege on public.api_credentials.';
  END IF;

  FOREACH v_tbl IN ARRAY ARRAY['public.organizations', 'public.api_consumers']
  LOOP
    IF NOT has_table_privilege('veriq_api_gateway', v_tbl, 'SELECT') THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_gateway missing SELECT on %.', v_tbl;
    END IF;
    IF has_table_privilege('veriq_api_gateway', v_tbl, 'INSERT')
       OR has_table_privilege('veriq_api_gateway', v_tbl, 'UPDATE')
       OR has_table_privilege('veriq_api_gateway', v_tbl, 'DELETE')
       OR has_table_privilege('veriq_api_gateway', v_tbl, 'TRUNCATE') THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_gateway holds forbidden write privilege on %.', v_tbl;
    END IF;
  END LOOP;

  FOREACH v_tbl IN ARRAY ARRAY[
    'public.api_idempotency_keys',
    'public.background_jobs',
    'public.tenant_evidence_records'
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

  -- Unrelated, membership, browser session/history, crawler, audit, and migration tables must be completely inaccessible
  FOREACH v_tbl IN ARRAY ARRAY[
    'public.organization_members',
    'public.client_sessions',
    'public.investigation_history',
    'public.domain_events',
    'public.chat_threads',
    'public.chat_messages',
    'public.crawl_domains',
    'public.crawl_urls',
    'public.documents',
    'public.crawl_runs',
    'public.crawl_jobs',
    'public.revoked_tokens',
    'public.audit_logs',
    'public.crawler_workers',
    'public.schema_migrations'
  ]
  LOOP
    IF to_regclass(v_tbl) IS NOT NULL THEN
      IF has_table_privilege('veriq_api_gateway', v_tbl, 'SELECT')
         OR has_table_privilege('veriq_api_gateway', v_tbl, 'INSERT')
         OR has_table_privilege('veriq_api_gateway', v_tbl, 'UPDATE')
         OR has_table_privilege('veriq_api_gateway', v_tbl, 'DELETE')
         OR has_table_privilege('veriq_api_gateway', v_tbl, 'TRUNCATE') THEN
        RAISE EXCEPTION 'Post-grant check failed: veriq_api_gateway has unintended privilege on %.', v_tbl;
      END IF;
    END IF;
  END LOOP;

  -- Non-gateway roles must hold zero privileges on B2B credential and tenant tables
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
        'public.organizations',
        'public.organization_members',
        'public.api_consumers',
        'public.api_credentials',
        'public.tenant_evidence_records'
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
