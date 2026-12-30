-- =============================================================================
-- VERIQ Dedicated Least-Privilege User Auth & API Control-Plane Role
-- Role: veriq_api_control_plane
-- =============================================================================
-- STATUS:
--   OPTIONAL / STANDALONE — does NOT modify db/roles/002..007 or provision_all_roles.sql.
--   NOT executed automatically by migrations or CI.
--   DO NOT execute on a live database without explicit operator approval.
--
-- SECURITY GUARANTEES:
--   - Credential separation: requires pre-hashed SCRAM-SHA-256 verifier via env var
--     VERIQ_API_CONTROL_PLANE_PG_VERIFIER (never plaintext password).
--   - Enforces LOGIN, NOINHERIT, NOSUPERUSER, NOCREATEDB, NOCREATEROLE,
--     NOREPLICATION, NOBYPASSRLS.
--   - Fails closed if veriq_api_control_plane holds ANY membership in pg_auth_members.
--   - Fails closed if veriq_api_control_plane owns the database, schema public, or
--     any object in schema public.
--   - Does NOT expand veriq_api_gateway permissions on any table or column.
--   - Does NOT grant access to Evidence Engine, crawler, browser history/session,
--     outbox, chat, idempotency, rate-limit, usage, audit, revoked_tokens, or
--     schema_migrations tables.
--
-- JUSTIFIED PERMISSIONS (mapped strictly to actual/planned control-plane queries):
--   * public.users:
--       SELECT, INSERT, UPDATE (NO DELETE, NO TRUNCATE)
--       Account registration, authentication, email verification, last_login_at,
--       and suspension/disable status transitions (no hard deletion by runtime).
--   * public.user_sessions:
--       SELECT, INSERT, UPDATE, DELETE (NO TRUNCATE)
--       Session creation, validation, last_seen_at/revoked_at updates, and expired
--       session cleanup.
--   * public.organizations:
--       SELECT, INSERT ONLY (NO UPDATE, NO DELETE, NO TRUNCATE)
--       Matches server/services/api/apiTenantStore.ts lines 1716, 1749, 1762.
--       Plan/quota/status UPDATE is intentionally NOT granted (no control-plane
--       update query exists yet; requires separate billing/admin justification).
--   * public.organization_members:
--       SELECT, INSERT, UPDATE (NO DELETE, NO TRUNCATE)
--       Active membership lookup, onboarding, role/status lifecycle transitions
--       ('invited', 'active', 'suspended', 'removed') preserving audit trail.
--   * public.api_consumers:
--       SELECT, INSERT ONLY (NO UPDATE, NO DELETE, NO TRUNCATE)
--       Matches server/services/api/apiTenantStore.ts lines 1792, 1816, 1834, 1840, 1855.
--       Consumer disable/rename UPDATE is intentionally NOT granted (no query exists yet).
--   * public.api_credentials:
--       SELECT, INSERT + column-scoped UPDATE ONLY on:
--         (status, grace_expires_at, revoked_at, revocation_reason, label, updated_at)
--       Matches rotation & revocation updates in apiTenantStore.ts lines 1973-2061
--       plus planned label rename from Migration 015.
--       Explicitly DENIES DELETE, TRUNCATE, and UPDATE on immutable/sensitive columns:
--         secret_hmac_sha256, pepper_version, public_key_id, key_prefix,
--         organization_id, consumer_id, environment, scopes, owner_user_id,
--         created_by_user_id, created_by_actor_kind, rotated_from_id, expires_at,
--         last_used_at, created_at.
--
-- INTENTIONALLY DEFERRED / NOT GRANTED (missing control-plane queries):
--   - public.api_usage_events SELECT (self-service usage dashboard query not yet wired)
--   - public.audit_logs INSERT (control-plane audit sink role wiring pending)
--   - public.organizations UPDATE (tier/quota/status mutation query not yet implemented)
--   - public.api_consumers UPDATE (disable/rename query not yet implemented)
--
-- EXECUTION REQUIREMENTS (psql CLI ONLY — do NOT paste into Neon web editor):
--   1. Apply migrations 001..013 and 015_end_user_identity_and_api_key_ownership.sql.
--   2. Connect over TLS (`sslmode=verify-full`) to the DIRECT (non-pooler)
--      endpoint using the database owner / CREATEROLE admin role.
--   3. Export a pre-hashed SCRAM-SHA-256 verifier (never a plaintext password):
--        export VERIQ_API_CONTROL_PLANE_PG_VERIFIER="$(npx tsx scripts/hash-pg-scram.ts)"
--   4. Execute:
--        psql "$ADMIN_DIRECT_DATABASE_URL" -v ON_ERROR_STOP=1 \
--          -f db/roles/008_user_auth_and_control_plane_grants.sql
-- =============================================================================

\set ON_ERROR_STOP on
\set ECHO none

\getenv veriq_api_control_plane_verifier VERIQ_API_CONTROL_PLANE_PG_VERIFIER

\if :{?veriq_api_control_plane_verifier}
\else
  \warn 'ERROR: Missing VERIQ_API_CONTROL_PLANE_PG_VERIFIER (SCRAM-SHA-256 verifier). Generate via: npx tsx scripts/hash-pg-scram.ts'
  \quit 1
\endif

SELECT
  CASE
    WHEN :'veriq_api_control_plane_verifier' = '' THEN false
    WHEN :'veriq_api_control_plane_verifier' ~ '^SCRAM-SHA-256\$[1-9][0-9]*:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$' THEN true
    ELSE false
  END AS verifier_valid
\gset

\if :verifier_valid
\else
  \warn 'ERROR: VERIQ_API_CONTROL_PLANE_PG_VERIFIER must be set to a valid SCRAM-SHA-256 verifier (non-zero iteration count).'
  \quit 1
\endif

BEGIN;

SELECT pg_advisory_xact_lock(92837465008);

DO $$
BEGIN
  IF to_regclass('public.users') IS NULL
     OR to_regclass('public.user_sessions') IS NULL
     OR to_regclass('public.organizations') IS NULL
     OR to_regclass('public.organization_members') IS NULL
     OR to_regclass('public.api_consumers') IS NULL
     OR to_regclass('public.api_credentials') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply db/migrations/011 and 015 before 008_user_auth_and_control_plane_grants.sql.';
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_attribute
    WHERE attrelid = 'public.api_credentials'::regclass
      AND attname = 'owner_user_id'
      AND NOT attisdropped
  ) OR NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_attribute
    WHERE attrelid = 'public.api_credentials'::regclass
      AND attname = 'label'
      AND NOT attisdropped
  ) THEN
    RAISE EXCEPTION
      'Prerequisites missing: public.api_credentials ownership/label columns from Migration 015 not found.';
  END IF;
END
$$;

-- Create or rotate veriq_api_control_plane with explicit NOINHERIT and zero privileged flags
SELECT
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_control_plane')
      THEN format(
        'ALTER ROLE veriq_api_control_plane WITH LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
        :'veriq_api_control_plane_verifier'
      )
    ELSE format(
      'CREATE ROLE veriq_api_control_plane WITH LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
      :'veriq_api_control_plane_verifier'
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
  SELECT oid INTO v_role_oid FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_control_plane';

  SELECT string_agg(parent.rolname, ', ' ORDER BY parent.rolname)
    INTO v_memberships
  FROM pg_catalog.pg_auth_members am
  JOIN pg_catalog.pg_roles parent ON parent.oid = am.roleid
  WHERE am.member = v_role_oid;

  IF v_memberships IS NOT NULL THEN
    RAISE EXCEPTION
      'Security check failed: veriq_api_control_plane must not belong to any other roles (found: %).',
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
      'Security check failed: veriq_api_control_plane must not own database, schema, or public objects (found: %).',
      v_owned_count;
  END IF;
END
$$;

-- Hardened session defaults (all runtime queries must schema-qualify public.*)
ALTER ROLE veriq_api_control_plane SET search_path = pg_catalog;
ALTER ROLE veriq_api_control_plane SET statement_timeout = '10s';
ALTER ROLE veriq_api_control_plane SET lock_timeout = '3s';
ALTER ROLE veriq_api_control_plane SET idle_in_transaction_session_timeout = '15s';

-- Prevent permission escalation through PUBLIC
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Reset prior privileges on database, schema, tables, sequences, and functions
SELECT format('REVOKE ALL PRIVILEGES ON DATABASE %I FROM veriq_api_control_plane', current_database())
\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO veriq_api_control_plane', current_database())
\gexec

REVOKE ALL ON SCHEMA public FROM veriq_api_control_plane;
GRANT USAGE ON SCHEMA public TO veriq_api_control_plane;

REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM veriq_api_control_plane;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM veriq_api_control_plane;
REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM veriq_api_control_plane;

-- Ensure PUBLIC and all unrelated existing roles hold zero privileges on public.users & public.user_sessions
DO $$
DECLARE
  v_role TEXT;
  v_tbl TEXT;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY['public.users', 'public.user_sessions']
  LOOP
    EXECUTE format('REVOKE ALL ON TABLE %s FROM PUBLIC', v_tbl);
    FOREACH v_role IN ARRAY ARRAY[
      'veriq_api_gateway',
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

-- Strictly justified least-privilege grants for veriq_api_control_plane ONLY
GRANT SELECT, INSERT, UPDATE ON TABLE public.users TO veriq_api_control_plane;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.user_sessions TO veriq_api_control_plane;

GRANT SELECT, INSERT ON TABLE public.organizations TO veriq_api_control_plane;

GRANT SELECT, INSERT, UPDATE ON TABLE public.organization_members TO veriq_api_control_plane;

GRANT SELECT, INSERT ON TABLE public.api_consumers TO veriq_api_control_plane;

GRANT SELECT, INSERT ON TABLE public.api_credentials TO veriq_api_control_plane;

GRANT UPDATE (
  status,
  grace_expires_at,
  revoked_at,
  revocation_reason,
  label,
  updated_at
) ON TABLE public.api_credentials TO veriq_api_control_plane;

-- Post-grant defense-in-depth assertions
DO $$
DECLARE
  v_tbl TEXT;
  v_col TEXT;
  v_role TEXT;
BEGIN
  IF has_database_privilege('veriq_api_control_plane', current_database(), 'CREATE') THEN
    RAISE EXCEPTION 'Post-grant check failed: veriq_api_control_plane holds CREATE on database.';
  END IF;

  IF has_schema_privilege('veriq_api_control_plane', 'public', 'CREATE') THEN
    RAISE EXCEPTION 'Post-grant check failed: veriq_api_control_plane holds CREATE on schema public.';
  END IF;

  -- No hard DELETE or TRUNCATE on durable identity, membership, org, consumer, or credential tables
  FOREACH v_tbl IN ARRAY ARRAY[
    'public.users',
    'public.organizations',
    'public.organization_members',
    'public.api_consumers',
    'public.api_credentials'
  ]
  LOOP
    IF has_table_privilege('veriq_api_control_plane', v_tbl, 'DELETE')
       OR has_table_privilege('veriq_api_control_plane', v_tbl, 'TRUNCATE') THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_control_plane holds forbidden DELETE/TRUNCATE on %.', v_tbl;
    END IF;
  END LOOP;

  IF has_table_privilege('veriq_api_control_plane', 'public.user_sessions', 'TRUNCATE') THEN
    RAISE EXCEPTION 'Post-grant check failed: veriq_api_control_plane must not hold TRUNCATE on public.user_sessions.';
  END IF;

  -- Organizations & api_consumers must not grant unjustified UPDATE
  FOREACH v_tbl IN ARRAY ARRAY['public.organizations', 'public.api_consumers']
  LOOP
    IF has_table_privilege('veriq_api_control_plane', v_tbl, 'UPDATE') THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_control_plane must not hold UPDATE on %.', v_tbl;
    END IF;
  END LOOP;

  -- Immutable/sensitive credential columns must never be updatable by control-plane role
  FOREACH v_col IN ARRAY ARRAY[
    'organization_id',
    'consumer_id',
    'environment',
    'public_key_id',
    'key_prefix',
    'secret_hmac_sha256',
    'pepper_version',
    'scopes',
    'owner_user_id',
    'created_by_user_id',
    'created_by_actor_kind',
    'rotated_from_id',
    'expires_at',
    'last_used_at',
    'created_at'
  ]
  LOOP
    IF has_column_privilege('veriq_api_control_plane', 'public.api_credentials', v_col, 'UPDATE') THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_control_plane holds forbidden UPDATE on api_credentials.%.', v_col;
    END IF;
  END LOOP;

  -- Required positive checks on allowed api_credentials UPDATE columns
  FOREACH v_col IN ARRAY ARRAY[
    'status',
    'grace_expires_at',
    'revoked_at',
    'revocation_reason',
    'label',
    'updated_at'
  ]
  LOOP
    IF NOT has_column_privilege('veriq_api_control_plane', 'public.api_credentials', v_col, 'UPDATE') THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_control_plane missing UPDATE on api_credentials.%.', v_col;
    END IF;
  END LOOP;

  -- Unrelated tables (Evidence Engine, crawler, history, outbox, runtime, audit, migrations) must be denied
  FOREACH v_tbl IN ARRAY ARRAY[
    'public.client_sessions',
    'public.investigation_history',
    'public.tenant_evidence_records',
    'public.api_idempotency_keys',
    'public.api_rate_limit_buckets',
    'public.api_concurrency_leases',
    'public.api_usage_events',
    'public.background_jobs',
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
      IF has_table_privilege('veriq_api_control_plane', v_tbl, 'SELECT')
         OR has_table_privilege('veriq_api_control_plane', v_tbl, 'INSERT')
         OR has_table_privilege('veriq_api_control_plane', v_tbl, 'UPDATE')
         OR has_table_privilege('veriq_api_control_plane', v_tbl, 'DELETE')
         OR has_table_privilege('veriq_api_control_plane', v_tbl, 'TRUNCATE') THEN
        RAISE EXCEPTION 'Post-grant check failed: veriq_api_control_plane has unintended privilege on %.', v_tbl;
      END IF;
    END IF;
  END LOOP;

  -- Existing gateway and non-control-plane roles must hold zero privileges on users & user_sessions
  FOREACH v_role IN ARRAY ARRAY[
    'veriq_api_gateway',
    'veriq_api_ro',
    'veriq_crawler_rw',
    'veriq_api_admin',
    'veriq_api_history',
    'veriq_backup_ro'
  ]
  LOOP
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_role) THEN
      FOREACH v_tbl IN ARRAY ARRAY['public.users', 'public.user_sessions']
      LOOP
        IF has_table_privilege(v_role, v_tbl, 'SELECT')
           OR has_table_privilege(v_role, v_tbl, 'INSERT')
           OR has_table_privilege(v_role, v_tbl, 'UPDATE')
           OR has_table_privilege(v_role, v_tbl, 'DELETE')
           OR has_table_privilege(v_role, v_tbl, 'TRUNCATE') THEN
          RAISE EXCEPTION 'Post-grant check failed: role % has unintended privilege on %.', v_role, v_tbl;
        END IF;
      END LOOP;
    END IF;
  END LOOP;

  -- Verify veriq_api_gateway did not gain control-plane write permissions
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_gateway') THEN
    IF has_table_privilege('veriq_api_gateway', 'public.organization_members', 'SELECT')
       OR has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'INSERT')
       OR has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'DELETE')
       OR has_column_privilege('veriq_api_gateway', 'public.api_credentials', 'owner_user_id', 'UPDATE')
       OR has_column_privilege('veriq_api_gateway', 'public.api_credentials', 'status', 'UPDATE')
       OR has_column_privilege('veriq_api_gateway', 'public.api_credentials', 'secret_hmac_sha256', 'UPDATE') THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_gateway privilege expansion detected.';
    END IF;
  END IF;
END
$$;

COMMIT;
