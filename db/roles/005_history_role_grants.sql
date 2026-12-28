-- =============================================================================
-- VERIQ Dedicated Least-Privilege History Runtime Role (veriq_api_history)
-- =============================================================================
-- STATUS:
--   OPTIONAL / STANDALONE — does NOT modify db/roles/002..004 or provision_all_roles.sql.
--   NOT executed automatically by migrations or CI.
--
-- SECURITY GUARANTEES:
--   - Requires SCRAM-SHA-256 verifier (never plaintext password).
--   - Enforces NOINHERIT, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION, NOBYPASSRLS.
--   - Fails closed if veriq_api_history holds ANY role membership in pg_auth_members.
--   - Fails closed if veriq_api_history owns the database, schema public, or any object in public.
--   - Grants ONLY SELECT, INSERT, UPDATE, DELETE on client_sessions and investigation_history,
--     plus conditional least-privilege preservation when 007/008/009/010 tables already exist:
--       * public.background_jobs: SELECT, INSERT, UPDATE, DELETE (if table exists)
--       * public.domain_events:   SELECT, INSERT, UPDATE only — NO DELETE (if table exists)
--       * public.chat_threads:    SELECT, INSERT, UPDATE, DELETE (if table exists)
--       * public.chat_messages:   SELECT, INSERT, UPDATE, DELETE (if table exists)
--       * public.api_idempotency_keys: SELECT, INSERT, UPDATE, DELETE (if table exists)
--   - Explicitly prevents TRUNCATE on all granted tables and CREATE on database/schema public.
--   - Verifies post-grant negative privilege checks across all 9 unrelated tables before COMMIT.
--
-- EXECUTION REQUIREMENTS (psql CLI ONLY — do NOT paste into Neon web editor):
--   1. Apply db/migrations/006_anonymous_investigation_history.sql first (safely repeatable after 007/008/009/010).
--   2. Connect over TLS (`sslmode=verify-full`) to the DIRECT (non-pooler)
--      endpoint using the database owner / CREATEROLE admin role.
--   3. Export a pre-hashed SCRAM-SHA-256 verifier (never a plaintext password):
--        export VERIQ_API_HISTORY_PG_VERIFIER="$(npx tsx scripts/hash-pg-scram.ts)"
--   4. Execute:
--        psql "$ADMIN_DIRECT_DATABASE_URL" -v ON_ERROR_STOP=1 \
--          -f db/roles/005_history_role_grants.sql
-- =============================================================================

\set ON_ERROR_STOP on
\set ECHO none

\getenv veriq_api_history_verifier VERIQ_API_HISTORY_PG_VERIFIER

\if :{?veriq_api_history_verifier}
\else
  \warn 'ERROR: Missing VERIQ_API_HISTORY_PG_VERIFIER (SCRAM-SHA-256 verifier). Generate via: npx tsx scripts/hash-pg-scram.ts'
  \quit 1
\endif

SELECT
  CASE
    WHEN :'veriq_api_history_verifier' = '' THEN false
    WHEN :'veriq_api_history_verifier' ~ '^SCRAM-SHA-256\$[1-9][0-9]*:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$' THEN true
    ELSE false
  END AS verifier_valid
\gset

\if :verifier_valid
\else
  \warn 'ERROR: VERIQ_API_HISTORY_PG_VERIFIER must be set to a valid SCRAM-SHA-256 verifier (non-zero iteration count).'
  \quit 1
\endif

BEGIN;

SELECT pg_advisory_xact_lock(92837465005);

DO $$
BEGIN
  IF to_regclass('public.client_sessions') IS NULL
     OR to_regclass('public.investigation_history') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply db/migrations/006_anonymous_investigation_history.sql before 005_history_role_grants.sql.';
  END IF;
END
$$;

-- Create or rotate veriq_api_history with explicit NOINHERIT and zero privileged flags
SELECT
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_history')
      THEN format(
        'ALTER ROLE veriq_api_history WITH LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
        :'veriq_api_history_verifier'
      )
    ELSE format(
      'CREATE ROLE veriq_api_history WITH LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
      :'veriq_api_history_verifier'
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
  SELECT oid INTO v_role_oid FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_history';

  SELECT string_agg(parent.rolname, ', ' ORDER BY parent.rolname)
    INTO v_memberships
  FROM pg_catalog.pg_auth_members am
  JOIN pg_catalog.pg_roles parent ON parent.oid = am.roleid
  WHERE am.member = v_role_oid;

  IF v_memberships IS NOT NULL THEN
    RAISE EXCEPTION
      'Security check failed: veriq_api_history must not belong to any other roles (found: %).',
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
      'Security check failed: veriq_api_history must not own database, schema, or public objects (found: %).',
      v_owned_count;
  END IF;
END
$$;

-- Hardened session defaults (all runtime queries schema-qualify public.*)
ALTER ROLE veriq_api_history SET search_path = pg_catalog;
ALTER ROLE veriq_api_history SET statement_timeout = '10s';
ALTER ROLE veriq_api_history SET lock_timeout = '3s';
ALTER ROLE veriq_api_history SET idle_in_transaction_session_timeout = '15s';

-- Ensure PUBLIC cannot create objects in schema public
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Reset prior privileges on database, schema, tables, sequences, and functions
SELECT format('REVOKE ALL PRIVILEGES ON DATABASE %I FROM veriq_api_history', current_database())
\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO veriq_api_history', current_database())
\gexec

REVOKE ALL ON SCHEMA public FROM veriq_api_history;
GRANT USAGE ON SCHEMA public TO veriq_api_history;

REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM veriq_api_history;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM veriq_api_history;
REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM veriq_api_history;

-- Explicit minimal CRUD grants on the two history tables (NO TRUNCATE, REFERENCES, TRIGGER)
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.client_sessions,
  public.investigation_history
TO veriq_api_history;

-- Re-running 005_history_role_grants.sql after 007/008/009/010 must preserve job queue, event outbox, chat thread, and idempotency grants
DO $$
BEGIN
  IF to_regclass('public.background_jobs') IS NOT NULL THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.background_jobs TO veriq_api_history;
  END IF;

  IF to_regclass('public.domain_events') IS NOT NULL THEN
    GRANT SELECT, INSERT, UPDATE ON TABLE public.domain_events TO veriq_api_history;
  END IF;

  IF to_regclass('public.chat_threads') IS NOT NULL THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.chat_threads TO veriq_api_history;
  END IF;

  IF to_regclass('public.chat_messages') IS NOT NULL THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.chat_messages TO veriq_api_history;
  END IF;

  IF to_regclass('public.api_idempotency_keys') IS NOT NULL THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.api_idempotency_keys TO veriq_api_history;
  END IF;
END
$$;

-- Post-grant defense-in-depth assertions
DO $$
DECLARE
  v_tbl TEXT;
BEGIN
  IF has_database_privilege('veriq_api_history', current_database(), 'CREATE') THEN
    RAISE EXCEPTION 'Post-grant check failed: veriq_api_history holds CREATE on database.';
  END IF;

  IF has_schema_privilege('veriq_api_history', 'public', 'CREATE') THEN
    RAISE EXCEPTION 'Post-grant check failed: veriq_api_history holds CREATE on schema public.';
  END IF;

  IF has_table_privilege('veriq_api_history', 'public.client_sessions', 'TRUNCATE')
     OR has_table_privilege('veriq_api_history', 'public.investigation_history', 'TRUNCATE') THEN
    RAISE EXCEPTION 'Post-grant check failed: veriq_api_history must not hold TRUNCATE on history tables.';
  END IF;

  IF to_regclass('public.background_jobs') IS NOT NULL THEN
    IF NOT (
      has_table_privilege('veriq_api_history', 'public.background_jobs', 'SELECT')
      AND has_table_privilege('veriq_api_history', 'public.background_jobs', 'INSERT')
      AND has_table_privilege('veriq_api_history', 'public.background_jobs', 'UPDATE')
      AND has_table_privilege('veriq_api_history', 'public.background_jobs', 'DELETE')
    ) THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_history is missing required privileges on public.background_jobs.';
    END IF;

    IF has_table_privilege('veriq_api_history', 'public.background_jobs', 'TRUNCATE') THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_history must not hold TRUNCATE on public.background_jobs.';
    END IF;
  END IF;

  IF to_regclass('public.domain_events') IS NOT NULL THEN
    IF NOT (
      has_table_privilege('veriq_api_history', 'public.domain_events', 'SELECT')
      AND has_table_privilege('veriq_api_history', 'public.domain_events', 'INSERT')
      AND has_table_privilege('veriq_api_history', 'public.domain_events', 'UPDATE')
    ) THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_history is missing required privileges on public.domain_events.';
    END IF;

    IF has_table_privilege('veriq_api_history', 'public.domain_events', 'DELETE')
       OR has_table_privilege('veriq_api_history', 'public.domain_events', 'TRUNCATE') THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_history must not hold DELETE or TRUNCATE on public.domain_events.';
    END IF;
  END IF;

  IF to_regclass('public.chat_threads') IS NOT NULL THEN
    IF NOT (
      has_table_privilege('veriq_api_history', 'public.chat_threads', 'SELECT')
      AND has_table_privilege('veriq_api_history', 'public.chat_threads', 'INSERT')
      AND has_table_privilege('veriq_api_history', 'public.chat_threads', 'UPDATE')
      AND has_table_privilege('veriq_api_history', 'public.chat_threads', 'DELETE')
    ) THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_history is missing required privileges on public.chat_threads.';
    END IF;

    IF has_table_privilege('veriq_api_history', 'public.chat_threads', 'TRUNCATE') THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_history must not hold TRUNCATE on public.chat_threads.';
    END IF;
  END IF;

  IF to_regclass('public.chat_messages') IS NOT NULL THEN
    IF NOT (
      has_table_privilege('veriq_api_history', 'public.chat_messages', 'SELECT')
      AND has_table_privilege('veriq_api_history', 'public.chat_messages', 'INSERT')
      AND has_table_privilege('veriq_api_history', 'public.chat_messages', 'UPDATE')
      AND has_table_privilege('veriq_api_history', 'public.chat_messages', 'DELETE')
    ) THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_history is missing required privileges on public.chat_messages.';
    END IF;

    IF has_table_privilege('veriq_api_history', 'public.chat_messages', 'TRUNCATE') THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_history must not hold TRUNCATE on public.chat_messages.';
    END IF;
  END IF;

  IF to_regclass('public.api_idempotency_keys') IS NOT NULL THEN
    IF NOT (
      has_table_privilege('veriq_api_history', 'public.api_idempotency_keys', 'SELECT')
      AND has_table_privilege('veriq_api_history', 'public.api_idempotency_keys', 'INSERT')
      AND has_table_privilege('veriq_api_history', 'public.api_idempotency_keys', 'UPDATE')
      AND has_table_privilege('veriq_api_history', 'public.api_idempotency_keys', 'DELETE')
    ) THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_history is missing required privileges on public.api_idempotency_keys.';
    END IF;

    IF has_table_privilege('veriq_api_history', 'public.api_idempotency_keys', 'TRUNCATE') THEN
      RAISE EXCEPTION 'Post-grant check failed: veriq_api_history must not hold TRUNCATE on public.api_idempotency_keys.';
    END IF;
  END IF;

  FOREACH v_tbl IN ARRAY ARRAY[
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
      IF has_table_privilege('veriq_api_history', v_tbl, 'SELECT')
         OR has_table_privilege('veriq_api_history', v_tbl, 'INSERT')
         OR has_table_privilege('veriq_api_history', v_tbl, 'UPDATE')
         OR has_table_privilege('veriq_api_history', v_tbl, 'DELETE')
         OR has_table_privilege('veriq_api_history', v_tbl, 'TRUNCATE') THEN
        RAISE EXCEPTION 'Post-grant check failed: veriq_api_history has unintended privilege on %.', v_tbl;
      END IF;
    END IF;
  END LOOP;
END
$$;

COMMIT;
