-- VERIQ — Phase 5B: User Auth Verification/Reset Tokens & Investigation History Account Ownership
-- Additive idempotent PostgreSQL 16+ / Neon PostgreSQL 18.7 migration.
--
-- MIGRATION SEQUENCING NOTE (014 REMAINS RESERVED):
--   Migration version `014` remains reserved by:
--     docs/MIGRATION_014_IDEMPOTENCY_ENVIRONMENT_SPEC.md
--   This migration requires 001..013 and 015 ONLY and has ZERO dependency on 014.
--
-- DESIGN NOTES:
--   1. public.user_auth_tokens stores SHA-256 digests ONLY (never plaintext tokens)
--      for single-use, expiring email verification and password reset workflows.
--   2. public.investigation_history_account_links provides an additive one-way
--      ownership mapping from anonymous client_sessions(id) to registered users(id)
--      WITHOUT altering, locking, rewriting, or deleting existing rows in
--      public.client_sessions or public.investigation_history.
--   3. One anonymous session can belong to at most one registered user account
--      (PRIMARY KEY on session_id), preventing cross-account claiming.
--   4. Unlinked anonymous sessions continue operating identically for full
--      backward compatibility.
--
-- ROLLBACK DOCUMENTATION (DO NOT EXECUTE ON LIVE DB WITHOUT AUTHORIZATION):
--   1. Confirm no running server instances read or write public.user_auth_tokens
--      or public.investigation_history_account_links.
--   2. Take a Neon branch snapshot / PITR restore point and logical pg_dump -Fc backup.
--   3. DATA LOSS WARNING: Dropping public.investigation_history_account_links
--      removes account-to-history ownership links (though underlying anonymous
--      investigation_history rows remain intact). Dropping public.user_auth_tokens
--      invalidates all pending email verification and password reset links.
--   4. Ordered downgrade procedure (documented in docs/USER_AUTHENTICATION.md;
--      run manually only during an approved maintenance window):
--      a. Remove public.investigation_history_account_links.
--      b. Remove public.user_auth_tokens.
--      c. Remove version '016' from public.schema_migrations.

BEGIN;

-- Acquire shared migration advisory lock strictly before schema_migrations checks or DDL
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

-- Bounded transaction-local guardrails (never stall live workloads indefinitely)
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DO $$
DECLARE
  v_missing TEXT;
BEGIN
  IF to_regclass('public.schema_migrations') IS NULL
     OR to_regclass('public.users') IS NULL
     OR to_regclass('public.client_sessions') IS NULL
     OR to_regclass('public.investigation_history') IS NULL
     OR to_regprocedure('pg_catalog.gen_random_uuid()') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply 001..013 and 015 before 016_user_auth_tokens_and_history_ownership.sql.';
  END IF;

  SELECT string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing
  FROM (
    VALUES
      ('001'), ('002'), ('003'), ('004'), ('005'), ('006'),
      ('007'), ('008'), ('009'), ('010'), ('011'), ('012'),
      ('013'), ('015')
  ) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION
      'Prerequisite schema_migrations versions missing: % — reconcile 001..013 and 015 before applying 016.',
      v_missing;
  END IF;
END
$$;

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

DO $$
DECLARE
  v_role TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '016') THEN
    RAISE NOTICE 'Migration 016 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  -- =========================================================================
  -- A. public.user_auth_tokens — Single-use expiring verification/reset tokens
  --    Stores SHA-256 hex digest only (never plaintext tokens).
  -- =========================================================================
  CREATE TABLE IF NOT EXISTS public.user_auth_tokens (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (
      purpose IN ('email_verification', 'password_reset')
    ),
    token_sha256 CHAR(64) NOT NULL UNIQUE CHECK (
      token_sha256 ~ '^[0-9a-f]{64}$'
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT chk_user_auth_tokens_expiry
      CHECK (expires_at > created_at),
    CONSTRAINT chk_user_auth_tokens_consumed_after_creation
      CHECK (consumed_at IS NULL OR consumed_at >= created_at),
    CONSTRAINT chk_user_auth_tokens_revoked_after_creation
      CHECK (revoked_at IS NULL OR revoked_at >= created_at)
  );

  CREATE INDEX IF NOT EXISTS idx_user_auth_tokens_user_purpose_active
    ON public.user_auth_tokens (user_id, purpose, expires_at DESC)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

  CREATE INDEX IF NOT EXISTS idx_user_auth_tokens_expires_at
    ON public.user_auth_tokens (expires_at ASC);

  -- =========================================================================
  -- B. public.investigation_history_account_links
  --    Additive ownership mapping preserving all anonymous history rows intact.
  --    Each anonymous client_session can be linked to at most one user account.
  -- =========================================================================
  CREATE TABLE IF NOT EXISTS public.investigation_history_account_links (
    session_id UUID PRIMARY KEY REFERENCES public.client_sessions(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    source TEXT NOT NULL CHECK (
      source IN ('session_claim', 'new_authenticated_session')
    ),
    linked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );

  CREATE INDEX IF NOT EXISTS idx_history_account_links_user_linked
    ON public.investigation_history_account_links (user_id, linked_at DESC);

  -- =========================================================================
  -- Least-privilege defaults: deny PUBLIC and unrelated runtime/admin roles.
  -- Dedicated control-plane grants live in db/roles/009_user_auth_tokens_grants.sql.
  -- =========================================================================
  REVOKE ALL ON TABLE public.user_auth_tokens FROM PUBLIC;
  REVOKE ALL ON TABLE public.investigation_history_account_links FROM PUBLIC;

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
      EXECUTE format('REVOKE ALL ON TABLE public.user_auth_tokens FROM %I', v_role);
      EXECUTE format('REVOKE ALL ON TABLE public.investigation_history_account_links FROM %I', v_role);
    END IF;
  END LOOP;

  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '016',
    '016_user_auth_tokens_and_history_ownership.sql',
    'Single-use expiring email verification/password reset tokens and additive investigation history account ownership links (014 remains reserved)'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
