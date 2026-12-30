-- VERIQ — Batch 4C.3.9: End-User Identity & API Key Ownership Database Foundation
-- Additive idempotent PostgreSQL 16+ / Neon PostgreSQL 18.7 migration.
--
-- MIGRATION SEQUENCING NOTE (014 RESERVED — NOT SKIPPED, NOT REINTERPRETED):
--   Migration version `014` is reserved by:
--     docs/MIGRATION_014_IDEMPOTENCY_ENVIRONMENT_SPEC.md
--   (environment-scoped public.api_idempotency_keys; SQL intentionally deferred).
--   `scripts/run-migrations.ts` tracks applied versions as a set (REQUIRED_VERSIONS = 001..013)
--   and does NOT require contiguous version numbering before applying 015.
--   Schema 015 has ZERO dependency on Migration 014:
--     - 014 targets public.api_idempotency_keys (+ archival table).
--     - 015 targets public.users, public.user_sessions, public.organization_members,
--       and additive nullable ownership/label columns on public.api_credentials.
--   Therefore, 015 requires ONLY 001..013 in public.schema_migrations. When 014 is later
--   authored and authorized, the migration runner will apply 014 and skip already-applied 015.
--
-- UUID GENERATION CONVENTION:
--   Matches migrations 006..013: UUID primary keys default to pg_catalog.gen_random_uuid(),
--   while application writers may supply explicit UUIDv7 values.
--
-- COMPOSITE ORGANIZATION-MEMBERSHIP FOREIGN KEY DESIGN REVIEW:
--   A composite FK api_credentials(organization_id, owner_user_id) ->
--   organization_members(organization_id, user_id) is deliberately NOT added because:
--     1. A FK only proves row existence — it does NOT verify status = 'active' or role.
--     2. ON DELETE CASCADE would dangerously auto-delete active/revoked credentials and
--        destroy audit history; ON DELETE SET NULL(owner_user_id) would violate
--        chk_api_credentials_owner_provenance for registered_user keys; ON DELETE RESTRICT
--        could block legitimate historical membership cleanup without improving runtime authz.
--     3. Migration 011 already enforces uniqueness via partial unique index
--        idx_organization_members_org_user (organization_id, user_id) WHERE user_id IS NOT NULL.
--   Instead, owner_user_id references public.users(id) ON DELETE RESTRICT (no cascading
--   deletion of credentials), and the application control plane MUST enforce active
--   organization_members status + role checks transactionally on every create/rotate/revoke/
--   rename call and revoke owned keys atomically when a member is suspended or removed.
--
-- ROLLBACK DOCUMENTATION & LIMITATIONS:
--   1. Do NOT execute while application instances read/write public.users,
--      public.user_sessions, or the new public.api_credentials columns.
--   2. IRREVERSIBLE DATA LOSS WARNING: Once users register, sign in, or create owned/labeled
--      API keys, dropping public.users, public.user_sessions, owner_user_id,
--      created_by_user_id, created_by_actor_kind, or label permanently destroys user accounts,
--      session state, ownership lineage, and key names. Always take a Neon branch snapshot /
--      PITR restore point and logical pg_dump -Fc backup before attempting downgrade.
--   3. Before any authorized downgrade in a maintenance window:
--      a. Revoke all active/rotating credentials where created_by_actor_kind = 'registered_user'
--         or owner_user_id IS NOT NULL so no unowned active keys remain after rollback.
--      b. Remove trigger trg_users_updated_at.
--      c. Drop added indexes and constraints on public.api_credentials and
--         public.organization_members without CASCADE.
--      d. Drop added columns (label, created_by_actor_kind, created_by_user_id, owner_user_id)
--         from public.api_credentials without CASCADE.
--      e. Drop public.user_sessions then public.users without CASCADE.
--      f. DELETE FROM public.schema_migrations WHERE version = '015';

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
     OR to_regclass('public.organizations') IS NULL
     OR to_regclass('public.organization_members') IS NULL
     OR to_regclass('public.api_consumers') IS NULL
     OR to_regclass('public.api_credentials') IS NULL
     OR to_regprocedure('public.veriq_set_updated_at()') IS NULL
     OR to_regprocedure('pg_catalog.gen_random_uuid()') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply 001..013 migrations before 015_end_user_identity_and_api_key_ownership.sql.';
  END IF;

  -- Explicitly require 001..013 ONLY (014 remains reserved/deferred with zero schema overlap)
  SELECT string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing
  FROM (
    VALUES
      ('001'), ('002'), ('003'), ('004'), ('005'), ('006'),
      ('007'), ('008'), ('009'), ('010'), ('011'), ('012'), ('013')
  ) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION
      'Prerequisite schema_migrations versions missing: % — reconcile 001..013 before applying 015.',
      v_missing;
  END IF;
END
$$;

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

DO $$
DECLARE
  v_orphan_member_users BIGINT;
  v_dup_member_users BIGINT;
  v_role TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '015') THEN
    RAISE NOTICE 'Migration 015 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  -- =========================================================================
  -- A. public.users — Registered end-user accounts (never plaintext passwords)
  --    Accepts both VERIQ's existing scrypt$<saltHex>$<derivedHex> format
  --    (server/adminAuth.ts) and standard PHC $scrypt$/$argon2id$ hashes.
  -- =========================================================================
  CREATE TABLE IF NOT EXISTS public.users (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    email_normalized TEXT NOT NULL UNIQUE CHECK (
      email_normalized = lower(btrim(email_normalized))
      AND length(email_normalized) BETWEEN 3 AND 254
      AND email_normalized ~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$'
    ),
    email_verified_at TIMESTAMPTZ,
    password_hash TEXT NOT NULL CHECK (
      length(btrim(password_hash)) BETWEEN 32 AND 512
      AND (
        password_hash ~ '^scrypt\$[0-9a-fA-F]{16,128}\$[0-9a-fA-F]{32,256}$'
        OR password_hash ~ '^\$(?:scrypt|argon2id)\$[^[:space:]]+$'
      )
    ),
    display_name TEXT NOT NULL CHECK (length(btrim(display_name)) BETWEEN 1 AND 120),
    status TEXT NOT NULL DEFAULT 'active' CHECK (
      status IN ('active', 'suspended', 'disabled')
    ),
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_users_email_verified_after_creation
      CHECK (email_verified_at IS NULL OR email_verified_at >= created_at),
    CONSTRAINT chk_users_last_login_after_creation
      CHECK (last_login_at IS NULL OR last_login_at >= created_at)
  );

  CREATE INDEX IF NOT EXISTS idx_users_status_created
    ON public.users (status, created_at DESC);

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger
    WHERE tgname = 'trg_users_updated_at'
      AND tgrelid = 'public.users'::regclass
  ) THEN
    CREATE TRIGGER trg_users_updated_at
      BEFORE UPDATE ON public.users
      FOR EACH ROW
      EXECUTE FUNCTION public.veriq_set_updated_at();
  END IF;

  -- =========================================================================
  -- B. public.user_sessions — Authenticated end-user sessions
  --    Kept strictly separate from anonymous public.client_sessions.
  --    Stores SHA-256 session token digest only (never plaintext tokens).
  -- =========================================================================
  CREATE TABLE IF NOT EXISTS public.user_sessions (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    token_sha256 CHAR(64) NOT NULL UNIQUE CHECK (
      token_sha256 ~ '^[0-9a-f]{64}$'
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT chk_user_sessions_expiry
      CHECK (expires_at > created_at),
    CONSTRAINT chk_user_sessions_last_seen_after_creation
      CHECK (last_seen_at >= created_at),
    CONSTRAINT chk_user_sessions_revoked_after_creation
      CHECK (revoked_at IS NULL OR revoked_at >= created_at)
  );

  CREATE INDEX IF NOT EXISTS idx_user_sessions_user_active
    ON public.user_sessions (user_id, expires_at DESC)
    WHERE revoked_at IS NULL;

  CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at
    ON public.user_sessions (expires_at ASC);

  -- =========================================================================
  -- C. public.organization_members — Preflight integrity checks & user FK
  --    Never deletes or silently rewrites existing membership rows.
  --    Fails closed (aborts transaction atomically) if orphaned non-null
  --    user_id rows or duplicate (organization_id, user_id) pairs exist.
  -- =========================================================================
  SELECT COUNT(*)
    INTO v_orphan_member_users
  FROM public.organization_members om
  WHERE om.user_id IS NOT NULL
    AND NOT EXISTS (
      SELECT 1 FROM public.users u WHERE u.id = om.user_id
    );

  IF v_orphan_member_users > 0 THEN
    RAISE EXCEPTION
      'Preflight failed: % organization_members row(s) contain non-null user_id values without matching public.users rows. Reconcile manually without deleting data before applying fk_organization_members_user_id.',
      v_orphan_member_users;
  END IF;

  SELECT COUNT(*)
    INTO v_dup_member_users
  FROM (
    SELECT organization_id, user_id
    FROM public.organization_members
    WHERE user_id IS NOT NULL
    GROUP BY organization_id, user_id
    HAVING COUNT(*) > 1
  ) dup;

  IF v_dup_member_users > 0 THEN
    RAISE EXCEPTION
      'Preflight failed: % duplicate (organization_id, user_id) pair(s) found in public.organization_members. Reconcile manually before applying Migration 015.',
      v_dup_member_users;
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
    WHERE conname = 'fk_organization_members_user_id'
      AND conrelid = 'public.organization_members'::regclass
  ) THEN
    -- ON DELETE RESTRICT preserves org membership/audit history (use status='removed' for offboarding)
    ALTER TABLE public.organization_members
      ADD CONSTRAINT fk_organization_members_user_id
      FOREIGN KEY (user_id)
      REFERENCES public.users(id)
      ON DELETE RESTRICT;
  END IF;

  CREATE INDEX IF NOT EXISTS idx_organization_members_user_status
    ON public.organization_members (user_id, status, organization_id)
    WHERE user_id IS NOT NULL;

  -- =========================================================================
  -- D. public.api_credentials — Additive nullable ownership & label fields
  --    Preserves all existing crawler_admin-issued credentials unchanged:
  --      created_by_actor_kind = 'crawler_admin'
  --      owner_user_id = NULL, created_by_user_id = NULL, label = NULL
  --    No cascading deletion of active or revoked credentials.
  -- =========================================================================
  ALTER TABLE public.api_credentials
    ADD COLUMN IF NOT EXISTS owner_user_id UUID;

  ALTER TABLE public.api_credentials
    ADD COLUMN IF NOT EXISTS created_by_user_id UUID;

  ALTER TABLE public.api_credentials
    ADD COLUMN IF NOT EXISTS created_by_actor_kind TEXT NOT NULL DEFAULT 'crawler_admin';

  ALTER TABLE public.api_credentials
    ADD COLUMN IF NOT EXISTS label TEXT;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
    WHERE conname = 'fk_api_credentials_owner_user'
      AND conrelid = 'public.api_credentials'::regclass
  ) THEN
    -- ON DELETE RESTRICT prevents silently creating unowned active keys or cascading deletions
    ALTER TABLE public.api_credentials
      ADD CONSTRAINT fk_api_credentials_owner_user
      FOREIGN KEY (owner_user_id)
      REFERENCES public.users(id)
      ON DELETE RESTRICT;
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
    WHERE conname = 'fk_api_credentials_created_by_user'
      AND conrelid = 'public.api_credentials'::regclass
  ) THEN
    -- ON DELETE RESTRICT preserves creator audit provenance and avoids conflicting with
    -- chk_api_credentials_owner_provenance (registered_user requires created_by_user_id IS NOT NULL).
    ALTER TABLE public.api_credentials
      ADD CONSTRAINT fk_api_credentials_created_by_user
      FOREIGN KEY (created_by_user_id)
      REFERENCES public.users(id)
      ON DELETE RESTRICT;
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
    WHERE conname = 'chk_api_credentials_actor_kind'
      AND conrelid = 'public.api_credentials'::regclass
  ) THEN
    ALTER TABLE public.api_credentials
      ADD CONSTRAINT chk_api_credentials_actor_kind
      CHECK (created_by_actor_kind IN ('crawler_admin', 'registered_user'));
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
    WHERE conname = 'chk_api_credentials_owner_provenance'
      AND conrelid = 'public.api_credentials'::regclass
  ) THEN
    -- crawler_admin keys have created_by_user_id IS NULL (and may optionally assign owner_user_id).
    -- registered_user keys MUST have both verifiable owner_user_id AND created_by_user_id.
    ALTER TABLE public.api_credentials
      ADD CONSTRAINT chk_api_credentials_owner_provenance
      CHECK (
        (created_by_actor_kind = 'crawler_admin' AND created_by_user_id IS NULL)
        OR (
          created_by_actor_kind = 'registered_user'
          AND owner_user_id IS NOT NULL
          AND created_by_user_id IS NOT NULL
        )
      );
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
    WHERE conname = 'chk_api_credentials_label_valid'
      AND conrelid = 'public.api_credentials'::regclass
  ) THEN
    ALTER TABLE public.api_credentials
      ADD CONSTRAINT chk_api_credentials_label_valid
      CHECK (label IS NULL OR length(btrim(label)) BETWEEN 1 AND 80);
  END IF;

  CREATE INDEX IF NOT EXISTS idx_api_credentials_owner_org_status
    ON public.api_credentials (owner_user_id, organization_id, status, created_at DESC)
    WHERE owner_user_id IS NOT NULL;

  CREATE UNIQUE INDEX IF NOT EXISTS idx_api_credentials_org_owner_label_active_unique
    ON public.api_credentials (organization_id, owner_user_id, lower(btrim(label)))
    WHERE owner_user_id IS NOT NULL
      AND label IS NOT NULL
      AND status IN ('active', 'rotating');

  -- =========================================================================
  -- Least-privilege defaults: deny PUBLIC and ALL existing runtime/admin roles
  -- on new identity tables. Do NOT expand veriq_api_gateway permissions.
  -- Dedicated veriq_api_control_plane grants live exclusively in:
  --   db/roles/008_user_auth_and_control_plane_grants.sql
  -- =========================================================================
  REVOKE ALL ON TABLE public.users FROM PUBLIC;
  REVOKE ALL ON TABLE public.user_sessions FROM PUBLIC;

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
      EXECUTE format('REVOKE ALL ON TABLE public.users FROM %I', v_role);
      EXECUTE format('REVOKE ALL ON TABLE public.user_sessions FROM %I', v_role);
    END IF;
  END LOOP;

  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '015',
    '015_end_user_identity_and_api_key_ownership.sql',
    'Registered end-user accounts, separate user_sessions, organization_members user FK, and additive api_credentials ownership/label columns (014 remains reserved)'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
