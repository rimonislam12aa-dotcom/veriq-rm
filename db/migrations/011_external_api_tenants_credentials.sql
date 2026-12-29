-- VERIQ External B2B Evidence API — Phase 2, Batch 4A.1: External Tenants & API Credentials
-- Additive idempotent PostgreSQL 16+ / Neon PostgreSQL 18.7 migration.
-- Preserves all existing 001..010 tables, triggers, functions, and session behavior.
-- Creates multi-tenant B2B foundation tables:
--   - public.organizations
--   - public.organization_members
--   - public.api_consumers
--   - public.api_credentials
-- Enforces composite (organization_id, consumer_id) and environment integrity,
-- HMAC-SHA-256 secret digest storage only (never plaintext keys), rotation/grace/revocation
-- metadata, and strict least-privilege defaults (no raw keys or sample orgs seeded).
--
-- ROLLBACK DOCUMENTATION:
--   To revert this additive migration cleanly in an authorized maintenance window:
--   1. Drain any external API gateway traffic reading public.api_credentials.
--   2. Remove triggers trg_api_credentials_updated_at, trg_api_consumers_updated_at,
--      trg_organization_members_updated_at, and trg_organizations_updated_at.
--   3. Remove dependent 012 foreign keys/columns if applied, then remove relations in reverse
--      dependency order: public.api_credentials, public.api_consumers,
--      public.organization_members, public.organizations via an authorized rollback script.
--   4. DELETE FROM public.schema_migrations WHERE version = '011';

BEGIN;

-- Acquire shared migration advisory lock strictly before schema_migrations checks or DDL
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

DO $$
DECLARE
  v_missing TEXT;
BEGIN
  IF to_regclass('public.schema_migrations') IS NULL
     OR to_regprocedure('public.veriq_set_updated_at()') IS NULL
     OR to_regprocedure('pg_catalog.gen_random_uuid()') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply 001..010 migrations before 011_external_api_tenants_credentials.sql.';
  END IF;

  SELECT string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing
  FROM (
    VALUES
      ('001'), ('002'), ('003'), ('004'), ('005'),
      ('006'), ('007'), ('008'), ('009'), ('010')
  ) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION
      'Prerequisite schema_migrations versions missing: % — reconcile 001..010 before applying 011.',
      v_missing;
  END IF;
END
$$;

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

DO $$
DECLARE
  v_role TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '011') THEN
    RAISE NOTICE 'Migration 011 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  -- 1. External B2B tenant organizations
  CREATE TABLE IF NOT EXISTS public.organizations (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE CHECK (
      slug ~ '^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$'
    ),
    name TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 160),
    status TEXT NOT NULL DEFAULT 'active' CHECK (
      status IN ('active', 'suspended', 'offboarded')
    ),
    plan_tier TEXT NOT NULL DEFAULT 'pilot' CHECK (
      plan_tier IN ('pilot', 'newsroom', 'research', 'enterprise')
    ),
    rate_limit_rpm INTEGER NOT NULL DEFAULT 60 CHECK (rate_limit_rpm BETWEEN 1 AND 100000),
    burst_limit INTEGER NOT NULL DEFAULT 15 CHECK (burst_limit BETWEEN 1 AND 100000),
    concurrency_limit INTEGER NOT NULL DEFAULT 5 CHECK (concurrency_limit BETWEEN 1 AND 10000),
    daily_quota INTEGER NOT NULL DEFAULT 1000 CHECK (daily_quota BETWEEN 1 AND 10000000),
    monthly_unit_quota INTEGER NOT NULL DEFAULT 30000 CHECK (monthly_unit_quota BETWEEN 1 AND 1000000000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );

  CREATE INDEX IF NOT EXISTS idx_organizations_status
    ON public.organizations (status, created_at DESC);

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
    WHERE tgname = 'trg_organizations_updated_at'
      AND tgrelid = 'public.organizations'::regclass
  ) THEN
    CREATE TRIGGER trg_organizations_updated_at
      BEFORE UPDATE ON public.organizations
      FOR EACH ROW
      EXECUTE FUNCTION public.veriq_set_updated_at();
  END IF;

  -- 2. Organization membership records (internal user_id, external SSO subject, or hashed email; zero plaintext emails/secrets)
  CREATE TABLE IF NOT EXISTS public.organization_members (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id UUID,
    auth_provider TEXT CHECK (
      auth_provider IS NULL OR auth_provider ~ '^[a-z0-9._-]{2,40}$'
    ),
    external_subject TEXT CHECK (
      external_subject IS NULL OR length(btrim(external_subject)) BETWEEN 1 AND 255
    ),
    member_email_sha256 CHAR(64) CHECK (
      member_email_sha256 IS NULL OR member_email_sha256 ~ '^[0-9a-f]{64}$'
    ),
    display_name TEXT NOT NULL CHECK (length(btrim(display_name)) BETWEEN 1 AND 120),
    role TEXT NOT NULL DEFAULT 'member' CHECK (
      role IN ('owner', 'admin', 'developer', 'analyst', 'member', 'viewer')
    ),
    status TEXT NOT NULL DEFAULT 'active' CHECK (
      status IN ('invited', 'active', 'suspended', 'removed')
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_organization_members_external_identity_pair CHECK (
      (auth_provider IS NULL AND external_subject IS NULL)
      OR (auth_provider IS NOT NULL AND external_subject IS NOT NULL)
    ),
    CONSTRAINT chk_organization_members_identity_present CHECK (
      user_id IS NOT NULL
      OR external_subject IS NOT NULL
      OR member_email_sha256 IS NOT NULL
    )
  );

  CREATE UNIQUE INDEX IF NOT EXISTS idx_organization_members_org_user
    ON public.organization_members (organization_id, user_id)
    WHERE user_id IS NOT NULL;

  CREATE UNIQUE INDEX IF NOT EXISTS idx_organization_members_org_external_subject
    ON public.organization_members (organization_id, auth_provider, external_subject)
    WHERE auth_provider IS NOT NULL AND external_subject IS NOT NULL;

  CREATE UNIQUE INDEX IF NOT EXISTS idx_organization_members_org_email_hash
    ON public.organization_members (organization_id, member_email_sha256)
    WHERE member_email_sha256 IS NOT NULL;

  CREATE INDEX IF NOT EXISTS idx_organization_members_org_status
    ON public.organization_members (organization_id, status, role);

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
    WHERE tgname = 'trg_organization_members_updated_at'
      AND tgrelid = 'public.organization_members'::regclass
  ) THEN
    CREATE TRIGGER trg_organization_members_updated_at
      BEFORE UPDATE ON public.organization_members
      FOR EACH ROW
      EXECUTE FUNCTION public.veriq_set_updated_at();
  END IF;

  -- 3. Logical API consumers (scoped strictly per organization + environment)
  CREATE TABLE IF NOT EXISTS public.api_consumers (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 160),
    environment TEXT NOT NULL CHECK (environment IN ('live', 'test')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (
      status IN ('active', 'disabled')
    ),
    description TEXT CHECK (description IS NULL OR length(description) <= 500),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_api_consumers_org_id UNIQUE (organization_id, id),
    CONSTRAINT uq_api_consumers_org_id_env UNIQUE (organization_id, id, environment),
    CONSTRAINT uq_api_consumers_org_env_name UNIQUE (organization_id, environment, name)
  );

  CREATE INDEX IF NOT EXISTS idx_api_consumers_org_env_status
    ON public.api_consumers (organization_id, environment, status);

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
    WHERE tgname = 'trg_api_consumers_updated_at'
      AND tgrelid = 'public.api_consumers'::regclass
  ) THEN
    CREATE TRIGGER trg_api_consumers_updated_at
      BEFORE UPDATE ON public.api_consumers
      FOR EACH ROW
      EXECUTE FUNCTION public.veriq_set_updated_at();
  END IF;

  -- 4. API credentials (HMAC-SHA-256 keyed digests only; composite FK prevents cross-org/env linkage)
  CREATE TABLE IF NOT EXISTS public.api_credentials (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    consumer_id UUID NOT NULL,
    environment TEXT NOT NULL CHECK (environment IN ('live', 'test')),
    public_key_id TEXT NOT NULL UNIQUE CHECK (public_key_id ~ '^[A-Za-z0-9_-]{8,64}$'),
    key_prefix TEXT NOT NULL UNIQUE CHECK (
      key_prefix ~ '^veriq_(live|test)_[A-Za-z0-9_-]{8,32}$'
    ),
    secret_hmac_sha256 CHAR(64) NOT NULL UNIQUE CHECK (secret_hmac_sha256 ~ '^[0-9a-f]{64}$'),
    pepper_version INTEGER NOT NULL DEFAULT 1 CHECK (pepper_version >= 1),
    scopes TEXT[] NOT NULL DEFAULT ARRAY['evidence:verify', 'evidence:read']::TEXT[]
      CHECK (cardinality(scopes) >= 1),
    status TEXT NOT NULL DEFAULT 'active' CHECK (
      status IN ('active', 'rotating', 'revoked', 'expired')
    ),
    rotated_from_id UUID REFERENCES public.api_credentials(id) ON DELETE SET NULL,
    grace_expires_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT CHECK (
      revocation_reason IS NULL OR length(btrim(revocation_reason)) BETWEEN 1 AND 300
    ),
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_api_credentials_org_id UNIQUE (organization_id, id),
    CONSTRAINT fk_api_credentials_org_consumer
      FOREIGN KEY (organization_id, consumer_id)
      REFERENCES public.api_consumers(organization_id, id)
      ON DELETE CASCADE,
    CONSTRAINT fk_api_credentials_org_consumer_env
      FOREIGN KEY (organization_id, consumer_id, environment)
      REFERENCES public.api_consumers(organization_id, id, environment)
      ON DELETE CASCADE,
    CONSTRAINT chk_api_credentials_prefix_matches_env CHECK (
      (environment = 'live' AND key_prefix LIKE 'veriq_live_%')
      OR (environment = 'test' AND key_prefix LIKE 'veriq_test_%')
    ),
    CONSTRAINT chk_api_credentials_not_self_rotated CHECK (
      rotated_from_id IS NULL OR rotated_from_id <> id
    ),
    CONSTRAINT chk_api_credentials_grace_window CHECK (
      grace_expires_at IS NULL OR grace_expires_at > created_at
    ),
    CONSTRAINT chk_api_credentials_expiry CHECK (
      expires_at IS NULL OR expires_at > created_at
    ),
    CONSTRAINT chk_api_credentials_revoked_state CHECK (
      (status <> 'revoked' AND revoked_at IS NULL)
      OR (status = 'revoked' AND revoked_at IS NOT NULL)
    )
  );

  CREATE INDEX IF NOT EXISTS idx_api_credentials_org_consumer
    ON public.api_credentials (organization_id, consumer_id, status);

  CREATE INDEX IF NOT EXISTS idx_api_credentials_active_hmac
    ON public.api_credentials (secret_hmac_sha256)
    WHERE status IN ('active', 'rotating') AND revoked_at IS NULL;

  CREATE INDEX IF NOT EXISTS idx_api_credentials_expires_at
    ON public.api_credentials (expires_at ASC)
    WHERE expires_at IS NOT NULL;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
    WHERE tgname = 'trg_api_credentials_updated_at'
      AND tgrelid = 'public.api_credentials'::regclass
  ) THEN
    CREATE TRIGGER trg_api_credentials_updated_at
      BEFORE UPDATE ON public.api_credentials
      FOR EACH ROW
      EXECUTE FUNCTION public.veriq_set_updated_at();
  END IF;

  -- Least-privilege defaults: deny PUBLIC and all unrelated existing runtime/crawler/backup roles
  REVOKE ALL ON TABLE public.organizations FROM PUBLIC;
  REVOKE ALL ON TABLE public.organization_members FROM PUBLIC;
  REVOKE ALL ON TABLE public.api_consumers FROM PUBLIC;
  REVOKE ALL ON TABLE public.api_credentials FROM PUBLIC;

  FOREACH v_role IN ARRAY ARRAY[
    'veriq_api_ro',
    'veriq_crawler_rw',
    'veriq_api_admin',
    'veriq_api_history',
    'veriq_backup_ro'
  ]
  LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
      EXECUTE format('REVOKE ALL ON TABLE public.organizations FROM %I', v_role);
      EXECUTE format('REVOKE ALL ON TABLE public.organization_members FROM %I', v_role);
      EXECUTE format('REVOKE ALL ON TABLE public.api_consumers FROM %I', v_role);
      EXECUTE format('REVOKE ALL ON TABLE public.api_credentials FROM %I', v_role);
    END IF;
  END LOOP;

  -- Preserve minimal gateway read + last_used_at update if veriq_api_gateway is already provisioned
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_gateway') THEN
    EXECUTE 'GRANT SELECT ON TABLE public.organizations TO veriq_api_gateway';
    EXECUTE 'GRANT SELECT ON TABLE public.api_consumers TO veriq_api_gateway';
    EXECUTE 'GRANT SELECT ON TABLE public.api_credentials TO veriq_api_gateway';
    EXECUTE 'GRANT UPDATE (last_used_at) ON TABLE public.api_credentials TO veriq_api_gateway';
  END IF;

  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '011',
    '011_external_api_tenants_credentials.sql',
    'External B2B API organizations, members, consumers, and HMAC-SHA-256 credentials'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
