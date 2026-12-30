-- VERIQ External B2B Evidence API — Phase 2, Batch 4C.1: Distributed API Runtime Storage
-- Additive idempotent PostgreSQL 16+ / Neon PostgreSQL 18.7 migration.
-- Preserves all existing 001..012 tables, constraints, triggers, and role behavior.
-- Creates isolated multi-instance runtime tables:
--   - public.api_rate_limit_buckets   (atomic tenant/env/credential window counters)
--   - public.api_concurrency_leases   (bounded, expiring tenant/env concurrency leases)
--   - public.api_usage_events         (append-only idempotent API usage metering events)
--
-- ROLLBACK DOCUMENTATION:
--   To revert this additive migration cleanly in an authorized maintenance window:
--   1. Drain external API gateway traffic or switch to maintenance/fail-closed mode.
--   2. Remove trigger trg_api_rate_limit_buckets_updated_at.
--   3. Remove relations in reverse dependency order via an authorized rollback script:
--      public.api_usage_events, public.api_concurrency_leases, public.api_rate_limit_buckets.
--   4. DELETE FROM public.schema_migrations WHERE version = '013';

BEGIN;

-- Acquire shared migration advisory lock strictly before schema_migrations checks or DDL
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

DO $$
DECLARE
  v_missing TEXT;
BEGIN
  IF to_regclass('public.schema_migrations') IS NULL
     OR to_regclass('public.organizations') IS NULL
     OR to_regclass('public.api_consumers') IS NULL
     OR to_regclass('public.api_credentials') IS NULL
     OR to_regprocedure('public.veriq_set_updated_at()') IS NULL
     OR to_regprocedure('pg_catalog.gen_random_uuid()') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply 001..012 migrations before 013_distributed_api_runtime_storage.sql.';
  END IF;

  SELECT string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing
  FROM (
    VALUES
      ('001'), ('002'), ('003'), ('004'), ('005'), ('006'),
      ('007'), ('008'), ('009'), ('010'), ('011'), ('012')
  ) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION
      'Prerequisite schema_migrations versions missing: % — reconcile 001..012 before applying 013.',
      v_missing;
  END IF;
END
$$;

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

DO $$
DECLARE
  v_role TEXT;
  v_tbl TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '013') THEN
    RAISE NOTICE 'Migration 013 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  -- =========================================================================
  -- 1. Atomic distributed rate-limit window buckets
  --    Deterministic floored window_start allows single-statement atomic UPSERT
  --    across concurrent app instances without lost updates or over-admission.
  -- =========================================================================
  CREATE TABLE IF NOT EXISTS public.api_rate_limit_buckets (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    environment TEXT NOT NULL CHECK (environment IN ('live', 'test')),
    bucket_key TEXT NOT NULL CHECK (length(btrim(bucket_key)) BETWEEN 1 AND 180),
    window_kind TEXT NOT NULL CHECK (
      window_kind IN ('rpm', 'burst', 'daily', 'credential_rpm')
    ),
    window_start TIMESTAMPTZ NOT NULL,
    window_end TIMESTAMPTZ NOT NULL,
    request_count INTEGER NOT NULL DEFAULT 0 CHECK (request_count >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_api_rate_limit_buckets_scope_window
      UNIQUE (organization_id, environment, bucket_key, window_start),
    CONSTRAINT chk_api_rate_limit_buckets_window_bounds
      CHECK (window_end > window_start)
  );

  CREATE INDEX IF NOT EXISTS idx_api_rate_limit_buckets_org_env_kind
    ON public.api_rate_limit_buckets (organization_id, environment, window_kind, window_end DESC);

  CREATE INDEX IF NOT EXISTS idx_api_rate_limit_buckets_window_end
    ON public.api_rate_limit_buckets (window_end ASC);

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
    WHERE tgname = 'trg_api_rate_limit_buckets_updated_at'
      AND tgrelid = 'public.api_rate_limit_buckets'::regclass
  ) THEN
    CREATE TRIGGER trg_api_rate_limit_buckets_updated_at
      BEFORE UPDATE ON public.api_rate_limit_buckets
      FOR EACH ROW
      EXECUTE FUNCTION public.veriq_set_updated_at();
  END IF;

  -- =========================================================================
  -- 2. Expiring tenant/environment concurrency leases
  --    Composite FK targets public.api_credentials(organization_id, id)
  --    (verified in migration 011 uq_api_credentials_org_id).
  -- =========================================================================
  CREATE TABLE IF NOT EXISTS public.api_concurrency_leases (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    environment TEXT NOT NULL CHECK (environment IN ('live', 'test')),
    credential_id UUID NOT NULL,
    lease_owner TEXT CHECK (
      lease_owner IS NULL OR length(btrim(lease_owner)) BETWEEN 1 AND 128
    ),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_api_concurrency_leases_org_credential
      FOREIGN KEY (organization_id, credential_id)
      REFERENCES public.api_credentials(organization_id, id)
      ON DELETE CASCADE,
    CONSTRAINT chk_api_concurrency_leases_expiry
      CHECK (expires_at > created_at)
  );

  CREATE INDEX IF NOT EXISTS idx_api_concurrency_leases_org_env_expires
    ON public.api_concurrency_leases (organization_id, environment, expires_at DESC);

  CREATE INDEX IF NOT EXISTS idx_api_concurrency_leases_expires_at
    ON public.api_concurrency_leases (expires_at ASC);

  CREATE INDEX IF NOT EXISTS idx_api_concurrency_leases_org_cred
    ON public.api_concurrency_leases (organization_id, credential_id);

  -- =========================================================================
  -- 3. Append-only idempotent API usage metering events
  --    Stores sanitized operational counters ONLY (never secrets, digests, or claims).
  --    Column-specific ON DELETE SET NULL preserves historical usage rows if a
  --    consumer or credential is later removed while keeping organization_id NOT NULL.
  -- =========================================================================
  CREATE TABLE IF NOT EXISTS public.api_usage_events (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    environment TEXT NOT NULL CHECK (environment IN ('live', 'test')),
    consumer_id UUID,
    credential_id UUID,
    event_idempotency_key TEXT NOT NULL CHECK (
      length(btrim(event_idempotency_key)) BETWEEN 1 AND 160
    ),
    endpoint TEXT NOT NULL CHECK (length(btrim(endpoint)) BETWEEN 1 AND 128),
    http_method TEXT NOT NULL CHECK (http_method ~ '^[A-Z]{3,10}$'),
    status_code INTEGER NOT NULL CHECK (status_code BETWEEN 100 AND 599),
    duration_ms INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    units INTEGER NOT NULL DEFAULT 1 CHECK (units >= 0),
    request_metadata JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (
      jsonb_typeof(request_metadata) = 'object'
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_api_usage_events_org_env_idem
      UNIQUE (organization_id, environment, event_idempotency_key),
    CONSTRAINT fk_api_usage_events_org_consumer
      FOREIGN KEY (organization_id, consumer_id)
      REFERENCES public.api_consumers(organization_id, id)
      ON DELETE SET NULL (consumer_id),
    CONSTRAINT fk_api_usage_events_org_credential
      FOREIGN KEY (organization_id, credential_id)
      REFERENCES public.api_credentials(organization_id, id)
      ON DELETE SET NULL (credential_id)
  );

  CREATE INDEX IF NOT EXISTS idx_api_usage_events_org_env_created
    ON public.api_usage_events (organization_id, environment, created_at DESC);

  CREATE INDEX IF NOT EXISTS idx_api_usage_events_org_cred_created
    ON public.api_usage_events (organization_id, credential_id, created_at DESC)
    WHERE credential_id IS NOT NULL;

  CREATE INDEX IF NOT EXISTS idx_api_usage_events_org_env_endpoint
    ON public.api_usage_events (organization_id, environment, endpoint, created_at DESC);

  -- =========================================================================
  -- Least-privilege defaults: deny PUBLIC and all unrelated existing roles
  -- =========================================================================
  FOREACH v_tbl IN ARRAY ARRAY[
    'public.api_rate_limit_buckets',
    'public.api_concurrency_leases',
    'public.api_usage_events'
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
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
        EXECUTE format('REVOKE ALL ON TABLE %s FROM %I', v_tbl, v_role);
      END IF;
    END LOOP;
  END LOOP;

  -- Preserve minimal additive runtime grants if veriq_api_gateway already exists
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_gateway') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.api_rate_limit_buckets TO veriq_api_gateway';
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.api_concurrency_leases TO veriq_api_gateway';
    EXECUTE 'GRANT SELECT, INSERT ON TABLE public.api_usage_events TO veriq_api_gateway';
  END IF;

  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '013',
    '013_distributed_api_runtime_storage.sql',
    'Distributed API rate-limit buckets, concurrency leases, and idempotent append-only usage events'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
