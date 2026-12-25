-- VERIQ Hybrid Search Infrastructure — Phase 5: Unified Durable Event Outbox
-- Additive idempotent PostgreSQL 16+ / Neon PostgreSQL 18.7 migration.
-- Preserves all existing 001..007 tables and schema behavior.
-- Does NOT depend on migration 007 or public.background_jobs so it can deploy
-- cleanly even if 007 is not yet present on a target database, requiring only
-- the 001..006 baseline schema and public.audit_logs.
--
-- ROLLBACK DOCUMENTATION:
--   To revert this additive migration cleanly in an authorized maintenance window:
--   1. Drain active event dispatch workers or wait until processing leases expire.
--   2. Remove trigger trg_domain_events_updated_at on public.domain_events.
--   3. Remove the dependent indexes and relation public.domain_events via an
--      authorized schema rollback script (preserves 001..007 tables).
--   4. DELETE FROM public.schema_migrations WHERE version = '008';

BEGIN;

-- Acquire shared migration advisory lock strictly before schema_migrations checks or DDL
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

DO $$
DECLARE
  v_missing TEXT;
BEGIN
  IF to_regclass('public.schema_migrations') IS NULL
     OR to_regclass('public.audit_logs') IS NULL
     OR to_regprocedure('public.veriq_set_updated_at()') IS NULL
     OR to_regprocedure('pg_catalog.gen_random_uuid()') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply 001..006 migrations (including public.audit_logs) before 008_durable_event_outbox.sql.';
  END IF;

  SELECT string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing
  FROM (VALUES ('001'), ('002'), ('003'), ('004'), ('005'), ('006')) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION
      'Prerequisite schema_migrations versions missing: % — reconcile 001..006 before applying 008.',
      v_missing;
  END IF;
END
$$;

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

DO $$
DECLARE
  v_role TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '008') THEN
    RAISE NOTICE 'Migration 008 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  CREATE TABLE IF NOT EXISTS public.domain_events (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    event_type TEXT NOT NULL CHECK (length(btrim(event_type)) BETWEEN 3 AND 120),
    category TEXT NOT NULL CHECK (
      category IN (
        'identity',
        'session',
        'search',
        'investigation',
        'jobs',
        'history',
        'domain',
        'admin'
      )
    ),
    status TEXT NOT NULL DEFAULT 'created' CHECK (
      status IN ('created', 'processing', 'processed', 'failed')
    ),
    correlation_id TEXT CHECK (
      correlation_id IS NULL OR length(btrim(correlation_id)) BETWEEN 8 AND 128
    ),
    idempotency_key TEXT CHECK (
      idempotency_key IS NULL OR length(btrim(idempotency_key)) BETWEEN 1 AND 128
    ),
    actor TEXT NOT NULL DEFAULT 'system' CHECK (length(btrim(actor)) BETWEEN 1 AND 128),
    identity_id UUID,
    target_type TEXT CHECK (
      target_type IS NULL OR length(btrim(target_type)) BETWEEN 1 AND 64
    ),
    target_id TEXT CHECK (
      target_id IS NULL OR length(btrim(target_id)) BETWEEN 1 AND 160
    ),
    payload_json JSONB NOT NULL CHECK (jsonb_typeof(payload_json) = 'object'),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 20),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    lease_owner TEXT CHECK (
      lease_owner IS NULL OR length(btrim(lease_owner)) BETWEEN 1 AND 128
    ),
    lease_token CHAR(64) CHECK (lease_token IS NULL OR lease_token ~ '^[0-9a-f]{64}$'),
    lease_expires_at TIMESTAMPTZ,
    error_code TEXT CHECK (error_code IS NULL OR length(btrim(error_code)) BETWEEN 1 AND 80),
    error_message TEXT CHECK (error_message IS NULL OR length(error_message) <= 1000),
    processed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_domain_events_attempt_bound CHECK (attempt_count <= max_attempts),
    CONSTRAINT chk_domain_events_lease_consistency CHECK (
      (lease_owner IS NULL AND lease_token IS NULL AND lease_expires_at IS NULL)
      OR (lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)
    ),
    CONSTRAINT chk_domain_events_processing_requires_lease CHECK (
      status <> 'processing'
      OR (lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)
    )
  );

  -- Global unique idempotency protection for non-null idempotency keys
  CREATE UNIQUE INDEX IF NOT EXISTS idx_domain_events_idempotency_unique
    ON public.domain_events (idempotency_key)
    WHERE idempotency_key IS NOT NULL;

  -- Claimable outbox events ordered by next_attempt_at + FIFO created_at
  CREATE INDEX IF NOT EXISTS idx_domain_events_claimable
    ON public.domain_events (next_attempt_at ASC, created_at ASC)
    WHERE status = 'created';

  -- Abandoned lease recovery scan index
  CREATE INDEX IF NOT EXISTS idx_domain_events_stale_leases
    ON public.domain_events (lease_expires_at ASC)
    WHERE status = 'processing';

  -- End-to-end correlation traceability lookup
  CREATE INDEX IF NOT EXISTS idx_domain_events_correlation
    ON public.domain_events (correlation_id, created_at DESC)
    WHERE correlation_id IS NOT NULL;

  -- Operational category inspection
  CREATE INDEX IF NOT EXISTS idx_domain_events_category_created
    ON public.domain_events (category, created_at DESC);

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
    WHERE tgname = 'trg_domain_events_updated_at'
      AND tgrelid = 'public.domain_events'::regclass
  ) THEN
    CREATE TRIGGER trg_domain_events_updated_at
      BEFORE UPDATE ON public.domain_events
      FOR EACH ROW
      EXECUTE FUNCTION public.veriq_set_updated_at();
  END IF;

  -- Least-privilege defaults
  REVOKE ALL ON TABLE public.domain_events FROM PUBLIC;

  FOREACH v_role IN ARRAY ARRAY[
    'veriq_api_ro',
    'veriq_crawler_rw',
    'veriq_backup_ro'
  ]
  LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
      EXECUTE format('REVOKE ALL ON TABLE public.domain_events FROM %I', v_role);
    END IF;
  END LOOP;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_history') THEN
    GRANT SELECT, INSERT, UPDATE ON TABLE public.domain_events TO veriq_api_history;
  END IF;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_admin') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.domain_events TO veriq_api_admin;
  END IF;

  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '008',
    '008_durable_event_outbox.sql',
    'Durable domain_events outbox table with lease fencing, idempotency, backoff, and correlation indexes'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
