-- VERIQ Hybrid Search Infrastructure — Phase 4: Centralized Background Job Queue
-- Additive idempotent PostgreSQL 16+ / Neon PostgreSQL 18.7 migration.
-- Preserves all existing 001..006 tables and schema behavior.
-- Creates public.background_jobs for identity-owned async Search, Investigation,
-- and maintenance operations with atomic claiming, leased worker fencing, retries,
-- exponential backoff next_run_at scheduling, and idempotency deduplication.
--
-- ROLLBACK DOCUMENTATION:
--   To revert this additive migration cleanly in an authorized maintenance window:
--   1. Drain active workers or wait until running leases expire.
--   2. Remove trigger trg_background_jobs_updated_at on public.background_jobs.
--   3. Remove the dependent indexes and relation public.background_jobs via an
--      authorized schema rollback script (preserves public.client_sessions and 001..006).
--   4. DELETE FROM public.schema_migrations WHERE version = '007';

BEGIN;

-- Acquire shared migration advisory lock strictly before schema_migrations checks or DDL
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

DO $$
DECLARE
  v_missing TEXT;
BEGIN
  IF to_regclass('public.schema_migrations') IS NULL
     OR to_regclass('public.client_sessions') IS NULL
     OR to_regprocedure('public.veriq_set_updated_at()') IS NULL
     OR to_regprocedure('pg_catalog.gen_random_uuid()') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply 001..006 migrations (including public.client_sessions) before 007_background_jobs.sql.';
  END IF;

  SELECT string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing
  FROM (VALUES ('001'), ('002'), ('003'), ('004'), ('005'), ('006')) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION
      'Prerequisite schema_migrations versions missing: % — reconcile 001..006 before applying 007.',
      v_missing;
  END IF;
END
$$;

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

DO $$
DECLARE
  v_role TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '007') THEN
    RAISE NOTICE 'Migration 007 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  CREATE TABLE IF NOT EXISTS public.background_jobs (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    job_type TEXT NOT NULL CHECK (job_type IN ('search', 'investigation', 'maintenance')),
    status TEXT NOT NULL DEFAULT 'queued' CHECK (
      status IN ('queued', 'running', 'completed', 'failed', 'cancelled')
    ),
    owner_session_id UUID NOT NULL REFERENCES public.client_sessions(id) ON DELETE CASCADE,
    identity_id UUID NOT NULL,
    identity_kind TEXT NOT NULL DEFAULT 'anonymous_session' CHECK (
      identity_kind IN ('anonymous_session', 'registered_user')
    ),
    idempotency_key TEXT CHECK (
      idempotency_key IS NULL OR length(btrim(idempotency_key)) BETWEEN 1 AND 128
    ),
    request_hash CHAR(64) NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
    payload_json JSONB NOT NULL CHECK (jsonb_typeof(payload_json) = 'object'),
    result_json JSONB CHECK (result_json IS NULL OR jsonb_typeof(result_json) = 'object'),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 20),
    next_run_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    lease_owner TEXT CHECK (
      lease_owner IS NULL OR length(btrim(lease_owner)) BETWEEN 1 AND 128
    ),
    lease_token CHAR(64) CHECK (lease_token IS NULL OR lease_token ~ '^[0-9a-f]{64}$'),
    lease_expires_at TIMESTAMPTZ,
    error_code TEXT CHECK (error_code IS NULL OR length(btrim(error_code)) BETWEEN 1 AND 80),
    error_message TEXT CHECK (error_message IS NULL OR length(error_message) <= 1000),
    cancel_reason TEXT CHECK (cancel_reason IS NULL OR length(cancel_reason) <= 300),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    cancelled_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_background_jobs_attempt_bound CHECK (attempt_count <= max_attempts),
    CONSTRAINT chk_background_jobs_expiry CHECK (expires_at > created_at),
    CONSTRAINT chk_background_jobs_lease_consistency CHECK (
      (lease_owner IS NULL AND lease_token IS NULL AND lease_expires_at IS NULL)
      OR (lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)
    ),
    CONSTRAINT chk_background_jobs_running_requires_lease CHECK (
      status <> 'running'
      OR (lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)
    )
  );

  -- Explicit client idempotency deduplication scoped strictly per owner session + job type
  CREATE UNIQUE INDEX IF NOT EXISTS idx_background_jobs_idempotency_unique
    ON public.background_jobs (owner_session_id, job_type, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

  -- Deduplicate overlapping active duplicate submissions for the same payload hash
  CREATE UNIQUE INDEX IF NOT EXISTS idx_background_jobs_active_dedup
    ON public.background_jobs (owner_session_id, job_type, request_hash)
    WHERE status IN ('queued', 'running');

  -- Atomic claim index for queued jobs whose backoff window has elapsed
  CREATE INDEX IF NOT EXISTS idx_background_jobs_claimable
    ON public.background_jobs (next_run_at ASC, created_at ASC)
    WHERE status = 'queued';

  -- Abandoned job lease recovery scan index
  CREATE INDEX IF NOT EXISTS idx_background_jobs_stale_leases
    ON public.background_jobs (lease_expires_at ASC)
    WHERE status = 'running';

  -- Identity/session listing & expired cleanup indexes
  CREATE INDEX IF NOT EXISTS idx_background_jobs_owner_created
    ON public.background_jobs (owner_session_id, created_at DESC);

  CREATE INDEX IF NOT EXISTS idx_background_jobs_expires_at
    ON public.background_jobs (expires_at ASC);

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
    WHERE tgname = 'trg_background_jobs_updated_at'
      AND tgrelid = 'public.background_jobs'::regclass
  ) THEN
    CREATE TRIGGER trg_background_jobs_updated_at
      BEFORE UPDATE ON public.background_jobs
      FOR EACH ROW
      EXECUTE FUNCTION public.veriq_set_updated_at();
  END IF;

  -- Least-privilege defaults
  REVOKE ALL ON TABLE public.background_jobs FROM PUBLIC;

  FOREACH v_role IN ARRAY ARRAY[
    'veriq_api_ro',
    'veriq_crawler_rw',
    'veriq_backup_ro'
  ]
  LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
      EXECUTE format('REVOKE ALL ON TABLE public.background_jobs FROM %I', v_role);
    END IF;
  END LOOP;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_history') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.background_jobs TO veriq_api_history;
  END IF;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_admin') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.background_jobs TO veriq_api_admin;
  END IF;

  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '007',
    '007_background_jobs.sql',
    'Centralized identity-scoped background_jobs queue table with leasing, idempotency, and backoff'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
