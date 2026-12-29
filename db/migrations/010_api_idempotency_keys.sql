-- VERIQ Dedicated Evidence Verification API — Phase 2, Batch 3: Durable HTTP Idempotency
-- Additive idempotent PostgreSQL 16+ / Neon PostgreSQL 18.7 migration.
-- Preserves all existing 001..009 tables and schema behavior.
-- Creates public.api_idempotency_keys scoped strictly per authenticated owner_session_id,
-- http_method, endpoint, and idempotency_key for safe replay, conflict detection (409),
-- concurrent duplicate blocking, and TTL cleanup.
--
-- ROLLBACK DOCUMENTATION:
--   To revert this additive migration cleanly in an authorized maintenance window:
--   1. Drain active API requests writing to public.api_idempotency_keys.
--   2. Remove trigger trg_api_idempotency_keys_updated_at on public.api_idempotency_keys.
--   3. Remove the dependent indexes and relation public.api_idempotency_keys via an
--      authorized schema rollback script (preserves public.client_sessions and 001..009).
--   4. DELETE FROM public.schema_migrations WHERE version = '010';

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
      'Prerequisites missing: apply 001..009 migrations (including public.client_sessions) before 010_api_idempotency_keys.sql.';
  END IF;

  SELECT string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing
  FROM (VALUES ('001'), ('002'), ('003'), ('004'), ('005'), ('006'), ('007'), ('008'), ('009')) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION
      'Prerequisite schema_migrations versions missing: % — reconcile 001..009 before applying 010.',
      v_missing;
  END IF;
END
$$;

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

DO $$
DECLARE
  v_role TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '010') THEN
    RAISE NOTICE 'Migration 010 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  -- Durable HTTP idempotency ledger isolated strictly per authenticated owner_session_id
  CREATE TABLE IF NOT EXISTS public.api_idempotency_keys (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    owner_session_id UUID NOT NULL REFERENCES public.client_sessions(id) ON DELETE CASCADE,
    http_method TEXT NOT NULL CHECK (http_method IN ('POST', 'PUT', 'PATCH', 'DELETE')),
    endpoint TEXT NOT NULL CHECK (length(btrim(endpoint)) BETWEEN 1 AND 200),
    idempotency_key TEXT NOT NULL CHECK (
      length(btrim(idempotency_key)) BETWEEN 1 AND 128
      AND idempotency_key ~ '^[A-Za-z0-9._:-]+$'
    ),
    request_hash CHAR(64) NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
    status TEXT NOT NULL DEFAULT 'in_progress' CHECK (
      status IN ('in_progress', 'completed', 'failed')
    ),
    response_status_code INTEGER CHECK (
      response_status_code IS NULL OR (response_status_code BETWEEN 100 AND 599)
    ),
    response_body_json JSONB CHECK (
      response_body_json IS NULL OR jsonb_typeof(response_body_json) = 'object'
    ),
    response_headers_json JSONB CHECK (
      response_headers_json IS NULL OR jsonb_typeof(response_headers_json) = 'object'
    ),
    failure_code TEXT CHECK (
      failure_code IS NULL OR length(btrim(failure_code)) BETWEEN 1 AND 80
    ),
    retryable BOOLEAN NOT NULL DEFAULT FALSE,
    response_too_large BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    CONSTRAINT chk_api_idempotency_keys_expiry CHECK (expires_at > created_at),
    CONSTRAINT chk_api_idempotency_keys_completed_state CHECK (
      status <> 'completed'
      OR (response_status_code IS NOT NULL AND completed_at IS NOT NULL)
    )
  );

  -- Enforce single authoritative idempotency slot per owner session + method + endpoint + key
  CREATE UNIQUE INDEX IF NOT EXISTS idx_api_idempotency_keys_scope_unique
    ON public.api_idempotency_keys (owner_session_id, http_method, endpoint, idempotency_key);

  -- TTL expiration reclamation / bounded cleanup index
  CREATE INDEX IF NOT EXISTS idx_api_idempotency_keys_expires_at
    ON public.api_idempotency_keys (expires_at ASC);

  -- Status/age inspection index for in-progress lease monitoring & maintenance
  CREATE INDEX IF NOT EXISTS idx_api_idempotency_keys_status_updated
    ON public.api_idempotency_keys (status, updated_at ASC);

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
    WHERE tgname = 'trg_api_idempotency_keys_updated_at'
      AND tgrelid = 'public.api_idempotency_keys'::regclass
  ) THEN
    CREATE TRIGGER trg_api_idempotency_keys_updated_at
      BEFORE UPDATE ON public.api_idempotency_keys
      FOR EACH ROW
      EXECUTE FUNCTION public.veriq_set_updated_at();
  END IF;

  -- Least-privilege defaults: deny PUBLIC and unrelated runtime/admin/backup roles
  REVOKE ALL ON TABLE public.api_idempotency_keys FROM PUBLIC;

  FOREACH v_role IN ARRAY ARRAY[
    'veriq_api_ro',
    'veriq_crawler_rw',
    'veriq_api_admin',
    'veriq_backup_ro'
  ]
  LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
      EXECUTE format('REVOKE ALL ON TABLE public.api_idempotency_keys FROM %I', v_role);
    END IF;
  END LOOP;

  -- Grant minimal DML only to dedicated session-scoped runtime role
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_history') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.api_idempotency_keys TO veriq_api_history';
  END IF;

  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '010',
    '010_api_idempotency_keys.sql',
    'Durable owner-scoped HTTP API idempotency key ledger for Evidence Verification API'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
