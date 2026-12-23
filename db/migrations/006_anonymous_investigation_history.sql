-- VERIQ Hybrid Search Infrastructure — Phase 3F: Persistent Search & Investigation History
-- Additive idempotent PostgreSQL 16+ / Neon PostgreSQL 18.7 migration.
-- Creates isolated tables for anonymous opaque client sessions and per-session history entries.
-- Strictly separated from public.documents (crawled corpus) and existing 001..005 tables.
-- Prerequisite: 001, 002, 003, 004, and 005 recorded in public.schema_migrations.

BEGIN;

-- Acquire shared migration advisory lock before schema_migrations checks or DDL
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

DO $$
DECLARE
  v_missing TEXT;
BEGIN
  IF to_regclass('public.schema_migrations') IS NULL
     OR to_regclass('public.documents') IS NULL
     OR to_regclass('public.crawler_workers') IS NULL
     OR to_regprocedure('public.veriq_set_updated_at()') IS NULL
     OR to_regprocedure('pg_catalog.gen_random_uuid()') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply 001..005 migrations (and ensure pg_catalog.gen_random_uuid() exists) before 006_anonymous_investigation_history.sql.';
  END IF;

  SELECT string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing
  FROM (VALUES ('001'), ('002'), ('003'), ('004'), ('005')) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION
      'Prerequisite schema_migrations versions missing: % — reconcile 001..005 before applying 006.',
      v_missing;
  END IF;
END
$$;

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

DO $$
DECLARE
  v_role TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '006') THEN
    RAISE NOTICE 'Migration 006 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  -- 1. Anonymous opaque browser sessions (SHA-256 token digest only; never plaintext tokens)
  CREATE TABLE IF NOT EXISTS public.client_sessions (
    id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    token_sha256 CHAR(64) NOT NULL UNIQUE
      CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_client_sessions_expiry CHECK (expires_at > created_at)
  );

  CREATE INDEX IF NOT EXISTS idx_client_sessions_expires_at
    ON public.client_sessions (expires_at);

  -- 2. Per-session persistent Search & Investigation History
  -- Composite PK (session_id, entry_id) ensures strict cross-session isolation
  -- even if two independent sessions supply the same client-side entry ID.
  CREATE TABLE IF NOT EXISTS public.investigation_history (
    session_id UUID NOT NULL REFERENCES public.client_sessions(id) ON DELETE CASCADE,
    entry_id TEXT NOT NULL CHECK (length(btrim(entry_id)) BETWEEN 1 AND 128),
    entry_type TEXT NOT NULL CHECK (entry_type IN ('investigation', 'search')),
    query_text TEXT NOT NULL CHECK (length(btrim(query_text)) BETWEEN 1 AND 1000),
    language TEXT NOT NULL CHECK (language IN ('bn', 'en')),
    assessment TEXT CHECK (
      assessment IS NULL OR assessment IN (
        'Strongly Supported',
        'Partially Supported',
        'Mixed Evidence',
        'Not Sufficiently Supported',
        'Contradicted by Available Evidence'
      )
    ),
    source_count INTEGER NOT NULL DEFAULT 0 CHECK (source_count >= 0),
    payload_json JSONB NOT NULL CHECK (jsonb_typeof(payload_json) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (session_id, entry_id)
  );

  CREATE INDEX IF NOT EXISTS idx_investigation_history_session_created
    ON public.investigation_history (session_id, created_at DESC, synced_at DESC);

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
    WHERE tgname = 'trg_investigation_history_updated_at'
      AND tgrelid = 'public.investigation_history'::regclass
  ) THEN
    CREATE TRIGGER trg_investigation_history_updated_at
      BEFORE UPDATE ON public.investigation_history
      FOR EACH ROW
      EXECUTE FUNCTION public.veriq_set_updated_at();
  END IF;

  -- Least-privilege defaults: deny PUBLIC and unrelated runtime/backup roles
  REVOKE ALL ON TABLE public.client_sessions FROM PUBLIC;
  REVOKE ALL ON TABLE public.investigation_history FROM PUBLIC;

  FOREACH v_role IN ARRAY ARRAY[
    'veriq_api_ro',
    'veriq_crawler_rw',
    'veriq_api_admin',
    'veriq_backup_ro'
  ]
  LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
      EXECUTE format('REVOKE ALL ON TABLE public.client_sessions FROM %I', v_role);
      EXECUTE format('REVOKE ALL ON TABLE public.investigation_history FROM %I', v_role);
      IF v_role <> 'veriq_backup_ro' THEN
        EXECUTE format('REVOKE ALL ON TABLE public.schema_migrations FROM %I', v_role);
      END IF;
    END IF;
  END LOOP;

  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '006',
    '006_anonymous_investigation_history.sql',
    'Persistent anonymous client_sessions and per-session investigation_history tables'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
