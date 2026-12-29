-- VERIQ Single-Thread Conversational Chat Architecture
-- Additive idempotent PostgreSQL 16+ / Neon PostgreSQL 18.7 migration.
-- Creates public.chat_threads and public.chat_messages isolated per anonymous client_session.
-- Purely additive: leaves all existing 001..008 tables untouched.
-- Prerequisite: 001..006 recorded in public.schema_migrations and public.client_sessions present.

BEGIN;

-- Acquire shared migration advisory lock before schema_migrations checks or DDL
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

DO $$
DECLARE
  v_missing TEXT;
BEGIN
  IF to_regclass('public.schema_migrations') IS NULL
     OR to_regclass('public.client_sessions') IS NULL
     OR to_regprocedure('public.veriq_set_updated_at()') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply 001..006 migrations (including public.client_sessions) before 009_conversational_chat_threads.sql.';
  END IF;

  SELECT string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing
  FROM (VALUES ('001'), ('002'), ('003'), ('004'), ('005'), ('006')) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION
      'Prerequisite schema_migrations versions missing: % — reconcile 001..006 before applying 009.',
      v_missing;
  END IF;
END
$$;

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

DO $$
DECLARE
  v_role TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '009') THEN
    RAISE NOTICE 'Migration 009 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  -- 1. Persistent conversation threads owned strictly by one anonymous client_session
  CREATE TABLE IF NOT EXISTS public.chat_threads (
    id UUID PRIMARY KEY,
    session_id UUID NOT NULL REFERENCES public.client_sessions(id) ON DELETE CASCADE,
    title TEXT NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 200),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
    last_message_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_chat_threads_session_id UNIQUE (session_id, id)
  );

  CREATE INDEX IF NOT EXISTS idx_chat_threads_session_last_msg
    ON public.chat_threads (session_id, last_message_at DESC, created_at DESC);

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
    WHERE tgname = 'trg_chat_threads_updated_at'
      AND tgrelid = 'public.chat_threads'::regclass
  ) THEN
    CREATE TRIGGER trg_chat_threads_updated_at
      BEFORE UPDATE ON public.chat_threads
      FOR EACH ROW
      EXECUTE FUNCTION public.veriq_set_updated_at();
  END IF;

  -- 2. Chronological messages belonging strictly to one parent thread within the same session
  -- Composite FK (session_id, thread_id) -> chat_threads(session_id, id) prevents cross-session linkage
  -- UNIQUE (thread_id, seq) enforces deterministic message ordering under concurrency
  CREATE TABLE IF NOT EXISTS public.chat_messages (
    id UUID PRIMARY KEY,
    thread_id UUID NOT NULL,
    session_id UUID NOT NULL,
    seq INTEGER NOT NULL CHECK (seq >= 1),
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
    message_type TEXT NOT NULL CHECK (message_type IN ('search', 'investigation', 'followup')),
    content TEXT NOT NULL CHECK (length(btrim(content)) BETWEEN 1 AND 20000),
    client_request_id TEXT CHECK (
      client_request_id IS NULL OR length(btrim(client_request_id)) BETWEEN 1 AND 128
    ),
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata_json) = 'object'),
    response_reference JSONB CHECK (
      response_reference IS NULL OR jsonb_typeof(response_reference) = 'object'
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_chat_messages_session_thread
      FOREIGN KEY (session_id, thread_id)
      REFERENCES public.chat_threads(session_id, id)
      ON DELETE CASCADE,
    CONSTRAINT uq_chat_messages_thread_seq UNIQUE (thread_id, seq)
  );

  CREATE INDEX IF NOT EXISTS idx_chat_messages_thread_seq
    ON public.chat_messages (thread_id, seq ASC);

  CREATE UNIQUE INDEX IF NOT EXISTS uq_chat_messages_thread_req_role
    ON public.chat_messages (thread_id, client_request_id, role)
    WHERE client_request_id IS NOT NULL;

  -- Least-privilege defaults: deny PUBLIC and unrelated runtime/backup roles
  REVOKE ALL ON TABLE public.chat_threads FROM PUBLIC;
  REVOKE ALL ON TABLE public.chat_messages FROM PUBLIC;

  FOREACH v_role IN ARRAY ARRAY[
    'veriq_api_ro',
    'veriq_crawler_rw',
    'veriq_api_admin',
    'veriq_backup_ro'
  ]
  LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
      EXECUTE format('REVOKE ALL ON TABLE public.chat_threads FROM %I', v_role);
      EXECUTE format('REVOKE ALL ON TABLE public.chat_messages FROM %I', v_role);
    END IF;
  END LOOP;

  -- Grant minimal DML to veriq_api_history if role already exists
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_history') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.chat_threads TO veriq_api_history';
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.chat_messages TO veriq_api_history';
  END IF;

  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '009',
    '009_conversational_chat_threads.sql',
    'Additive single-thread conversational chat_threads and chat_messages tables'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
