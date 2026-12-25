-- VERIQ Hybrid Search Infrastructure — Phase 2.3A: Persistent Frontier & Worker Leases
-- Additive idempotent PostgreSQL 16 migration extending crawl_urls and adding crawler_workers.
-- Prerequisite: 001_init_hybrid_schema.sql, 002_phase2_jobs_audit.sql, 003_phase1b_hardening_and_fts.sql.

BEGIN;

-- Acquire shared migration advisory lock before schema_migrations checks or DDL
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

DO $$
BEGIN
  IF to_regclass('public.crawl_urls') IS NULL
     OR to_regclass('public.crawl_jobs') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply 001, 002, and 003 migrations before 004_phase23a_persistent_frontier.sql.';
  END IF;
END
$$;

CREATE TABLE IF NOT EXISTS public.schema_migrations (
  version TEXT PRIMARY KEY,
  filename TEXT NOT NULL,
  description TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  applied_by TEXT NOT NULL DEFAULT current_user
);

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

DO $$
DECLARE
  v_con_name TEXT;
BEGIN
  -- Ensure shared updated_at trigger function exists with SECURITY INVOKER and fixed search_path
  EXECUTE $ddl$
    CREATE OR REPLACE FUNCTION public.veriq_set_updated_at()
    RETURNS TRIGGER
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = pg_catalog, public
    AS $fn$
    BEGIN
      NEW.updated_at = NOW();
      RETURN NEW;
    END;
    $fn$;
  $ddl$;

  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '004') THEN
    IF to_regclass('public.crawler_workers') IS NOT NULL THEN
      CREATE OR REPLACE TRIGGER trg_crawler_workers_updated_at
        BEFORE UPDATE ON public.crawler_workers
        FOR EACH ROW EXECUTE FUNCTION public.veriq_set_updated_at();
    END IF;
    RAISE NOTICE 'Migration 004 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  -- 1. Expand crawl_urls.status CHECK constraint safely to include processing, retry_scheduled, and completed
  FOR v_con_name IN
    SELECT c.conname
    FROM pg_constraint c
    JOIN pg_class t ON t.oid = c.conrelid
    JOIN pg_namespace n ON n.oid = t.relnamespace
    WHERE n.nspname = 'public'
      AND t.relname = 'crawl_urls'
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) ILIKE '%status%'
  LOOP
    EXECUTE format('ALTER TABLE public.crawl_urls DROP CONSTRAINT %I', v_con_name);
  END LOOP;

  ALTER TABLE public.crawl_urls
    ADD CONSTRAINT chk_crawl_urls_status CHECK (
      status IN (
        'pending',
        'queued',
        'processing',
        'retry_scheduled',
        'fetched',
        'completed',
        'skipped_robots',
        'skipped_policy',
        'failed',
        'blocked_ssrf'
      )
    );

  -- 2. Add additive persistent frontier & lease columns on crawl_urls
  ALTER TABLE public.crawl_urls
    ADD COLUMN IF NOT EXISTS attempt_count SMALLINT NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    ADD COLUMN IF NOT EXISTS last_attempt_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS next_retry_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS error_category TEXT,
    ADD COLUMN IF NOT EXISTS lease_owner TEXT,
    ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_heartbeat_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS job_id UUID,
    ADD COLUMN IF NOT EXISTS priority SMALLINT NOT NULL DEFAULT 100;

  -- Backfill attempt_count from legacy retry_count when migrating pre-existing rows
  UPDATE public.crawl_urls
  SET attempt_count = retry_count
  WHERE attempt_count = 0 AND retry_count > 0;

  -- 3. Frontier & lease lookup indexes (bounded atomic claims with SKIP LOCKED and stale lease recovery)
  CREATE INDEX IF NOT EXISTS idx_crawl_urls_frontier_eligible
    ON public.crawl_urls (status, next_retry_at, priority, created_at)
    WHERE status IN ('pending', 'queued', 'retry_scheduled');

  CREATE INDEX IF NOT EXISTS idx_crawl_urls_processing_lease
    ON public.crawl_urls (lease_expires_at, lease_owner)
    WHERE status = 'processing';

  CREATE INDEX IF NOT EXISTS idx_crawl_urls_job_id
    ON public.crawl_urls (job_id)
    WHERE job_id IS NOT NULL;

  -- 4. Worker heartbeat registry for active worker observability
  CREATE TABLE IF NOT EXISTS public.crawler_workers (
    worker_id TEXT PRIMARY KEY,
    pid INTEGER,
    status TEXT NOT NULL DEFAULT 'idle' CHECK (status IN ('starting', 'idle', 'running', 'stopping', 'stopped')),
    active_tasks INTEGER NOT NULL DEFAULT 0 CHECK (active_tasks >= 0),
    max_concurrency INTEGER NOT NULL DEFAULT 1 CHECK (max_concurrency >= 1),
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_successful_processing_at TIMESTAMPTZ,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );

  CREATE INDEX IF NOT EXISTS idx_crawler_workers_heartbeat
    ON public.crawler_workers (status, last_heartbeat_at DESC);

  CREATE OR REPLACE TRIGGER trg_crawler_workers_updated_at
    BEFORE UPDATE ON public.crawler_workers
    FOR EACH ROW EXECUTE FUNCTION public.veriq_set_updated_at();

  -- 5. Preserve least-privilege role boundaries if runtime roles already exist
  REVOKE ALL ON TABLE public.crawler_workers FROM PUBLIC;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_crawler_rw') THEN
    GRANT SELECT, INSERT, UPDATE ON TABLE public.crawler_workers TO veriq_crawler_rw;
  END IF;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_ro') THEN
    REVOKE ALL ON TABLE public.crawler_workers FROM veriq_api_ro;
  END IF;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_admin') THEN
    GRANT SELECT ON TABLE public.crawler_workers TO veriq_api_admin;
  END IF;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_admin') THEN
    REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC, veriq_api_admin;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_crawler_rw') THEN
    REVOKE ALL ON TABLE public.schema_migrations FROM veriq_crawler_rw;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_ro') THEN
    REVOKE ALL ON TABLE public.schema_migrations FROM veriq_api_ro;
  END IF;

  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '004',
    '004_phase23a_persistent_frontier.sql',
    'Phase 2.3A persistent crawl frontier state, lease columns, indexes, and crawler_workers heartbeats'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
