-- VERIQ Hybrid Search Infrastructure — Phase 1B, Step 1: Hardening, FTS Parity & Migration Tracking
-- Additive and idempotent over 001_init_hybrid_schema.sql and 002_phase2_jobs_audit.sql.
-- Preserves all existing records and guards against out-of-order or duplicate execution.

BEGIN;

-- 0. Acquire transaction-level advisory lock BEFORE touching schema_migrations or inspecting pg_attrdef.
-- Held until COMMIT/ROLLBACK so concurrent migration runners serialize cleanly.
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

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
  v_en_expr TEXT;
  v_simple_expr TEXT;
  v_active_jobs BIGINT;
  v_dup_hashes BIGINT;
BEGIN
  -- 1. Verify prerequisite schema from 001 and 002 before applying 003 hardening
  IF to_regclass('public.crawl_domains') IS NULL
     OR to_regclass('public.crawl_urls') IS NULL
     OR to_regclass('public.documents') IS NULL
     OR to_regclass('public.crawl_runs') IS NULL
     OR to_regclass('public.crawl_jobs') IS NULL
     OR to_regclass('public.revoked_tokens') IS NULL
     OR to_regclass('public.audit_logs') IS NULL
     OR to_regprocedure('public.veriq_set_updated_at()') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply db/migrations/001_init_hybrid_schema.sql and db/migrations/002_phase2_jobs_audit.sql before 003_phase1b_hardening_and_fts.sql.';
  END IF;

  -- Record 001 & 002 only after confirming their objects actually exist in public
  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES
    (
      '001',
      '001_init_hybrid_schema.sql',
      'Phase 1 PostgreSQL 16 core hybrid schema (verified present before 003)'
    ),
    (
      '002',
      '002_phase2_jobs_audit.sql',
      'Phase 2 crawl_jobs, revoked_tokens, audit_logs, and crawl_runs skip telemetry (verified present before 003)'
    )
  ON CONFLICT (version) DO NOTHING;

  -- 2. Prevent duplicate execution once 003 is recorded (serialized under advisory lock)
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '003') THEN
    RAISE NOTICE 'Migration 003_phase1b_hardening_and_fts.sql is already recorded in public.schema_migrations; skipping duplicate execution.';
    RETURN;
  END IF;

  -- 2b. Harden shared updated_at trigger function with SECURITY INVOKER and fixed search_path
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

  -- 3. Upgrade documents FTS generated vectors to Title (A), Excerpt (B), Body (C) without losing data
  SELECT pg_get_expr(d.adbin, d.adrelid)
    INTO v_en_expr
  FROM pg_attribute a
  JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
  WHERE a.attrelid = 'public.documents'::regclass
    AND a.attname = 'search_vector_en'
    AND NOT a.attisdropped;

  SELECT pg_get_expr(d.adbin, d.adrelid)
    INTO v_simple_expr
  FROM pg_attribute a
  JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
  WHERE a.attrelid = 'public.documents'::regclass
    AND a.attname = 'search_vector_simple'
    AND NOT a.attisdropped;

  IF coalesce(v_en_expr, '') NOT LIKE '%excerpt%'
     OR coalesce(v_en_expr, '') NOT LIKE '%''C''%'
     OR coalesce(v_simple_expr, '') NOT LIKE '%excerpt%'
     OR coalesce(v_simple_expr, '') NOT LIKE '%''C''%' THEN
    ALTER TABLE public.documents
      DROP COLUMN IF EXISTS search_vector_en,
      DROP COLUMN IF EXISTS search_vector_simple;

    ALTER TABLE public.documents
      ADD COLUMN search_vector_en TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('english'::regconfig, coalesce(title_original, '')), 'A') ||
        setweight(to_tsvector('english'::regconfig, coalesce(excerpt, '')), 'B') ||
        setweight(to_tsvector('english'::regconfig, coalesce(extracted_text, '')), 'C')
      ) STORED,
      ADD COLUMN search_vector_simple TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('simple'::regconfig, coalesce(title_normalized, '')), 'A') ||
        setweight(to_tsvector('simple'::regconfig, coalesce(excerpt, '')), 'B') ||
        setweight(to_tsvector('simple'::regconfig, coalesce(normalized_text, '')), 'C')
      ) STORED;
  END IF;

  CREATE INDEX IF NOT EXISTS idx_documents_search_en
    ON public.documents USING GIN (search_vector_en);

  CREATE INDEX IF NOT EXISTS idx_documents_search_simple
    ON public.documents USING GIN (search_vector_simple);

  -- 4. Enforce single concurrent active/cancelling job & deduplicated pending/active URL sets at DB level
  SELECT COUNT(*) INTO v_active_jobs
  FROM public.crawl_jobs
  WHERE status IN ('running', 'cancel_requested');

  IF v_active_jobs > 1 THEN
    RAISE EXCEPTION
      'Cannot create idx_crawl_jobs_single_active: % active crawl_jobs exist in running/cancel_requested state.',
      v_active_jobs;
  END IF;

  CREATE UNIQUE INDEX IF NOT EXISTS idx_crawl_jobs_single_active
    ON public.crawl_jobs ((1))
    WHERE status IN ('running', 'cancel_requested');

  SELECT COUNT(*) INTO v_dup_hashes
  FROM (
    SELECT urls_hash
    FROM public.crawl_jobs
    WHERE status IN ('queued', 'running', 'cancel_requested')
    GROUP BY urls_hash
    HAVING COUNT(*) > 1
  ) dup;

  IF v_dup_hashes > 0 THEN
    RAISE EXCEPTION
      'Cannot create idx_crawl_jobs_unique_active_urls_hash: % duplicate pending/active urls_hash groups exist.',
      v_dup_hashes;
  END IF;

  CREATE UNIQUE INDEX IF NOT EXISTS idx_crawl_jobs_unique_active_urls_hash
    ON public.crawl_jobs (urls_hash)
    WHERE status IN ('queued', 'running', 'cancel_requested');

  -- 5. Record migration 003 completion
  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '003',
    '003_phase1b_hardening_and_fts.sql',
    'Phase 1B Step 1 migration tracking, Title(A)/Excerpt(B)/Body(C) FTS parity, and active-job uniqueness indexes'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
