-- VERIQ Hybrid Search Infrastructure — Phase 2.3B: Content Extraction & Metadata Enrichment
-- Additive idempotent PostgreSQL 16 migration extending documents with fetched_url, authors_json, and metadata_json.
-- Prerequisite: 001, 002, 003, and 004 migrations.

BEGIN;

-- Acquire shared migration advisory lock before schema_migrations checks or DDL
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

DO $$
BEGIN
  IF to_regclass('public.documents') IS NULL
     OR to_regclass('public.crawler_workers') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply 001, 002, 003, and 004 migrations before 005_phase23b_metadata_enrichment.sql.';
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
BEGIN
  -- Ensure shared updated_at trigger function and crawler_workers trigger exist cleanly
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

  CREATE OR REPLACE TRIGGER trg_crawler_workers_updated_at
    BEFORE UPDATE ON public.crawler_workers
    FOR EACH ROW EXECUTE FUNCTION public.veriq_set_updated_at();

  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '005') THEN
    RAISE NOTICE 'Migration 005 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  ALTER TABLE public.documents
    ADD COLUMN IF NOT EXISTS fetched_url TEXT,
    ADD COLUMN IF NOT EXISTS authors_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS metadata_json JSONB;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'public.documents'::regclass
      AND conname = 'chk_documents_fetched_url_http'
  ) THEN
    ALTER TABLE public.documents
      ADD CONSTRAINT chk_documents_fetched_url_http CHECK (
        fetched_url IS NULL OR fetched_url ~* '^https?://'
      );
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'public.documents'::regclass
      AND conname = 'chk_documents_authors_json_array'
  ) THEN
    ALTER TABLE public.documents
      ADD CONSTRAINT chk_documents_authors_json_array CHECK (
        jsonb_typeof(authors_json) = 'array'
      );
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'public.documents'::regclass
      AND conname = 'chk_documents_metadata_json_object'
  ) THEN
    ALTER TABLE public.documents
      ADD CONSTRAINT chk_documents_metadata_json_object CHECK (
        metadata_json IS NULL OR jsonb_typeof(metadata_json) = 'object'
      );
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
    '005',
    '005_phase23b_metadata_enrichment.sql',
    'Phase 2.3B fetched_url, authors_json, and metadata_json provenance enrichment on documents'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
