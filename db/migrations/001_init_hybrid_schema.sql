-- VERIQ Hybrid Search Infrastructure — Phase 1: PostgreSQL 16 Foundation
-- Creates extensions, domain registry, crawl frontier queue, document store, and crawl audit runs.
-- Safe to run on an empty database or re-run idempotently.

BEGIN;

-- Serialize concurrent migration runners across the database for the entire transaction
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

-- Required PostgreSQL 16 extensions for UUID generation and fuzzy trigram matching
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Shared trigger helper to keep updated_at accurate on row updates (INVOKER with fixed search_path)
CREATE OR REPLACE FUNCTION public.veriq_set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

-- 1. Curated domain allowlist & crawl governance metadata
CREATE TABLE IF NOT EXISTS public.crawl_domains (
  id BIGSERIAL PRIMARY KEY,
  domain TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  base_url TEXT NOT NULL CHECK (base_url ~* '^https?://[^/]+'),
  category_hint TEXT NOT NULL CHECK (
    category_hint IN (
      'Government & Official',
      'Academic & Scientific',
      'International Organization',
      'Reputable Journalism',
      'Policy & Think Tank',
      'Other Web Source'
    )
  ),
  primary_language TEXT NOT NULL DEFAULT 'en' CHECK (primary_language IN ('bn', 'en', 'bilingual')),
  is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  crawl_delay_ms INTEGER NOT NULL DEFAULT 2000 CHECK (crawl_delay_ms >= 500),
  max_pages_per_run INTEGER NOT NULL DEFAULT 100 CHECK (max_pages_per_run BETWEEN 1 AND 1000),
  robots_checked_at TIMESTAMPTZ,
  robots_allowed BOOLEAN NOT NULL DEFAULT TRUE,
  copyright_policy TEXT NOT NULL DEFAULT 'excerpt_and_index_only',
  authority_score SMALLINT NOT NULL DEFAULT 50 CHECK (authority_score BETWEEN 0 AND 100),
  notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Crawl frontier & URL fetch state (never readable by public API role)
CREATE TABLE IF NOT EXISTS public.crawl_urls (
  id BIGSERIAL PRIMARY KEY,
  domain_id BIGINT NOT NULL REFERENCES public.crawl_domains(id) ON DELETE RESTRICT,
  canonical_url TEXT NOT NULL UNIQUE CHECK (canonical_url ~* '^https?://'),
  url_hash CHAR(64) NOT NULL UNIQUE CHECK (url_hash ~ '^[0-9a-f]{64}$'),
  discovered_from_url TEXT,
  depth SMALLINT NOT NULL DEFAULT 0 CHECK (depth >= 0 AND depth <= 10),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (
    status IN (
      'pending',
      'queued',
      'fetched',
      'skipped_robots',
      'skipped_policy',
      'failed',
      'blocked_ssrf'
    )
  ),
  http_status SMALLINT,
  content_type TEXT,
  etag TEXT,
  last_modified_header TEXT,
  retry_count SMALLINT NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
  last_error_code TEXT,
  last_crawled_at TIMESTAMPTZ,
  next_crawl_after TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_crawl_urls_status_next
  ON public.crawl_urls (status, next_crawl_after);

CREATE INDEX IF NOT EXISTS idx_crawl_urls_domain_status
  ON public.crawl_urls (domain_id, status);

-- 3. Indexed documents with separated public excerpt, bounded pilot body, provenance & FTS vectors
CREATE TABLE IF NOT EXISTS public.documents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  domain_id BIGINT NOT NULL REFERENCES public.crawl_domains(id) ON DELETE RESTRICT,
  crawl_url_id BIGINT UNIQUE REFERENCES public.crawl_urls(id) ON DELETE SET NULL,
  canonical_url TEXT NOT NULL UNIQUE CHECK (canonical_url ~* '^https?://'),
  url_hash CHAR(64) NOT NULL UNIQUE CHECK (url_hash ~ '^[0-9a-f]{64}$'),
  doi TEXT,
  title_original TEXT NOT NULL CHECK (char_length(btrim(title_original)) >= 1),
  title_normalized TEXT NOT NULL CHECK (char_length(btrim(title_normalized)) >= 1),
  publisher TEXT,
  domain TEXT NOT NULL,
  category_hint TEXT NOT NULL CHECK (
    category_hint IN (
      'Government & Official',
      'Academic & Scientific',
      'International Organization',
      'Reputable Journalism',
      'Policy & Think Tank',
      'Other Web Source'
    )
  ),
  language TEXT NOT NULL CHECK (language IN ('bn', 'en', 'mixed')),

  -- Store publication dates strictly when backed by explicit source metadata
  publication_date DATE,
  publication_date_raw TEXT,
  publication_date_source TEXT CHECK (
    publication_date_source IS NULL OR
    publication_date_source IN (
      'meta_tag',
      'json_ld',
      'rss_feed',
      'html_time',
      'http_header',
      'doi_metadata'
    )
  ),
  CONSTRAINT chk_documents_pubdate_requires_source
    CHECK (publication_date IS NULL OR publication_date_source IS NOT NULL),

  -- Keep short public display excerpt strictly separate from extracted document text (pilot cap: 25,000 chars)
  excerpt TEXT NOT NULL DEFAULT '' CHECK (char_length(excerpt) <= 1000),
  extracted_text TEXT NOT NULL CHECK (char_length(extracted_text) BETWEEN 1 AND 25000),
  normalized_text TEXT NOT NULL CHECK (char_length(normalized_text) BETWEEN 1 AND 25000),

  -- Explicit content representation without altering existing VERIQ hasAbstract semantics
  content_depth TEXT NOT NULL DEFAULT 'full_text' CHECK (content_depth IN ('full_text', 'snippet')),
  content_format TEXT NOT NULL DEFAULT 'html_article' CHECK (content_format IN ('html_article', 'pdf_document')),
  word_count INTEGER NOT NULL DEFAULT 0 CHECK (word_count >= 0),

  -- Exact and near-duplicate fingerprints
  content_sha256 CHAR(64) NOT NULL UNIQUE CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
  simhash64 BIGINT,

  authority_tier SMALLINT NOT NULL DEFAULT 50 CHECK (authority_tier BETWEEN 0 AND 100),
  is_indexable BOOLEAN NOT NULL DEFAULT TRUE,
  fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  -- Stored generated full-text vectors (explicit regconfig required for PostgreSQL 16 immutability)
  -- Weighting aligns with SQLite FTS5 parity: Title (A), Excerpt (B), Body (C)
  search_vector_en TSVECTOR GENERATED ALWAYS AS (
    setweight(to_tsvector('english'::regconfig, coalesce(title_original, '')), 'A') ||
    setweight(to_tsvector('english'::regconfig, coalesce(excerpt, '')), 'B') ||
    setweight(to_tsvector('english'::regconfig, coalesce(extracted_text, '')), 'C')
  ) STORED,
  search_vector_simple TSVECTOR GENERATED ALWAYS AS (
    setweight(to_tsvector('simple'::regconfig, coalesce(title_normalized, '')), 'A') ||
    setweight(to_tsvector('simple'::regconfig, coalesce(excerpt, '')), 'B') ||
    setweight(to_tsvector('simple'::regconfig, coalesce(normalized_text, '')), 'C')
  ) STORED
);

CREATE INDEX IF NOT EXISTS idx_documents_search_en
  ON public.documents USING GIN (search_vector_en);

CREATE INDEX IF NOT EXISTS idx_documents_search_simple
  ON public.documents USING GIN (search_vector_simple);

CREATE INDEX IF NOT EXISTS idx_documents_title_norm_trgm
  ON public.documents USING GIN (title_normalized gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_documents_domain_id
  ON public.documents (domain_id);

CREATE INDEX IF NOT EXISTS idx_documents_language
  ON public.documents (language);

CREATE INDEX IF NOT EXISTS idx_documents_publication_date
  ON public.documents (publication_date DESC NULLS LAST);

CREATE INDEX IF NOT EXISTS idx_documents_simhash64
  ON public.documents (simhash64)
  WHERE simhash64 IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_documents_doi
  ON public.documents (lower(doi))
  WHERE doi IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_documents_indexable
  ON public.documents (is_indexable)
  WHERE is_indexable = TRUE;

-- 4. Crawl batch audit & pilot cap tracking (never readable by public API role)
CREATE TABLE IF NOT EXISTS public.crawl_runs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  run_label TEXT NOT NULL DEFAULT 'pilot',
  status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'aborted', 'failed')),
  max_documents_limit INTEGER NOT NULL DEFAULT 1000 CHECK (max_documents_limit BETWEEN 1 AND 1000),
  pages_fetched INTEGER NOT NULL DEFAULT 0 CHECK (pages_fetched >= 0),
  documents_inserted INTEGER NOT NULL DEFAULT 0 CHECK (documents_inserted >= 0),
  documents_updated INTEGER NOT NULL DEFAULT 0 CHECK (documents_updated >= 0),
  duplicates_skipped INTEGER NOT NULL DEFAULT 0 CHECK (duplicates_skipped >= 0),
  robots_skipped INTEGER NOT NULL DEFAULT 0 CHECK (robots_skipped >= 0),
  ssrf_blocked INTEGER NOT NULL DEFAULT 0 CHECK (ssrf_blocked >= 0),
  errors_count INTEGER NOT NULL DEFAULT 0 CHECK (errors_count >= 0),
  notes TEXT,
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  finished_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_crawl_runs_started_at
  ON public.crawl_runs (started_at DESC);

-- Maintain updated_at timestamps cleanly
DROP TRIGGER IF EXISTS trg_crawl_domains_updated_at ON public.crawl_domains;
CREATE TRIGGER trg_crawl_domains_updated_at
  BEFORE UPDATE ON public.crawl_domains
  FOR EACH ROW EXECUTE FUNCTION public.veriq_set_updated_at();

DROP TRIGGER IF EXISTS trg_crawl_urls_updated_at ON public.crawl_urls;
CREATE TRIGGER trg_crawl_urls_updated_at
  BEFORE UPDATE ON public.crawl_urls
  FOR EACH ROW EXECUTE FUNCTION public.veriq_set_updated_at();

DROP TRIGGER IF EXISTS trg_documents_updated_at ON public.documents;
CREATE TRIGGER trg_documents_updated_at
  BEFORE UPDATE ON public.documents
  FOR EACH ROW EXECUTE FUNCTION public.veriq_set_updated_at();

CREATE TABLE IF NOT EXISTS public.schema_migrations (
  version TEXT PRIMARY KEY,
  filename TEXT NOT NULL,
  description TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  applied_by TEXT NOT NULL DEFAULT current_user
);

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

INSERT INTO public.schema_migrations (version, filename, description)
VALUES (
  '001',
  '001_init_hybrid_schema.sql',
  'Phase 1 PostgreSQL 16 core hybrid schema (domains, urls, documents, crawl_runs)'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
