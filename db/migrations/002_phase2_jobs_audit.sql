-- VERIQ Hybrid Search Infrastructure — Phase 2: Job Control, Token Revocation & Audit Logging
-- Compatible with PostgreSQL 16 and additive over db/migrations/001_init_hybrid_schema.sql.

BEGIN;

-- Serialize concurrent migration runners across the database for the entire transaction
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

-- 1. Align crawl_runs skip telemetry added in Phase 1.1
ALTER TABLE public.crawl_runs
  ADD COLUMN IF NOT EXISTS disallowed_domains_skipped INTEGER NOT NULL DEFAULT 0 CHECK (disallowed_domains_skipped >= 0);

ALTER TABLE public.crawl_runs
  ADD COLUMN IF NOT EXISTS skipped_urls_count INTEGER NOT NULL DEFAULT 0 CHECK (skipped_urls_count >= 0);

-- 2. Persistent Crawler Job Queue & Lifecycle States
CREATE TABLE IF NOT EXISTS public.crawl_jobs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  run_label TEXT NOT NULL DEFAULT 'admin-job',
  status TEXT NOT NULL DEFAULT 'queued' CHECK (
    status IN ('queued', 'running', 'cancel_requested', 'cancelled', 'completed', 'failed')
  ),
  seed_urls_json JSONB NOT NULL,
  urls_hash CHAR(64) NOT NULL CHECK (urls_hash ~ '^[0-9a-f]{64}$'),
  max_documents INTEGER NOT NULL DEFAULT 25 CHECK (max_documents BETWEEN 1 AND 1000),
  max_depth SMALLINT NOT NULL DEFAULT 0 CHECK (max_depth BETWEEN 0 AND 2),
  follow_links BOOLEAN NOT NULL DEFAULT FALSE,
  timeout_sec INTEGER NOT NULL DEFAULT 120 CHECK (timeout_sec BETWEEN 10 AND 600),
  requested_by TEXT NOT NULL,
  crawl_run_id UUID REFERENCES public.crawl_runs(id) ON DELETE SET NULL,
  worker_pid INTEGER,
  stats_json JSONB,
  error_code TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  started_at TIMESTAMPTZ,
  finished_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_crawl_jobs_status_created
  ON public.crawl_jobs (status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_crawl_jobs_urls_hash
  ON public.crawl_jobs (urls_hash, status);

-- 3. Revoked JWT identifiers for server-side logout & token invalidation
CREATE TABLE IF NOT EXISTS public.revoked_tokens (
  jti TEXT PRIMARY KEY,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires
  ON public.revoked_tokens (expires_at);

-- 4. Security & Administrative Audit Log (never stores passwords, API keys, JWTs, or DSNs)
CREATE TABLE IF NOT EXISTS public.audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  event_type TEXT NOT NULL,
  actor TEXT NOT NULL,
  role TEXT,
  ip_address TEXT,
  target_type TEXT,
  target_id TEXT,
  status TEXT NOT NULL CHECK (status IN ('success', 'failure', 'blocked')),
  detail TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
  ON public.audit_logs (created_at DESC);

DROP TRIGGER IF EXISTS trg_crawl_jobs_updated_at ON public.crawl_jobs;
CREATE TRIGGER trg_crawl_jobs_updated_at
  BEFORE UPDATE ON public.crawl_jobs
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
  '002',
  '002_phase2_jobs_audit.sql',
  'Phase 2 crawl_jobs, revoked_tokens, audit_logs, and crawl_runs skip telemetry'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
