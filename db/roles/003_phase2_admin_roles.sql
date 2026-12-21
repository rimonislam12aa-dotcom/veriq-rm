-- VERIQ Hybrid Search Infrastructure — Phase 2: Least-Privilege Admin API Role & Phase 1B Hardening
--
-- REQUIRED EXECUTION ORDER:
--   1. Apply schema migrations: 001 -> 002 -> 003
--   2. Run db/roles/002_provision_roles.sql
--   3. Run THIS script (db/roles/003_phase2_admin_roles.sql)
--   (Or run db/roles/provision_all_roles.sql to apply steps 2 + 3 atomically in order.)
--
-- CREDENTIAL SAFETY (never hardcode or pass plaintext passwords via CLI -v / shell history):
--   Generate offline SCRAM-SHA-256 verifier first:
--     export VERIQ_API_ADMIN_PG_VERIFIER="$(npx tsx scripts/hash-pg-scram.ts)"
--   Invoke psql WITHOUT secret CLI arguments:
--     psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f db/roles/003_phase2_admin_roles.sql

\set ON_ERROR_STOP on

\if :{?admin_api_verifier}
\else
\getenv admin_api_verifier VERIQ_API_ADMIN_PG_VERIFIER
\endif

\if :{?admin_api_verifier}
\else
\warn 'ERROR: Missing VERIQ_API_ADMIN_PG_VERIFIER (SCRAM-SHA-256 verifier). Generate via: npx tsx scripts/hash-pg-scram.ts'
\quit 1
\endif

-- 0. Verify prerequisite tables, base roles (002_provision_roles.sql), and SCRAM-SHA-256 verifier format
DO $$
BEGIN
  IF to_regclass('public.crawl_domains') IS NULL
     OR to_regclass('public.crawl_runs') IS NULL
     OR to_regclass('public.documents') IS NULL
     OR to_regclass('public.crawl_jobs') IS NULL
     OR to_regclass('public.revoked_tokens') IS NULL
     OR to_regclass('public.audit_logs') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisite tables missing: apply db/migrations/001_init_hybrid_schema.sql and 002_phase2_jobs_audit.sql before db/roles/003_phase2_admin_roles.sql.';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_crawler_rw')
     OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_ro') THEN
    RAISE EXCEPTION
      'Prerequisite roles missing: run db/roles/002_provision_roles.sql before db/roles/003_phase2_admin_roles.sql.';
  END IF;
END
$$;

SELECT 'DO $chk$ BEGIN RAISE EXCEPTION ''Invalid VERIQ_API_ADMIN_PG_VERIFIER format. Plaintext passwords are rejected to protect PostgreSQL logs; generate a SCRAM-SHA-256 verifier via scripts/hash-pg-scram.ts.''; END $chk$;'
WHERE :'admin_api_verifier' !~ '^SCRAM-SHA-256\$[1-9][0-9]*:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$'
\gexec

SELECT format(
  'CREATE ROLE veriq_api_admin LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD %L',
  :'admin_api_verifier'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_admin')
\gexec

SELECT format(
  'ALTER ROLE veriq_api_admin WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD %L',
  :'admin_api_verifier'
)
\gexec

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

SELECT format('GRANT CONNECT ON DATABASE %I TO veriq_api_admin', current_database())
\gexec
GRANT USAGE ON SCHEMA public TO veriq_api_admin;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM veriq_api_admin;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM veriq_api_admin;

-- Admin API may enqueue/stop jobs, view runs, manage domains, revoke JWTs, and append audit logs (no DROP/DELETE on documents)
GRANT SELECT, INSERT, UPDATE
  ON TABLE public.crawl_jobs, public.crawl_domains
  TO veriq_api_admin;

GRANT SELECT, INSERT, DELETE
  ON TABLE public.revoked_tokens
  TO veriq_api_admin;

GRANT SELECT, INSERT
  ON TABLE public.audit_logs
  TO veriq_api_admin;

GRANT SELECT
  ON TABLE public.crawl_runs, public.documents
  TO veriq_api_admin;

GRANT USAGE, SELECT
  ON SEQUENCE public.crawl_domains_id_seq
  TO veriq_api_admin;

-- Allow Python crawler worker role to claim and update jobs
GRANT SELECT, UPDATE
  ON TABLE public.crawl_jobs
  TO veriq_crawler_rw;

-- Allow Python crawler worker role strictly append-only INSERT into audit_logs (never SELECT, UPDATE, or DELETE).
-- ADAPTER COMPATIBILITY NOTE: Because veriq_crawler_rw intentionally lacks SELECT on audit_logs,
-- runtime adapters MUST execute plain INSERT without RETURNING id (do NOT grant SELECT for RETURNING).
REVOKE ALL ON TABLE public.audit_logs FROM veriq_crawler_rw;
GRANT INSERT
  ON TABLE public.audit_logs
  TO veriq_crawler_rw;

-- Prevent crawler worker role from accessing revoked JWT tokens
REVOKE ALL ON TABLE public.revoked_tokens FROM veriq_crawler_rw;

-- Prevent read-only public API role from reading admin jobs, revoked tokens, or audit logs
REVOKE ALL ON TABLE public.crawl_jobs, public.revoked_tokens, public.audit_logs FROM veriq_api_ro;

-- Ensure migration metadata remains inaccessible to all runtime roles and preserve Phase 2.3A table grants
DO $$
BEGIN
  IF to_regclass('public.crawler_workers') IS NOT NULL THEN
    GRANT SELECT, INSERT, UPDATE ON TABLE public.crawler_workers TO veriq_crawler_rw;
    GRANT SELECT ON TABLE public.crawler_workers TO veriq_api_admin;
    REVOKE ALL ON TABLE public.crawler_workers FROM veriq_api_ro;
  END IF;

  IF to_regclass('public.schema_migrations') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC, veriq_api_admin, veriq_crawler_rw, veriq_api_ro;
  END IF;
END
$$;
