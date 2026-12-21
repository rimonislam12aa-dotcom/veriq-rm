-- VERIQ Hybrid Search Infrastructure — Phase 1: Least-Privilege Database Roles
--
-- REQUIRED EXECUTION ORDER:
--   1. Apply schema migrations: 001 -> 002 -> 003
--   2. Run THIS script (db/roles/002_provision_roles.sql)
--   3. Run db/roles/003_phase2_admin_roles.sql (or run db/roles/provision_all_roles.sql for steps 2+3)
--
-- CREDENTIAL SAFETY (never hardcode or pass plaintext passwords via CLI -v / shell history):
--   Generate offline SCRAM-SHA-256 verifiers first:
--     VERIQ_CRAWLER_PG_VERIFIER="$(npx tsx scripts/hash-pg-scram.ts)"
--     VERIQ_API_RO_PG_VERIFIER="$(npx tsx scripts/hash-pg-scram.ts)"
--   Export them in the process environment and invoke psql WITHOUT secret CLI arguments:
--     psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f db/roles/002_provision_roles.sql

\set ON_ERROR_STOP on

\if :{?crawler_verifier}
\else
\getenv crawler_verifier VERIQ_CRAWLER_PG_VERIFIER
\endif

\if :{?api_verifier}
\else
\getenv api_verifier VERIQ_API_RO_PG_VERIFIER
\endif

\if :{?crawler_verifier}
\else
\warn 'ERROR: Missing VERIQ_CRAWLER_PG_VERIFIER (SCRAM-SHA-256 verifier). Generate via: npx tsx scripts/hash-pg-scram.ts'
\quit 1
\endif

\if :{?api_verifier}
\else
\warn 'ERROR: Missing VERIQ_API_RO_PG_VERIFIER (SCRAM-SHA-256 verifier). Generate via: npx tsx scripts/hash-pg-scram.ts'
\quit 1
\endif

-- 0. Validate prerequisite schema and enforce SCRAM-SHA-256 verifiers (no plaintext passwords in PG logs)
DO $$
BEGIN
  IF to_regclass('public.crawl_domains') IS NULL
     OR to_regclass('public.crawl_urls') IS NULL
     OR to_regclass('public.documents') IS NULL
     OR to_regclass('public.crawl_runs') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisite tables missing: apply db/migrations/001_init_hybrid_schema.sql before db/roles/002_provision_roles.sql.';
  END IF;
END
$$;

SELECT 'DO $chk$ BEGIN RAISE EXCEPTION ''Invalid VERIQ_CRAWLER_PG_VERIFIER format. Plaintext passwords are rejected to protect PostgreSQL logs; generate a SCRAM-SHA-256 verifier via scripts/hash-pg-scram.ts.''; END $chk$;'
WHERE :'crawler_verifier' !~ '^SCRAM-SHA-256\$[1-9][0-9]*:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$'
\gexec

SELECT 'DO $chk$ BEGIN RAISE EXCEPTION ''Invalid VERIQ_API_RO_PG_VERIFIER format. Plaintext passwords are rejected to protect PostgreSQL logs; generate a SCRAM-SHA-256 verifier via scripts/hash-pg-scram.ts.''; END $chk$;'
WHERE :'api_verifier' !~ '^SCRAM-SHA-256\$[1-9][0-9]*:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$'
\gexec

-- 1. Create or update least-privilege roles without administrative flags using SCRAM-SHA-256 verifiers
SELECT format(
  'CREATE ROLE veriq_crawler_rw LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD %L',
  :'crawler_verifier'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_crawler_rw')
\gexec

SELECT format(
  'ALTER ROLE veriq_crawler_rw WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD %L',
  :'crawler_verifier'
)
\gexec

SELECT format(
  'CREATE ROLE veriq_api_ro LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD %L',
  :'api_verifier'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_ro')
\gexec

SELECT format(
  'ALTER ROLE veriq_api_ro WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD %L',
  :'api_verifier'
)
\gexec

-- Enforce read-only session default on the API role as defense in depth
ALTER ROLE veriq_api_ro SET default_transaction_read_only = on;

-- 2. Tighten schema permissions
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO veriq_crawler_rw, veriq_api_ro;

SELECT format('GRANT CONNECT ON DATABASE %I TO veriq_crawler_rw, veriq_api_ro', current_database())
\gexec

-- 3. Crawler role permissions (SELECT, INSERT, UPDATE only on hybrid tables + required sequences; no DELETE/DROP)
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM veriq_crawler_rw;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM veriq_crawler_rw;

GRANT SELECT, INSERT, UPDATE
  ON TABLE public.crawl_domains, public.crawl_urls, public.documents, public.crawl_runs
  TO veriq_crawler_rw;

GRANT USAGE, SELECT
  ON SEQUENCE public.crawl_domains_id_seq, public.crawl_urls_id_seq
  TO veriq_crawler_rw;

-- 4. API read-only role permissions (SELECT strictly limited to documents and crawl_domains)
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM veriq_api_ro;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM veriq_api_ro;
REVOKE ALL ON TABLE public.crawl_urls, public.crawl_runs FROM veriq_api_ro;

GRANT SELECT
  ON TABLE public.documents, public.crawl_domains
  TO veriq_api_ro;

-- 5. Re-run safety: preserve Phase 2 & Step 1 least-privilege boundaries if Phase 2 tables already exist
DO $$
BEGIN
  IF to_regclass('public.schema_migrations') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC, veriq_crawler_rw, veriq_api_ro;
  END IF;

  IF to_regclass('public.crawl_jobs') IS NOT NULL THEN
    GRANT SELECT, UPDATE ON TABLE public.crawl_jobs TO veriq_crawler_rw;
    REVOKE ALL ON TABLE public.crawl_jobs FROM veriq_api_ro;
  END IF;

  IF to_regclass('public.audit_logs') IS NOT NULL THEN
    -- Append-only INSERT for veriq_crawler_rw (never SELECT/UPDATE/DELETE; adapters must not use RETURNING id)
    REVOKE ALL ON TABLE public.audit_logs FROM veriq_crawler_rw;
    GRANT INSERT ON TABLE public.audit_logs TO veriq_crawler_rw;
    REVOKE ALL ON TABLE public.audit_logs FROM veriq_api_ro;
  END IF;

  IF to_regclass('public.revoked_tokens') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.revoked_tokens FROM veriq_crawler_rw, veriq_api_ro;
  END IF;

  IF to_regclass('public.crawler_workers') IS NOT NULL THEN
    GRANT SELECT, INSERT, UPDATE ON TABLE public.crawler_workers TO veriq_crawler_rw;
    REVOKE ALL ON TABLE public.crawler_workers FROM veriq_api_ro;
  END IF;
END
$$;
