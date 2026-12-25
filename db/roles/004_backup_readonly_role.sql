-- =============================================================================
-- VERIQ Optional Least-Privilege Logical Backup Role (veriq_backup_ro)
-- =============================================================================
-- STATUS:
--   OPTIONAL / NOT WIRED INTO db/roles/provision_all_roles.sql.
--   NOT executed automatically by migrations or CI.
--
-- PURPOSE:
--   Provides a dedicated read-only logical backup role capable of running a
--   complete `pg_dump -Fc --no-owner --no-acl` across all 9 canonical VERIQ
--   tables (including public.schema_migrations, public.audit_logs,
--   public.revoked_tokens, and public.crawl_urls) and both ID sequences,
--   without holding INSERT, UPDATE, DELETE, TRUNCATE, CREATE, or DDL rights.
--
-- EXECUTION REQUIREMENTS (psql CLI ONLY — do NOT paste into Neon web editor):
--   1. Connect over TLS (`sslmode=verify-full`) to the DIRECT (non-pooler)
--      endpoint using the database owner / CREATEROLE admin role.
--   2. Export a pre-hashed SCRAM-SHA-256 verifier (never a plaintext password):
--        export VERIQ_BACKUP_RO_PG_VERIFIER="$(npx tsx scripts/hash-pg-scram.ts)"
--   3. Execute:
--        psql "$ADMIN_DIRECT_DATABASE_URL" -v ON_ERROR_STOP=1 \
--          -f db/roles/004_backup_readonly_role.sql
--
-- SECURITY:
--   - Enforces SCRAM-SHA-256 verifier format before any DDL executes.
--   - Sets `default_transaction_read_only = on` at the role level.
--   - Zero write, DDL, superuser, replication, or BYPASSRLS privileges.
--   - Never prints the verifier in logs (`ECHO none`).
-- =============================================================================

\set ON_ERROR_STOP on
\set ECHO none

\getenv veriq_backup_ro_verifier VERIQ_BACKUP_RO_PG_VERIFIER

\if :{?veriq_backup_ro_verifier}
\else
  \warn 'ERROR: Missing VERIQ_BACKUP_RO_PG_VERIFIER (SCRAM-SHA-256 verifier). Generate via: npx tsx scripts/hash-pg-scram.ts'
  \quit 1
\endif

SELECT
  CASE
    WHEN :'veriq_backup_ro_verifier' = '' THEN false
    WHEN :'veriq_backup_ro_verifier' ~ '^SCRAM-SHA-256\$[1-9][0-9]*:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$' THEN true
    ELSE false
  END AS verifier_valid
\gset

\if :verifier_valid
\else
  \warn 'ERROR: VERIQ_BACKUP_RO_PG_VERIFIER must be set to a valid SCRAM-SHA-256 verifier (non-zero iteration count).'
  \quit 1
\endif

BEGIN;

SELECT pg_advisory_xact_lock(92837465004);

-- Create or rotate veriq_backup_ro using least-privilege attributes
SELECT
  CASE
    WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_backup_ro')
      THEN format(
        'ALTER ROLE veriq_backup_ro WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
        :'veriq_backup_ro_verifier'
      )
    ELSE format(
      'CREATE ROLE veriq_backup_ro WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
      :'veriq_backup_ro_verifier'
    )
  END
\gexec

-- Enforce role-level read-only default (defense-in-depth for dumps & audits)
ALTER ROLE veriq_backup_ro SET default_transaction_read_only = on;
ALTER ROLE veriq_backup_ro SET search_path = pg_catalog, public;

-- Reset prior privileges on current database, schema, tables, and sequences
SELECT format('REVOKE ALL PRIVILEGES ON DATABASE %I FROM veriq_backup_ro', current_database())
\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO veriq_backup_ro', current_database())
\gexec

REVOKE ALL ON SCHEMA public FROM veriq_backup_ro;
GRANT USAGE ON SCHEMA public TO veriq_backup_ro;

REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM veriq_backup_ro;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM veriq_backup_ro;
REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM veriq_backup_ro;

-- Explicit SELECT grants ONLY on the 9 canonical VERIQ 001..005 tables
GRANT SELECT ON TABLE
  public.crawl_domains,
  public.crawl_urls,
  public.documents,
  public.crawl_runs,
  public.crawl_jobs,
  public.revoked_tokens,
  public.audit_logs,
  public.crawler_workers,
  public.schema_migrations
TO veriq_backup_ro;

-- Explicit USAGE, SELECT ONLY on canonical sequences (required by pg_dump)
GRANT USAGE, SELECT ON SEQUENCE
  public.crawl_domains_id_seq,
  public.crawl_urls_id_seq
TO veriq_backup_ro;

COMMIT;
