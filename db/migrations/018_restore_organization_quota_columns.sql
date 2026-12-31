-- VERIQ Migration 018 — Restore Missing Quota Columns on public.organizations
-- Additive idempotent PostgreSQL 16+ / Neon PostgreSQL 18.7 migration.
-- Preserves all existing 001..013 and 015..017 tables, rows, triggers, constraints,
-- ownership, and role privileges. Migration 014 remains reserved.
--
-- ROOT CAUSE FIXED (SQLSTATE 42703 in GET /api/me/organizations):
--   Migration 011 defines burst_limit, concurrency_limit, and monthly_unit_quota
--   in `CREATE TABLE IF NOT EXISTS public.organizations (...)`. When an earlier
--   revision created public.organizations without those columns, `CREATE TABLE IF NOT EXISTS`
--   was a no-op and left public.organizations missing:
--     - burst_limit
--     - concurrency_limit
--     - monthly_unit_quota
--   which causes PostgresUserIdentityStore.listOrganizationsForUser() to fail with
--   SQLSTATE 42703 (undefined_column).
--
-- EXECUTION & PRIVILEGE BOUNDARY:
--   Must be executed by the authorized database/table owner over direct TLS (`sslmode=verify-full`).
--   The runtime control-plane role (`veriq_api_control_plane`) intentionally cannot ALTER TABLE
--   and receives no expanded permissions or ownership changes from this migration.
--
-- ROLLBACK DOCUMENTATION:
--   Do not drop columns referenced by application queries in a live environment.
--   If ever reverted during an authorized maintenance window with compatible code:
--   1. ALTER TABLE public.organizations
--        DROP COLUMN IF EXISTS monthly_unit_quota,
--        DROP COLUMN IF EXISTS concurrency_limit,
--        DROP COLUMN IF EXISTS burst_limit;
--   2. DELETE FROM public.schema_migrations WHERE version = '018';

BEGIN;

-- Acquire shared migration advisory lock strictly before schema_migrations checks or DDL
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
SET LOCAL standard_conforming_strings = on;

DO $$
DECLARE
  v_missing TEXT;
BEGIN
  IF to_regclass('public.schema_migrations') IS NULL
     OR to_regclass('public.organizations') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply 001..013 and 015..017 before 018_restore_organization_quota_columns.sql.';
  END IF;

  SELECT string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing
  FROM (
    VALUES
      ('001'), ('002'), ('003'), ('004'), ('005'), ('006'),
      ('007'), ('008'), ('009'), ('010'), ('011'), ('012'), ('013'),
      ('015'), ('016'), ('017')
  ) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION
      'Prerequisite schema_migrations versions missing: % — reconcile 001..013 and 015..017 before applying 018.',
      v_missing;
  END IF;
END
$$;

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

DO $$
DECLARE
  v_missing_cols TEXT;
  v_missing_checks TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '018') THEN
    RAISE NOTICE 'Migration 018 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  -- Add missing quota columns idempotently without modifying or deleting existing rows
  ALTER TABLE public.organizations
    ADD COLUMN IF NOT EXISTS burst_limit INTEGER NOT NULL DEFAULT 15;

  ALTER TABLE public.organizations
    ADD COLUMN IF NOT EXISTS concurrency_limit INTEGER NOT NULL DEFAULT 5;

  ALTER TABLE public.organizations
    ADD COLUMN IF NOT EXISTS monthly_unit_quota INTEGER NOT NULL DEFAULT 30000;

  -- Ensure range CHECK constraints matching Migration 011 exist for each column
  -- (checks existing catalog constraints first to avoid duplicate CHECK definitions on fresh DBs)
  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint c
    JOIN pg_catalog.pg_attribute a
      ON a.attrelid = c.conrelid
     AND a.attnum = ANY (c.conkey)
    WHERE c.conrelid = 'public.organizations'::regclass
      AND c.contype = 'c'
      AND c.convalidated = true
      AND NOT a.attisdropped
      AND a.attname = 'burst_limit'
  ) THEN
    ALTER TABLE public.organizations
      ADD CONSTRAINT chk_organizations_burst_limit_range
      CHECK (burst_limit BETWEEN 1 AND 100000);
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint c
    JOIN pg_catalog.pg_attribute a
      ON a.attrelid = c.conrelid
     AND a.attnum = ANY (c.conkey)
    WHERE c.conrelid = 'public.organizations'::regclass
      AND c.contype = 'c'
      AND c.convalidated = true
      AND NOT a.attisdropped
      AND a.attname = 'concurrency_limit'
  ) THEN
    ALTER TABLE public.organizations
      ADD CONSTRAINT chk_organizations_concurrency_limit_range
      CHECK (concurrency_limit BETWEEN 1 AND 10000);
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint c
    JOIN pg_catalog.pg_attribute a
      ON a.attrelid = c.conrelid
     AND a.attnum = ANY (c.conkey)
    WHERE c.conrelid = 'public.organizations'::regclass
      AND c.contype = 'c'
      AND c.convalidated = true
      AND NOT a.attisdropped
      AND a.attname = 'monthly_unit_quota'
  ) THEN
    ALTER TABLE public.organizations
      ADD CONSTRAINT chk_organizations_monthly_unit_quota_range
      CHECK (monthly_unit_quota BETWEEN 1 AND 1000000000);
  END IF;

  -- Fail closed if any of the three columns or their validated CHECK constraints are still missing
  SELECT pg_catalog.string_agg(req.col_name, ', ' ORDER BY req.col_name)
    INTO v_missing_cols
  FROM (
    VALUES ('burst_limit'), ('concurrency_limit'), ('monthly_unit_quota')
  ) AS req(col_name)
  WHERE NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_attribute a
    WHERE a.attrelid = 'public.organizations'::regclass
      AND a.attname = req.col_name
      AND a.attnum > 0
      AND NOT a.attisdropped
      AND a.attnotnull = true
      AND pg_catalog.format_type(a.atttypid, a.atttypmod) = 'integer'
  );

  IF v_missing_cols IS NOT NULL THEN
    RAISE EXCEPTION
      'Verification failed after Migration 018 DDL: public.organizations missing integer NOT NULL column(s): %.',
      v_missing_cols;
  END IF;

  SELECT pg_catalog.string_agg(req.col_name, ', ' ORDER BY req.col_name)
    INTO v_missing_checks
  FROM (
    VALUES ('burst_limit'), ('concurrency_limit'), ('monthly_unit_quota')
  ) AS req(col_name)
  WHERE NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint c
    JOIN pg_catalog.pg_attribute a
      ON a.attrelid = c.conrelid
     AND a.attnum = ANY (c.conkey)
    WHERE c.conrelid = 'public.organizations'::regclass
      AND c.contype = 'c'
      AND c.convalidated = true
      AND NOT a.attisdropped
      AND a.attname = req.col_name
  );

  IF v_missing_checks IS NOT NULL THEN
    RAISE EXCEPTION
      'Verification failed after Migration 018 DDL: public.organizations missing validated CHECK constraint(s) for: %.',
      v_missing_checks;
  END IF;

  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '018',
    '018_restore_organization_quota_columns.sql',
    'Restore missing burst_limit, concurrency_limit, and monthly_unit_quota columns and range checks on public.organizations'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
