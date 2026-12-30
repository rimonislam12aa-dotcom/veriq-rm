-- =============================================================================
-- VERIQ — Controlled Maintenance Reconciliation: Migrations 011 & 012
-- File: db/maintenance/reconcile_011_012_tenant_constraints.sql
-- Target Engine: PostgreSQL 15+ / Neon PostgreSQL 18.7
-- =============================================================================
-- STATUS:
--   STANDALONE / OPERATOR-CONTROLLED MAINTENANCE SCRIPT ONLY.
--   NOT executed automatically by application startup, migrations, or CI.
--   DOES NOT execute migrations 001..015 or modify public.schema_migrations.
--   DOES NOT modify db/roles/*, grants, or Migration 014 (reserved/deferred).
--   DOES NOT delete, update, truncate, drop, or rewrite any existing data or
--   legacy single-column foreign keys.
--
-- PURPOSE:
--   Safely reconciles confirmed tenant schema drift where Migrations 011 and 012
--   are already recorded in public.schema_migrations, yet:
--     1. public.api_credentials lacks a valid ordered UNIQUE (organization_id, id)
--        constraint (causing Migration 013 SQLSTATE 42830).
--     2. One or more Migration 012 composite foreign keys referencing
--        public.api_credentials(organization_id, id) are missing:
--          - public.api_idempotency_keys.fk_api_idempotency_keys_org_credential
--          - public.background_jobs.fk_background_jobs_org_credential
--          - public.tenant_evidence_records.fk_tenant_evidence_records_org_credential
--   Also verifies (fail-closed, read-only) that public.api_consumers satisfies
--   the ordered UNIQUE (organization_id, id) prerequisite required by
--   Migration 013 (fk_api_usage_events_org_consumer).
--
-- TWO-PHASE LOCKING STRATEGY:
--   - Phase 1 (Transaction 1): bounded lock_timeout (5s), statement_timeout (60s),
--     fail-closed catalog & data-integrity preflight checks, idempotent
--     UNIQUE (organization_id, id) reconciliation (reusing an eligible existing
--     unique btree index via USING INDEX when present), and ADD CONSTRAINT ...
--     NOT VALID for missing composite foreign keys (short SHARE ROW EXCLUSIVE
--     lock; immediately enforces constraints for new/updated rows without
--     scanning existing rows).
--   - Phase 2 (Transaction 2): separate transaction with bounded lock_timeout (5s)
--     and statement_timeout (120s) runs VALIDATE CONSTRAINT on each unvalidated
--     composite foreign key (SHARE UPDATE EXCLUSIVE lock; does NOT block reads
--     or writes during full-table scan), followed by fail-closed postflight
--     assertions confirming convalidated = true and valid backing indexes.
--
--   IMPORTANT: NOT VALID does NOT permanently bypass validation of existing
--   rows. Existing rows MUST be validated by Phase 2 (convalidated = true)
--   before proceeding to Migration 013.
--
-- EXECUTION (psql CLI ONLY — direct non-pooler TLS sslmode=verify-full):
--   See db/maintenance/README_RECONCILE_011_012.md for full preflight checks,
--   snapshot requirements, and rollback/recovery procedures.
--
--   psql "$APPROVED_DIRECT_OWNER_DSN" \
--     -v ON_ERROR_STOP=1 \
--     -v expected_db="neondb" \
--     -v expected_neon_branch_id="<NEON_MIGRATION_TEST_BRANCH_ID>" \
--     -v confirm_reconcile="RECONCILE_011_012_TENANT_CONSTRAINTS" \
--     -f db/maintenance/reconcile_011_012_tenant_constraints.sql
--
--   To verify against an ephemeral local PostgreSQL 15+ test container (no
--   Neon branch ID): pass -v expected_neon_branch_id="" explicitly.
-- =============================================================================

\set ON_ERROR_STOP on
\set ECHO none

-- Require explicit operator target confirmation variables (no unsafe defaults)
\if :{?expected_db}
\else
  \warn 'ERROR: Missing required variable expected_db. Refusing to execute.'
  \quit 1
\endif

\if :{?confirm_reconcile}
\else
  \warn 'ERROR: Missing required variable confirm_reconcile. Must equal RECONCILE_011_012_TENANT_CONSTRAINTS.'
  \quit 1
\endif

\if :{?expected_neon_branch_id}
\else
  \warn 'ERROR: Missing required variable expected_neon_branch_id (pass exact Neon branch ID, or empty string only for non-Neon local test PostgreSQL).'
  \quit 1
\endif

SELECT
  (:'confirm_reconcile' = 'RECONCILE_011_012_TENANT_CONSTRAINTS') AS confirm_ok,
  (btrim(:'expected_db') <> '') AS db_non_empty
\gset

\if :confirm_ok
\else
  \warn 'ERROR: confirm_reconcile does not equal RECONCILE_011_012_TENANT_CONSTRAINTS. Aborting.'
  \quit 1
\endif

\if :db_non_empty
\else
  \warn 'ERROR: expected_db must be non-empty. Aborting.'
  \quit 1
\endif

-- =============================================================================
-- PHASE 1: Preflight Verification, 011 Composite UNIQUE, & 012 FKs (NOT VALID)
-- =============================================================================
BEGIN;

-- Coordinate exclusively with scripts/run-migrations.ts advisory lock
SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('veriq_schema_migrations', 0));

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Persist validated psql variables in transaction-local GUCs for DO blocks
SELECT
  pg_catalog.set_config('veriq.expected_db', :'expected_db', true),
  pg_catalog.set_config('veriq.expected_neon_branch_id', :'expected_neon_branch_id', true);

DO $$
DECLARE
  v_expected_db TEXT := pg_catalog.current_setting('veriq.expected_db', true);
  v_expected_branch TEXT := pg_catalog.current_setting('veriq.expected_neon_branch_id', true);
  v_actual_branch TEXT := pg_catalog.current_setting('neon.branch_id', true);
  v_server_ver INTEGER := pg_catalog.current_setting('server_version_num')::INTEGER;
  v_missing_versions TEXT;
  v_bad_col TEXT;
  v_pk_cols NAME[];
  v_pk_valid BOOLEAN;
  v_uq_name TEXT;
  v_uq_valid BOOLEAN;
  v_uq_idx_valid BOOLEAN;
  v_reusable_idx TEXT;
  v_name_conflict BOOLEAN;
  v_cred_null_count BIGINT;
  v_cred_dup_count BIGINT;
  v_orphan_count BIGINT;
  v_null_org_count BIGINT;
  v_cross_org_count BIGINT;
  v_fk_name TEXT;
  v_fk_valid BOOLEAN;
  v_fk_name_conflict BOOLEAN;
  v_spec RECORD;
BEGIN
  -- 1. Target safety & engine version checks
  IF pg_catalog.current_database() IS DISTINCT FROM v_expected_db THEN
    RAISE EXCEPTION
      'Safety block: connected database (%) does not match expected_db (%).',
      pg_catalog.current_database(), v_expected_db;
  END IF;

  IF pg_catalog.current_database() ~* '(^|[._-])(prod|production)([._-]|$)' THEN
    RAISE EXCEPTION
      'Safety block: refusing to run reconciliation against a database name matching production pattern (%).',
      pg_catalog.current_database();
  END IF;

  IF pg_catalog.current_setting('transaction_read_only') <> 'off' THEN
    RAISE EXCEPTION
      'Safety block: transaction_read_only is ON; write-capable maintenance session required.';
  END IF;

  IF v_expected_branch IS NOT NULL AND pg_catalog.btrim(v_expected_branch) <> '' THEN
    IF v_actual_branch IS NULL OR v_actual_branch IS DISTINCT FROM pg_catalog.btrim(v_expected_branch) THEN
      RAISE EXCEPTION
        'Safety block: Neon branch ID mismatch (expected %, observed %).',
        pg_catalog.btrim(v_expected_branch), COALESCE(v_actual_branch, '<unset>');
    END IF;
  END IF;

  IF v_server_ver < 150000 THEN
    RAISE EXCEPTION
      'Unsupported PostgreSQL version (%): version 15+ is required for column-list ON DELETE SET NULL (credential_id).',
      v_server_ver;
  END IF;

  -- 2. Required relation & migration ledger prerequisites (read-only checks)
  IF pg_catalog.to_regclass('public.schema_migrations') IS NULL
     OR pg_catalog.to_regclass('public.organizations') IS NULL
     OR pg_catalog.to_regclass('public.api_consumers') IS NULL
     OR pg_catalog.to_regclass('public.api_credentials') IS NULL
     OR pg_catalog.to_regclass('public.api_idempotency_keys') IS NULL
     OR pg_catalog.to_regclass('public.background_jobs') IS NULL
     OR pg_catalog.to_regclass('public.tenant_evidence_records') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: required tables from migrations 001..012 are not all present.';
  END IF;

  SELECT pg_catalog.string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing_versions
  FROM (VALUES ('011'), ('012')) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing_versions IS NOT NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: migration version(s) % not recorded in public.schema_migrations. This script does not run migrations.',
      v_missing_versions;
  END IF;

  -- 3. Verify exact column names, UUID types, and required NOT NULL flags
  SELECT pg_catalog.string_agg(req.label, ', ' ORDER BY req.label)
    INTO v_bad_col
  FROM (
    VALUES
      ('api_credentials.id uuid NOT NULL', 'api_credentials', 'id', 'uuid', true),
      ('api_credentials.organization_id uuid NOT NULL', 'api_credentials', 'organization_id', 'uuid', true),
      ('api_consumers.id uuid NOT NULL', 'api_consumers', 'id', 'uuid', true),
      ('api_consumers.organization_id uuid NOT NULL', 'api_consumers', 'organization_id', 'uuid', true),
      ('api_idempotency_keys.owner_organization_id uuid', 'api_idempotency_keys', 'owner_organization_id', 'uuid', false),
      ('api_idempotency_keys.credential_id uuid', 'api_idempotency_keys', 'credential_id', 'uuid', false),
      ('background_jobs.owner_organization_id uuid', 'background_jobs', 'owner_organization_id', 'uuid', false),
      ('background_jobs.credential_id uuid', 'background_jobs', 'credential_id', 'uuid', false),
      ('tenant_evidence_records.organization_id uuid NOT NULL', 'tenant_evidence_records', 'organization_id', 'uuid', true),
      ('tenant_evidence_records.credential_id uuid', 'tenant_evidence_records', 'credential_id', 'uuid', false)
  ) AS req(label, relname, colname, expected_type, require_notnull)
  WHERE NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_attribute a
    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relname = req.relname
      AND a.attname = req.colname
      AND a.attnum > 0
      AND NOT a.attisdropped
      AND pg_catalog.format_type(a.atttypid, a.atttypmod) = req.expected_type
      AND (NOT req.require_notnull OR a.attnotnull)
  );

  IF v_bad_col IS NOT NULL THEN
    RAISE EXCEPTION
      'Schema prerequisite mismatch — missing or incompatible column definition(s): %.',
      v_bad_col;
  END IF;

  -- 4. Confirm public.api_credentials.id remains a valid PRIMARY KEY
  SELECT
    pg_catalog.array_agg(att.attname ORDER BY u.ord),
    bool_and(con.convalidated AND COALESCE(idx.indisvalid AND idx.indisready AND idx.indislive, false))
  INTO v_pk_cols, v_pk_valid
  FROM pg_catalog.pg_constraint con
  JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
  JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
  LEFT JOIN pg_catalog.pg_index idx ON idx.indexrelid = con.conindid
  JOIN LATERAL pg_catalog.unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord) ON true
  JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
  WHERE nsp.nspname = 'public'
    AND rel.relname = 'api_credentials'
    AND con.contype = 'p'
  GROUP BY con.oid;

  IF v_pk_cols IS DISTINCT FROM ARRAY['id']::NAME[] OR NOT COALESCE(v_pk_valid, false) THEN
    RAISE EXCEPTION
      'Prerequisite failed: public.api_credentials must have a valid PRIMARY KEY on (id) (observed cols=%, valid=%).',
      v_pk_cols, v_pk_valid;
  END IF;

  -- 5. Confirm public.api_consumers satisfies ordered UNIQUE/PK (organization_id, id)
  --    Required by Migration 013 fk_api_usage_events_org_consumer.
  --    Strictly verify & fail closed (do not mutate api_consumers implicitly).
  v_uq_name := NULL;
  SELECT con.conname,
         con.convalidated,
         COALESCE(
           idx.indisvalid AND idx.indisready AND idx.indislive
           AND idx.indpred IS NULL AND idx.indexprs IS NULL,
           false
         )
    INTO v_uq_name, v_uq_valid, v_uq_idx_valid
  FROM pg_catalog.pg_constraint con
  JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
  JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
  LEFT JOIN pg_catalog.pg_index idx ON idx.indexrelid = con.conindid
  WHERE nsp.nspname = 'public'
    AND rel.relname = 'api_consumers'
    AND con.contype IN ('p', 'u')
    AND con.condeferrable = false
    AND (
      SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
      FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
      JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
    ) = ARRAY['organization_id', 'id']::NAME[]
  ORDER BY (con.conname = 'uq_api_consumers_org_id') DESC, con.conname ASC
  LIMIT 1;

  IF v_uq_name IS NULL OR NOT COALESCE(v_uq_valid, false) OR NOT COALESCE(v_uq_idx_valid, false) THEN
    RAISE EXCEPTION
      'Prerequisite failed: public.api_consumers lacks a valid non-partial UNIQUE/PK constraint on ordered (organization_id, id) required by Migration 013 fk_api_usage_events_org_consumer (found=%, validated=%, idx_ok=%).',
      v_uq_name, v_uq_valid, v_uq_idx_valid;
  END IF;

  RAISE NOTICE 'Verified prerequisite: public.api_consumers(organization_id, id) satisfied by constraint "%".', v_uq_name;

  -- 6. Reconcile Migration 011 composite UNIQUE on public.api_credentials(organization_id, id)
  v_uq_name := NULL;
  SELECT con.conname,
         con.convalidated,
         COALESCE(
           idx.indisvalid AND idx.indisready AND idx.indislive
           AND idx.indpred IS NULL AND idx.indexprs IS NULL,
           false
         )
    INTO v_uq_name, v_uq_valid, v_uq_idx_valid
  FROM pg_catalog.pg_constraint con
  JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
  JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
  LEFT JOIN pg_catalog.pg_index idx ON idx.indexrelid = con.conindid
  WHERE nsp.nspname = 'public'
    AND rel.relname = 'api_credentials'
    AND con.contype IN ('p', 'u')
    AND con.condeferrable = false
    AND (
      SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
      FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
      JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
    ) = ARRAY['organization_id', 'id']::NAME[]
  ORDER BY (con.conname = 'uq_api_credentials_org_id') DESC, con.conname ASC
  LIMIT 1;

  IF v_uq_name IS NOT NULL THEN
    IF NOT COALESCE(v_uq_valid, false) OR NOT COALESCE(v_uq_idx_valid, false) THEN
      RAISE EXCEPTION
        'Existing constraint "%" on public.api_credentials(organization_id, id) is invalid or backed by an unusable index (validated=%, idx_ok=%). Manual inspection required.',
        v_uq_name, v_uq_valid, v_uq_idx_valid;
    END IF;
    RAISE NOTICE 'No-op: public.api_credentials(organization_id, id) already enforced by valid constraint "%".', v_uq_name;
  ELSE
    -- Fail closed if target constraint name is already occupied by a different constraint
    SELECT EXISTS (
      SELECT 1
      FROM pg_catalog.pg_constraint con
      WHERE con.conrelid = 'public.api_credentials'::regclass
        AND con.conname = 'uq_api_credentials_org_id'
    ) INTO v_name_conflict;

    IF v_name_conflict THEN
      RAISE EXCEPTION
        'Constraint name conflict: uq_api_credentials_org_id already exists on public.api_credentials with an incompatible definition.';
    END IF;

    -- Explicit row-level NULL and duplicate preflight before index promotion or constraint creation
    SELECT COUNT(*)
      INTO v_cred_null_count
    FROM public.api_credentials
    WHERE organization_id IS NULL OR id IS NULL;

    IF v_cred_null_count > 0 THEN
      RAISE EXCEPTION
        'Data integrity preflight failed on public.api_credentials: % row(s) have NULL organization_id or id. Aborting without modifying any rows.',
        v_cred_null_count;
    END IF;

    SELECT COUNT(*)
      INTO v_cred_dup_count
    FROM (
      SELECT organization_id, id
      FROM public.api_credentials
      GROUP BY organization_id, id
      HAVING COUNT(*) > 1
    ) dup;

    IF v_cred_dup_count > 0 THEN
      RAISE EXCEPTION
        'Data integrity preflight failed on public.api_credentials: % duplicate (organization_id, id) pair(s) detected. Aborting without modifying any rows.',
        v_cred_dup_count;
    END IF;

    -- Look for an eligible standalone unique btree index to promote via USING INDEX (zero duplicate index)
    SELECT idx_cls.relname
      INTO v_reusable_idx
    FROM pg_catalog.pg_index idx
    JOIN pg_catalog.pg_class tbl ON tbl.oid = idx.indrelid
    JOIN pg_catalog.pg_namespace nsp ON nsp.oid = tbl.relnamespace
    JOIN pg_catalog.pg_class idx_cls ON idx_cls.oid = idx.indexrelid
    JOIN pg_catalog.pg_am am ON am.oid = idx_cls.relam
    WHERE nsp.nspname = 'public'
      AND tbl.relname = 'api_credentials'
      AND idx.indisunique = true
      AND idx.indisvalid = true
      AND idx.indisready = true
      AND idx.indislive = true
      AND idx.indpred IS NULL
      AND idx.indexprs IS NULL
      AND am.amname = 'btree'
      AND idx.indnatts = 2
      AND idx.indnkeyatts = 2
      AND idx.indoption[0] = 0
      AND idx.indoption[1] = 0
      AND idx.indcollation[0] = 0
      AND idx.indcollation[1] = 0
      AND NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint con
        WHERE con.conindid = idx.indexrelid
      )
      AND (
        SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
        FROM pg_catalog.unnest(idx.indkey::SMALLINT[]) WITH ORDINALITY AS u(attnum, ord)
        JOIN pg_catalog.pg_attribute att ON att.attrelid = tbl.oid AND att.attnum = u.attnum
      ) = ARRAY['organization_id', 'id']::NAME[]
    ORDER BY (idx_cls.relname = 'uq_api_credentials_org_id') DESC, idx_cls.relname ASC
    LIMIT 1;

    IF v_reusable_idx IS NOT NULL THEN
      EXECUTE pg_catalog.format(
        'ALTER TABLE public.api_credentials ADD CONSTRAINT uq_api_credentials_org_id UNIQUE USING INDEX %I',
        v_reusable_idx
      );
      RAISE NOTICE 'Reconciled: promoted existing unique index "%" to constraint uq_api_credentials_org_id.', v_reusable_idx;
    ELSE
      -- Fail closed if an incompatible relation/index already occupies the name uq_api_credentials_org_id
      IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relname = 'uq_api_credentials_org_id'
      ) THEN
        RAISE EXCEPTION
          'Relation/index name conflict: public.uq_api_credentials_org_id already exists but is not eligible for UNIQUE USING INDEX (may be partial, expression, invalid, or wrong columns/type).';
      END IF;

      ALTER TABLE public.api_credentials
        ADD CONSTRAINT uq_api_credentials_org_id UNIQUE (organization_id, id);
      RAISE NOTICE 'Reconciled: added constraint uq_api_credentials_org_id UNIQUE (organization_id, id) on public.api_credentials.';
    END IF;
  END IF;

  -- 7. Migration 012 data integrity preflight (fail-closed; zero deletes or rewrites)
  FOR v_spec IN
    SELECT * FROM (
      VALUES
        ('api_idempotency_keys', 'owner_organization_id', 'fk_api_idempotency_keys_org_credential'),
        ('background_jobs', 'owner_organization_id', 'fk_background_jobs_org_credential'),
        ('tenant_evidence_records', 'organization_id', 'fk_tenant_evidence_records_org_credential')
    ) AS s(tbl_name, org_col, fk_name)
  LOOP
    EXECUTE pg_catalog.format(
      'SELECT
         COUNT(*) FILTER (WHERE t.credential_id IS NOT NULL AND c.id IS NULL),
         COUNT(*) FILTER (WHERE t.credential_id IS NOT NULL AND t.%I IS NULL),
         COUNT(*) FILTER (WHERE t.credential_id IS NOT NULL AND c.id IS NOT NULL AND c.organization_id IS DISTINCT FROM t.%I)
       FROM public.%I t
       LEFT JOIN public.api_credentials c ON c.id = t.credential_id',
      v_spec.org_col,
      v_spec.org_col,
      v_spec.tbl_name
    ) INTO v_orphan_count, v_null_org_count, v_cross_org_count;

    IF v_orphan_count > 0 OR v_null_org_count > 0 OR v_cross_org_count > 0 THEN
      RAISE EXCEPTION
        'Data integrity preflight failed on public.% (orphan_credentials=%, null_org_with_credential=%, cross_org_mismatches=%). Aborting without modifying any rows.',
        v_spec.tbl_name, v_orphan_count, v_null_org_count, v_cross_org_count;
    END IF;

    -- 8. Idempotent Phase 1: check equivalent composite FK by actual definition, else ADD ... NOT VALID
    v_fk_name := NULL;
    SELECT con.conname, con.convalidated
      INTO v_fk_name, v_fk_valid
    FROM pg_catalog.pg_constraint con
    JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
    JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
    WHERE nsp.nspname = 'public'
      AND rel.relname = v_spec.tbl_name
      AND con.contype = 'f'
      AND con.confrelid = 'public.api_credentials'::regclass
      AND con.confdeltype = 'n'
      AND (
        SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
        FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
        JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
      ) = ARRAY[v_spec.org_col, 'credential_id']::NAME[]
      AND (
        SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
        FROM pg_catalog.unnest(con.confkey) WITH ORDINALITY AS u(attnum, ord)
        JOIN pg_catalog.pg_attribute att ON att.attrelid = con.confrelid AND att.attnum = u.attnum
      ) = ARRAY['organization_id', 'id']::NAME[]
      AND COALESCE(
        (
          SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
          FROM pg_catalog.unnest(con.confdelsetcols) WITH ORDINALITY AS u(attnum, ord)
          JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
        ),
        ARRAY[]::NAME[]
      ) = ARRAY['credential_id']::NAME[]
    ORDER BY (con.conname = v_spec.fk_name) DESC, con.conname ASC
    LIMIT 1;

    IF v_fk_name IS NOT NULL THEN
      IF v_fk_valid THEN
        RAISE NOTICE 'No-op: public.% already enforces validated composite FK "%".', v_spec.tbl_name, v_fk_name;
      ELSE
        RAISE NOTICE 'Pending Phase 2 validation: public.% already has unvalidated composite FK "%".', v_spec.tbl_name, v_fk_name;
      END IF;
    ELSE
      SELECT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint con
        WHERE con.conrelid = pg_catalog.to_regclass(pg_catalog.format('public.%I', v_spec.tbl_name))
          AND con.conname = v_spec.fk_name
      ) INTO v_fk_name_conflict;

      IF v_fk_name_conflict THEN
        RAISE EXCEPTION
          'Constraint name conflict: "%" already exists on public.% with an incompatible definition.',
          v_spec.fk_name, v_spec.tbl_name;
      END IF;

      -- Legacy single-column *_credential_id_fkey constraints are intentionally preserved untouched.
      EXECUTE pg_catalog.format(
        'ALTER TABLE public.%I
           ADD CONSTRAINT %I
           FOREIGN KEY (%I, credential_id)
           REFERENCES public.api_credentials(organization_id, id)
           ON DELETE SET NULL (credential_id)
           NOT VALID',
        v_spec.tbl_name,
        v_spec.fk_name,
        v_spec.org_col
      );
      RAISE NOTICE 'Phase 1 added (NOT VALID): public.% constraint "%".', v_spec.tbl_name, v_spec.fk_name;
    END IF;
  END LOOP;
END
$$;

COMMIT;

-- =============================================================================
-- PHASE 2: Validate Composite Foreign Keys (Separate Transaction)
--   Uses SHARE UPDATE EXCLUSIVE lock during full-table scan (does NOT block
--   concurrent reads or writes), then runs fail-closed postflight assertions.
-- =============================================================================
BEGIN;

SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('veriq_schema_migrations', 0));

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '120s';

DO $$
DECLARE
  v_spec RECORD;
  v_fk_name TEXT;
  v_fk_valid BOOLEAN;
  v_cred_uq_ok BOOLEAN;
  v_cons_uq_ok BOOLEAN;
BEGIN
  -- 1. Validate any unvalidated Migration 012 composite FKs (by definition, not name alone)
  FOR v_spec IN
    SELECT * FROM (
      VALUES
        ('api_idempotency_keys', 'owner_organization_id', 'fk_api_idempotency_keys_org_credential'),
        ('background_jobs', 'owner_organization_id', 'fk_background_jobs_org_credential'),
        ('tenant_evidence_records', 'organization_id', 'fk_tenant_evidence_records_org_credential')
    ) AS s(tbl_name, org_col, fk_name)
  LOOP
    v_fk_name := NULL;
    SELECT con.conname, con.convalidated
      INTO v_fk_name, v_fk_valid
    FROM pg_catalog.pg_constraint con
    JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
    JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
    WHERE nsp.nspname = 'public'
      AND rel.relname = v_spec.tbl_name
      AND con.contype = 'f'
      AND con.confrelid = 'public.api_credentials'::regclass
      AND con.confdeltype = 'n'
      AND (
        SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
        FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
        JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
      ) = ARRAY[v_spec.org_col, 'credential_id']::NAME[]
      AND (
        SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
        FROM pg_catalog.unnest(con.confkey) WITH ORDINALITY AS u(attnum, ord)
        JOIN pg_catalog.pg_attribute att ON att.attrelid = con.confrelid AND att.attnum = u.attnum
      ) = ARRAY['organization_id', 'id']::NAME[]
      AND COALESCE(
        (
          SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
          FROM pg_catalog.unnest(con.confdelsetcols) WITH ORDINALITY AS u(attnum, ord)
          JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
        ),
        ARRAY[]::NAME[]
      ) = ARRAY['credential_id']::NAME[]
    ORDER BY (con.conname = v_spec.fk_name) DESC, con.conname ASC
    LIMIT 1;

    IF v_fk_name IS NULL THEN
      RAISE EXCEPTION
        'Phase 2 failed: expected composite FK matching (%, credential_id) -> public.api_credentials(organization_id, id) missing on public.%.',
        v_spec.org_col, v_spec.tbl_name;
    END IF;

    IF NOT COALESCE(v_fk_valid, false) THEN
      EXECUTE pg_catalog.format(
        'ALTER TABLE public.%I VALIDATE CONSTRAINT %I',
        v_spec.tbl_name,
        v_fk_name
      );
      RAISE NOTICE 'Phase 2 validated: public.% constraint "%".', v_spec.tbl_name, v_fk_name;
    END IF;
  END LOOP;

  -- 2. Postflight assertions: confirm all required UNIQUE constraints and FKs are valid
  SELECT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint con
    JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
    JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
    JOIN pg_catalog.pg_index idx ON idx.indexrelid = con.conindid
    WHERE nsp.nspname = 'public'
      AND rel.relname = 'api_credentials'
      AND con.contype IN ('p', 'u')
      AND con.condeferrable = false
      AND con.convalidated = true
      AND idx.indisvalid AND idx.indisready AND idx.indislive
      AND idx.indpred IS NULL AND idx.indexprs IS NULL
      AND (
        SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
        FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
        JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
      ) = ARRAY['organization_id', 'id']::NAME[]
  ) INTO v_cred_uq_ok;

  IF NOT v_cred_uq_ok THEN
    RAISE EXCEPTION 'Postflight failed: valid UNIQUE/PK (organization_id, id) missing on public.api_credentials.';
  END IF;

  SELECT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint con
    JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
    JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
    JOIN pg_catalog.pg_index idx ON idx.indexrelid = con.conindid
    WHERE nsp.nspname = 'public'
      AND rel.relname = 'api_consumers'
      AND con.contype IN ('p', 'u')
      AND con.condeferrable = false
      AND con.convalidated = true
      AND idx.indisvalid AND idx.indisready AND idx.indislive
      AND idx.indpred IS NULL AND idx.indexprs IS NULL
      AND (
        SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
        FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
        JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
      ) = ARRAY['organization_id', 'id']::NAME[]
  ) INTO v_cons_uq_ok;

  IF NOT v_cons_uq_ok THEN
    RAISE EXCEPTION 'Postflight failed: valid UNIQUE/PK (organization_id, id) missing on public.api_consumers.';
  END IF;

  FOR v_spec IN
    SELECT * FROM (
      VALUES
        ('api_idempotency_keys', 'owner_organization_id'),
        ('background_jobs', 'owner_organization_id'),
        ('tenant_evidence_records', 'organization_id')
    ) AS s(tbl_name, org_col)
  LOOP
    SELECT con.convalidated
      INTO v_fk_valid
    FROM pg_catalog.pg_constraint con
    JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
    JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
    WHERE nsp.nspname = 'public'
      AND rel.relname = v_spec.tbl_name
      AND con.contype = 'f'
      AND con.convalidated = true
      AND con.confrelid = 'public.api_credentials'::regclass
      AND con.confdeltype = 'n'
      AND (
        SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
        FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
        JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
      ) = ARRAY[v_spec.org_col, 'credential_id']::NAME[]
      AND (
        SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
        FROM pg_catalog.unnest(con.confkey) WITH ORDINALITY AS u(attnum, ord)
        JOIN pg_catalog.pg_attribute att ON att.attrelid = con.confrelid AND att.attnum = u.attnum
      ) = ARRAY['organization_id', 'id']::NAME[]
      AND COALESCE(
        (
          SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
          FROM pg_catalog.unnest(con.confdelsetcols) WITH ORDINALITY AS u(attnum, ord)
          JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
        ),
        ARRAY[]::NAME[]
      ) = ARRAY['credential_id']::NAME[]
    LIMIT 1;

    IF NOT COALESCE(v_fk_valid, false) THEN
      RAISE EXCEPTION
        'Postflight failed: validated composite FK missing on public.% (%, credential_id) -> public.api_credentials(organization_id, id).',
        v_spec.tbl_name, v_spec.org_col;
    END IF;
  END LOOP;

  RAISE NOTICE 'Postflight OK: Migration 011/012 composite tenant constraints verified valid. Schema ledger untouched.';
END
$$;

COMMIT;
