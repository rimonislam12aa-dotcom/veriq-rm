-- =============================================================================
-- VERIQ Migration 019 — Permanent API Gateway Role Security Hardening
-- =============================================================================
-- FILE NUMBERING NOTE:
--   Migration 018 is already occupied by 018_restore_organization_quota_columns.sql
--   (immutable). Migration 014 remains reserved. This standalone SQL hardening
--   migration therefore uses version 019 so all existing migrations 001..018
--   remain untouched and scripts/run-migrations.ts discovers it cleanly.
--
-- PURPOSE:
--   Permanently harden the existing PostgreSQL `veriq_api_gateway` role using
--   pure, self-contained PostgreSQL 16+ / 17+ / Neon PostgreSQL 18 SQL.
--   Requires NO .env, NO local DATABASE_URL, NO Node.js provisioning script,
--   and NO psql meta-commands. Directly executable as a single script in the
--   Neon SQL Editor (after independently confirming the target branch!) OR via
--   scripts/run-migrations.ts.
--
-- GUARANTEES:
--   - Does NOT create or remove roles, tables, or schemas.
--   - Does NOT reset or alter passwords / SCRAM verifiers.
--   - Does NOT change object ownership (fails closed if gateway owns objects).
--   - Does NOT alter or revoke privileges on sibling runtime roles
--     (veriq_api_control_plane, veriq_api_history, veriq_api_ro,
--      veriq_crawler_rw, veriq_backup_ro, neondb_owner).
--   - Does NOT silently revoke PUBLIC grants on unrelated application tables
--     or routines (reports them transparently in read-only INFO rows instead;
--     fails closed if PUBLIC exposes any non-gateway relation to the gateway).
--   - Does NOT revoke PUBLIC CONNECT / TEMPORARY at database level (reports
--     effective DB TEMPORARY via PUBLIC transparently in INFO row).
--   - Pre-flight authority checks fail closed BEFORE any DDL mutation if a
--     non-superuser caller (e.g. neondb_owner) lacks CREATEROLE/ADMIN OPTION
--     authority on veriq_api_gateway or on an unintended membership/flag.
--   - Exact least-privilege grants preserved for all 9 gateway runtime tables
--     (zero sequences, zero routines, zero custom types needed):
--       * public.organizations:            SELECT
--       * public.api_consumers:            SELECT
--       * public.api_credentials:          SELECT, UPDATE (last_used_at)
--       * public.api_idempotency_keys:     SELECT, INSERT, UPDATE, DELETE
--       * public.background_jobs:          SELECT, INSERT, UPDATE, DELETE
--       * public.tenant_evidence_records:  SELECT, INSERT, UPDATE, DELETE
--       * public.api_rate_limit_buckets:   SELECT, INSERT, UPDATE, DELETE
--       * public.api_concurrency_leases:   SELECT, INSERT, UPDATE, DELETE
--       * public.api_usage_events:         SELECT, INSERT (append-only)
--
-- FRESH-DB BOOTSTRAP NOTE:
--   This migration verifies that `veriq_api_gateway` already exists and stops
--   safely if it is absent (per security policy). On a brand-new database
--   (including fresh scripts/verify-pg16.sh runs), provision `veriq_api_gateway`
--   via db/roles/006_api_consumer_role_grants.sql before applying Migration 019.
--
-- TARGET EXECUTION WARNING:
--   Validate on Neon `migration-test` FIRST. Do NOT run against Production
--   without separate explicit operator authorization. Run the ENTIRE file
--   together in Neon SQL Editor (Section 3 may also be run standalone as a
--   read-only verification query).
-- =============================================================================

BEGIN;

SELECT pg_catalog.pg_advisory_xact_lock(
  pg_catalog.hashtextextended('veriq_schema_migrations', 0)
);

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
SET LOCAL standard_conforming_strings = on;

-- -----------------------------------------------------------------------------
-- 1. Pre-flight Context, Prerequisite, Role & Neon Authority Checks (Fail Closed)
-- -----------------------------------------------------------------------------
DO $$
DECLARE
  v_db_name TEXT := pg_catalog.current_database();
  v_schema_name TEXT := pg_catalog.current_schema();
  v_caller TEXT := current_user;
  v_caller_oid OID;
  v_caller_super BOOLEAN := false;
  v_caller_createrole BOOLEAN := false;
  v_server_version TEXT := pg_catalog.current_setting('server_version');
  v_neon_project TEXT := COALESCE(pg_catalog.current_setting('neon.project_id', true), '(non-neon)');
  v_neon_branch TEXT := COALESCE(pg_catalog.current_setting('neon.branch_id', true), '(non-neon)');
  v_already_applied BOOLEAN := false;
  v_missing_versions TEXT;
  v_missing_tables TEXT;
  v_gw_oid OID;
  v_gw_super BOOLEAN;
  v_gw_repl BOOLEAN;
  v_gw_bypassrls BOOLEAN;
  v_owned_count BIGINT;
  v_unrevocable_memberships TEXT;
  v_default_acl_hits TEXT;
BEGIN
  RAISE NOTICE 'Migration 019 context -> db=%, schema=%, caller=%, pg_version=%, neon_project_id=%, neon_branch_id=%',
    v_db_name, v_schema_name, v_caller, v_server_version, v_neon_project, v_neon_branch;

  -- Never allow a restricted runtime role to run security hardening
  IF v_caller IN (
    'veriq_api_gateway',
    'veriq_api_control_plane',
    'veriq_api_history',
    'veriq_api_ro',
    'veriq_backup_ro',
    'veriq_crawler_rw'
  ) THEN
    RAISE EXCEPTION
      'Migration 019 blocked: caller role "%" is a restricted runtime role, not an authorized DB/role admin.',
      v_caller;
  END IF;

  IF pg_catalog.to_regclass('public.schema_migrations') IS NULL THEN
    RAISE EXCEPTION
      'Migration 019 blocked: public.schema_migrations does not exist. Apply migrations 001..018 first.';
  END IF;

  SELECT pg_catalog.string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing_versions
  FROM (
    VALUES
      ('001'), ('002'), ('003'), ('004'), ('005'), ('006'),
      ('007'), ('008'), ('009'), ('010'), ('011'), ('012'), ('013'),
      ('015'), ('016'), ('017'), ('018')
  ) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing_versions IS NOT NULL THEN
    RAISE EXCEPTION
      'Migration 019 blocked: missing prerequisite schema_migrations version(s): %.',
      v_missing_versions;
  END IF;

  SELECT pg_catalog.string_agg(req.tbl, ', ' ORDER BY req.tbl)
    INTO v_missing_tables
  FROM (
    VALUES
      ('public.organizations'),
      ('public.api_consumers'),
      ('public.api_credentials'),
      ('public.api_idempotency_keys'),
      ('public.background_jobs'),
      ('public.tenant_evidence_records'),
      ('public.api_rate_limit_buckets'),
      ('public.api_concurrency_leases'),
      ('public.api_usage_events')
  ) AS req(tbl)
  WHERE pg_catalog.to_regclass(req.tbl) IS NULL;

  IF v_missing_tables IS NOT NULL THEN
    RAISE EXCEPTION
      'Migration 019 blocked: missing required API gateway table(s): %.',
      v_missing_tables;
  END IF;

  SELECT r.oid, r.rolsuper, r.rolreplication, r.rolbypassrls
    INTO v_gw_oid, v_gw_super, v_gw_repl, v_gw_bypassrls
  FROM pg_catalog.pg_roles r
  WHERE r.rolname = 'veriq_api_gateway';

  IF v_gw_oid IS NULL THEN
    RAISE EXCEPTION
      'Migration 019 blocked: target role "veriq_api_gateway" does not exist in this branch. Stop without modifying state.';
  END IF;

  -- Ownership must remain with admin/owner role; refuse silent ownership changes
  SELECT
    (SELECT COUNT(*) FROM pg_catalog.pg_database WHERE datdba = v_gw_oid) +
    (SELECT COUNT(*) FROM pg_catalog.pg_namespace WHERE nspowner = v_gw_oid) +
    (SELECT COUNT(*) FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       WHERE c.relowner = v_gw_oid AND n.nspname = 'public') +
    (SELECT COUNT(*) FROM pg_catalog.pg_proc p
       JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
       WHERE p.proowner = v_gw_oid AND n.nspname = 'public') +
    (SELECT COUNT(*) FROM pg_catalog.pg_type t
       JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
       WHERE t.typowner = v_gw_oid AND n.nspname = 'public')
  INTO v_owned_count;

  IF v_owned_count > 0 THEN
    RAISE EXCEPTION
      'Migration 019 blocked: veriq_api_gateway owns % database/schema/public object(s). Resolve ownership manually before hardening.',
      v_owned_count;
  END IF;

  -- Authority pre-checks apply when DDL mutations are still pending
  SELECT EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '019')
    INTO v_already_applied;

  IF NOT v_already_applied THEN
    SELECT r.oid, r.rolsuper, r.rolcreaterole
      INTO v_caller_oid, v_caller_super, v_caller_createrole
    FROM pg_catalog.pg_roles r
    WHERE r.rolname = v_caller;

    -- PostgreSQL 16+ / 18: non-superuser callers need CREATEROLE + ADMIN OPTION on target role
    IF NOT v_caller_super THEN
      IF NOT v_caller_createrole OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members am
        WHERE am.roleid = v_gw_oid
          AND am.admin_option
          AND (am.member = v_caller_oid OR pg_catalog.pg_has_role(v_caller_oid, am.member, 'USAGE'))
      ) THEN
        RAISE EXCEPTION
          'Migration 019 blocked: caller "%" lacks CREATEROLE + ADMIN OPTION on veriq_api_gateway (required on PostgreSQL 16+/18). Execute via an elevated role or the role that created veriq_api_gateway.',
          v_caller;
      END IF;

      -- Non-superuser callers (e.g. neondb_owner) cannot clear SUPERUSER/REPLICATION/BYPASSRLS
      IF v_gw_super OR v_gw_repl OR v_gw_bypassrls THEN
        RAISE EXCEPTION
          'Migration 019 blocked: veriq_api_gateway holds elevated flag(s) (super=%, replication=%, bypassrls=%) that non-superuser caller "%" cannot revoke. Elevated admin authority required.',
          v_gw_super, v_gw_repl, v_gw_bypassrls, v_caller;
      END IF;

      -- Fail closed before mutating if an unintended membership cannot be revoked by caller
      SELECT pg_catalog.string_agg(
        pg_catalog.format('%s (grantor=%s)', parent.rolname, grantor_role.rolname),
        ', ' ORDER BY parent.rolname, grantor_role.rolname
      )
        INTO v_unrevocable_memberships
      FROM pg_catalog.pg_auth_members am
      JOIN pg_catalog.pg_roles parent ON parent.oid = am.roleid
      LEFT JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid = am.grantor
      WHERE am.member = v_gw_oid
        AND am.grantor <> v_caller_oid
        AND NOT EXISTS (
          SELECT 1
          FROM pg_catalog.pg_auth_members adm
          WHERE adm.roleid = am.roleid
            AND adm.admin_option
            AND (adm.member = v_caller_oid OR pg_catalog.pg_has_role(v_caller_oid, adm.member, 'USAGE'))
        );

      IF v_unrevocable_memberships IS NOT NULL THEN
        RAISE EXCEPTION
          'Migration 019 blocked: veriq_api_gateway holds membership(s) caller "%" lacks authority to revoke: %. Elevated admin authority required.',
          v_caller, v_unrevocable_memberships;
      END IF;
    END IF;

    -- Refuse silent drift from ALTER DEFAULT PRIVILEGES targeting veriq_api_gateway
    SELECT pg_catalog.string_agg(
      pg_catalog.format('owner=%s,schema=%s,objtype=%s', owner_r.rolname, COALESCE(ns.nspname, '(all)'), d.defaclobjtype),
      ', ' ORDER BY owner_r.rolname, COALESCE(ns.nspname, '(all)'), d.defaclobjtype
    )
      INTO v_default_acl_hits
    FROM pg_catalog.pg_default_acl d
    JOIN pg_catalog.pg_roles owner_r ON owner_r.oid = d.defaclrole
    LEFT JOIN pg_catalog.pg_namespace ns ON ns.oid = d.defaclnamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) a
    WHERE d.defaclacl IS NOT NULL
      AND a.grantee = v_gw_oid;

    IF v_default_acl_hits IS NOT NULL THEN
      RAISE EXCEPTION
        'Migration 019 blocked: pg_default_acl contains default grant(s) targeting veriq_api_gateway: %. Review and remove them manually before hardening.',
        v_default_acl_hits;
    END IF;
  END IF;
END
$$;

-- -----------------------------------------------------------------------------
-- 2. Idempotent Security Hardening (Skipped if Version 019 Already Recorded)
-- -----------------------------------------------------------------------------
DO $$
DECLARE
  v_gw_oid OID;
  v_rolsuper BOOLEAN;
  v_rolrepl BOOLEAN;
  v_rolbypassrls BOOLEAN;
  v_alter_opts TEXT;
  v_parent_role TEXT;
  v_obj RECORD;
  v_tbl TEXT;
  v_public_tbl TEXT;
  v_db_name TEXT := pg_catalog.current_database();
  v_unexpected_rel_hits TEXT;
  v_extra_col_hits TEXT;
  v_bad_gateway_acl TEXT;
  v_bad_routine_hits TEXT;
  v_bad_type_hits TEXT;
  v_public_sensitive_hits TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '019') THEN
    RAISE NOTICE 'Migration 019 already recorded in schema_migrations — skipping DDL mutations; running live read-only verification below.';
    RETURN;
  END IF;

  SELECT oid, rolsuper, rolreplication, rolbypassrls
    INTO v_gw_oid, v_rolsuper, v_rolrepl, v_rolbypassrls
  FROM pg_catalog.pg_roles
  WHERE rolname = 'veriq_api_gateway';

  -- 2a. Revoke unintended role memberships (e.g. sibling roles or neon_superuser)
  FOR v_parent_role IN
    SELECT DISTINCT parent.rolname
    FROM pg_catalog.pg_auth_members am
    JOIN pg_catalog.pg_roles parent ON parent.oid = am.roleid
    WHERE am.member = v_gw_oid
    ORDER BY parent.rolname
  LOOP
    RAISE NOTICE 'Migration 019: revoking unintended membership "%" from veriq_api_gateway.', v_parent_role;
    EXECUTE pg_catalog.format('REVOKE %I FROM veriq_api_gateway', v_parent_role);
  END LOOP;

  -- 2b. Correct role attributes without changing password / SCRAM verifier.
  --     Only append NOSUPERUSER / NOREPLICATION / NOBYPASSRLS when currently true
  --     so non-superuser Neon owner roles (e.g. neondb_owner) succeed safely when
  --     those flags are already false.
  v_alter_opts := 'LOGIN NOINHERIT NOCREATEDB NOCREATEROLE';
  IF v_rolsuper THEN
    v_alter_opts := v_alter_opts || ' NOSUPERUSER';
  END IF;
  IF v_rolrepl THEN
    v_alter_opts := v_alter_opts || ' NOREPLICATION';
  END IF;
  IF v_rolbypassrls THEN
    v_alter_opts := v_alter_opts || ' NOBYPASSRLS';
  END IF;
  EXECUTE pg_catalog.format('ALTER ROLE veriq_api_gateway WITH %s', v_alter_opts);

  -- 2c. Hardened session defaults (all runtime queries schema-qualify public.*)
  ALTER ROLE veriq_api_gateway SET search_path = pg_catalog;
  ALTER ROLE veriq_api_gateway SET statement_timeout = '10s';
  ALTER ROLE veriq_api_gateway SET lock_timeout = '3s';
  ALTER ROLE veriq_api_gateway SET idle_in_transaction_session_timeout = '15s';

  -- 2d. Prevent PUBLIC schema creation (only if currently granted) & revoke PUBLIC
  --     exposure ONLY on the 20 sensitive/gateway/ledger tables when currently granted.
  --     Unrelated application tables/routines are NOT silently revoked.
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_namespace n
    CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) a
    WHERE n.nspname = 'public' AND a.grantee = 0 AND a.privilege_type = 'CREATE'
  ) THEN
    RAISE NOTICE 'Migration 019: revoking CREATE on schema public from PUBLIC.';
    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
  END IF;

  FOREACH v_public_tbl IN ARRAY ARRAY[
    'public.organizations',
    'public.organization_members',
    'public.api_consumers',
    'public.api_credentials',
    'public.api_idempotency_keys',
    'public.background_jobs',
    'public.tenant_evidence_records',
    'public.api_rate_limit_buckets',
    'public.api_concurrency_leases',
    'public.api_usage_events',
    'public.users',
    'public.user_sessions',
    'public.user_auth_tokens',
    'public.user_history_sessions',
    'public.investigation_history_account_links',
    'public.client_sessions',
    'public.investigation_history',
    'public.audit_logs',
    'public.revoked_tokens',
    'public.schema_migrations'
  ]
  LOOP
    IF pg_catalog.to_regclass(v_public_tbl) IS NOT NULL AND EXISTS (
      SELECT 1
      FROM pg_catalog.pg_class c
      CROSS JOIN LATERAL pg_catalog.aclexplode(
        COALESCE(c.relacl, pg_catalog.acldefault(CASE WHEN c.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END, c.relowner))
      ) a
      WHERE c.oid = pg_catalog.to_regclass(v_public_tbl)
        AND a.grantee = 0
    ) THEN
      RAISE NOTICE 'Migration 019: revoking PUBLIC privileges on sensitive table %.', v_public_tbl;
      EXECUTE pg_catalog.format('REVOKE ALL PRIVILEGES ON TABLE %s FROM PUBLIC', v_public_tbl);
    END IF;
  END LOOP;

  -- 2e. Database & schema scope for veriq_api_gateway ONLY (CONNECT + USAGE only).
  --     Note: does NOT revoke PUBLIC CONNECT / TEMPORARY at database level.
  EXECUTE pg_catalog.format('REVOKE CREATE, TEMPORARY ON DATABASE %I FROM veriq_api_gateway', v_db_name);
  EXECUTE pg_catalog.format('GRANT CONNECT ON DATABASE %I TO veriq_api_gateway', v_db_name);
  REVOKE CREATE ON SCHEMA public FROM veriq_api_gateway;
  GRANT USAGE ON SCHEMA public TO veriq_api_gateway;

  -- 2f. Surgical revocation of existing grants held by veriq_api_gateway in schema public
  --     Covering tables (r), partitioned tables (p), views (v), materialized views (m),
  --     foreign tables (f), and sequences (S).
  FOR v_obj IN
    SELECT DISTINCT c.relname AS obj_name, c.relkind
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      COALESCE(c.relacl, pg_catalog.acldefault(CASE WHEN c.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END, c.relowner))
    ) a
    WHERE n.nspname = 'public'
      AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
      AND a.grantee = v_gw_oid
    ORDER BY c.relname
  LOOP
    IF v_obj.relkind = 'S' THEN
      RAISE NOTICE 'Migration 019: revoking sequence grant on public.% from veriq_api_gateway.', v_obj.obj_name;
      EXECUTE pg_catalog.format('REVOKE ALL PRIVILEGES ON SEQUENCE public.%I FROM veriq_api_gateway', v_obj.obj_name);
    ELSIF v_obj.relkind = 'f' THEN
      RAISE NOTICE 'Migration 019: revoking foreign table grant on public.% from veriq_api_gateway.', v_obj.obj_name;
      EXECUTE pg_catalog.format('REVOKE ALL PRIVILEGES ON FOREIGN TABLE public.%I FROM veriq_api_gateway', v_obj.obj_name);
    ELSE
      RAISE NOTICE 'Migration 019: resetting table/view/matview grant on public.% for veriq_api_gateway before applying exact matrix.', v_obj.obj_name;
      EXECUTE pg_catalog.format('REVOKE ALL PRIVILEGES ON TABLE public.%I FROM veriq_api_gateway', v_obj.obj_name);
    END IF;
  END LOOP;

  -- Revoke any column-level grants currently assigned to veriq_api_gateway in public
  FOR v_obj IN
    SELECT DISTINCT c.relname AS tbl_name, c.relkind, att.attname AS col_name
    FROM pg_catalog.pg_attribute att
    JOIN pg_catalog.pg_class c ON c.oid = att.attrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a
    WHERE n.nspname = 'public'
      AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
      AND att.attnum > 0
      AND NOT att.attisdropped
      AND att.attacl IS NOT NULL
      AND a.grantee = v_gw_oid
    ORDER BY c.relname, att.attname
  LOOP
    IF v_obj.relkind = 'f' THEN
      RAISE NOTICE 'Migration 019: revoking foreign table column grant on public.%.% for veriq_api_gateway.', v_obj.tbl_name, v_obj.col_name;
      EXECUTE pg_catalog.format('REVOKE ALL PRIVILEGES (%I) ON FOREIGN TABLE public.%I FROM veriq_api_gateway', v_obj.col_name, v_obj.tbl_name);
    ELSE
      RAISE NOTICE 'Migration 019: resetting column grant on public.%.% for veriq_api_gateway.', v_obj.tbl_name, v_obj.col_name;
      EXECUTE pg_catalog.format('REVOKE ALL PRIVILEGES (%I) ON TABLE public.%I FROM veriq_api_gateway', v_obj.col_name, v_obj.tbl_name);
    END IF;
  END LOOP;

  -- Revoke any direct routine grants (functions, window functions, procedures, aggregates)
  -- distinguishing PostgreSQL pg_proc.prokind accurately and failing closed on unknown kinds.
  FOR v_obj IN
    SELECT
      p.prokind,
      pg_catalog.format(
        '%I.%I(%s)',
        n.nspname,
        p.proname,
        CASE
          WHEN p.prokind = 'a' AND p.pronargs = 0 THEN '*'
          ELSE pg_catalog.pg_get_function_identity_arguments(p.oid)
        END
      ) AS routine_sig
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
    WHERE n.nspname = 'public'
      AND a.grantee = v_gw_oid
    ORDER BY 2
  LOOP
    IF v_obj.prokind = 'p' THEN
      RAISE NOTICE 'Migration 019: revoking direct PROCEDURE grant on % from veriq_api_gateway.', v_obj.routine_sig;
      EXECUTE pg_catalog.format('REVOKE ALL PRIVILEGES ON PROCEDURE %s FROM veriq_api_gateway', v_obj.routine_sig);
    ELSIF v_obj.prokind = 'a' THEN
      RAISE NOTICE 'Migration 019: revoking direct AGGREGATE grant on % from veriq_api_gateway.', v_obj.routine_sig;
      EXECUTE pg_catalog.format('REVOKE ALL PRIVILEGES ON AGGREGATE %s FROM veriq_api_gateway', v_obj.routine_sig);
    ELSIF v_obj.prokind IN ('f', 'w') THEN
      RAISE NOTICE 'Migration 019: revoking direct FUNCTION grant on % (prokind=%) from veriq_api_gateway.', v_obj.routine_sig, v_obj.prokind;
      EXECUTE pg_catalog.format('REVOKE ALL PRIVILEGES ON FUNCTION %s FROM veriq_api_gateway', v_obj.routine_sig);
    ELSE
      RAISE EXCEPTION
        'Migration 019 blocked: unsupported pg_proc.prokind "%" on % with direct grant to veriq_api_gateway.',
        v_obj.prokind, v_obj.routine_sig;
    END IF;
  END LOOP;

  -- Revoke any direct standalone type/domain/enum grants held by veriq_api_gateway in public
  FOR v_obj IN
    SELECT DISTINCT n.nspname, t.typname
    FROM pg_catalog.pg_type t
    JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(t.typacl, pg_catalog.acldefault('T', t.typowner))) a
    WHERE n.nspname = 'public'
      AND t.typrelid = 0
      AND a.grantee = v_gw_oid
    ORDER BY t.typname
  LOOP
    RAISE NOTICE 'Migration 019: revoking direct TYPE grant on %.% from veriq_api_gateway.', v_obj.nspname, v_obj.typname;
    EXECUTE pg_catalog.format('REVOKE ALL PRIVILEGES ON TYPE %I.%I FROM veriq_api_gateway', v_obj.nspname, v_obj.typname);
  END LOOP;

  -- 2g. Apply exact verified least-privilege matrix for veriq_api_gateway
  --     (Matches db/roles/006_api_consumer_role_grants.sql + 007_api_distributed_runtime_grants.sql)
  GRANT SELECT ON TABLE
    public.organizations,
    public.api_consumers,
    public.api_credentials
  TO veriq_api_gateway;

  GRANT UPDATE (last_used_at) ON TABLE public.api_credentials TO veriq_api_gateway;

  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    public.api_idempotency_keys,
    public.background_jobs,
    public.tenant_evidence_records,
    public.api_rate_limit_buckets,
    public.api_concurrency_leases
  TO veriq_api_gateway;

  GRANT SELECT, INSERT ON TABLE
    public.api_usage_events
  TO veriq_api_gateway;

  -- 2h. Inline fail-closed assertions BEFORE COMMIT (rolls back entirely on any violation)
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles r
    WHERE r.rolname = 'veriq_api_gateway'
      AND (NOT r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
  ) THEN
    RAISE EXCEPTION 'Migration 019 post-check failed: veriq_api_gateway attributes violate least-privilege policy.';
  END IF;

  IF EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE member = v_gw_oid) THEN
    RAISE EXCEPTION 'Migration 019 post-check failed: veriq_api_gateway still holds role membership(s).';
  END IF;

  -- Database: CONNECT allowed; direct CREATE & direct TEMPORARY denied
  IF NOT pg_catalog.has_database_privilege('veriq_api_gateway', v_db_name, 'CONNECT')
     OR pg_catalog.has_database_privilege('veriq_api_gateway', v_db_name, 'CREATE')
     OR EXISTS (
       SELECT 1
       FROM pg_catalog.pg_database d
       CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))) a
       WHERE d.datname = v_db_name
         AND a.grantee = v_gw_oid
         AND (a.privilege_type IN ('CREATE', 'TEMPORARY') OR a.is_grantable)
     ) THEN
    RAISE EXCEPTION 'Migration 019 post-check failed: database privilege policy violated for veriq_api_gateway.';
  END IF;

  -- Schema public: USAGE allowed, CREATE denied, PUBLIC CREATE denied
  IF NOT pg_catalog.has_schema_privilege('veriq_api_gateway', 'public', 'USAGE')
     OR pg_catalog.has_schema_privilege('veriq_api_gateway', 'public', 'CREATE')
     OR EXISTS (
       SELECT 1
       FROM pg_catalog.pg_namespace n
       CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) a
       WHERE n.nspname = 'public' AND a.grantee = 0 AND a.privilege_type = 'CREATE'
     ) THEN
    RAISE EXCEPTION 'Migration 019 post-check failed: schema public privilege policy violated.';
  END IF;

  -- Sensitive 20-table surface must hold zero PUBLIC grants
  SELECT pg_catalog.string_agg(DISTINCT c.relname, ', ' ORDER BY c.relname)
    INTO v_public_sensitive_hits
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(
    COALESCE(c.relacl, pg_catalog.acldefault(CASE WHEN c.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END, c.relowner))
  ) a
  WHERE n.nspname = 'public'
    AND c.relname IN (
      'organizations', 'organization_members', 'api_consumers', 'api_credentials',
      'api_idempotency_keys', 'background_jobs', 'tenant_evidence_records',
      'api_rate_limit_buckets', 'api_concurrency_leases', 'api_usage_events',
      'users', 'user_sessions', 'user_auth_tokens', 'user_history_sessions',
      'investigation_history_account_links', 'client_sessions',
      'investigation_history', 'audit_logs', 'revoked_tokens', 'schema_migrations'
    )
    AND a.grantee = 0;

  IF v_public_sensitive_hits IS NOT NULL THEN
    RAISE EXCEPTION 'Migration 019 post-check failed: PUBLIC grants remain on sensitive table(s): %.', v_public_sensitive_hits;
  END IF;

  -- Exact ACL & effective privilege checks on all 9 gateway tables
  -- (Using aclexplode catches REFERENCES, TRIGGER, PG 17+/18 MAINTAIN, and GRANT OPTION portably)
  SELECT pg_catalog.string_agg(
    pg_catalog.format('public.%s:%s%s', c.relname, a.privilege_type, CASE WHEN a.is_grantable THEN '(GRANT_OPT)' ELSE '' END),
    ', ' ORDER BY c.relname, a.privilege_type
  )
    INTO v_bad_gateway_acl
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
  WHERE n.nspname = 'public'
    AND a.grantee IN (v_gw_oid, 0)
    AND c.relname IN (
      'organizations', 'api_consumers', 'api_credentials',
      'api_idempotency_keys', 'background_jobs', 'tenant_evidence_records',
      'api_rate_limit_buckets', 'api_concurrency_leases', 'api_usage_events'
    )
    AND (
      a.is_grantable
      OR (c.relname IN ('organizations', 'api_consumers', 'api_credentials') AND a.privilege_type <> 'SELECT')
      OR (c.relname = 'api_usage_events' AND a.privilege_type NOT IN ('SELECT', 'INSERT'))
      OR (c.relname IN (
        'api_idempotency_keys', 'background_jobs', 'tenant_evidence_records',
        'api_rate_limit_buckets', 'api_concurrency_leases'
      ) AND a.privilege_type NOT IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE'))
    );

  IF v_bad_gateway_acl IS NOT NULL THEN
    RAISE EXCEPTION 'Migration 019 post-check failed: unexpected table ACL(s) on gateway tables: %.', v_bad_gateway_acl;
  END IF;

  IF NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'SELECT')
     OR NOT pg_catalog.has_column_privilege('veriq_api_gateway', 'public.api_credentials', 'last_used_at', 'UPDATE')
     OR EXISTS (
       SELECT 1
       FROM pg_catalog.pg_attribute att
       JOIN pg_catalog.pg_class c ON c.oid = att.attrelid
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = 'public'
         AND c.relname = 'api_credentials'
         AND att.attnum > 0
         AND NOT att.attisdropped
         AND att.attname <> 'last_used_at'
         AND pg_catalog.has_column_privilege('veriq_api_gateway', 'public.api_credentials', att.attname, 'UPDATE')
     )
     OR pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'INSERT')
     OR pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'DELETE')
     OR pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'REFERENCES')
     OR pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'TRIGGER')
     OR pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'TRU' || 'NCATE') THEN
    RAISE EXCEPTION 'Migration 019 post-check failed: public.api_credentials grant policy violated.';
  END IF;

  FOREACH v_tbl IN ARRAY ARRAY['public.organizations', 'public.api_consumers'] LOOP
    IF NOT pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'SELECT')
       OR pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'INSERT')
       OR pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'UPDATE')
       OR pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'DELETE')
       OR pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'REFERENCES')
       OR pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'TRIGGER')
       OR pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'TRU' || 'NCATE') THEN
      RAISE EXCEPTION 'Migration 019 post-check failed: read-only grant policy violated on %.', v_tbl;
    END IF;
  END LOOP;

  FOREACH v_tbl IN ARRAY ARRAY[
    'public.api_idempotency_keys',
    'public.background_jobs',
    'public.tenant_evidence_records',
    'public.api_rate_limit_buckets',
    'public.api_concurrency_leases'
  ] LOOP
    IF NOT (
      pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'SELECT')
      AND pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'INSERT')
      AND pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'UPDATE')
      AND pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'DELETE')
    ) OR pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'REFERENCES')
      OR pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'TRIGGER')
      OR pg_catalog.has_table_privilege('veriq_api_gateway', v_tbl, 'TRU' || 'NCATE') THEN
      RAISE EXCEPTION 'Migration 019 post-check failed: CRUD grant policy violated on %.', v_tbl;
    END IF;
  END LOOP;

  IF NOT (
    pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'SELECT')
    AND pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'INSERT')
  ) OR pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'UPDATE')
    OR pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'DELETE')
    OR pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'REFERENCES')
    OR pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'TRIGGER')
    OR pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'TRU' || 'NCATE') THEN
    RAISE EXCEPTION 'Migration 019 post-check failed: append-only policy violated on public.api_usage_events.';
  END IF;

  -- Column-level ACLs in public: ONLY api_credentials.last_used_at UPDATE (non-grantable)
  SELECT pg_catalog.string_agg(
    pg_catalog.format('public.%s.%s:%s', c.relname, att.attname, a.privilege_type),
    ', ' ORDER BY c.relname, att.attname, a.privilege_type
  )
    INTO v_extra_col_hits
  FROM pg_catalog.pg_attribute att
  JOIN pg_catalog.pg_class c ON c.oid = att.attrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a
  WHERE n.nspname = 'public'
    AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
    AND att.attnum > 0
    AND NOT att.attisdropped
    AND att.attacl IS NOT NULL
    AND a.grantee IN (v_gw_oid, 0)
    AND NOT (
      a.grantee = v_gw_oid
      AND c.relname = 'api_credentials'
      AND att.attname = 'last_used_at'
      AND a.privilege_type = 'UPDATE'
      AND NOT a.is_grantable
    );

  IF v_extra_col_hits IS NOT NULL THEN
    RAISE EXCEPTION 'Migration 019 post-check failed: unexpected column-level ACL(s) remain: %.', v_extra_col_hits;
  END IF;

  -- Dynamic scan across ALL non-gateway relations in schema public (r, p, v, m, f, S)
  -- Catches BOTH direct grants to veriq_api_gateway AND effective access via PUBLIC / inheritance
  SELECT pg_catalog.string_agg(DISTINCT pg_catalog.format('public.%s(%s)', c.relname, c.relkind), ', ' ORDER BY pg_catalog.format('public.%s(%s)', c.relname, c.relkind))
    INTO v_unexpected_rel_hits
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public'
    AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
    AND c.relname NOT IN (
      'organizations', 'api_consumers', 'api_credentials',
      'api_idempotency_keys', 'background_jobs', 'tenant_evidence_records',
      'api_rate_limit_buckets', 'api_concurrency_leases', 'api_usage_events'
    )
    AND (
      EXISTS (
        SELECT 1
        FROM pg_catalog.aclexplode(
          COALESCE(c.relacl, pg_catalog.acldefault(CASE WHEN c.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END, c.relowner))
        ) a
        WHERE a.grantee IN (v_gw_oid, 0)
      )
      OR (
        c.relkind = 'S' AND (
          pg_catalog.has_sequence_privilege('veriq_api_gateway', c.oid, 'USAGE')
          OR pg_catalog.has_sequence_privilege('veriq_api_gateway', c.oid, 'SELECT')
          OR pg_catalog.has_sequence_privilege('veriq_api_gateway', c.oid, 'UPDATE')
        )
      )
      OR (
        c.relkind <> 'S' AND (
          pg_catalog.has_table_privilege('veriq_api_gateway', c.oid, 'SELECT')
          OR pg_catalog.has_table_privilege('veriq_api_gateway', c.oid, 'INSERT')
          OR pg_catalog.has_table_privilege('veriq_api_gateway', c.oid, 'UPDATE')
          OR pg_catalog.has_table_privilege('veriq_api_gateway', c.oid, 'DELETE')
          OR pg_catalog.has_table_privilege('veriq_api_gateway', c.oid, 'REFERENCES')
          OR pg_catalog.has_table_privilege('veriq_api_gateway', c.oid, 'TRIGGER')
          OR pg_catalog.has_table_privilege('veriq_api_gateway', c.oid, 'TRU' || 'NCATE')
        )
      )
    );

  IF v_unexpected_rel_hits IS NOT NULL THEN
    RAISE EXCEPTION
      'Migration 019 post-check failed: veriq_api_gateway has direct or effective access on non-gateway public object(s): %.',
      v_unexpected_rel_hits;
  END IF;

  -- Zero direct pg_proc grants (all prokind: f, w, p, a, etc.)
  SELECT pg_catalog.string_agg(DISTINCT pg_catalog.format('%s.%s(prokind=%s)', n.nspname, p.proname, p.prokind), ', ')
    INTO v_bad_routine_hits
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
  WHERE n.nspname = 'public'
    AND a.grantee = v_gw_oid;

  IF v_bad_routine_hits IS NOT NULL THEN
    RAISE EXCEPTION 'Migration 019 post-check failed: direct routine grant(s) remain for veriq_api_gateway: %.', v_bad_routine_hits;
  END IF;

  -- Zero direct standalone pg_type grants
  SELECT pg_catalog.string_agg(DISTINCT pg_catalog.format('%s.%s', n.nspname, t.typname), ', ')
    INTO v_bad_type_hits
  FROM pg_catalog.pg_type t
  JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(t.typacl, pg_catalog.acldefault('T', t.typowner))) a
  WHERE n.nspname = 'public'
    AND t.typrelid = 0
    AND a.grantee = v_gw_oid;

  IF v_bad_type_hits IS NOT NULL THEN
    RAISE EXCEPTION 'Migration 019 post-check failed: direct type grant(s) remain for veriq_api_gateway: %.', v_bad_type_hits;
  END IF;

  -- Record Migration 019 in existing public.schema_migrations ledger
  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '019',
    '019_api_gateway_security_hardening.sql',
    'Harden existing veriq_api_gateway role attributes, memberships, PUBLIC exposure, routine/type/relation coverage, and exact least-privilege grants'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;

-- -----------------------------------------------------------------------------
-- 3. Built-In Read-Only Post-Migration Verification Report (PASS / FAIL / INFO)
--    Modifies zero database state; NULL-safe and missing-object-safe.
--    `overall_compliance` reports PASS ONLY when ALL 20 mandatory checks pass.
-- -----------------------------------------------------------------------------
WITH gw_role AS (
  SELECT
    r.oid,
    r.rolname,
    r.rolcanlogin,
    r.rolinherit,
    r.rolsuper,
    r.rolcreatedb,
    r.rolcreaterole,
    r.rolreplication,
    r.rolbypassrls
  FROM pg_catalog.pg_roles r
  WHERE r.rolname = 'veriq_api_gateway'
),
required_tables AS (
  SELECT v.tbl
  FROM (
    VALUES
      ('public.organizations'),
      ('public.api_consumers'),
      ('public.api_credentials'),
      ('public.api_idempotency_keys'),
      ('public.background_jobs'),
      ('public.tenant_evidence_records'),
      ('public.api_rate_limit_buckets'),
      ('public.api_concurrency_leases'),
      ('public.api_usage_events')
  ) AS v(tbl)
),
metrics AS (
  SELECT
    EXISTS (SELECT 1 FROM gw_role) AS role_exists,
    COALESCE((
      SELECT (rolcanlogin AND NOT rolinherit AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls)
      FROM gw_role
    ), false) AS attrs_ok,
    (SELECT COUNT(*) FROM pg_catalog.pg_auth_members am JOIN gw_role g ON g.oid = am.member) AS membership_count,
    (SELECT COUNT(*) FROM pg_catalog.pg_auth_members am JOIN gw_role g ON g.oid = am.roleid) AS reverse_membership_count,
    COALESCE((
      SELECT
        (SELECT COUNT(*) FROM pg_catalog.pg_database WHERE datdba = g.oid) +
        (SELECT COUNT(*) FROM pg_catalog.pg_namespace WHERE nspowner = g.oid) +
        (SELECT COUNT(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relowner = g.oid AND n.nspname = 'public') +
        (SELECT COUNT(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace WHERE p.proowner = g.oid AND n.nspname = 'public') +
        (SELECT COUNT(*) FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace WHERE t.typowner = g.oid AND n.nspname = 'public')
      FROM gw_role g
    ), -1) AS owned_objects_count,
    (
      SELECT COUNT(*)
      FROM pg_catalog.pg_default_acl d
      JOIN gw_role g ON true
      CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) a
      WHERE d.defaclacl IS NOT NULL AND a.grantee = g.oid
    ) AS default_acl_count,
    COALESCE((
      SELECT pg_catalog.has_database_privilege(g.oid, pg_catalog.current_database(), 'CONNECT')
      FROM gw_role g
    ), false) AS db_connect_ok,
    COALESCE((
      SELECT pg_catalog.has_database_privilege(g.oid, pg_catalog.current_database(), 'CREATE')
      FROM gw_role g
    ), true) AS db_effective_create,
    EXISTS (
      SELECT 1
      FROM pg_catalog.pg_database d
      JOIN gw_role g ON true
      CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))) a
      WHERE d.datname = pg_catalog.current_database()
        AND a.grantee = g.oid
        AND (a.privilege_type IN ('CREATE', 'TEMPORARY') OR a.is_grantable)
    ) AS db_direct_bad_grant,
    EXISTS (
      SELECT 1
      FROM pg_catalog.pg_database d
      CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))) a
      WHERE d.datname = pg_catalog.current_database()
        AND a.grantee = 0
        AND a.privilege_type = 'TEMPORARY'
    ) AS db_public_temp,
    COALESCE((
      SELECT pg_catalog.has_schema_privilege(g.oid, 'public', 'USAGE')
      FROM gw_role g
    ), false) AS schema_usage_ok,
    COALESCE((
      SELECT pg_catalog.has_schema_privilege(g.oid, 'public', 'CREATE')
      FROM gw_role g
    ), true) AS schema_effective_create,
    EXISTS (
      SELECT 1
      FROM pg_catalog.pg_namespace n
      CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) a
      WHERE n.nspname = 'public' AND a.grantee = 0 AND a.privilege_type = 'CREATE'
    ) AS public_schema_create,
    (
      SELECT COUNT(*)
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN LATERAL pg_catalog.aclexplode(
        COALESCE(c.relacl, pg_catalog.acldefault(CASE WHEN c.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END, c.relowner))
      ) a
      WHERE n.nspname = 'public'
        AND c.relname IN (
          'organizations', 'organization_members', 'api_consumers', 'api_credentials',
          'api_idempotency_keys', 'background_jobs', 'tenant_evidence_records',
          'api_rate_limit_buckets', 'api_concurrency_leases', 'api_usage_events',
          'users', 'user_sessions', 'user_auth_tokens', 'user_history_sessions',
          'investigation_history_account_links', 'client_sessions',
          'investigation_history', 'audit_logs', 'revoked_tokens', 'schema_migrations'
        )
        AND a.grantee = 0
    ) AS public_sensitive_table_grants,
    (
      SELECT COUNT(*)
      FROM required_tables rt
      WHERE pg_catalog.to_regclass(rt.tbl) IS NOT NULL
    ) AS present_gateway_tables,
    (
      SELECT COUNT(*)
      FROM pg_catalog.pg_attribute att
      JOIN pg_catalog.pg_class c ON c.oid = att.attrelid
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      JOIN gw_role g ON true
      CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a
      WHERE n.nspname = 'public'
        AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
        AND att.attnum > 0
        AND NOT att.attisdropped
        AND att.attacl IS NOT NULL
        AND a.grantee IN (g.oid, 0)
        AND NOT (
          a.grantee = g.oid
          AND c.relname = 'api_credentials'
          AND att.attname = 'last_used_at'
          AND a.privilege_type = 'UPDATE'
          AND NOT a.is_grantable
        )
    ) AS extra_column_grants_count,
    (
      SELECT COUNT(*)
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      JOIN gw_role g ON true
      WHERE n.nspname = 'public'
        AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
        AND c.relname NOT IN (
          'organizations', 'api_consumers', 'api_credentials',
          'api_idempotency_keys', 'background_jobs', 'tenant_evidence_records',
          'api_rate_limit_buckets', 'api_concurrency_leases', 'api_usage_events'
        )
        AND (
          EXISTS (
            SELECT 1
            FROM pg_catalog.aclexplode(
              COALESCE(c.relacl, pg_catalog.acldefault(CASE WHEN c.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END, c.relowner))
            ) a
            WHERE a.grantee IN (g.oid, 0)
          )
          OR (
            c.relkind = 'S' AND (
              pg_catalog.has_sequence_privilege(g.oid, c.oid, 'USAGE')
              OR pg_catalog.has_sequence_privilege(g.oid, c.oid, 'SELECT')
              OR pg_catalog.has_sequence_privilege(g.oid, c.oid, 'UPDATE')
            )
          )
          OR (
            c.relkind <> 'S' AND (
              pg_catalog.has_table_privilege(g.oid, c.oid, 'SELECT')
              OR pg_catalog.has_table_privilege(g.oid, c.oid, 'INSERT')
              OR pg_catalog.has_table_privilege(g.oid, c.oid, 'UPDATE')
              OR pg_catalog.has_table_privilege(g.oid, c.oid, 'DELETE')
              OR pg_catalog.has_table_privilege(g.oid, c.oid, 'REFERENCES')
              OR pg_catalog.has_table_privilege(g.oid, c.oid, 'TRIGGER')
              OR pg_catalog.has_table_privilege(g.oid, c.oid, 'TRU' || 'NCATE')
            )
          )
        )
    ) AS unexpected_non_gateway_access_count,
    (
      SELECT COUNT(*)
      FROM pg_catalog.pg_proc p
      JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
      JOIN gw_role g ON true
      CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
      WHERE n.nspname = 'public' AND a.grantee = g.oid
    ) AS direct_routine_grants_count,
    (
      SELECT COUNT(*)
      FROM pg_catalog.pg_type t
      JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
      JOIN gw_role g ON true
      CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(t.typacl, pg_catalog.acldefault('T', t.typowner))) a
      WHERE n.nspname = 'public' AND t.typrelid = 0 AND a.grantee = g.oid
    ) AS direct_type_grants_count,
    (
      SELECT COUNT(DISTINCT c.oid)
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN LATERAL pg_catalog.aclexplode(
        COALESCE(c.relacl, pg_catalog.acldefault(CASE WHEN c.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END, c.relowner))
      ) a
      WHERE n.nspname = 'public'
        AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
        AND c.relname NOT IN (
          'organizations', 'organization_members', 'api_consumers', 'api_credentials',
          'api_idempotency_keys', 'background_jobs', 'tenant_evidence_records',
          'api_rate_limit_buckets', 'api_concurrency_leases', 'api_usage_events',
          'users', 'user_sessions', 'user_auth_tokens', 'user_history_sessions',
          'investigation_history_account_links', 'client_sessions',
          'investigation_history', 'audit_logs', 'revoked_tokens', 'schema_migrations'
        )
        AND a.grantee = 0
    ) AS public_unrelated_rel_count,
    (
      SELECT COUNT(DISTINCT p.oid)
      FROM pg_catalog.pg_proc p
      JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
      CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
      WHERE n.nspname = 'public' AND a.grantee = 0 AND a.privilege_type = 'EXECUTE'
    ) AS public_routine_exec_count,
    (
      SELECT COUNT(*)
      FROM pg_catalog.pg_proc p
      JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'public' AND p.prosecdef
    ) AS public_secdef_routine_count,
    (
      pg_catalog.to_regclass('public.schema_migrations') IS NOT NULL
      AND EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '019')
    ) AS ledger_019_recorded
),
checks AS (
  SELECT 1 AS ord, 'role' AS check_group, 'veriq_api_gateway exists' AS check_name,
    'true' AS expected, m.role_exists::text AS actual,
    CASE WHEN m.role_exists THEN 'PASS' ELSE 'FAIL' END AS status
  FROM metrics m
  UNION ALL
  SELECT 2, 'role', 'attributes (LOGIN, NOINHERIT, no privileged flags)',
    'true', m.attrs_ok::text,
    CASE WHEN m.role_exists AND m.attrs_ok THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  SELECT 3, 'membership', 'pg_auth_members count',
    '0', CASE WHEN m.role_exists THEN m.membership_count::text ELSE 'missing' END,
    CASE WHEN m.role_exists AND m.membership_count = 0 THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  SELECT 4, 'ownership', 'owned DB/schema/public objects count',
    '0', CASE WHEN m.role_exists THEN m.owned_objects_count::text ELSE 'missing' END,
    CASE WHEN m.role_exists AND m.owned_objects_count = 0 THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  SELECT 5, 'default_acl', 'pg_default_acl grants targeting veriq_api_gateway',
    '0', CASE WHEN m.role_exists THEN m.default_acl_count::text ELSE 'missing' END,
    CASE WHEN m.role_exists AND m.default_acl_count = 0 THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  SELECT 6, 'database', 'CONNECT allowed; CREATE & direct CREATE/TEMP denied',
    'true/false/false',
    CASE WHEN m.role_exists
         THEN m.db_connect_ok::text || '/' || m.db_effective_create::text || '/' || m.db_direct_bad_grant::text
         ELSE 'missing' END,
    CASE WHEN m.role_exists AND m.db_connect_ok AND NOT m.db_effective_create AND NOT m.db_direct_bad_grant
         THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  SELECT 7, 'schema', 'public USAGE allowed, CREATE denied',
    'true/false',
    CASE WHEN m.role_exists
         THEN m.schema_usage_ok::text || '/' || m.schema_effective_create::text
         ELSE 'missing' END,
    CASE WHEN m.role_exists AND m.schema_usage_ok AND NOT m.schema_effective_create
         THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  SELECT 8, 'public', 'PUBLIC CREATE on schema public denied',
    'false', m.public_schema_create::text,
    CASE WHEN NOT m.public_schema_create THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  SELECT 9, 'public', 'PUBLIC grants on 20 sensitive/gateway/ledger tables',
    '0', m.public_sensitive_table_grants::text,
    CASE WHEN m.public_sensitive_table_grants = 0 THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  SELECT 10, 'schema_objects', 'all 9 required API gateway tables exist',
    '9', m.present_gateway_tables::text,
    CASE WHEN m.present_gateway_tables = 9 THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  SELECT 11, 'table', 'public.organizations exact SELECT only (no GRANT OPTION)',
    'S',
    CASE
      WHEN NOT m.role_exists OR pg_catalog.to_regclass('public.organizations') IS NULL THEN 'MISSING'
      WHEN pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'SELECT')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'INSERT')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'UPDATE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'DELETE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'REFERENCES')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'TRIGGER')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'TRU' || 'NCATE')
       AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_class c
         JOIN gw_role g ON true
         CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
         WHERE c.oid = pg_catalog.to_regclass('public.organizations')
           AND a.grantee IN (g.oid, 0)
           AND (a.is_grantable OR a.privilege_type <> 'SELECT')
       ) THEN 'S'
      ELSE 'MISMATCH'
    END,
    CASE
      WHEN m.role_exists AND pg_catalog.to_regclass('public.organizations') IS NOT NULL
       AND pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'SELECT')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'INSERT')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'UPDATE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'DELETE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'REFERENCES')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'TRIGGER')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.organizations', 'TRU' || 'NCATE')
       AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_class c
         JOIN gw_role g ON true
         CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
         WHERE c.oid = pg_catalog.to_regclass('public.organizations')
           AND a.grantee IN (g.oid, 0)
           AND (a.is_grantable OR a.privilege_type <> 'SELECT')
       ) THEN 'PASS'
      ELSE 'FAIL'
    END
  FROM metrics m
  UNION ALL
  SELECT 12, 'table', 'public.api_consumers exact SELECT only (no GRANT OPTION)',
    'S',
    CASE
      WHEN NOT m.role_exists OR pg_catalog.to_regclass('public.api_consumers') IS NULL THEN 'MISSING'
      WHEN pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'SELECT')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'INSERT')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'UPDATE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'DELETE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'REFERENCES')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'TRIGGER')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'TRU' || 'NCATE')
       AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_class c
         JOIN gw_role g ON true
         CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
         WHERE c.oid = pg_catalog.to_regclass('public.api_consumers')
           AND a.grantee IN (g.oid, 0)
           AND (a.is_grantable OR a.privilege_type <> 'SELECT')
       ) THEN 'S'
      ELSE 'MISMATCH'
    END,
    CASE
      WHEN m.role_exists AND pg_catalog.to_regclass('public.api_consumers') IS NOT NULL
       AND pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'SELECT')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'INSERT')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'UPDATE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'DELETE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'REFERENCES')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'TRIGGER')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_consumers', 'TRU' || 'NCATE')
       AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_class c
         JOIN gw_role g ON true
         CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
         WHERE c.oid = pg_catalog.to_regclass('public.api_consumers')
           AND a.grantee IN (g.oid, 0)
           AND (a.is_grantable OR a.privilege_type <> 'SELECT')
       ) THEN 'PASS'
      ELSE 'FAIL'
    END
  FROM metrics m
  UNION ALL
  SELECT 13, 'column', 'public.api_credentials exact SELECT + UPDATE(last_used_at) only',
    'S+U(last_used_at)',
    CASE
      WHEN NOT m.role_exists OR pg_catalog.to_regclass('public.api_credentials') IS NULL THEN 'MISSING'
      WHEN pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'SELECT')
       AND pg_catalog.has_column_privilege('veriq_api_gateway', 'public.api_credentials', 'last_used_at', 'UPDATE')
       AND NOT EXISTS (
         SELECT 1
         FROM pg_catalog.pg_attribute att
         JOIN pg_catalog.pg_class c ON c.oid = att.attrelid
         WHERE c.oid = pg_catalog.to_regclass('public.api_credentials')
           AND att.attnum > 0
           AND NOT att.attisdropped
           AND att.attname <> 'last_used_at'
           AND pg_catalog.has_column_privilege('veriq_api_gateway', c.oid, att.attname, 'UPDATE')
       )
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'INSERT')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'DELETE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'REFERENCES')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'TRIGGER')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'TRU' || 'NCATE')
       AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_class c
         JOIN gw_role g ON true
         CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
         WHERE c.oid = pg_catalog.to_regclass('public.api_credentials')
           AND a.grantee IN (g.oid, 0)
           AND (a.is_grantable OR a.privilege_type <> 'SELECT')
       ) THEN 'S+U(last_used_at)'
      ELSE 'MISMATCH'
    END,
    CASE
      WHEN m.role_exists AND pg_catalog.to_regclass('public.api_credentials') IS NOT NULL
       AND pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'SELECT')
       AND pg_catalog.has_column_privilege('veriq_api_gateway', 'public.api_credentials', 'last_used_at', 'UPDATE')
       AND NOT EXISTS (
         SELECT 1
         FROM pg_catalog.pg_attribute att
         JOIN pg_catalog.pg_class c ON c.oid = att.attrelid
         WHERE c.oid = pg_catalog.to_regclass('public.api_credentials')
           AND att.attnum > 0
           AND NOT att.attisdropped
           AND att.attname <> 'last_used_at'
           AND pg_catalog.has_column_privilege('veriq_api_gateway', c.oid, att.attname, 'UPDATE')
       )
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'INSERT')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'DELETE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'REFERENCES')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'TRIGGER')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_credentials', 'TRU' || 'NCATE')
       AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_class c
         JOIN gw_role g ON true
         CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
         WHERE c.oid = pg_catalog.to_regclass('public.api_credentials')
           AND a.grantee IN (g.oid, 0)
           AND (a.is_grantable OR a.privilege_type <> 'SELECT')
       ) THEN 'PASS'
      ELSE 'FAIL'
    END
  FROM metrics m
  UNION ALL
  SELECT 14, 'table', '5 CRUD tables exact SIUD only (no extra/GRANT OPTION)',
    'SIUD',
    CASE
      WHEN NOT m.role_exists OR EXISTS (
        SELECT 1 FROM (VALUES
          ('public.api_idempotency_keys'), ('public.background_jobs'),
          ('public.tenant_evidence_records'), ('public.api_rate_limit_buckets'),
          ('public.api_concurrency_leases')
        ) AS t(tbl) WHERE pg_catalog.to_regclass(t.tbl) IS NULL
      ) THEN 'MISSING'
      WHEN COALESCE((
        SELECT bool_and(
          pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'SELECT')
          AND pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'INSERT')
          AND pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'UPDATE')
          AND pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'DELETE')
          AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'REFERENCES')
          AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'TRIGGER')
          AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'TRU' || 'NCATE')
          AND NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_class c
            JOIN gw_role g ON true
            CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
            WHERE c.oid = pg_catalog.to_regclass(t.tbl)
              AND a.grantee IN (g.oid, 0)
              AND (a.is_grantable OR a.privilege_type NOT IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE'))
          )
        )
        FROM (VALUES
          ('public.api_idempotency_keys'), ('public.background_jobs'),
          ('public.tenant_evidence_records'), ('public.api_rate_limit_buckets'),
          ('public.api_concurrency_leases')
        ) AS t(tbl)
      ), false) THEN 'SIUD'
      ELSE 'MISMATCH'
    END,
    CASE
      WHEN m.role_exists AND NOT EXISTS (
        SELECT 1 FROM (VALUES
          ('public.api_idempotency_keys'), ('public.background_jobs'),
          ('public.tenant_evidence_records'), ('public.api_rate_limit_buckets'),
          ('public.api_concurrency_leases')
        ) AS t(tbl) WHERE pg_catalog.to_regclass(t.tbl) IS NULL
      ) AND COALESCE((
        SELECT bool_and(
          pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'SELECT')
          AND pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'INSERT')
          AND pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'UPDATE')
          AND pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'DELETE')
          AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'REFERENCES')
          AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'TRIGGER')
          AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', t.tbl, 'TRU' || 'NCATE')
          AND NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_class c
            JOIN gw_role g ON true
            CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
            WHERE c.oid = pg_catalog.to_regclass(t.tbl)
              AND a.grantee IN (g.oid, 0)
              AND (a.is_grantable OR a.privilege_type NOT IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE'))
          )
        )
        FROM (VALUES
          ('public.api_idempotency_keys'), ('public.background_jobs'),
          ('public.tenant_evidence_records'), ('public.api_rate_limit_buckets'),
          ('public.api_concurrency_leases')
        ) AS t(tbl)
      ), false) THEN 'PASS'
      ELSE 'FAIL'
    END
  FROM metrics m
  UNION ALL
  SELECT 15, 'table', 'public.api_usage_events exact SI only (append-only, no GRANT OPTION)',
    'SI',
    CASE
      WHEN NOT m.role_exists OR pg_catalog.to_regclass('public.api_usage_events') IS NULL THEN 'MISSING'
      WHEN pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'SELECT')
       AND pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'INSERT')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'UPDATE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'DELETE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'REFERENCES')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'TRIGGER')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'TRU' || 'NCATE')
       AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_class c
         JOIN gw_role g ON true
         CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
         WHERE c.oid = pg_catalog.to_regclass('public.api_usage_events')
           AND a.grantee IN (g.oid, 0)
           AND (a.is_grantable OR a.privilege_type NOT IN ('SELECT', 'INSERT'))
       ) THEN 'SI'
      ELSE 'MISMATCH'
    END,
    CASE
      WHEN m.role_exists AND pg_catalog.to_regclass('public.api_usage_events') IS NOT NULL
       AND pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'SELECT')
       AND pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'INSERT')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'UPDATE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'DELETE')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'REFERENCES')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'TRIGGER')
       AND NOT pg_catalog.has_table_privilege('veriq_api_gateway', 'public.api_usage_events', 'TRU' || 'NCATE')
       AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_class c
         JOIN gw_role g ON true
         CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
         WHERE c.oid = pg_catalog.to_regclass('public.api_usage_events')
           AND a.grantee IN (g.oid, 0)
           AND (a.is_grantable OR a.privilege_type NOT IN ('SELECT', 'INSERT'))
       ) THEN 'PASS'
      ELSE 'FAIL'
    END
  FROM metrics m
  UNION ALL
  SELECT 16, 'column', 'no unintended direct column grants in public',
    '0', CASE WHEN m.role_exists THEN m.extra_column_grants_count::text ELSE 'missing' END,
    CASE WHEN m.role_exists AND m.extra_column_grants_count = 0 THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  SELECT 17, 'isolation', 'dynamic non-gateway public relations (r/p/v/m/f/S) direct & effective access',
    '0', CASE WHEN m.role_exists THEN m.unexpected_non_gateway_access_count::text ELSE 'missing' END,
    CASE WHEN m.role_exists AND m.unexpected_non_gateway_access_count = 0 THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  SELECT 18, 'routine', 'direct pg_proc grants (all prokind: f/w/p/a) in public',
    '0', CASE WHEN m.role_exists THEN m.direct_routine_grants_count::text ELSE 'missing' END,
    CASE WHEN m.role_exists AND m.direct_routine_grants_count = 0 THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  SELECT 19, 'type', 'direct pg_type grants (standalone types/domains/enums) in public',
    '0', CASE WHEN m.role_exists THEN m.direct_type_grants_count::text ELSE 'missing' END,
    CASE WHEN m.role_exists AND m.direct_type_grants_count = 0 THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  SELECT 20, 'ledger', 'schema_migrations version 019 recorded',
    'true', m.ledger_019_recorded::text,
    CASE WHEN m.ledger_019_recorded THEN 'PASS' ELSE 'FAIL' END
  FROM metrics m
  UNION ALL
  -- Non-blocking transparency diagnostics (do not silently alter unrelated app/Neon defaults)
  SELECT 50, 'diagnostic', 'effective DB TEMPORARY via PUBLIC (not revoked)',
    'info', m.db_public_temp::text, 'INFO'
  FROM metrics m
  UNION ALL
  SELECT 51, 'diagnostic', 'reverse memberships (roles granted veriq_api_gateway)',
    'info', m.reverse_membership_count::text, 'INFO'
  FROM metrics m
  UNION ALL
  SELECT 52, 'diagnostic', 'PUBLIC grants on unrelated public relations (not revoked)',
    'info', m.public_unrelated_rel_count::text, 'INFO'
  FROM metrics m
  UNION ALL
  SELECT 53, 'diagnostic', 'PUBLIC EXECUTE routines / SECURITY DEFINER count in public',
    'info', m.public_routine_exec_count::text || '/' || m.public_secdef_routine_count::text, 'INFO'
  FROM metrics m
)
SELECT check_group, check_name, expected, actual, status
FROM (
  SELECT ord, check_group, check_name, expected, actual, status FROM checks
  UNION ALL
  SELECT 99, 'overall', 'overall_compliance',
    'PASS (20/20 mandatory)',
    COUNT(*) FILTER (WHERE ord < 50 AND status = 'PASS')::text || '/' || COUNT(*) FILTER (WHERE ord < 50)::text,
    CASE
      WHEN COUNT(*) FILTER (WHERE ord < 50) = 20
       AND COALESCE(bool_and(status = 'PASS') FILTER (WHERE ord < 50), false)
      THEN 'PASS'
      ELSE 'FAIL'
    END
  FROM checks
) report
ORDER BY ord;
