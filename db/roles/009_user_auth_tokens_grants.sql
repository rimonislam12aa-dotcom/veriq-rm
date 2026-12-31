-- =============================================================================
-- VERIQ — Optional Least-Privilege Grants for Migration 016 Tables
-- Target Role: veriq_api_control_plane (created by db/roles/008_...)
-- =============================================================================
-- STATUS:
--   OPTIONAL / STANDALONE — does NOT modify db/roles/002..008 or provision_all_roles.sql.
--   NOT executed automatically by migrations or CI.
--   DO NOT execute against a live database without explicit operator approval.
--
-- JUSTIFIED PERMISSIONS:
--   * public.user_auth_tokens:
--       SELECT, INSERT, UPDATE (NO DELETE, NO TRUNCATE)
--       Create SHA-256 hashed verification/reset tokens, verify, consume once,
--       and revoke prior unused tokens.
--   * public.investigation_history_account_links:
--       SELECT, INSERT (NO UPDATE, NO DELETE, NO TRUNCATE)
--       One-way immutable ownership association from client_sessions(id) -> users(id).
--       Prevents silent reassignment of an anonymous history session to another user.
-- =============================================================================

\set ON_ERROR_STOP on

BEGIN;

DO $$
DECLARE
  v_role TEXT;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_control_plane') THEN
    RAISE EXCEPTION 'Prerequisite missing: apply db/roles/008_user_auth_and_control_plane_grants.sql first.';
  END IF;

  IF to_regclass('public.user_auth_tokens') IS NULL
     OR to_regclass('public.investigation_history_account_links') IS NULL THEN
    RAISE EXCEPTION 'Prerequisite missing: apply db/migrations/016_user_auth_tokens_and_history_ownership.sql first.';
  END IF;

  REVOKE ALL ON TABLE public.user_auth_tokens FROM PUBLIC;
  REVOKE ALL ON TABLE public.investigation_history_account_links FROM PUBLIC;

  FOREACH v_role IN ARRAY ARRAY[
    'veriq_api_gateway',
    'veriq_api_ro',
    'veriq_crawler_rw',
    'veriq_api_admin',
    'veriq_api_history',
    'veriq_backup_ro'
  ]
  LOOP
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_role) THEN
      EXECUTE format('REVOKE ALL ON TABLE public.user_auth_tokens FROM %I', v_role);
      EXECUTE format('REVOKE ALL ON TABLE public.investigation_history_account_links FROM %I', v_role);
    END IF;
  END LOOP;

  GRANT SELECT, INSERT, UPDATE ON TABLE public.user_auth_tokens TO veriq_api_control_plane;
  GRANT SELECT, INSERT ON TABLE public.investigation_history_account_links TO veriq_api_control_plane;
END
$$;

COMMIT;
