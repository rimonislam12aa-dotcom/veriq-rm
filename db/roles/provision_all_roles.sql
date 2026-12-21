-- VERIQ Hybrid Search Infrastructure — Canonical Repeatable Role Provisioning Entrypoint
-- Always runs 002_provision_roles.sql followed by 003_phase2_admin_roles.sql in strict order.
--
-- Required environment variables (pre-hashed SCRAM-SHA-256 verifiers from scripts/hash-pg-scram.ts):
--   VERIQ_CRAWLER_PG_VERIFIER
--   VERIQ_API_RO_PG_VERIFIER
--   VERIQ_API_ADMIN_PG_VERIFIER
--
-- Usage:
--   psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f db/roles/provision_all_roles.sql

\set ON_ERROR_STOP on
\ir 002_provision_roles.sql
\ir 003_phase2_admin_roles.sql
