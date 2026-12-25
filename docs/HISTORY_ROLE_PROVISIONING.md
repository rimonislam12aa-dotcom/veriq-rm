# VERIQ History Role (`veriq_api_history`) Safe Provisioning & Validation Guide

> **Scope & Safety Status:** This document defines the repository-verified procedure for provisioning and validating the dedicated least-privilege PostgreSQL runtime role `veriq_api_history` on an isolated Neon branch (`migration-test`) or Production branch. Do **not** execute any live commands until explicit authorization is granted, and **never** connect `migration-test` tools or scripts to Production hosts.

---

## 1. Execution Order Across Migrations `001`–`008` and Role Scripts

VERIQ keeps DDL schema migrations (`db/migrations/`) strictly separated from PostgreSQL cluster/branch role provisioning (`db/roles/`):

1. **Core Schema Migrations (`001`–`005`):**
   - `001_init_hybrid_schema.sql`
   - `002_phase2_jobs_audit.sql`
   - `003_phase1b_hardening_and_fts.sql`
   - `004_phase23a_persistent_frontier.sql`
   - `005_phase23b_metadata_enrichment.sql`
2. **Core Service & Admin Roles:**
   - `db/roles/provision_all_roles.sql` (executes `002_provision_roles.sql` and `003_phase2_admin_roles.sql` via `psql` `\ir`).
   - Optionally `db/roles/004_backup_readonly_role.sql` for `veriq_backup_ro`.
3. **Anonymous History Schema Migration (`006`):**
   - `006_anonymous_investigation_history.sql` (creates `public.client_sessions` and `public.investigation_history`, revokes `PUBLIC`, and grants `SELECT` to `veriq_backup_ro` if present).
4. **Dedicated History Role Provisioning (`005_history_role_grants.sql`):**
   - `db/roles/005_history_role_grants.sql` (creates or updates `veriq_api_history` with `LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`, SCRAM-SHA-256 verifier, fixed `search_path = pg_catalog`, and minimal table grants).
5. **Background Jobs & Durable Event Outbox Migrations (`007`–`008`):**
   - `007_background_jobs.sql` (conditionally grants `SELECT, INSERT, UPDATE, DELETE` on `public.background_jobs` to `veriq_api_history` when the role exists).
   - `008_durable_event_outbox.sql` (conditionally grants `SELECT, INSERT, UPDATE` — **no `DELETE`** — on `public.domain_events` to `veriq_api_history` when the role exists).
6. **Repeatable / Idempotent Re-runs:**
   - Re-running `db/roles/005_history_role_grants.sql` after `007` and `008` safely rotates the SCRAM verifier or repairs grants, **preserves** `public.background_jobs` (`SELECT, INSERT, UPDATE, DELETE`) and `public.domain_events` (`SELECT, INSERT, UPDATE` only) when those tables exist, keeps all 9 unrelated tables revoked, and denies `TRUNCATE` and `CREATE`.

---

## 2. Why Role Provisioning Is Separate from Migrations

- **Admin vs Runtime Least Privilege:** `scripts/run-migrations.ts` runs DDL changes as the branch owner / migration admin role and records immutable ledger rows in `public.schema_migrations`. Runtime applications never hold `CREATEROLE` or DDL rights.
- **No Plaintext Passwords in SQL or Logs:** `db/roles/005_history_role_grants.sql` uses `psql` meta-commands (`\getenv`, `\if`, `\gexec`) and requires `VERIQ_API_HISTORY_PG_VERIFIER` to hold a pre-hashed `SCRAM-SHA-256$...` verifier generated offline by `scripts/hash-pg-scram.ts`. Plaintext passwords never enter SQL text, query history, or shell history.
- **Pooler Incompatibility:** Role scripts execute transactional `pg_advisory_xact_lock`, role-attribute alterations, and `DO $$` verification blocks that require a **direct (non-pooler)** connection rather than a PgBouncer pooled endpoint.

---

## 3. Why a Direct (Non-Pooler) Endpoint with `sslmode=verify-full` Is Required

- **Admin & Provisioning Connections (`ADMIN_DIRECT_DATABASE_URL`, `VERIQ_HISTORY_LIVE_ADMIN_URL`, `scripts/run-migrations.ts`):**
  - Must use Neon's **direct compute hostname** (no `-pooler.` segment) with explicit **`sslmode=verify-full`**.
  - Direct connections ensure transaction-scoped advisory locks, role `ALTER` defaults, and `neon.project_id` / `neon.branch_id` GUC inspection run cleanly against the PostgreSQL session without PgBouncer multiplexing interference.
  - `sslmode=verify-full` verifies both the TLS certificate chain and that the server certificate matches the target Neon hostname.
- **Runtime Connections (`DATABASE_URL_HISTORY`, `VERIQ_HISTORY_LIVE_DB_URL`):**
  - Must authenticate strictly as **`veriq_api_history`** (never `neondb_owner`, `postgres`, `veriq_api_admin`, `veriq_crawler_rw`, `veriq_api_ro`, or `veriq_backup_ro`).
  - Must enforce **`sslmode=verify-full`** on remote Neon hosts. (Note: `scripts/validate-history-env.ts` and `server/services/neonBranchGuard.ts` enforce exact hostname matching against `VERIQ_HISTORY_LIVE_ALLOWED_HOST`, so both `DATABASE_URL_HISTORY` and `VERIQ_HISTORY_LIVE_DB_URL` must use the `migration-test` direct hostname during validation and `--dry-run`. After provisioning, pooler endpoints may only be used for separate runtime environments outside the direct-host validator.)

---

## 4. Provisioning `veriq_api_history` on the Neon `migration-test` Branch

> Execute ONLY from a secure operator terminal with `psql` v18 installed, never from the Neon Web SQL Editor (`\getenv` / `\gexec` are `psql` CLI commands).

1. **Generate a strong unique runtime password and offline SCRAM-SHA-256 verifier** (never reuse Production credentials or admin passwords). Use the two-step Bash capture below so `export` never masks a non-zero exit code from `scripts/hash-pg-scram.ts`:
   ```bash
   if _veriq_verifier="$(node --import tsx scripts/hash-pg-scram.ts)"; then
     export VERIQ_API_HISTORY_PG_VERIFIER="$_veriq_verifier"
     unset _veriq_verifier
   else
     unset _veriq_verifier VERIQ_API_HISTORY_PG_VERIFIER
     printf '%s\n' 'SCRAM generation failed' >&2
   fi
   ```
   - Always invoke `scripts/hash-pg-scram.ts` inside `$(...)` capture so the `SCRAM-SHA-256$...` verifier is never printed to terminal history or logs.
   - Type the **exact raw (unencoded)** runtime password used for `DATABASE_URL_HISTORY` and `VERIQ_HISTORY_LIVE_DB_URL` (no leading/trailing whitespace since `hash-pg-scram.ts` calls `.trim()`, minimum 12 characters, and do not start with `MY_`, `CHANGE_ME`, `REPLACE_`, `EXAMPLE_`, `dev-secret`, `secret123`, `password`, or `admin123`). If the password contains `@`, `:`, `/`, `?`, `#`, or `%`, URL-encode those characters inside the DSN strings while typing the raw password into `hash-pg-scram.ts`.
2. **Export the branch identity guards, direct + pooler Production blocklist, TLS mode, confirmation, and distinct admin/runtime DSNs** (`sslmode=verify-full` required; verify the Neon console branch ID is `migration-test` before proceeding; never save secrets to `.env` or print them):
   ```bash
   export VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID="<NEON_PROJECT_ID>"
   export VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID="<MIGRATION_TEST_BRANCH_ID>"
   export VERIQ_HISTORY_LIVE_ALLOWED_HOST="MIGRATION_TEST_DIRECT_HOST"
   export VERIQ_HISTORY_LIVE_BLOCKED_HOSTS="PROD_DIRECT_HOST,PROD_POOLER_HOST"
   export PGSSLMODE="verify-full"
   unset DATABASE_SSL_REJECT_UNAUTHORIZED
   export HISTORY_REQUIRED_DB_ROLE="veriq_api_history"
   export VERIQ_HISTORY_ROLE_PROVISION_CONFIRM=PROVISION_HISTORY_ROLE

   read -r -s -p "ADMIN_DIRECT_DATABASE_URL (direct, sslmode=verify-full): " ADMIN_DIRECT_DATABASE_URL && echo
   export ADMIN_DIRECT_DATABASE_URL
   read -r -s -p "VERIQ_HISTORY_LIVE_ADMIN_URL (direct, sslmode=verify-full): " VERIQ_HISTORY_LIVE_ADMIN_URL && echo
   export VERIQ_HISTORY_LIVE_ADMIN_URL
   read -r -s -p "DATABASE_URL_HISTORY (veriq_api_history, sslmode=verify-full): " DATABASE_URL_HISTORY && echo
   export DATABASE_URL_HISTORY
   read -r -s -p "VERIQ_HISTORY_LIVE_DB_URL (veriq_api_history, sslmode=verify-full): " VERIQ_HISTORY_LIVE_DB_URL && echo
   export VERIQ_HISTORY_LIVE_DB_URL
   ```
   - `ADMIN_DIRECT_DATABASE_URL` is used by `scripts/provision-history-role.ts`, while `VERIQ_HISTORY_LIVE_ADMIN_URL` is checked for live integration tests (`tests/historyLiveIntegration.test.ts`); ensure both target the same `migration-test` admin role and database.
   - `DATABASE_URL_HISTORY` (runtime app store) and `VERIQ_HISTORY_LIVE_DB_URL` (live integration test) must both authenticate as `veriq_api_history` on the exact `VERIQ_HISTORY_LIVE_ALLOWED_HOST` (direct endpoint, `sslmode=verify-full`) with a username and password strictly separate from the admin DSNs.
3. **Run zero-connection validation first**, confirm all 15 lines report `PASS` (exit code `0`), then run `--dry-run` (exits before any DB connection, SQL, or `psql` invocation). Only after explicit operator authorization and confirming `006_anonymous_investigation_history.sql` is already applied, run the live provisioning wrapper:
   ```bash
   node --import tsx scripts/validate-history-env.ts
   node --import tsx scripts/provision-history-role.ts --dry-run
   # Run ONLY after explicit operator authorization:
   node --import tsx scripts/provision-history-role.ts
   ```
4. **Clear temporary shell secrets immediately afterward** (and optionally clear the branch/host variables when switching branches or terminals):
   ```bash
   unset VERIQ_API_HISTORY_PG_VERIFIER ADMIN_DIRECT_DATABASE_URL VERIQ_HISTORY_LIVE_ADMIN_URL DATABASE_URL_HISTORY VERIQ_HISTORY_LIVE_DB_URL VERIQ_HISTORY_ROLE_PROVISION_CONFIRM
   # Optional full session cleanup:
   unset VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID VERIQ_HISTORY_LIVE_ALLOWED_HOST VERIQ_HISTORY_LIVE_BLOCKED_HOSTS HISTORY_REQUIRED_DB_ROLE PGSSLMODE
   ```

---

## 5. Required Environment Variables & Strict Credential Separation

| Variable | Role / Identity | Purpose | Where Allowed |
| :--- | :--- | :--- | :--- |
| `VERIQ_HISTORY_ROLE_PROVISION_CONFIRM` | `PROVISION_HISTORY_ROLE` | Explicit operator confirmation required by `scripts/provision-history-role.ts` | Ephemeral operator shell only |
| `ADMIN_DIRECT_DATABASE_URL` | `migration-test` admin/owner (`sslmode=verify-full`, non-pooler direct host) | Direct admin connection for provisioning `005_history_role_grants.sql` | Ephemeral operator shell only (never saved in `.env` or runtime) |
| `VERIQ_API_HISTORY_PG_VERIFIER` | Pre-hashed `SCRAM-SHA-256$...` for `veriq_api_history` | One-time provisioning / password rotation via `psql` | Ephemeral operator shell only (never saved in `.env` or runtime) |
| `DATABASE_URL_HISTORY` | **`veriq_api_history`** (`sslmode=verify-full`) | History API, background jobs, and domain event runtime store | App runtime (Render / isolated test env) — **never `neondb_owner`**, never falls back to `DATABASE_URL` |
| `HISTORY_REQUIRED_DB_ROLE` | `veriq_api_history` | Fail-closed runtime role assertion (enforced pre-connect and post-connect) | App runtime & test suite |
| `VERIQ_HISTORY_LIVE_TESTS` | `1` (opt-in flag only) | Enables live integration tests in `tests/historyLiveIntegration.test.ts` | Isolated local/test harness only — **never in Production** |
| `VERIQ_HISTORY_LIVE_DB_URL` | **`veriq_api_history`** (`sslmode=verify-full`) | Runtime DSN under test for `migration-test` | Isolated test harness only |
| `VERIQ_HISTORY_LIVE_ADMIN_URL` | Migration-test owner/admin (`sslmode=verify-full`, **non-pooler direct host**, distinct from `VERIQ_HISTORY_LIVE_DB_URL`) | Optional read-only `schema_migrations` ledger check & synthetic test cleanup | Isolated test harness only — **never Production** |
| `VERIQ_HISTORY_LIVE_ALLOWED_HOST` | Exact bare hostname of `migration-test` | Pre-connect host allowlist enforced by `neonBranchGuard.ts` | Isolated test harness only |
| `VERIQ_HISTORY_LIVE_BLOCKED_HOSTS` | Comma-separated Neon Production bare hostname(s) (direct + pooler) | Explicitly blocks accidental Production targeting | Isolated test harness only |
| `VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID` | Exact Neon project ID | Server-side identity check (`neon.project_id`) | Isolated test/migration harness only |
| `VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID` | Exact Neon `migration-test` branch ID | Server-side branch identity check (`neon.branch_id`) | Isolated test/migration harness only |

**Fail-Closed Runtime Guarantees (`server/historyStore.ts`, `server/services/jobQueue.ts`, `server/services/eventService.ts`):**
- `assertHistoryRuntimeDsnRole` inspects the parsed DSN role **before** creating any PostgreSQL pool or socket and rejects `neondb_owner`, `postgres`, `veriq_api_admin`, `veriq_crawler_rw`, `veriq_api_ro`, and `veriq_backup_ro` with `DatabaseNotConfiguredError` (zero credentials logged).
- `verifyRuntimeRoleSafety` verifies post-connect against `pg_catalog.pg_roles` that `current_user === 'veriq_api_history'`, `rolinherit = false`, and all superuser/admin role flags are `false`.

---

## 6. Read-Only SQL Verification Queries (Role, Grants & Isolation)

Run the standalone read-only SQL script (`db/audit/neon_history_role_readonly_audit.sql`) or execute the following block via `psql "$ADMIN_DIRECT_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/audit/neon_history_role_readonly_audit.sql` to audit identity, role existence, flags, and privileges without modifying any state:

```sql
BEGIN READ ONLY;

-- 0. Current database, schema, caller role, Neon branch identity, and role existence
SELECT
  current_database() AS database_name,
  current_schema() AS default_schema,
  current_user AS active_current_user,
  current_setting('neon.project_id', true) AS neon_project_id,
  current_setting('neon.branch_id', true) AS neon_branch_id,
  EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_history') AS veriq_api_history_exists;

-- 1. Role flags, membership count, and object ownership (must all be least-privilege / 0)
SELECT
  r.rolname,
  r.rolcanlogin,
  r.rolinherit,
  r.rolsuper,
  r.rolcreatedb,
  r.rolcreaterole,
  r.rolreplication,
  r.rolbypassrls,
  r.rolconfig,
  (SELECT COUNT(*) FROM pg_catalog.pg_auth_members am WHERE am.member = r.oid) AS role_memberships,
  (
    (SELECT COUNT(*) FROM pg_catalog.pg_database WHERE datdba = r.oid) +
    (SELECT COUNT(*) FROM pg_catalog.pg_namespace WHERE nspowner = r.oid) +
    (SELECT COUNT(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relowner = r.oid AND n.nspname = 'public')
  ) AS owned_objects
FROM pg_catalog.pg_roles r
WHERE r.rolname = 'veriq_api_history';

-- 2. Database & schema CREATE restrictions
SELECT
  has_database_privilege('veriq_api_history', current_database(), 'CONNECT') AS can_connect_db,
  has_database_privilege('veriq_api_history', current_database(), 'CREATE')  AS can_create_db,
  has_schema_privilege('veriq_api_history', 'public', 'USAGE')               AS can_use_public,
  has_schema_privilege('veriq_api_history', 'public', 'CREATE')              AS can_create_public;

-- 3. Expected vs forbidden table privileges (history/jobs/outbox vs 9 unrelated tables)
SELECT
  tbl,
  to_regclass(tbl) IS NOT NULL AS exists_in_db,
  has_table_privilege('veriq_api_history', tbl, 'SELECT')   AS can_select,
  has_table_privilege('veriq_api_history', tbl, 'INSERT')   AS can_insert,
  has_table_privilege('veriq_api_history', tbl, 'UPDATE')   AS can_update,
  has_table_privilege('veriq_api_history', tbl, 'DELETE')   AS can_delete,
  has_table_privilege('veriq_api_history', tbl, 'TRUNCATE') AS can_truncate
FROM unnest(ARRAY[
  'public.client_sessions',
  'public.investigation_history',
  'public.background_jobs',
  'public.domain_events',
  'public.crawl_domains',
  'public.crawl_urls',
  'public.documents',
  'public.crawl_runs',
  'public.crawl_jobs',
  'public.revoked_tokens',
  'public.audit_logs',
  'public.crawler_workers',
  'public.schema_migrations'
]) AS tbl
WHERE to_regclass(tbl) IS NOT NULL;

ROLLBACK;
```

**Expected Verification Results:**
- `rolcanlogin = true`, `rolinherit = false`, `rolsuper = false`, `rolcreatedb = false`, `rolcreaterole = false`, `rolreplication = false`, `rolbypassrls = false`, `role_memberships = 0`, `owned_objects = 0`.
- `can_connect_db = true`, `can_create_db = false`, `can_use_public = true`, `can_create_public = false`.
- `public.client_sessions`, `public.investigation_history`, and (when present) `public.background_jobs`: `SELECT/INSERT/UPDATE/DELETE = true`, `TRUNCATE = false`.
- `public.domain_events` (when present): `SELECT/INSERT/UPDATE = true`, `DELETE = false`, `TRUNCATE = false`.
- All 9 unrelated tables (`crawl_domains`, `crawl_urls`, `documents`, `crawl_runs`, `crawl_jobs`, `revoked_tokens`, `audit_logs`, `crawler_workers`, `schema_migrations`): all privilege booleans **`false`**.

---

## 7. Verifying Runtime Uses `veriq_api_history`

1. **Direct SQL Identity Check** using the runtime `DATABASE_URL_HISTORY` string:
   ```bash
   psql "$DATABASE_URL_HISTORY" -v ON_ERROR_STOP=1 -c "BEGIN READ ONLY; SELECT current_user AS runtime_role, current_database() AS db, neon_branch_id FROM (SELECT current_setting('neon.branch_id', true) AS neon_branch_id) s; ROLLBACK;"
   ```
   Expected `runtime_role`: **`veriq_api_history`**.
2. **Application Health & History Endpoint Check:**
   - Start or inspect the target service with `VERIQ_STORAGE_BACKEND=postgres`, `DATABASE_URL_HISTORY` (authenticating as `veriq_api_history`), and `HISTORY_REQUIRED_DB_ROLE=veriq_api_history`.
   - `GET /api/health` and `GET /api/history` succeed with HTTP `200`; if `DATABASE_URL_HISTORY` is replaced with `neondb_owner`, `HistoryPostgresStore.isConfigured()` immediately evaluates `false` and queries reject with `DatabaseNotConfiguredError` (HTTP `503` without exposing DSN credentials).

---

## 8. Strict Separation Between Test (`migration-test`) and Production

| Rule | Neon `migration-test` Branch | Neon Production Branch |
| :--- | :--- | :--- |
| **Credentials & Passwords** | Dedicated `migration-test` password + `VERIQ_API_HISTORY_PG_VERIFIER` | Independently generated strong password + separate `VERIQ_API_HISTORY_PG_VERIFIER` — **never reuse test passwords** |
| **Host Guardrails** | `VERIQ_HISTORY_LIVE_ALLOWED_HOST` = test host; `VERIQ_HISTORY_LIVE_BLOCKED_HOSTS` = Production host(s) | `VERIQ_HISTORY_LIVE_TESTS` must **never** be enabled against Production |
| **Verification Gate** | Run `005_history_role_grants.sql` + `tests/historyLiveIntegration.test.ts` on `migration-test` first | Only after `migration-test` passes cleanly, provision Production `veriq_api_history` separately with Production admin DSN and fresh SCRAM verifier |
| **Local `.env` Hygiene** | Remove any temporary local `.env` before Git commit/push; CI enforces `npm run release:check` | Store Production secrets only in Render secret environment variables |
