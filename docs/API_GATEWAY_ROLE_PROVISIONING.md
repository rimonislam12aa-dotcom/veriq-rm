# VERIQ API Gateway Role Provisioning (`veriq_api_gateway`)

This runbook defines the secure, repeatable, least-privilege provisioning and read-only verification workflow for the PostgreSQL role `veriq_api_gateway` on Neon.

- **Tooling:** `scripts/provision-api-gateway-role.ts` (`npm run db:provision:api-gateway`)
- **Existing SQL definitions (reused verbatim, unchanged):**
  - `db/roles/006_api_consumer_role_grants.sql` — role attributes, SCRAM-SHA-256 verifier enforcement, tenant lookup/auth, idempotency, jobs, and evidence record grants
  - `db/roles/007_api_distributed_runtime_grants.sql` — additive distributed rate-limit, concurrency lease, and append-only usage event grants (applied automatically when Migration 012 tables exist)
- **Migrations status:** No migrations (`001`–`013`, `015`–`018`) are modified. Migration `014` remains reserved.

---

## 1. Required Role Attributes & Separation Policy

`veriq_api_gateway` is strictly isolated from both control-plane and history runtime roles:

| Attribute / Policy | Required Value |
|---|---|
| `LOGIN` | Enabled |
| `INHERIT` | `NOINHERIT` |
| `SUPERUSER` | `NOSUPERUSER` |
| `CREATEDB` | `NOCREATEDB` |
| `CREATEROLE` | `NOCREATEROLE` |
| `REPLICATION` | `NOREPLICATION` |
| `BYPASSRLS` | `NOBYPASSRLS` |
| Role memberships (`pg_auth_members`) | `0` (never `neon_superuser`) |
| Owned DB / schema / public objects | `0` |
| Database `CONNECT` / `CREATE` | `CONNECT` allowed, `CREATE` denied |
| Schema `public` `CREATE` | Denied |
| `search_path` / timeouts | `pg_catalog`, `statement_timeout = 10s`, `lock_timeout = 3s`, `idle_in_transaction_session_timeout = 15s` |

Runtime role separation:
- API Gateway runtime (`VERIQ_API_GATEWAY_DATABASE_URL`): **`veriq_api_gateway`**
- Control-Plane runtime (`VERIQ_API_CONTROL_PLANE_DATABASE_URL`): **`veriq_api_control_plane`**
- History runtime (`DATABASE_URL_HISTORY`): **`veriq_api_history`**
- All three roles and passwords must be distinct, and none may reuse `ADMIN_DIRECT_DATABASE_URL` or `DATABASE_URL`.
- `FORBIDDEN_API_GATEWAY_DB_ROLES` in `server/services/api/apiTenantStore.ts` actively rejects privileged and sibling roles at runtime with HTTP `503 API_GATEWAY_ROLE_MISMATCH`.

---

## 2. Exact Least-Privilege Table, Column & Sequence Grants

No `SERIAL`, `BIGSERIAL`, or PostgreSQL sequences are used by the API Gateway tables (all primary keys are UUIDv7), so **zero sequence grants** are required.

| Table | Granted Privileges | Runtime Rationale |
|---|---|---|
| `public.organizations` | `SELECT` only | Joined during API key lookup in `apiTenantStore.ts` for plan/quota enforcement |
| `public.api_consumers` | `SELECT` only | Joined during API key lookup in `apiTenantStore.ts` for consumer status/env check |
| `public.api_credentials` | `SELECT`, `UPDATE (last_used_at)` only | Credential lookup + column-scoped `last_used_at` timestamp touch (`secret_hmac_sha256` updates, `INSERT`, `DELETE`, `TRUNCATE` denied) |
| `public.api_idempotency_keys` | `SELECT, INSERT, UPDATE, DELETE` | Distributed idempotency claim/complete/fail/prune in `apiIdempotency.ts` |
| `public.background_jobs` | `SELECT, INSERT, UPDATE, DELETE` | Async verification job lifecycle in `jobQueue.ts` |
| `public.tenant_evidence_records` | `SELECT, INSERT, UPDATE, DELETE` | Tenant-scoped verification record persistence |
| `public.api_rate_limit_buckets` | `SELECT, INSERT, UPDATE, DELETE` | Atomic sliding/burst rate-limit state in `postgresApiRuntime.ts` (`007`) |
| `public.api_concurrency_leases` | `SELECT, INSERT, UPDATE, DELETE` | Atomic concurrency lease acquisition/release/reaping (`007`) |
| `public.api_usage_events` | `SELECT, INSERT` only | Append-only metered usage telemetry (`UPDATE`, `DELETE`, `TRUNCATE` denied) (`007`) |

Explicitly denied tables verified by `--verify-only` and post-provision checks:
`users`, `user_sessions`, `user_auth_tokens`, `user_history_sessions`, `investigation_history_account_links`, `organization_members`, `client_sessions`, `investigation_history`, `audit_logs`, `revoked_tokens`, `crawler_workers`, `crawl_domains`, `crawl_urls`, `documents`, `crawl_runs`, `crawl_jobs`, `domain_events`, `schema_migrations`.

---

## 3. Credential Handling & No-Silent-Overwrite Rule

- Generate a fresh random password locally in your password manager (never commit it or paste it into chat/issues).
- Derive only its **SCRAM-SHA-256 verifier** using `scripts/hash-pg-scram.ts`.
- Pass the verifier via `VERIQ_API_GATEWAY_PG_VERIFIER`; `psql` receives any admin password solely via `PGPASSWORD` with ambient `PG*` routing vars cleared and `PGSSLMODE=verify-full`.
- **Overwrite protection:** If `veriq_api_gateway` already exists on the target branch, `scripts/provision-api-gateway-role.ts` **refuses** to overwrite its credential unless you explicitly pass `--allow-rotate-password` (or set `VERIQ_API_GATEWAY_ALLOW_CREDENTIAL_ROTATION=true`).
- Never reuse credentials from `DATABASE_URL`, `DATABASE_URL_HISTORY`, `VERIQ_API_CONTROL_PLANE_DATABASE_URL`, or another branch.

---

## 4. Test Branch Procedure (`bold-snow-20941383` / `br-hidden-thunder-boet26x6`)

1. **Generate an independent password and SCRAM-SHA-256 verifier locally** (save password directly in your secret store for Render):
   ```bash
   VERIQ_PG_PASSWORD='<strong-random-password>' npx tsx scripts/hash-pg-scram.ts
   ```
2. **Set shell-only operator environment variables** (never write them to `.env` or commit them):
   ```bash
   export VERIQ_TARGET_ENVIRONMENT=migration-test
   export VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID=bold-snow-20941383
   export VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID=br-hidden-thunder-boet26x6
   export VERIQ_MIGRATION_ALLOWED_HOST='<test-direct-endpoint>.neon.tech'
   export VERIQ_MIGRATION_BLOCKED_HOSTS='<prod-direct-endpoint>.neon.tech,<prod-pooler-endpoint>.neon.tech'
   export ADMIN_DIRECT_DATABASE_URL='SET_DIRECT_OWNER_POSTGRES_URI_WITH_SSLMODE_VERIFY_FULL'
   ```
3. **Read-only live audit first** (executes strictly inside `BEGIN READ ONLY ... ROLLBACK`, no verifier needed):
   ```bash
   npm run db:provision:api-gateway -- --verify-only --json
   ```
   Confirm `exists: false` (or review any violations if the role already exists).
4. **Connection-free dry run before provisioning:**
   ```bash
   export VERIQ_API_GATEWAY_ROLE_PROVISION_CONFIRM=PROVISION_API_GATEWAY_ROLE
   export VERIQ_API_GATEWAY_PG_VERIFIER='SCRAM-SHA-256$<iter>:<salt>$<stored>:<server>'
   npm run db:provision:api-gateway -- --dry-run
   ```
5. **Execute guarded provisioning (creates `veriq_api_gateway` + applies `006` + `007` + post-provision audit):**
   ```bash
   npm run db:provision:api-gateway
   ```
6. **Confirm read-only compliance post-provision:**
   ```bash
   npm run db:provision:api-gateway -- --verify-only
   ```
7. **Configure Render (Test/Staging service only):**
   - Set `VERIQ_API_GATEWAY_DATABASE_URL` to the `veriq_api_gateway` connection string for `<test-endpoint>.neon.tech/<db>` using the generated password and `?sslmode=verify-full`.
   - Optionally set `VERIQ_API_GATEWAY_REQUIRED_DB_ROLE=veriq_api_gateway` (default).
   - Ensure `VERIQ_API_KEY_PEPPER` (or versioned `VERIQ_API_KEY_PEPPER_V1`) is set and non-placeholder.
   - Restart/redeploy the Render service.

---

## 5. Production Provisioning Procedure (Independent Credentials Required)

Do **not** assume Test branch roles or passwords exist in or apply to Production. Production provisioning requires:

- A **brand-new**, independently generated password and SCRAM-SHA-256 verifier.
- Direct non-pooler Production Neon endpoint with `sslmode=verify-full`.
- Explicit dual confirmation:
  - `VERIQ_TARGET_ENVIRONMENT=production`
  - `VERIQ_API_GATEWAY_ROLE_PROVISION_CONFIRM=PROVISION_API_GATEWAY_ROLE`
  - `VERIQ_PRODUCTION_GATEWAY_ROLE_PROVISION_CONFIRM=APPROVE_PRODUCTION_API_GATEWAY_ROLE`
  - `VERIQ_PRODUCTION_ALLOWED_HOST='<prod-direct-endpoint>.neon.tech'`
  - `VERIQ_PRODUCTION_EXPECTED_NEON_PROJECT_ID='<prod-project-id>'`
  - `VERIQ_PRODUCTION_EXPECTED_NEON_BRANCH_ID='<prod-branch-id>'`
- Run sequence:
  1. `npm run db:provision:api-gateway -- --verify-only --json`
  2. `npm run db:provision:api-gateway -- --dry-run`
  3. `npm run db:provision:api-gateway` (only with explicit operator approval)
  4. `npm run db:provision:api-gateway -- --verify-only`
  5. Update Production Render `VERIQ_API_GATEWAY_DATABASE_URL` with the new Production-only password and redeploy.

---

## 6. Intentional Credential Rotation

To rotate an existing `veriq_api_gateway` password intentionally:
1. Generate a new password and SCRAM-SHA-256 verifier.
2. Run provisioning with explicit rotation opt-in:
   ```bash
   VERIQ_API_GATEWAY_ALLOW_CREDENTIAL_ROTATION=true npm run db:provision:api-gateway -- --allow-rotate-password
   ```
3. Immediately update `VERIQ_API_GATEWAY_DATABASE_URL` in Render and redeploy.
4. Confirm with `npm run db:provision:api-gateway -- --verify-only`.
