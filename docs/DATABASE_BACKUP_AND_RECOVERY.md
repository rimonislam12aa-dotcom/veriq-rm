# VERIQ Hybrid Database Backup & Recovery Strategy

This document defines the operational backup, integrity verification, role separation, and recovery procedures for VERIQ's hybrid database architecture:

- **Target Hosted Database:** **PostgreSQL 18.7 on Neon** (with a separate disposable `migration-test` staging branch before any production change).
- **CI Verification Environment:** Isolated ephemeral `postgres:18.7-alpine` container (`.github/workflows/pg16-verify.yml` / `scripts/verify-pg16.sh`).
- **Local Development / Preview:** SQLite (`data/veriq_crawler_temp.sqlite3`). *(Note: the optional local `docker-compose.yml` profile still pins `postgres:16-alpine`; it is not the Neon PostgreSQL 18.7 target.)*

> **Verification Status Notice:** No backup, restore, branch rollback, or migration test has been executed against live Neon PostgreSQL 18.7 or Render from this documentation update. All hosted backup and recovery procedures below remain **`PENDING`** staging validation on an isolated Neon branch (such as `migration-test`).

---

## 1. Role Separation & Repository Permission Matrix

VERIQ enforces strict separation between runtime application roles, migration administration roles, and backup/recovery roles. All privileges below reflect `db/roles/002_provision_roles.sql`, `db/roles/003_phase2_admin_roles.sql`, `db/roles/provision_all_roles.sql`, and `db/migrations/001`–`005`.

### A. Runtime Application Roles (Cannot Run Full `pg_dump` or Migrations)

All three runtime roles are created with `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION` and have **no** access to `public.schema_migrations` or DDL privileges.

| Role | Default Mode | Allowed Privileges (`public` schema) | Explicitly Denied | Suitable for Full `pg_dump`? |
| :--- | :--- | :--- | :--- | :--- |
| `veriq_api_ro` | `default_transaction_read_only = on` | `SELECT` on `documents`, `crawl_domains` | `crawl_urls`, `crawl_runs`, `crawl_jobs`, `crawler_workers`, `revoked_tokens`, `audit_logs`, `schema_migrations`, all sequences, all writes | **NO** — lacks `SELECT` on 7 of 9 tables |
| `veriq_crawler_rw` | Read/write (bounded) | `SELECT, INSERT, UPDATE` on `crawl_domains`, `crawl_urls`, `documents`, `crawl_runs`, `crawler_workers`; `SELECT, UPDATE` on `crawl_jobs`; append-only `INSERT` on `audit_logs`; `USAGE, SELECT` on `crawl_domains_id_seq`, `crawl_urls_id_seq` | `SELECT`/`UPDATE`/`DELETE` on `audit_logs`; all access to `revoked_tokens` and `schema_migrations`; `DELETE` on `documents` | **NO** — lacks `SELECT` on `audit_logs`, `revoked_tokens`, `schema_migrations` |
| `veriq_api_admin` | Read/write (admin API) | `SELECT, INSERT, UPDATE` on `crawl_jobs`, `crawl_domains`; `SELECT, INSERT, DELETE` on `revoked_tokens`; `SELECT, INSERT` on `audit_logs`; `SELECT` on `crawl_runs`, `documents`, `crawler_workers`; `USAGE, SELECT` on `crawl_domains_id_seq` | `crawl_urls`, `schema_migrations`, `DELETE` on `documents` or `audit_logs`, DDL | **NO** — lacks `SELECT` on `crawl_urls` and `schema_migrations` |

> **Important Correction:** Never use `veriq_api_ro` (or any other runtime application role) to perform a complete `pg_dump` backup. Doing so fails with permission errors or omits critical operational, audit, and migration-tracking tables.

### B. Migration Administration Role

- **Purpose:** Applying forward-only schema migrations (`db/migrations/001`–`005`) and provisioning roles (`db/roles/provision_all_roles.sql`).
- **Required capabilities:** Database owner role (e.g., Neon's default owner role) or dedicated admin role capable of:
  - Creating required extensions (`pgcrypto`, `pg_trgm`).
  - Executing DDL (`CREATE`/`ALTER` tables, indexes, triggers, constraints) and writing to `public.schema_migrations`.
  - Creating/altering roles (`CREATEROLE`) and granting/revoking privileges in `public`.
- **Execution requirement for role scripts (`psql` only):**
  - `db/roles/002_provision_roles.sql`, `db/roles/003_phase2_admin_roles.sql`, and `db/roles/provision_all_roles.sql` rely on **`psql`-specific meta-commands** (`\set`, `\if`, `\getenv`, `\gexec`, `\ir`).
  - They **must** be executed via the `psql` CLI against Neon's **direct (non-pooler) endpoint** using TLS verification (`sslmode=verify-full`) and pre-hashed `SCRAM-SHA-256` verifiers exported in the shell environment (`VERIQ_CRAWLER_PG_VERIFIER`, `VERIQ_API_RO_PG_VERIFIER`, `VERIQ_API_ADMIN_PG_VERIFIER`, generated with `npx tsx scripts/hash-pg-scram.ts`).
  - Do **not** paste `db/roles/*.sql` verbatim into the Neon web SQL Editor.

### C. Backup & Recovery Roles

- **Dedicated Logical Backup Role (recommended for automated `pg_dump`) — or Database Owner Role:**
  - Must have `CONNECT` on the target database, `USAGE` on schema `public`, `SELECT` on **all 9 tables** (`crawl_domains`, `crawl_urls`, `documents`, `crawl_runs`, `crawl_jobs`, `revoked_tokens`, `audit_logs`, `crawler_workers`, `schema_migrations`), and `USAGE, SELECT` on sequences (`crawl_domains_id_seq`, `crawl_urls_id_seq`).
  - A dedicated backup-only role should **not** hold `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, or DDL privileges. An **optional, standalone** provisioning script is provided at `db/roles/004_backup_readonly_role.sql` (role: `veriq_backup_ro`, `default_transaction_read_only = on`, `SCRAM-SHA-256` verifier via `VERIQ_BACKUP_RO_PG_VERIFIER`, `SELECT` on all 9 canonical tables + `USAGE, SELECT` on both ID sequences). It is **not** wired into `db/roles/provision_all_roles.sql` and has **not** been executed on live Neon; until approved and provisioned on a target branch, logical backups require the database owner role. *(Security note: PostgreSQL `default_transaction_read_only` is a `USERSET` parameter and can be overridden in-session by the role itself — it is **defense-in-depth only**. Actual write protection comes from `veriq_backup_ro` holding zero `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE`/`CREATE`, ownership, or administrative privileges.)*
- **Restore Role (`pg_restore`):**
  - Requires the database owner or migration administration role capable of creating extensions (`pgcrypto`, `pg_trgm`), schema objects, triggers, indexes, constraints, and loading table data into an empty target database or branch.
  - After restoring data/schema into a new database or cluster, re-run `db/roles/provision_all_roles.sql` via `psql` on the direct endpoint (if roles/verifiers are not already provisioned at the cluster level) so runtime least-privilege boundaries remain intact.

---

## 2. Neon PostgreSQL 18.7 Backup & Recovery Strategy

### A. Endpoint & Client Version Requirements

- Always run `pg_dump`, `pg_restore`, migrations, and `db/roles/*.sql` against the **direct (non-pooler)** Neon connection string with TLS certificate and hostname verification (`sslmode=verify-full`). Do **not** use the PgBouncer/pooled endpoint for DDL, advisory-locked migrations, role scripts, or logical dumps.
- Use **PostgreSQL 18 client utilities** (`psql`, `pg_dump`, `pg_restore` major version 18) matching the PostgreSQL 18.7 server version. Verify versions before running:
  ```bash
  psql --version
  pg_dump --version
  pg_restore --version
  ```

### B. Logical Backups (`pg_dump` Custom Format)

Perform compressed custom-format (`-Fc`) logical backups using an owner or dedicated read-all backup role supplied solely via environment variable (never hardcoded or printed):

```bash
# BACKUP_DATABASE_URL must point to the DIRECT (non-pooler) Neon endpoint
# with sslmode=verify-full and a role with SELECT on all 9 tables + sequences.
pg_dump \
  --format=custom \
  --compress=9 \
  --no-owner \
  --no-acl \
  --file="/backups/veriq_pg18_$(date -u +%Y%m%d_%H%M%S).dump" \
  "$BACKUP_DATABASE_URL"
```

- `--no-owner --no-acl` keeps dumps portable across Neon branches/databases where owner names differ, while explicit least-privilege roles and grants are re-applied via `db/roles/provision_all_roles.sql`.
- Custom format (`-Fc`) preserves schema DDL, constraints, indexes, generated full-text search vectors (`search_vector_en`, `search_vector_simple`), and data.
- **Backup archive handling & safe external storage:**
  - Write dumps directly to a dedicated, restricted-access directory **outside the repository** (`.gitignore` excludes `*.dump` and `backups/`). Set restrictive permissions immediately (`umask 077` / `chmod 600` on both the `.dump` archive and its `.sha256` sidecar).
  - Never commit dump files, TOC listings, checksums containing sensitive metadata, or logs to Git.
  - Encrypt archives at rest (AES-256 via managed KMS/object storage SSE or operator-managed encryption such as `gpg --symmetric --cipher-algo AES256` / `age`) and store an off-platform copy in versioned, access-controlled external storage separate from the Neon project.
  - Generate a **SHA-256 checksum** immediately after creating the archive (before transfer or encryption, and separately for the encrypted artifact when encrypted at rest) — see Section 4A.
  - Retain archives according to the approved recovery retention policy; record backup timestamp (UTC), source branch ID, database name, PostgreSQL version, operator identity, storage path (never credentials), and checksum value.

### C. Neon Branching & Point-In-Time Recovery (PITR)

- **Copy-on-write branching:** Before any staging or production migration, create an isolated Neon branch from the current source branch. This provides a fast pre-migration rollback snapshot and a safe `migration-test` environment without touching production data.
- **Neon PITR / History Retention:** Neon provides WAL-backed point-in-time restore within the branch's configured history retention window.
- **Recovery limitations (do not assume unlimited retention):**
  - Exact PITR retention duration, branch count limits, and storage quotas depend on the active Neon project plan and settings — **confirm actual retention values directly in the Neon Console** before relying on PITR as your sole rollback mechanism (`PENDING`).
  - Neon branches share the same Neon platform/project control plane; **off-platform logical backups (`pg_dump -Fc`) are still required** to guard against accidental project deletion, branch cleanup, or account-level issues.
  - Because VERIQ migrations `001`–`005` are **forward-only** (no `down` SQL scripts exist), committed schema changes cannot be undone by a reverse migration script — recovery requires restoring from a pre-migration Neon branch, PITR timestamp, or verified `pg_dump` archive.
  - Role definitions (`pg_roles`) and `SCRAM-SHA-256` verifiers are cluster/branch-level metadata outside `--no-owner --no-acl` dumps; keep the `db/roles/provision_all_roles.sql` execution procedure and verifier generation workflow documented separately from the dump file.

---

## 3. Pre-Migration Backup & Post-Migration Recovery Checkpoints

Follow these mandatory checkpoints before and after any schema migration on staging (`migration-test`) or production:

### Checkpoint 1 — Pre-Migration Baseline & Backup
1. Run the standalone read-only catalog audit SQL (`db/audit/neon_test_branch_readonly_audit.sql` for `migration-test`, or `db/audit/neon_production_readonly_audit.sql` for Production — both use `BEGIN READ ONLY; ... ROLLBACK;` and resolve `SQL-01`–`SQL-08`) plus optionally `scripts/phase0-db-diagnostic.ts` against the target branch. When running via `psql`, always pass **`-v ON_ERROR_STOP=1`** so execution halts immediately on any unexpected SQL error instead of silently continuing with aborted-transaction (`25P02`) skips across subsequent audit queries. Record PostgreSQL version, extensions (`pgcrypto`, `pg_trgm`), all public tables, `crawler_workers` vs `crawl_workers` status, roles/memberships/ACLs/`pg_default_acl`, and `public.schema_migrations` existence/shape (only run Block B ledger row read if Query A19/A12 confirms existence and caller `SELECT` privilege).
2. Create a labeled **pre-migration Neon branch snapshot** (e.g., `pre-mig-<YYYYMMDD-UTC>`).
3. Capture a full logical backup (`pg_dump -Fc`) via the **direct** endpoint using the owner or `veriq_backup_ro` role, generate its SHA-256 checksum, verify the checksum, and immediately inspect its archive Table of Contents (see Section 4A and 4B).
4. Record pre-migration row counts for all existing tables in `public` (expected 9 for `001`–`005`: `crawl_domains`, `crawl_urls`, `documents`, `crawl_runs`, `crawl_jobs`, `revoked_tokens`, `audit_logs`, `crawler_workers`, `schema_migrations`).
5. Confirm that `db/migrations/` changes are being applied in strict order (`001` → `002` → `003` → `004` → `005`). *(Phase 3E mandatory safety timeouts: `scripts/run-migrations.ts` **requires** positive safe integer values for both `VERIQ_MIGRATION_LOCK_TIMEOUT_MS` (1..300000) and `VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS` (1..3600000); recommended values for staging/busy windows are `5000` and `60000`.)*

### Checkpoint 2 — Post-Migration Verification & Recovery Hold
1. Confirm `public.schema_migrations` lists the expected versions (`001,002,003,004,005`) with no unexpected errors.
2. Verify all 9 tables, generated FTS columns (`search_vector_en`, `search_vector_simple`), GIN/unique indexes, and `public.veriq_set_updated_at()` (`SECURITY INVOKER`, fixed `search_path`).
3. Re-run `db/roles/provision_all_roles.sql` via `psql` on the direct endpoint (if roles/grants were initialized or refreshed) and confirm runtime least-privilege boundaries:
   - `veriq_api_ro` has `default_transaction_read_only = on` and can read only `documents` and `crawl_domains`.
   - `veriq_crawler_rw` has append-only `INSERT` on `audit_logs` and no access to `revoked_tokens` or `schema_migrations`.
   - `veriq_api_admin` has no access to `crawl_urls` or `schema_migrations`.
4. Confirm row counts on existing tables match pre-migration counts (zero unintended data loss).
5. Capture a fresh **post-migration `pg_dump -Fc`** archive and retain the pre-migration Neon branch snapshot and backup dump until staging/production soak checks (`/api/health`, search retrieval, TLS `verify-full`) pass cleanly.

---

## 4. Backup Integrity & Restore Verification Procedures

### A. SHA-256 Checksum Generation & Verification

> **Note:** Documentation only — do **not** run backup/restore commands against live Neon until explicitly authorized.

Immediately after creating a `.dump` archive (and again after downloading or retrieving it before any restore drill), generate and verify a SHA-256 checksum sidecar:

```bash
# 1. Generate SHA-256 checksum sidecar immediately after pg_dump completes
cd /backups
sha256sum "veriq_pg18_latest.dump" > "veriq_pg18_latest.dump.sha256"
chmod 600 "veriq_pg18_latest.dump" "veriq_pg18_latest.dump.sha256"

# 2. Verify checksum integrity before upload, archival, or restore (exits non-zero on mismatch)
sha256sum --check "veriq_pg18_latest.dump.sha256"
```

- On macOS (if `sha256sum` is unavailable), use `shasum -a 256` to generate and `shasum -a 256 -c` to verify.
- **Stop immediately on checksum mismatch** — do not proceed with migration or restore from a corrupted or tampered archive.
- If the archive is encrypted before off-platform storage (e.g., `veriq_pg18_latest.dump.enc`), record SHA-256 checksums for **both** the plaintext archive (stored alongside encrypted metadata) and the encrypted object (verified upon download before decryption).
- Store checksum records separately from the backup file (e.g., in the change-ticket evidence log or immutable audit record) so silent bit-rot or unauthorized replacement is detectable.

### B. Archive Table-of-Contents (TOC) Validation

After checksum verification passes, confirm the `.dump` archive is readable and contains all core VERIQ objects:

```bash
pg_restore --list "/backups/veriq_pg18_latest.dump" > /tmp/veriq_dump_toc.txt
```

Confirm the TOC includes all **9 tables** and core database objects:
- `TABLE public crawl_domains`
- `TABLE public crawl_urls`
- `TABLE public documents`
- `TABLE public crawl_runs`
- `TABLE public crawl_jobs`
- `TABLE public revoked_tokens`
- `TABLE public audit_logs`
- `TABLE public crawler_workers`
- `TABLE public schema_migrations`
- Indexes including `idx_documents_search_en`, `idx_documents_search_simple`, `idx_crawl_jobs_single_active`, `idx_crawl_urls_frontier_eligible`
- Function `veriq_set_updated_at`

### C. Isolated Restore Drill (Never Test Restore Over Production)

1. Verify `sha256sum --check` passes on the retrieved archive before restoring (Section 4A).
2. Provision an empty, disposable target database or Neon test branch (using the direct endpoint and owner/migration role).
3. Restore with strict error handling:
   ```bash
   pg_restore \
     --exit-on-error \
     --no-owner \
     --no-acl \
     --dbname="$RESTORE_TARGET_DATABASE_URL" \
     "/backups/veriq_pg18_latest.dump"
   ```
4. Verify `public.schema_migrations` matches the source versions (`001`–`005` once all five are applied).
5. Compare row counts on all 9 tables between source and restored database (`COUNT(*)` exact match for static snapshots).
6. Verify required extensions (`pgcrypto`, `pg_trgm`) and `veriq_set_updated_at()` security attributes (`prosecdef = false`, `search_path=pg_catalog, public`).
7. Re-apply least-privilege roles via `psql` (`db/roles/provision_all_roles.sql`) on the direct endpoint and validate negative permission denials for `veriq_api_ro`, `veriq_crawler_rw`, and `veriq_api_admin`.
8. Validate read-only connectivity over verified TLS (`sslmode=verify-full` + `pg_catalog.pg_stat_ssl`), `SELECT 1 AS health;`, and application `/api/health` against the restored staging instance.
9. Destroy or clean up temporary test artifacts (`/tmp/veriq_dump_toc.txt` and disposable restore DB/branch) once evidence is recorded.

### D. Restore Drill Evidence Requirements

Before authorizing any production schema change, retain a **redacted** restore drill evidence record (zero DSNs, passwords, tokens, or row-level PII) containing:
- Backup date/time (UTC), operator identifier, and Neon source Project ID / Branch ID (non-secret identifiers only).
- `pg_dump` / `pg_restore` / `psql` client major/minor versions (must match PostgreSQL 18.x).
- Archive filename, byte size, encryption method used, external storage tier/retention window, and verified **SHA-256 checksum** (plus `sha256sum --check` `OK` result).
- Redacted `pg_restore --list` TOC confirmation listing all 9 canonical tables, core indexes, and `veriq_set_updated_at`.
- Disposable restore target Branch ID / database name (confirming it is **not** Production) and `pg_restore --exit-on-error` exit code `0`.
- Total restore elapsed duration (validates actual RTO).
- `public.schema_migrations` version list and exact per-table row count comparison (source vs restored).
- Extension (`pgcrypto`, `pg_trgm`) and least-privilege role/negative-denial verification summary.
- Confirmation of temporary artifact cleanup and disposable target deletion.

*(Note: Automated backup/restore TOC and disposable restore testing exist in `scripts/verify-pg16.sh` Step 9 for the isolated CI `postgres:18.7-alpine` container; hosted Neon backup/restore drills remain **`PENDING`**.)*

---

## 5. SQLite Backup & Recovery Strategy (Local Development / Preview)

### A. Backup Approach
- Use SQLite's online backup API (`.backup`) rather than naive file copies while WAL writes are active:
  ```bash
  sqlite3 data/veriq_crawler_temp.sqlite3 ".backup 'data/backups/veriq_sqlite_backup_$(date -u +%Y%m%d_%H%M%S).db'"
  ```

### B. Recovery Procedure
1. Stop the application server and any local crawler workers.
2. Replace `data/veriq_crawler_temp.sqlite3` with the verified backup snapshot (remove stale `-wal`/`-shm` sidecars only after the server is stopped and before restarting).
3. Restart the application and verify integrity (`PRAGMA integrity_check;`).

---

## 6. Security & Credential Protection

- **Environment variables only:** Pass `BACKUP_DATABASE_URL`, `RESTORE_TARGET_DATABASE_URL`, and SCRAM verifier variables (`VERIQ_CRAWLER_PG_VERIFIER`, `VERIQ_API_RO_PG_VERIFIER`, `VERIQ_API_ADMIN_PG_VERIFIER`) through secure runtime environment variables or secret managers. Never hardcode connection strings, hostnames, passwords, or tokens in scripts, docs, or version control.
- **No secret logging:** Mask credentials in CI logs, avoid `set -x` during DB operations, and avoid passing plaintext passwords via CLI flags or SQL literals.
- **Encryption & access control:** Encrypt all backup archives at rest (AES-256), restrict access to authorized operators, and enforce TLS (`sslmode=verify-full`) for all Neon network transfers.
- **No unintended production exposure:** Never connect CI workflows or disposable restore tests to the production Neon branch.

---

## 7. Controlled Test Branch Migration Checklist (`001` → `005`)

Use this checklist when explicitly authorized to run migrations on the isolated **Neon Test Branch** (`migration-test` / `VERIQ RM`). Never run against Production without completing every item below on the Test Branch first.

### Pre-Flight (Zero Writes)
1. Confirm in the Neon Console that the selected branch is **`migration-test`** (record Project ID, Branch ID, non-pooler direct compute hostname, database name, PostgreSQL `18.7`, and history retention window).
2. Run `db/audit/neon_test_branch_readonly_audit.sql` Block A (and Block B only if A12 confirms `public.schema_migrations` exists and caller has `SELECT`). Reconcile the `9` expected tables vs any reported extra tables (e.g., `13` tables) and confirm `crawler_workers` vs `crawl_workers` status before writing.
3. Capture a pre-migration Neon branch snapshot AND off-platform `pg_dump -Fc` backup (Section 2B) + TOC verification (Section 4A).
4. Run connection-free static verification:
   ```bash
   env -i PATH="$PATH" HOME="$HOME" node --import tsx scripts/run-migrations.ts --dry-run
   ```

### Execution (Direct Non-Pooler Endpoint, TLS `verify-full`)
Set **all mandatory** safety guard variables explicitly (never save in `.env`, never commit, never set on Render Production). Since Phase 3E, `scripts/run-migrations.ts` fails closed before opening a connection if any variable below is missing, empty, malformed, duplicated, or designates a pooler/Production endpoint or weaker TLS mode:
- `DATABASE_URL` — direct (non-pooler) Test Branch DSN with **explicit `sslmode=verify-full`** (or `PGSSLMODE=verify-full` with no weakening overrides such as `ssl=false`, `uselibpqcompat=true`, or `DATABASE_SSL_REJECT_UNAUTHORIZED=false`) and owner/migration role.
- `VERIQ_MIGRATION_CONFIRM=RUN_MIGRATIONS`
- `VERIQ_MIGRATION_ALLOWED_HOST=<exact-test-branch-direct-hostname>` *(pooler hostnames are rejected)*
- `VERIQ_MIGRATION_BLOCKED_HOSTS=<exact-production-direct-hostname>,<exact-production-pooler-hostname>` *(mandatory; no empty/duplicate/malformed entries)*
- `VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID=<neon-project-id>` *(mandatory; verified server-side)*
- `VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID=<test-branch-id>` *(mandatory; verified server-side)*
- `VERIQ_MIGRATION_LOCK_TIMEOUT_MS=5000` *(mandatory positive safe integer, `1..300000`)*
- `VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS=60000` *(mandatory positive safe integer, `1..3600000`)*

Run:
```bash
npm run db:migrate
```
On failure, `scripts/run-migrations.ts` automatically issues `ROLLBACK;`, destroys the connection if rollback itself fails, and emits a redacted `MigrationExecutionError` naming the version, filename, rollback status (`ok`/`failed`/`not_needed`), and PostgreSQL SQLSTATE (e.g., `55P03` lock timeout). Restore from the pre-migration branch snapshot if partial committed migrations need to be reverted.

### Post-Migration & Role Validation
1. Re-run `db/audit/neon_test_branch_readonly_audit.sql` Block A **and** Block B; confirm `001`–`005` are recorded, all 9 tables, columns, indexes (`indisvalid = true`), constraints (`convalidated = true`, `conenforced = true`), and `veriq_set_updated_at()` (`is_security_definer = false`, fixed `search_path`).
2. Provision least-privilege runtime roles via `psql` on the direct endpoint using `db/roles/provision_all_roles.sql` and SCRAM verifiers (and optionally `db/roles/004_backup_readonly_role.sql` for `veriq_backup_ro`).
3. Note known runtime role boundary: `veriq_api_admin` intentionally lacks `SELECT` on `public.crawl_urls`; verify `/api/admin` frontier observability behavior (`Phase2PostgresStore.getFrontierObservability()`) when running under `veriq_api_admin`.
4. Test logical backup (`pg_dump -Fc`) and isolated restore drill (Section 4B) on a disposable branch/database.
5. Verify Render Test Service `/api/health` (`adminStoreBackend: "postgres"`) and bilingual Bengali/English UI smoke checks.
6. For migrations `006`–`008` and dedicated anonymous history runtime role provisioning (`veriq_api_history` via `db/roles/005_history_role_grants.sql`), follow [HISTORY_ROLE_PROVISIONING.md](./HISTORY_ROLE_PROVISIONING.md).

---

## 8. Render Read-Only Environment Verification Checklist (Zero Secret Exposure)

Perform manually inside the Render Dashboard — **never** print or screenshot full `DATABASE_URL` values, passwords, or API keys:

1. **Service & Branch Mapping:** Confirm which Render service maps to `main` (Production) vs `Migration_test` (Test), and record latest deployed commit SHA + `Live` status.
2. **Database Target Mapping (masked only):** Confirm `DATABASE_URL` hostname/project corresponds to the intended Neon branch (Production vs Test), confirm `sslmode=verify-full` / `PGSSLMODE=verify-full`, and confirm which role name (`veriq_api_admin`, `veriq_api_ro`, or owner — **do not log password**) is used.
3. **Migration Guard Safety:** Confirm **no** `VERIQ_MIGRATION_CONFIRM`, `VERIQ_MIGRATION_ALLOWED_HOST`, or `VERIQ_MIGRATION_EXPECTED_NEON_*` variables are persisted in Render Production.
4. **Runtime Backend Flags:** Confirm `NODE_ENV=production`, `VERIQ_STORAGE_BACKEND=postgres`, and `preDeployCommand` status (`render.yaml` declares `plan: free` with zero `preDeployCommand`).
5. **Safe Health Check:** Issue a read-only `GET /api/health` request against the target Render service and confirm HTTP `200`, storage backend mode, and zero credential leakage.

