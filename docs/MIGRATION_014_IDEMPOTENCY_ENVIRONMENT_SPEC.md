# VERIQ — Migration 014 Engineering Specification: Environment-Scoped API Idempotency Ledger

**Status:** Approved Design Specification (Documentation Only — Migration SQL Intentionally Deferred)  
**Target Schema Ledger Version:** `014` (`014_api_idempotency_environment_isolation.sql` when authorized)  
**Target Relations:** `public.api_idempotency_keys` (primary), `public.api_credentials` (read join during backfill), `public.schema_migrations`  
**Database Engine:** PostgreSQL 16+ / Neon PostgreSQL 18.7  
**Critical Notice:** This document is a specification only. No `.sql` migration file is created or executed in Batch 4C.3.5, and existing migrations `001`–`013` and role grants `001`–`007` remain strictly unmodified.

---

## 1. Purpose & Motivation

Under Migration `012` (`012_tenant_scoped_evidence_idempotency_jobs.sql`), `public.api_idempotency_keys` added `owner_organization_id` and `credential_id` without a dedicated `environment` column, relying on unique index `idx_api_idempotency_keys_org_scope_unique` over `(owner_organization_id, http_method, endpoint, idempotency_key) WHERE owner_organization_id IS NOT NULL`.

During Batch 4C.3 / 4C.3.1, runtime environment isolation (`live` vs `test`) was enforced without altering schema `012` by prefixing organization-scoped `endpoint` values with `env:live:` or `env:test:` (truncating endpoints exceeding `191` characters to `<prefix><slice>#<sha256_16>` to satisfy `CHECK (length(btrim(endpoint)) BETWEEN 1 AND 200)`), and validating legacy unprefixed rows fail-closed via matching `credential_id`.

Migration `014` promotes `environment` to a first-class normalized column on `public.api_idempotency_keys`, establishes a native unique constraint/index scoped by `(owner_organization_id, environment, http_method, endpoint, idempotency_key)`, safely backfills deterministic legacy and prefixed rows, archives and deduplicates collisions deterministically, and prevents silent cross-environment leakage.

---

## 2. Transaction & Locking Rules

Migration `014` **MUST** obey the project-wide transactional DDL & locking discipline verified across `001`–`013`:

1. **Single Atomic Transaction (`BEGIN; ... COMMIT;`)**
   - All preflight checks, backfill updates, archival writes, duplicate deletions, DDL alterations, index builds, constraints, grants, and `public.schema_migrations` registration execute inside a single `BEGIN; ... COMMIT;` transaction block.
2. **NO `CREATE INDEX CONCURRENTLY`**
   - PostgreSQL forbids `CREATE INDEX CONCURRENTLY` inside a transaction block (`SQLSTATE 25001`).
   - Migration `014` **MUST NOT** use `CONCURRENTLY` for index creation or replacement inside the transactional migration script.
   - Standard transactional `CREATE UNIQUE INDEX ...` runs inside `BEGIN ... COMMIT` within a coordinated maintenance/deploy window alongside explicit lock/statement timeouts.
3. **Transaction-Scoped Advisory Lock & Guardrail Timeouts**
   - Acquire the repository-wide schema migration advisory lock immediately after `BEGIN;` and strictly before reading `public.schema_migrations`:
     ```sql
     SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));
     ```
   - Apply bounded session-local timeouts inside the transaction so migration DDL cannot stall live workloads indefinitely:
     ```sql
     SET LOCAL lock_timeout = '5s';
     SET LOCAL statement_timeout = '60s';
     ```
4. **Non-Runtime Execution Owner Only**
   - Must run exclusively through the privileged non-runtime migration owner over a direct (non-pooler) database connection — **never** via `veriq_api_gateway`, `veriq_api_history`, `veriq_api_ro`, `veriq_crawler_rw`, `veriq_api_admin`, or `veriq_backup_ro`.
5. **Prerequisites & Idempotency Guard**
   - Verify versions `'001'` through `'013'` exist in `public.schema_migrations` and relations `public.api_idempotency_keys` and `public.api_credentials` exist before mutating schema or rows.
   - Skip cleanly with `RAISE NOTICE` if version `'014'` is already present in `public.schema_migrations`.

---

## 3. Target Schema Design (`public.api_idempotency_keys`)

1. **Environment Column & Ownership Alignment Constraint**
   - Add column:
     ```sql
     ALTER TABLE public.api_idempotency_keys
       ADD COLUMN IF NOT EXISTS environment TEXT;
     ```
   - After deterministic backfill/cleanup (Sections 4–6), enforce strict check constraints:
     - `chk_api_idempotency_keys_environment_values`:
       `environment IS NULL OR environment IN ('live', 'test')`
     - `chk_api_idempotency_keys_owner_env_xor` (superseding or tightening `chk_api_idempotency_keys_owner_xor`):
       - Session-owned rows (`owner_session_id IS NOT NULL`): `owner_organization_id IS NULL AND credential_id IS NULL AND environment IS NULL`
       - Organization-owned rows (`owner_organization_id IS NOT NULL`): `owner_session_id IS NULL AND environment IN ('live', 'test')`
2. **Environment-Isolated Organization Unique Index**
   - Create canonical organization unique index inside the transaction (NO `CONCURRENTLY`):
     ```sql
     CREATE UNIQUE INDEX IF NOT EXISTS idx_api_idempotency_keys_org_env_scope_unique
       ON public.api_idempotency_keys (owner_organization_id, environment, http_method, endpoint, idempotency_key)
       WHERE owner_organization_id IS NOT NULL;
     ```
   - Drop legacy index `idx_api_idempotency_keys_org_scope_unique` **only after** `idx_api_idempotency_keys_org_env_scope_unique` is created and validated.
   - Retain `idx_api_idempotency_keys_scope_unique` on `(owner_session_id, http_method, endpoint, idempotency_key)` unchanged so browser session idempotency remains backward-compatible.
3. **Archival Lineage Table (Duplicate & Retention Audit)**
   - Create an internal maintenance/audit archive table (e.g., `public.api_idempotency_keys_migration_014_archive`) with `REVOKE ALL FROM PUBLIC` and zero runtime role grants to store deleted duplicates, expired ambiguous purges, and pre-normalization `endpoint` snapshots (crucial for `#<sha256_16>` diagnostics; see Section 7).

---

## 4. Strict Environment Derivation & Backfill Rules

For every row where `owner_organization_id IS NOT NULL`, `environment` **MUST** be derived strictly from verifiable provenance in priority order:

1. **Source 1 — Explicit `env:` Endpoint Prefix (Batch 4C.3+ Records)**
   - `endpoint LIKE 'env:live:%'` -> `environment = 'live'`
   - `endpoint LIKE 'env:test:%'` -> `environment = 'test'`
   - If `credential_id IS NOT NULL`, cross-check against `public.api_credentials(organization_id, id)`. Any mismatch between prefix and credential environment **MUST abort the migration (`RAISE EXCEPTION`)**.
2. **Source 2 — Immutable Credential Foreign Key (`public.api_credentials`)**
   - When `endpoint` has no `env:` prefix **and** `credential_id IS NOT NULL`:
   - Derive `environment` from `public.api_credentials.environment` joined strictly on `(id = k.credential_id AND organization_id = k.owner_organization_id)`.
3. **Zero Default-to-`'live'` Rule (FAIL-CLOSED)**
   - When an organization-owned row has **no** `env:` endpoint prefix **and** `credential_id IS NULL` (for example, after an API credential was deleted via `ON DELETE SET NULL`), provenance is **ambiguous**.
   - Migration `014` **MUST NEVER** infer, assume, or default `environment = 'live'` for ambiguous rows.

---

## 5. Handling Ambiguous Organization Rows (`credential_id IS NULL` and Unprefixed)

Ambiguous organization rows (`owner_organization_id IS NOT NULL AND endpoint !~ '^env:(live|test):' AND credential_id IS NULL`) are partitioned strictly by expiration timestamp (`expires_at`) at transaction timestamp `NOW()`:

| Condition | Classification | Mandatory Migration Action | Rationale |
|---|---|---|---|
| `expires_at <= NOW()` | **Expired Ambiguous Row** | Archive full row (including metadata and reason `'expired_ambiguous_env_014'`) into `api_idempotency_keys_migration_014_archive`, then **DELETE** from `public.api_idempotency_keys` (retention purge). | Expired entries are ineligible for replay or conflict checks; purging prevents blocking schema hardening while keeping an operator audit copy. |
| `expires_at > NOW()` | **Unexpired Ambiguous Row** | **FAIL-CLOSED ABORT (`RAISE EXCEPTION`)** listing count of unexpired ambiguous rows (never emitting secret/payload content). Quarantine/resolve manually before re-running Migration `014`. | An unexpired row could belong to `test` or `live`. Assigning either environment risks cross-environment replay or false conflict. Operator must either resolve provenance out-of-band, quarantine to archive explicitly, or allow TTL expiry. |

---

## 6. Prefix Normalization & Deterministic Duplicate Resolution

Once every remaining organization row has a verified `environment` (`'live'` or `'test'`):

1. **Prefix Stripping & Canonical Endpoint Normalization**
   - Rows written in Batch 4C.3+ carry `env:live:<endpoint>` or `env:test:<endpoint>`.
   - Stripping the `env:(live|test):` prefix restores `<endpoint>` alongside the native `environment` column.
   - **Collision Possibility:** A legacy unprefixed row `(org, 'live', POST, '/api/v1/evidence/verify', key)` (backfilled via `credential_id`) and a Batch 4C.3 row `(org, 'live', POST, 'env:live:/api/v1/evidence/verify', key)` map to the **exact same canonical tuple** `(owner_organization_id, environment, http_method, canonical_endpoint, idempotency_key)` after stripping the prefix!
   - Normalization **MUST NOT** perform a naive `UPDATE` before deduplicating, or `idx_api_idempotency_keys_org_env_scope_unique` / subsequent updates will fail with unique violation `23505`.
2. **Deterministic Survivor Ranking**
   - Group rows sharing `(owner_organization_id, derived_environment, http_method, canonical_endpoint, idempotency_key)` using `ROW_NUMBER() OVER (PARTITION BY ... ORDER BY ...)`:
     1. **Lifecycle Status Precedence:**
        - Priority `1`: `status = 'completed'`
        - Priority `2`: `status = 'in_progress'`
        - Priority `3`: `status = 'failed' AND retryable = FALSE`
        - Priority `4`: `status = 'failed' AND retryable = TRUE`
     2. **Completion Timestamp:** `completed_at DESC NULLS LAST`
     3. **Latest Mutation Timestamp:** `updated_at DESC`
     4. **Creation Timestamp:** `created_at DESC`
     5. **Deterministic Tie-Breaker:** `id DESC` (UUIDv7 timestamp-ordered primary key)
   - Archive all non-survivor rows (`rn > 1`) into `api_idempotency_keys_migration_014_archive` (`reason = 'duplicate_canonical_scope_014'`), then `DELETE` rows with `rn > 1`, **before** stripping `env:(live|test):` on the winning `rn = 1` row.

---

## 7. Irreversible `> 191`-Character `#<sha256_16>` Truncation Handling

In Batch 4C.3 (`scopeIdempotencyEndpointForStorage`), when `ownerOrganizationId` and `environment` are present and the unprefixed canonical endpoint length `L` exceeds `191` characters (`200 - length('env:live:')`):

- Storage writes: `env:<env>:<clean.slice(0, 174)>#<sha256(clean).slice(0, 16)>` (total length `200`, matching the table `CHECK (length(btrim(endpoint)) BETWEEN 1 AND 200)`).
- **Irreversibility Property:** Computing `#<sha256_16>` discards characters `[174..L-1]` of the original endpoint path. Stripping `env:<env>:` leaves `<clean.slice(0, 174)>#<sha256_16>`, which **cannot mathematically reconstruct** the original `192..200`-character endpoint!
- **Migration 014 Specification Rule:**
  1. Preflight **MUST** detect any rows matching `^env:(?:live|test):.*#[0-9a-f]{16}$` whose stripped suffix has length `191` (`174 + 1 + 16`).
  2. Archive the raw pre-migration `endpoint` value in `api_idempotency_keys_migration_014_archive` before stripping `env:<env>:`.
  3. Keep the stripped `<slice>#<sha256_16>` representation intact without inventing characters, AND update application runtime canonicalization post-`014` consistently (or keep `<slice>#<sha256_16>` fallback match) until all pre-`014` compacted records expire past their 24h TTL.
  4. Treat the presence of live `#<sha256_16>` compacted rows as an **explicit rollback & endpoint-recovery blocker** in Section 9.

---

## 8. Least-Privilege Role & Grant Preservation

- `veriq_api_history`: retains `SELECT, INSERT, UPDATE, DELETE` on `public.api_idempotency_keys`; continues to have **ZERO** privileges on `public.api_credentials`, `public.api_consumers`, `public.organizations`, and `public.api_idempotency_keys_migration_014_archive`.
- `veriq_api_gateway`: retains `SELECT, INSERT, UPDATE, DELETE` on `public.api_idempotency_keys`; acquires zero privileges on `public.api_idempotency_keys_migration_014_archive`.
- `PUBLIC`, `veriq_api_ro`, `veriq_crawler_rw`, `veriq_api_admin`, `veriq_backup_ro`: retain zero DML/DDL on `public.api_idempotency_keys` and `public.api_idempotency_keys_migration_014_archive` (`REVOKE ALL`).

---

## 9. Preflight Checklist & Rollback Blockers

### Mandatory Read-Only Preflight Checks (Before Running Migration 014)

1. **Snapshot / Backup Gate:** Create an immutable Neon branch snapshot / PITR restore point and verify logical `pg_dump -Fc` backup before running Migration `014`.
2. **Count Unexpired Ambiguous Rows (Must Be `0`):**
   - Inspect count of `owner_organization_id IS NOT NULL AND endpoint !~ '^env:(live|test):' AND credential_id IS NULL AND expires_at > NOW()`. If non-zero, **STOP** — quarantine or wait for TTL expiry.
3. **Count Expired Ambiguous Rows Eligible for Retention Purge:**
   - Verify expected purge count where `expires_at <= NOW()` and confirm archival requirement.
4. **Inspect Duplicate Collisions Across Legacy + `env:` Prefixed Rows:**
   - Measure expected `rn > 1` archival/deletion count per `(owner_organization_id, derived_env, http_method, canonical_endpoint, idempotency_key)`.
5. **Inspect `#<sha256_16>` Irreversibly Truncated Endpoints:**
   - Measure active rows matching `^env:(?:live|test):.{174}#[0-9a-f]{16}$` whose original >191-char endpoint cannot be reconstructed.

### Explicit Rollback & Downgrade Blockers

Once Migration `014` commits:

1. **Blocker 1 — Runtime `014` Writers:** Do **not** drop `environment` while application instances expect schema `014` (`environment` column / unique index). Application downgrade must precede schema rollback.
2. **Blocker 2 — Purged Expired Ambiguous Rows:** Retention-deleted ambiguous rows are no longer in `public.api_idempotency_keys`; restoring them requires reading `api_idempotency_keys_migration_014_archive` or Neon PITR.
3. **Blocker 3 — Archived Deduplicated Collisions:** Duplicate non-survivor rows (`rn > 1`) deleted during dedup cannot be restored without the archival table or Neon PITR, and re-enabling `idx_api_idempotency_keys_org_scope_unique` without prefix isolation would collide if both `live` and `test` shared the same `(org, method, endpoint, key)`.
4. **Blocker 4 — `#<sha256_16>` Irreversible Endpoint Compaction:** Original `192..200`-character endpoint strings compacted via `#<sha256_16>` before Migration `014` cannot be expanded back from hashes alone; rollback must preserve `env:<env>:` / compacted tokens or restore from pre-`014` Neon snapshot/PITR.
5. **Blocker 5 — Non-`CASCADE` Reverse Order:** Any authorized rollback script for empty/safe rollback scenarios must run inside `BEGIN; SELECT pg_advisory_xact_lock(...); ... COMMIT;`, restore `env:` prefixes only from archived original values if downgrading to Batch `4C.3.x`, recreate `idx_api_idempotency_keys_org_scope_unique`, drop `idx_api_idempotency_keys_org_env_scope_unique`, drop constraints & `environment` column cleanly without `CASCADE`, and `DELETE FROM public.schema_migrations WHERE version = '014'`.
