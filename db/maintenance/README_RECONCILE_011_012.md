# VERIQ — Controlled Maintenance Runbook: Reconcile Migrations 011 & 012 Tenant Constraints

**Script:** `db/maintenance/reconcile_011_012_tenant_constraints.sql`  
**Status:** Ready for **separately authorized** execution on Neon `migration-test` only. **Not executed yet.**

---

## 1. Scope & Safety Guarantees

This standalone maintenance script reconciles confirmed schema drift where Migrations `011` and `012` are already recorded in `public.schema_migrations` without:

- `public.api_credentials` ordered `UNIQUE (organization_id, id)` (causes Migration `013` `SQLSTATE 42830`)
- Validated Migration `012` composite tenant foreign keys:
  - `public.api_idempotency_keys`: `fk_api_idempotency_keys_org_credential` on `(owner_organization_id, credential_id)` → `public.api_credentials(organization_id, id)` `ON DELETE SET NULL (credential_id)`
  - `public.background_jobs`: `fk_background_jobs_org_credential` on `(owner_organization_id, credential_id)` → `public.api_credentials(organization_id, id)` `ON DELETE SET NULL (credential_id)`
  - `public.tenant_evidence_records`: `fk_tenant_evidence_records_org_credential` on `(organization_id, credential_id)` → `public.api_credentials(organization_id, id)` `ON DELETE SET NULL (credential_id)`

It also **verifies (fail-closed, read-only)** that `public.api_consumers` has a valid non-partial `UNIQUE` or `PRIMARY KEY` on ordered `(organization_id, id)`, which is required by Migration `013` (`fk_api_usage_events_org_consumer`).

### Explicitly Guaranteed NOT To Do
- Never executes automatically at application startup (`server.ts`), during builds, or in CI.
- Never reads `.env` files, prints credentials, or falls back to `DATABASE_URL`, gateway, or control-plane DSNs.
- Never executes migrations `001`–`015` or modifies `public.schema_migrations`.
- Never touches Migration `014` (remains reserved/deferred by `docs/MIGRATION_014_IDEMPOTENCY_ENVIRONMENT_SPEC.md`).
- Never modifies database roles or grants (`db/roles/*`).
- Never drops, alters, or deletes legacy single-column FKs (`*_credential_id_fkey`) or any table rows.
- Refuses to run if `current_database()` matches a production name pattern, mismatches `expected_db`, mismatches `expected_neon_branch_id`, or runs in a read-only transaction.

---

## 2. Two-Phase Transaction, Locking & Recovery Model

| Phase | Transaction | Timeouts | Locking & Effect |
| --- | --- | --- | --- |
| **Phase 1** | `BEGIN; ... COMMIT;` #1 | `lock_timeout = '5s'`, `statement_timeout = '60s'` | Acquires `pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0))`. Runs fail-closed target, ledger, column-type, PK, `api_consumers` UNIQUE, `api_credentials` NULL/duplicate `(organization_id, id)`, and `012` orphan/cross-org data preflight checks. Reconciles `uq_api_credentials_org_id` (reusing an eligible valid non-partial btree unique index via `USING INDEX` when present). Adds missing `012` composite FKs with `NOT VALID` (short `SHARE ROW EXCLUSIVE` lock; immediately enforces constraints on new/updated writes without scanning existing rows). |
| **Phase 2** | `BEGIN; ... COMMIT;` #2 | `lock_timeout = '5s'`, `statement_timeout = '120s'` | Acquires the same advisory lock. Runs `ALTER TABLE ... VALIDATE CONSTRAINT` on each unvalidated `012` composite FK (`SHARE UPDATE EXCLUSIVE` lock; does **not** block concurrent reads or writes). Executes fail-closed postflight assertions confirming `convalidated = true` and valid backing indexes. |

> **Important:** `NOT VALID` does **not** permanently bypass validation of existing rows. Existing rows are fully validated in Phase 2, and the postflight block fails closed unless `convalidated = true` for all three composite foreign keys.

### Failure & Recovery Behavior
- **Failure in Phase 1:** Transaction #1 rolls back atomically. Zero constraints are added, zero rows are touched, and `schema_migrations` is unchanged.
- **Failure in Phase 2:** Transaction #1 remains committed (new/updated writes remain protected by the `NOT VALID` foreign keys), while Transaction #2 rolls back atomically. Because Phase 1 and Phase 2 are both idempotent, re-running the script after resolving the root cause (e.g., transient lock timeout) safely skips Phase 1 DDL and completes Phase 2 validation.
- **NULL / Duplicate / Orphan / Cross-Org Preflight Failure:** Phase 1 aborts immediately with exact counts (`NULL organization_id/id`, duplicate `(organization_id, id)` pairs, `orphan_credentials`, `null_org_with_credential`, `cross_org_mismatches`) without modifying or deleting any row. Operator must review and reconcile affected rows explicitly before re-running.

---

## 3. Prerequisites Before Execution (Neon `migration-test` Only)

1. Confirm explicit operator authorization for the **Neon `migration-test` branch**.
2. Create a **Neon branch snapshot / PITR restore point** before running.
3. Run a **read-only diagnostic** (`BEGIN TRANSACTION READ ONLY; ... ROLLBACK;`) confirming:
   - Exact `public.schema_migrations` rows (`011` and `012` recorded; confirm whether `013` and `015` are absent).
   - `public.api_credentials` columns (`id`, `organization_id` UUID NOT NULL) and PK `(id)`.
   - `public.api_consumers` ordered `UNIQUE`/`PK` `(organization_id, id)`.
   - Full untruncated `pg_constraint` output for `api_idempotency_keys`, `background_jobs`, and `tenant_evidence_records`.
   - Zero orphaned or cross-organization `credential_id` rows.
4. Confirm direct (non-pooler) TLS endpoint (`sslmode=verify-full`), owner role credentials, and exact **Neon branch ID** (never rely on database name `neondb` alone, because Production and Test branches may share that name).

---

## 4. Operator-Controlled Execution (`psql` CLI Only)

Do **not** paste into a web editor; run via `psql` CLI over direct TLS:

```bash
psql "$APPROVED_DIRECT_OWNER_DSN" \
  -v ON_ERROR_STOP=1 \
  -v expected_db="neondb" \
  -v expected_neon_branch_id="<NEON_MIGRATION_TEST_BRANCH_ID>" \
  -v confirm_reconcile="RECONCILE_011_012_TENANT_CONSTRAINTS" \
  -f db/maintenance/reconcile_011_012_tenant_constraints.sql
```

- For an **ephemeral local PostgreSQL 15+ test container** (non-Neon), explicitly pass `-v expected_neon_branch_id=""`.
- Never commit DSNs or store secrets in `.env` files inside the repository.

---

## 5. Post-Execution Read-Only Verification

```sql
BEGIN TRANSACTION READ ONLY;

-- 1. Confirm api_credentials & api_consumers composite UNIQUE/PK constraints are valid
SELECT rel.relname, con.conname, con.contype, con.convalidated,
       array_agg(att.attname ORDER BY u.ord) AS key_columns,
       pg_catalog.pg_get_constraintdef(con.oid) AS definition
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord) ON true
JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
WHERE nsp.nspname = 'public'
  AND rel.relname IN ('api_credentials', 'api_consumers')
  AND con.contype IN ('p', 'u')
GROUP BY con.oid, rel.relname, con.conname, con.contype, con.convalidated
ORDER BY rel.relname, con.contype, con.conname;

-- 2. Confirm all three Migration 012 composite FKs exist with convalidated = true
SELECT rel.relname, con.conname, con.convalidated, con.confdeltype,
       pg_catalog.pg_get_constraintdef(con.oid) AS definition
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
WHERE nsp.nspname = 'public'
  AND rel.relname IN ('api_idempotency_keys', 'background_jobs', 'tenant_evidence_records')
  AND con.contype = 'f'
ORDER BY rel.relname, con.conname;

-- 3. Confirm public.schema_migrations was NOT altered
SELECT version, filename FROM public.schema_migrations ORDER BY version ASC;

ROLLBACK;
```

After verification succeeds:
1. Run `scripts/run-migrations.ts` (under separate approval) so `001`–`012` skip cleanly, `013` applies and records `'013'`, and `015` applies and records `'015'` (`014` remains reserved).
2. Apply standalone role grants `006`, `007`, and `008` in order under separate approval.
3. Run live PostgreSQL integration verification.

---

## 6. Rollback Guidance (Only If Explicitly Authorized)

If an unforeseen application issue requires reverting *only* the constraints added by this script:
1. Restore from the pre-run Neon branch snapshot / PITR restore point (**preferred**), OR
2. In an authorized maintenance window, confirm Migration `013` is **not** referencing `uq_api_credentials_org_id` before dropping any constraint (PostgreSQL will refuse dropping `uq_api_credentials_org_id` while composite FKs depend on it).
3. Never use `DROP ... CASCADE` blindly; never modify `public.schema_migrations` as part of constraint rollback.
