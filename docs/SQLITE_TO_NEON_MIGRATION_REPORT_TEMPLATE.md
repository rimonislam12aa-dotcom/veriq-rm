# VERIQ — SQLite to Neon PostgreSQL Migration Report Template

> **Rule:** Never include passwords, `DATABASE_URL`, SCRAM verifiers, API keys, JWTs, or secret tokens in this report.

## 1. Execution Metadata

- **Migration Timestamp (UTC):** `<PENDING>`
- **Operator / Approver:** `<PENDING>`
- **Git Branch / Commit SHA:** `<PENDING>`
- **Target Environment Label:** `<test | staging | migration_test>` *(NEVER `production` without separate formal sign-off)*
- **Target Hostname (non-secret):** `<REDACTED_OR_TEST_HOST>`
- **Target Database Name:** `<PENDING>`
- **Neon Project ID / Branch ID Match:** `<PASS | FAIL | BLOCKED>`
- **Pre-Migration Backup / Snapshot Reference:** `<PENDING>`
- **Source SQLite File Path & SHA-256:** `<PENDING>`
- **Source SQLite Unmodified Confirmed:** `<PASS | FAIL | PENDING>`
- **Schema Compatibility Status (`001`–`005`):** `<PASS | FAIL | BLOCKED>`

## 2. Per-Table Transfer Summary

| Table | Source Row Count | Target Row Count (Before) | Inserted Rows | Skipped Rows (Identical) | Conflicts | Failed Rows | Target Row Count (After) | Status |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `crawl_domains` | `0` | `0` | `0` | `0` | `0` | `0` | `0` | `PENDING` |
| `crawl_urls` | `0` | `0` | `0` | `0` | `0` | `0` | `0` | `PENDING` |
| `documents` | `0` | `0` | `0` | `0` | `0` | `0` | `0` | `PENDING` |
| `crawl_runs` | `0` | `0` | `0` | `0` | `0` | `0` | `0` | `PENDING` |
| `crawl_jobs` | `0` | `0` | `0` | `0` | `0` | `0` | `0` | `PENDING` |
| `revoked_tokens` | `0` | `0` | `0` | `0` | `0` | `0` | `0` | `PENDING` |
| `audit_logs` | `0` | `0` | `0` | `0` | `0` | `0` | `0` | `PENDING` |
| `crawler_workers` | `0` | `0` | `0` | `0` | `0` | `0` | `0` | `PENDING` |
| `schema_migrations` *(PG-only)* | `N/A` | `0` | `0` | `0` | `0` | `0` | `0` | `PENDING` |

## 3. Parity Verification Results (`scripts/verify_sqlite_postgres_parity.py`)

| Check | Status (`PASS`/`FAIL`/`PENDING`/`BLOCKED`) | Notes |
| --- | --- | --- |
| `sqlite_table_inventory` | `PENDING` | |
| `sqlite_column_inventory` | `PENDING` | |
| `sqlite_duplicate_keys` | `PENDING` | |
| `sqlite_relationship_integrity` | `PENDING` | |
| `postgres_table_inventory` | `PENDING` | |
| `postgres_column_inventory` | `PENDING` | |
| `postgres_primary_keys` | `PENDING` | |
| `postgres_foreign_keys` | `PENDING` | |
| `postgres_unique_constraints` | `PENDING` | |
| `postgres_indexes` | `PENDING` | |
| `row_count_parity` | `PENDING` | |
| `null_count_parity` | `PENDING` | |
| `duplicate_key_parity` | `PENDING` | |
| `postgres_relationship_integrity` | `PENDING` | |
| `content_hash_parity` | `PENDING` | |

## 4. Browser `localStorage` History (Separate Source)

- Key `veriq_local_history_v1` handled separately from crawler SQLite transfer: `CONFIRMED`
- Notes: `<none>`

## 5. Conflicts, Errors & Recovery Notes

- **Conflicts detected:** `<none / list PKs & reasons>`
- **Checkpoint file retained:** `<path>`
- **Recovery actions taken:** `<none / describe PITR or branch restore>`

## 6. Final Readiness Status

- **Data Transfer Occurred:** `<NO | YES (NON-PROD ONLY)>`
- **Overall Verification Status:** `<PASS | FAIL | PENDING | BLOCKED>`
- **Ready for Production Cutover:** `<NO | YES (requires separate approval)>`
