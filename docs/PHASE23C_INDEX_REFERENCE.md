# VERIQ — Phase 2.3C Index Reference & Recovery Status

**Evidence Classification Standard**: `VERIFIED` | `RECOVERED` | `INFERRED` | `MISSING` | `BLOCKED`

---

## 1. Recovery Summary

| Metric | Value / Status | Evidence Source |
|---|---|---|
| Approved Phase 2.3C index count | `14` indexes (`RECOVERED`) | Prior design compaction summary (`14 indexes` across the 5 Phase 2.3C tables, verified in exhaustive duplicate-migration check) |
| Existing `001`–`005` baseline indexes on `documents`, `crawl_urls`, `crawl_jobs`, `crawler_workers` | `17` indexes on `001`–`005` tables (`VERIFIED`) | `db/migrations/001`–`005` on disk |
| Individual `006` index definitions recovered | `0 / 14` (`MISSING`) | Exact index names, column lists, predicates, uniqueness flags, and access methods were lost during compaction and do not exist in any workspace file. |

---

## 2. Individually Tracked Index Slots (`14` Indexes)

Per strict verification policy, **no index definitions are invented**. All 14 expected Phase 2.3C index slots are formally tracked as `MISSING` pending restoration of the authoritative specification:

| Index # | Target Table | Index Name | Columns / Expression | Ordering & NULLS | Method | `UNIQUE` | Partial Predicate (`WHERE`) | `INCLUDE` | Overlap / Related Queries | Status |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |
| 2 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |
| 3 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |
| 4 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |
| 5 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |
| 6 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |
| 7 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |
| 8 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |
| 9 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |
| 10 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |
| 11 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |
| 12 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |
| 13 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |
| 14 | `MISSING` *(one of 5 Phase 2.3C tables)* | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | **`MISSING`** |

---

## 3. Known Design Constraints Affecting Index Implementation (`RECOVERED` / `VERIFIED`)

1. **Transactional safety (`RECOVERED` / `VERIFIED` in `001`–`005`)**:
   - Migration `006` executes inside `BEGIN; ... COMMIT;`. Therefore, all 14 indexes **must** use standard `CREATE [UNIQUE] INDEX` (never `CREATE INDEX CONCURRENTLY`).
2. **Active-job & partial unique index guarantees (`RECOVERED` + `VERIFIED` convention in `003`)**:
   - Design requires partial unique indexes and active-job uniqueness protections (analogous to `idx_crawl_jobs_single_active` / `idx_crawl_jobs_unique_active_urls_hash` in `003`, `VERIFIED`).
3. **Self-FK support index (`INFERRED` — not confirmed)**:
   - Because `metadata_conflicts` carries `DEFERRABLE INITIALLY DEFERRED` composite self-FK `fk_mc_superseded_by` on `(superseded_by_conflict_id, document_id, field_name)` (`RECOVERED`), PostgreSQL requires an existing `UNIQUE` / `PRIMARY KEY` index on the referenced column tuple and benefits from a covering index on the referencing tuple (`INFERRED`).
4. **Live Neon index parity (`BLOCKED`)**:
   - Live `pg_index` (`indisvalid`, `indisready`, duplicates) on Neon `migration-test` is `BLOCKED` until read-only catalog inspection is run.
