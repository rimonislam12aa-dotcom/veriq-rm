# VERIQ — Phase 2.3C Original Approved Index SQL Recovery

**Strict Honesty Rule**: A count of `14` indexes is not equivalent to index SQL definitions. Neither the repository (`001`–`005`, `veriq-release-5b21a4b.zip`, `manifest.txt`) nor the post-compaction context preserves the original `CREATE [UNIQUE] INDEX` statements. No index definition is invented here.

---

## 1. Recovery Summary

| Item | Classification | Source | Notes |
|---|---|---|---|
| Expected Phase 2.3C index count (`14`) | `RECOVERED` | Compaction summary (`14 indexes` verified in exhaustive duplicate check) | Count recovered; exact SQL unavailable. |
| Transactional rule (no `CREATE INDEX CONCURRENTLY`) | `RECOVERED` / `VERIFIED` (`001`–`005`) | User Request #3 / compaction summary + `001`–`005` | All `006` indexes must execute inside `BEGIN; ... COMMIT;`. |
| Partial unique indexes & active-job uniqueness requirement | `RECOVERED` | Historical prompt & compaction summary | Exact names, tables, column lists, and `WHERE` predicates are **`MISSING`**. |
| Individual `CREATE INDEX` SQL statements (`1`–`14`) | **`MISSING`** | Unavailable post-compaction; zero `006` files on disk or in Git | Cannot reconstruct safely without authoritative DDL source. |

---

## 2. Original Index SQL Recovery Table (`14` Indexes)

| # | Index Name | Target Table | Column Order / Expression | Ordering / NULLS | Access Method | `UNIQUE` | Partial `WHERE` Predicate | `INCLUDE` | Original `CREATE INDEX` SQL | Approval Status | Classification |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
| 2 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
| 3 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
| 4 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
| 5 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
| 6 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
| 7 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
| 8 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
| 9 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
| 10 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
| 11 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
| 12 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
| 13 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
| 14 | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | `MISSING` | Unrecoverable post-compaction | **`MISSING`** |
