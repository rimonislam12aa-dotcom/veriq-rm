# VERIQ — Phase 2.3C Neon Index Catalog Audit

**Audit Mode**: Strictly READ-ONLY
**Classification Standard**: `VERIFIED` | `MISSING` | `INFERRED` | `CONFLICTED` | `BLOCKED`

---

## 1. Live Index Catalog Status (`BLOCKED`)

- **Neon `migration-test` index catalog (`pg_index` / `pg_get_indexdef()`)**: **`BLOCKED`** — No `psql` client or Neon connection credentials are available in this runtime environment.
- **Historical Phase 2.3C reference (`14` indexes)**: Diagnostic reference count only (`RECOVERED` count; all `14` exact definitions **`MISSING`**). Similar live index names must **never** be mistaken for approved Phase 2.3C indexes without exact definition comparison.

---

## 2. Repository Baseline Non-PK Indexes (`001`–`005` — `VERIFIED` on Disk)

Migrations `001`–`005` define `17` explicit `CREATE [UNIQUE] INDEX` statements (plus `PK` and `UNIQUE` constraint-backed indexes):
- `crawl_urls`: `idx_crawl_urls_status_next`, `idx_crawl_urls_domain_status`, `idx_crawl_urls_frontier_eligible`, `idx_crawl_urls_processing_lease`, `idx_crawl_urls_job_id`
- `documents`: `idx_documents_search_en` (`GIN`), `idx_documents_search_simple` (`GIN`), `idx_documents_title_norm_trgm` (`GIN`), `idx_documents_domain_id`, `idx_documents_language`, `idx_documents_publication_date`, `idx_documents_simhash64`, `idx_documents_doi`, `idx_documents_indexable`
- `crawl_runs`: `idx_crawl_runs_started_at`
- `crawl_jobs`: `idx_crawl_jobs_status_created`, `idx_crawl_jobs_urls_hash`, `idx_crawl_jobs_single_active`, `idx_crawl_jobs_unique_active_urls_hash` *(note: `idx_crawl_jobs_*` + `crawl_runs` + `revoked_tokens` + `audit_logs` + `crawler_workers` = `22` explicit `CREATE INDEX` statements total across `001`–`004`!)*
- `revoked_tokens`: `idx_revoked_tokens_expires`
- `audit_logs`: `idx_audit_logs_created_at`
- `crawler_workers`: `idx_crawler_workers_heartbeat`

Whether all of these—plus any indexes on the reported 4 extra tables—exist cleanly with `indisvalid = true` on `migration-test` is **`BLOCKED`**.

---

## 3. Read-Only Index Catalog Audit SQL (Section 6)

```sql
BEGIN READ ONLY;

SELECT
  n.nspname AS schema_name,
  t.relname AS table_name,
  i.relname AS index_name,
  am.amname AS access_method,
  idx.indisprimary AS is_primary,
  idx.indisunique AS is_unique,
  idx.indisvalid AS is_valid,
  idx.indisready AS is_ready,
  idx.indnkeyatts AS key_column_count,
  idx.indnatts AS total_column_count,
  (idx.indnatts - idx.indnkeyatts) AS include_column_count,
  pg_catalog.pg_get_expr(idx.indpred, idx.indrelid) AS partial_predicate,
  pg_catalog.pg_get_expr(idx.indexprs, idx.indrelid) AS index_expressions,
  ARRAY(
    SELECT a.attname ||
           CASE WHEN (opt & 1) = 1 THEN ' DESC' ELSE ' ASC' END ||
           CASE WHEN (opt & 2) = 2 THEN ' NULLS FIRST' ELSE ' NULLS LAST' END
    FROM unnest(idx.indkey::int2[], idx.indoption::int2[]) WITH ORDINALITY AS k(attnum, opt, pos)
    LEFT JOIN pg_catalog.pg_attribute a
      ON a.attrelid = t.oid AND a.attnum = k.attnum
    ORDER BY k.pos
  ) AS key_and_include_cols,
  pg_catalog.pg_get_indexdef(idx.indexrelid) AS create_index_sql
FROM pg_catalog.pg_index idx
JOIN pg_catalog.pg_class t ON t.oid = idx.indrelid
JOIN pg_catalog.pg_class i ON i.oid = idx.indexrelid
JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
JOIN pg_catalog.pg_am am ON am.oid = i.relam
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\_toast%' ESCAPE '\'
ORDER BY n.nspname, t.relname, i.relname;

-- Diagnostic index count per schema.table
SELECT
  n.nspname || '.' || t.relname AS table_name,
  count(*) AS total_indexes,
  count(*) FILTER (WHERE NOT idx.indisvalid) AS invalid_indexes,
  count(*) FILTER (WHERE NOT idx.indisready) AS unready_indexes
FROM pg_catalog.pg_index idx
JOIN pg_catalog.pg_class t ON t.oid = idx.indrelid
JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\_toast%' ESCAPE '\'
GROUP BY 1
ORDER BY 1;

COMMIT;
```
