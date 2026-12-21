# VERIQ — Phase 2.3C Neon Table, Column & Constraint Catalog

**Audit Mode**: Strictly READ-ONLY
**Classification Standard**: `VERIFIED` | `MISSING` | `INFERRED` | `CONFLICTED` | `BLOCKED`

---

## 1. Live Catalog Status (`BLOCKED`)

- **All live table, column, and constraint inspections on Neon `migration-test` (`neondb`, PostgreSQL 18.7) are `BLOCKED`** because no `psql` client or database target/credentials exist in this runtime environment.
- **Actual live table count**: **`BLOCKED`** (cannot confirm whether `13`, `9`, or another count exists without live catalog query execution).
- **Actual owner of `public.documents`**: **`BLOCKED`** (not inspected).

---

## 2. Repository Expected Baseline (`001`–`005` — `VERIFIED` on Disk)

| # | Schema.Table | PK (`VERIFIED` in repo) | FKs (`VERIFIED` in repo) | `CHECK` / `UNIQUE` Highlights (`VERIFIED` in repo) | Live Neon State |
|---|---|---|---|---|---|
| 1 | `public.crawl_domains` | `id BIGSERIAL PK` | None | `UNIQUE(domain)`, `base_url` HTTP regex, `category_hint`, `primary_language`, `crawl_delay_ms`, `max_pages_per_run`, `authority_score` | **`BLOCKED`** |
| 2 | `public.crawl_urls` | `id BIGSERIAL PK` | `domain_id -> crawl_domains(id) ON DELETE RESTRICT` *(Note: `job_id UUID` in `004` has NO FK)* | `UNIQUE(canonical_url)`, `UNIQUE(url_hash)`, `chk_crawl_urls_status` (`004` 10 states), `attempt_count >= 0`, `depth 0..10` | **`BLOCKED`** |
| 3 | `public.documents` | `id UUID PK` (`gen_random_uuid()`) | `domain_id -> crawl_domains(id) RESTRICT`; `crawl_url_id -> crawl_urls(id) SET NULL` | `UNIQUE(crawl_url_id)`, `UNIQUE(canonical_url)`, `UNIQUE(url_hash)`, `UNIQUE(content_sha256)`, `chk_documents_pubdate_requires_source`, `chk_documents_fetched_url_http`, `chk_documents_authors_json_array`, `chk_documents_metadata_json_object`, generated `search_vector_en`/`search_vector_simple` `STORED` | **`BLOCKED`** |
| 4 | `public.crawl_runs` | `id UUID PK` | None | `status` check, non-negative telemetry counters (`001` + `002`) | **`BLOCKED`** |
| 5 | `public.crawl_jobs` | `id UUID PK` | `crawl_run_id -> crawl_runs(id) SET NULL` | `status` check (6 states), `urls_hash` hex64 check, bounds on `max_documents`/`max_depth`/`timeout_sec` | **`BLOCKED`** |
| 6 | `public.revoked_tokens` | `jti TEXT PK` | None | `expires_at NOT NULL`, `revoked_at NOT NULL` | **`BLOCKED`** |
| 7 | `public.audit_logs` | `id UUID PK` | None | `status IN ('success', 'failure', 'blocked')` | **`BLOCKED`** |
| 8 | `public.crawler_workers` | `worker_id TEXT PK` | None | `status` check (5 states), `active_tasks >= 0`, `max_concurrency >= 1` | **`BLOCKED`** |
| 9 | `public.schema_migrations` | `version TEXT PK` | None | `filename`, `description`, `applied_at`, `applied_by` | **`BLOCKED`** |

### Target Comparison Tables Explicitly Requested for Inspection
| Table | Repo `001`–`005` Status | Historical `006` Status | Live Neon `migration-test` Status |
|---|---|---|---|
| `public.crawl_workers` | **`MISSING`** (zero occurrences in repo) | Not part of `006` (`VERIFIED` in design notes) | **`BLOCKED`** (`CONFLICTED` with `crawler_workers`) |
| `public.crawler_workers` | **`VERIFIED`** (created in `004`) | Preserved alongside `006` | **`BLOCKED`** |
| `public.metadata_enrichment_workers` | Not in `001`–`005` (`VERIFIED`) | Proposed `006` table (`PARTIAL` — DDL `MISSING`) | **`BLOCKED`** |
| `public.metadata_enrichment_jobs` | Not in `001`–`005` (`VERIFIED`) | Proposed `006` table (`PARTIAL` — DDL `MISSING`) | **`BLOCKED`** |
| `public.metadata_enrichment_attempts` | Not in `001`–`005` (`VERIFIED`) | Proposed `006` table (`PARTIAL` — DDL `MISSING`) | **`BLOCKED`** |
| `public.metadata_conflicts` | Not in `001`–`005` (`VERIFIED`) | Proposed `006` table (`PARTIAL` — `fk_mc_superseded_by` recovered) | **`BLOCKED`** |
| `public.metadata_change_history` | Not in `001`–`005` (`VERIFIED`) | Proposed `006` table (`PARTIAL` — immutable history recovered) | **`BLOCKED`** |
| `public.documents` | **`VERIFIED`** (`001` + `003` + `005`) | Referenced (`id UUID`) with `ON DELETE RESTRICT` | **`BLOCKED`** (owner & live columns unverified) |
| `public.schema_migrations` | **`VERIFIED`** (`001`–`005`, `version TEXT`) | Receives `'006'` row | **`BLOCKED`** |

---

## 3. Read-Only Table, Column & Constraint SQL (Sections 4 & 5)

```sql
BEGIN READ ONLY;

-- 1. All non-system tables across all schemas (ordinary, partitioned, foreign, views/matviews)
SELECT
  n.nspname AS schema_name,
  c.relname AS table_name,
  n.nspname || '.' || c.relname AS qualified_name,
  CASE c.relkind
    WHEN 'r' THEN 'ordinary_table'
    WHEN 'p' THEN 'partitioned_table'
    WHEN 'f' THEN 'foreign_table'
    WHEN 'v' THEN 'view'
    WHEN 'm' THEN 'materialized_view'
    ELSE c.relkind::text
  END AS relation_type,
  pg_get_userbyid(c.relowner) AS owner_role,
  c.relrowsecurity AS rls_enabled,
  c.relforcerowsecurity AS rls_forced,
  CASE c.relpersistence
    WHEN 'p' THEN 'permanent'
    WHEN 'u' THEN 'unlogged'
    WHEN 't' THEN 'temporary'
  END AS persistence_type,
  s.n_live_tup AS approx_live_rows
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_catalog.pg_stat_user_tables s ON s.relid = c.oid
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\_toast%' ESCAPE '\'
  AND c.relkind IN ('r', 'p', 'f', 'v', 'm')
ORDER BY n.nspname, c.relname;

-- 2. All columns across non-system application tables (types, nullability, defaults, identity/generated)
SELECT
  n.nspname AS schema_name,
  c.relname AS table_name,
  a.attnum AS ordinal_position,
  a.attname AS column_name,
  pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
  NOT a.attnotnull AS is_nullable,
  pg_catalog.pg_get_expr(ad.adbin, ad.adrelid) AS default_or_generated_expr,
  a.attidentity AS identity_kind,
  a.attgenerated AS generated_kind
FROM pg_catalog.pg_attribute a
JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_catalog.pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\_toast%' ESCAPE '\'
  AND c.relkind IN ('r', 'p', 'f')
  AND a.attnum > 0
  AND NOT a.attisdropped
ORDER BY n.nspname, c.relname, a.attnum;

-- 3. All PK, UNIQUE, CHECK, FOREIGN KEY, and EXCLUSION constraints (with FK actions & deferrability)
SELECT
  n.nspname AS schema_name,
  c.relname AS table_name,
  con.conname AS constraint_name,
  CASE con.contype
    WHEN 'p' THEN 'PRIMARY KEY'
    WHEN 'u' THEN 'UNIQUE'
    WHEN 'c' THEN 'CHECK'
    WHEN 'f' THEN 'FOREIGN KEY'
    WHEN 'x' THEN 'EXCLUDE'
    ELSE con.contype::text
  END AS constraint_type,
  ref_ns.nspname || '.' || ref_cls.relname AS referenced_table,
  CASE con.confupdtype
    WHEN 'a' THEN 'NO ACTION' WHEN 'r' THEN 'RESTRICT' WHEN 'c' THEN 'CASCADE'
    WHEN 'n' THEN 'SET NULL'  WHEN 'd' THEN 'SET DEFAULT' ELSE NULL
  END AS on_update_action,
  CASE con.confdeltype
    WHEN 'a' THEN 'NO ACTION' WHEN 'r' THEN 'RESTRICT' WHEN 'c' THEN 'CASCADE'
    WHEN 'n' THEN 'SET NULL'  WHEN 'd' THEN 'SET DEFAULT' ELSE NULL
  END AS on_delete_action,
  con.condeferrable AS is_deferrable,
  con.condeferred AS is_initially_deferred,
  con.convalidated AS is_validated,
  pg_catalog.pg_get_constraintdef(con.oid, true) AS constraint_definition
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_catalog.pg_class ref_cls ON ref_cls.oid = con.confrelid
LEFT JOIN pg_catalog.pg_namespace ref_ns ON ref_ns.oid = ref_cls.relnamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
ORDER BY n.nspname, c.relname, con.contype, con.conname;

-- 4. FK-to-PK column type compatibility verification
SELECT
  n.nspname || '.' || child_cls.relname AS child_table,
  fk.conname AS fk_name,
  a_child.attname AS child_col,
  pg_catalog.format_type(a_child.atttypid, a_child.atttypmod) AS child_type,
  ref_ns.nspname || '.' || parent_cls.relname AS parent_table,
  a_parent.attname AS parent_col,
  pg_catalog.format_type(a_parent.atttypid, a_parent.atttypmod) AS parent_type,
  (a_child.atttypid = a_parent.atttypid AND a_child.atttypmod = a_parent.atttypmod) AS exact_type_match
FROM pg_catalog.pg_constraint fk
JOIN pg_catalog.pg_class child_cls ON child_cls.oid = fk.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = child_cls.relnamespace
JOIN pg_catalog.pg_class parent_cls ON parent_cls.oid = fk.confrelid
JOIN pg_catalog.pg_namespace ref_ns ON ref_ns.oid = parent_cls.relnamespace
JOIN LATERAL unnest(fk.conkey, fk.confkey) WITH ORDINALITY AS k(c_att, p_att, ord) ON true
JOIN pg_catalog.pg_attribute a_child ON a_child.attrelid = fk.conrelid AND a_child.attnum = k.c_att
JOIN pg_catalog.pg_attribute a_parent ON a_parent.attrelid = fk.confrelid AND a_parent.attnum = k.p_att
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND fk.contype = 'f'
ORDER BY child_table, fk.conname, k.ord;

COMMIT;
```
