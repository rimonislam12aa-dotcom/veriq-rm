# VERIQ — Phase 2.3C Read-Only Neon Verification Guide

**Status**: `NON-EXECUTING PREPARATION PACKAGE` — Zero database connections, queries, DDL, DML, or credential modifications were performed while creating this guide.  
**Target Environment**: Neon PostgreSQL `18.7` — Branch `migration-test` (`UNVERIFIED`), Database `neondb` (`UNVERIFIED`).  
**Readiness Notice**: **Do not** treat `migration-test` as safe, properly configured, or Migration `006`-ready until every manual Dashboard and catalog verification check below returns verified evidence.

---

## 1. Absolute Safety & Secret-Handling Rules

Before opening Neon or a terminal:
1. **Treat `migration-test` identity as `UNVERIFIED`**: Never assume an existing `.env` variable, saved bookmark, or SQL Editor tab points to `migration-test` rather than production (`main`).
2. **Never share or store live secrets**: Do not inspect, copy, print, or save PostgreSQL connection strings (`postgresql://...`), Neon API keys, role passwords, or SCRAM-SHA-256 verifiers into repository files, `.env`, `.env.local`, screenshots, or logs.
3. **Never query credential catalogs**: Do not query `pg_authid`, `pg_shadow`, or `pg_user` password hashes, and do not `SELECT *` from user/application tables (`documents`, `audit_logs`, `revoked_tokens`, `crawl_jobs`).
4. **Never make changes during verification**: Execute zero `CREATE`, `ALTER`, `DROP`, `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `GRANT`, `REVOKE`, or `SET ROLE` statements.

---

## 2. Step-by-Step Neon Dashboard Target Identity Check (Mandatory First Step)

SQL inside PostgreSQL **cannot prove** which Neon branch you are connected to (`main` production and `migration-test` often share the same `neondb` database name, extensions, and `PostgreSQL 18.7` version). You **must** complete this visual check in the Neon Console first:

1. **Sign in to the Neon Console** and open the **VERIQ** project.
2. In the left sidebar, click **Branches**.
3. Confirm you are inspecting **`migration-test`** (check the branch badge/name, **not** `main` or `production`). Record:
   - Branch name (`migration-test`)
   - Branch ID (e.g., `br-...`, safe non-secret identifier)
   - Parent branch & branch creation timestamp
4. With `migration-test` selected, open **Computes / Endpoints** (or **Connection Details**):
   - Confirm the active compute endpoint belongs exclusively to branch **`migration-test`**.
   - Check the reported **PostgreSQL version** (`18.7`).
   - Record the compute endpoint ID (`ep-...`, non-secret) and host prefix **only after stripping any username, password, or full token** if pasting notes.
5. Open **Databases & Roles** for branch `migration-test`:
   - Confirm database **`neondb`** exists on `migration-test` and note its listed owner role.
   - Check which VERIQ roles exist in Neon UI (`neondb_owner`, `veriq_api_ro`, `veriq_crawler_rw`, `veriq_api_admin`, or a dedicated read-only audit role).
6. **If using Neon SQL Editor**:
   - Use the branch dropdown at the top of the **SQL Editor** and confirm both **Branch = `migration-test`** and **Database = `neondb`** are selected before running any query.
7. **If using `psql` externally** (do not install new clients in this workspace; run only on your own workstation):
   - Connect cleanly without placing passwords in shell arguments or logs, verify the endpoint ID matches `migration-test`'s `ep-...` from Step 4, and start with `BEGIN READ ONLY;`.

---

## 3. Which Account to Use (Capability Boundary)

| Verification Area | Works With Dedicated Read-Only Account (`veriq_api_ro` or custom RO role)? | Notes & Limitations |
|---|---|---|
| **1. Target identity verification** | **Partial** (`current_database()`, `version()`) | Requires **Neon Dashboard** to prove branch (`migration-test` vs `main`). |
| **2. Transaction read-only verification** | **Yes — Preferred** | `veriq_api_ro` enforces `default_transaction_read_only = on` (`VERIFIED` in `db/roles/002_provision_roles.sql`). Wrap queries in `BEGIN READ ONLY; ... ROLLBACK;` as a second barrier. |
| **3. Schema ownership** | **Yes** (via `pg_catalog`) | Must query `pg_namespace`, `pg_class`, `pg_proc` directly—**not** `information_schema`, which hides ungranted objects. |
| **4. Role attributes & memberships** | **Yes** (via `pg_roles`, `pg_auth_members`) | Cannot inspect `pg_authid` (credential hashes) and must query **all** non-`pg_*` roles/memberships, not just 4 hardcoded names. |
| **5. Object-level privileges** | **Yes** (via `pg_catalog.aclexplode` & `pg_default_acl`) | `information_schema.role_table_grants` **silently omits** tables where `veriq_api_ro` lacks access (`schema_migrations`, `audit_logs`, `revoked_tokens`, `crawl_jobs`, `crawler_workers`). |
| **6A. Migration ledger existence & shape** | **Yes** (via `to_regclass` + `pg_attribute`) | Catalog metadata is visible to any role with `USAGE` on `pg_catalog`. |
| **6B. Migration ledger rows (`public.schema_migrations`)** | **NO under `veriq_api_ro`** | `002_provision_roles.sql` and `003_phase2_admin_roles.sql` execute `REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC, veriq_api_admin, veriq_crawler_rw, veriq_api_ro`. Reading rows requires either a dedicated read-only audit role with `SELECT` on `schema_migrations` (`default_transaction_read_only = on`), or the table owner running strictly inside `BEGIN READ ONLY; ... ROLLBACK;` **only after Check 6A confirms the table and columns exist**. |

---

## 4. Audit Review of Previously Drafted Read-Only SQL

Before running any catalog queries, note the following defects and risks found during review of existing `docs/PHASE23C_NEON_*.md` SQL drafts (preserved intact in existing docs and corrected in Section 5 below):

1. **Information-Disclosure Fix (`inet_server_addr()`)**: `docs/PHASE23C_NEON_CONNECTION_AND_TARGET_REPORT.md` aliases `inet_server_addr()::text AS server_addr_masked`, which **does not mask** the IP address. Removed in Section 5.1. Never expose server IPs, DSNs, or full `pg_get_functiondef()` secrets in shared output.
2. **Silent Privilege Filtering (`information_schema`)**: `docs/PHASE23C_NEON_RECONCILIATION_REPORT.md` (Queries C & G) uses `information_schema.columns` and `information_schema.role_table_grants`. Under a read-only role (`veriq_api_ro`), PostgreSQL hides restricted tables/grants, producing incomplete baselines. Replaced with `pg_catalog` queries in Section 5.
3. **Aborted Transaction Batch Hazard (`42P01` / `42703` -> `25P02`)**: `docs/PHASE23C_NEON_MIGRATION_HISTORY_AUDIT.md` runs `SELECT version, filename, description, applied_at, applied_by FROM public.schema_migrations` inside `BEGIN READ ONLY; ... COMMIT;`. If `schema_migrations` does not exist (as reported on Neon `neondb`) or lacks those columns, the error aborts the entire transaction block. Split into independent Checks 6A (catalog-safe) and 6B (row read).
4. **PostgreSQL 18.7 Index `unnest()` & `INCLUDE` Defect**: `docs/PHASE23C_NEON_INDEX_CATALOG.md` zips `idx.indkey` (`indnatts`) with `idx.indoption` (`indnkeyatts`) and evaluates `a.attname || ' ASC'`. For expression indexes (`attnum = 0`) or `INCLUDE` indexes (`indnatts > indnkeyatts`), `a.attname` or `opt` becomes `NULL`, collapsing the string to `NULL`. Use `pg_catalog.pg_get_indexdef(idx.indexrelid)` plus `coalesce` / ordinal checks.
5. **`::regclass::text` `search_path` Bug**: `docs/PHASE23C_NEON_RECONCILIATION_FINAL.md` filters `con.conrelid::regclass::text IN ('public.crawl_workers', 'public.crawler_workers')`. Whenever `public` is in `search_path`, `::regclass::text` omits `public.`, returning **0 rows**! Use `pg_class` + `pg_namespace` joins or `to_regclass('public.table')`.
6. **Empty ACL (`'{}'`) `LEFT JOIN` Ambiguity & Missing `pg_default_acl`**: `docs/PHASE23C_NEON_PERMISSION_AND_TRIGGER_AUDIT.md` returns `NULL` grantee/privileges when `relacl = '{}'` (all privileges revoked), which can be misread without an explicit `'NO_GRANTS_OWNER_ONLY'` label. It also omits `pg_default_acl` (default privilege overrides) and `pg_roles.rolinherit` / `rolbypassrls` coverage across all non-system roles.
7. **PostgreSQL 18.7 `pg_get_functiondef()` Safety**: Calling `pg_get_functiondef(p.oid)` on `c` or `internal` functions raises a SQL error. Filter `l.lanname NOT IN ('internal', 'c')` via `pg_language`. Also note PG 18 supports virtual generated columns (`attgenerated = 'v'` alongside `'s'`) and `NOT ENFORCED` constraints (`pg_constraint.conenforced` in PG 18); include `convalidated` and `attgenerated` in checks.

---

## 5. Corrected Read-Only Verification SQL (Run in Exact Order)

> **Execution Pattern**: Execute each block **independently** (one block at a time) inside `BEGIN READ ONLY; ... ROLLBACK;`. Using `ROLLBACK;` at the end of a read-only audit block guarantees zero state persistence even if a check fails midway.

### Check 1 — Target Identity Verification
*Account*: Dedicated RO role preferred (`veriq_api_ro` or audit RO role). **Must pair with Neon Console Step 2 above to verify branch `migration-test`.**

```sql
BEGIN READ ONLY;

SELECT
  pg_catalog.current_database() AS current_database,
  current_user AS exec_user,
  session_user AS session_user,
  pg_catalog.current_setting('server_version') AS server_version,
  pg_catalog.current_setting('server_version_num')::int AS server_version_num,
  pg_catalog.current_setting('search_path') AS search_path,
  pg_catalog.current_schemas(false) AS active_schemas,
  pg_catalog.pg_is_in_recovery() AS is_replica_or_recovery;

ROLLBACK;
```

### Check 2 — Transaction Read-Only Verification
*Account*: Dedicated RO role (`veriq_api_ro`). Confirms both session-level (`BEGIN READ ONLY`) and role-level (`default_transaction_read_only`) enforcement.

```sql
BEGIN READ ONLY;

SELECT
  current_user AS exec_user,
  pg_catalog.current_setting('transaction_read_only') AS tx_read_only_active,
  pg_catalog.current_setting('default_transaction_read_only') AS default_tx_read_only,
  pg_catalog.current_setting('is_superuser') AS session_is_superuser;

ROLLBACK;
```
*Stop Rule*: If `tx_read_only_active <> 'on'`, **stop immediately** and verify you ran `BEGIN READ ONLY;`. If running as a privileged role (`session_is_superuser = 'on'` or `neondb_owner`), switch to a dedicated RO role before proceeding with general catalog checks.

### Check 3 — Schema Ownership (Schemas, Relations, Sequences, Functions)
*Account*: Any role with `pg_catalog` read access (works cleanly under `veriq_api_ro`).

```sql
BEGIN READ ONLY;

-- 3A. Non-system schema ownership
SELECT
  n.nspname AS schema_name,
  pg_catalog.pg_get_userbyid(n.nspowner) AS schema_owner
FROM pg_catalog.pg_namespace n
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\_%' ESCAPE '\'
ORDER BY n.nspname;

-- 3B. Non-system tables, views, materialized views, and sequences with owners
SELECT
  n.nspname AS schema_name,
  c.relname AS object_name,
  c.relkind AS kind,
  pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
  c.relrowsecurity AS rls_enabled,
  c.relforcerowsecurity AS rls_forced,
  pg_catalog.pg_stat_get_live_tuples(c.oid) AS approx_live_tuples
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\_toast%' ESCAPE '\'
  AND c.relkind IN ('r', 'p', 'f', 'v', 'm', 'S')
ORDER BY n.nspname, c.relkind, c.relname;

-- 3C. Non-extension function/procedure ownership & SECURITY DEFINER flags
SELECT
  n.nspname AS schema_name,
  p.proname AS function_name,
  pg_catalog.pg_get_function_identity_arguments(p.oid) AS identity_args,
  pg_catalog.pg_get_userbyid(p.proowner) AS owner_role,
  p.prosecdef AS is_security_definer,
  p.proconfig AS function_proconfig,
  l.lanname AS language_name
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
JOIN pg_catalog.pg_language l ON l.oid = p.prolang
LEFT JOIN pg_catalog.pg_depend dep
  ON dep.objid = p.oid AND dep.classid = 'pg_catalog.pg_proc'::regclass AND dep.deptype = 'e'
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND dep.objid IS NULL
ORDER BY n.nspname, p.proname, identity_args;

ROLLBACK;
```
*(Notice: Query 3C omits `pg_get_functiondef()` from initial ownership audits to avoid unnecessary function-body disclosure and `C`/`internal` errors. Inspect function definitions separately only when checking `public` triggers/RPCs with redacted output review.)*

### Check 4 — Role Attributes & Memberships (Zero Credential Inspection)
*Account*: Dedicated RO role works cleanly. Reads `pg_roles` (never `pg_authid`) and inspects **all** non-`pg_*` roles plus memberships so hidden intermediate roles cannot go undetected.

```sql
BEGIN READ ONLY;

-- 4A. All non-internal PostgreSQL roles & attributes
SELECT
  r.rolname,
  r.rolcanlogin,
  r.rolsuper,
  r.rolinherit,
  r.rolcreaterole,
  r.rolcreatedb,
  r.rolreplication,
  r.rolbypassrls,
  r.rolconnlimit,
  r.rolconfig
FROM pg_catalog.pg_roles r
WHERE r.rolname NOT LIKE 'pg\_%' ESCAPE '\'
ORDER BY r.rolname;

-- 4B. Effective role memberships across all roles (checks transitive privilege paths)
SELECT
  g.rolname AS granted_role,
  m.rolname AS member_role,
  pg_catalog.pg_get_userbyid(am.grantor) AS grantor_role,
  am.admin_option,
  am.inherit_option,
  am.set_option
FROM pg_catalog.pg_auth_members am
JOIN pg_catalog.pg_roles g ON g.oid = am.roleid
JOIN pg_catalog.pg_roles m ON m.oid = am.member
WHERE g.rolname NOT LIKE 'pg\_%' ESCAPE '\'
   OR m.rolname NOT LIKE 'pg\_%' ESCAPE '\'
ORDER BY g.rolname, m.rolname;

ROLLBACK;
```

### Check 5 — Object-Level Privileges (Schemas, Tables, Sequences, Functions, Default ACLs)
*Account*: Dedicated RO role works cleanly because all queries read `pg_catalog` ACL vectors directly rather than `information_schema`.

```sql
BEGIN READ ONLY;

-- 5A. Schema ACLs (explicit PUBLIC / runtime grants)
SELECT
  n.nspname AS schema_name,
  pg_catalog.pg_get_userbyid(n.nspowner) AS owner_role,
  CASE
    WHEN n.nspacl = '{}'::aclitem[] THEN '(EMPTY_ACL_OWNER_ONLY)'
    WHEN a.grantee = 0 THEN 'PUBLIC'
    ELSE pg_catalog.pg_get_userbyid(a.grantee)
  END AS grantee,
  coalesce(string_agg(a.privilege_type || CASE WHEN a.is_grantable THEN ' (GRANTABLE)' ELSE '' END, ', ' ORDER BY a.privilege_type), '(NONE)') AS privileges
FROM pg_catalog.pg_namespace n
LEFT JOIN LATERAL pg_catalog.aclexplode(
  coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner))
) a ON true
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\_%' ESCAPE '\'
GROUP BY n.nspname, n.nspowner, n.nspacl, a.grantee
ORDER BY 1, 3;

-- 5B. Table, View & Materialized View ACLs
SELECT
  n.nspname || '.' || c.relname AS object_name,
  c.relkind AS kind,
  pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
  CASE
    WHEN c.relacl = '{}'::aclitem[] THEN '(EMPTY_ACL_OWNER_ONLY)'
    WHEN a.grantee = 0 THEN 'PUBLIC'
    ELSE pg_catalog.pg_get_userbyid(a.grantee)
  END AS grantee,
  coalesce(string_agg(a.privilege_type || CASE WHEN a.is_grantable THEN ' (GRANTABLE)' ELSE '' END, ', ' ORDER BY a.privilege_type), '(NONE)') AS privileges
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN LATERAL pg_catalog.aclexplode(
  coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))
) a ON true
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\_toast%' ESCAPE '\'
  AND c.relkind IN ('r', 'p', 'f', 'v', 'm')
GROUP BY 1, 2, c.relowner, c.relacl, a.grantee
ORDER BY 1, 4;

-- 5C. Sequence ACLs
SELECT
  n.nspname || '.' || c.relname AS sequence_name,
  pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
  CASE
    WHEN c.relacl = '{}'::aclitem[] THEN '(EMPTY_ACL_OWNER_ONLY)'
    WHEN a.grantee = 0 THEN 'PUBLIC'
    ELSE pg_catalog.pg_get_userbyid(a.grantee)
  END AS grantee,
  coalesce(string_agg(a.privilege_type, ', ' ORDER BY a.privilege_type), '(NONE)') AS privileges
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN LATERAL pg_catalog.aclexplode(
  coalesce(c.relacl, pg_catalog.acldefault('s', c.relowner))
) a ON true
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND c.relkind = 'S'
GROUP BY 1, c.relowner, c.relacl, a.grantee
ORDER BY 1, 3;

-- 5D. Non-extension Function & Procedure EXECUTE ACLs
SELECT
  n.nspname || '.' || p.proname AS function_name,
  pg_catalog.pg_get_function_identity_arguments(p.oid) AS identity_args,
  (p.proacl IS NULL OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) pa WHERE pa.grantee = 0)) AS public_has_execute,
  CASE
    WHEN p.proacl = '{}'::aclitem[] THEN '(EMPTY_ACL_OWNER_ONLY)'
    WHEN a.grantee = 0 THEN 'PUBLIC'
    ELSE pg_catalog.pg_get_userbyid(a.grantee)
  END AS grantee,
  coalesce(string_agg(a.privilege_type, ', ' ORDER BY a.privilege_type), '(NONE)') AS privileges
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
LEFT JOIN pg_catalog.pg_depend dep
  ON dep.objid = p.oid AND dep.classid = 'pg_catalog.pg_proc'::regclass AND dep.deptype = 'e'
LEFT JOIN LATERAL pg_catalog.aclexplode(
  coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))
) a ON true
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND dep.objid IS NULL
GROUP BY 1, 2, p.proacl, p.proowner, a.grantee
ORDER BY 1, 2, 4;

-- 5E. Default Privileges (ALTER DEFAULT PRIVILEGES)
SELECT
  pg_catalog.pg_get_userbyid(d.defaclrole) AS definer_role,
  coalesce(n.nspname, '(GLOBAL)') AS schema_name,
  d.defaclobjtype AS object_type,
  d.defaclacl::text AS default_acl_raw
FROM pg_catalog.pg_default_acl d
LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace
ORDER BY 1, 2, 3;

ROLLBACK;
```

### Check 6 — Existing Migration Ledger Verification

#### Check 6A — Catalog Existence & Column Structure (Safe Under Dedicated RO Account)
Run **this** block first. It never throws `42P01` or `42703` even if `public.schema_migrations` does not exist or uses non-standard columns.

```sql
BEGIN READ ONLY;

-- Find any table matching '*migration*' across all non-system schemas
SELECT
  n.nspname AS schema_name,
  c.relname AS table_name,
  pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
  pg_catalog.pg_stat_get_live_tuples(c.oid) AS approx_live_tuples
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND c.relkind IN ('r', 'p', 'v', 'm')
  AND c.relname ILIKE '%migration%'
ORDER BY n.nspname, c.relname;

-- Inspect columns of public.schema_migrations if it exists
SELECT
  a.attnum AS ordinal_position,
  a.attname AS column_name,
  pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
  NOT a.attnotnull AS is_nullable,
  pg_catalog.pg_get_expr(ad.adbin, ad.adrelid) AS column_default
FROM pg_catalog.pg_attribute a
JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_catalog.pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
WHERE n.nspname = 'public'
  AND c.relname = 'schema_migrations'
  AND a.attnum > 0
  AND NOT a.attisdropped
ORDER BY a.attnum;

ROLLBACK;
```

#### Check 6B — Ledger Row Inspection (Conditional — Requires Ledger `SELECT` Privilege)
> **Account Warning**: Under `veriq_api_ro`, `SELECT` on `public.schema_migrations` is intentionally denied (`42501`). Run Check 6B **only if** Check 6A confirmed `public.schema_migrations` exists **and** you are connected using a dedicated read-only audit role granted `SELECT` on `public.schema_migrations` (or the table owner strictly inside `BEGIN READ ONLY; ... ROLLBACK;`). Adjust the column list to match the columns returned by Check 6A!

```sql
BEGIN READ ONLY;

-- Replace column list if Check 6A showed fewer columns on public.schema_migrations
SELECT
  version,
  filename,
  description,
  applied_at,
  applied_by
FROM public.schema_migrations
ORDER BY version;

ROLLBACK;
```

---

## 6. Safe Sharing & Redaction Checklist

Before sharing any query outputs for reconciliation:
1. Confirm **Neon Branch = `migration-test`** and **Database = `neondb`** in your notes.
2. Confirm you verified `tx_read_only_active = 'on'` in Check 2.
3. Scrub any hostnames, endpoint IDs (`ep-...`) if considered sensitive, personal email addresses in `applied_by`, and any `psql` connection banner lines.
4. Never include `.env` contents, SCRAM verifiers, or passwords.
