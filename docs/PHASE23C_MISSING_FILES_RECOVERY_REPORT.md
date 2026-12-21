# VERIQ — Phase 2.3C Missing Files Recovery & Restoration Report

**Target Repository**: `rimonislam12aa-dotcom/veriq`  
**Archive Inspected**: `veriq-release-5b21a4b.zip` (commit `5b21a4bc998c41356fbdf2d36f35c93ec099a475`, dated `2026-12-16 12:11`, `112` entries, verified against `manifest.txt`)  
**Restoration Output**: `recovery/phase23c/` (see `recovery/phase23c/RECOVERY_MANIFEST.md`)  
**Safety Compliance**: Strictly read-only recovery. No existing workspace files or `db/migrations/001`–`005` were altered. No Migration `006` SQL was created or invented. No Neon or Render queries were executed.

---

## 1. Recovery Summary Counts

| Classification Status | Count | Scope Summary |
|---|---:|---|
| `RECOVERED_ORIGINAL` | 14 | Untouched repo originals verified bit-for-bit against `veriq-release-5b21a4b.zip` (`5b21a4bc`): `001`–`005`, 3 role scripts, 2 pre-2.3C docs, `server/postgresAdapter.ts`, `server/phase2Db.ts`, `tests/postgresLiveIntegration.test.ts`, `scripts/hash-pg-scram.ts` |
| `RECOVERED_COPY` | 1 | `requirements.txt` deleted on current disk and restored bit-for-bit from `veriq-release-5b21a4b.zip` into `recovery/phase23c/archive_5b21a4b/requirements.txt` (archive copies of the 14 `RECOVERED_ORIGINAL` and 4 `CONFLICT` baseline files also stored in `recovery/phase23c/archive_5b21a4b/`) |
| `PARTIALLY_RECOVERED` | 7 | Session docs preserving recovered pre-compaction structural fragments (table/trigger/RPC names, counts, signatures/grants, `fk_mc_superseded_by`) while recording missing SQL/DDL |
| `RECONSTRUCTED` | 12 | Session-authored Phase 2.3C architecture specs, read-only Neon catalog templates, index placeholders, and rollback/reconciliation plans (`in_zip = False`; not pre-compaction originals) |
| `NOT_FOUND` | 4 | Migration `006` SQL file, pre-compaction DDL/SQL bodies (`78` cols / `61` constraints / `14` indexes / `8` triggers / `9` RPC bodies), standalone PG migration runner/discovery module, and local `.git`/artifact backups |
| `BLOCKED` | 2 | Remote GitHub `rimonislam12aa-dotcom/veriq` history/branches and live Neon PG 18.7 (`neondb` / `migration-test`) + Render environment inspection |
| `CONFLICT` | 4 | Priority 3 files differing between current disk and `veriq-release-5b21a4b.zip` (`.github/workflows/pg16-verify.yml`, `scripts/verify-pg16.sh`, `scripts/check-release-readiness.ts`, `tests/dbSchemaStatic.test.ts`) |
| **Total Targets Audited** | **44** | **All Priority 1, Priority 2, Priority 3, Migration 006, and Repository/Live History Targets** |

---

## 2. Complete Recovery & Provenance Inventory

| No. | Expected filename | Recovery status | Original source | Content completeness | SHA/Version | Notes |
|---:|---|---|---|---|---|---|
| 1 | `docs/PHASE23C_APPROVED_DESIGN_SPECIFICATION.md` | `RECONSTRUCTED` | AI Studio session workspace (`in_zip = False`) | Partial structure / DDL `MISSING` | `cd5e7a2d39805b76da79a7c395f6bf3dae0f2dcbae359eee9bc04518c24c86e2` | Session-authored architecture baseline; not a pre-compaction original. Snapshotted in `recovery/phase23c/reconstructed_session_docs/docs/`. |
| 2 | `docs/PHASE23C_RPC_REFERENCE.md` | `PARTIALLY_RECOVERED` | AI Studio session + compaction fragments (`in_zip = False`) | Signatures & grants recovered; `0/9` bodies & `RETURNS` schemas | `3472b40e26ea78795843cf522ec6556607344bd0d892fb4608ca0638952731bc` | Preserves all 9 `veriq_*` RPC names, arg types, `SECURITY DEFINER`, `search_path`, and ACLs; parameter names, defaults, and PL/pgSQL bodies `MISSING`. |
| 3 | `docs/PHASE23C_INDEX_REFERENCE.md` | `RECONSTRUCTED` | AI Studio session workspace (`in_zip = False`) | Design constraints only (`0/14` index SQL) | `18d65dbd6b01ea3a2b3265765df277546d37a4e52a531ebb01da5b2e50151251` | Explicitly records that all 14 original index SQL statements are `MISSING`. |
| 4 | `docs/PHASE23C_NEON_RECONCILIATION_REPORT.md` | `RECONSTRUCTED` | AI Studio session workspace (`in_zip = False`) | Queries A–G ready; live Neon data `BLOCKED` | `ba13f43f2daf1445aa2d57c9f3d472977c7eef92d4a54d6a6a73840629284d15` | Contains read-only reconciliation queries and baseline expectations; awaits Neon execution. |
| 5 | `docs/PHASE23C_ROLLBACK_AND_FAILSAFE_PLAN.md` | `RECONSTRUCTED` | AI Studio session workspace (`in_zip = False`) | `PROPOSED` plan; zero `006` SQL executed | `7b835c21a14d5d888575cda0052b71a7e76dcfe6262f235a17407573beeaba97` | Covers non-`CASCADE` rollback design, role script re-run guardrails, and advisory lock safety. |
| 6 | `docs/PHASE23C_EVIDENCE_AND_GAP_REGISTER.md` | `PARTIALLY_RECOVERED` | AI Studio session + compaction fragments (`in_zip = False`) | 14 evidence items classified (`E-01`–`E-14`) | `93b62473136f626977e6e5f1d4db9fe22458c98f15c22843ee1e8b32c36133bb` | Formal readiness gate halting Migration `006` authoring until DDL, index, trigger, RPC, and Neon gaps clear. |
| 7 | `docs/PHASE23C_SPECIFICATION_RECOVERY_REPORT.md` | `PARTIALLY_RECOVERED` | AI Studio session + compaction fragments (`in_zip = False`) | Phase 1 spec inventory; DDL bodies `MISSING` | `a6f615a53e258ad4a87fa851be518e4ee89012f68bbea749daa1f91eb5b3b163` | Preserves 5 table names, `fk_mc_superseded_by`, `ON DELETE/UPDATE RESTRICT`, and 4 new trigger function names. |
| 8 | `docs/PHASE23C_HISTORICAL_RECOVERY_REPORT.md` | `PARTIALLY_RECOVERED` | AI Studio session + compaction fragments (`in_zip = False`) | Recovered fragment summary only | `68875bb9a8befb14d07eba97d0facde4ccde2ee0cfa9be80e55600a7001bbb69` | Documents historical session evidence boundaries without inventing missing SQL. |
| 9 | `docs/PHASE23C_HISTORICAL_VERSION_COMPARISON.md` | `PARTIALLY_RECOVERED` | AI Studio session (`in_zip = False`) | Compares fragment baseline vs `001`–`005` | `6c4fe83990109b16bedb191a30271e52bde54dc935ca8e43ac6c481fe090f66b` | Prior deleted `006` drafts unavailable due to missing `.git` and archive exclusion. |
| 10 | `docs/PHASE23C_ORIGINAL_APPROVED_INDEX_SQL.md` | `RECONSTRUCTED` | AI Studio session (`in_zip = False`) | `0/14` original index SQL recovered | `9b28fcb976ccb8ef5d911d811e3697473bdedeb16b90a5c05ae8ca141b85e6a9` | Placeholder/register only; avoids fabricated `CREATE INDEX` statements. |
| 11 | `docs/PHASE23C_ORIGINAL_APPROVED_RPC_SQL.md` | `PARTIALLY_RECOVERED` | AI Studio session + compaction fragments (`in_zip = False`) | 9 signatures/grants recovered; `0/9` bodies | `dfb31f5329e7533ea9e77ae3aa13ff02f49b3a4c9b37722d61ec4e70d2d493d7` | Lists exact 9 RPC argument type signatures and role grants; omits unrecovered PL/pgSQL bodies. |
| 12 | `docs/PHASE23C_REMAINING_SPECIFICATION_GAPS.md` | `PARTIALLY_RECOVERED` | AI Studio session (`in_zip = False`) | Complete missing-spec & reconciliation checklist | `40e6602144d5109990af7cc88bdaae875617153d3656f3098a98fabe9a8b0955` | Enumerates 78 columns, 61 constraints, 14 indexes, 8 triggers, 9 RPCs, and 13-table discrepancy checks. |
| 13 | `docs/PHASE23C_NEON_CONNECTION_AND_TARGET_REPORT.md` | `RECONSTRUCTED` | AI Studio session (`in_zip = False`) | Connection-target audit plan (`BLOCKED`) | `47dc1370c148557c9cf446d001411876f46d53baee03b94b9efaae0b3173e696` | No live Neon DSN or `psql` runtime available in workspace. |
| 14 | `docs/PHASE23C_NEON_FUNCTION_AND_RPC_CATALOG.md` | `RECONSTRUCTED` | AI Studio session (`in_zip = False`) | Catalog query template (`BLOCKED`) | `83cc8df18b58e128fbfeaf43afa7884069b26f2ad2aa66ea03a1003ab3242caa` | Requires live Neon read-only catalog execution. |
| 15 | `docs/PHASE23C_NEON_INDEX_CATALOG.md` | `RECONSTRUCTED` | AI Studio session (`in_zip = False`) | Catalog query template (`BLOCKED`) | `2b301fdab2a5ee4d62be89e367ce2f7ded80ce17120dc87a51d6f615ac7dfbeb` | Requires live Neon read-only catalog execution. |
| 16 | `docs/PHASE23C_NEON_MIGRATION_HISTORY_AUDIT.md` | `RECONSTRUCTED` | AI Studio session (`in_zip = False`) | Ledger audit & recovery design (`BLOCKED`) | `e8be36a66f648d754812c227eda35c7b1af13a9cf6778c79e6086ecc02d5c88f` | Addresses missing `public.schema_migrations` ledger reconciliation on Neon `neondb`. |
| 17 | `docs/PHASE23C_NEON_PERMISSION_AND_TRIGGER_AUDIT.md` | `RECONSTRUCTED` | AI Studio session (`in_zip = False`) | Grants/trigger audit template (`BLOCKED`) | `c4bbb853dde9116d5528f01aef84bd4b0ab5679c282b582a80c4f1bd45523131` | Audits sequence/function/table ACLs, `aclexplode(proacl)`, and `documents` ownership. |
| 18 | `docs/PHASE23C_NEON_RECONCILIATION_FINAL.md` | `RECONSTRUCTED` | AI Studio session (`in_zip = False`) | Final Neon reconciliation summary (`BLOCKED`) | `1ff317ab109d92383dd77edd4687aec5999d801c763cede6b95bd42f73cbdd5f` | Awaits live `PF-1`–`PF-9` / `Q1`–`Q19` Neon catalog results. |
| 19 | `docs/PHASE23C_NEON_TABLE_AND_COLUMN_CATALOG.md` | `RECONSTRUCTED` | AI Studio session (`in_zip = False`) | Table/column reconciliation template (`BLOCKED`) | `919fa4fa563f85558ac6b1ff13f97030782f7a7f975799ab3bcd1916fe85ad18` | Targets `crawl_workers` vs `crawler_workers` and 13-table discrepancy on Neon. |
| 20 | `docs/DATABASE_BACKUP_AND_RECOVERY.md` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact (pre-2.3C doc) | `02ae344fb70f804b0077fbe3b59fbef87a0799a6288625965a8d504bdc2e30f2` | Bit-for-bit match between disk and release archive (`3,139` B). |
| 21 | `docs/HYBRID_DATABASE_SETUP_BN.md` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact (pre-2.3C doc) | `297ec4e4969ed56a3cf45c0b36e1a09a171daa13a1456b5caad7141aed6f98ee` | Bit-for-bit match between disk and release archive (`16,372` B). |
| 22 | `db/migrations/006_phase23c_metadata_enrichment_pipeline.sql` | `NOT_FOUND` | Absent in disk, `veriq-release-5b21a4b.zip`, `.git` | 0% (file does not exist) | `N/A` | Zero `006_*.sql` file exists in repo or archive (`005` is latest). |
| 23 | Original Phase 2.3C DDL/SQL drafts (`78` cols, `61` constraints, `14` indexes, `8` triggers, `9` RPC bodies) | `NOT_FOUND` | Absent in disk, `veriq-release-5b21a4b.zip`, `.git` | 0% SQL bodies (~10% metadata/signatures via session context) | `N/A` | Original pre-compaction SQL exports/chats unrecoverable locally; must be supplied externally or re-approved. |
| 24 | `db/migrations/001_init_hybrid_schema.sql` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact | `ab029aec6eebd2c9ce4ef5a6fb20a3da5b5873c498a6951bec1bb6ef7d6b2758` | Defines `documents(id UUID)`, `schema_migrations(version TEXT)`, `veriq_set_updated_at()`. |
| 25 | `db/migrations/002_phase2_jobs_audit.sql` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact | `bb03b4e0eb020de33cf9ea992d79af32cf42703f6b46c3b5c2aa1784a3e29728` | Defines `crawl_jobs`, `revoked_tokens`, `audit_logs`; bit-for-bit match with archive. |
| 26 | `db/migrations/003_phase1b_hardening_and_fts.sql` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact | `9f5a0e750bd67e34abe61b21d503e2d19cac844ca07f765f3a941b3747dbb49e` | Advisory-lock guarded idempotent migration; bit-for-bit match with archive. |
| 27 | `db/migrations/004_phase23a_persistent_frontier.sql` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact | `f02b5f3fd3da6f7c74efed5431f3976d266876c8247fc53ae8c6d708a0ca65c6` | Defines `crawler_workers` & persistent frontier columns; bit-for-bit match with archive. |
| 28 | `db/migrations/005_phase23b_metadata_enrichment.sql` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact | `320bb19c5dd95c68ccc2b49beb27c0c4600f8caa334f120c6ef836ef16158f1d` | Latest applied migration baseline; bit-for-bit match with archive. |
| 29 | `db/roles/002_provision_roles.sql` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact | `c26587c8766fdb79a48b980ef520d37d0120c0a5bbf071898af8cfa276c353e9` | Executes `REVOKE ALL` on `public` tables/sequences; requires preservation updates for `006`. |
| 30 | `db/roles/003_phase2_admin_roles.sql` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact | `c68bc6170e9917b41256e05018c13b6b85990057bb87f95cf91a2df531778672` | Provisions `veriq_api_admin` and revokes/re-grants `public` objects; requires preservation updates for `006`. |
| 31 | `db/roles/provision_all_roles.sql` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact | `7712eb97610aebdd49448b23d16a78282192c7a5089789b0f84e6e6567d91297` | Entry script orchestrating `002` and `003` role provisioning; bit-for-bit match with archive. |
| 32 | `.github/workflows/pg16-verify.yml` | `CONFLICT` | Disk vs `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% in both (1-line diff) | Disk `676c318a...99f4a` / Zip `8516324a...b628e` | Disk uses `pip install psycopg[binary] psycopg-pool`; `5b21a4b` uses `pip install -r requirements.txt`. Archive version saved in `recovery/phase23c/archive_5b21a4b/`. |
| 33 | `scripts/verify-pg16.sh` | `CONFLICT` | Disk vs `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% in both (1-line diff) | Disk `36e7601f...730cd` / Zip `f4282749...712be` | Disk line 155 help text references `psycopg[binary] psycopg-pool` instead of `-r requirements.txt`. Also asserts `SEC_DEF_COUNT = 0` & `TBL_COUNT = 9`. |
| 34 | `scripts/check-release-readiness.ts` | `CONFLICT` | Disk vs `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% in both (1-line diff) | Disk `638e95c6...c2013` / Zip `703da441...602fe` | `5b21a4b` `requiredFiles` includes `'requirements.txt'`; removed on disk. Currently lists only `001`–`005`. |
| 35 | `tests/dbSchemaStatic.test.ts` | `CONFLICT` | Disk vs `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% in both (1-line diff) | Disk `29975e49...64238` / Zip `2e998984...d0540` | Line 255 regex checks `psycopg[binary]` on disk vs `-r requirements.txt` in `5b21a4b`. |
| 36 | `tests/postgresLiveIntegration.test.ts` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact | `04c38ede2ff5e84a8de4548fee7e2fef5229791e1899f772e27f30ea62a800ea` | Bit-for-bit match; zero Phase 2.3C tables/RPC assertions yet. |
| 37 | `server/postgresAdapter.ts` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact | `1a826ccd6e91e7fa6f7a9723a2331f11b53fc0103af26f6da9e49f493d41c614` | Bit-for-bit match; no Phase 2.3C RPC calls exist. |
| 38 | `server/phase2Db.ts` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact | `0bbaf3c7eb85a15f2122739d71fd2681606aeb8b60d3933ecb5fc98e1c96d807` | Bit-for-bit match; manages SQLite Phase 2 state only. |
| 39 | `scripts/hash-pg-scram.ts` | `RECOVERED_ORIGINAL` | Workspace & `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% intact | `4acebe71c52f5a9ad2f53b6c67952dc02670a25a998cd9f9b739a23e39c639db` | Bit-for-bit match; generates SCRAM-SHA-256 role verifiers for CI/setup. |
| 40 | `requirements.txt` | `RECOVERED_COPY` | `veriq-release-5b21a4b.zip` (`5b21a4bc`) | 100% recovered from zip | `c028fb7677047d05148c9dbf16d0d861340e61b338e88ae7825995dd6f178fd8` | Absent on current disk (`177` B); restored to `recovery/phase23c/archive_5b21a4b/requirements.txt`. |
| 41 | Standalone PG migration runner / discovery module | `NOT_FOUND` | Absent in disk, `veriq-release-5b21a4b.zip`, `.git` | 0% | `N/A` | No runtime migration runner exists; `verify-pg16.sh` loops `db/migrations/*.sql` and `check-release-readiness.ts` hardcodes `001`–`005`. |
| 42 | Local `.git` history, branches, tags & `/.aistudio` artifact store | `NOT_FOUND` | Workspace filesystem inspection | 0% | `N/A` | Workspace has no `.git` directory and no persisted artifact directory; historical deleted files cannot be extracted locally. |
| 43 | Remote GitHub `rimonislam12aa-dotcom/veriq` branches/commits | `BLOCKED` | External GitHub origin | Inaccessible | `N/A` | Remote GitHub access/credentials unavailable in workspace. |
| 44 | Live Neon PG 18.7 (`neondb` / `migration-test`) & Render catalog state | `BLOCKED` | External Neon / Render | Inaccessible | `N/A` | No `psql` binary or database credentials; live queries prohibited and blocked. |

---

## 3. Exact Missing Information Required Before Migration `006` Can Be Implemented

Migration `006` **cannot be safely authored without inventing specifications** until the authoritative definitions below are recovered from external chat exports, remote Git history, or an approved design revision:

1. **Five Table DDLs (`78` columns & `61` constraints total — currently `NOT_FOUND`)**:
   - Exact column names, PostgreSQL data types, `NOT NULL`, `DEFAULT`, `PRIMARY KEY`, `FOREIGN KEY`, `UNIQUE`, and `CHECK` predicates for:
     - `public.metadata_enrichment_workers`
     - `public.metadata_enrichment_jobs`
     - `public.metadata_enrichment_attempts`
     - `public.metadata_conflicts` *(only self-FK constraint name `fk_mc_superseded_by` on `(superseded_by_conflict_id, document_id, field_name)` `DEFERRABLE INITIALLY DEFERRED` and `ON DELETE RESTRICT ON UPDATE RESTRICT` are known)*
     - `public.metadata_change_history`
2. **Fourteen Index Definitions (`0 / 14` original SQL statements recovered — `NOT_FOUND`)**:
   - Exact index names (`idx_*` / `uq_*`), target tables, column lists, sort directions (`ASC`/`DESC`/`NULLS`), access methods, `UNIQUE` flags, partial `WHERE` predicates, and `INCLUDE` clauses.
3. **Eight Triggers & Four New Trigger Function Bodies (`4` names known; bodies & `trg_*` DDLs `NOT_FOUND`)**:
   - Exact trigger names (`trg_*`), timing/event clauses, and `FOR EACH ROW`/`FOR EACH STATEMENT` granularity across all 8 triggers (4 `veriq_set_updated_at()` + 4 Phase 2.3C guards).
   - Full PL/pgSQL logic and exact state-transition matrices / immutable column lists for:
     - `public.veriq_guard_metadata_attempt_transition()`
     - `public.veriq_guard_metadata_conflict_mutation()`
     - `public.veriq_reject_history_mutation()`
     - `public.veriq_reject_history_truncate()`
4. **Nine `SECURITY DEFINER` RPC Contracts & PL/pgSQL Bodies (`9` signatures/ACLs recovered; `0 / 9` bodies recovered)**:
   - Parameter names, defaults, full `RETURNS` / `RETURNS TABLE(...)` schemas (with table-aliased columns), bounds validation, `FOR UPDATE SKIP LOCKED` locking order, exponential backoff / retry formulas, cancellation precedence SQL, `documents` mutation vs conflict creation rules, exception SQLSTATEs, and complete function bodies for all 9 `veriq_*` metadata RPCs.
5. **Migration `006` Guard & Ledger Metadata**:
   - Exact `public.schema_migrations.description` string for `'006'`, exact exhaustive duplicate-migration verification checks across all `78/61/14/13/8` objects, and the matching non-`CASCADE` rollback script.

---

## 4. Exact Unresolved Dependencies & Blockers

1. **Neon `migration-test` Schema & Ledger Reconciliation (`BLOCKED`)**:
   - Reported live table count (`13` tables) conflicts with the `9` tables defined by repository migrations `001`–`005` (expected total after `006` would be `14` tables, not `13`).
   - Reported `crawl_workers` table conflicts with repository `004_phase23a_persistent_frontier.sql`, adapters, and tests (`crawler_workers`).
   - Reported missing `public.schema_migrations` ledger on Neon `neondb`: must complete read-only catalog inspection (`PF-1`–`PF-9` / `Q1`–`Q19`) to identify all existing tables, owners (`public.documents` owner role vs runtime roles `veriq_crawler_rw`, `veriq_api_ro`, `veriq_api_admin`), columns, constraints, indexes, triggers, and RPCs before any ledger recovery or Migration `006` run.
2. **Role Provisioning Destructive Rerun Conflict (`VERIFIED` Code Dependency)**:
   - `db/roles/002_provision_roles.sql` and `db/roles/003_phase2_admin_roles.sql` execute `REVOKE ALL ON ALL TABLES/SEQUENCES IN SCHEMA public`. Running role provisioning after Migration `006` without coordinated preservation updates will wipe Migration `006` `SELECT` table grants and `EXECUTE` RPC grants.
3. **CI / Static Verification Gate Conflicts (`VERIFIED` & `CONFLICT`)**:
   - `scripts/verify-pg16.sh` asserts `SEC_DEF_COUNT = 0`, `TBL_COUNT = 9`, `MIG_VERSIONS = "001,002,003,004,005"`, and executes migrations before `provision_all_roles.sql`.
   - `scripts/check-release-readiness.ts` checks a hardcoded `requiredFiles` array (`001`–`005`), and differs from `veriq-release-5b21a4b.zip` over `requirements.txt` removal (alongside `.github/workflows/pg16-verify.yml`, `scripts/verify-pg16.sh`, and `tests/dbSchemaStatic.test.ts`).
4. **Remote GitHub & Deleted History Recovery (`BLOCKED`)**:
   - Local `.git` and pre-compaction workspace artifacts do not exist. Accessing `rimonislam12aa-dotcom/veriq` on GitHub or recovering historical session chat exports is required if original pre-compaction Migration `006` SQL drafts existed outside `veriq-release-5b21a4b.zip`.
