# VERIQ — SEARCH. INVESTIGATE. VERIFY.

**VERIQ** is a bilingual (**Bangla & English**) AI Information, Web Search, and Evidence Investigation Platform built around a strict editorial principle: **Evidence before conclusions.**

Instead of acting as an ungrounded chatbot, VERIQ separates **live multi-channel retrieval** from **structured analytical synthesis**, preserves original source titles and URLs verbatim, surfaces supporting and contradicting evidence side by side, flags snippet-only or syndicated news clusters, and guards against fabricated dates or unsupported certainty.

---

## Strategic Brand Policy

- **Strict Domain Whitelisting:** Crawling outside the designated allowlist (`crawl_domains`) is strictly prohibited.
- **AI Separation:** AI is used solely for analytical synthesis and report formatting; it holds zero control over crawler routing or URL discovery.
- **Automated Verification:** Mandatory automated SSRF/security filtering (`validatePublicTargetUrlWithDns`, `validate_public_http_url`) and `robots.txt` policy verification execute prior to processing any URL.

---

## Core Capabilities & Features

- **Dual Modes (`Search` + `Investigate`)**:
  - **Web Search**: Fast grounded overview, 3–5 factual takeaways, categorized sources, and publication date verification.
  - **8-Step Evidence Investigation**: Structured report covering Question Analysis, Qualitative Assessment, Supporting Evidence vs. Contradicting Evidence/Limitations, Per-Source Authority & Methodology Evaluation, Evidence Strength & Independence Audit, Interactive Evidence Map, and Follow-Up Investigation Assistant.
- **Bilingual Support (`বাংলা` / `English`)**:
  - Automatic language detection, Bangla-first default UI, and one-click report translation (`/api/investigate/translate`) that preserves original URLs, titles, and source IDs unchanged.
- **Deterministic Relevance & Anti-Noise Pipeline (Phase 2A)**:
  - Query intent classification (`policy_governance`, `health_biomed`, `environment_energy`, `economy_finance`, `science_tech`, `current_events`), deterministic topic/country scoring, DOI + normalized URL + fuzzy headline deduplication, adaptive counter-evidence queries, SSRF host blocking (`isValidPublicHttpUrl`), and **Raw Source Reuse** across Search and Investigation modes.
- **Intent-Routed Institutional Retrieval & Epistemic Calibration (Phase 2B)**:
  - Routes queries dynamically across **OpenAlex**, **CrossRef**, **World Bank WDS & Indicators**, **PubMed / NCBI E-utilities**, **DOAJ**, **Scoped Bangladesh Government (`.gov.bd`) & International Organization RSS**, **Google News RSS**, and **Wikipedia**.
  - Audits shared-story syndication clusters, snippet-only RSS boundaries, missing dates, and deterministic assessment ceiling calibration (`calibrateAssessmentLabel`).
- **Quota & Security Hardening**:
  - Request coalescing, multi-tier TTL caching, rate-paced queues, zero/daily-quota skip guards, fallback model handling, strict origin CORS allowlisting (`ALLOWED_ORIGIN`), per-IP HTTP rate limiting, and secret/path redaction on errors.

---

## Repository Structure

```text
.
├── .github/workflows/
│   ├── ci.yml                  # TypeScript, unit/security/schema/API/Python tests, release checks & build verification
│   ├── deploy-pages.yml        # Opt-in GitHub Pages static frontend build & deploy workflow (manual trigger)
│   └── pg16-verify.yml         # Isolated PostgreSQL 18.7 container runtime, migration, SCRAM & ACL verification (legacy filename)
├── crawler/                    # Phase 1 Python web crawler, extractor, robots/SSRF security & SQLite/PostgreSQL adapters
├── db/
│   ├── migrations/             # PostgreSQL schema migrations (001–005) with advisory locks & weighted FTS
│   └── roles/                  # Least-privilege SCRAM-SHA-256 role provisioning scripts (002–003 & provision_all_roles.sql)
├── docs/
│   ├── DATABASE_BACKUP_AND_RECOVERY.md # PostgreSQL backup, PITR, restore drill & rollback runbook
│   └── HYBRID_DATABASE_SETUP_BN.md # Bilingual setup notes for PostgreSQL & optional SQLite modes
├── public/
│   └── favicon.svg
├── scripts/
│   ├── check-release-readiness.ts # Pre-release secret, gitignore, bundle & workflow hygiene checks
│   ├── hash-admin-password.ts  # Offline scrypt password hash generator for Phase 2 admin auth
│   ├── hash-pg-scram.ts        # Offline RFC 7677 SCRAM-SHA-256 verifier generator for PostgreSQL roles
│   ├── run-migrations.ts       # Fail-closed migration runner with explicit target-host guard & connection-free --dry-run
│   └── verify-pg16.sh          # Real PostgreSQL 18.7 migration, ACL, FTS & backup/restore verification script (legacy filename)
├── server/
│   ├── adminAuth.ts            # Phase 2 admin JWT & timing-safe scrypt authentication
│   ├── cache.ts                # Smart TTL caches, in-flight coalescing & request queues
│   ├── crawlerAdminRoutes.ts   # Authenticated Phase 2 crawler admin API routes
│   ├── crawlerWorkerClient.ts  # Signed HMAC client for separated crawler worker execution
│   ├── gemini.ts               # Server-side Gemini client, retry/fallback & error redaction
│   ├── institutionalSources.ts # World Bank, PubMed, DOAJ & scoped institutional RSS clients
│   ├── investigator.ts         # 8-step investigation engine, translation & assistant
│   ├── phase2Db.ts             # Phase 2 job, audit log & token revocation store (PostgreSQL default & SQLite)
│   ├── postgresAdapter.ts      # Node.js pg pool adapter with TLS validation & redaction
│   ├── search.ts               # Multi-channel grounded search & Raw Source Reuse
│   ├── searchQuality.ts        # Intent classification, relevance scoring, dedup & SSRF guard
│   └── security.ts             # CORS origin allowlist & sliding-window HTTP rate limiter
├── src/
│   ├── components/             # React UI modules (Search, Report, Evidence Map, Assistant)
│   ├── i18n/translations.ts    # Bilingual Bangla / English UI dictionary
│   ├── types/veriq.ts          # Shared TypeScript interfaces
│   └── utils/                  # API URL helper (VITE_API_BASE_URL) & local history storage
├── tests/
│   ├── corpusIntegration.test.ts       # Corpus retrieval integration tests (SQLite & mocked Postgres)
│   ├── crawlerPhase2Api.test.ts        # Phase 2 admin auth, job queue & HMAC security tests
│   ├── crawler_phase1_test.py          # Python crawler robots, SSRF, extraction & SQLite FTS tests
│   ├── crossServiceCompatibility.test.ts # Cross-service Node.js/Python schema & contract tests
│   ├── dbSchemaStatic.test.ts          # Static SQL migration (001–005), role, docker-compose (PG16), PG18 workflow & hygiene checks
│   ├── evidenceIntelligence.test.ts    # Epistemic calibration & evidence analysis unit tests
│   ├── extraction_metadata_test.py     # Python metadata, charset, canonical URL, author & DOI extraction tests
│   ├── frontier_worker_test.py         # Python persistent frontier, leases, retry & worker service tests
│   ├── healthEndpoint.test.ts          # /api/health backend reporting & degraded-state tests
│   ├── migrationSafetyGuard.test.ts    # Migration runner production safety guard & URL decoding tests
│   ├── phase0DbDiagnostic.test.ts      # Phase 0 read-only DB diagnostic guard tests
│   ├── phase2PostgresStore.test.ts     # Phase2PostgresStore & migration runner unit tests (mocked)
│   ├── phase2bSecurity.test.ts         # Phase 2B routing, integrity, CORS & security unit tests
│   ├── postgresLiveIntegration.test.ts # Live loopback PostgreSQL 18.7 Node.js integration tests (pg16-verify.yml)
│   ├── postgresNodeAdapter.test.ts     # PostgresNodeAdapter pool, TLS, transaction & redaction tests
│   ├── postgres_adapter_test.py        # Python PostgresStorageAdapter SQL & parameterization unit tests
│   ├── postgres_live_integration_test.py # Live loopback PostgreSQL 18.7 Python integration tests (pg16-verify.yml)
│   ├── redaction.test.ts               # Secret, DSN, header, JSON & stack-frame redaction tests
│   ├── robots_compliance_test.py       # Python robots.txt parsing, TTL cache & fail-closed tests
│   ├── searchIntegration.test.ts       # Live retrieval integration tests (0 extra Gemini calls)
│   └── searchQuality.test.ts           # Phase 2A relevance, intent, dedup & SSRF unit tests
├── .env.example                # Safe placeholder template for environment variables
├── .gitignore                  # Excludes secrets, SQLite/dump files, build artifacts & node_modules
├── docker-compose.yml          # Optional local PostgreSQL 16 profile (127.0.0.1 bound)
├── index.html
├── metadata.json
├── package-lock.json
├── package.json
├── render.yaml                 # Optional Node.js PaaS backend blueprint (Render)
├── server.ts                   # Express + Vite server entry point (port 3000 default)
├── tsconfig.json
└── vite.config.ts              # Supports configurable VITE_BASE_PATH for subpath hosting
```

---

## Local Installation & Development

### Prerequisites
- **Node.js 20+** (or **Node.js 22**) and `npm`
- A server-side **Gemini API Key**

### Setup

1. **Install dependencies**:
   ```bash
   npm ci
   ```

2. **Configure environment variables**:
   ```bash
   cp .env.example .env
   ```
   Edit `.env` locally (never commit `.env`) and set your `GEMINI_API_KEY`.

3. **Start the development server** (Express API + Vite middleware on port `3000`):
   ```bash
   npm run dev
   ```
   Open `http://localhost:3000`.

---

## Environment Variables

> **Security Rule:** Private credentials (`GEMINI_API_KEY`, `DATABASE_URL`, `DATABASE_URL_READONLY`, `NCBI_CONTACT_EMAIL`) must **only** be configured on the backend server. Never prefix private values with `VITE_`.
>
> **Production Migration Guard Warning:** Never configure `VERIQ_MIGRATION_CONFIRM`, `VERIQ_MIGRATION_ALLOWED_HOST`, `VERIQ_MIGRATION_BLOCKED_HOSTS`, `VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID`, `VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID`, `VERIQ_MIGRATION_LOCK_TIMEOUT_MS`, or `VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS` on **Render Production web or worker services**. These variables are strictly for controlled, manual CLI runs of `scripts/run-migrations.ts` against an explicitly approved non-production database.

| Variable | Scope | Required | Default | Description |
|---|---|---|---|---|
| `GEMINI_API_KEY` | Backend (Private) | Local dev / AI features | — | Server-side API key for Gemini Search & Investigation synthesis (app health starts without it) |
| `ALLOWED_ORIGIN` | Backend (Private) | Split hosting | `""` | Comma-separated allowed frontend origins for CORS (e.g. `https://<user>.github.io`). Use scheme + host only, no path |
| `APP_URL` | Backend (Private) | No | `""` | Public URL of the deployed backend/unified app (also accepted by CORS allowlist) |
| `ENABLE_GEMINI_GROUNDING` | Backend (Private) | No | `false` | Set `"true"` to enable Gemini Google Search Grounding (off by default to protect free-tier quota) |
| `NCBI_CONTACT_EMAIL` | Backend (Private) | No | `""` | Optional maintainer email sent server-side to NCBI E-utilities (PubMed works publicly without a key at <= 3 req/s) |
| `VERIQ_STORAGE_BACKEND` | Backend (Private) | No | `"postgres"` | Storage backend (`"postgres"` default; set `"sqlite"` only for explicit local/offline runs) |
| `DATABASE_URL` | Backend (Private) | Postgres mode / **Migration exec** | — | PostgreSQL connection string (`postgresql://...`). For real migrations, must point to a **direct (non-pooler)** endpoint with explicit `sslmode=verify-full` (or `PGSSLMODE=verify-full`) |
| `PGHOST`, `PGDATABASE` | Backend (Private) | If `DATABASE_URL` unset | — | Standard libpq fallback host and database name used when `DATABASE_URL` is unset (still subject to all migration safety guards) |
| `PGPORT` | Backend (Private) | No | `5432` | Standard libpq port (`1..65535`) used when `DATABASE_URL` is unset |
| `PGUSER`, `PGPASSWORD` | Backend (Private) | Role auth (if `DATABASE_URL` unset) | — | Standard libpq role name and password used when `DATABASE_URL` is unset |
| `PGSSLMODE` | Backend (Private) | **Migration exec** (if DSN omits `sslmode`) | — | For real migration execution, only `verify-full` is permitted (`disable`/`allow`/`prefer`/`no-verify`/`require`/`verify-ca` are rejected; if both DSN `sslmode` and `PGSSLMODE` are set, both must equal `verify-full`) |
| `DATABASE_SSL_REJECT_UNAUTHORIZED` | Backend (Private) | No (forbidden to disable) | — | Must **not** be set to `false`, `0`, or `no`; explicitly rejected by the migration runner and production PostgreSQL adapter |
| `DATABASE_URL_READONLY` | Backend (Private) | No | — | Optional dedicated read-only PostgreSQL DSN for corpus retrieval (fails closed if set but invalid; never falls back to `DATABASE_URL`) |
| `VERIQ_MIGRATION_CONFIRM` | CLI Only (`scripts/run-migrations.ts`) | **Migration exec** | — | **Mandatory.** Must equal `"RUN_MIGRATIONS"` to run migrations (not needed for `--dry-run`). **Never set on Render Production** |
| `VERIQ_MIGRATION_ALLOWED_HOST` | CLI Only (`scripts/run-migrations.ts`) | **Migration exec** | — | **Mandatory.** Exact approved non-production **direct (non-pooler)** bare hostname (no scheme, port, wildcard, path, or credentials). Pooler endpoints are rejected |
| `VERIQ_MIGRATION_BLOCKED_HOSTS` | CLI Only (`scripts/run-migrations.ts`) | **Migration exec** | — | **Mandatory.** Comma-separated bare Production/blocked hostnames explicitly denied (no empty, malformed, or duplicate entries; target must not match) |
| `VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID` | CLI Only (`scripts/run-migrations.ts`) | **Migration exec** | — | **Mandatory.** Exact server-reported `neon.project_id` verified before running any SQL (fails closed if missing or mismatched) |
| `VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID` | CLI Only (`scripts/run-migrations.ts`) | **Migration exec** | — | **Mandatory.** Exact server-reported `neon.branch_id` verified before running any SQL (fails closed if missing or mismatched) |
| `VERIQ_MIGRATION_LOCK_TIMEOUT_MS` | CLI Only (`scripts/run-migrations.ts`) | **Migration exec** | — | **Mandatory.** Positive safe integer in milliseconds (`1..300000`; e.g., `5000`). Always applied and `RESET` after run |
| `VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS` | CLI Only (`scripts/run-migrations.ts`) | **Migration exec** | — | **Mandatory.** Positive safe integer in milliseconds (`1..3600000`; e.g., `60000`). Always applied and `RESET` after run |
| `PORT` | Backend (Server) | No | `3000` | HTTP listen port |
| `NODE_ENV` | Backend (Server) | Production | `development` | Set `"production"` to serve prebuilt `dist/` assets (migration runner internally enforces production-mode TLS regardless of shell `NODE_ENV`) |
| `VITE_API_BASE_URL` | Frontend (Public) | Split hosting | `""` | Public backend origin URL baked into static frontend (e.g. `https://veriq-api.onrender.com`). Leave empty for unified hosting |
| `VITE_BASE_PATH` | Frontend (Public) | Subpath hosting | `"/"` | Public asset base path (e.g. `"/veriq/"` for GitHub Pages project sites) |

> **Connection-free dry-run:** `node --import tsx scripts/run-migrations.ts --dry-run` requires **none** of the database, TLS, confirmation, host allowlist/blocklist, Neon identity, or timeout variables above — it opens zero database connections and runs static SQL checks only.  
> See `.env.example` for optional TLS CA/cert overrides (`DATABASE_SSL_CA`, `DATABASE_SSL_CA_FILE`, `PGSSLROOTCERT`, `PGSSLCERT`, `PGSSLKEY`), explicit local SQLite overrides (`CRAWLER_DATA_DIR`, `VERIQ_SQLITE_PATH`), local Docker Postgres bootstrap vars (`POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `VERIQ_PG_PORT`), Phase 2 admin auth (`ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, `JWT_SECRET`), crawler worker (`CRAWLER_WORKER_URL`, `CRAWLER_WORKER_HMAC_SECRET`), and offline SCRAM role-provisioning verifier variables.

---

## Testing & Verification

```bash
# 1. TypeScript type check
npm run lint

# 2. Validate PostgreSQL verification shell script syntax
bash -n scripts/verify-pg16.sh

# 3. Connection-free static SQL migration check (never opens a DB connection)
node --import tsx scripts/run-migrations.ts --dry-run

# 4. Offline unit, security, schema, migration guard, adapter & API tests (13 files)
npx tsx --test \
  tests/searchQuality.test.ts \
  tests/phase2bSecurity.test.ts \
  tests/dbSchemaStatic.test.ts \
  tests/crawlerPhase2Api.test.ts \
  tests/phase0DbDiagnostic.test.ts \
  tests/redaction.test.ts \
  tests/postgresNodeAdapter.test.ts \
  tests/corpusIntegration.test.ts \
  tests/crossServiceCompatibility.test.ts \
  tests/evidenceIntelligence.test.ts \
  tests/healthEndpoint.test.ts \
  tests/migrationSafetyGuard.test.ts \
  tests/phase2PostgresStore.test.ts

# 5. Python crawler, worker, metadata, robots & adapter offline tests (excludes live Postgres integration test)
python3 -m unittest \
  tests/crawler_phase1_test.py \
  tests/frontier_worker_test.py \
  tests/postgres_adapter_test.py \
  tests/extraction_metadata_test.py \
  tests/robots_compliance_test.py -v

# 6. Live institutional & grounded search integration tests (requires internet; 0 Gemini calls)
npx tsx --test tests/searchIntegration.test.ts

# 7. Production frontend build (root hosting) & automated release-readiness audit
npm run build
npm run release:check -- --require-dist

# 8. Production server start (after npm run build)
npm start
```

---

### Phase 2.3C — Database Governance & Historical Recovery (বাংলা সারসংক্ষেপ)

VERIQ-এর Phase 2.3C হলো Database Governance, Historical Recovery, Evidence Reconciliation এবং Migration Readiness-সংক্রান্ত ডকুমেন্টেশন পর্যায় (`docs/PHASE23C_*.md`)। এখানে অন্তর্ভুক্ত রয়েছে:
- Approved Database Design Specification (`docs/PHASE23C_APPROVED_DESIGN_SPECIFICATION.md`)
- Evidence & Gap Register (`docs/PHASE23C_EVIDENCE_AND_GAP_REGISTER.md`)
- Historical Recovery Report (`docs/PHASE23C_HISTORICAL_RECOVERY_REPORT.md`)
- Missing Files Recovery Report (`docs/PHASE23C_MISSING_FILES_RECOVERY_REPORT.md`)
- Neon Database Reconciliation (`docs/PHASE23C_NEON_RECONCILIATION_REPORT.md`)
- Migration History Audit (`docs/PHASE23C_NEON_MIGRATION_HISTORY_AUDIT.md`)
- Permission & Trigger Audit (`docs/PHASE23C_NEON_PERMISSION_AND_TRIGGER_AUDIT.md`)
- RPC ও Index Reference (`docs/PHASE23C_RPC_REFERENCE.md`, `docs/PHASE23C_INDEX_REFERENCE.md`)
- Rollback & Fail-safe Plan (`docs/PHASE23C_ROLLBACK_AND_FAILSAFE_PLAN.md`)

### PostgreSQL 18.7 Schema, Migration Guard & Security Verification
- Offline SQL & role static checks run automatically in `tests/dbSchemaStatic.test.ts`, and migration safety guard tests run in `tests/migrationSafetyGuard.test.ts`.
- Full live PostgreSQL 18.7 migration (`001`–`005`), `SCRAM-SHA-256` authentication, least-privilege ACL (`veriq_crawler_rw`, `veriq_api_ro`, `veriq_api_admin`), weighted FTS, concurrency lock, and `pg_dump`/`pg_restore` verification runs inside GitHub Actions via `.github/workflows/pg16-verify.yml` (`scripts/verify-pg16.sh`; legacy `pg16` filenames retained for compatibility).
- `scripts/run-migrations.ts` (`npm run db:migrate`) is **fail-closed** and refuses to open a database connection unless **all** Phase 3E mandatory guards are set and valid:
  - `DATABASE_URL` (or `PGHOST` + `PGDATABASE` with optional `PGPORT`/`PGUSER`/`PGPASSWORD`) pointing to a **direct (non-pooler)** endpoint with explicit `sslmode=verify-full` (or `PGSSLMODE=verify-full`). Weaker/insecure/duplicate TLS modes, `ssl=false|0|no|off|no-verify`, `uselibpqcompat=true|1|yes`, and `DATABASE_SSL_REJECT_UNAUTHORIZED=false|0|no` are rejected.
  - `VERIQ_MIGRATION_CONFIRM=RUN_MIGRATIONS`
  - `VERIQ_MIGRATION_ALLOWED_HOST` (exact approved non-production direct bare hostname; pooler hostnames are rejected)
  - `VERIQ_MIGRATION_BLOCKED_HOSTS` (mandatory non-empty comma-separated Production/blocked bare hostnames; no empty, malformed, or duplicate entries)
  - `VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID` and `VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID` (mandatory; verified server-side via `neon.project_id` and `neon.branch_id` before any migration SQL runs)
  - `VERIQ_MIGRATION_LOCK_TIMEOUT_MS` (`1..300000`) and `VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS` (`1..3600000`) (mandatory positive safe integers; always applied after identity verification and `RESET` on cleanup)
  - `--dry-run` is completely connection-free and performs static SQL checks only.
  - On migration failure, the runner issues `ROLLBACK;`, reports version/filename/SQLSTATE/rollback status with secret redaction, and destroys the client if rollback or timeout reset fails.

### Manual-Only Migration Policy & Execution Boundaries
- **No automatic migrations:** VERIQ does **not** run database migrations automatically during builds, server startup (`server.ts` / `server/phase2Db.ts`), or Render deployments (`render.yaml` has no `preDeployCommand`).
- **CI dry-run does not touch Neon:** `.github/workflows/ci.yml` executes `node --import tsx scripts/run-migrations.ts --dry-run` only (zero database connections).
- **Docker verification is disposable and local:** `.github/workflows/pg16-verify.yml` runs against a temporary ephemeral `postgres:18.7-alpine` container destroyed when the job finishes — it does not migrate Neon.
- **Separate explicit authorizations required:** Running migrations on a **Neon Test Branch** and running migrations on **Neon Production** are separate decisions, each requiring explicit approval. **Production migration is NOT currently authorized.**
- **Never set migration variables on Render Production:** Keep all `VERIQ_MIGRATION_*` variables strictly out of Render runtime services.

### Beginner-Friendly Migration Preparation Guide
Before anyone runs a real database migration on an approved **Neon Test Branch**:
1. **Confirm the branch safely (read-only first):** Check in the Neon Console which branch is Test vs Production, and run the read-only audit script (`db/audit/neon_test_branch_readonly_audit.sql` Block A) with `psql -v ON_ERROR_STOP=1` to confirm what already exists in the database.
2. **Create recoverable backups:** Follow `docs/DATABASE_BACKUP_AND_RECOVERY.md` to take a Neon branch snapshot, capture an external `pg_dump -Fc` backup from the direct endpoint, generate and verify its SHA-256 checksum, and inspect the archive TOC (`pg_restore --list`).
3. **Run the safe offline check:** Execute `node --import tsx scripts/run-migrations.ts --dry-run` locally to confirm migration files `001`–`005` pass static checks with zero database connections.
4. **Prepare a direct non-pooler connection and all mandatory guards:** Obtain the Test Branch's direct (non-pooler) hostname with `sslmode=verify-full`, the Production direct and pooler hostnames for `VERIQ_MIGRATION_BLOCKED_HOSTS`, the exact Neon Project ID and Test Branch ID, and explicit positive timeouts (`VERIQ_MIGRATION_LOCK_TIMEOUT_MS=5000`, `VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS=60000`).
5. **Get explicit approval before running:** Export those variables only in your temporary local shell (never save them in `.env` or Git), set `VERIQ_MIGRATION_CONFIRM=RUN_MIGRATIONS`, and run `npm run db:migrate` only after explicit sign-off.
6. **Verify afterwards:** Re-run the read-only audit to confirm `001`–`005` in `public.schema_migrations`, provision least-privilege roles via `db/roles/provision_all_roles.sql`, and verify Render Test `/api/health`. Do not touch Production.

### Additional Runtime & Tooling Notes
- Optional Python PostgreSQL dependencies are declared in `requirements.txt` (`psycopg[binary]`, `psycopg-pool`).
- Runtime storage selection routes through `VERIQ_STORAGE_BACKEND` (default `postgres`; explicit `sqlite` is available for local development/testing). Selecting `postgres` requires a valid `DATABASE_URL` and fails closed without falling back to SQLite. Node.js Phase 2 admin/audit persistence (`server/phase2Db.ts`) supports both `Phase2PostgresStore` and SQLite. In the Python crawler worker (`crawler/worker.py`), startup/heartbeat maintenance and `GET /health` work with both SQLite and PostgreSQL adapters, whereas PostgreSQL job-queue execution (`run_crawl_job`) intentionally fails closed with `POSTGRES_JOB_LIFECYCLE_UNSUPPORTED` until full `crawl_jobs`/`audit_logs` lifecycle support is implemented.
- Backup, restore drill, SHA-256 checksum verification, and rollback procedures are documented in `docs/DATABASE_BACKUP_AND_RECOVERY.md`.
- Generate PostgreSQL `SCRAM-SHA-256` verifiers offline via `npx tsx scripts/hash-pg-scram.ts` (see `docs/HYBRID_DATABASE_SETUP_BN.md`).

---

## Production Deployment

Because **GitHub Pages** hosts static files only and cannot run Express or protect `GEMINI_API_KEY`, production deployment uses a **split architecture** (or a single unified Node.js host):

### Option 1: Unified Node.js Deployment (Single Server)
Deploy the full repository to any Node.js host (Cloud Run, Render, Railway, Fly.io, VPS):
- Build command: `npm ci && npm run build`
- Start command: `npm start`
- Environment variables: `NODE_ENV=production`, `GEMINI_API_KEY=<your-key>`
- Leave `VITE_API_BASE_URL` empty and `VITE_BASE_PATH=/`.

### Option 2: GitHub Pages (Frontend) + Independent Node.js Backend
1. **Deploy the Express Backend** (e.g., via `render.yaml` on Render, or Railway / Cloud Run / Fly.io):
   - Build command: `npm ci && npm run build`
   - Start command: `npm start`
   - Health check path: `/api/health`
   - Set environment variables:
     - `NODE_ENV=production`
     - `GEMINI_API_KEY=<your-server-key>`
     - `ALLOWED_ORIGIN=https://<your-github-username>.github.io` *(origin only — do NOT include `/<repo-name>/`)*
2. **Configure GitHub Pages for the Frontend (Opt-In Manual Trigger)**:
   - In your **public** GitHub repository, open **Settings > Pages** and set **Source** to **GitHub Actions**.
   - Open **Settings > Secrets and variables > Actions > Variables** and add:
     - `ENABLE_GITHUB_PAGES` = `true` *(required safety gate; auto-deploy on `push` is disabled)*
     - `VITE_API_BASE_URL` = `https://<your-backend-domain>`
     - *(Optional)* `VITE_BASE_PATH` = `/` only if deploying to a custom root domain; otherwise `.github.workflows/deploy-pages.yml` automatically uses `/<repo-name>/`.
   - Trigger **Deploy VERIQ Frontend to GitHub Pages** manually from the **Actions** tab (`workflow_dispatch`).
