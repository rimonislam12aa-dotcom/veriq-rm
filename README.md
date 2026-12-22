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
> **Production Migration Guard Warning:** Never configure `VERIQ_MIGRATION_CONFIRM`, `VERIQ_MIGRATION_ALLOWED_HOST`, `VERIQ_MIGRATION_BLOCKED_HOSTS`, `VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID`, or `VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID` on **Render Production web or worker services**. These variables are strictly for controlled, manual CLI runs of `scripts/run-migrations.ts` against an explicitly approved non-production database.

| Variable | Scope | Required | Default | Description |
|---|---|---|---|---|
| `GEMINI_API_KEY` | Backend (Private) | **Yes** | — | Server-side API key for Gemini Search & Investigation synthesis |
| `ALLOWED_ORIGIN` | Backend (Private) | Split hosting | `""` | Comma-separated allowed frontend origins for CORS (e.g. `https://<user>.github.io`). Use scheme + host only, no path |
| `APP_URL` | Backend (Private) | No | `""` | Public URL of the deployed backend/unified app (also accepted by CORS allowlist) |
| `ENABLE_GEMINI_GROUNDING` | Backend (Private) | No | `false` | Set `"true"` to enable Gemini Google Search Grounding (off by default to protect free-tier quota) |
| `NCBI_CONTACT_EMAIL` | Backend (Private) | No | `""` | Optional maintainer email sent server-side to NCBI E-utilities (PubMed works publicly without a key at <= 3 req/s) |
| `VERIQ_STORAGE_BACKEND` | Backend (Private) | No | `"postgres"` | Storage backend (`"postgres"` default; set `"sqlite"` only for explicit local/offline runs) |
| `DATABASE_URL` | Backend (Private) | Postgres mode | — | PostgreSQL connection string (`postgresql://...`; alternative standard `PGHOST`/`PGPORT`/`PGDATABASE`/`PGUSER`/`PGPASSWORD`/`PGSSLMODE` vars also supported) |
| `DATABASE_URL_READONLY` | Backend (Private) | No | — | Optional dedicated read-only PostgreSQL DSN for corpus retrieval (fails closed if set but invalid; never falls back to `DATABASE_URL`) |
| `VERIQ_MIGRATION_CONFIRM` | CLI Only (`scripts/run-migrations.ts`) | Migration exec | — | Must equal `"RUN_MIGRATIONS"` to run migrations (not needed for `--dry-run`). **Never set on Render Production web/worker services** |
| `VERIQ_MIGRATION_ALLOWED_HOST` | CLI Only (`scripts/run-migrations.ts`) | Migration exec | — | Exact approved non-production bare Test DB hostname (no scheme, port, wildcard, path, or credentials). **Never set on Render Production web/worker services** |
| `VERIQ_MIGRATION_BLOCKED_HOSTS` | CLI Only (`scripts/run-migrations.ts`) | No | `""` | Optional comma-separated hostnames explicitly denied by the migration runner |
| `VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID` | CLI Only (`scripts/run-migrations.ts`) | No | `""` | Optional exact server-reported `neon.project_id` check before running migrations |
| `VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID` | CLI Only (`scripts/run-migrations.ts`) | No | `""` | Optional exact server-reported `neon.branch_id` check before running migrations |
| `PORT` | Backend (Server) | No | `3000` | HTTP listen port |
| `NODE_ENV` | Backend (Server) | Production | `development` | Set `"production"` to serve prebuilt `dist/` assets |
| `VITE_API_BASE_URL` | Frontend (Public) | Split hosting | `""` | Public backend origin URL baked into static frontend (e.g. `https://veriq-api.onrender.com`). Leave empty for unified hosting |
| `VITE_BASE_PATH` | Frontend (Public) | Subpath hosting | `"/"` | Public asset base path (e.g. `"/veriq/"` for GitHub Pages project sites) |

> See `.env.example` for optional `PG*` connection params, TLS CA overrides (`DATABASE_SSL_CA`, `DATABASE_SSL_CA_FILE`), Phase 2 admin auth (`ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, `JWT_SECRET`), crawler worker (`CRAWLER_WORKER_URL`, `CRAWLER_WORKER_HMAC_SECRET`), and offline SCRAM role-provisioning verifier variables.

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
- `scripts/run-migrations.ts` (`npm run db:migrate`) is fail-closed by default and refuses to open a database connection unless `VERIQ_MIGRATION_CONFIRM=RUN_MIGRATIONS` and an exact approved non-production `VERIQ_MIGRATION_ALLOWED_HOST` are set (optional additional guards: `VERIQ_MIGRATION_BLOCKED_HOSTS`, `VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID`, `VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID`). `--dry-run` is completely connection-free and performs static checks only. Never configure these migration guard variables on Render runtime services or enable automatic migrations on startup.
- Optional Python PostgreSQL dependencies are declared in `requirements.txt` (`psycopg[binary]`, `psycopg-pool`).
- Runtime storage selection routes through `VERIQ_STORAGE_BACKEND` (default `postgres`; explicit `sqlite` is available for local development/testing). Selecting `postgres` requires a valid `DATABASE_URL` and fails closed without falling back to SQLite. Node.js Phase 2 admin/audit persistence (`server/phase2Db.ts`) supports both `Phase2PostgresStore` and SQLite. In the Python crawler worker (`crawler/worker.py`), startup/heartbeat maintenance and `GET /health` work with both SQLite and PostgreSQL adapters, whereas PostgreSQL job-queue execution (`run_crawl_job`) intentionally fails closed with `POSTGRES_JOB_LIFECYCLE_UNSUPPORTED` until full `crawl_jobs`/`audit_logs` lifecycle support is implemented.
- Backup, restore drill, and rollback procedures are documented in `docs/DATABASE_BACKUP_AND_RECOVERY.md`.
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
