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
│   └── pg16-verify.yml         # Isolated PostgreSQL 16 container runtime, migration, SCRAM & ACL verification
├── crawler/                    # Phase 1 Python web crawler, extractor, robots/SSRF security & SQLite storage
├── db/
│   ├── migrations/             # PostgreSQL 16 schema migrations (001–003) with advisory locks & weighted FTS
│   └── roles/                  # Least-privilege SCRAM-SHA-256 role provisioning scripts (002–003)
├── docs/
│   └── HYBRID_DATABASE_SETUP_BN.md # Bilingual setup notes for SQLite default & PostgreSQL 16 verification
├── public/
│   └── favicon.svg
├── scripts/
│   ├── check-release-readiness.ts # Pre-release secret, gitignore, bundle & workflow hygiene checks
│   ├── hash-admin-password.ts  # Offline scrypt password hash generator for Phase 2 admin auth
│   ├── hash-pg-scram.ts        # Offline RFC 7677 SCRAM-SHA-256 verifier generator for PostgreSQL roles
│   └── verify-pg16.sh          # Real PostgreSQL 16 migration, ACL, FTS & backup/restore verification script
├── server/
│   ├── adminAuth.ts            # Phase 2 admin JWT & timing-safe scrypt authentication
│   ├── cache.ts                # Smart TTL caches, in-flight coalescing & request queues
│   ├── crawlerAdminRoutes.ts   # Authenticated Phase 2 crawler admin API routes
│   ├── crawlerWorkerClient.ts  # Signed HMAC client for separated crawler worker execution
│   ├── gemini.ts               # Server-side Gemini client, retry/fallback & error redaction
│   ├── institutionalSources.ts # World Bank, PubMed, DOAJ & scoped institutional RSS clients
│   ├── investigator.ts         # 8-step investigation engine, translation & assistant
│   ├── phase2Db.ts             # Phase 2 SQLite job, audit log & token revocation store
│   ├── search.ts               # Multi-channel grounded search & Raw Source Reuse
│   ├── searchQuality.ts        # Intent classification, relevance scoring, dedup & SSRF guard
│   └── security.ts             # CORS origin allowlist & sliding-window HTTP rate limiter
├── src/
│   ├── components/             # React UI modules (Search, Report, Evidence Map, Assistant)
│   ├── i18n/translations.ts    # Bilingual Bangla / English UI dictionary
│   ├── types/veriq.ts          # Shared TypeScript interfaces
│   └── utils/                  # API URL helper (VITE_API_BASE_URL) & local history storage
├── tests/
│   ├── crawlerPhase2Api.test.ts    # Phase 2 admin auth, job queue & HMAC security tests
│   ├── crawler_phase1_test.py      # Python crawler robots, SSRF, extraction & SQLite FTS tests
│   ├── dbSchemaStatic.test.ts      # Static PostgreSQL 16 migration, role, workflow & hygiene checks
│   ├── phase2bSecurity.test.ts     # Phase 2B routing, integrity, CORS & security unit tests
│   ├── searchIntegration.test.ts   # Live retrieval integration tests (0 extra Gemini calls)
│   └── searchQuality.test.ts       # Phase 2A relevance, intent, dedup & SSRF unit tests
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

> **Security Rule:** Private credentials (`GEMINI_API_KEY`, `NCBI_CONTACT_EMAIL`) must **only** be configured on the backend server. Never prefix private values with `VITE_`.

| Variable | Scope | Required | Default | Description |
|---|---|---|---|---|
| `GEMINI_API_KEY` | Backend (Private) | **Yes** | — | Server-side API key for Gemini Search & Investigation synthesis |
| `ALLOWED_ORIGIN` | Backend (Private) | Split hosting | `""` | Comma-separated allowed frontend origins for CORS (e.g. `https://<user>.github.io`). Use scheme + host only, no path |
| `APP_URL` | Backend (Private) | No | `""` | Public URL of the deployed backend/unified app (also accepted by CORS allowlist) |
| `ENABLE_GEMINI_GROUNDING` | Backend (Private) | No | `false` | Set `"true"` to enable Gemini Google Search Grounding (off by default to protect free-tier quota) |
| `NCBI_CONTACT_EMAIL` | Backend (Private) | No | `""` | Optional maintainer email sent server-side to NCBI E-utilities (PubMed works publicly without a key at <= 3 req/s) |
| `PORT` | Backend (Server) | No | `3000` | HTTP listen port |
| `NODE_ENV` | Backend (Server) | Production | `development` | Set `"production"` to serve prebuilt `dist/` assets |
| `VITE_API_BASE_URL` | Frontend (Public) | Split hosting | `""` | Public backend origin URL baked into static frontend (e.g. `https://veriq-api.onrender.com`). Leave empty for unified hosting |
| `VITE_BASE_PATH` | Frontend (Public) | Subpath hosting | `"/"` | Public asset base path (e.g. `"/veriq/"` for GitHub Pages project sites) |

---

## Testing & Verification

```bash
# 1. TypeScript type check
npm run lint

# 2. Validate PostgreSQL 16 verification shell script syntax
bash -n scripts/verify-pg16.sh

# 3. Offline unit, security, schema & Phase 2 API tests (deterministic)
npx tsx --test tests/searchQuality.test.ts tests/phase2bSecurity.test.ts tests/dbSchemaStatic.test.ts tests/crawlerPhase2Api.test.ts

# 4. Python crawler Phase 1 unit & local SQLite FTS tests
python3 -m unittest tests/crawler_phase1_test.py -v

# 5. Live institutional & grounded search integration tests (requires internet; 0 Gemini calls)
npx tsx --test tests/searchIntegration.test.ts

# 6. Production frontend build (root hosting) & automated release-readiness audit
npm run build
npm run release:check -- --require-dist

# 7. Production server start (after npm run build)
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

### PostgreSQL 16 Schema & Security Verification
- Offline SQL & role static checks run automatically in `tests/dbSchemaStatic.test.ts`.
- Full live PostgreSQL 16 migration (`001`–`003`), `SCRAM-SHA-256` authentication, least-privilege ACL (`veriq_crawler_rw`, `veriq_api_ro`, `veriq_api_admin`), weighted FTS, concurrency lock, and `pg_dump`/`pg_restore` verification runs inside GitHub Actions via `.github/workflows/pg16-verify.yml` (`scripts/verify-pg16.sh`).
- Optional Python PostgreSQL dependencies are declared in `requirements.txt` (`psycopg[binary]`, `psycopg-pool`).
- Worker storage selection (`crawler/worker.py`) routes through `create_storage_adapter` using `VERIQ_STORAGE_BACKEND` (default `sqlite`). Selecting `postgres` requires a valid `DATABASE_URL` and fails closed without falling back to SQLite; `CrawlerWorkerService` startup/heartbeat maintenance and `GET /health` work with both SQLite and PostgreSQL adapters, whereas `run_crawl_job` job-queue (`crawl_jobs`) and Node.js Phase 2 admin/audit persistence (`server/phase2Db.ts`) currently remain SQLite-backed.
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
