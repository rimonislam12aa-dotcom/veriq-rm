# VERIQ Render API Secrets & Production Environment Guide

This guide documents the verified environment variables, PostgreSQL role separation, fail-closed error semantics, and health-check contract for running VERIQ (`veriq-backend` in `render.yaml`) safely on Render and compatible Node.js hosts.

> **Server-Only Guarantee:** All database URLs, HMAC peppers, admin password hashes, JWT signing keys, and SMTP credentials are strictly server-side (`process.env`). Only non-secret build-time UI routing options (`VITE_API_BASE_URL`, `VITE_BASE_PATH`) are exposed to client bundles.

---

## 1. Environment Variables by Classification

### A. Required for VERIQ API Key Security
| Variable | Required? | Purpose | Security & Restart Notes |
| :--- | :--- | :--- | :--- |
| `VERIQ_API_KEY_PEPPER` | **Required for API keys** (unless `VERIQ_API_KEY_PEPPER_V<N>` is set for the active version) | Server-only secret used to compute HMAC-SHA-256 digests (`secret_hmac_sha256`) of API key secrets | Minimum `32` high-entropy chars; rejects placeholder substrings (`change_me`, `your_`, `my_`, `placeholder`, `example_pepper`, `default_pepper`, `todo`, `replace_`, `example_`, `dev-secret`, `secret123`, `password`, `admin123`). Restart/redeploy required. |
| `VERIQ_API_KEY_PEPPER_VERSION` | Optional (defaults `'1'`, declared in `render.yaml`) | Active integer pepper key version (`1..1000`) stamped on newly issued/rotated keys | Increment during pepper rotation alongside `VERIQ_API_KEY_PEPPER_V<N>`. Restart/redeploy required. |
| `VERIQ_API_KEY_PEPPER_V<N>` (e.g. `VERIQ_API_KEY_PEPPER_V1`, `VERIQ_API_KEY_PEPPER_V2`) | Optional (required for zero-downtime pepper rotation) | Version-specific HMAC pepper checked before `VERIQ_API_KEY_PEPPER` (`server/services/api/apiAuth.ts`) | Must be `>= 32` non-placeholder chars with integer suffix `1..1000`. Keeps existing `pepper_version = 1` credentials verifiable after bumping `VERIQ_API_KEY_PEPPER_VERSION=2`. Restart/redeploy required. |
| `VERIQ_API_CREDENTIAL_RPM_CAP` | Optional | Upper bound for per-credential requests per minute on top of organization RPM | Positive integer; omit for no per-credential cap. Restart/redeploy required. |

### B. Required for PostgreSQL Database Connectivity (Least-Privilege Isolation)
| Variable | Required? | Purpose | Security & Restart Notes |
| :--- | :--- | :--- | :--- |
| `VERIQ_STORAGE_BACKEND` | **Required (`postgres`)** | Selects PostgreSQL storage across services (`sqlite` is for offline/local tests only) | Set to `postgres` in `render.yaml`. Restart/redeploy required. |
| `DATABASE_URL` | **Required** | Primary application PostgreSQL DSN (`veriq_crawler_rw` / app store) for crawler jobs, admin store, events, and corpus ingestion | Must enforce TLS (`?sslmode=verify-full`); or provide standard libpq `PGHOST`, `PGDATABASE`, `PGPORT`, `PGUSER`, `PGPASSWORD`. Restart/redeploy required. |
| `PGSSLMODE` | **Required (`verify-full`)** | Enforces verified TLS for PostgreSQL connections | Declared as `verify-full` in `render.yaml`; insecure modes (`disable`, `no-verify`) are rejected in production. Restart/redeploy required. |
| `VERIQ_API_CONTROL_PLANE_DATABASE_URL` | **Required on Postgres** | Dedicated control-plane DSN using the **`veriq_api_control_plane`** role (user accounts, sessions, org memberships, `/api/v1/keys*`) | Must include `?sslmode=verify-full`; must be distinct in both DSN and database username from `VERIQ_API_GATEWAY_DATABASE_URL`; never falls back to `DATABASE_URL`. Restart/redeploy required. |
| `VERIQ_API_GATEWAY_DATABASE_URL` | **Required on Postgres for Developer API** | Dedicated gateway DSN using the **`veriq_api_gateway`** role (runtime API key lookup, distributed rate limiting, usage metering, tenant evidence storage) | Must include `?sslmode=verify-full`; never falls back to `DATABASE_URL` or control-plane DSN. **In `NODE_ENV=production`, distributed rate limiting fails closed (`503 API_RATE_LIMIT_BACKEND_UNAVAILABLE` / `503 API_AUTH_STORE_UNAVAILABLE`) if unset.** Restart/redeploy required. |
| `DATABASE_URL_HISTORY` | **Required on Postgres for History & Threads** | Dedicated history DSN using the **`veriq_api_history`** role (`postgresql://veriq_api_history:PASSWORD@HOST:5432/DBNAME?sslmode=verify-full`) for anonymous `/api/history`, `/api/threads`, and `/api/sessions` | Declared in `render.yaml` (`sync: false`). **Production (`NODE_ENV=production`) ignores `ALLOW_SHARED_HISTORY_DATABASE_URL` and never falls back to `DATABASE_URL`.** Restart/redeploy required. |
| `DATABASE_URL_READONLY` | Optional | Dedicated read-only DSN (`veriq_api_ro`) for corpus retrieval and `/api/health` readiness probe | Include `?sslmode=verify-full`. Restart/redeploy required. |
| `VERIQ_API_CONTROL_PLANE_REQUIRED_DB_ROLE`, `VERIQ_API_GATEWAY_REQUIRED_DB_ROLE`, `HISTORY_REQUIRED_DB_ROLE` | Optional | Override expected role checks (production defaults: `veriq_api_control_plane`, `veriq_api_gateway`, `veriq_api_history`) | Privileged/unrelated roles (such as `postgres`, `neondb_owner`, `veriq_admin`) are rejected. Restart/redeploy required. |

### C. Required for Optional AI Provider & External Data Integrations
| Variable | Required? | Purpose | Notes |
| :--- | :--- | :--- | :--- |
| `GEMINI_API_KEY` | Optional | Enables Gemini-assisted narrative synthesis, AI web search, translation, and assistant chat | Core Evidence Engine (`/api/v1/evidence/*`, `/api/v1/workflow/investigate`) executes deterministically without it. Restart/redeploy required. |
| `ENABLE_GEMINI_GROUNDING` | Optional (`'false'` default) | Enables Gemini Search Grounding when `'true'` | Declared in `render.yaml`. Restart/redeploy required. |
| `NCBI_CONTACT_EMAIL` | Optional | Contact email sent to PubMed E-utilities | Declared in `render.yaml` (`sync: false`). Restart/redeploy required. |
| `NCBI_API_KEY` | Optional | PubMed E-utilities API key (reduces rate-limit delay from `380ms` to `120ms`) | Server-side only (`server/institutionalSources.ts`). Restart/redeploy required. |

### D. Optional SMTP & Error Alert Configuration
| Variable | Required? | Purpose | Notes |
| :--- | :--- | :--- | :--- |
| `VERIQ_ERROR_ALERT_ENABLED` | Optional (`'false'` default) | Master toggle (`'true'`) for error email alerting | Requires SMTP fields below when `'true'`. Restart/redeploy required. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `VERIQ_ALERT_EMAIL_FROM`, `VERIQ_ALERT_EMAIL_TO` | Optional (required if alerts enabled) | Outbound SMTP relay credentials (`587` STARTTLS or `465` implicit TLS) and sender/recipient addresses | Never expose `SMTP_PASS` to logs or client config. Restart/redeploy required. |
| `VERIQ_SERVICE_NAME`, `SMTP_CONNECTION_TIMEOUT_MS`, `SMTP_SEND_TIMEOUT_MS`, `VERIQ_ERROR_ALERT_COOLDOWN_MS`, `VERIQ_ERROR_ALERT_RATE_LIMIT_MAX`, `VERIQ_ERROR_ALERT_RATE_LIMIT_WINDOW_MS`, `VERIQ_ERROR_ALERT_MAX_QUEUE` | Optional | Service label and alert queue/cooldown/timeout tuning | Safe built-in defaults exist. Restart/redeploy required. |
| `VERIQ_ERROR_ALERT_TEST_ENABLED`, `VERIQ_ALERT_TEST_TOKEN` | Optional (diagnostic only) | Gates `POST /api/internal/alerts/test` in production (`token >= 16` chars) | Keep unset during normal production operation. |

### E. Core Runtime, Auth & Existing Variables That Must Remain Unchanged
| Variable | Required? | Purpose | Notes |
| :--- | :--- | :--- | :--- |
| `NODE_ENV` | **Required (`production`)** | Enforces TLS, `Secure` cookies, distributed rate limiting, and strict CORS | Declared in `render.yaml`. Restart/redeploy required. |
| `PORT` | **Required (Render-managed)** | HTTP listening port (defaults `3000` locally) | Automatically injected by Render. |
| `APP_URL`, `ALLOWED_ORIGIN` | **Required** | Canonical backend URL and comma-separated allowed CORS origins (wildcard `*` rejected in prod) | Declared in `render.yaml` (`sync: false`). Restart/redeploy required. |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, `JWT_SECRET`, `JWT_EXPIRES_IN_SEC` | **Required** | Phase 2 Admin authentication (`scrypt$...` password hash, `>= 32`-char `JWT_SECRET`, `900`s TTL) | Declared in `render.yaml`. Restart/redeploy required. |
| `STRICT_ENV_VALIDATION` | **Required (`false` default)** | Keep `'false'` (or `'true'` only when all admin credentials are set) | Declared in `render.yaml`. Restart/redeploy required. |
| `CRAWLER_WORKER_URL`, `CRAWLER_WORKER_HMAC_SECRET` | Optional | Remote Python crawler worker HTTPS endpoint and `>= 32`-char HMAC secret | Declared in `render.yaml` (`sync: false`). |
| `VERIQ_HISTORY_ACCOUNT_OWNERSHIP_ENABLED` | Optional | Enables account-linked history ownership (`'true'` only after Migration `016` + Role `009`) | Restart/redeploy required. |
| `VERIQ_USER_SESSION_TTL_SEC`, `VERIQ_EMAIL_VERIFY_TTL_SEC`, `VERIQ_PASSWORD_RESET_TTL_SEC`, `VERIQ_AUTH_ARGON2_MEMORY_KIB`, `VERIQ_AUTH_ARGON2_ITERATIONS`, `ALLOW_CROSS_SITE_USER_COOKIE`, `HISTORY_SESSION_TTL_DAYS`, `HISTORY_SESSION_MAX_LIFETIME_DAYS`, `HISTORY_MAX_ENTRIES_PER_SESSION`, `ALLOW_CROSS_SITE_HISTORY_COOKIE`, `SHUTDOWN_FORCE_EXIT_MS` | Optional | Existing session TTL, Argon2id, cookie, and graceful-shutdown settings | Safe built-in defaults exist. |

> **CLI-Only Variables (Never Set on Render Production Web Service):** `VERIQ_MIGRATION_*`, `ADMIN_DIRECT_DATABASE_URL`, `VERIQ_HISTORY_LIVE_*`, `VERIQ_AUTH_DIAG_CONFIRM`, `VERIQ_SQLITE_PATH`, `CRAWLER_DATA_DIR`, and `ALLOW_SHARED_HISTORY_DATABASE_URL`.

---

## 2. Generating a Production `VERIQ_API_KEY_PEPPER`

Generate at least 32 bytes (64 hex chars or base64url) offline:

```bash
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

Do **not** use placeholder substrings (`change_me`, `your_`, `my_`, `placeholder`, `example_pepper`, `default_pepper`, `todo`, `replace_`, `example_`, `dev-secret`, `secret123`, `password`, `admin123`)—both `server/security.ts` and `server/services/api/apiAuth.ts` reject weak or placeholder peppers automatically.

---

## 3. PostgreSQL Least-Privilege Role Separation & Fail-Closed Semantics

Migrations (`001`–`013`, `015`–`018`; `014` reserved) and role grants isolate identity, history, and runtime gateway operations:

- **`veriq_api_control_plane`** (`db/roles/008_user_auth_and_control_plane_grants.sql`, `009`): Reads/manages `users`, `user_sessions`, `organizations`, `organization_members`, `api_consumers`, and `api_credentials` for `/api/me/*` and `/api/v1/keys*`.
- **`veriq_api_gateway`** (`db/roles/006_api_consumer_role_grants.sql`, `007`): Reads active credentials/orgs and writes metered usage counters (`api_usage_events`), distributed rate-limit buckets/leases (`api_rate_limit_buckets`, `api_concurrency_leases`), and tenant evidence records without accessing user account tables.
- **`veriq_api_history`** (`db/roles/005_history_role_grants.sql`): Isolated role for `DATABASE_URL_HISTORY` (`client_sessions`, `investigation_history`, `chat_threads`, `chat_messages`).
- **Fail-Closed Guarantees (HTTP `503`):**
  - Missing, short (`< 32` chars), or placeholder `VERIQ_API_KEY_PEPPER` / `VERIQ_API_KEY_PEPPER_V<N>` fails closed with **HTTP `503` (`code: "API_AUTH_PEPPER_UNAVAILABLE"`)** when issuing, rotating, or verifying API keys.
  - Missing or misconfigured `VERIQ_API_GATEWAY_DATABASE_URL` (or role mismatch on `veriq_api_gateway`) fails closed on API-key requests with **HTTP `503`** (`code: "API_AUTH_STORE_UNAVAILABLE"`, `"DATABASE_NOT_CONFIGURED"`, `"API_GATEWAY_ROLE_MISMATCH"`, or `"API_RATE_LIMIT_BACKEND_UNAVAILABLE"`), and never falls back to `DATABASE_URL` or `VERIQ_API_CONTROL_PLANE_DATABASE_URL`.

---

## 4. `render.yaml` & `.env.example` Conventions

- `render.yaml` declares secret DSNs (`DATABASE_URL`, `DATABASE_URL_HISTORY`, `VERIQ_API_CONTROL_PLANE_DATABASE_URL`, `VERIQ_API_GATEWAY_DATABASE_URL`) and `VERIQ_API_KEY_PEPPER` with `sync: false` so secrets are injected strictly via the Render Dashboard Environment tab and never committed to Git.
- `.env.example` keeps all PostgreSQL/optional/secret keys commented out (`#`) except active core keys (`GEMINI_API_KEY`, `APP_URL`) so release checks and offline tests run without credentials.

---

## 5. Rotating `VERIQ_API_KEY_PEPPER` Safely (Zero-Downtime Versioned Rotation)

1. Existing credentials store `pepper_version` (e.g., `1`).
2. Before rotating to version `2`, keep the v1 secret configured as `VERIQ_API_KEY_PEPPER_V1` in Render's **Environment** settings so existing active `pepper_version = 1` keys remain verifiable.
3. Add `VERIQ_API_KEY_PEPPER_V2` (a new `>= 32`-char secret) alongside `VERIQ_API_KEY_PEPPER_VERSION=2` (and update `VERIQ_API_KEY_PEPPER` to match the active secret), then trigger a rolling restart/deploy.
4. Newly issued and rotated keys (`/api/v1/keys/:id/rotate`) stamp `pepper_version = 2` while active v1 keys continue authenticating until rotated out and `VERIQ_API_KEY_PEPPER_V1` is retired.

---

## 6. Operational Health Check Verification

Inspect `GET /api/health` after deploying (`server.ts` returns HTTP `200` when `overallHealthy` is `true`, or `503` when degraded). Actual payload fields emitted by `server.ts`:

- `ok` (`boolean`) and `status` (`"ok"` | `"degraded"`)
- `backend`, `corpusBackend`, `corpusHealthy`
- `adminStoreBackend`, `adminStoreHealthy`
- `postgresConfigured`, `postgresHealthy`
- `historyConfigured`, `historyBackend` (`true` when `DATABASE_URL_HISTORY` is configured and reachable)
- `searchConfigured`, `adminAuthConfigured`, `crawlerWorkerRemoteConfigured`, `geminiGroundingEnabled`

> **Note:** `GET /api/health` intentionally omits any API key pepper status field (it does **not** emit `security.apiKeyPepperConfigured`). Confirm `VERIQ_API_KEY_PEPPER` readiness after deploy by testing `/api/v1/developer` with a valid test key or creating/rotating a key and verifying no `503 API_AUTH_PEPPER_UNAVAILABLE` response occurs. Never paste secrets, session cookies, or DSNs into client UI, browser storage, or logs.
