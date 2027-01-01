# VERIQ Developer API Reference

VERIQ exposes versioned REST endpoints under `/api/v1/*` with a consistent JSON response envelope, tenant-scoped rate limiting, usage metering, and independent evidence verification.

## 1. Response Envelope & Headers

Every `/api/v1/*` endpoint returns:

- **Success (`2xx`)**:
  ```json
  {
    "ok": true,
    "data": {},
    "meta": {
      "correlationId": "...",
      "timestamp": "2027-01-01T00:00:00.000Z",
      "apiVersion": "1.0",
      "durationMs": 12
    }
  }
  ```
- **Error (`4xx` / `5xx`)**:
  ```json
  {
    "ok": false,
    "code": "ERROR_CODE",
    "message": "Safe, redacted error message",
    "correlationId": "...",
    "timestamp": "2027-01-01T00:00:00.000Z"
  }
  ```

### Standard Headers
- `X-VERIQ-Correlation-Id`: Request trace identifier (never exposes database secrets)
- `X-VERIQ-API-Version`: `1.0`
- `X-VERIQ-Duration-Ms`: Server execution latency in milliseconds
- `X-VERIQ-RateLimit-Limit`, `X-VERIQ-RateLimit-Remaining`, `X-VERIQ-RateLimit-Reset`: Emitted on API-key-authenticated requests

## 2. Authentication Methods

### A. API Key Authentication (`/api/v1/evidence/*`, `/api/v1/workflow/*`, `/api/v1/developer*`)
Send your secret using either header:
- `X-API-Key: $VERIQ_API_KEY`
- `Authorization: Bearer $VERIQ_API_KEY`

### B. Account Session Authentication (`/api/v1/keys*`, `/api/v1/developer*`)
Dashboard and CLI-session integrations authenticate with the HttpOnly `veriq_user_sid` cookie plus `X-Requested-With: veriq-client` on mutations (`POST`, `PATCH`, `DELETE`).

## 3. Supported Scopes

| Scope | Capability |
| :--- | :--- |
| `evidence:verify` | Run evidence verification (`POST /api/v1/evidence/verify`, `POST /api/v1/workflow/investigate`) |
| `evidence:read` | Read verification reports and metered usage (`GET /api/v1/developer/usage`) |
| `evidence:extract` | Run deterministic claim extraction (`POST /api/v1/evidence/claims/extract`) |
| `investigate:run` | Run investigation endpoints |
| `search:run` | Run intelligent web evidence search |
| `translate:run` | Translate verification report text |
| `assistant:run` | Grounded investigation follow-ups |
| `domain:resolve` | Domain analysis and credibility lookup |
| `jobs:write` | Enqueue background verification jobs |
| `jobs:read` | Poll background job status |

## 4. Developer & Key Management Endpoints

| Method | Path | Auth | Required Scope / Permission |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/keys` | Session cookie | `keys:list` (`owner`/`admin`/`developer`/`analyst`/`viewer`) |
| `POST` | `/api/v1/keys` | Session cookie + CSRF | `keys:create` (or auto-provisions Personal Workspace if 0 orgs) |
| `PATCH` | `/api/v1/keys/:id` | Session cookie + CSRF | `keys:rename` |
| `POST` | `/api/v1/keys/:id/rotate` | Session cookie + CSRF | `keys:rotate` |
| `DELETE` | `/api/v1/keys/:id` | Session cookie + CSRF | `keys:revoke` |
| `GET` | `/api/v1/developer` | API key OR Session cookie | None (returns workspace limits & endpoint catalog) |
| `GET` | `/api/v1/developer/usage` | API key OR Session cookie | `evidence:read` (for API key) / `org:read` (for session) |
| `POST` | `/api/me/developer-workspace` | Session cookie + CSRF | Active user account |
| `GET` | `/api/me/organizations/:id/usage` | Session cookie | `org:read` |

## 5. Independent Evidence Verification Engine

VERIQ's Evidence Investigation Engine runs deterministically on-server and **does not require `GEMINI_API_KEY`**:
- `POST /api/v1/evidence/claims/extract`: Deterministic claim normalization, segmentation, and risk/verifiability scoring.
- `POST /api/v1/evidence/verify`: Multi-provider evidence retrieval (Wikidata, PubMed, Crossref, OpenAlex, Wikipedia), source credibility tiering, and stance scoring.
- `POST /api/v1/workflow/investigate`: Unified investigation pipeline using deterministic evidence verification, optionally enriched with AI synthesis only when an AI provider key is configured.
- `GET /api/v1/evidence/health`: Reports engine readiness (`independentExecution: true`, `geminiRequired: false`).

### Example cURL Calls

```bash
# Inspect your developer principal, rate limits, and endpoint catalog
curl -sS https://your-veriq-host/api/v1/developer \
  -H "X-API-Key: $VERIQ_API_KEY"

# Extract structured claims deterministically (works without GEMINI_API_KEY)
curl -sS -X POST https://your-veriq-host/api/v1/evidence/claims/extract \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $VERIQ_API_KEY" \
  -d '{"claim":"WHO recommends oral rehydration salts for acute diarrhea","language":"en"}'

# Run evidence verification
curl -sS -X POST https://your-veriq-host/api/v1/evidence/verify \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $VERIQ_API_KEY" \
  -d '{"claim":"WHO recommends oral rehydration salts for acute diarrhea","language":"en"}'
```
