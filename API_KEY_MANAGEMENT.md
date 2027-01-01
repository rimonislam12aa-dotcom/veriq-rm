# VERIQ API Key Management Architecture

VERIQ provides first-party, self-service API key management for registered user accounts alongside existing administrator provisioning (`/api/admin/api-tenants/*`).

## 1. Key Format & Cryptographic Storage

- **Public Prefix Format**: `veriq_<environment>_<publicKeyId>` where `<environment>` is `live` or `test`.
- **Full Credential Format**: `veriq_<environment>_<publicKeyId>.<secret>`
- **Storage Guarantee**:
  - Plaintext keys are generated dynamically on key creation or rotation and returned **only once** in that HTTP response (`201 Created`).
  - Only the prefix (`keyPrefix`), key identifier (`publicKeyId`), key version (`pepperVersion`), scopes, lifecycle timestamps, and HMAC-SHA-256 digest (`secretHmacSha256`) computed with server secret `VERIQ_API_KEY_PEPPER` are persisted in `api_credentials`.
  - Plaintext keys are never written to PostgreSQL/SQLite, never stored in browser `localStorage` or `sessionStorage`, and never included in application logs.
  - Missing, short (`< 32` chars), or placeholder `VERIQ_API_KEY_PEPPER` / `VERIQ_API_KEY_PEPPER_V<N>` values fail closed with **HTTP `503` (`code: "API_AUTH_PEPPER_UNAVAILABLE"`)** when issuing, rotating, or verifying API keys.
  - Missing or misconfigured `VERIQ_API_GATEWAY_DATABASE_URL` in PostgreSQL mode also fails closed on API-key requests with **HTTP `503`** (`API_AUTH_STORE_UNAVAILABLE`, `DATABASE_NOT_CONFIGURED`, `API_GATEWAY_ROLE_MISMATCH`, or `API_RATE_LIMIT_BACKEND_UNAVAILABLE`).

## 2. Personal Developer Workspace Provisioning

Registered users start with zero organization memberships (`POST /api/auth/register` never auto-creates an organization).

When a user opens the **API Keys & Developer Platform** section in the Account Dashboard—or calls `POST /api/v1/keys` without specifying an `organizationId` while having zero active memberships—VERIQ can provision an idempotent personal workspace:

- `POST /api/me/developer-workspace` (session cookie + `X-Requested-With: veriq-client`)
  - Creates an active `organizations` record (`plan_tier = 'pilot'`)
  - Assigns an active `owner` row in `organization_members`
  - Provisions default `test` and `live` `api_consumers`
  - Returns `201 Created` when newly created, or `200 OK` if an active membership already exists.

## 3. Role-Based Access Control (RBAC) Matrix

All self-service organization and API key operations enforce server-side checks via `OrganizationMembershipService`:

| Role | View Org & Usage | List Visible Keys | Create Keys | Rename / Rotate / Revoke |
| :--- | :--- | :--- | :--- | :--- |
| `owner` | Yes | All `registered_user` keys in org | Yes | All `registered_user` keys in org |
| `admin` | Yes | All `registered_user` keys in org | Yes | All `registered_user` keys in org |
| `developer` | Yes | Own keys only | Yes | Own keys only |
| `analyst` | Yes | All `registered_user` keys in org | No | No |
| `viewer` | Yes | All `registered_user` keys in org | No | No |
| `member` | Yes | None | No | No |

### Strict Admin vs. User Key Isolation

- Credentials minted by `crawler_admin` carry `created_by_actor_kind = 'crawler_admin'`.
- Unless `allowAdminCredentialManagement` is explicitly enabled, self-service endpoints (`/api/me/*` and `/api/v1/keys*`) cannot list, rename, rotate, or revoke `crawler_admin`-managed credentials.
- Cross-tenant and cross-user access attempts return `404` (`ORGANIZATION_NOT_FOUND` / `API_CREDENTIAL_NOT_FOUND`) to prevent identifier enumeration.

## 4. Key Lifecycle Operations

All `/api/v1/keys*` and `/api/me/organizations/:organizationId/api-keys*` mutation endpoints require:
1. Valid HttpOnly `veriq_user_sid` session cookie
2. Same-origin / allowed-origin validation
3. `X-Requested-With: veriq-client` CSRF header

| Action | `/api/v1/keys*` Endpoint | Behavior |
| :--- | :--- | :--- |
| List keys | `GET /api/v1/keys` | Filterable by `organizationId`, `consumerId`, `environment` |
| Create key | `POST /api/v1/keys` | Issues plaintext secret once; supports scopes, label, `expiresAt` |
| Rename key | `PATCH /api/v1/keys/:id` | Updates human-readable `label` (`1..80` chars or `null`) |
| Rotate key | `POST /api/v1/keys/:id/rotate` | Issues replacement key; supports `gracePeriodSec` (`0` = immediate revoke, or `>0` rolling overlap) |
| Revoke key | `DELETE /api/v1/keys/:id` | Immediately invalidates credential with optional `reason` |

## 5. Self-Service Dashboard Integration

The frontend integration lives in `src/components/UserApiKeysSection.tsx` inside `src/components/AccountDashboardView.tsx`, using typed wrappers in `src/utils/userApiKeysApi.ts`.

- Unwraps `/api/v1/*` `{ ok: true, data, meta }` envelopes transparently.
- Shows newly issued/rotated keys once inside a copyable warning banner that clears on dismiss or unmount.
- Displays live usage counters (`GET /api/me/organizations/:organizationId/usage`) filtered according to the caller's role scope.
