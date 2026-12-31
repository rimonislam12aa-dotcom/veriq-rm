# VERIQ First-Party User Authentication & Account Ownership (Phase 5B)

VERIQ provides an independent, first-party user identity and authentication system built on UUIDv7 identifiers, Argon2id password hashing (with transparent legacy `scrypt` verification/upgrade), opaque server-verified session tokens, single-use expiring verification/reset tokens, CSRF checks, and additive history ownership links.

It has no dependency on Gemini or any third-party identity provider and remains strictly separated from:
- `/api/admin/auth/*` (`crawler_admin` JWT operator authentication)
- `/api/sessions/*` and `/api/history/*` (anonymous session-based investigation history)

## Architecture Overview

| Component | Path | Responsibility |
| --- | --- | --- |
| UUIDv7 Generator | `server/services/idGenerator.ts` | Generates RFC 9562 UUIDv7 user, session, and token IDs |
| Opaque Session Tokens | `server/services/sessionToken.ts` | Generates 32-byte CSPRNG base64url tokens; stores SHA-256 digests only |
| Identity Store | `server/services/userIdentityStore.ts` | SQLite & PostgreSQL stores for `users`, `user_sessions`, `user_auth_tokens`, and `investigation_history_account_links` |
| Auth Service | `server/services/userAuthService.ts` | Argon2id hashing + legacy `scrypt` verification, login/register/logout, lockout/rate limiting, email verification & password reset workflows, CSRF and cookie helpers |
| Auth & Account Routes | `server/services/api/userApiKeyRoutes.ts` | `/api/auth/*` and `/api/me/*` HTTP routers |
| History Guard | `server/services/historyPersistence.ts` | Enforces cross-user history isolation when an anonymous session has been linked to a registered account |
| Additive Migration | `db/migrations/016_user_auth_tokens_and_history_ownership.sql` | Adds `user_auth_tokens` and `investigation_history_account_links` (requires `001..013, 015`; `014` remains reserved) |
| Role Grants | `db/roles/009_user_auth_tokens_grants.sql` | Optional standalone least-privilege grants for `veriq_api_control_plane` |

## Password Hashing

- **Default for new passwords, resets, and changes:** RFC 9106 **Argon2id** (`@noble/hashes/argon2.js`, pure JS/TS with zero native dependencies) encoded as standard PHC string:
  `$argon2id$v=19$m=65536,t=3,p=1$<saltB64NoPad>$<hashB64NoPad>`
- **Legacy compatibility:** Existing `scrypt$<saltHex>$<derivedHex>` hashes continue to verify in constant time via `crypto.timingSafeEqual`.
- **Transparent upgrade:** Successful login with a legacy `scrypt` hash rehashes the password to Argon2id automatically (without revoking active sessions).
- **Enumeration resistance:** Missing users and malformed hashes execute a matching dummy KDF derivation before returning a generic `INVALID_CREDENTIALS` response.

## API Endpoints

All state-changing requests (`POST`, `PATCH`, `DELETE`) require CSRF validation (`Origin` allowlist/same-host verification plus `X-Requested-With: veriq-client`). All responses set `Cache-Control: no-store`.

### Authentication (`/api/auth/*`)

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `POST` | `/api/auth/register` | Public + CSRF | Register a new account (UUIDv7, normalized email, Argon2id hash), mint `veriq_user_sid` cookie |
| `POST` | `/api/auth/login` | Public + CSRF | Authenticate email/password, rotate into a fresh session cookie (prevents fixation) |
| `POST` | `/api/auth/logout` | Public + CSRF | Revoke current session token in DB and clear `veriq_user_sid` cookie |
| `GET` | `/api/auth/session` | User session | Return authenticated user profile & session metadata (never hashes/tokens) |
| `GET` | `/api/auth/me` | User session | Alias for current authenticated user profile & session metadata |
| `POST` | `/api/auth/verify-email/request` | Public + CSRF | Issue single-use expiring verification token (hashed in DB), invoke mail notifier hook; always returns generic `{ accepted: true }` |
| `POST` | `/api/auth/verify-email/confirm` | Public + CSRF | Atomically consume single-use unexpired verification token and set `email_verified_at` |
| `POST` | `/api/auth/password-reset/request` | Public + CSRF | Issue single-use expiring reset token (revoking prior unused reset tokens), invoke mail notifier hook; always returns generic `{ accepted: true }` |
| `POST` | `/api/auth/password-reset/confirm` | Public + CSRF | Atomically consume single-use unexpired reset token, set new Argon2id hash, revoke all active user sessions, clear cookie |

### Account, Sessions & History Ownership (`/api/me/*`)

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/me` / `/api/me/profile` | User session | Current authenticated user profile |
| `PATCH` | `/api/me/profile` | User session + CSRF | Update display name |
| `GET` | `/api/me/sessions` | User session | List active sessions for caller |
| `POST` | `/api/me/sessions/rotate` | User session + CSRF | Rotate session token atomically |
| `POST` | `/api/me/sessions/revoke-others` | User session + CSRF | Revoke all other active sessions |
| `POST` / `DELETE` | `/api/me/sessions/:sessionId(/revoke)` | User session + CSRF | Revoke a single owned session |
| `GET` | `/api/me/history/sessions` | User session | List anonymous history session IDs linked to this account |
| `POST` | `/api/me/history/claim-session` | User session + CSRF | Link the caller's verified anonymous `veriq_history_sid` session to this account (rejects cross-user claims with `409`) |

## Cookie & Token Security

- Session cookie name: `veriq_user_sid`, `Path=/api`, `HttpOnly`.
- HTTPS / production / AI Studio preview requests set `Secure`. Cross-site preview/split-hosting requests set `SameSite=None; Partitioned`; same-site requests set `SameSite=Lax`.
- Raw session tokens, password hashes, email verification tokens, and password reset tokens are **never** stored in plaintext, logged, or returned in HTTP responses.
- Verification and reset tokens use 32 bytes of CSPRNG entropy (base64url), SHA-256 hashing in storage, strict expiry checks, and atomic single-use consumption (`consumed_at IS NULL AND revoked_at IS NULL AND expires_at > now`).

## Environment Variables (All Optional / Safe Defaults)

See commented entries in `.env.example`:
- `VERIQ_USER_SESSION_TTL_SEC` (default `86400`, range `300..2592000`)
- `VERIQ_EMAIL_VERIFY_TTL_SEC` (default `86400`, range `300..604800`)
- `VERIQ_PASSWORD_RESET_TTL_SEC` (default `3600`, range `300..86400`)
- `VERIQ_AUTH_ARGON2_MEMORY_KIB` (default `65536`, range `8192..262144`)
- `VERIQ_AUTH_ARGON2_ITERATIONS` (default `3`, range `1..10`)
- `ALLOW_CROSS_SITE_USER_COOKIE` (`false` by default; `true` for split-domain deployments)
- `VERIQ_API_CONTROL_PLANE_REQUIRED_DB_ROLE` (default `veriq_api_control_plane`)
- `VERIQ_HISTORY_ACCOUNT_OWNERSHIP_ENABLED` (`false` by default on PostgreSQL; set `true` after applying Migration `016` and `db/roles/009`; enabled automatically on SQLite)

## History Ownership & Migration Plan

Existing anonymous history in `public.investigation_history` is **never modified, deleted, or rewritten**.

1. Unlinked anonymous sessions continue to read/write `/api/history` with `veriq_history_sid` exactly as before.
2. When a signed-in user calls `POST /api/me/history/claim-session` with their verified `veriq_history_sid` cookie, a one-way row is inserted into `public.investigation_history_account_links(session_id, user_id, source, linked_at)`.
3. Because `session_id` is the `PRIMARY KEY`, an anonymous session can never be claimed by two different accounts.
4. Once linked, `/api/history` checks that the caller holds a valid `veriq_user_sid` session matching the linked `user_id`; unauthenticated callers and other registered users are denied access.

## Migration 016 Rollback Documentation (Manual Only — Do Not Run Automatically)

1. Confirm no running application instances access `public.user_auth_tokens` or `public.investigation_history_account_links`.
2. Create a Neon branch snapshot / PITR restore point and logical `pg_dump -Fc` backup.
3. Note that dropping `public.investigation_history_account_links` removes account ownership links (underlying anonymous history rows stay intact), and dropping `public.user_auth_tokens` invalidates pending verification/reset tokens.
4. During an approved maintenance window, execute manually:
   - `DROP TABLE IF EXISTS public.investigation_history_account_links;`
   - `DROP TABLE IF EXISTS public.user_auth_tokens;`
   - `DELETE FROM public.schema_migrations WHERE version = '016';`

## Pending Configuration & Known Limitations

- **Live Database Migrations:** Migration `016` and role grant script `009` are prepared offline only; live Neon Test/Production execution remains **PENDING** explicit authorization.
- **Email Delivery Provider:** Token dispatch uses a pluggable `UserAuthNotificationSender` callback. Wire it to a live SMTP/email relay only after production SMTP credentials are configured (`CONFIGURATION PENDING`).
- **Rate Limiter Storage:** Auth rate limiting and lockout trackers use in-memory stores per process; multi-replica deployments should back them with shared PostgreSQL/Redis storage before horizontal scaling.
- **Duplicate Email Enumeration Trade-off:** `POST /api/auth/register` returns `409 Conflict` when an email is already registered (matching existing API behavior and tests); `password-reset/request` and `verify-email/request` always return generic `200 { accepted: true }`.
