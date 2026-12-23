# VERIQ — Browser `localStorage` History Assessment (Separate Data Source)

**Source File:** `src/utils/storage.ts`  
**Types Inspected:** `HistoryEntry`, `InvestigationReport`, `WebSearchResponse`, `Language` (`src/types/veriq.ts`)  
**Browser Keys:**
- `veriq_local_history_v1` — `HistoryEntry[]` capped at `MAX_HISTORY_ITEMS = 15`
- `veriq_ui_language_v1` — `'bn' | 'en'` UI preference

---

## 1. Critical Separation Rule

`veriq_local_history_v1` is **client-side browser state**, **NOT** part of the Python crawler SQLite database (`data/veriq_crawler_temp.sqlite3`).
- It contains user-generated search responses (`WebSearchResponse`) and evidence investigation reports (`InvestigationReport`) including sections, evidence maps, process traces, and source citations.
- It **must NOT** be inserted into `public.documents` (which stores crawled, deduplicated, provenance-checked primary/secondary web documents subject to copyright excerpt rules and FTS indexing).
- It is intentionally **excluded** from `scripts/sqlite_to_postgres_migration.py`.

## 2. Should Browser History Be Migrated to PostgreSQL?

- **Current state:** Optional & not required to migrate the crawler corpus.
- **If cross-device history persistence is desired later:** Build it as a **separate opt-in feature** with its own additive schema and privacy/retention policy. Do **not** auto-upload existing `localStorage` history silently.

## 3. Proposed Additive Migration (Proposal Only — Do NOT Create or Apply Yet)

Wait until the live Neon schema and `public.schema_migrations` ledger (`001`–`005`) are reconciled. After verification, the next migration would be numbered **`006_anonymous_investigation_history.sql`**:

```sql
-- PROPOSAL ONLY — DO NOT APPLY BEFORE RECONCILING 001..005 IN NEON
-- 1. Opaque anonymous sessions (no end-user login required/invented)
--    public.client_sessions (
--      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
--      token_sha256 CHAR(64) NOT NULL UNIQUE CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
--      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
--      last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
--      expires_at TIMESTAMPTZ NOT NULL
--    )
--
-- 2. Separate history entries scoped strictly to owning session
--    public.investigation_history (
--      id UUID PRIMARY KEY,
--      session_id UUID NOT NULL REFERENCES public.client_sessions(id) ON DELETE CASCADE,
--      entry_type TEXT NOT NULL CHECK (entry_type IN ('investigation', 'search')),
--      query_text TEXT NOT NULL,
--      language TEXT NOT NULL CHECK (language IN ('bn', 'en')),
--      assessment TEXT,
--      source_count INTEGER NOT NULL DEFAULT 0 CHECK (source_count >= 0),
--      payload_json JSONB NOT NULL,
--      created_at TIMESTAMPTZ NOT NULL,
--      synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
--    )
```

## 4. Secure Anonymous Session Architecture (No End-User Auth Exists Today)

VERIQ currently has admin authentication only (`/api/admin/*`), with **no end-user login**. To persist history safely without inventing user accounts:
1. Issue a CSPRNG opaque session token (≥ 256 bits) on explicit opt-in.
2. Store only `SHA-256(token)` server-side in `client_sessions.token_sha256` (never plaintext token).
3. Deliver via `HttpOnly; Secure; SameSite=Lax; Path=/api/history` cookie (never `localStorage`).
4. Require CSRF/Origin verification on state-changing routes (`POST /api/history/import`, `DELETE /api/history`).
5. Bound payload size, cap entries per session, and enforce TTL cleanup (`expires_at`).
6. Provide explicit user-triggered **Export JSON / Import `veriq_local_history_v1`** so nothing leaves the browser without consent.
7. Grant a dedicated runtime role minimal access (never expose `audit_logs`, `crawl_urls`, `crawl_jobs`, or `revoked_tokens`).
