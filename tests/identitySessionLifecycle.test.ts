import assert from 'node:assert/strict';
import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { createVeriqApp } from '../server.js';
import {
  createHistoryStore,
  HistoryPostgresStore,
  HistorySqliteStore,
} from '../server/historyStore.js';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import {
  generateUuidV7,
  isValidUuid,
} from '../server/services/idGenerator.js';
import {
  createIdentityService,
  IdentityResolutionError,
  type FutureRegisteredIdentityProvider,
} from '../server/services/identityService.js';
import {
  createSessionLifecycleService,
  HISTORY_SESSION_COOKIE_NAME,
  type IdentitySessionIndex,
  type SessionAuditEvent,
} from '../server/services/sessionLifecycle.js';
import {
  hashSessionToken,
  isValidSessionTokenFormat,
} from '../server/services/sessionToken.js';
import type { InvestigationReport, WebSearchResponse } from '../src/types/veriq.js';

function makeEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    VERIQ_SQLITE_PATH: ':memory:',
    HISTORY_SESSION_TTL_HOURS: '24',
    HISTORY_SESSION_MAX_LIFETIME_DAYS: '30',
    ...overrides,
  };
}

function makeSearchResponse(query: string, id = generateUuidV7()): WebSearchResponse {
  return {
    id,
    query,
    detectedLanguage: 'en',
    responseLanguage: 'en',
    createdAt: new Date().toISOString(),
    searchQueriesExecuted: [query],
    overview: 'Verified empirical overview.',
    keyTakeaways: ['Primary evidence agrees cleanly.'],
    sources: [
      {
        id: 'S1',
        originalTitle: 'Primary Statistical Bulletin',
        url: 'https://www.worldbank.org/en/topic/energy',
        domain: 'worldbank.org',
        category: 'International Organization',
        publicationDate: '2026',
        snippet: 'Empirical measurement baseline.',
        relevanceNote: 'Official indicator release',
      },
    ],
  };
}

function makeInvestigationReport(query: string, id = generateUuidV7()): InvestigationReport {
  return {
    id,
    query,
    detectedLanguage: 'en',
    reportLanguage: 'en',
    createdAt: new Date().toISOString(),
    searchQueriesExecuted: [query],
    questionAnalysis: {
      mainClaim: query,
      context: 'Verification benchmark',
      subtopics: ['measurement'],
    },
    assessment: 'Strongly Supported',
    assessmentRationale: 'Corroborated by authoritative international data.',
    sections: {
      directAnswer: 'Evidence strongly supports the claim.',
      supportingEvidence: [],
      contradictingEvidence: [],
      sourceAnalysis: [
        {
          id: 'S1',
          originalTitle: 'Official Statistical Report',
          url: 'https://www.ipcc.ch/report/ar6/wg3/',
          domain: 'ipcc.ch',
          category: 'International Organization',
          publicationDate: '2026',
          relevantFinding: 'Consistent empirical trend.',
          authorityAssessment: 'High institutional authority.',
          methodologyNote: 'Peer-reviewed synthesis',
          evidenceRole: 'supporting',
        },
      ],
      evidenceAssessment: {
        strength: 'Strong',
        limitations: 'None material for baseline verification.',
        sourceIndependence: 'Independent primary series.',
        agreementAndDisagreement: 'Full institutional consensus.',
        unresolvedQuestions: [],
      },
      finalAssessment: 'Claim verified.',
    },
    evidenceMap: {
      nodes: [
        { id: 'c1', label: 'Core Claim', type: 'main_claim', summary: 'Primary claim.', sourceIds: ['S1'] },
        { id: 'e1', label: 'World Bank / IPCC Data', type: 'supporting', summary: 'Primary stats.', sourceIds: ['S1'] },
      ],
      edges: [{ from: 'e1', to: 'c1', relation: 'supports', label: 'supports' }],
    },
    processTrace: [{ step: 1, title: 'Source Verification', summary: 'Checked primary evidence.' }],
  };
}

function isUuidV7(val: unknown): boolean {
  return (
    isValidUuid(val) &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(String(val))
  );
}

function extractCookieValue(setCookieHeaders: string[], name: string): string | null {
  for (const header of setCookieHeaders) {
    const match = header.match(new RegExp(`^${name}=([^;]+)`));
    if (match && !header.includes('Max-Age=0')) {
      return decodeURIComponent(match[1]);
    }
  }
  return null;
}

function extractCookieToken(setCookieHeaders: string[]): string | null {
  return extractCookieValue(setCookieHeaders, HISTORY_SESSION_COOKIE_NAME);
}

async function startTestServer(app: unknown) {
  const server = http.createServer(app as http.RequestListener);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${address.port}`;
  return { server, baseUrl };
}

async function httpRequest(
  baseUrl: string,
  method: string,
  routePath: string,
  options?: {
    cookieToken?: string | null;
    body?: unknown;
    includeCsrf?: boolean;
    extraHeaders?: Record<string, string>;
  }
): Promise<{
  status: number;
  headers: http.IncomingHttpHeaders;
  setCookies: string[];
  body: Record<string, unknown>;
}> {
  const headers: Record<string, string> = {
    Origin: baseUrl,
    ...(options?.extraHeaders ?? {}),
  };
  if (options?.includeCsrf ?? (method === 'POST' || method === 'DELETE')) {
    headers['X-Requested-With'] = 'VERIQ-Client';
  }
  if (options?.cookieToken) {
    headers.Cookie = `${HISTORY_SESSION_COOKIE_NAME}=${encodeURIComponent(options.cookieToken)}`;
  }
  const hasBody = options?.body !== undefined;
  const payload = hasBody ? JSON.stringify(options.body) : undefined;
  if (hasBody) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(`${baseUrl}${routePath}`, {
    method,
    headers,
    body: payload,
  });

  const setCookies =
    typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  const rawText = await res.text();
  let parsed: Record<string, unknown> = {};
  try {
    parsed = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {};
  } catch {
    parsed = { rawText };
  }

  return {
    status: res.status,
    headers: Object.fromEntries(res.headers.entries()),
    setCookies,
    body: parsed,
  };
}

/**
 * In-memory SQLite-backed mock of PostgresNodeAdapter simulating PostgreSQL
 * advisory locking, atomic CAS rotation, expiration, and revocation queries.
 */
function createMockPostgresHistoryAdapter(): {
  adapter: PostgresNodeAdapter;
  db: DatabaseSync;
  queries: string[];
  lockCalls: number;
} {
  const db = new DatabaseSync(':memory:');
  db.exec(`
    CREATE TABLE client_sessions (
      id TEXT PRIMARY KEY,
      token_sha256 TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    );
    CREATE TABLE investigation_history (
      id TEXT PRIMARY KEY,
      session_id TEXT NOT NULL REFERENCES client_sessions(id) ON DELETE CASCADE,
      type TEXT NOT NULL,
      query TEXT NOT NULL,
      language TEXT NOT NULL,
      assessment TEXT,
      source_count INTEGER NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      payload_json TEXT NOT NULL
    );
  `);

  const queries: string[] = [];
  let lockCalls = 0;

  function runQuery<T = Record<string, unknown>>(
    sql: string,
    params: unknown[] = []
  ): { rows: T[]; rowCount: number } {
    queries.push(sql);
    const trimmed = sql.trim();

    if (/pg_catalog\.pg_roles/i.test(trimmed)) {
      return {
        rows: [
          {
            role_name: 'veriq_api_history',
            rolsuper: false,
            rolcreaterole: false,
            rolcreatedb: false,
            rolbypassrls: false,
            rolinherit: false,
          } as T,
        ],
        rowCount: 1,
      };
    }

    if (/^SELECT pg_advisory_xact_lock/i.test(trimmed)) {
      lockCalls += 1;
      return { rows: [] as T[], rowCount: 1 };
    }

    if (/^UPDATE\s+public\.client_sessions/i.test(trimmed)) {
      const [id, newHash, expectedHash, ttlSec, maxAgeSec, minCreatedIso] = params as [
        string,
        string,
        string,
        number,
        number,
        string,
      ];
      const existing = db
        .prepare('SELECT id, token_sha256, created_at, expires_at FROM client_sessions WHERE id = ?')
        .get(id) as
        | { id: string; token_sha256: string; created_at: string; expires_at: string }
        | undefined;
      const nowMs = Date.now();
      const nowIso = new Date(nowMs).toISOString();
      if (
        !existing ||
        existing.token_sha256 !== expectedHash ||
        Date.parse(existing.expires_at) <= nowMs ||
        Date.parse(existing.created_at) < Date.parse(minCreatedIso)
      ) {
        return { rows: [], rowCount: 0 };
      }
      const createdMs = Date.parse(existing.created_at);
      const nextExpMs = Math.max(
        createdMs + 1000,
        Math.min(createdMs + Number(maxAgeSec) * 1000, nowMs + Number(ttlSec) * 1000)
      );
      const nextExpIso = new Date(nextExpMs).toISOString();
      const info = db
        .prepare('UPDATE client_sessions SET token_sha256 = ?, last_seen_at = ?, expires_at = ? WHERE id = ? AND token_sha256 = ?')
        .run(newHash, nowIso, nextExpIso, id, expectedHash);
      if (Number(info.changes) === 0) {
        return { rows: [], rowCount: 0 };
      }
      const row = db
        .prepare('SELECT id, created_at, last_seen_at, expires_at FROM client_sessions WHERE id = ?')
        .get(id) as T | undefined;
      return { rows: row ? [row] : [], rowCount: Number(info.changes) };
    }

    // Translate Postgres positional $1..$n in order of appearance & strip public. + cast suffixes
    const expandedParams: (string | number | null)[] = [];
    let sqliteSql = trimmed
      .replace(/public\./gi, '')
      .replace(/::jsonb/gi, '')
      .replace(/::timestamptz/gi, '')
      .replace(/NOW\(\)/gi, () => {
        expandedParams.push(new Date().toISOString());
        return '?';
      });
    // Actually re-map carefully in a single left-to-right pass so NOW() and $n preserve parameter order
    expandedParams.length = 0;
    sqliteSql = trimmed
      .replace(/public\./gi, '')
      .replace(/::jsonb/gi, '')
      .replace(/::timestamptz/gi, '')
      .replace(/NOW\(\)|\$(\d+)/gi, (match, idxStr) => {
        if (!idxStr) {
          expandedParams.push(new Date().toISOString());
          return '?';
        }
        const idx = Number(idxStr) - 1;
        expandedParams.push((params[idx] ?? null) as string | number | null);
        return '?';
      });

    if (/^INSERT\s+INTO\s+client_sessions/i.test(sqliteSql)) {
      const insertSql = sqliteSql.replace(/\s+RETURNING\s+[\s\S]*$/i, '');
      const stmt = db.prepare(insertSql);
      const info = stmt.run(...expandedParams);
      const row = db
        .prepare('SELECT id, created_at, last_seen_at, expires_at FROM client_sessions WHERE id = ?')
        .get(params[0] as string) as T | undefined;
      return { rows: row ? [row] : [], rowCount: Number(info.changes) };
    }

    if (/^SELECT\b/i.test(sqliteSql)) {
      const rows = db.prepare(sqliteSql).all(...expandedParams) as T[];
      return { rows, rowCount: rows.length };
    }

    const info = db.prepare(sqliteSql).run(...expandedParams);
    return { rows: [], rowCount: Number(info.changes) };
  }

  let txQueue = Promise.resolve();

  const adapter = {
    query: async (sql: string, params: unknown[] = []) => {
      // Realistic async DB round-trip delay so concurrent callers interleave cleanly before locks
      await new Promise((resolve) => setTimeout(resolve, 4));
      const res = runQuery(sql, params);
      return { ...res, command: 'SELECT', oid: 0, fields: [] };
    },
    transaction: async <T>(
      fn: (tx: {
        query: (sql: string, params?: unknown[]) => Promise<{ rows: unknown[]; rowCount: number; command: string; oid: number; fields: unknown[] }>;
      }) => Promise<T>
    ) => {
      const result = txQueue.then(async () => {
        await new Promise((resolve) => setTimeout(resolve, 4));
        return fn({
          query: async (sql: string, params: unknown[] = []) => {
            const res = runQuery(sql, params);
            return { ...res, command: 'SELECT', oid: 0, fields: [] };
          },
        });
      });
      txQueue = result.then(
        () => undefined,
        () => undefined
      );
      return result;
    },
    close: async () => undefined,
  } as unknown as PostgresNodeAdapter;

  return { adapter, db, queries, get lockCalls() { return lockCalls; } };
}

describe('VERIQ Central Identity & Session Lifecycle Service', () => {
  it('1. resolves verified anonymous identity, rejects unverified claims, and supports future registered provider hook', async () => {
    const store = createHistoryStore({ sqlitePath: ':memory:', getEnv: () => makeEnv() });
    const { session } = await store.createSession(60_000);

    const anonymousIdentityService = createIdentityService();
    const resolved = await anonymousIdentityService.resolveFromVerifiedSession(session, 'active');
    assert.ok(resolved);
    assert.equal(resolved.kind, 'anonymous_session');
    assert.equal(resolved.verified, true);
    assert.equal(resolved.verificationLevel, 'session_token_verified');
    assert.equal(resolved.identityId, session.id);
    assert.equal(resolved.activeSessionId, session.id);
    assert.equal(resolved.registeredUserId, null);
    assert.equal(resolved.capabilities.multiDeviceAccountBacked, false);

    assert.throws(
      () => anonymousIdentityService.rejectUnverifiedClientClaim({ identityId: generateUuidV7() }),
      (err: unknown) => err instanceof IdentityResolutionError && err.status === 401
    );

    const revokedResolved = await anonymousIdentityService.resolveFromVerifiedSession(session, 'revoked');
    assert.ok(revokedResolved);
    assert.equal(revokedResolved.verified, false);
    assert.throws(() => anonymousIdentityService.assertVerifiedIdentity(revokedResolved));

    // Future registered user extension hook upgrades cleanly without DB schema invention
    const registeredUserId = generateUuidV7();
    const provider: FutureRegisteredIdentityProvider = {
      async resolveForSession() {
        return {
          userId: registeredUserId,
          verificationLevel: 'registered_authenticated',
        };
      },
    };
    const registeredIdentityService = createIdentityService({ registeredIdentityProvider: provider });
    const registeredIdentity = await registeredIdentityService.resolveFromVerifiedSession(session, 'active');
    assert.ok(registeredIdentity);
    assert.equal(registeredIdentity.kind, 'registered_user');
    assert.equal(registeredIdentity.identityId, registeredUserId);
    assert.equal(registeredIdentity.registeredUserId, registeredUserId);
    assert.equal(registeredIdentity.anonymousSessionId, session.id);
    assert.equal(registeredIdentity.capabilities.multiDeviceAccountBacked, true);

    const transition = registeredIdentityService.describeIdentityAssociationChange(
      resolved,
      registeredIdentity
    );
    assert.equal(transition.changed, true);
    assert.equal(transition.previousKind, 'anonymous_session');
    assert.equal(transition.nextKind, 'registered_user');
  });

  it('2. creates secure CSPRNG sessions with UUIDv7 IDs, stores only SHA-256 hashes, and never exposes tokens', async () => {
    const auditEvents: SessionAuditEvent[] = [];
    const { app, historyStore } = await createVeriqApp({
      sqlitePath: ':memory:',
      skipFrontendMiddleware: true,
      getEnv: () => makeEnv(),
    });
    // Wire direct audit observer cleanly via dedicated app service too
    const observedLifecycle = createSessionLifecycleService(historyStore, {
      getEnv: () => makeEnv(),
      onAuditEvent: (evt) => {
        auditEvents.push(evt);
      },
    });
    const { app: observedApp } = await createVeriqApp({
      sqlitePath: ':memory:',
      historyStore,
      sessionLifecycle: observedLifecycle,
      skipFrontendMiddleware: true,
      getEnv: () => makeEnv(),
    });

    const { server, baseUrl } = await startTestServer(observedApp);
    try {
      // GET /current without cookie must NOT mint an empty session
      const emptyCurrent = await httpRequest(baseUrl, 'GET', '/api/sessions/current');
      assert.equal(emptyCurrent.status, 200);
      assert.equal(emptyCurrent.body.hasSession, false);
      assert.equal(emptyCurrent.body.status, 'missing');
      assert.equal(emptyCurrent.setCookies.length, 0);

      // POST /api/sessions requires CSRF and creates isolated session
      const csrfFail = await httpRequest(baseUrl, 'POST', '/api/sessions', { includeCsrf: false });
      assert.equal(csrfFail.status, 403);

      const created = await httpRequest(baseUrl, 'POST', '/api/sessions');
      assert.equal(created.status, 201);
      assert.equal(created.body.created, true);

      const token = extractCookieToken(created.setCookies);
      assert.ok(token && isValidSessionTokenFormat(token));

      const sessionObj = created.body.session as Record<string, unknown>;
      assert.ok(isUuidV7(sessionObj.sessionId));
      assert.ok(isUuidV7(sessionObj.identityId));
      assert.equal(sessionObj.status, 'active');

      // Cookie security attributes verified
      const mainCookie = created.setCookies.find((c) => c.startsWith(`${HISTORY_SESSION_COOKIE_NAME}=`) && !c.includes('Max-Age=0'));
      assert.ok(mainCookie);
      assert.ok(mainCookie.includes('HttpOnly'));
      assert.ok(mainCookie.includes('Path=/api'));

      // Raw token must never appear in response JSON or audit logs
      const rawJson = JSON.stringify(created.body);
      const tokenHash = hashSessionToken(token);
      assert.equal(rawJson.includes(token), false);
      assert.equal(rawJson.includes(tokenHash), false);

      // Database stores hash only
      const sqliteStore = historyStore as HistorySqliteStore;
      const storedRow = sqliteStore['db']
        .prepare('SELECT id, token_sha256 FROM client_sessions WHERE id = ?')
        .get(sessionObj.sessionId as string) as { id: string; token_sha256: string };
      assert.equal(storedRow.token_sha256, tokenHash);

      const createdEvent = auditEvents.find((e) => e.eventType === 'session_created');
      assert.ok(createdEvent);
      assert.equal(createdEvent.sessionId, sessionObj.sessionId);
      assert.equal(JSON.stringify(createdEvent).includes(token), false);
      assert.equal(JSON.stringify(createdEvent).includes(tokenHash), false);
    } finally {
      server.close();
      void app;
    }
  });

  it('3. detects and audits expired sessions, clears cookies, and blocks expired renewal or rotation', async () => {
    const auditEvents: SessionAuditEvent[] = [];
    const env = makeEnv();
    const store = new HistorySqliteStore(':memory:');
    const lifecycle = createSessionLifecycleService(store, {
      getEnv: () => env,
      onAuditEvent: (evt) => {
        auditEvents.push(evt);
      },
    });
    const { app } = await createVeriqApp({
      sqlitePath: ':memory:',
      historyStore: store,
      sessionLifecycle: lifecycle,
      skipFrontendMiddleware: true,
      getEnv: () => env,
    });
    const { server, baseUrl } = await startTestServer(app);
    try {
      const created = await httpRequest(baseUrl, 'POST', '/api/sessions');
      assert.equal(created.status, 201);
      const token = extractCookieToken(created.setCookies)!;
      const sessionId = (created.body.session as Record<string, unknown>).sessionId as string;

      // Force expiration in backing SQLite table
      store['db']
        .prepare('UPDATE client_sessions SET expires_at = ? WHERE id = ?')
        .run('2020-01-01T00:00:00.000Z', sessionId);

      const currentRes = await httpRequest(baseUrl, 'GET', '/api/sessions/current', {
        cookieToken: token,
      });
      assert.equal(currentRes.status, 200);
      assert.equal(currentRes.body.hasSession, false);
      assert.equal(currentRes.body.status, 'expired');
      assert.ok(currentRes.setCookies.some((c) => c.includes('Max-Age=0')));

      const renewRes = await httpRequest(baseUrl, 'POST', '/api/sessions/renew', {
        cookieToken: token,
      });
      assert.equal(renewRes.status, 401);

      const rotateRes = await httpRequest(baseUrl, 'POST', '/api/sessions/rotate', {
        cookieToken: token,
      });
      assert.equal(rotateRes.status, 401);
      assert.equal(rotateRes.body.code, 'SESSION_EXPIRED');

      const expiredAudit = auditEvents.find((e) => e.eventType === 'session_expired');
      assert.ok(expiredAudit);
      assert.equal(expiredAudit.sessionId, sessionId);
      assert.equal(expiredAudit.status, 'blocked');
      assert.equal(JSON.stringify(expiredAudit).includes(token), false);
    } finally {
      server.close();
    }
  });

  it('4 & 5 & 8 & 9. rotates session atomically, blocks replay & concurrent race, renews expiry, and preserves Search/Investigation history', async () => {
    const auditEvents: SessionAuditEvent[] = [];
    const env = makeEnv();
    const store = new HistorySqliteStore(':memory:');
    const identityService = createIdentityService();
    const lifecycle = createSessionLifecycleService(store, {
      getEnv: () => env,
      identityService,
      onAuditEvent: (evt) => {
        auditEvents.push(evt);
      },
    });
    const searchId = generateUuidV7();
    const reportId = generateUuidV7();

    const { app } = await createVeriqApp({
      sqlitePath: ':memory:',
      historyStore: store,
      identityService,
      sessionLifecycle: lifecycle,
      skipFrontendMiddleware: true,
      getEnv: () => env,
      runSearch: async (query) => ({
        data: makeSearchResponse(query, searchId),
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 600,
        modelUsed: 'mock-search',
        usedFallback: false,
      }),
      runInvestigate: async (query) => ({
        data: makeInvestigationReport(query, reportId),
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 600,
        modelUsed: 'mock-investigate',
        usedFallback: false,
      }),
    });

    const { server, baseUrl } = await startTestServer(app);
    try {
      // Run Search -> auto-mints isolated verified session & saves Search record
      const searchRes = await httpRequest(baseUrl, 'POST', '/api/search', {
        body: { query: 'Solar cost decline Bangladesh', uiLanguage: 'en' },
      });
      assert.equal(searchRes.status, 200);
      assert.equal(searchRes.headers['x-veriq-history-persisted'], 'true');
      const token1 = extractCookieToken(searchRes.setCookies)!;
      assert.ok(isValidSessionTokenFormat(token1));

      // Run Investigation under same cookie -> saves Investigation record
      const invRes = await httpRequest(baseUrl, 'POST', '/api/investigate', {
        cookieToken: token1,
        body: { query: 'Is utility solar cheaper than coal?', uiLanguage: 'en' },
      });
      assert.equal(invRes.status, 200);
      assert.equal(invRes.headers['x-veriq-history-persisted'], 'true');

      const infoBefore = await httpRequest(baseUrl, 'GET', '/api/sessions/current', {
        cookieToken: token1,
      });
      assert.equal(infoBefore.body.hasSession, true);
      const originalSessionId = (infoBefore.body.session as Record<string, unknown>).sessionId;

      // Renew extends expiry while keeping credential intact
      const renewRes = await httpRequest(baseUrl, 'POST', '/api/sessions/renew', {
        cookieToken: token1,
      });
      assert.equal(renewRes.status, 200);
      assert.equal(renewRes.body.renewed, true);

      // Concurrent rotation race: two simultaneous POST /api/sessions/rotate calls with token1
      const [r1, r2] = await Promise.all([
        httpRequest(baseUrl, 'POST', '/api/sessions/rotate', { cookieToken: token1 }),
        httpRequest(baseUrl, 'POST', '/api/sessions/rotate', { cookieToken: token1 }),
      ]);
      const statuses = [r1.status, r2.status].sort((a, b) => a - b);
      assert.equal(statuses[0], 200);
      assert.ok(statuses[1] === 409 || statuses[1] === 401);

      const winner = r1.status === 200 ? r1 : r2;
      const loser = r1.status !== 200 ? r1 : r2;
      assert.ok(
        loser.body.code === 'SESSION_ROTATION_CONFLICT' ||
          loser.body.code === 'SESSION_REQUIRED'
      );

      // Direct atomic CAS check guarantees exactly one succeeds and one returns null on exact concurrent hash
      const winnerToken = extractCookieToken(winner.setCookies)!;
      const [cas1, cas2] = await Promise.all([
        store.rotateSessionToken({
          sessionId: String(originalSessionId),
          expectedCurrentTokenHash: hashSessionToken(winnerToken),
          newTokenHash: hashSessionToken('replacement-token-candidate-a-1234567890123456'),
          ttlMs: 60_000,
        }),
        store.rotateSessionToken({
          sessionId: String(originalSessionId),
          expectedCurrentTokenHash: hashSessionToken(winnerToken),
          newTokenHash: hashSessionToken('replacement-token-candidate-b-1234567890123456'),
          ttlMs: 60_000,
        }),
      ]);
      const casNonNull = [cas1, cas2].filter(Boolean);
      assert.equal(casNonNull.length, 1);

      // Rotate cleanly back via public endpoint from neither token? Instead issue a fresh rotate on winner?
      // Update winnerToken hash won in cas1/cas2, so update cookieToken for final history verification:
      const finalWinnerToken = cas1
        ? 'replacement-token-candidate-a-1234567890123456'
        : 'replacement-token-candidate-b-1234567890123456';
      const token2 = finalWinnerToken;
      assert.ok(isValidSessionTokenFormat(winnerToken));
      assert.notEqual(winnerToken, token1);
      assert.equal((winner.body.session as Record<string, unknown>).sessionId, originalSessionId);

      // Replay attempt with old token1 MUST fail everywhere
      const replayCurrent = await httpRequest(baseUrl, 'GET', '/api/sessions/current', {
        cookieToken: token1,
      });
      assert.equal(replayCurrent.body.hasSession, false);
      const replayHistory = await httpRequest(baseUrl, 'GET', '/api/history', {
        cookieToken: token1,
      });
      assert.equal(replayHistory.body.hasSession, false);
      assert.deepEqual(replayHistory.body.entries, []);

      // Winning token2 retains BOTH Search & Investigation records with exact original UUIDv7 IDs & 0 duplicates
      const historyAfter = await httpRequest(baseUrl, 'GET', '/api/history', {
        cookieToken: token2,
      });
      assert.equal(historyAfter.body.hasSession, true);
      const entries = historyAfter.body.entries as Array<Record<string, unknown>>;
      assert.equal(entries.length, 2);
      const entryIds = entries.map((e) => e.id).sort();
      assert.deepEqual(entryIds, [reportId, searchId].sort());

      const rotatedSuccess = auditEvents.find(
        (e) => e.eventType === 'session_rotated' && e.status === 'success'
      );
      assert.ok(rotatedSuccess);
      assert.equal(JSON.stringify(rotatedSuccess).includes(token1), false);
      assert.equal(JSON.stringify(rotatedSuccess).includes(token2), false);
    } finally {
      server.close();
    }
  });

  it('6 & 7. enforces strict cross-client ownership isolation and supports multi-session IdentitySessionIndex ownership', async () => {
    const auditEvents: SessionAuditEvent[] = [];
    const env = makeEnv();
    const store = new HistorySqliteStore(':memory:');
    const lifecycle = createSessionLifecycleService(store, {
      getEnv: () => env,
      onAuditEvent: (evt) => {
        auditEvents.push(evt);
      },
    });
    const { app } = await createVeriqApp({
      sqlitePath: ':memory:',
      historyStore: store,
      sessionLifecycle: lifecycle,
      skipFrontendMiddleware: true,
      getEnv: () => env,
    });
    const { server, baseUrl } = await startTestServer(app);
    try {
      const clientA = await httpRequest(baseUrl, 'POST', '/api/sessions');
      const clientB = await httpRequest(baseUrl, 'POST', '/api/sessions');
      const tokenA = extractCookieToken(clientA.setCookies)!;
      const tokenB = extractCookieToken(clientB.setCookies)!;
      const sessionIdB = (clientB.body.session as Record<string, unknown>).sessionId as string;

      // Client A tries to revoke Client B's session -> 403 SESSION_OWNERSHIP_DENIED
      const hijackRes = await httpRequest(baseUrl, 'DELETE', `/api/sessions/${sessionIdB}`, {
        cookieToken: tokenA,
      });
      assert.equal(hijackRes.status, 403);
      assert.equal(hijackRes.body.code, 'SESSION_OWNERSHIP_DENIED');

      const blockedAudit = auditEvents.find(
        (e) => e.eventType === 'session_revoked' && e.status === 'blocked'
      );
      assert.ok(blockedAudit);

      // Client A saves history, Client B cannot read or delete it (even with forged spoof header)
      const entryId = generateUuidV7();
      await httpRequest(baseUrl, 'POST', '/api/history', {
        cookieToken: tokenA,
        body: {
          entry: {
            id: entryId,
            type: 'search',
            query: 'Confidential query',
            language: 'en',
            createdAt: new Date().toISOString(),
            sourceCount: 1,
            searchResult: makeSearchResponse('Confidential query', entryId),
          },
        },
      });

      const listB = await httpRequest(baseUrl, 'GET', '/api/history', {
        cookieToken: tokenB,
        extraHeaders: {
          'X-Verified-Identity': (clientA.body.identity as Record<string, unknown>).identityId as string,
        },
      });
      assert.deepEqual(listB.body.entries, []);

      const deleteAttemptB = await httpRequest(baseUrl, 'DELETE', `/api/history/${entryId}`, {
        cookieToken: tokenB,
      });
      assert.equal(deleteAttemptB.body.deleted, false);

      // Client B revokes its own current session
      const revokeB = await httpRequest(baseUrl, 'DELETE', '/api/sessions/current', {
        cookieToken: tokenB,
      });
      assert.equal(revokeB.status, 200);
      assert.equal(revokeB.body.revoked, true);
      assert.ok(revokeB.setCookies.some((c) => c.includes('Max-Age=0')));

      // Token B is now dead
      const afterRevokeB = await httpRequest(baseUrl, 'GET', '/api/sessions/current', {
        cookieToken: tokenB,
      });
      assert.equal(afterRevokeB.body.hasSession, false);
    } finally {
      server.close();
    }

    // Future multi-session ownership verification via IdentitySessionIndex + FutureRegisteredIdentityProvider
    const sharedUserId = generateUuidV7();
    const sessionsByUser = new Map<string, string[]>();
    const multiSessionIndex: IdentitySessionIndex = {
      async listSessionIdsForIdentity(identity) {
        return sessionsByUser.get(identity.identityId) ?? [identity.activeSessionId];
      },
      async onSessionCreated(identity, session) {
        const list = sessionsByUser.get(identity.identityId) ?? [];
        list.push(session.id);
        sessionsByUser.set(identity.identityId, list);
      },
      async onSessionRevoked(sessionId) {
        for (const [key, list] of sessionsByUser.entries()) {
          sessionsByUser.set(
            key,
            list.filter((id) => id !== sessionId)
          );
        }
      },
    };
    const multiIdentityService = createIdentityService({
      registeredIdentityProvider: {
        async resolveForSession() {
          return { userId: sharedUserId, verificationLevel: 'registered_authenticated' };
        },
      },
    });
    const multiStore = new HistorySqliteStore(':memory:');
    const multiLifecycle = createSessionLifecycleService(multiStore, {
      getEnv: () => env,
      identityService: multiIdentityService,
      sessionIndex: multiSessionIndex,
    });
    const { app: multiApp } = await createVeriqApp({
      sqlitePath: ':memory:',
      historyStore: multiStore,
      identityService: multiIdentityService,
      sessionLifecycle: multiLifecycle,
      skipFrontendMiddleware: true,
      getEnv: () => env,
    });
    const multiSrv = await startTestServer(multiApp);
    try {
      const dev1 = await httpRequest(multiSrv.baseUrl, 'POST', '/api/sessions');
      const dev2 = await httpRequest(multiSrv.baseUrl, 'POST', '/api/sessions');
      const t1 = extractCookieToken(dev1.setCookies)!;
      const t2 = extractCookieToken(dev2.setCookies)!;
      const sid2 = (dev2.body.session as Record<string, unknown>).sessionId as string;

      const listMulti = await httpRequest(multiSrv.baseUrl, 'GET', '/api/sessions', {
        cookieToken: t1,
      });
      assert.equal(listMulti.status, 200);
      assert.equal(listMulti.body.multiDeviceSupported, true);
      assert.equal((listMulti.body.sessions as unknown[]).length, 2);

      // Device 1 can revoke Device 2 independently
      const revokeDev2 = await httpRequest(multiSrv.baseUrl, 'DELETE', `/api/sessions/${sid2}`, {
        cookieToken: t1,
      });
      assert.equal(revokeDev2.status, 200);
      assert.equal(revokeDev2.body.revoked, true);
      assert.equal(revokeDev2.body.clearedCurrentCookie, false);

      // Device 1 stays active while Device 2 is invalid
      const check1 = await httpRequest(multiSrv.baseUrl, 'GET', '/api/sessions/current', {
        cookieToken: t1,
      });
      const check2 = await httpRequest(multiSrv.baseUrl, 'GET', '/api/sessions/current', {
        cookieToken: t2,
      });
      assert.equal(check1.body.hasSession, true);
      assert.equal(check2.body.hasSession, false);
    } finally {
      multiSrv.server.close();
    }
  });

  it('10. executes PostgreSQL atomic CAS rotation & locking via mocked adapter and handles DB failures explicitly', async () => {
    const pgMock = createMockPostgresHistoryAdapter();
    const pgEnv = makeEnv({ VERIQ_STORAGE_BACKEND: 'postgres' });
    const pgStore = new HistoryPostgresStore({ adapter: pgMock.adapter, getEnv: () => pgEnv });
    const { app } = await createVeriqApp({
      postgresAdapter: pgMock.adapter,
      historyStore: pgStore,
      skipFrontendMiddleware: true,
      getEnv: () => pgEnv,
    });
    const { server, baseUrl } = await startTestServer(app);
    try {
      const created = await httpRequest(baseUrl, 'POST', '/api/sessions');
      assert.equal(created.status, 201);
      const token1 = extractCookieToken(created.setCookies)!;

      // Concurrent rotation on PostgreSQL store invokes pg_advisory_xact_lock + CAS UPDATE -> [200, 409]
      const [p1, p2] = await Promise.all([
        httpRequest(baseUrl, 'POST', '/api/sessions/rotate', { cookieToken: token1 }),
        httpRequest(baseUrl, 'POST', '/api/sessions/rotate', { cookieToken: token1 }),
      ]);
      assert.deepEqual([p1.status, p2.status].sort((a, b) => a - b), [200, 409]);
      assert.ok(pgMock.lockCalls >= 2);
      assert.ok(
        pgMock.queries.some((q) => /UPDATE\s+public\.client_sessions/i.test(q) && /token_sha256\s*=\s*\$3/i.test(q))
      );
    } finally {
      server.close();
    }

    // Explicit failure when Postgres backend has no configured connection (no silent SQLite fallback)
    const unconfiguredEnv = makeEnv({ VERIQ_STORAGE_BACKEND: 'postgres' });
    const { app: unconfiguredApp } = await createVeriqApp({
      skipFrontendMiddleware: true,
      getEnv: () => unconfiguredEnv,
    });
    const unconfSrv = await startTestServer(unconfiguredApp);
    try {
      const cur = await httpRequest(unconfSrv.baseUrl, 'GET', '/api/sessions/current');
      const create = await httpRequest(unconfSrv.baseUrl, 'POST', '/api/sessions');
      assert.equal(cur.status, 503);
      assert.equal(cur.body.code, 'DATABASE_NOT_CONFIGURED');
      assert.equal(create.status, 503);
      assert.equal(create.body.code, 'DATABASE_NOT_CONFIGURED');
    } finally {
      unconfSrv.server.close();
    }

    // Explicit failure when Postgres adapter throws during rotation/validation
    const failingAdapter = {
      query: async () => {
        throw new Error('PG connection reset');
      },
      transaction: async () => {
        throw new Error('PG tx failure');
      },
      close: async () => undefined,
    } as unknown as PostgresNodeAdapter;
    const failingPgStore = new HistoryPostgresStore({ adapter: failingAdapter, getEnv: () => pgEnv });
    const { app: failingApp } = await createVeriqApp({
      postgresAdapter: failingAdapter,
      historyStore: failingPgStore,
      skipFrontendMiddleware: true,
      getEnv: () => pgEnv,
    });
    const failSrv = await startTestServer(failingApp);
    try {
      const res = await httpRequest(failSrv.baseUrl, 'POST', '/api/sessions');
      assert.equal(res.status, 503);
      assert.equal(res.body.code, 'SESSION_STORAGE_UNAVAILABLE');
      assert.equal(JSON.stringify(res.body).includes('PG tx failure'), false);
    } finally {
      failSrv.server.close();
    }
  });
});
