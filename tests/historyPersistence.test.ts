import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { createVeriqApp } from '../server.js';
import { createHistoryRouter } from '../server/historyRoutes.js';
import {
  HISTORY_DEFAULT_MAX_ENTRIES,
  HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS,
  HISTORY_MAX_ENTRY_BYTES,
  HISTORY_MAX_IMPORT_BATCH,
  HistoryPostgresStore,
  HistorySqliteStore,
  HistoryValidationError,
  createHistoryStore,
  hashSessionToken,
  isValidSessionTokenFormat,
  resolveHistoryPostgresConnectionString,
  validateAndNormalizeHistoryEntry,
} from '../server/historyStore.js';
import { DatabaseNotConfiguredError } from '../server/phase2Db.js';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import type { HistoryEntry, InvestigationReport, WebSearchResponse } from '../src/types/veriq.js';

function makeReport(overrides: Partial<InvestigationReport> = {}): InvestigationReport {
  return {
    id: overrides.id ?? 'rep-1',
    query: overrides.query ?? 'Is solar energy cleaner than coal in Bangladesh?',
    detectedLanguage: overrides.detectedLanguage ?? 'en',
    reportLanguage: overrides.reportLanguage ?? 'en',
    createdAt: overrides.createdAt ?? '2026-12-20T10:00:00.000Z',
    searchQueriesExecuted: ['solar vs coal lifecycle Bangladesh'],
    questionAnalysis: {
      mainClaim: 'Solar lifecycle emissions vs coal',
      context: 'Bangladesh energy grid',
      subtopics: ['emissions', 'land use'],
    },
    assessment: overrides.assessment ?? 'Strongly Supported',
    assessmentRationale: 'Lifecycle emissions of solar PV are substantially lower than coal.',
    sections: {
      directAnswer: 'Solar power has significantly lower lifecycle GHG emissions.',
      supportingEvidence: [],
      contradictingEvidence: [],
      sourceAnalysis: [
        {
          id: 'S1',
          originalTitle: 'IPCC Lifecycle Emissions',
          url: 'https://www.ipcc.ch/report/ar6/wg3/',
          domain: 'ipcc.ch',
          category: 'International Organization',
          publicationDate: '2022',
          relevantFinding: 'Solar PV median gCO2eq/kWh is far below coal.',
          authorityAssessment: 'High authority primary assessment.',
          methodologyNote: 'Meta-analysis',
          evidenceRole: 'supporting',
        },
      ],
      evidenceAssessment: {
        strength: 'Strong',
        limitations: 'Manufacturing footprint varies by region.',
        sourceIndependence: 'Independent',
        agreementAndDisagreement: 'Broad consensus.',
        unresolvedQuestions: ['End-of-life panel recycling in Bangladesh'],
      },
      finalAssessment: 'Strongly supported by lifecycle assessments.',
    },
    evidenceMap: { nodes: [], edges: [] },
    processTrace: [],
    ...overrides,
  };
}

function makeSearchResponse(overrides: Partial<WebSearchResponse> = {}): WebSearchResponse {
  return {
    id: overrides.id ?? 'srch-1',
    query: overrides.query ?? 'বাংলাদেশে নবায়নযোগ্য শক্তি ২০২৬',
    detectedLanguage: overrides.detectedLanguage ?? 'bn',
    responseLanguage: overrides.responseLanguage ?? 'bn',
    createdAt: overrides.createdAt ?? '2026-12-21T08:30:00.000Z',
    searchQueriesExecuted: ['renewable energy Bangladesh'],
    overview: 'Summary overview',
    keyTakeaways: ['Takeaway 1'],
    sources: [
      {
        id: 'S1',
        originalTitle: 'World Bank Energy Report',
        url: 'https://www.worldbank.org/en/topic/energy',
        domain: 'worldbank.org',
        category: 'International Organization',
        publicationDate: '2025',
        snippet: 'Installed solar capacity continues to expand.',
        relevanceNote: 'Direct policy data',
      },
    ],
    ...overrides,
  };
}

function makeInvestigationEntry(overrides: Partial<HistoryEntry> = {}): HistoryEntry {
  const report = overrides.report ?? makeReport({ id: overrides.id ?? 'rep-1' });
  return {
    id: report.id,
    type: 'investigation',
    query: report.query,
    language: report.reportLanguage,
    createdAt: report.createdAt,
    assessment: report.assessment,
    sourceCount: report.sections.sourceAnalysis.length,
    report,
    ...overrides,
  };
}

function makeSearchEntry(overrides: Partial<HistoryEntry> = {}): HistoryEntry {
  const searchResult = overrides.searchResult ?? makeSearchResponse({ id: overrides.id ?? 'srch-1' });
  return {
    id: searchResult.id,
    type: 'search',
    query: searchResult.query,
    language: searchResult.responseLanguage,
    createdAt: searchResult.createdAt,
    sourceCount: searchResult.sources.length,
    searchResult,
    ...overrides,
  };
}

function extractCookieValue(setCookieHeaders: string[], name: string): string | null {
  for (const header of setCookieHeaders) {
    const firstPart = header.split(';')[0] ?? '';
    const eq = firstPart.indexOf('=');
    if (eq > 0 && firstPart.slice(0, eq).trim() === name) {
      return `${name}=${firstPart.slice(eq + 1).trim()}`;
    }
  }
  return null;
}

async function startTestServer(options?: Parameters<typeof createVeriqApp>[0]) {
  const created = await createVeriqApp({
    skipFrontendMiddleware: true,
    ...options,
  });
  const server = http.createServer(created.app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    historyStore: created.historyStore,
    async close() {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
      await created.historyStore.close();
      await created.store.close();
    },
  };
}

describe('VERIQ Persistent History Migration & Role Static Safety', () => {
  it('migration 006 is strictly additive, transactional, idempotent, and least-privilege', () => {
    const sqlPath = path.resolve(process.cwd(), 'db/migrations/006_anonymous_investigation_history.sql');
    const sql = fs.readFileSync(sqlPath, 'utf8');

    assert.match(sql, /^\s*BEGIN\s*;/im);
    assert.match(sql, /^\s*COMMIT\s*;/im);
    assert.match(sql, /pg_advisory_xact_lock\s*\(\s*hashtextextended\('veriq_schema_migrations',\s*0\)\s*\)/i);
    assert.match(sql, /WHERE version = '006'/i);
    assert.match(sql, /CREATE TABLE IF NOT EXISTS public\.client_sessions/i);
    assert.match(sql, /CREATE TABLE IF NOT EXISTS public\.investigation_history/i);
    assert.match(sql, /PRIMARY KEY\s*\(\s*session_id,\s*entry_id\s*\)/i);
    assert.match(sql, /token_sha256 CHAR\(64\) NOT NULL UNIQUE/i);
    assert.match(sql, /DEFAULT pg_catalog\.gen_random_uuid\(\)/i);
    assert.match(sql, /'001'[\s\S]*'002'[\s\S]*'003'[\s\S]*'004'[\s\S]*'005'/);
    assert.match(sql, /REVOKE ALL ON TABLE public\.client_sessions FROM PUBLIC/i);
    assert.match(sql, /REVOKE ALL ON TABLE public\.investigation_history FROM PUBLIC/i);
    assert.match(sql, /veriq_backup_ro/i);
    assert.match(sql, /INSERT INTO public\.schema_migrations/i);
    assert.doesNotMatch(sql, /\bDROP\s+TABLE\b/i);
    assert.doesNotMatch(sql, /\bTRUNCATE\b/i);
    assert.doesNotMatch(sql, /\bALTER\s+TABLE\s+public\.documents\b/i);
  });

  it('role script 005 grants minimal CRUD only on history tables and enforces SCRAM verifier', () => {
    const sqlPath = path.resolve(process.cwd(), 'db/roles/005_history_role_grants.sql');
    const sql = fs.readFileSync(sqlPath, 'utf8');

    assert.match(sql, /VERIQ_API_HISTORY_PG_VERIFIER/);
    assert.match(sql, /SCRAM-SHA-256/);
    assert.match(sql, /LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS/);
    assert.match(sql, /pg_auth_members/i);
    assert.match(sql, /pg_class/i);
    assert.match(sql, /search_path = pg_catalog/i);
    assert.match(sql, /has_table_privilege/i);
    assert.match(sql, /GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE[\s\S]*public\.client_sessions[\s\S]*public\.investigation_history[\s\S]*TO veriq_api_history/i);
    assert.doesNotMatch(sql, /GRANT .*public\.documents/i);
    assert.doesNotMatch(sql, /GRANT .*public\.audit_logs/i);
    assert.doesNotMatch(sql, /GRANT .*public\.revoked_tokens/i);
    assert.doesNotMatch(sql, /GRANT .*public\.crawl_urls/i);
    assert.doesNotMatch(sql, /GRANT .*public\.schema_migrations/i);
  });
});

describe('History Store Validation & Isolation', () => {
  it('hashes opaque session tokens with SHA-256 and never stores raw tokens', async () => {
    const tmpDb = path.resolve('/tmp', `veriq_hist_hash_${Date.now()}.sqlite3`);
    try {
      const store = new HistorySqliteStore(tmpDb);
      const { session, token } = await store.createSession(60_000);
      await store.close();

      const raw = new DatabaseSync(tmpDb);
      const row = raw.prepare('SELECT id, token_sha256 FROM client_sessions WHERE id = ?').get(session.id) as {
        id: string;
        token_sha256: string;
      };
      raw.close();

      assert.equal(row.token_sha256, hashSessionToken(token));
      assert.notEqual(row.token_sha256, token);
      assert.match(row.token_sha256, /^[0-9a-f]{64}$/);
    } finally {
      for (const suffix of ['', '-wal', '-shm']) {
        if (fs.existsSync(`${tmpDb}${suffix}`)) fs.unlinkSync(`${tmpDb}${suffix}`);
      }
    }
  });

  it('strictly isolates entries across sessions even when entry_id matches', async () => {
    const store = new HistorySqliteStore(':memory:');
    try {
      const a = await store.createSession(60_000);
      const b = await store.createSession(60_000);

      const entryA = validateAndNormalizeHistoryEntry(
        makeInvestigationEntry({ id: 'shared-id', report: makeReport({ id: 'shared-id', query: 'Session A query' }) })
      );
      const entryB = validateAndNormalizeHistoryEntry(
        makeInvestigationEntry({ id: 'shared-id', report: makeReport({ id: 'shared-id', query: 'Session B query' }) })
      );

      await store.upsertEntry(a.session.id, entryA, 15);
      await store.upsertEntry(b.session.id, entryB, 15);

      const listA = await store.listEntries(a.session.id);
      const listB = await store.listEntries(b.session.id);
      assert.equal(listA.length, 1);
      assert.equal(listB.length, 1);
      assert.equal(listA[0].query, 'Session A query');
      assert.equal(listB[0].query, 'Session B query');

      // Deleting from A leaves B completely untouched
      const del = await store.deleteEntry(a.session.id, 'shared-id');
      assert.equal(del.deleted, true);
      assert.equal((await store.listEntries(a.session.id)).length, 0);
      assert.equal((await store.listEntries(b.session.id))[0].query, 'Session B query');
    } finally {
      await store.close();
    }
  });

  it('enforces per-session cap, upsert updates, idempotent import, and clear', async () => {
    const store = new HistorySqliteStore(':memory:');
    try {
      const { session } = await store.createSession(60_000);
      const items = [1, 2, 3, 4].map((n) =>
        validateAndNormalizeHistoryEntry(
          makeSearchEntry({
            id: `srch-${n}`,
            searchResult: makeSearchResponse({
              id: `srch-${n}`,
              query: `Query ${n}`,
              createdAt: new Date(Date.UTC(2026, 11, n)).toISOString(),
            }),
          })
        )
      );

      const imported = await store.importEntries(session.id, items, 3);
      assert.equal(imported.importedCount, 4);
      assert.equal(imported.entries.length, 3);
      assert.deepEqual(
        imported.entries.map((e) => e.id),
        ['srch-4', 'srch-3', 'srch-2']
      );

      // Re-importing same entry updates in place without duplicating
      const updated = validateAndNormalizeHistoryEntry(
        makeSearchEntry({
          id: 'srch-4',
          searchResult: makeSearchResponse({
            id: 'srch-4',
            query: 'Query 4 Updated',
            createdAt: new Date(Date.UTC(2026, 11, 10)).toISOString(),
          }),
        })
      );
      const afterUpsert = await store.upsertEntry(session.id, updated, 3);
      assert.equal(afterUpsert.length, 3);
      assert.equal(afterUpsert[0].query, 'Query 4 Updated');

      await store.clearSessionAndEntries(session.id);
      assert.equal((await store.listEntries(session.id)).length, 0);
    } finally {
      await store.close();
    }
  });

  it('validates entry schema and rejects oversized payloads cleanly', () => {
    assert.throws(
      () => validateAndNormalizeHistoryEntry({ id: 'bad/id', type: 'search' }),
      (err: unknown) => err instanceof HistoryValidationError && err.status === 400
    );

    const hugeReport = makeReport({
      id: 'huge-1',
      sections: {
        ...makeReport().sections,
        directAnswer: 'x'.repeat(HISTORY_MAX_ENTRY_BYTES + 1024),
      },
    });
    assert.throws(
      () => validateAndNormalizeHistoryEntry(makeInvestigationEntry({ id: 'huge-1', report: hugeReport })),
      (err: unknown) => err instanceof HistoryValidationError && err.status === 413
    );
  });

  it('HistoryPostgresStore uses parameterized SQL, advisory lock, role safety, and honors DATABASE_URL_HISTORY precedence', async () => {
    const dsn = resolveHistoryPostgresConnectionString({
      DATABASE_URL_HISTORY: 'postgresql://veriq_api_history:fake@db.example.com/veriq?sslmode=verify-full',
      DATABASE_URL: 'postgresql://other:fake@other.example.com/veriq?sslmode=verify-full',
    });
    assert.ok(dsn?.includes('veriq_api_history'));

    const recorded: Array<{ sql: string; params: unknown[] }> = [];
    const mockAdapter = {
      async healthCheck() {
        return true;
      },
      async query(sql: string, params: unknown[] = []) {
        recorded.push({ sql, params });
        if (sql.includes('pg_catalog.pg_roles')) {
          return {
            rows: [
              {
                role_name: 'veriq_api_history',
                rolsuper: false,
                rolcreaterole: false,
                rolcreatedb: false,
                rolbypassrls: false,
                rolinherit: false,
              },
            ],
            rowCount: 1,
          };
        }
        if (sql.includes('INSERT INTO public.client_sessions')) {
          return {
            rows: [
              {
                id: '00000000-0000-4000-8000-0000000000aa',
                created_at: new Date().toISOString(),
                last_seen_at: new Date().toISOString(),
                expires_at: new Date(Date.now() + 60_000).toISOString(),
              },
            ],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 0 };
      },
      async transaction<T>(fn: (client: { query: typeof mockAdapter.query }) => Promise<T>) {
        return fn({ query: mockAdapter.query.bind(mockAdapter) });
      },
      async close() {},
    } as unknown as PostgresNodeAdapter;

    const pgStore = new HistoryPostgresStore({
      adapter: mockAdapter,
      getEnv: () => ({ NODE_ENV: 'production', HISTORY_REQUIRED_DB_ROLE: 'veriq_api_history' }),
    });
    const { session, token } = await pgStore.createSession(60_000);
    const normalized = validateAndNormalizeHistoryEntry(makeInvestigationEntry({ id: 'pg-entry-1' }));
    await pgStore.upsertEntry(session.id, normalized, 50);

    const roleCheck = recorded.find((r) => r.sql.includes('pg_catalog.pg_roles'));
    assert.ok(roleCheck);

    const lockQuery = recorded.find((r) => r.sql.includes('pg_advisory_xact_lock'));
    assert.ok(lockQuery);
    assert.equal(lockQuery.params[0], session.id);

    const insertSessionQuery = recorded.find((r) => r.sql.includes('INSERT INTO public.client_sessions'));
    assert.ok(insertSessionQuery);
    assert.ok(insertSessionQuery.params.includes(hashSessionToken(token)));
    assert.ok(!insertSessionQuery.params.includes(token));

    const upsertQuery = recorded.find((r) => r.sql.includes('INSERT INTO public.investigation_history'));
    assert.ok(upsertQuery);
    assert.equal(upsertQuery.params[0], session.id);
    assert.equal(upsertQuery.params[1], 'pg-entry-1');
    assert.match(upsertQuery.sql, /\$1/);
    assert.match(upsertQuery.sql, /\$8::jsonb/);
  });

  it('prevents silent fallback to admin DATABASE_URL and production SQLite fallback', () => {
    const adminDsn = 'postgresql://neondb_owner:secret@db.example.com/veriq?sslmode=verify-full';
    assert.equal(
      resolveHistoryPostgresConnectionString({ NODE_ENV: 'production', DATABASE_URL: adminDsn }),
      null
    );
    assert.equal(
      resolveHistoryPostgresConnectionString({ NODE_ENV: 'development', DATABASE_URL: adminDsn }),
      null
    );
    assert.equal(
      resolveHistoryPostgresConnectionString({
        NODE_ENV: 'production',
        DATABASE_URL: adminDsn,
        ALLOW_SHARED_HISTORY_DATABASE_URL: 'true',
      }),
      null
    );
    assert.equal(
      resolveHistoryPostgresConnectionString({
        NODE_ENV: 'development',
        DATABASE_URL: adminDsn,
        ALLOW_SHARED_HISTORY_DATABASE_URL: 'true',
      }),
      adminDsn
    );

    const prodStore = createHistoryStore({ getEnv: () => ({ NODE_ENV: 'production' }) });
    assert.equal(prodStore.backend, 'postgres');
    assert.equal(prodStore.isConfigured(), false);
  });

  it('rejects privileged, forbidden, inherited, or mismatched runtime DB roles', async () => {
    const unsafeRoles = [
      { role_name: 'neondb_owner', rolsuper: false, rolcreaterole: false, rolcreatedb: false, rolbypassrls: false, rolinherit: false },
      { role_name: 'veriq_api_admin', rolsuper: false, rolcreaterole: false, rolcreatedb: false, rolbypassrls: false, rolinherit: false },
      { role_name: 'veriq_crawler_rw', rolsuper: false, rolcreaterole: false, rolcreatedb: false, rolbypassrls: false, rolinherit: false },
      { role_name: 'veriq_api_history', rolsuper: true, rolcreaterole: false, rolcreatedb: false, rolbypassrls: false, rolinherit: false },
      { role_name: 'veriq_api_history', rolsuper: false, rolcreaterole: false, rolcreatedb: false, rolbypassrls: false, rolinherit: true },
      { role_name: 'custom_other_role', rolsuper: false, rolcreaterole: false, rolcreatedb: false, rolbypassrls: false, rolinherit: false },
    ];

    for (const roleRow of unsafeRoles) {
      const badAdapter = {
        async query() {
          return { rows: [roleRow], rowCount: 1 };
        },
        async healthCheck() {
          return true;
        },
        async transaction<T>(fn: (client: { query: typeof badAdapter.query }) => Promise<T>) {
          return fn({ query: badAdapter.query });
        },
        async close() {},
      } as unknown as PostgresNodeAdapter;

      const store = new HistoryPostgresStore({
        adapter: badAdapter,
        getEnv: () => ({ NODE_ENV: 'production' }),
      });

      await assert.rejects(
        () => store.createSession(60_000),
        (err: unknown) => err instanceof DatabaseNotConfiguredError,
        `Expected refusal for role ${JSON.stringify(roleRow)}`
      );
    }
  });

  it('enforces absolute 90-day session expiration cap and strict token format', async () => {
    assert.equal(isValidSessionTokenFormat('short'), false);
    assert.equal(isValidSessionTokenFormat('a'.repeat(43)), true);
    assert.equal(isValidSessionTokenFormat('a'.repeat(65)), false);
    assert.equal(isValidSessionTokenFormat('a'.repeat(42) + '!'), false);

    const tmpDb = path.resolve('/tmp', `veriq_hist_cap_${Date.now()}.sqlite3`);
    try {
      const store = new HistorySqliteStore(tmpDb);
      const { session, token } = await store.createSession(60_000);
      const dayMs = 24 * 60 * 60 * 1000;
      const oldCreated = new Date(
        Date.now() - (HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS + 2) * dayMs
      ).toISOString();
      const futureExpires = new Date(Date.now() + 10 * dayMs).toISOString();

      const raw = new DatabaseSync(tmpDb);
      raw
        .prepare('UPDATE client_sessions SET created_at = ?, expires_at = ? WHERE id = ?')
        .run(oldCreated, futureExpires, session.id);

      // Expired past absolute lifetime must NOT be returned
      assert.equal(await store.findActiveSessionByToken(token), null);

      // touchSession must cap expires_at at created_at + 90 days
      const nearCapCreated = new Date(
        Date.now() - (HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS - 1) * dayMs
      ).toISOString();
      raw
        .prepare('UPDATE client_sessions SET created_at = ?, expires_at = ? WHERE id = ?')
        .run(nearCapCreated, futureExpires, session.id);
      await store.touchSession(session.id, 30 * dayMs);
      const updated = raw
        .prepare('SELECT expires_at FROM client_sessions WHERE id = ?')
        .get(session.id) as { expires_at: string };
      raw.close();
      await store.close();

      const expectedMaxMs =
        Date.parse(nearCapCreated) + HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS * dayMs;
      assert.ok(Date.parse(updated.expires_at) <= expectedMaxMs + 1000);
    } finally {
      for (const suffix of ['', '-wal', '-shm']) {
        if (fs.existsSync(`${tmpDb}${suffix}`)) fs.unlinkSync(`${tmpDb}${suffix}`);
      }
    }
  });

  it('handles concurrent upserts, enforces 50-entry max cap, and deduplicates repeated imports', async () => {
    const store = new HistorySqliteStore(':memory:');
    try {
      const { session } = await store.createSession(60_000);
      const entries = Array.from({ length: HISTORY_DEFAULT_MAX_ENTRIES + 12 }, (_, idx) =>
        validateAndNormalizeHistoryEntry(
          makeSearchEntry({
            id: `conc-${idx}`,
            searchResult: makeSearchResponse({
              id: `conc-${idx}`,
              query: `Concurrent query ${idx}`,
              createdAt: new Date(Date.UTC(2026, 11, 1, 0, idx)).toISOString(),
            }),
          })
        )
      );

      await Promise.all(
        entries.map((entry) => store.upsertEntry(session.id, entry, HISTORY_DEFAULT_MAX_ENTRIES))
      );

      const listed = await store.listEntries(session.id, HISTORY_DEFAULT_MAX_ENTRIES);
      assert.equal(listed.length, HISTORY_DEFAULT_MAX_ENTRIES);
      assert.equal(listed[0].id, `conc-${HISTORY_DEFAULT_MAX_ENTRIES + 11}`);

      // Re-importing duplicate legacy items produces zero duplicates
      const duplicateBatch = entries.slice(-10);
      const firstImport = await store.importEntries(
        session.id,
        duplicateBatch,
        HISTORY_DEFAULT_MAX_ENTRIES
      );
      const secondImport = await store.importEntries(
        session.id,
        duplicateBatch,
        HISTORY_DEFAULT_MAX_ENTRIES
      );
      assert.equal(firstImport.entries.length, HISTORY_DEFAULT_MAX_ENTRIES);
      assert.equal(secondImport.entries.length, HISTORY_DEFAULT_MAX_ENTRIES);
      const uniqueIds = new Set(secondImport.entries.map((e) => e.id));
      assert.equal(uniqueIds.size, HISTORY_DEFAULT_MAX_ENTRIES);
    } finally {
      await store.close();
    }
  });

  it('HistoryPostgresStore fails closed with DatabaseNotConfiguredError when unconfigured', async () => {
    const pgStore = new HistoryPostgresStore({ getEnv: () => ({}) });
    assert.equal(pgStore.isConfigured(), false);
    await assert.rejects(
      () => pgStore.createSession(60_000),
      (err: unknown) => err instanceof DatabaseNotConfiguredError
    );
  });
});

describe('/api/history HTTP Security & Lifecycle', () => {
  it('enforces CSRF header/Origin, HttpOnly cookie attributes, session isolation, and full CRUD', async () => {
    const srv = await startTestServer({
      sqlitePath: ':memory:',
      getEnv: () => ({ NODE_ENV: 'test', VERIQ_STORAGE_BACKEND: 'sqlite' }),
    });

    try {
      // 1. GET without cookie returns empty list without creating a session
      const initial = await fetch(`${srv.baseUrl}/api/history`);
      assert.equal(initial.status, 200);
      assert.equal(initial.headers.get('set-cookie'), null);
      assert.equal(initial.headers.get('cache-control'), 'no-store, private');
      const initialBody = (await initial.json()) as { entries: HistoryEntry[]; hasSession: boolean };
      assert.deepEqual(initialBody.entries, []);
      assert.equal(initialBody.hasSession, false);

      // 2. State-changing POST without CSRF header is rejected
      const noCsrf = await fetch(`${srv.baseUrl}/api/history`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ entry: makeInvestigationEntry() }),
      });
      assert.equal(noCsrf.status, 403);

      // 3. Browser A saves an entry -> receives HttpOnly session cookie scoped to /api/history
      const saveA = await fetch(`${srv.baseUrl}/api/history`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ entry: makeInvestigationEntry({ id: 'same-id' }) }),
      });
      assert.equal(saveA.status, 201);
      const setCookiesA = saveA.headers.getSetCookie();
      assert.ok(setCookiesA.some((c) => /HttpOnly/i.test(c) && /Path=\/api\/history/i.test(c)));
      const cookieA = extractCookieValue(setCookiesA, 'veriq_history_sid');
      assert.ok(cookieA);

      // 4. Browser B saves an entry with same ID -> isolated cookie
      const saveB = await fetch(`${srv.baseUrl}/api/history`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({
          entry: makeSearchEntry({
            id: 'same-id',
            searchResult: makeSearchResponse({ id: 'same-id', query: 'Browser B private search' }),
          }),
        }),
      });
      assert.equal(saveB.status, 201);
      const cookieB = extractCookieValue(saveB.headers.getSetCookie(), 'veriq_history_sid');
      assert.ok(cookieB);
      assert.notEqual(cookieA, cookieB);

      // 5. Browser A reads only its own investigation entry
      const listA = await fetch(`${srv.baseUrl}/api/history`, { headers: { Cookie: cookieA } });
      const bodyA = (await listA.json()) as { entries: HistoryEntry[]; hasSession: boolean };
      assert.equal(bodyA.hasSession, true);
      assert.equal(bodyA.entries.length, 1);
      assert.equal(bodyA.entries[0].type, 'investigation');

      // 6. Disallowed Origin rejected with 403
      const badOrigin = await fetch(`${srv.baseUrl}/api/history`, {
        method: 'DELETE',
        headers: {
          Origin: 'https://attacker.example',
          Cookie: cookieA,
          'X-Requested-With': 'VERIQ-Client',
        },
      });
      assert.equal(badOrigin.status, 403);

      // 7. Import rejects oversized batch > HISTORY_MAX_IMPORT_BATCH
      const tooMany = Array.from({ length: HISTORY_MAX_IMPORT_BATCH + 1 }, (_, i) =>
        makeSearchEntry({ id: `batch-${i}` })
      );
      const badImport = await fetch(`${srv.baseUrl}/api/history/import`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookieA,
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ entries: tooMany }),
      });
      assert.equal(badImport.status, 400);

      // 8. Browser A deletes its entry; Browser B's entry remains intact
      const delA = await fetch(`${srv.baseUrl}/api/history/same-id`, {
        method: 'DELETE',
        headers: {
          Cookie: cookieA,
          'X-Requested-With': 'VERIQ-Client',
        },
      });
      assert.equal(delA.status, 200);
      const listB = await fetch(`${srv.baseUrl}/api/history`, { headers: { Cookie: cookieB } });
      const bodyB = (await listB.json()) as { entries: HistoryEntry[] };
      assert.equal(bodyB.entries.length, 1);
      assert.equal(bodyB.entries[0].query, 'Browser B private search');

      // 9. Browser B clears all history & cookie is invalidated
      const clearB = await fetch(`${srv.baseUrl}/api/history`, {
        method: 'DELETE',
        headers: {
          Cookie: cookieB,
          'X-Requested-With': 'VERIQ-Client',
        },
      });
      assert.equal(clearB.status, 200);
      assert.ok(clearB.headers.getSetCookie().some((c) => /Max-Age=0/i.test(c)));
      const afterClearB = await fetch(`${srv.baseUrl}/api/history`, { headers: { Cookie: cookieB } });
      const afterClearBody = (await afterClearB.json()) as { entries: HistoryEntry[]; hasSession: boolean };
      assert.equal(afterClearBody.hasSession, false);
      assert.deepEqual(afterClearBody.entries, []);
    } finally {
      await srv.close();
    }
  });

  it('emits Secure; SameSite=Lax; HttpOnly on standalone production and upgrades to SameSite=None; Partitioned for cross-site preview', async () => {
    const standalone = await startTestServer({
      sqlitePath: ':memory:',
      getEnv: () => ({
        NODE_ENV: 'production',
        VERIQ_STORAGE_BACKEND: 'sqlite',
        RENDER_EXTERNAL_URL: 'https://veriq-test.onrender.com',
      }),
    });

    try {
      const addr = new URL(standalone.baseUrl);
      const bodyPayload = JSON.stringify({ entry: makeInvestigationEntry() });
      const { statusCode, setCookies } = await new Promise<{
        statusCode: number;
        setCookies: string[];
      }>((resolve, reject) => {
        const req = http.request(
          {
            hostname: addr.hostname,
            port: addr.port,
            path: '/api/history',
            method: 'POST',
            headers: {
              Host: 'veriq-test.onrender.com',
              Origin: 'https://veriq-test.onrender.com',
              'Sec-Fetch-Site': 'same-origin',
              'Sec-Fetch-Mode': 'cors',
              'Content-Type': 'application/json',
              'Content-Length': Buffer.byteLength(bodyPayload),
              'X-Requested-With': 'VERIQ-Client',
            },
          },
          (res) => {
            res.resume();
            res.on('end', () => {
              resolve({
                statusCode: res.statusCode ?? 0,
                setCookies: res.headers['set-cookie'] ?? [],
              });
            });
          }
        );
        req.on('error', reject);
        req.write(bodyPayload);
        req.end();
      });

      assert.equal(statusCode, 201);
      assert.ok(
        setCookies.some(
          (c) =>
            /HttpOnly/i.test(c) &&
            /Secure/i.test(c) &&
            /SameSite=Lax/i.test(c) &&
            !/Partitioned/i.test(c)
        )
      );
    } finally {
      await standalone.close();
    }

    const crossSite = await startTestServer({
      sqlitePath: ':memory:',
      getEnv: () => ({
        NODE_ENV: 'production',
        VERIQ_STORAGE_BACKEND: 'sqlite',
        ALLOWED_ORIGIN: 'https://veriq-preview.example.com',
        ALLOW_CROSS_SITE_HISTORY_COOKIE: 'true',
      }),
    });

    try {
      const res = await fetch(`${crossSite.baseUrl}/api/history`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://veriq-preview.example.com',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ entry: makeInvestigationEntry() }),
      });
      assert.equal(res.status, 201);
      const setCookies = res.headers.getSetCookie();
      assert.ok(
        setCookies.some(
          (c) =>
            /HttpOnly/i.test(c) &&
            /Secure/i.test(c) &&
            /SameSite=None/i.test(c) &&
            /Partitioned/i.test(c)
        )
      );
    } finally {
      await crossSite.close();
    }
  });

  it('rejects ambiguous duplicate cookies, clears stale cookies, enforces Origin: null, Sec-Fetch-Site, and 415 JSON checks', async () => {
    const srv = await startTestServer({
      sqlitePath: ':memory:',
      getEnv: () => ({ NODE_ENV: 'test', VERIQ_STORAGE_BACKEND: 'sqlite' }),
    });

    try {
      const validTokenA = 'A'.repeat(43);
      const validTokenB = 'B'.repeat(43);

      // Duplicate/ambiguous session cookies are rejected and cleared
      const dupCookie = await fetch(`${srv.baseUrl}/api/history`, {
        headers: {
          Cookie: `veriq_history_sid=${validTokenA}; veriq_history_sid=${validTokenB}`,
        },
      });
      assert.equal(dupCookie.status, 200);
      const dupBody = (await dupCookie.json()) as { hasSession: boolean; entries: HistoryEntry[] };
      assert.equal(dupBody.hasSession, false);
      assert.ok(dupCookie.headers.getSetCookie().some((c) => /Max-Age=0/i.test(c)));

      // Stale unknown cookie triggers Max-Age=0 clearing
      const stale = await fetch(`${srv.baseUrl}/api/history`, {
        headers: { Cookie: `veriq_history_sid=${validTokenA}` },
      });
      assert.equal(stale.status, 200);
      assert.ok(stale.headers.getSetCookie().some((c) => /Max-Age=0/i.test(c)));

      // Origin: null rejected with 403
      const nullOrigin = await fetch(`${srv.baseUrl}/api/history`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'null',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ entry: makeInvestigationEntry() }),
      });
      assert.equal(nullOrigin.status, 403);

      // Sec-Fetch-Site: cross-site without allowed Origin rejected with 403
      const crossSiteNoOrigin = await fetch(`${srv.baseUrl}/api/history`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Sec-Fetch-Site': 'cross-site',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ entry: makeInvestigationEntry() }),
      });
      assert.equal(crossSiteNoOrigin.status, 403);

      // Non-JSON POST rejected with 415 UNSUPPORTED_MEDIA_TYPE
      const nonJson = await fetch(`${srv.baseUrl}/api/history`, {
        method: 'POST',
        headers: {
          'Content-Type': 'text/plain',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: 'not-json',
      });
      assert.equal(nonJson.status, 415);
      const nonJsonBody = (await nonJson.json()) as { code: string };
      assert.equal(nonJsonBody.code, 'UNSUPPORTED_MEDIA_TYPE');
    } finally {
      await srv.close();
    }
  });

  it('enforces session creation rate limit with 429 and Retry-After', async () => {
    const express = (await import('express')).default;
    const store = new HistorySqliteStore(':memory:');
    const app = express();
    app.use(express.json());
    app.use(
      '/api/history',
      createHistoryRouter(store, {
        getEnv: () => ({ NODE_ENV: 'test', VERIQ_STORAGE_BACKEND: 'sqlite' }),
        sessionCreateRateLimitMax: 2,
      })
    );
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr !== 'string');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      for (let i = 0; i < 2; i++) {
        const okRes = await fetch(`${baseUrl}/api/history`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Requested-With': 'VERIQ-Client',
          },
          body: JSON.stringify({ entry: makeInvestigationEntry({ id: `rl-${i}` }) }),
        });
        assert.equal(okRes.status, 201);
      }

      const limited = await fetch(`${baseUrl}/api/history`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ entry: makeInvestigationEntry({ id: 'rl-blocked' }) }),
      });
      assert.equal(limited.status, 429);
      assert.ok(limited.headers.get('retry-after'));
      const body = (await limited.json()) as { code: string };
      assert.equal(body.code, 'SESSION_CREATE_RATE_LIMIT');
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
      await store.close();
    }
  });

  it('returns clean secret-free 503 when PostgreSQL is explicitly requested but unconfigured', async () => {
    const pgStore = new HistoryPostgresStore({ getEnv: () => ({}) });
    const srv = await startTestServer({
      sqlitePath: ':memory:',
      historyStore: pgStore,
      getEnv: () => ({ NODE_ENV: 'test', VERIQ_STORAGE_BACKEND: 'postgres' }),
    });

    try {
      const res = await fetch(`${srv.baseUrl}/api/history`);
      assert.equal(res.status, 503);
      const body = (await res.json()) as { code: string; message: string };
      assert.equal(body.code, 'DATABASE_NOT_CONFIGURED');
      assert.doesNotMatch(body.message, /postgres(ql)?:\/\//i);
    } finally {
      await srv.close();
    }
  });
});
