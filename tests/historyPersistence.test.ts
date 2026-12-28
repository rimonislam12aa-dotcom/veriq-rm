import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { createVeriqApp } from '../server.js';
import { createHistoryRouter } from '../server/historyRoutes.js';
import {
  FORBIDDEN_HISTORY_DB_ROLES,
  HISTORY_DEFAULT_MAX_ENTRIES,
  HISTORY_DEFAULT_REQUIRED_DB_ROLE,
  HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS,
  HISTORY_MAX_ENTRY_BYTES,
  HISTORY_MAX_IMPORT_BATCH,
  HistoryPostgresStore,
  HistorySqliteStore,
  HistoryValidationError,
  assertHistoryRuntimeDsnRole,
  createHistoryStore,
  hashSessionToken,
  isValidSessionTokenFormat,
  resolveHistoryPostgresConnectionString,
  validateAndNormalizeHistoryEntry,
} from '../server/historyStore.js';
import { DatabaseNotConfiguredError } from '../server/phase2Db.js';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import { PostgresDurableEventStore } from '../server/services/eventService.js';
import { PostgresBackgroundJobStore } from '../server/services/jobQueue.js';
import {
  HISTORY_ROLE_ADMIN_DSN_ENV,
  HISTORY_ROLE_PROVISION_CONFIRM_ENV,
  HISTORY_ROLE_PROVISION_CONFIRM_VALUE,
  HISTORY_ROLE_VERIFIER_ENV,
  buildSafePsqlInvocation,
  parseProvisionCliArgs,
  redactProvisionLogMessage,
  runGuardedHistoryRoleProvision,
  validateHistoryRoleProvisionConfig,
} from '../scripts/provision-history-role.js';
import { evaluateHistoryEnvReadiness } from '../scripts/validate-history-env.js';
import {
  FORBIDDEN_ADMIN_ROLES,
  assertSafeTestDsn,
} from './historyLiveIntegration.test.js';
import {
  parseAuditCliArgs,
  printAuditReport,
  redactAuditLogMessage,
  runNeonTestBranchAudit,
  validateNeonTestAuditConfig,
} from '../scripts/audit-neon-history-role.js';
import {
  EXPECTED_NEON_BRANCH_ID_ENV,
  EXPECTED_NEON_PROJECT_ID_ENV,
  HISTORY_LIVE_ALLOWED_HOST_ENV,
  HISTORY_LIVE_BLOCKED_HOSTS_ENV,
  NeonBranchGuardError,
  connectVerifiedLiveNeonAdapter,
  validateLiveNeonTarget,
} from '../server/services/neonBranchGuard.js';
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

  it('role script 005 grants minimal CRUD only on history tables, preserves 007/008/009 grants, and enforces SCRAM verifier', () => {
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
    assert.match(sql, /IF to_regclass\('public\.background_jobs'\) IS NOT NULL THEN\s+GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public\.background_jobs TO veriq_api_history;/is);
    assert.match(sql, /IF to_regclass\('public\.domain_events'\) IS NOT NULL THEN\s+GRANT SELECT, INSERT, UPDATE ON TABLE public\.domain_events TO veriq_api_history;/is);
    assert.match(sql, /IF to_regclass\('public\.chat_threads'\) IS NOT NULL THEN\s+GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public\.chat_threads TO veriq_api_history;/is);
    assert.match(sql, /IF to_regclass\('public\.chat_messages'\) IS NOT NULL THEN\s+GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public\.chat_messages TO veriq_api_history;/is);
    assert.match(sql, /has_table_privilege\('veriq_api_history',\s*'public\.background_jobs',\s*'TRUNCATE'\)/i);
    assert.match(sql, /has_table_privilege\('veriq_api_history',\s*'public\.domain_events',\s*'DELETE'\)/i);
    assert.match(sql, /has_table_privilege\('veriq_api_history',\s*'public\.domain_events',\s*'TRUNCATE'\)/i);
    assert.match(sql, /has_table_privilege\('veriq_api_history',\s*'public\.chat_threads',\s*'TRUNCATE'\)/i);
    assert.match(sql, /has_table_privilege\('veriq_api_history',\s*'public\.chat_messages',\s*'TRUNCATE'\)/i);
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

  it('rejects neondb_owner, admin, and mismatched DSN roles pre-connect across history, job, and event stores without leaking secrets', async () => {
    const ownerSecret = 'OwnerDsnSecret_ShouldNeverLeak_99';
    const ownerDsn = `postgresql://neondb_owner:${ownerSecret}@ep-test.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full`;
    const otherDsn = `postgresql://custom_role:${ownerSecret}@ep-test.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full`;
    const validDsn = `postgresql://veriq_api_history:${ownerSecret}@ep-test.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full`;

    assert.throws(
      () => assertHistoryRuntimeDsnRole(ownerDsn, { NODE_ENV: 'production' }),
      (err: unknown) => {
        assert.ok(err instanceof DatabaseNotConfiguredError);
        assert.equal(err.message.includes(ownerSecret), false);
        assert.equal(err.message.includes('neondb_owner'), false);
        return true;
      }
    );

    assert.throws(
      () =>
        assertHistoryRuntimeDsnRole(validDsn, {
          NODE_ENV: 'production',
          HISTORY_REQUIRED_DB_ROLE: 'neondb_owner',
        }),
      (err: unknown) => err instanceof DatabaseNotConfiguredError
    );

    assert.equal(
      assertHistoryRuntimeDsnRole(validDsn, {
        NODE_ENV: 'production',
        HISTORY_REQUIRED_DB_ROLE: HISTORY_DEFAULT_REQUIRED_DB_ROLE,
      }),
      'veriq_api_history'
    );

    const stores = [
      {
        label: 'HistoryPostgresStore',
        make: (env: NodeJS.ProcessEnv) => new HistoryPostgresStore({ getEnv: () => env }),
        run: (s: HistoryPostgresStore) => s.createSession(60_000),
      },
      {
        label: 'PostgresBackgroundJobStore',
        make: (env: NodeJS.ProcessEnv) => new PostgresBackgroundJobStore({ getEnv: () => env }),
        run: (s: PostgresBackgroundJobStore) => s.claimNextJob({ workerId: 'w-test' }),
      },
      {
        label: 'PostgresDurableEventStore',
        make: (env: NodeJS.ProcessEnv) => new PostgresDurableEventStore({ getEnv: () => env }),
        run: (s: PostgresDurableEventStore) => s.claimNextEvent({ workerId: 'w-test' }),
      },
    ] as const;

    for (const dsn of [ownerDsn, otherDsn]) {
      const env: NodeJS.ProcessEnv = {
        NODE_ENV: 'production',
        DATABASE_URL_HISTORY: dsn,
        HISTORY_REQUIRED_DB_ROLE: HISTORY_DEFAULT_REQUIRED_DB_ROLE,
      };
      for (const spec of stores) {
        const store = (spec.make as (e: NodeJS.ProcessEnv) => never)(env);
        assert.equal(
          (store as { isConfigured(): boolean }).isConfigured(),
          false,
          `${spec.label}.isConfigured() must be false for unsafe DSN`
        );
        await assert.rejects(
          () => (spec.run as (s: never) => Promise<unknown>)(store),
          (err: unknown) => {
            assert.ok(err instanceof DatabaseNotConfiguredError, `${spec.label} should throw DatabaseNotConfiguredError`);
            assert.equal(err.message.includes(ownerSecret), false);
            return true;
          }
        );
      }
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

      // 3. Browser A saves an entry -> receives HttpOnly session cookie scoped to /api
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
      assert.ok(setCookiesA.some((c) => /HttpOnly/i.test(c) && /Path=\/api(?:;|$)/i.test(c)));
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

describe('Neon Test Branch Identity Guard (Offline, Fail-Closed)', () => {
  const TEST_HOST = 'ep-veriq-migration-test.us-east-2.aws.neon.tech';
  const PROD_HOST = 'ep-veriq-prod-main.us-east-2.aws.neon.tech';
  const OTHER_BLOCKED_HOST = 'ep-quiet-star-123456.us-east-2.aws.neon.tech';
  const PROJECT_ID = 'proj_migration_test_abc123';
  const BRANCH_ID = 'br_migration_test_xyz789';
  const TEST_SECRET = 'OfflineGuardTestPw_9944';
  const VALID_DSN = `postgresql://veriq_api_history:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`;

  function makeValidNeonEnv(
    overrides?: Partial<Record<string, string>>
  ): NodeJS.ProcessEnv {
    return {
      [HISTORY_LIVE_ALLOWED_HOST_ENV]: TEST_HOST,
      [HISTORY_LIVE_BLOCKED_HOSTS_ENV]: `${PROD_HOST}, ${OTHER_BLOCKED_HOST}`,
      [EXPECTED_NEON_PROJECT_ID_ENV]: PROJECT_ID,
      [EXPECTED_NEON_BRANCH_ID_ENV]: BRANCH_ID,
      ...overrides,
    } as NodeJS.ProcessEnv;
  }

  it('1. accepts matching host, allowlist, blocklist, SSL verify-full, and server-reported project + branch ID', async () => {
    let adapterCreated = false;
    let adapterClosed = false;
    const { target, identity } = await connectVerifiedLiveNeonAdapter({
      dsn: VALID_DSN,
      dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
      requireDirect: true,
      env: makeValidNeonEnv(),
      createAdapter: () => {
        adapterCreated = true;
        return {
          async query() {
            return {
              rows: [
                {
                  db_name: 'neondb',
                  schema_name: 'public',
                  db_user: 'veriq_api_history',
                  neon_project_id: PROJECT_ID,
                  neon_branch_id: BRANCH_ID,
                },
              ],
            };
          },
          async close() {
            adapterClosed = true;
          },
        };
      },
    });

    assert.equal(adapterCreated, true);
    assert.equal(adapterClosed, false);
    assert.equal(target.hostname, TEST_HOST);
    assert.equal(identity.neonProjectId, PROJECT_ID);
    assert.equal(identity.neonBranchId, BRANCH_ID);
    assert.equal(identity.databaseName, 'neondb');
    assert.equal(identity.schemaName, 'public');
  });

  it('2. rejects wrong server-reported Neon project ID and closes adapter immediately', async () => {
    let adapterClosed = false;
    await assert.rejects(
      () =>
        connectVerifiedLiveNeonAdapter({
          dsn: VALID_DSN,
          dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
          env: makeValidNeonEnv(),
          createAdapter: () => ({
            async query() {
              return {
                rows: [
                  {
                    db_name: 'neondb',
                    schema_name: 'public',
                    db_user: 'veriq_api_history',
                    neon_project_id: 'proj_WRONG_project',
                    neon_branch_id: BRANCH_ID,
                  },
                ],
              };
            },
            async close() {
              adapterClosed = true;
            },
          }),
        }),
      (err: unknown) => {
        assert.ok(err instanceof NeonBranchGuardError);
        assert.match(err.message, /project ID does not match/i);
        assert.equal(err.message.includes(TEST_SECRET), false);
        return true;
      }
    );
    assert.equal(adapterClosed, true);
  });

  it('3. rejects wrong server-reported Neon branch ID (e.g. Production branch) and closes adapter', async () => {
    let adapterClosed = false;
    await assert.rejects(
      () =>
        connectVerifiedLiveNeonAdapter({
          dsn: VALID_DSN,
          dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
          env: makeValidNeonEnv(),
          createAdapter: () => ({
            async query() {
              return {
                rows: [
                  {
                    db_name: 'neondb',
                    schema_name: 'public',
                    db_user: 'veriq_api_history',
                    neon_project_id: PROJECT_ID,
                    neon_branch_id: 'br_main_production',
                  },
                ],
              };
            },
            async close() {
              adapterClosed = true;
            },
          }),
        }),
      (err: unknown) => {
        assert.ok(err instanceof NeonBranchGuardError);
        assert.match(err.message, /branch ID does not match/i);
        assert.equal(err.message.includes(TEST_SECRET), false);
        return true;
      }
    );
    assert.equal(adapterClosed, true);
  });

  it('4. rejects missing or placeholder expected project/branch IDs with ZERO connections opened', async () => {
    const cases: Array<Partial<Record<string, string>>> = [
      { [EXPECTED_NEON_PROJECT_ID_ENV]: '' },
      { [EXPECTED_NEON_BRANCH_ID_ENV]: '' },
      { [EXPECTED_NEON_PROJECT_ID_ENV]: 'CHANGE_ME' },
      { [EXPECTED_NEON_BRANCH_ID_ENV]: 'br_with space' },
    ];

    for (const override of cases) {
      let connectCalled = false;
      await assert.rejects(
        () =>
          connectVerifiedLiveNeonAdapter({
            dsn: VALID_DSN,
            dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
            env: makeValidNeonEnv(override),
            createAdapter: () => {
              connectCalled = true;
              throw new Error('Should never create adapter or connect');
            },
          }),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError);
          assert.equal(err.message.includes(TEST_SECRET), false);
          return true;
        }
      );
      assert.equal(connectCalled, false);
    }
  });

  it('5. rejects blocked Production hostnames (explicit blocklist or prod token) with ZERO connections opened', async () => {
    const prodBlockedUrls = [
      `postgresql://prod_user:${TEST_SECRET}@${OTHER_BLOCKED_HOST}:5432/neondb?sslmode=verify-full`,
      `postgresql://prod_user:${TEST_SECRET}@${PROD_HOST}:5432/neondb?sslmode=verify-full`,
      // Even if operator puts blocked/prod host into ALLOWED_HOST, guard must still block
    ];

    for (const dsn of prodBlockedUrls) {
      let connectCalled = false;
      await assert.rejects(
        () =>
          connectVerifiedLiveNeonAdapter({
            dsn,
            dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
            env: makeValidNeonEnv(),
            createAdapter: () => {
              connectCalled = true;
              throw new Error('Should never connect to Production host');
            },
          }),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError);
          assert.match(err.message, /Production\/blocked/i);
          assert.equal(err.message.includes(TEST_SECRET), false);
          assert.equal(err.message.includes(dsn), false);
          return true;
        }
      );
      assert.equal(connectCalled, false);
    }

    // Accidental copy of a blocked host into VERIQ_HISTORY_LIVE_ALLOWED_HOST still fails closed
    assert.throws(
      () =>
        validateLiveNeonTarget({
          dsn: `postgresql://u:${TEST_SECRET}@${OTHER_BLOCKED_HOST}:5432/neondb?sslmode=verify-full`,
          dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
          env: makeValidNeonEnv({ [HISTORY_LIVE_ALLOWED_HOST_ENV]: OTHER_BLOCKED_HOST }),
        }),
      /Production\/blocked/i
    );
  });

  it('6. rejects hostname mismatch, missing blocked-hosts list, pooler admin DSN, insecure SSL, and DATABASE_URL fallback with ZERO connections', async () => {
    let connectCalled = false;
    const makeSpy = () => {
      connectCalled = true;
      throw new Error('Should never connect');
    };

    // Hostname mismatch
    await assert.rejects(
      () =>
        connectVerifiedLiveNeonAdapter({
          dsn: `postgresql://u:${TEST_SECRET}@ep-other-branch.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full`,
          dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
          env: makeValidNeonEnv(),
          createAdapter: makeSpy,
        }),
      /does not match VERIQ_HISTORY_LIVE_ALLOWED_HOST/i
    );
    assert.equal(connectCalled, false);

    // Missing VERIQ_HISTORY_LIVE_BLOCKED_HOSTS
    await assert.rejects(
      () =>
        connectVerifiedLiveNeonAdapter({
          dsn: VALID_DSN,
          dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
          env: makeValidNeonEnv({ [HISTORY_LIVE_BLOCKED_HOSTS_ENV]: '' }),
          createAdapter: makeSpy,
        }),
      /VERIQ_HISTORY_LIVE_BLOCKED_HOSTS is mandatory/i
    );
    assert.equal(connectCalled, false);

    // Pooler host rejected for direct admin inspection
    const poolerHost = 'ep-veriq-migration-test-pooler.us-east-2.aws.neon.tech';
    await assert.rejects(
      () =>
        connectVerifiedLiveNeonAdapter({
          dsn: `postgresql://u:${TEST_SECRET}@${poolerHost}:5432/neondb?sslmode=verify-full`,
          dsnLabel: 'VERIQ_HISTORY_LIVE_ADMIN_URL',
          requireDirect: true,
          env: makeValidNeonEnv({ [HISTORY_LIVE_ALLOWED_HOST_ENV]: poolerHost }),
          createAdapter: makeSpy,
        }),
      /pooler endpoint/i
    );
    assert.equal(connectCalled, false);

    // Weak sslmode rejected
    await assert.rejects(
      () =>
        connectVerifiedLiveNeonAdapter({
          dsn: `postgresql://u:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=require`,
          dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
          env: makeValidNeonEnv(),
          createAdapter: makeSpy,
        }),
      /sslmode=verify-full/i
    );
    assert.equal(connectCalled, false);

    // DATABASE_URL set in env must NEVER substitute for missing VERIQ_HISTORY_LIVE_DB_URL
    await assert.rejects(
      () =>
        connectVerifiedLiveNeonAdapter({
          dsn: undefined,
          dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
          env: makeValidNeonEnv({ DATABASE_URL: VALID_DSN }),
          createAdapter: makeSpy,
        }),
      /DATABASE_URL fallback is forbidden/i
    );
    assert.equal(connectCalled, false);
  });

  it('7. fails closed on missing or unverifiable server identity (missing GUCs, query failure, wrong db/schema) and closes adapter', async () => {
    const unverifiablePayloads: Array<{
      label: string;
      rows?: Array<Record<string, unknown>>;
      throws?: boolean;
      expectedPattern: RegExp;
    }> = [
      {
        label: 'null neon.project_id',
        rows: [
          {
            db_name: 'neondb',
            schema_name: 'public',
            db_user: 'veriq_api_history',
            neon_project_id: null,
            neon_branch_id: BRANCH_ID,
          },
        ],
        expectedPattern: /neon\.project_id/i,
      },
      {
        label: 'empty neon.branch_id',
        rows: [
          {
            db_name: 'neondb',
            schema_name: 'public',
            db_user: 'veriq_api_history',
            neon_project_id: PROJECT_ID,
            neon_branch_id: '   ',
          },
        ],
        expectedPattern: /neon\.branch_id/i,
      },
      {
        label: 'wrong current_database',
        rows: [
          {
            db_name: 'otherdb',
            schema_name: 'public',
            db_user: 'veriq_api_history',
            neon_project_id: PROJECT_ID,
            neon_branch_id: BRANCH_ID,
          },
        ],
        expectedPattern: /does not match expected target database/i,
      },
      {
        label: 'non-public current_schema',
        rows: [
          {
            db_name: 'neondb',
            schema_name: 'custom_schema',
            db_user: 'veriq_api_history',
            neon_project_id: PROJECT_ID,
            neon_branch_id: BRANCH_ID,
          },
        ],
        expectedPattern: /not "public"/i,
      },
      {
        label: 'query failure',
        throws: true,
        expectedPattern: /unable to query server-reported/i,
      },
    ];

    for (const c of unverifiablePayloads) {
      let adapterClosed = false;
      await assert.rejects(
        () =>
          connectVerifiedLiveNeonAdapter({
            dsn: VALID_DSN,
            dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
            env: makeValidNeonEnv(),
            createAdapter: () => ({
              async query() {
                if (c.throws) throw new Error('simulated query failure');
                return { rows: c.rows };
              },
              async close() {
                adapterClosed = true;
              },
            }),
          }),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError, `${c.label}: expected NeonBranchGuardError`);
          assert.match(err.message, c.expectedPattern);
          return true;
        }
      );
      assert.equal(adapterClosed, true, `${c.label}: expected adapter.close() to be called`);
    }
  });

  it('8. rejects neondb_owner and wrong runtime roles pre-connect and post-connect when role guards are enabled', async () => {
    let connectCalled = false;
    await assert.rejects(
      () =>
        connectVerifiedLiveNeonAdapter({
          dsn: `postgresql://neondb_owner:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
          dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
          expectedUsername: 'veriq_api_history',
          forbiddenUsernames: FORBIDDEN_HISTORY_DB_ROLES,
          env: makeValidNeonEnv(),
          createAdapter: () => {
            connectCalled = true;
            throw new Error('Should never connect as neondb_owner');
          },
        }),
      (err: unknown) => {
        assert.ok(err instanceof NeonBranchGuardError);
        assert.match(err.message, /forbidden role "neondb_owner"/i);
        assert.equal(err.message.includes(TEST_SECRET), false);
        return true;
      }
    );
    assert.equal(connectCalled, false);

    let adapterClosed = false;
    await assert.rejects(
      () =>
        connectVerifiedLiveNeonAdapter({
          dsn: VALID_DSN,
          dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
          expectedUsername: 'veriq_api_history',
          forbiddenUsernames: FORBIDDEN_HISTORY_DB_ROLES,
          env: makeValidNeonEnv(),
          createAdapter: () => ({
            async query() {
              return {
                rows: [
                  {
                    db_name: 'neondb',
                    schema_name: 'public',
                    db_user: 'other_role',
                    neon_project_id: PROJECT_ID,
                    neon_branch_id: BRANCH_ID,
                  },
                ],
              };
            },
            async close() {
              adapterClosed = true;
            },
          }),
        }),
      (err: unknown) => {
        assert.ok(err instanceof NeonBranchGuardError);
        assert.match(err.message, /does not match expected role "veriq_api_history"/i);
        return true;
      }
    );
    assert.equal(adapterClosed, true);
  });

  it('9. fails closed on missing confirmation, invalid SCRAM verifier, pooler/prod host, or non-admin role during history role provisioning', async () => {
    const VALID_SCRAM =
      'SCRAM-SHA-256' + '$4096:c2FsdA==$' + 'c3RvcmVkS2V5:c2VydmVyS2V5';
    const PROD_POOLER = 'ep-veriq-prod-main-pooler.us-east-2.aws.neon.tech';
    const ADMIN_DSN = `postgresql://neondb_owner:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`;

    const baseEnv = makeValidNeonEnv({
      [HISTORY_LIVE_BLOCKED_HOSTS_ENV]: `${PROD_HOST}, ${PROD_POOLER}`,
      [HISTORY_ROLE_PROVISION_CONFIRM_ENV]: HISTORY_ROLE_PROVISION_CONFIRM_VALUE,
      [HISTORY_ROLE_VERIFIER_ENV]: VALID_SCRAM,
      [HISTORY_ROLE_ADMIN_DSN_ENV]: ADMIN_DSN,
    });

    // Dry-run passes when all guards are valid and never executes psql or opens a DB connection
    let connectCalled = false;
    let psqlCalled = false;
    const dryRes = await runGuardedHistoryRoleProvision({
      env: baseEnv,
      dryRun: true,
      createAdapter: () => {
        connectCalled = true;
        throw new Error('Should not connect in dry-run');
      },
      executePsql: () => {
        psqlCalled = true;
      },
    });
    assert.equal(dryRes.mode, 'dry_run');
    assert.equal(connectCalled, false);
    assert.equal(psqlCalled, false);

    // Reject missing confirmation, invalid verifier, runtime role used as admin, pooler host, blocked host, and DATABASE_URL fallback
    const badEnvs: Array<{ label: string; env: NodeJS.ProcessEnv; match: RegExp }> = [
      {
        label: 'missing confirmation',
        env: makeValidNeonEnv({
          [HISTORY_ROLE_VERIFIER_ENV]: VALID_SCRAM,
          [HISTORY_ROLE_ADMIN_DSN_ENV]: ADMIN_DSN,
        }),
        match: /PROVISION_HISTORY_ROLE/i,
      },
      {
        label: 'plaintext instead of SCRAM verifier',
        env: makeValidNeonEnv({
          [HISTORY_ROLE_PROVISION_CONFIRM_ENV]: HISTORY_ROLE_PROVISION_CONFIRM_VALUE,
          [HISTORY_ROLE_VERIFIER_ENV]: 'plaintext-password',
          [HISTORY_ROLE_ADMIN_DSN_ENV]: ADMIN_DSN,
        }),
        match: /SCRAM-SHA-256/i,
      },
      {
        label: 'veriq_api_history passed as admin DSN',
        env: makeValidNeonEnv({
          [HISTORY_ROLE_PROVISION_CONFIRM_ENV]: HISTORY_ROLE_PROVISION_CONFIRM_VALUE,
          [HISTORY_ROLE_VERIFIER_ENV]: VALID_SCRAM,
          [HISTORY_ROLE_ADMIN_DSN_ENV]: VALID_DSN,
        }),
        match: /forbidden role "veriq_api_history"/i,
      },
      {
        label: 'DATABASE_URL fallback forbidden',
        env: makeValidNeonEnv({
          [HISTORY_ROLE_PROVISION_CONFIRM_ENV]: HISTORY_ROLE_PROVISION_CONFIRM_VALUE,
          [HISTORY_ROLE_VERIFIER_ENV]: VALID_SCRAM,
          DATABASE_URL: ADMIN_DSN,
        }),
        match: /DATABASE_URL fallback is forbidden/i,
      },
      {
        label: 'pooler endpoint rejected',
        env: makeValidNeonEnv({
          [HISTORY_ROLE_PROVISION_CONFIRM_ENV]: HISTORY_ROLE_PROVISION_CONFIRM_VALUE,
          [HISTORY_ROLE_VERIFIER_ENV]: VALID_SCRAM,
          [HISTORY_LIVE_ALLOWED_HOST_ENV]: 'ep-veriq-migration-test-pooler.us-east-2.aws.neon.tech',
          [HISTORY_ROLE_ADMIN_DSN_ENV]: `postgresql://neondb_owner:${TEST_SECRET}@ep-veriq-migration-test-pooler.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full`,
        }),
        match: /pooler endpoint/i,
      },
    ];

    for (const c of badEnvs) {
      assert.throws(
        () => validateHistoryRoleProvisionConfig(c.env),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError, `${c.label}: expected NeonBranchGuardError`);
          assert.match(err.message, c.match);
          assert.equal(err.message.includes(TEST_SECRET), false);
          return true;
        }
      );
    }

    // Wrong server-side branch ID aborts BEFORE psql runs
    let adapterClosed = false;
    let executedAfterMismatch = false;
    await assert.rejects(
      () =>
        runGuardedHistoryRoleProvision({
          env: baseEnv,
          createAdapter: () => ({
            async query() {
              return {
                rows: [
                  {
                    db_name: 'neondb',
                    schema_name: 'public',
                    db_user: 'neondb_owner',
                    neon_project_id: PROJECT_ID,
                    neon_branch_id: 'br_wrong_production',
                  },
                ],
              };
            },
            async close() {
              adapterClosed = true;
            },
          }),
          executePsql: () => {
            executedAfterMismatch = true;
          },
        }),
      (err: unknown) => err instanceof NeonBranchGuardError && /branch ID does not match/i.test(err.message)
    );
    assert.equal(adapterClosed, true);
    assert.equal(executedAfterMismatch, false);

    // Reject loopback target and identical runtime/admin DSN
    assert.throws(
      () =>
        validateHistoryRoleProvisionConfig(
          makeValidNeonEnv({
            [HISTORY_ROLE_PROVISION_CONFIRM_ENV]: HISTORY_ROLE_PROVISION_CONFIRM_VALUE,
            [HISTORY_ROLE_VERIFIER_ENV]: VALID_SCRAM,
            [HISTORY_LIVE_ALLOWED_HOST_ENV]: '127.0.0.1',
            [HISTORY_ROLE_ADMIN_DSN_ENV]: `postgresql://neondb_owner:${TEST_SECRET}@127.0.0.1:5432/neondb?sslmode=verify-full`,
          })
        ),
      /loopback is not permitted/i
    );
    assert.throws(
      () =>
        validateHistoryRoleProvisionConfig({
          ...baseEnv,
          DATABASE_URL_HISTORY: ADMIN_DSN,
        }),
      /must not be identical to runtime history credentials/i
    );

    // Safe psql invocation never exposes password in CLI args and always passes -X and ON_ERROR_STOP=1
    const psqlPlan = buildSafePsqlInvocation({
      adminDsn: ADMIN_DSN,
      sqlFilePath: 'db/roles/005_history_role_grants.sql',
      verifier: VALID_SCRAM,
    });
    assert.ok(psqlPlan.args.includes('-X'));
    assert.ok(psqlPlan.args.includes('ON_ERROR_STOP=1'));
    assert.equal(psqlPlan.args.some((a) => a.includes(TEST_SECRET)), false);
    assert.equal(psqlPlan.envOverrides.PGPASSWORD, TEST_SECRET);
    assert.equal(psqlPlan.envOverrides[HISTORY_ROLE_VERIFIER_ENV], VALID_SCRAM);

    // Failing psql step redacts errors cleanly and closes verification adapter first
    let adapterClosedOnPsqlFail = false;
    await assert.rejects(
      () =>
        runGuardedHistoryRoleProvision({
          env: baseEnv,
          createAdapter: () => ({
            async query() {
              return {
                rows: [
                  {
                    db_name: 'neondb',
                    schema_name: 'public',
                    db_user: 'neondb_owner',
                    neon_project_id: PROJECT_ID,
                    neon_branch_id: BRANCH_ID,
                  },
                ],
              };
            },
            async close() {
              adapterClosedOnPsqlFail = true;
            },
          }),
          executePsql: () => {
            throw new Error(`psql failed with ${TEST_SECRET}`);
          },
        }),
      (err: unknown) => {
        assert.ok(err instanceof NeonBranchGuardError);
        assert.match(err.message, /psql execution failed/i);
        assert.equal(err.message.includes(TEST_SECRET), false);
        return true;
      }
    );
    assert.equal(adapterClosedOnPsqlFail, true);

    // Read-only audit SQL checklist file exists and wraps queries in BEGIN READ ONLY ... ROLLBACK
    const auditSql = fs.readFileSync(
      path.resolve(process.cwd(), 'db/audit/neon_history_role_readonly_audit.sql'),
      'utf8'
    );
    assert.match(auditSql, /^\s*BEGIN READ ONLY;/m);
    assert.match(auditSql, /^\s*ROLLBACK;\s*$/m);
    assert.match(auditSql, /neon\.project_id/);
    assert.match(auditSql, /neon\.branch_id/);
    assert.match(auditSql, /public\.background_jobs/);
    assert.match(auditSql, /public\.domain_events/);
  });

  it('10. evaluateHistoryEnvReadiness matches provisioning rules and prints only PASS/FAIL/MISSING without secrets or hostnames', () => {
    const VALID_SCRAM =
      'SCRAM-SHA-256' + '$4096:c2FsdA==$' + 'c3RvcmVkS2V5:c2VydmVyS2V5';
    const PROD_POOLER = 'ep-veriq-prod-main-pooler.us-east-2.aws.neon.tech';
    const RUNTIME_SECRET = 'DistinctRuntimePw_5566';
    const ADMIN_DSN = `postgresql://neondb_owner:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`;
    const DISTINCT_RUNTIME_DSN = `postgresql://veriq_api_history:${RUNTIME_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`;

    // Unknown CLI flag (e.g. typo --dryrun) is rejected instead of running live provisioning
    assert.deepEqual(parseProvisionCliArgs([]), { dryRun: false });
    assert.deepEqual(parseProvisionCliArgs(['--dry-run']), { dryRun: true });
    assert.throws(() => parseProvisionCliArgs(['--dryrun']), /unrecognized CLI argument/i);

    // Hostname redaction scrubs .neon.tech hosts and quoted host strings
    const scrubbedErr = redactProvisionLogMessage(
      `hostname "ep-secret.internal" does not match VERIQ_HISTORY_LIVE_ALLOWED_HOST ("${TEST_HOST}")`
    );
    assert.equal(scrubbedErr.includes('ep-secret.internal'), false);
    assert.equal(scrubbedErr.includes(TEST_HOST), false);

    // Safe psql invocation clears ambient PG* routing vars
    const psqlCleanPlan = buildSafePsqlInvocation({
      adminDsn: ADMIN_DSN,
      sqlFilePath: 'db/roles/005_history_role_grants.sql',
      verifier: VALID_SCRAM,
    });
    assert.equal(psqlCleanPlan.envOverrides.PGHOST, undefined);
    assert.equal(psqlCleanPlan.envOverrides.PGSERVICE, undefined);
    assert.ok('PGHOST' in psqlCleanPlan.envOverrides);

    // All missing under empty env
    const emptyRes = evaluateHistoryEnvReadiness({});
    assert.ok(emptyRes.every((r) => r.status === 'MISSING' || r.name === 'TLS_ENV_OVERRIDES'));

    // Fully valid env passes every gate
    const fullEnv: NodeJS.ProcessEnv = {
      [HISTORY_ROLE_PROVISION_CONFIRM_ENV]: HISTORY_ROLE_PROVISION_CONFIRM_VALUE,
      [HISTORY_ROLE_VERIFIER_ENV]: VALID_SCRAM,
      [EXPECTED_NEON_PROJECT_ID_ENV]: PROJECT_ID,
      [EXPECTED_NEON_BRANCH_ID_ENV]: BRANCH_ID,
      [HISTORY_LIVE_ALLOWED_HOST_ENV]: TEST_HOST,
      [HISTORY_LIVE_BLOCKED_HOSTS_ENV]: `${PROD_HOST}, ${PROD_POOLER}`,
      [HISTORY_ROLE_ADMIN_DSN_ENV]: ADMIN_DSN,
      VERIQ_HISTORY_LIVE_ADMIN_URL: ADMIN_DSN,
      DATABASE_URL_HISTORY: DISTINCT_RUNTIME_DSN,
      VERIQ_HISTORY_LIVE_DB_URL: DISTINCT_RUNTIME_DSN,
      HISTORY_REQUIRED_DB_ROLE: 'veriq_api_history',
    };
    const passRes = evaluateHistoryEnvReadiness(fullEnv);
    assert.ok(
      passRes.every((r) => r.status === 'PASS'),
      `Expected all PASS, got: ${JSON.stringify(passRes)}`
    );

    // Output formatting contains zero secrets, hostnames, project IDs, or branch IDs
    const serialized = passRes.map((r) => `${r.name}: ${r.status}`).join('\n');
    for (const forbidden of [
      TEST_SECRET,
      RUNTIME_SECRET,
      TEST_HOST,
      PROD_HOST,
      PROJECT_ID,
      BRANCH_ID,
      VALID_SCRAM,
    ]) {
      assert.equal(serialized.includes(forbidden), false);
    }

    // Reusing the same password between admin and runtime fails separation & provisioning config
    const reusedPwRes = evaluateHistoryEnvReadiness({
      ...fullEnv,
      DATABASE_URL_HISTORY: VALID_DSN, // shares TEST_SECRET with ADMIN_DSN
    });
    assert.equal(reusedPwRes.find((r) => r.name === 'CREDENTIAL_SEPARATION')?.status, 'FAIL');
    assert.equal(reusedPwRes.find((r) => r.name === 'PROVISIONING_CONFIG_GATE')?.status, 'FAIL');

    // Placeholder angle-bracket IDs are rejected
    const placeholderIdRes = evaluateHistoryEnvReadiness({
      ...fullEnv,
      [EXPECTED_NEON_PROJECT_ID_ENV]: '<NEON_PROJECT_ID>',
    });
    assert.equal(
      placeholderIdRes.find((r) => r.name === EXPECTED_NEON_PROJECT_ID_ENV)?.status,
      'FAIL'
    );

    // Flags missing pooler in blocked hosts, insecure PGSSLMODE, and duplicate blocked entries
    const missingPoolerRes = evaluateHistoryEnvReadiness({
      ...fullEnv,
      [HISTORY_LIVE_BLOCKED_HOSTS_ENV]: PROD_HOST,
    });
    assert.equal(
      missingPoolerRes.find((r) => r.name === 'BLOCKED_HOSTS_DIRECT_AND_POOLER')?.status,
      'FAIL'
    );
    assert.equal(
      missingPoolerRes.find((r) => r.name === 'PROVISIONING_CONFIG_GATE')?.status,
      'FAIL'
    );

    const insecureSslRes = evaluateHistoryEnvReadiness({
      ...fullEnv,
      PGSSLMODE: 'require',
    });
    assert.equal(insecureSslRes.find((r) => r.name === 'TLS_ENV_OVERRIDES')?.status, 'FAIL');
    assert.equal(insecureSslRes.find((r) => r.name === 'PROVISIONING_CONFIG_GATE')?.status, 'FAIL');

    const dupBlockedRes = evaluateHistoryEnvReadiness({
      ...fullEnv,
      [HISTORY_LIVE_BLOCKED_HOSTS_ENV]: `${PROD_HOST}, ${PROD_HOST}`,
    });
    assert.equal(
      dupBlockedRes.find((r) => r.name === HISTORY_LIVE_BLOCKED_HOSTS_ENV)?.status,
      'FAIL'
    );
  });

  it('11. assertSafeTestDsn enforces fail-closed branch guards, mandatory role, and admin/runtime separation', () => {
    const RUNTIME_SECRET = 'DistinctRuntimePw_7788';
    const ADMIN_DSN = `postgresql://neondb_owner:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`;
    const RUNTIME_DSN = `postgresql://veriq_api_history:${RUNTIME_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`;

    const liveEnv: NodeJS.ProcessEnv = {
      [EXPECTED_NEON_PROJECT_ID_ENV]: PROJECT_ID,
      [EXPECTED_NEON_BRANCH_ID_ENV]: BRANCH_ID,
      [HISTORY_LIVE_ALLOWED_HOST_ENV]: TEST_HOST,
      [HISTORY_LIVE_BLOCKED_HOSTS_ENV]: `${PROD_HOST}, ep-veriq-prod-pooler.us-east-2.aws.neon.tech`,
      VERIQ_HISTORY_LIVE_DB_URL: RUNTIME_DSN,
      DATABASE_URL_HISTORY: RUNTIME_DSN,
      VERIQ_HISTORY_LIVE_ADMIN_URL: ADMIN_DSN,
      HISTORY_REQUIRED_DB_ROLE: 'veriq_api_history',
    };

    // 1. Valid DSNs parse safely
    const parsedRt = assertSafeTestDsn(RUNTIME_DSN, 'VERIQ_HISTORY_LIVE_DB_URL', false, liveEnv);
    assert.equal(parsedRt.hostname, TEST_HOST);
    const parsedAdmin = assertSafeTestDsn(ADMIN_DSN, 'VERIQ_HISTORY_LIVE_ADMIN_URL', true, liveEnv);
    assert.equal(parsedAdmin.hostname, TEST_HOST);

    // 2. Missing or mismatched HISTORY_REQUIRED_DB_ROLE fails closed
    assert.throws(
      () => assertSafeTestDsn(RUNTIME_DSN, 'VERIQ_HISTORY_LIVE_DB_URL', false, { ...liveEnv, HISTORY_REQUIRED_DB_ROLE: undefined }),
      /HISTORY_REQUIRED_DB_ROLE is mandatory/i
    );
    assert.throws(
      () => assertSafeTestDsn(RUNTIME_DSN, 'VERIQ_HISTORY_LIVE_DB_URL', false, { ...liveEnv, HISTORY_REQUIRED_DB_ROLE: 'neondb_owner' }),
      /HISTORY_REQUIRED_DB_ROLE is mandatory/i
    );

    // 3. Runtime DSN authenticating as neondb_owner or non-history role fails closed
    assert.throws(
      () => assertSafeTestDsn(ADMIN_DSN, 'VERIQ_HISTORY_LIVE_DB_URL', false, liveEnv),
      /(?:must not authenticate as privileged or forbidden role|must authenticate as "veriq_api_history")/i
    );
    const unapprovedRuntimeDsn = `postgresql://random_user:${RUNTIME_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`;
    assert.throws(
      () => assertSafeTestDsn(unapprovedRuntimeDsn, 'VERIQ_HISTORY_LIVE_DB_URL', false, liveEnv),
      /must authenticate as "veriq_api_history"/i
    );

    // 4. Admin DSN reusing runtime role veriq_api_history or read-only role fails closed
    assert.throws(
      () => assertSafeTestDsn(RUNTIME_DSN, 'VERIQ_HISTORY_LIVE_ADMIN_URL', true, liveEnv),
      /(?:must remain separate from runtime history credentials|must not reuse the runtime history database role|must not authenticate as privileged or forbidden role)/i
    );
    const separateHistoryDsn = `postgresql://veriq_api_history:DifferentPw1234@${TEST_HOST}:5432/neondb?sslmode=verify-full`;
    assert.throws(
      () => assertSafeTestDsn(separateHistoryDsn, 'VERIQ_HISTORY_LIVE_ADMIN_URL', true, liveEnv),
      /(?:must not reuse the runtime history database role|must not authenticate as privileged or forbidden role "veriq_api_history")/i
    );
    const roAdminDsn = `postgresql://veriq_api_ro:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`;
    assert.throws(
      () => assertSafeTestDsn(roAdminDsn, 'VERIQ_HISTORY_LIVE_ADMIN_URL', true, liveEnv),
      /must not authenticate as privileged or forbidden role "veriq_api_ro"/i
    );

    // 5. Shared password between admin and runtime fails closed
    const sharedPwAdminDsn = `postgresql://neondb_owner:${RUNTIME_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`;
    assert.throws(
      () => assertSafeTestDsn(sharedPwAdminDsn, 'VERIQ_HISTORY_LIVE_ADMIN_URL', true, liveEnv),
      /must not reuse the runtime history password/i
    );

    // 6. Blocked production host in live DSN fails closed
    const prodAdminDsn = `postgresql://neondb_owner:${TEST_SECRET}@${PROD_HOST}:5432/neondb?sslmode=verify-full`;
    assert.throws(
      () => assertSafeTestDsn(prodAdminDsn, 'VERIQ_HISTORY_LIVE_ADMIN_URL', true, { ...liveEnv, [HISTORY_LIVE_ALLOWED_HOST_ENV]: PROD_HOST }),
      /designated as a Production\/blocked database target/i
    );
  });

  it('12. runNeonTestBranchAudit and audit CLI enforce strictly read-only execution, schema audits, and fail-closed guards', async () => {
    const PROD_POOLER_HOST = 'ep-veriq-prod-pooler.us-east-2.aws.neon.tech';
    const auditEnv: NodeJS.ProcessEnv = {
      [EXPECTED_NEON_PROJECT_ID_ENV]: PROJECT_ID,
      [EXPECTED_NEON_BRANCH_ID_ENV]: BRANCH_ID,
      [HISTORY_LIVE_ALLOWED_HOST_ENV]: TEST_HOST,
      [HISTORY_LIVE_BLOCKED_HOSTS_ENV]: `${PROD_HOST}, ${PROD_POOLER_HOST}`,
      ADMIN_DIRECT_DATABASE_URL: `postgresql://neondb_owner:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
    };

    // 1. Missing ADMIN_DIRECT_DATABASE_URL fails closed
    assert.throws(
      () => validateNeonTestAuditConfig({ ...auditEnv, ADMIN_DIRECT_DATABASE_URL: undefined, VERIQ_HISTORY_LIVE_ADMIN_URL: undefined }),
      /Audit blocked: ADMIN_DIRECT_DATABASE_URL .* must be configured/i
    );

    // 2. Loopback host fails closed
    assert.throws(
      () =>
        validateNeonTestAuditConfig({
          ...auditEnv,
          ADMIN_DIRECT_DATABASE_URL: `postgresql://neondb_owner:${TEST_SECRET}@127.0.0.1:5432/neondb?sslmode=verify-full`,
          [HISTORY_LIVE_ALLOWED_HOST_ENV]: '127.0.0.1',
        }),
      /loopback is not permitted/i
    );

    // 3. Non-neon host fails closed
    assert.throws(
      () =>
        validateNeonTestAuditConfig({
          ...auditEnv,
          ADMIN_DIRECT_DATABASE_URL: `postgresql://neondb_owner:${TEST_SECRET}@db.external.com:5432/neondb?sslmode=verify-full`,
          [HISTORY_LIVE_ALLOWED_HOST_ENV]: 'db.external.com',
        }),
      /must target an isolated Neon/i
    );

    // 4. Missing pooler in blocked hosts fails closed
    assert.throws(
      () =>
        validateNeonTestAuditConfig({
          ...auditEnv,
          [HISTORY_LIVE_BLOCKED_HOSTS_ENV]: PROD_HOST,
        }),
      /must include both direct and pooler Production hostnames/i
    );

    // 5. Forbidden role (e.g. veriq_api_history) in admin DSN fails closed
    assert.throws(
      () =>
        validateNeonTestAuditConfig({
          ...auditEnv,
          ADMIN_DIRECT_DATABASE_URL: `postgresql://veriq_api_history:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
        }),
      /must not authenticate as privileged or forbidden role "veriq_api_history"/i
    );

    // 6. Valid config parses successfully
    const validated = validateNeonTestAuditConfig(auditEnv);
    assert.equal(validated.target.hostname, TEST_HOST);
    assert.equal(validated.target.databaseName, 'neondb');

    // 7. CLI argument parsing
    assert.deepEqual(parseAuditCliArgs([]), { dryRun: false, json: false });
    assert.deepEqual(parseAuditCliArgs(['--dry-run']), { dryRun: true, json: false });
    assert.deepEqual(parseAuditCliArgs(['--json']), { dryRun: false, json: true });
    assert.deepEqual(parseAuditCliArgs(['--dry-run', '--json']), { dryRun: true, json: true });
    assert.throws(() => parseAuditCliArgs(['--unknown']), /unrecognized CLI argument "--unknown"/i);

    // 8. Log message redaction
    const redacted = redactAuditLogMessage(`Failed to connect to ${VALID_DSN}`);
    assert.equal(redacted.includes(TEST_HOST), false);
    assert.equal(redacted.includes(TEST_SECRET), false);
    assert.ok(redacted.includes('[REDACTED'));

    // 9. Dry-run mode completes with zero connections opened
    const dryReport = await runNeonTestBranchAudit({ env: auditEnv, dryRun: true });
    assert.equal(dryReport.mode, 'dry_run');
    assert.equal(dryReport.identity, null);
    assert.equal(dryReport.migrations.ledgerTableExists, false);
    assert.equal(dryReport.migrations.missingRequiredVersions.length, 8);
    assert.equal(dryReport.historyRole, null);

    // 10. Audited mode executes strictly read-only queries inside BEGIN READ ONLY ... ROLLBACK
    const executedQueries: string[] = [];
    let adapterClosed = false;
    const auditReport = await runNeonTestBranchAudit({
      env: auditEnv,
      dryRun: false,
      createAdapter: () => ({
        async query(text: string) {
          executedQueries.push(text.trim());
          if (text.includes('current_database() AS db_name')) {
            return {
              rows: [
                {
                  db_name: 'neondb',
                  schema_name: 'public',
                  db_user: 'neondb_owner',
                  neon_project_id: PROJECT_ID,
                  neon_branch_id: BRANCH_ID,
                },
              ],
            };
          }
          if (text.includes("to_regclass('public.schema_migrations')")) {
            return { rows: [{ tbl: 'public.schema_migrations' }] };
          }
          if (text.includes('FROM public.schema_migrations')) {
            return {
              rows: [
                { version: '001' },
                { version: '002' },
                { version: '003' },
                { version: '004' },
                { version: '005' },
                { version: '006' },
                { version: '007' },
                { version: '008' },
              ],
            };
          }
          if (text.includes("to_regclass('public.client_sessions')")) {
            return {
              rows: [
                {
                  cs: 'public.client_sessions',
                  ih: 'public.investigation_history',
                  bj: 'public.background_jobs',
                  de: 'public.domain_events',
                },
              ],
            };
          }
          if (text.includes('FROM pg_catalog.pg_roles r') && text.includes("'veriq_api_history'")) {
            return {
              rows: [
                {
                  rolname: 'veriq_api_history',
                  rolcanlogin: true,
                  rolinherit: false,
                  rolsuper: false,
                  rolcreatedb: false,
                  rolcreaterole: false,
                  rolreplication: false,
                  rolbypassrls: false,
                  memberships_count: 0,
                  owned_count: 0,
                  can_connect_db: true,
                  can_create_db: false,
                  can_create_public: false,
                },
              ],
            };
          }
          if (text.includes("has_table_privilege('veriq_api_history'")) {
            return {
              rows: [
                {
                  tbl_exists: true,
                  can_select: true,
                  can_insert: true,
                  can_update: true,
                  can_delete: false,
                  can_truncate: false,
                },
              ],
            };
          }
          return { rows: [] };
        },
        async close() {
          adapterClosed = true;
        },
      }),
    });

    assert.equal(adapterClosed, true);
    assert.equal(auditReport.mode, 'audited');
    assert.equal(auditReport.identity?.neonProjectId, PROJECT_ID);
    assert.equal(auditReport.identity?.neonBranchId, BRANCH_ID);
    assert.equal(auditReport.migrations.ledgerTableExists, true);
    assert.equal(auditReport.migrations.appliedVersions.length, 8);
    assert.equal(auditReport.migrations.missingRequiredVersions.length, 0);
    assert.equal(auditReport.tables.clientSessionsExists, true);
    assert.equal(auditReport.tables.investigationHistoryExists, true);
    assert.equal(auditReport.tables.backgroundJobsExists, true);
    assert.equal(auditReport.tables.domainEventsExists, true);
    assert.equal(auditReport.historyRole?.exists, true);
    assert.equal(auditReport.historyRole?.canLogin, true);
    assert.equal(auditReport.historyRole?.noInherit, true);
    assert.equal(auditReport.historyRole?.isSuperuser, false);
    assert.equal(auditReport.historyRole?.rolcreatedb, false);
    assert.equal(auditReport.historyRole?.rolcreaterole, false);
    assert.equal(auditReport.historyRole?.rolreplication, false);
    assert.equal(auditReport.historyRole?.rolbypassrls, false);
    assert.equal(auditReport.historyRole?.canCreateDb, false);
    assert.equal(auditReport.historyRole?.canCreatePublicSchema, false);

    // Strictly read-only query verification: BEGIN READ ONLY is the first query after identity check, and transaction is rolled back
    const readOnlyIdx = executedQueries.indexOf('BEGIN READ ONLY;');
    assert.ok(readOnlyIdx > 0, 'BEGIN READ ONLY; must be issued before any audit queries');
    assert.ok(executedQueries.includes('ROLLBACK;'), 'ROLLBACK; must be issued to end the read-only transaction');
  });

  it('13. reports all seven PostgreSQL role flags (including rolcreatedb, rolcreaterole, rolreplication, rolbypassrls) in audit object and console summary', async () => {
    const PROD_POOLER_HOST = 'ep-veriq-prod-pooler.us-east-2.aws.neon.tech';
    const auditEnv = makeValidNeonEnv({
      [HISTORY_LIVE_BLOCKED_HOSTS_ENV]: `${PROD_HOST}, ${PROD_POOLER_HOST}`,
      ADMIN_DIRECT_DATABASE_URL: `postgresql://neondb_owner:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
    });
    const flaggedReport = await runNeonTestBranchAudit({
      env: auditEnv,
      dryRun: false,
      createAdapter: () => ({
        async query(text: string) {
          if (text.includes('current_database() AS db_name')) {
            return {
              rows: [
                {
                  db_name: 'neondb',
                  schema_name: 'public',
                  db_user: 'neondb_owner',
                  neon_project_id: PROJECT_ID,
                  neon_branch_id: BRANCH_ID,
                },
              ],
            };
          }
          if (text.includes('FROM pg_catalog.pg_roles r') && text.includes("'veriq_api_history'")) {
            return {
              rows: [
                {
                  rolname: 'veriq_api_history',
                  rolcanlogin: false,
                  rolinherit: true,
                  rolsuper: false,
                  rolcreatedb: true,
                  rolcreaterole: true,
                  rolreplication: true,
                  rolbypassrls: true,
                  memberships_count: 0,
                  owned_count: 0,
                  can_connect_db: true,
                  can_create_db: false,
                  can_create_public: false,
                },
              ],
            };
          }
          return { rows: [] };
        },
        async close() {},
      }),
    });

    assert.equal(flaggedReport.historyRole?.canLogin, false);
    assert.equal(flaggedReport.historyRole?.noInherit, false);
    assert.equal(flaggedReport.historyRole?.isSuperuser, false);
    assert.equal(flaggedReport.historyRole?.rolcreatedb, true);
    assert.equal(flaggedReport.historyRole?.rolcreaterole, true);
    assert.equal(flaggedReport.historyRole?.rolreplication, true);
    assert.equal(flaggedReport.historyRole?.rolbypassrls, true);

    const safeLines: string[] = [];
    const unsafeLines: string[] = [];
    const origLog = console.log;
    try {
      console.log = (...args: unknown[]) => {
        unsafeLines.push(args.map(String).join(' '));
      };
      printAuditReport(flaggedReport);

      console.log = (...args: unknown[]) => {
        safeLines.push(args.map(String).join(' '));
      };
      printAuditReport({
        ...flaggedReport,
        historyRole: flaggedReport.historyRole
          ? {
              ...flaggedReport.historyRole,
              canLogin: true,
              noInherit: true,
              isSuperuser: false,
              rolcreatedb: false,
              rolcreaterole: false,
              rolreplication: false,
              rolbypassrls: false,
            }
          : null,
      });
    } finally {
      console.log = origLog;
    }

    const unsafeOut = unsafeLines.join('\n');
    assert.match(unsafeOut, /LOGIN: NO/);
    assert.match(unsafeOut, /NOINHERIT: NO/);
    assert.match(unsafeOut, /Superuser: NO/);
    assert.match(unsafeOut, /rolcreatedb: YES \(UNSAFE\)/);
    assert.match(unsafeOut, /rolcreaterole: YES \(UNSAFE\)/);
    assert.match(unsafeOut, /rolreplication: YES \(UNSAFE\)/);
    assert.match(unsafeOut, /rolbypassrls: YES \(UNSAFE\)/);

    const safeOut = safeLines.join('\n');
    assert.match(safeOut, /LOGIN: YES/);
    assert.match(safeOut, /NOINHERIT: YES/);
    assert.match(safeOut, /Superuser: NO/);
    assert.match(safeOut, /rolcreatedb: NO/);
    assert.match(safeOut, /rolcreaterole: NO/);
    assert.match(safeOut, /rolreplication: NO/);
    assert.match(safeOut, /rolbypassrls: NO/);
  });
});

