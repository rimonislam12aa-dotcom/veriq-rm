import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { describe, it } from 'node:test';
import { URL } from 'node:url';
import express from 'express';
import { createHistoryRouter } from '../server/historyRoutes.js';
import {
  FORBIDDEN_HISTORY_DB_ROLES,
  HISTORY_DEFAULT_MAX_ENTRIES,
  HISTORY_DEFAULT_REQUIRED_DB_ROLE,
  HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS,
  HistoryPostgresStore,
  hashSessionToken,
} from '../server/historyStore.js';
import { DatabaseNotConfiguredError } from '../server/phase2Db.js';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import {
  connectVerifiedLiveNeonAdapter,
  NeonBranchGuardError,
  validateLiveNeonTarget,
} from '../server/services/neonBranchGuard.js';
import type { HistoryEntry, InvestigationReport, WebSearchResponse } from '../src/types/veriq.js';

/**
 * Opt-in LIVE PostgreSQL integration suite for Phase 3F History Persistence.
 *
 * Strictly skipped unless VERIQ_HISTORY_LIVE_TESTS=1 is explicitly set.
 * Designed ONLY for an isolated Test database (e.g. Neon Migration_test branch
 * or disposable loopback PostgreSQL 18 instance) — NEVER Production.
 *
 * Required env vars when VERIQ_HISTORY_LIVE_TESTS=1:
 *   VERIQ_HISTORY_LIVE_DB_URL                Dedicated veriq_api_history DSN (sslmode=verify-full for remote)
 *   VERIQ_HISTORY_LIVE_ALLOWED_HOST          Exact approved bare hostname of the isolated Test database
 *   VERIQ_HISTORY_LIVE_BLOCKED_HOSTS         Comma-separated Production/blocked hostnames (mandatory)
 *   VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID Expected server-reported neon.project_id
 *   VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID  Expected server-reported neon.branch_id
 *
 * Optional env vars (enable admin-assisted ledger/idempotency/expiry checks):
 *   VERIQ_HISTORY_LIVE_ADMIN_URL       Direct admin/owner DSN for Migration_test (read-only ledger check + test-row expiry backdate)
 *
 * Optional live Render Test HTTP smoke check:
 *   VERIQ_HISTORY_LIVE_BASE_URL        e.g. https://veriq-test.onrender.com
 */

const LIVE_ENABLED = process.env.VERIQ_HISTORY_LIVE_TESTS === '1';
const HISTORY_DSN = (process.env.VERIQ_HISTORY_LIVE_DB_URL ?? '').trim();
const ADMIN_DSN = (process.env.VERIQ_HISTORY_LIVE_ADMIN_URL ?? '').trim();
const LIVE_BASE_URL = (process.env.VERIQ_HISTORY_LIVE_BASE_URL ?? '').trim().replace(/\/+$/, '');

const PROD_HOST_TOKEN_RE = /(?:^|[.\-_])(prod|production)(?:$|[.\-_])/i;

const UNRELATED_TABLES = [
  'public.crawl_domains',
  'public.crawl_urls',
  'public.documents',
  'public.crawl_runs',
  'public.crawl_jobs',
  'public.revoked_tokens',
  'public.audit_logs',
  'public.crawler_workers',
  'public.schema_migrations',
] as const;

export const FORBIDDEN_ADMIN_ROLES = new Set([
  'veriq_api_history',
  'veriq_api_ro',
  'veriq_backup_ro',
  'veriq_crawler_rw',
]);

function extractCredentials(dsn: string): { user: string; password: string } | null {
  try {
    const parsed = new URL(dsn);
    if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') return null;
    return {
      user: parsed.username ? decodeURIComponent(parsed.username).trim() : '',
      password: parsed.password ? decodeURIComponent(parsed.password) : '',
    };
  } catch {
    return null;
  }
}

export function assertSafeTestDsn(
  dsn: string,
  label: string,
  requireDirect: boolean,
  env: NodeJS.ProcessEnv = process.env
): URL {
  const configuredRequiredRole = (env.HISTORY_REQUIRED_DB_ROLE ?? '').trim();
  if (!configuredRequiredRole || configuredRequiredRole !== HISTORY_DEFAULT_REQUIRED_DB_ROLE) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: HISTORY_REQUIRED_DB_ROLE is mandatory and must be "${HISTORY_DEFAULT_REQUIRED_DB_ROLE}".`
    );
  }

  const isRuntimeHistoryDsn = label === 'VERIQ_HISTORY_LIVE_DB_URL';
  if (isRuntimeHistoryDsn) {
    const runtimeDsn = (env.DATABASE_URL_HISTORY ?? '').trim();
    if (runtimeDsn) {
      validateLiveNeonTarget({
        dsn: runtimeDsn,
        dsnLabel: 'DATABASE_URL_HISTORY',
        requireDirect: false,
        expectedUsername: HISTORY_DEFAULT_REQUIRED_DB_ROLE,
        forbiddenUsernames: FORBIDDEN_HISTORY_DB_ROLES,
        env,
      });
    }
  } else if (label === 'VERIQ_HISTORY_LIVE_ADMIN_URL') {
    const runtimeCandidates = [
      (env.VERIQ_HISTORY_LIVE_DB_URL ?? '').trim(),
      (env.DATABASE_URL_HISTORY ?? '').trim(),
    ].filter(Boolean);
    const adminCreds = extractCredentials(dsn);
    for (const rt of runtimeCandidates) {
      if (dsn === rt) {
        throw new NeonBranchGuardError(
          'Live test connection blocked: VERIQ_HISTORY_LIVE_ADMIN_URL must remain separate from runtime history credentials.'
        );
      }
      const rtCreds = extractCredentials(rt);
      if (adminCreds && rtCreds) {
        if (adminCreds.user && rtCreds.user && adminCreds.user === rtCreds.user) {
          throw new NeonBranchGuardError(
            'Live test connection blocked: VERIQ_HISTORY_LIVE_ADMIN_URL must not reuse the runtime history database role.'
          );
        }
        if (adminCreds.password && rtCreds.password && adminCreds.password === rtCreds.password) {
          throw new NeonBranchGuardError(
            'Live test connection blocked: VERIQ_HISTORY_LIVE_ADMIN_URL must not reuse the runtime history password.'
          );
        }
      }
    }
  }

  validateLiveNeonTarget({
    dsn,
    dsnLabel: label,
    requireDirect,
    expectedUsername: isRuntimeHistoryDsn ? HISTORY_DEFAULT_REQUIRED_DB_ROLE : undefined,
    forbiddenUsernames: isRuntimeHistoryDsn
      ? FORBIDDEN_HISTORY_DB_ROLES
      : FORBIDDEN_ADMIN_ROLES,
    env,
  });
  return new URL(dsn);
}

function makeTestReport(id: string, query: string, createdAt: string): InvestigationReport {
  return {
    id,
    query,
    detectedLanguage: 'en',
    reportLanguage: 'en',
    createdAt,
    searchQueriesExecuted: ['veriq phase3f staging test'],
    questionAnalysis: {
      mainClaim: query,
      context: 'Staging integration verification',
      subtopics: ['persistence'],
    },
    assessment: 'Partially Supported',
    assessmentRationale: 'Synthetic staging integration payload.',
    sections: {
      directAnswer: 'Synthetic test response stored in isolated test session.',
      supportingEvidence: [],
      contradictingEvidence: [],
      sourceAnalysis: [
        {
          id: 'S1',
          originalTitle: 'Staging Verification Source',
          url: 'https://www.ipcc.ch/',
          domain: 'ipcc.ch',
          category: 'International Organization',
          publicationDate: '2025',
          relevantFinding: 'Synthetic finding for integration test.',
          authorityAssessment: 'Authoritative fixture.',
          methodologyNote: 'Test fixture',
          evidenceRole: 'supporting',
        },
      ],
      evidenceAssessment: {
        strength: 'Moderate',
        limitations: 'Synthetic fixture only.',
        sourceIndependence: 'Independent',
        agreementAndDisagreement: 'N/A',
        unresolvedQuestions: [],
      },
      finalAssessment: 'Staging persistence fixture.',
    },
    evidenceMap: { nodes: [], edges: [] },
    processTrace: [],
  };
}

function makeTestSearch(id: string, query: string, createdAt: string): WebSearchResponse {
  return {
    id,
    query,
    detectedLanguage: 'bn',
    responseLanguage: 'bn',
    createdAt,
    searchQueriesExecuted: ['staging search'],
    overview: 'Staging test overview',
    keyTakeaways: ['Item 1'],
    sources: [
      {
        id: 'S1',
        originalTitle: 'World Bank Open Data',
        url: 'https://data.worldbank.org/',
        domain: 'worldbank.org',
        category: 'International Organization',
        publicationDate: '2025',
        snippet: 'Staging test snippet.',
        relevanceNote: 'Fixture',
      },
    ],
  };
}

function makeInvestigationEntry(id: string, query: string, createdAt: string): HistoryEntry {
  const report = makeTestReport(id, query, createdAt);
  return {
    id,
    type: 'investigation',
    query,
    language: 'en',
    createdAt,
    assessment: report.assessment,
    sourceCount: 1,
    report,
  };
}

function makeSearchEntry(id: string, query: string, createdAt: string): HistoryEntry {
  const searchResult = makeTestSearch(id, query, createdAt);
  return {
    id,
    type: 'search',
    query,
    language: 'bn',
    createdAt,
    sourceCount: 1,
    searchResult,
  };
}

function extractCookiePair(setCookies: string[], name: string): string | null {
  for (const header of setCookies) {
    const first = header.split(';')[0] ?? '';
    const eq = first.indexOf('=');
    if (eq > 0 && first.slice(0, eq).trim() === name) {
      return `${name}=${first.slice(eq + 1).trim()}`;
    }
  }
  return null;
}

async function startHistoryTestServer(store: HistoryPostgresStore) {
  const app = express();
  app.use(express.json({ limit: '2mb' }));
  app.use(
    '/api/history',
    createHistoryRouter(store, {
      getEnv: () => ({
        NODE_ENV: 'production',
        VERIQ_STORAGE_BACKEND: 'postgres',
        HISTORY_REQUIRED_DB_ROLE: 'veriq_api_history',
        RENDER_EXTERNAL_URL: 'https://veriq-test.onrender.com',
      }),
      sessionCreateRateLimitMax: 50,
      writeRateLimitMax: 200,
    })
  );
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  return {
    host: addr.address,
    port: addr.port,
    async request(params: {
      method: string;
      path: string;
      headers?: Record<string, string>;
      body?: string;
    }) {
      return new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }>(
        (resolve, reject) => {
          const reqHeaders: Record<string, string> = {
            Host: 'veriq-test.onrender.com',
            Origin: 'https://veriq-test.onrender.com',
            'Sec-Fetch-Site': 'same-origin',
            'Sec-Fetch-Mode': 'cors',
            ...(params.headers ?? {}),
          };
          if (params.body !== undefined && !reqHeaders['Content-Length']) {
            reqHeaders['Content-Length'] = String(Buffer.byteLength(params.body));
          }
          const req = http.request(
            {
              hostname: '127.0.0.1',
              port: addr.port,
              path: params.path,
              method: params.method,
              headers: reqHeaders,
            },
            (res) => {
              const chunks: Buffer[] = [];
              res.on('data', (c) => chunks.push(Buffer.from(c)));
              res.on('end', () =>
                resolve({
                  status: res.statusCode ?? 0,
                  headers: res.headers,
                  body: Buffer.concat(chunks).toString('utf8'),
                })
              );
            }
          );
          req.on('error', reject);
          if (params.body !== undefined) req.write(params.body);
          req.end();
        }
      );
    },
    async close() {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
    },
  };
}

describe('Phase 3F Live PostgreSQL History Integration (Migration_test / Isolated Test DB)', () => {
  const skipReason = LIVE_ENABLED
    ? false
    : 'Requires VERIQ_HISTORY_LIVE_TESTS=1 with isolated Test PostgreSQL credentials (never Production)';

  it('verifies migration 006 schema ledger, idempotency readiness, and veriq_api_history privilege isolation', { skip: skipReason }, async () => {
    assertSafeTestDsn(HISTORY_DSN, 'VERIQ_HISTORY_LIVE_DB_URL', false);

    const { adapter: historyAdapter } = await connectVerifiedLiveNeonAdapter<PostgresNodeAdapter>({
      dsn: HISTORY_DSN,
      dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
      requireDirect: false,
      expectedUsername: HISTORY_DEFAULT_REQUIRED_DB_ROLE,
      forbiddenUsernames: FORBIDDEN_HISTORY_DB_ROLES,
      env: process.env,
    });

    try {
      // 1. Runtime identity & least-privilege flags
      const roleRes = await historyAdapter.query<{
        role_name: string;
        rolcanlogin: boolean;
        rolinherit: boolean;
        rolsuper: boolean;
        rolcreatedb: boolean;
        rolcreaterole: boolean;
        rolreplication: boolean;
        rolbypassrls: boolean;
        memberships: string;
        owned_count: string;
      }>(`
        SELECT current_user AS role_name,
               r.rolcanlogin,
               r.rolinherit,
               r.rolsuper,
               r.rolcreatedb,
               r.rolcreaterole,
               r.rolreplication,
               r.rolbypassrls,
               (SELECT COUNT(*)::text FROM pg_catalog.pg_auth_members am WHERE am.member = r.oid) AS memberships,
               (
                 (SELECT COUNT(*) FROM pg_catalog.pg_database WHERE datdba = r.oid) +
                 (SELECT COUNT(*) FROM pg_catalog.pg_namespace WHERE nspowner = r.oid) +
                 (SELECT COUNT(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relowner = r.oid AND n.nspname = 'public')
               )::text AS owned_count
        FROM pg_catalog.pg_roles r
        WHERE r.rolname = current_user;
      `);
      const role = roleRes.rows[0];
      assert.ok(role);
      assert.equal(role.role_name, 'veriq_api_history');
      assert.equal(role.rolcanlogin, true);
      assert.equal(role.rolinherit, false);
      assert.equal(role.rolsuper, false);
      assert.equal(role.rolcreatedb, false);
      assert.equal(role.rolcreaterole, false);
      assert.equal(role.rolreplication, false);
      assert.equal(role.rolbypassrls, false);
      assert.equal(role.memberships, '0');
      assert.equal(role.owned_count, '0');

      // 2. Database/schema/table privilege isolation
      const privRes = await historyAdapter.query<{
        db_create: boolean;
        schema_create: boolean;
        cs_truncate: boolean;
        ih_truncate: boolean;
      }>(`
        SELECT
          has_database_privilege(current_user, current_database(), 'CREATE') AS db_create,
          has_schema_privilege(current_user, 'public', 'CREATE') AS schema_create,
          has_table_privilege(current_user, 'public.client_sessions', 'TRUNCATE') AS cs_truncate,
          has_table_privilege(current_user, 'public.investigation_history', 'TRUNCATE') AS ih_truncate;
      `);
      const priv = privRes.rows[0];
      assert.equal(priv.db_create, false);
      assert.equal(priv.schema_create, false);
      assert.equal(priv.cs_truncate, false);
      assert.equal(priv.ih_truncate, false);

      // 3. Zero privileges on all 9 unrelated tables
      for (const tbl of UNRELATED_TABLES) {
        const denyRes = await historyAdapter.query<{ any_priv: boolean }>(
          `
          SELECT (
            has_table_privilege(current_user, $1, 'SELECT') OR
            has_table_privilege(current_user, $1, 'INSERT') OR
            has_table_privilege(current_user, $1, 'UPDATE') OR
            has_table_privilege(current_user, $1, 'DELETE') OR
            has_table_privilege(current_user, $1, 'TRUNCATE')
          ) AS any_priv;
          `,
          [tbl]
        );
        assert.equal(denyRes.rows[0]?.any_priv, false, `Unexpected privilege on ${tbl}`);
      }

      // Live negative SELECT checks must fail with SQLSTATE 42501
      for (const forbiddenTable of ['public.documents', 'public.audit_logs', 'public.schema_migrations']) {
        await assert.rejects(
          () => historyAdapter.query(`SELECT 1 FROM ${forbiddenTable} LIMIT 1;`),
          (err: unknown) => (err as { code?: string })?.code === '42501',
          `Expected SQLSTATE 42501 when reading ${forbiddenTable}`
        );
      }

      // 4. Optional admin verification of schema_migrations 001..006 & HistoryPostgresStore refusal of admin role
      if (ADMIN_DSN) {
        assertSafeTestDsn(ADMIN_DSN, 'VERIQ_HISTORY_LIVE_ADMIN_URL', true);
        const { adapter: adminAdapter } = await connectVerifiedLiveNeonAdapter<PostgresNodeAdapter>({
          dsn: ADMIN_DSN,
          dsnLabel: 'VERIQ_HISTORY_LIVE_ADMIN_URL',
          requireDirect: true,
          forbiddenUsernames: FORBIDDEN_ADMIN_ROLES,
          env: process.env,
        });
        try {
          const migRes = await adminAdapter.query<{ version: string }>(
            'SELECT version FROM public.schema_migrations ORDER BY version;'
          );
          const versions = migRes.rows.map((r) => r.version);
          for (const required of ['001', '002', '003', '004', '005', '006']) {
            assert.ok(versions.includes(required), `Missing migration version ${required}`);
          }

          // Confirm HistoryPostgresStore refuses to run with the admin connection
          const adminStore = new HistoryPostgresStore({
            adapter: adminAdapter,
            getEnv: () => ({
              NODE_ENV: 'production',
              HISTORY_REQUIRED_DB_ROLE: 'veriq_api_history',
            }),
          });
          await assert.rejects(
            () => adminStore.createSession(60_000),
            (err: unknown) => err instanceof DatabaseNotConfiguredError
          );
        } finally {
          await adminAdapter.close();
        }
      }
    } finally {
      await historyAdapter.close();
    }
  });

  it('verifies live CRUD, session isolation, 50-entry cap, legacy import idempotency, cookie/CSRF, refresh persistence, and expiry', { skip: skipReason }, async () => {
    assertSafeTestDsn(HISTORY_DSN, 'VERIQ_HISTORY_LIVE_DB_URL', false);

    const { adapter: historyAdapter } = await connectVerifiedLiveNeonAdapter<PostgresNodeAdapter>({
      dsn: HISTORY_DSN,
      dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
      requireDirect: false,
      expectedUsername: HISTORY_DEFAULT_REQUIRED_DB_ROLE,
      forbiddenUsernames: FORBIDDEN_HISTORY_DB_ROLES,
      env: process.env,
    });
    const pgStore = new HistoryPostgresStore({
      adapter: historyAdapter,
      getEnv: () => ({
        NODE_ENV: 'production',
        HISTORY_REQUIRED_DB_ROLE: 'veriq_api_history',
        HISTORY_MAX_ENTRIES_PER_SESSION: String(HISTORY_DEFAULT_MAX_ENTRIES),
      }),
    });
    const srv = await startHistoryTestServer(pgStore);
    const createdCookies: string[] = [];

    try {
      const nonce = crypto.randomUUID().slice(0, 8);
      const sharedId = `live-shared-${nonce}`;

      // 1. CSRF & content-type rejections
      const noCsrf = await srv.request({
        method: 'POST',
        path: '/api/history',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ entry: makeInvestigationEntry(sharedId, 'Blocked', new Date().toISOString()) }),
      });
      assert.equal(noCsrf.status, 403);

      const nullOrigin = await srv.request({
        method: 'POST',
        path: '/api/history',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'null',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ entry: makeInvestigationEntry(sharedId, 'Blocked', new Date().toISOString()) }),
      });
      assert.equal(nullOrigin.status, 403);

      const badCt = await srv.request({
        method: 'POST',
        path: '/api/history',
        headers: {
          'Content-Type': 'text/plain',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: 'plain',
      });
      assert.equal(badCt.status, 415);

      // 2. Browser A saves entry & check cookie attributes
      const saveA = await srv.request({
        method: 'POST',
        path: '/api/history',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({
          entry: makeInvestigationEntry(sharedId, `Live Session A ${nonce}`, '2026-12-20T10:00:00.000Z'),
        }),
      });
      assert.equal(saveA.status, 201);
      const setCookiesA = saveA.headers['set-cookie'] ?? [];
      assert.ok(
        setCookiesA.some(
          (c) => /HttpOnly/i.test(c) && /Secure/i.test(c) && /SameSite=Lax/i.test(c) && /Path=\/api(?:;|$)/i.test(c)
        )
      );
      const cookieA = extractCookiePair(setCookiesA, 'veriq_history_sid');
      assert.ok(cookieA);
      createdCookies.push(cookieA);

      // Verify raw session token is NOT stored — only SHA-256 hash
      const rawTokenA = decodeURIComponent(cookieA.split('=')[1] ?? '');
      const digestA = hashSessionToken(rawTokenA);
      const hashCheck = await historyAdapter.query<{ token_sha256: string }>(
        'SELECT token_sha256 FROM public.client_sessions WHERE token_sha256 = $1;',
        [digestA]
      );
      assert.equal(hashCheck.rowCount, 1);
      assert.notEqual(hashCheck.rows[0]?.token_sha256, rawTokenA);

      // 3. Browser B saves entry with SAME entry_id -> strict isolation
      const saveB = await srv.request({
        method: 'POST',
        path: '/api/history',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({
          entry: makeSearchEntry(sharedId, `Live Session B ${nonce}`, '2026-12-21T10:00:00.000Z'),
        }),
      });
      assert.equal(saveB.status, 201);
      const cookieB = extractCookiePair(saveB.headers['set-cookie'] ?? [], 'veriq_history_sid');
      assert.ok(cookieB);
      assert.notEqual(cookieA, cookieB);
      createdCookies.push(cookieB);

      // 4. Simulated browser refresh / restart: fresh GET with saved cookie returns exact server data
      const refreshA = await srv.request({ method: 'GET', path: '/api/history', headers: { Cookie: cookieA } });
      assert.equal(refreshA.status, 200);
      const bodyA = JSON.parse(refreshA.body) as { entries: HistoryEntry[]; backend: string };
      assert.equal(bodyA.backend, 'postgres');
      assert.equal(bodyA.entries.length, 1);
      assert.equal(bodyA.entries[0].query, `Live Session A ${nonce}`);

      // 5. Legacy localStorage batch import idempotency (run twice -> zero duplicates)
      const legacyBatch = [
        makeSearchEntry(`legacy-1-${nonce}`, `Legacy 1 ${nonce}`, '2026-12-18T00:00:00.000Z'),
        makeInvestigationEntry(`legacy-2-${nonce}`, `Legacy 2 ${nonce}`, '2026-12-19T00:00:00.000Z'),
      ];
      const imp1 = await srv.request({
        method: 'POST',
        path: '/api/history/import',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'VERIQ-Client', Cookie: cookieA },
        body: JSON.stringify({ entries: legacyBatch }),
      });
      const imp2 = await srv.request({
        method: 'POST',
        path: '/api/history/import',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'VERIQ-Client', Cookie: cookieA },
        body: JSON.stringify({ entries: legacyBatch }),
      });
      assert.equal(imp1.status, 200);
      assert.equal(imp2.status, 200);
      const imp2Body = JSON.parse(imp2.body) as { entries: HistoryEntry[]; skippedCount: number };
      assert.equal(imp2Body.skippedCount, 0);
      assert.equal(imp2Body.entries.length, 3);

      // 6. Delete from A leaves B completely untouched
      const delA = await srv.request({
        method: 'DELETE',
        path: `/api/history/${encodeURIComponent(sharedId)}`,
        headers: { 'X-Requested-With': 'VERIQ-Client', Cookie: cookieA },
      });
      assert.equal(delA.status, 200);
      const checkB = await srv.request({ method: 'GET', path: '/api/history', headers: { Cookie: cookieB } });
      const checkBBody = JSON.parse(checkB.body) as { entries: HistoryEntry[] };
      assert.equal(checkBBody.entries.length, 1);
      assert.equal(checkBBody.entries[0].query, `Live Session B ${nonce}`);

      // 7. 50-entry maximum cap under concurrent inserts
      const capEntries = Array.from({ length: HISTORY_DEFAULT_MAX_ENTRIES + 8 }, (_, idx) =>
        makeSearchEntry(
          `cap-${nonce}-${idx}`,
          `Cap query ${idx}`,
          new Date(Date.UTC(2026, 11, 1, 0, idx)).toISOString()
        )
      );
      const capResponses = await Promise.all(
        capEntries.map((entry) =>
          srv.request({
            method: 'POST',
            path: '/api/history',
            headers: {
              'Content-Type': 'application/json',
              'X-Requested-With': 'VERIQ-Client',
              Cookie: cookieB,
            },
            body: JSON.stringify({ entry }),
          })
        )
      );
      assert.equal(capResponses.length, capEntries.length);
      for (const [idx, capRes] of capResponses.entries()) {
        assert.equal(
          capRes.status,
          201,
          `Expected HTTP 201 for synthetic cap-test write #${idx}, got ${capRes.status}`
        );
      }
      const capList = await srv.request({ method: 'GET', path: '/api/history', headers: { Cookie: cookieB } });
      assert.equal(capList.status, 200);
      const capBody = JSON.parse(capList.body) as { entries: HistoryEntry[] };
      assert.equal(capBody.entries.length, HISTORY_DEFAULT_MAX_ENTRIES);

      // 8. Optional session expiry & 90-day absolute cap test (only affects this synthetic test row)
      if (ADMIN_DSN) {
        assertSafeTestDsn(ADMIN_DSN, 'VERIQ_HISTORY_LIVE_ADMIN_URL', true);
        const { adapter: adminAdapter } = await connectVerifiedLiveNeonAdapter<PostgresNodeAdapter>({
          dsn: ADMIN_DSN,
          dsnLabel: 'VERIQ_HISTORY_LIVE_ADMIN_URL',
          requireDirect: true,
          forbiddenUsernames: FORBIDDEN_ADMIN_ROLES,
          env: process.env,
        });
        try {
          await adminAdapter.query(
            `
            UPDATE public.client_sessions
            SET created_at = NOW() - make_interval(days => $2),
                expires_at = NOW() + INTERVAL '10 days'
            WHERE token_sha256 = $1;
            `,
            [digestA, HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS + 2]
          );
          const expiredRes = await srv.request({
            method: 'GET',
            path: '/api/history',
            headers: { Cookie: cookieA },
          });
          assert.equal(expiredRes.status, 200);
          const expiredBody = JSON.parse(expiredRes.body) as { hasSession: boolean; entries: HistoryEntry[] };
          assert.equal(expiredBody.hasSession, false);
          assert.deepEqual(expiredBody.entries, []);
          assert.ok((expiredRes.headers['set-cookie'] ?? []).some((c) => /Max-Age=0/i.test(c)));
        } finally {
          await adminAdapter.close();
        }
      }
    } finally {
      // Clean up all synthetic test sessions via DELETE /api/history (cascade deletes rows)
      for (const cookie of createdCookies) {
        try {
          await srv.request({
            method: 'DELETE',
            path: '/api/history',
            headers: { 'X-Requested-With': 'VERIQ-Client', Cookie: cookie },
          });
        } catch {
          // best-effort cleanup
        }
      }
      await srv.close();
      await pgStore.close();
      await historyAdapter.close();
    }
  });

  it('smoke-checks live Render Test backend /api/history when VERIQ_HISTORY_LIVE_BASE_URL is set', {
    skip: (LIVE_ENABLED && Boolean(LIVE_BASE_URL))
      ? false
      : 'Requires VERIQ_HISTORY_LIVE_TESTS=1 and VERIQ_HISTORY_LIVE_BASE_URL (e.g. https://veriq-test.onrender.com)',
  }, async () => {
    const smokeUrl = new URL(LIVE_BASE_URL);
    const smokeHost = smokeUrl.hostname.toLowerCase();
    assert.ok(
      smokeUrl.protocol === 'https:' || smokeHost === '127.0.0.1' || smokeHost === 'localhost',
      'Live smoke check requires HTTPS transport for remote hosts'
    );
    assert.ok(!PROD_HOST_TOKEN_RE.test(smokeHost), 'Refusing production host');
    const blockedRaw = (process.env.VERIQ_HISTORY_LIVE_BLOCKED_HOSTS ?? '').trim();
    if (blockedRaw) {
      for (const part of blockedRaw.split(',')) {
        const candidate = part.trim().toLowerCase();
        if (candidate) {
          assert.notEqual(smokeHost, candidate, `Refusing blocked host ${candidate}`);
        }
      }
    }
    const healthRes = await fetch(`${LIVE_BASE_URL}/api/health`);
    assert.equal(healthRes.status, 200);

    const histRes = await fetch(`${LIVE_BASE_URL}/api/history`);
    assert.equal(histRes.status, 200, `Expected /api/history 200 on ${LIVE_BASE_URL} (got ${histRes.status})`);
    assert.equal(histRes.headers.get('cache-control'), 'no-store, private');
    const body = (await histRes.json()) as { backend: string; persisted: boolean; maxEntries: number };
    assert.equal(body.backend, 'postgres');
    assert.equal(body.persisted, true);
    assert.equal(body.maxEntries, HISTORY_DEFAULT_MAX_ENTRIES);
  });
});
