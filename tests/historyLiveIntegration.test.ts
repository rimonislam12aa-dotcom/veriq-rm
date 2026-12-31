import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { describe, it } from 'node:test';
import { URL } from 'node:url';
import express from 'express';
import { runHistoryLivePreflight } from '../scripts/preflight-history-live.js';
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
  EXPECTED_NEON_BRANCH_ID_ENV,
  EXPECTED_NEON_PROJECT_ID_ENV,
  FORBIDDEN_HISTORY_ADMIN_DB_ROLES,
  HISTORY_LIVE_ALLOWED_HOST_ENV,
  HISTORY_LIVE_BLOCKED_HOSTS_ENV,
  HISTORY_LIVE_TEST_ENV_CONTRACT,
  NeonBranchGuardError,
  assertAuthoritativePostgresSslMode,
  assertSafeHistoryLiveDsn,
  connectVerifiedLiveNeonAdapter,
  extractPostgresDsnCredentials,
  isProductionHostnameToken,
  validateHistoryLiveTestEnv,
  validateLiveNeonTarget,
} from '../server/services/neonBranchGuard.js';
import type { HistoryEntry, InvestigationReport, WebSearchResponse } from '../src/types/veriq.js';

/**
 * Phase 3F History Persistence Neon Migration-Test Integration & Env Contract Suite.
 *
 * - Offline regression suite (always runs, ZERO DB connections): validates the
 *   authoritative History env contract, GitHub Actions secret mapping, URL parsing,
 *   BOM/CRLF/invisible-control rejection, credential checks, and Neon branch guards.
 * - Live integration suite (strictly skipped unless VERIQ_HISTORY_LIVE_TESTS=1):
 *   Designed ONLY for an isolated Test database (Neon migration-test branch or
 *   disposable loopback PostgreSQL instance) — NEVER Production.
 */

const LIVE_ENABLED = process.env.VERIQ_HISTORY_LIVE_TESTS === '1';
const RAW_HISTORY_DSN = process.env.VERIQ_HISTORY_LIVE_DB_URL;
const RAW_ADMIN_DSN = process.env.VERIQ_HISTORY_LIVE_ADMIN_URL;
const LIVE_BASE_URL = (process.env.VERIQ_HISTORY_LIVE_BASE_URL ?? '').trim().replace(/\/+$/, '');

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

export const FORBIDDEN_ADMIN_ROLES = FORBIDDEN_HISTORY_ADMIN_DB_ROLES;

export function assertSafeTestDsn(
  dsn: string | undefined,
  label: string,
  requireDirect: boolean,
  env: NodeJS.ProcessEnv = process.env
): URL {
  return assertSafeHistoryLiveDsn(dsn, label, requireDirect, env).url;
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

describe('Batch 4C.3.13 History Live DB Env Contract & URL Validation Regression Suite (Offline)', () => {
  const SYNTH_ALLOWED_HOST = 'ep-synth-migtest-123456.us-east-2.aws.neon.tech';
  const SYNTH_OTHER_HOST = 'ep-synth-other-branch.us-east-2.aws.neon.tech';
  const SYNTH_PROD_DIRECT = 'ep-synth-prod-main.us-east-2.aws.neon.tech';
  const SYNTH_PROD_POOLER = 'ep-synth-prod-main-pooler.us-east-2.aws.neon.tech';
  const SYNTH_BLOCKED_EXPLICIT = 'ep-synth-restricted-primary.us-east-2.aws.neon.tech';
  const SYNTH_PROJECT_ID = 'proj_synth_migtest_contract';
  const SYNTH_BRANCH_ID = 'br_synth_migtest_contract';
  const SYNTH_RUNTIME_PW = 'SynthHistoryPw_9988';
  const SYNTH_ADMIN_PW = 'SynthAdminPw_7766';
  const SYNTH_VALID_DSN = `postgresql://veriq_api_history:${SYNTH_RUNTIME_PW}@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`;
  const SYNTH_ADMIN_DSN = `postgresql://neondb_owner:${SYNTH_ADMIN_PW}@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`;

  function makeSyntheticEnv(overrides?: Partial<Record<string, string | undefined>>): NodeJS.ProcessEnv {
    const base: NodeJS.ProcessEnv = {
      VERIQ_HISTORY_LIVE_TESTS: '0',
      HISTORY_REQUIRED_DB_ROLE: 'veriq_api_history',
      VERIQ_HISTORY_LIVE_DB_URL: SYNTH_VALID_DSN,
      VERIQ_HISTORY_LIVE_ALLOWED_HOST: SYNTH_ALLOWED_HOST,
      VERIQ_HISTORY_LIVE_BLOCKED_HOSTS: `${SYNTH_PROD_DIRECT},${SYNTH_PROD_POOLER},${SYNTH_BLOCKED_EXPLICIT}`,
      VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID: SYNTH_PROJECT_ID,
      VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID: SYNTH_BRANCH_ID,
    };
    if (overrides) {
      for (const [k, v] of Object.entries(overrides)) {
        if (v === undefined) delete base[k];
        else base[k] = v;
      }
    }
    return base;
  }

  it('1. accepts a valid PostgreSQL URL with required role, sslmode=verify-full, and optional isolated admin URL', () => {
    const env = makeSyntheticEnv({
      VERIQ_HISTORY_LIVE_ADMIN_URL: SYNTH_ADMIN_DSN,
      VERIQ_HISTORY_LIVE_TESTS: '1',
    });
    const validated = validateHistoryLiveTestEnv(env);
    assert.equal(validated.liveEnabled, true);
    assert.equal(validated.requiredRole, 'veriq_api_history');
    assert.equal(validated.runtimeDsn, SYNTH_VALID_DSN);
    assert.equal(validated.runtimeTarget.hostname, SYNTH_ALLOWED_HOST);
    assert.equal(validated.runtimeTarget.databaseName, 'neondb');
    assert.equal(validated.runtimeTarget.username, 'veriq_api_history');
    assert.equal(validated.adminDsn, SYNTH_ADMIN_DSN);
    assert.equal(validated.adminTarget?.username, 'neondb_owner');

    const preflight = runHistoryLivePreflight(env);
    assert.equal(preflight.ok, true);
    assert.match(preflight.summaryLine, /^Preflight PASS:/);
    assert.equal(preflight.summaryLine.includes(SYNTH_RUNTIME_PW), false);
    assert.equal(preflight.summaryLine.includes(SYNTH_ADMIN_PW), false);
  });

  it('2. fails closed on missing or empty URL without falling back to DATABASE_URL', () => {
    for (const badVal of [undefined, '']) {
      const env = makeSyntheticEnv({
        VERIQ_HISTORY_LIVE_DB_URL: badVal,
        DATABASE_URL: SYNTH_VALID_DSN,
      });
      assert.throws(
        () => validateHistoryLiveTestEnv(env),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError);
          assert.match(err.message, /Missing required secret configuration/i);
          assert.match(err.message, /DATABASE_URL_HISTORY/);
          assert.match(err.message, /DATABASE_URL fallback is forbidden/i);
          assert.equal(err.message.includes(SYNTH_RUNTIME_PW), false);
          return true;
        }
      );
    }

    // Pure spaces/tabs-only secret is also rejected as empty without fallback
    for (const emptyLikeVal of ['   \t  ', '   ']) {
      assert.throws(
        () =>
          validateHistoryLiveTestEnv(
            makeSyntheticEnv({
              VERIQ_HISTORY_LIVE_DB_URL: emptyLikeVal,
              DATABASE_URL: SYNTH_VALID_DSN,
            })
          ),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError);
          assert.equal(err.code, 'DSN_EMPTY');
          assert.match(err.message, /Missing required secret configuration/i);
          return true;
        }
      );
    }
  });

  it('3 & 4. rejects missing password and missing username without leaking secrets', () => {
    const missingPasswordUrl = `postgresql://veriq_api_history@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`;
    assert.throws(
      () =>
        validateHistoryLiveTestEnv(
          makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: missingPasswordUrl })
        ),
      /missing database password/i
    );

    for (const missingUserUrl of [
      `postgresql://:${SYNTH_RUNTIME_PW}@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`,
      `postgresql://${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`,
    ]) {
      assert.throws(
        () =>
          validateHistoryLiveTestEnv(
            makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: missingUserUrl })
          ),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError);
          assert.match(err.message, /missing database username/i);
          assert.equal(err.message.includes(SYNTH_RUNTIME_PW), false);
          return true;
        }
      );
    }
  });

  it('5 & 6. rejects accidental leading/trailing whitespace without silent trimming and rejects pre-query internal whitespace by component', () => {
    const encodedPw = 'Abc%2BDef%402026%23Pw';
    const cleanDsn = `postgresql://veriq_api_history:${encodedPw}@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`;

    for (const boundaryWsDsn of [
      ` ${cleanDsn}`,
      `${cleanDsn} `,
      `  \t${cleanDsn}\t  `,
      `\t${cleanDsn}`,
    ]) {
      const env = makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: boundaryWsDsn });
      assert.throws(
        () => validateHistoryLiveTestEnv(env),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError);
          assert.equal(err.code, 'DSN_BOUNDARY_WHITESPACE');
          assert.match(err.message, /leading or trailing whitespace/i);
          assert.equal(err.message.includes(encodedPw), false);
          return true;
        }
      );
      assert.equal(extractPostgresDsnCredentials(boundaryWsDsn), null);
      const preflight = runHistoryLivePreflight(env);
      assert.equal(preflight.ok, false);
      assert.equal(preflight.code, 'DSN_BOUNDARY_WHITESPACE');
      assert.equal(preflight.summaryLine.includes(encodedPw), false);
    }

    const componentWhitespaceCases: Array<{ url: string; expectedCode: string }> = [
      {
        url: `postgresql://veriq api:${encodedPw}@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`,
        expectedCode: 'DSN_INVALID_USERNAME',
      },
      {
        url: `postgresql://veriq_api_history:Pw With Space@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`,
        expectedCode: 'DSN_INVALID_PASSWORD',
      },
      {
        url: `postgresql://veriq_api_history:${SYNTH_RUNTIME_PW}@${SYNTH_ALLOWED_HOST} :5432/neondb?sslmode=verify-full`,
        expectedCode: 'DSN_INVALID_HOST',
      },
      {
        url: `postgresql://veriq_api_history:${SYNTH_RUNTIME_PW}@${SYNTH_ALLOWED_HOST}:5432/neon db?sslmode=verify-full`,
        expectedCode: 'DSN_INVALID_DATABASE',
      },
      {
        url: `postgresql://veriq_api_history:${SYNTH_RUNTIME_PW}@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full\textra`,
        expectedCode: 'DSN_CONTROL_CHAR',
      },
    ];

    for (const tc of componentWhitespaceCases) {
      assert.throws(
        () =>
          validateHistoryLiveTestEnv(
            makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: tc.url })
          ),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError);
          assert.equal(err.code, tc.expectedCode);
          assert.equal(err.message.includes(SYNTH_RUNTIME_PW), false);
          assert.equal(err.message.includes(encodedPw), false);
          return true;
        }
      );
      assert.equal(extractPostgresDsnCredentials(tc.url), null);
    }
  });

  it('7 & 8. rejects CR/LF, newlines, UTF-8 BOM, and invisible Unicode or ASCII control characters anywhere in the value', () => {
    const contaminatedInputs: Array<{ label: string; value: string; expectedPattern: RegExp; expectedCode: string }> = [
      { label: 'trailing LF', value: `${SYNTH_VALID_DSN}\n`, expectedPattern: /CRLF or line break/i, expectedCode: 'DSN_LINE_BREAK' },
      { label: 'trailing CRLF', value: `${SYNTH_VALID_DSN}\r\n`, expectedPattern: /CRLF or line break/i, expectedCode: 'DSN_LINE_BREAK' },
      { label: 'leading newline', value: `\n${SYNTH_VALID_DSN}`, expectedPattern: /CRLF or line break/i, expectedCode: 'DSN_LINE_BREAK' },
      { label: 'internal CRLF', value: `postgresql://veriq_api_history:${SYNTH_RUNTIME_PW}\r\n@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`, expectedPattern: /CRLF or line break/i, expectedCode: 'DSN_LINE_BREAK' },
      { label: 'Unicode line separator U+2028', value: `${SYNTH_VALID_DSN}\u2028`, expectedPattern: /CRLF or line break/i, expectedCode: 'DSN_LINE_BREAK' },
      { label: 'leading UTF-8 BOM', value: `\uFEFF${SYNTH_VALID_DSN}`, expectedPattern: /UTF-8 BOM/i, expectedCode: 'DSN_BOM' },
      { label: 'internal UTF-8 BOM', value: `postgresql://veriq_api_history:${SYNTH_RUNTIME_PW}@\uFEFF${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`, expectedPattern: /UTF-8 BOM/i, expectedCode: 'DSN_BOM' },
      { label: 'zero-width space U+200B', value: `${SYNTH_VALID_DSN}\u200B`, expectedPattern: /invisible Unicode/i, expectedCode: 'DSN_INVISIBLE_UNICODE' },
      { label: 'RTL override U+202E', value: `postgresql://veriq_api_history:${SYNTH_RUNTIME_PW}\u202E@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`, expectedPattern: /invisible Unicode/i, expectedCode: 'DSN_INVISIBLE_UNICODE' },
      { label: 'non-breaking space U+00A0', value: `\u00A0${SYNTH_VALID_DSN}`, expectedPattern: /invisible Unicode/i, expectedCode: 'DSN_INVISIBLE_UNICODE' },
      { label: 'C1 control U+0085', value: `${SYNTH_VALID_DSN}\u0085`, expectedPattern: /invisible Unicode or C1 control/i, expectedCode: 'DSN_INVISIBLE_UNICODE' },
      { label: 'NUL control char', value: `${SYNTH_VALID_DSN}\x00`, expectedPattern: /ASCII control/i, expectedCode: 'DSN_CONTROL_CHAR' },
    ];

    for (const tc of contaminatedInputs) {
      assert.ok(tc.expectedCode.length > 0);
      assert.throws(
        () =>
          validateHistoryLiveTestEnv(
            makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: tc.value })
          ),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError, `${tc.label}: expected NeonBranchGuardError`);
          assert.equal(err.code, tc.expectedCode);
          assert.match(err.message, tc.expectedPattern, `${tc.label}: unexpected message "${err.message}"`);
          assert.equal(err.message.includes(SYNTH_RUNTIME_PW), false);
          return true;
        }
      );

      const preflight = runHistoryLivePreflight(
        makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: tc.value })
      );
      assert.equal(preflight.ok, false);
      assert.equal(preflight.code, tc.expectedCode);
      assert.match(preflight.summaryLine, /^Preflight BLOCKED \[/);
      assert.equal(preflight.summaryLine.includes(SYNTH_RUNTIME_PW), false);
    }

    // Contaminated optional admin URL must also fail closed instead of silently skipping
    assert.throws(
      () =>
        validateHistoryLiveTestEnv(
          makeSyntheticEnv({ VERIQ_HISTORY_LIVE_ADMIN_URL: `\uFEFF${SYNTH_ADMIN_DSN}` })
        ),
      /UTF-8 BOM/i
    );
  });

  it('9. preserves valid percent-encoded passwords untouched and rejects invalid percent escapes', () => {
    const encodedPassword = 'P%40ss%2BWord%232026%2F%25%20Tail';
    const dsn = `postgresql://veriq_api_history:${encodedPassword}@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`;
    const validated = validateHistoryLiveTestEnv(
      makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: dsn })
    );
    assert.equal(validated.runtimeDsn, dsn);
    assert.equal(validated.runtimeUrl.password, encodedPassword);

    for (const badPercentPw of ['Pw%ZZBad', 'Pw%2', 'Pw%']) {
      const badDsn = `postgresql://veriq_api_history:${badPercentPw}@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`;
      assert.throws(
        () => validateHistoryLiveTestEnv(makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: badDsn })),
        /invalid percent-encoding in password/i
      );
    }
  });

  it('10. rejects malformed URLs, copied key-value strings, unencoded #, wrong scheme, and query overrides', () => {
    const malformedUrls = [
      `DATABASE_URL_HISTORY=${SYNTH_VALID_DSN}`,
      `"${SYNTH_VALID_DSN}"`,
      `${SYNTH_ALLOWED_HOST}:5432/neondb`,
      `mysql://veriq_api_history:${SYNTH_RUNTIME_PW}@${SYNTH_ALLOWED_HOST}:3306/neondb?sslmode=verify-full`,
      `postgresql://veriq_api_history:pw#fragment@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`,
      `postgresql://veriq_api_history:${SYNTH_RUNTIME_PW}@${SYNTH_ALLOWED_HOST}:5432/`,
      `${SYNTH_VALID_DSN}#frag`,
      `${SYNTH_VALID_DSN}&user=neondb_owner`,
      `${SYNTH_VALID_DSN}&host=${SYNTH_PROD_DIRECT}`,
    ];

    for (const badUrl of malformedUrls) {
      assert.throws(
        () => validateHistoryLiveTestEnv(makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: badUrl })),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError, `Expected failure for ${badUrl}`);
          assert.equal(err.message.includes(SYNTH_RUNTIME_PW), false);
          return true;
        }
      );
    }
  });

  it('11 & 12. rejects wrong hostname and Production direct/pooler hostnames before connecting', () => {
    const wrongHostDsn = `postgresql://veriq_api_history:${SYNTH_RUNTIME_PW}@${SYNTH_OTHER_HOST}:5432/neondb?sslmode=verify-full`;
    assert.throws(
      () => validateHistoryLiveTestEnv(makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: wrongHostDsn })),
      /does not match VERIQ_HISTORY_LIVE_ALLOWED_HOST/i
    );

    for (const prodHost of [SYNTH_PROD_DIRECT, SYNTH_PROD_POOLER, SYNTH_BLOCKED_EXPLICIT]) {
      const prodDsn = `postgresql://veriq_api_history:${SYNTH_RUNTIME_PW}@${prodHost}:5432/neondb?sslmode=verify-full`;
      // Blocked when allowed host is test host
      assert.throws(
        () => validateHistoryLiveTestEnv(makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: prodDsn })),
        /Production\/blocked/i
      );
      // Blocked even if accidentally copied into allowed host
      assert.throws(
        () =>
          validateHistoryLiveTestEnv(
            makeSyntheticEnv({
              VERIQ_HISTORY_LIVE_DB_URL: prodDsn,
              VERIQ_HISTORY_LIVE_ALLOWED_HOST: prodHost,
            })
          ),
        /Production\/blocked/i
      );
    }
  });

  it('13. rejects wrong Neon project ID and branch ID both pre-connect and post-connect without test queries', async () => {
    for (const badGuardEnv of [
      makeSyntheticEnv({ VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID: undefined }),
      makeSyntheticEnv({ VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID: undefined }),
      makeSyntheticEnv({ VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID: 'CHANGE_ME' }),
      makeSyntheticEnv({ VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID: `br\uFEFF_bad` }),
    ]) {
      assert.throws(() => validateHistoryLiveTestEnv(badGuardEnv), NeonBranchGuardError);
    }

    for (const mismatch of [
      { label: 'wrong project', project: 'proj_wrong', branch: SYNTH_BRANCH_ID, pattern: /project ID does not match/i },
      { label: 'wrong branch', project: SYNTH_PROJECT_ID, branch: 'br_production', pattern: /branch ID does not match/i },
    ]) {
      let queriesSeen = 0;
      let closed = false;
      await assert.rejects(
        () =>
          connectVerifiedLiveNeonAdapter({
            dsn: SYNTH_VALID_DSN,
            dsnLabel: 'VERIQ_HISTORY_LIVE_DB_URL',
            expectedUsername: 'veriq_api_history',
            forbiddenUsernames: FORBIDDEN_HISTORY_DB_ROLES,
            env: makeSyntheticEnv(),
            createAdapter: () => ({
              async query() {
                queriesSeen += 1;
                return {
                  rows: [
                    {
                      db_name: 'neondb',
                      schema_name: 'public',
                      db_user: 'veriq_api_history',
                      neon_project_id: mismatch.project,
                      neon_branch_id: mismatch.branch,
                    },
                  ],
                };
              },
              async close() {
                closed = true;
              },
            }),
          }),
        mismatch.pattern
      );
      assert.equal(queriesSeen, 1, `${mismatch.label}: expected only identity query before abort`);
      assert.equal(closed, true, `${mismatch.label}: expected adapter close`);
    }
  });

  it('14. verifies GitHub Actions secret mapping, workflow guardrails, and DATABASE_URL_HISTORY separation', () => {
    // Missing GitHub Secret mapping (empty/unset VERIQ_HISTORY_LIVE_DB_URL) reports exact secret mapping
    const missingSecretPreflight = runHistoryLivePreflight(
      makeSyntheticEnv({
        VERIQ_HISTORY_LIVE_DB_URL: undefined,
        DATABASE_URL_HISTORY: SYNTH_VALID_DSN,
      })
    );
    assert.equal(missingSecretPreflight.ok, false);
    assert.match(missingSecretPreflight.summaryLine, /DATABASE_URL_HISTORY/);
    assert.match(missingSecretPreflight.summaryLine, /VERIQ_HISTORY_LIVE_DB_URL/);

    // Verify authoritative contract constants
    assert.equal(HISTORY_LIVE_TEST_ENV_CONTRACT.githubRuntimeSecretName, 'DATABASE_URL_HISTORY');
    assert.equal(HISTORY_LIVE_TEST_ENV_CONTRACT.runtimeDsnEnv, 'VERIQ_HISTORY_LIVE_DB_URL');
    assert.equal(HISTORY_LIVE_TEST_ENV_CONTRACT.githubAdminSecretName, 'VERIQ_HISTORY_LIVE_ADMIN_URL');
    assert.equal(HISTORY_LIVE_TEST_ENV_CONTRACT.adminDsnEnv, 'VERIQ_HISTORY_LIVE_ADMIN_URL');
    assert.equal(HISTORY_LIVE_TEST_ENV_CONTRACT.enableTestsEnv, 'VERIQ_HISTORY_LIVE_TESTS');
    assert.equal(HISTORY_LIVE_TEST_ENV_CONTRACT.requiredRoleEnv, 'HISTORY_REQUIRED_DB_ROLE');
    assert.equal(HISTORY_LIVE_TEST_ENV_CONTRACT.expectedRequiredRole, 'veriq_api_history');
    assert.equal(HISTORY_LIVE_TEST_ENV_CONTRACT.allowedHostEnv, 'VERIQ_HISTORY_LIVE_ALLOWED_HOST');
    assert.equal(HISTORY_LIVE_TEST_ENV_CONTRACT.blockedHostsEnv, 'VERIQ_HISTORY_LIVE_BLOCKED_HOSTS');

    // Verify GitHub Actions workflow enforces exact mappings, secret masking, isolation, and removes duplicate preflight step
    const workflowYaml = fs.readFileSync(
      path.resolve(process.cwd(), '.github/workflows/history-neon-test-integration.yml'),
      'utf8'
    );
    assert.match(workflowYaml, /environment:\s*migration-test/);
    assert.match(workflowYaml, /VERIQ_HISTORY_LIVE_DB_URL:\s*\$\{\{\s*secrets\.DATABASE_URL_HISTORY\s*\}\}/);
    assert.match(workflowYaml, /VERIQ_HISTORY_LIVE_ADMIN_URL:\s*\$\{\{\s*secrets\.VERIQ_HISTORY_LIVE_ADMIN_URL\s*\}\}/);
    assert.match(workflowYaml, /HISTORY_REQUIRED_DB_ROLE:\s*'veriq_api_history'/);
    assert.match(workflowYaml, /VERIQ_HISTORY_LIVE_TESTS=0\b/);
    assert.match(workflowYaml, /VERIQ_HISTORY_LIVE_TESTS:\s*'1'/);
    assert.match(workflowYaml, /VERIQ_HISTORY_LIVE_ALLOWED_HOST:/);
    assert.match(workflowYaml, /VERIQ_HISTORY_LIVE_BLOCKED_HOSTS:/);
    assert.doesNotMatch(workflowYaml, /validate required Neon migration-test guards & preflight/i);
    assert.match(workflowYaml, /tests\/historyLiveIntegration\.test\.ts/);
    assert.match(workflowYaml, /-u DATABASE_URL\b/);
    assert.match(workflowYaml, /-u DATABASE_URL_HISTORY\b/);
    assert.match(workflowYaml, /::add-mask::/);
  });

  it('15. accepts ordinary spaces inside PostgreSQL URL query values unmodified while rejecting invalid components and pre-query whitespace', () => {
    const encodedPw = 'P%40ss%2BWord%232026';
    const baseAuthority = `postgresql://veriq_api_history:${encodedPw}@${SYNTH_ALLOWED_HOST}:5432/neondb`;

    // Ordinary space inside query values (options=-c search_path=public, application_name=veriq app) + SSL params are accepted unmodified
    const dsnWithQuerySpaces = `${baseAuthority}?sslmode=verify-full&channel_binding=require&options=-c search_path=public&application_name=veriq app`;
    const validated = validateHistoryLiveTestEnv(
      makeSyntheticEnv({
        VERIQ_HISTORY_LIVE_DB_URL: dsnWithQuerySpaces,
        VERIQ_HISTORY_LIVE_ADMIN_URL: SYNTH_ADMIN_DSN,
      })
    );
    assert.equal(validated.runtimeDsn, dsnWithQuerySpaces);
    assert.equal(validated.runtimeUrl.password, encodedPw);
    assert.equal(validated.runtimeUrl.searchParams.get('sslmode'), 'verify-full');
    assert.equal(validated.runtimeUrl.searchParams.get('channel_binding'), 'require');
    assert.equal(validated.runtimeUrl.searchParams.get('options'), '-c search_path=public');
    assert.equal(validated.runtimeUrl.searchParams.get('application_name'), 'veriq app');

    // postgres:// scheme is also accepted identically
    const postgresSchemeDsn = `postgres://veriq_api_history:${encodedPw}@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`;
    const postgresValidated = validateHistoryLiveTestEnv(
      makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: postgresSchemeDsn })
    );
    assert.equal(postgresValidated.runtimeDsn, postgresSchemeDsn);

    const preflight = runHistoryLivePreflight(
      makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: dsnWithQuerySpaces })
    );
    assert.equal(preflight.ok, true);
    assert.match(preflight.summaryLine, /^Preflight PASS: role=veriq_api_history, ssl=verify-full/);
    assert.equal(preflight.summaryLine.includes(encodedPw), false);

    // Consistency across assertSafeHistoryLiveDsn and extractPostgresDsnCredentials without rewriting
    const directSafe = assertSafeHistoryLiveDsn(
      dsnWithQuerySpaces,
      'VERIQ_HISTORY_LIVE_DB_URL',
      false,
      makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: dsnWithQuerySpaces })
    );
    assert.equal(directSafe.normalizedDsn, dsnWithQuerySpaces);
    assert.deepEqual(extractPostgresDsnCredentials(dsnWithQuerySpaces), {
      user: 'veriq_api_history',
      password: decodeURIComponent(encodedPw),
    });

    // Missing hostname, missing password, invalid SSL, and spaces in query keys fail with component-specific codes
    const invalidCases: Array<{ url: string; expectedCode: string }> = [
      {
        url: `postgresql://veriq_api_history:${encodedPw}@:5432/neondb?sslmode=verify-full`,
        expectedCode: 'DSN_INVALID_URL',
      },
      {
        url: `postgresql://veriq_api_history@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`,
        expectedCode: 'DSN_INVALID_PASSWORD',
      },
      {
        url: `${baseAuthority}?sslmode=disable`,
        expectedCode: 'DSN_INSECURE_SSL',
      },
      {
        url: `${baseAuthority}?sslmode=verify-full&bad key=val`,
        expectedCode: 'DSN_INVALID_QUERY',
      },
      {
        url: `${baseAuthority}?sslmode=verify-full&options=-c%ZZsearch_path=public`,
        expectedCode: 'DSN_INVALID_QUERY',
      },
      {
        url: `${baseAuthority}?sslmode=verify-full&options=-c%0Asearch_path=public`,
        expectedCode: 'DSN_INVALID_QUERY',
      },
    ];
    for (const tc of invalidCases) {
      assert.throws(
        () => validateHistoryLiveTestEnv(makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: tc.url })),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError, `Expected rejection for ${tc.url}`);
          assert.equal(err.code, tc.expectedCode);
          assert.equal(err.message.includes(encodedPw), false);
          return true;
        }
      );
    }
  });

  it('16. authoritative SSL mode validation: enforces single sslmode=verify-full and rejects insecure, missing, duplicate, or conflicting SSL settings', () => {
    const baseAuthority = `postgresql://veriq_api_history:${SYNTH_RUNTIME_PW}@${SYNTH_ALLOWED_HOST}:5432/neondb`;

    // 1. ?sslmode=verify-full -> PASS
    const validVerifyFull = `${baseAuthority}?sslmode=verify-full`;
    const res1 = validateHistoryLiveTestEnv(
      makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: validVerifyFull })
    );
    assert.equal(res1.runtimeDsn, validVerifyFull);
    assert.equal(res1.runtimeUrl.searchParams.get('sslmode'), 'verify-full');

    // 2. ?sslmode=require -> REJECT
    const requireDsn = `${baseAuthority}?sslmode=require`;
    assert.throws(
      () => validateHistoryLiveTestEnv(makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: requireDsn })),
      (err: unknown) => {
        assert.ok(err instanceof NeonBranchGuardError);
        assert.equal(err.code, 'DSN_INSECURE_SSL');
        assert.match(err.message, /requires explicit sslmode=verify-full/i);
        assert.match(err.message, /received "require"/i);
        assert.equal(err.message.includes(SYNTH_RUNTIME_PW), false);
        return true;
      }
    );

    // 3. ?sslmode=prefer -> REJECT
    const preferDsn = `${baseAuthority}?sslmode=prefer`;
    assert.throws(
      () => validateHistoryLiveTestEnv(makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: preferDsn })),
      (err: unknown) => {
        assert.ok(err instanceof NeonBranchGuardError);
        assert.equal(err.code, 'DSN_INSECURE_SSL');
        assert.match(err.message, /insecure sslmode "prefer" is not permitted/i);
        assert.equal(err.message.includes(SYNTH_RUNTIME_PW), false);
        return true;
      }
    );

    // 4. Missing sslmode -> REJECT
    const missingSslDsn = `${baseAuthority}?options=-c search_path=public`;
    assert.throws(
      () => validateHistoryLiveTestEnv(makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: missingSslDsn })),
      (err: unknown) => {
        assert.ok(err instanceof NeonBranchGuardError);
        assert.equal(err.code, 'DSN_INSECURE_SSL');
        assert.match(err.message, /requires explicit sslmode=verify-full/i);
        assert.match(err.message, /missing sslmode parameter/i);
        assert.equal(err.message.includes(SYNTH_RUNTIME_PW), false);
        return true;
      }
    );

    // 5. Duplicate sslmode (identical) -> REJECT
    for (const dupDsn of [
      `${baseAuthority}?sslmode=verify-full&sslmode=verify-full`,
      `${baseAuthority}?sslmode=verify-full&SSLMODE=verify-full`,
    ]) {
      assert.throws(
        () => validateHistoryLiveTestEnv(makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: dupDsn })),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError);
          assert.equal(err.code, 'DSN_INSECURE_SSL');
          assert.match(err.message, /duplicate sslmode parameter/i);
          assert.equal(err.message.includes(SYNTH_RUNTIME_PW), false);
          return true;
        }
      );
    }

    // 6. Conflicting sslmode -> REJECT
    for (const conflictDsn of [
      `${baseAuthority}?sslmode=verify-full&sslmode=require`,
      `${baseAuthority}?sslmode=require&sslmode=verify-full`,
      `${baseAuthority}?sslmode=verify-full&SSLMODE=disable`,
    ]) {
      assert.throws(
        () => validateHistoryLiveTestEnv(makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: conflictDsn })),
        (err: unknown) => {
          assert.ok(err instanceof NeonBranchGuardError);
          assert.equal(err.code, 'DSN_INSECURE_SSL');
          assert.match(err.message, /conflicting sslmode parameters/i);
          assert.equal(err.message.includes(SYNTH_RUNTIME_PW), false);
          return true;
        }
      );
    }

    // 7. URL-encoded query parameter values -> correct parsing
    const encodedSslDsn = `${baseAuthority}?sslmode=verify%2Dfull&options=-c%20search_path%3Dpublic`;
    const res7 = validateHistoryLiveTestEnv(
      makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: encodedSslDsn })
    );
    assert.equal(res7.runtimeDsn, encodedSslDsn);
    assert.equal(res7.runtimeUrl.searchParams.get('sslmode'), 'verify-full');
    assert.equal(res7.runtimeUrl.searchParams.get('options'), '-c search_path=public');

    // Direct invocation of assertAuthoritativePostgresSslMode
    assert.doesNotThrow(() =>
      assertAuthoritativePostgresSslMode({
        parsedUrl: res7.runtimeUrl,
        dsnLabel: 'TEST_DSN',
        hostname: SYNTH_ALLOWED_HOST,
        env: makeSyntheticEnv(),
      })
    );

    // 8. SSL parameter alongside options=-c search_path=public -> PASS
    const sslWithOptions = `${baseAuthority}?options=-c search_path=public&sslmode=verify-full`;
    const res8 = validateHistoryLiveTestEnv(
      makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: sslWithOptions })
    );
    assert.equal(res8.runtimeDsn, sslWithOptions);
    assert.equal(res8.runtimeUrl.searchParams.get('sslmode'), 'verify-full');
    assert.equal(res8.runtimeUrl.searchParams.get('options'), '-c search_path=public');

    // 9. Production hostname -> REJECT
    const prodDsn = `postgresql://veriq_api_history:${SYNTH_RUNTIME_PW}@${SYNTH_PROD_DIRECT}:5432/neondb?sslmode=verify-full`;
    assert.throws(
      () => validateHistoryLiveTestEnv(makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: prodDsn })),
      (err: unknown) => {
        assert.ok(err instanceof NeonBranchGuardError);
        assert.equal(err.code, 'DSN_FORBIDDEN_HOST');
        assert.match(err.message, /Production\/blocked/i);
        assert.equal(err.message.includes(SYNTH_RUNTIME_PW), false);
        return true;
      }
    );

    // 10. Authorized migration-test hostname -> PASS
    const migTestDsn = `postgresql://veriq_api_history:${SYNTH_RUNTIME_PW}@${SYNTH_ALLOWED_HOST}:5432/neondb?sslmode=verify-full`;
    const res10 = validateHistoryLiveTestEnv(
      makeSyntheticEnv({ VERIQ_HISTORY_LIVE_DB_URL: migTestDsn })
    );
    assert.equal(res10.runtimeTarget.hostname, SYNTH_ALLOWED_HOST);
    assert.equal(res10.runtimeTarget.allowedHostname, SYNTH_ALLOWED_HOST);
    assert.equal(res10.runtimeUrl.searchParams.get('sslmode'), 'verify-full');
  });
});

describe('Phase 3F Live PostgreSQL History Integration (Migration_test / Isolated Test DB)', () => {
  const skipReason = LIVE_ENABLED
    ? false
    : 'Requires VERIQ_HISTORY_LIVE_TESTS=1 with isolated Test PostgreSQL credentials (never Production)';

  it('verifies migration 006 schema ledger, idempotency readiness, and veriq_api_history privilege isolation', { skip: skipReason }, async () => {
    const validatedEnv = validateHistoryLiveTestEnv(process.env);
    assertSafeTestDsn(RAW_HISTORY_DSN, 'VERIQ_HISTORY_LIVE_DB_URL', false);

    const { adapter: historyAdapter } = await connectVerifiedLiveNeonAdapter<PostgresNodeAdapter>({
      dsn: validatedEnv.runtimeDsn,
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
      if (validatedEnv.adminDsn) {
        assertSafeTestDsn(RAW_ADMIN_DSN, 'VERIQ_HISTORY_LIVE_ADMIN_URL', true);
        const { adapter: adminAdapter } = await connectVerifiedLiveNeonAdapter<PostgresNodeAdapter>({
          dsn: validatedEnv.adminDsn,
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
    const validatedEnv = validateHistoryLiveTestEnv(process.env);
    assertSafeTestDsn(RAW_HISTORY_DSN, 'VERIQ_HISTORY_LIVE_DB_URL', false);

    const { adapter: historyAdapter } = await connectVerifiedLiveNeonAdapter<PostgresNodeAdapter>({
      dsn: validatedEnv.runtimeDsn,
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
      if (validatedEnv.adminDsn) {
        assertSafeTestDsn(RAW_ADMIN_DSN, 'VERIQ_HISTORY_LIVE_ADMIN_URL', true);
        const { adapter: adminAdapter } = await connectVerifiedLiveNeonAdapter<PostgresNodeAdapter>({
          dsn: validatedEnv.adminDsn,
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
    assert.ok(!isProductionHostnameToken(smokeHost), 'Refusing production host');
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
