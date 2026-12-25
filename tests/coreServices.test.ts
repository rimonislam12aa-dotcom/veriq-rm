import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { describe, it } from 'node:test';
import { z } from 'zod';
import { createVeriqApp } from '../server.js';
import { createHistoryRouter } from '../server/historyRoutes.js';
import {
  HistoryPostgresStore,
  assertHistoryRuntimeDsnRole,
  createHistoryStore,
  generateOpaqueSessionToken,
  hashSessionToken,
  isValidSessionTokenFormat,
  type HistoryStore,
} from '../server/historyStore.js';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import { normalizeComparableUrl } from '../server/searchQuality.js';
import {
  DomainResolutionError,
  extractDomain,
  extractDomainStrict,
  isPrivateOrUnsafeHost,
  isSameNormalizedDomain,
  isValidPublicHttpUrl,
  normalizeHostname,
  resolvePublicDomain,
} from '../server/services/domainResolver.js';
import { createEventService } from '../server/services/eventService.js';
import {
  classifyHistoryPersistenceError,
  createHistoryPersistenceService,
} from '../server/services/historyPersistence.js';
import {
  InvalidUuidError,
  assertValidUuid,
  generateUuidV7,
  getUuidVersion,
  isUuidV7,
  isValidEntryIdentifier,
  isValidUuid,
  normalizeUuid,
  preserveOrGenerateEntryId,
  resolveOrGenerateUuidV7,
} from '../server/services/idGenerator.js';
import {
  SESSION_TOKEN_BYTES,
  generateSecureSessionToken,
} from '../server/services/sessionToken.js';
import {
  generateClientUuidV7,
  isClientUuidV7,
  isValidClientEntryId,
  isValidClientUuid,
  preserveOrGenerateClientEntryId,
} from '../src/utils/id.js';
import { TRANSLATIONS } from '../src/i18n/translations.js';
import {
  parseHistoryResponseHeaders,
  resolveHistoryStatusDisplay,
  resolveHistorySyncStateFromError,
} from '../src/utils/historyApi.js';
import type { InvestigationReport, WebSearchResponse } from '../src/types/veriq.js';

const PG_UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function makeSearchResponse(overrides: Partial<WebSearchResponse> = {}): WebSearchResponse {
  return {
    id: generateUuidV7(),
    query: 'Bangladesh solar capacity expansion',
    detectedLanguage: 'en',
    responseLanguage: 'en',
    createdAt: new Date().toISOString(),
    searchQueriesExecuted: ['Bangladesh solar capacity SREDA'],
    overview: 'Solar capacity has expanded across utility and rooftop projects.',
    keyTakeaways: ['Installed capacity increased year over year.'],
    sources: [
      {
        id: 'S1',
        originalTitle: 'SREDA Renewable Energy Report',
        url: 'https://www.sreda.gov.bd/site/page/solar-report',
        domain: 'sreda.gov.bd',
        category: 'Government & Official',
        publicationDate: '2025-11-10',
        snippet: 'Official national solar generation figures.',
        relevanceNote: 'Primary government source.',
      },
    ],
    ...overrides,
  };
}

function makeInvestigationReport(
  overrides: Partial<InvestigationReport> = {}
): InvestigationReport {
  return {
    id: generateUuidV7(),
    query: 'Did renewable power capacity exceed 1500 MW in Bangladesh?',
    detectedLanguage: 'en',
    reportLanguage: 'en',
    createdAt: new Date().toISOString(),
    searchQueriesExecuted: ['Bangladesh renewable energy MW SREDA'],
    questionAnalysis: {
      mainClaim: 'Renewable capacity exceeded 1500 MW.',
      context: 'Energy grid verification.',
      subtopics: ['solar', 'grid share'],
    },
    assessment: 'Partially Supported',
    assessmentRationale: 'Official filings confirm steady growth approaching targets.',
    sections: {
      directAnswer: 'Official data supports substantial solar expansion.',
      supportingEvidence: [
        {
          id: 'E1',
          claim: 'Utility solar parks added capacity.',
          sourceFinding: 'SREDA reports utility solar additions.',
          interpretation: 'Supports capacity expansion claim.',
          sourceIds: ['S1'],
        },
      ],
      contradictingEvidence: [],
      sourceAnalysis: [
        {
          id: 'S1',
          originalTitle: 'SREDA Renewable Status',
          url: 'https://www.sreda.gov.bd/status',
          domain: 'sreda.gov.bd',
          category: 'Government & Official',
          publicationDate: '2025-12-01',
          relevantFinding: 'Total grid and off-grid renewable capacity details.',
          authorityAssessment: 'Authoritative national energy agency.',
          methodologyNote: 'Published official annual inventory.',
          evidenceRole: 'supporting',
        },
      ],
      evidenceAssessment: {
        strength: 'Moderate',
        limitations: 'Recent quarterly figures lag.',
        sourceIndependence: 'Primary institutional dataset.',
        agreementAndDisagreement: 'Institutional sources align.',
        unresolvedQuestions: ['Pending latest grid dispatch audit'],
      },
      finalAssessment: 'Partially supported by official datasets.',
    },
    evidenceMap: {
      nodes: [
        {
          id: 'N1',
          label: 'SREDA Registry',
          type: 'supporting',
          summary: 'National agency registry.',
          sourceIds: ['S1'],
        },
      ],
      edges: [],
    },
    processTrace: [
      {
        step: 1,
        title: 'Source verification',
        summary: 'Checked national registry.',
      },
    ],
    ...overrides,
  };
}

function makeHttpServer(app: http.RequestListener): Promise<{
  server: http.Server;
  baseUrl: string;
}> {
  return new Promise((resolve) => {
    const server = http.createServer(app);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        throw new Error('Failed to bind test HTTP server');
      }
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function closeHttpServer(server: http.Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

function extractCookiePair(setCookies: string[], name: string): string | null {
  for (const header of setCookies) {
    const first = header.split(';')[0]?.trim();
    if (!first) continue;
    const eq = first.indexOf('=');
    if (eq <= 0) continue;
    if (first.slice(0, eq).trim() === name) {
      return first;
    }
  }
  return null;
}

describe('Core Services: UUIDv7 Generation Architecture', () => {
  it('generates valid RFC 9562 / PostgreSQL-compatible UUIDv7 identifiers with monotonic ordering', async () => {
    const uuidSchema = z.string().uuid();
    const batch = Array.from({ length: 100 }, () => generateUuidV7());

    for (let i = 0; i < batch.length; i += 1) {
      const id = batch[i];
      assert.equal(isValidUuid(id), true);
      assert.equal(isUuidV7(id), true);
      assert.equal(getUuidVersion(id), 7);
      assert.match(id, PG_UUID_REGEX);
      assert.equal(uuidSchema.safeParse(id).success, true);
      if (i > 0) {
        assert.ok(batch[i - 1] < id, `Expected monotonic ordering: ${batch[i - 1]} < ${id}`);
      }
    }

    // Concurrent server request uniqueness guarantee
    const concurrent = await Promise.all(
      Array.from({ length: 250 }, () => Promise.resolve().then(() => generateUuidV7()))
    );
    assert.equal(new Set(concurrent).size, 250);
    for (const id of concurrent) {
      assert.equal(isUuidV7(id), true);
    }
  });

  it('validates UUIDs strictly and preserves legacy/existing IDs safely', () => {
    const existingV4 = '550e8400-e29b-41d4-a716-446655440000';
    const existingV7 = generateUuidV7();
    const legacyId = 'inv_1735000000000_ab12z';

    assert.equal(normalizeUuid(existingV7.toUpperCase()), existingV7);
    assert.equal(resolveOrGenerateUuidV7(existingV4), existingV4);
    assert.throws(() => resolveOrGenerateUuidV7('not-a-uuid'), InvalidUuidError);
    assert.equal(isUuidV7(resolveOrGenerateUuidV7(undefined)), true);
    assert.equal(isUuidV7(resolveOrGenerateUuidV7('')), true);

    assert.equal(preserveOrGenerateEntryId(legacyId), legacyId);
    assert.equal(preserveOrGenerateEntryId(existingV7), existingV7);
    assert.equal(isUuidV7(preserveOrGenerateEntryId('')), true);
    assert.equal(isValidEntryIdentifier(legacyId), true);
    assert.equal(isValidEntryIdentifier('bad id with spaces'), false);

    assert.equal(isValidUuid('00000000-0000-0000-0000-000000000000'), false);
    assert.equal(isValidUuid('ffffffff-ffff-ffff-ffff-ffffffffffff'), false);
    assert.throws(() => assertValidUuid('not-a-uuid', 'testId'), InvalidUuidError);
  });

  it('provides browser-safe UUIDv7 helper and eliminates Math.random() from ID generators', () => {
    const clientIds = Array.from({ length: 25 }, () => generateClientUuidV7());
    assert.equal(new Set(clientIds).size, 25);
    for (const id of clientIds) {
      assert.equal(isValidClientUuid(id), true);
      assert.equal(isClientUuidV7(id), true);
      assert.equal(isValidClientEntryId(id), true);
    }
    assert.equal(preserveOrGenerateClientEntryId('srch_legacy_123'), 'srch_legacy_123');
    assert.equal(isClientUuidV7(preserveOrGenerateClientEntryId(undefined)), true);

    const filesToCheck = [
      'server/services/idGenerator.ts',
      'src/utils/id.ts',
      'server/search.ts',
      'server/investigator.ts',
      'server/historyStore.ts',
      'server/phase2Db.ts',
      'server/adminAuth.ts',
    ];
    for (const rel of filesToCheck) {
      const content = fs.readFileSync(path.resolve(process.cwd(), rel), 'utf8');
      assert.equal(
        content.includes('Math.random('),
        false,
        `Unexpected Math.random() found in ${rel}`
      );
    }
  });
});

describe('Core Services: Centralized Domain Resolution & SSRF Guard', () => {
  it('normalizes casing, whitespace, trailing dots, www prefix, and IDN punycode consistently', () => {
    assert.equal(
      normalizeHostname('  WWW.WHO.INT. ', { stripWww: true }),
      'who.int'
    );
    assert.equal(
      extractDomain('https://WWW.WorldBank.ORG./en/topic/energy?utm_source=test'),
      'worldbank.org'
    );
    assert.equal(
      extractDomain('https://www.münchen.de./rathaus'),
      'xn--mnchen-3ya.de'
    );
    assert.equal(
      isSameNormalizedDomain(
        'https://WHO.INT./publications',
        'http://www.who.int/news'
      ),
      true
    );
    assert.equal(
      normalizeComparableUrl('https://WWW.München.de./a/?utm_source=x&fbclid=1'),
      normalizeComparableUrl('https://xn--mnchen-3ya.de/a')
    );

    const resolved = resolvePublicDomain('https://www.News.BBC.co.uk./world#top', {
      stripWww: true,
    });
    assert.equal(resolved.valid, true);
    assert.equal(resolved.normalizedDomain, 'news.bbc.co.uk');
    assert.equal(resolved.asciiHostname, 'www.news.bbc.co.uk');
    assert.equal(resolved.canonicalOrigin, 'https://www.news.bbc.co.uk');
  });

  it('rejects private, loopback, metadata, credentialed, and malformed hosts/URLs', () => {
    const blockedHosts = [
      'localhost',
      'sub.localhost',
      'internal.local',
      'metadata.internal',
      '127.0.0.1',
      '10.0.0.5',
      '172.16.4.2',
      '192.168.1.10',
      '169.254.169.254',
      '100.64.0.1',
      '[::1]',
      '[::ffff:127.0.0.1]',
      '[fe80::1]',
      '[fc00::1]',
      '[fd12:3456:789a::1]',
    ];
    for (const host of blockedHosts) {
      assert.equal(isPrivateOrUnsafeHost(host), true, `Expected blocked host: ${host}`);
    }

    const unsafeUrls = [
      'http://127.0.0.1:8080/admin',
      'http://169.254.169.254/latest/meta-data/',
      'https://user:secret@example.org/report',
      'ftp://example.org/file',
      'javascript:alert(1)',
      'not a url at all',
    ];
    for (const url of unsafeUrls) {
      assert.equal(isValidPublicHttpUrl(url), false, `Expected invalid public URL: ${url}`);
      assert.throws(() => extractDomainStrict(url), DomainResolutionError);
    }

    assert.equal(isValidPublicHttpUrl('https://www.nature.com/articles/s41586-024-0001'), true);
    assert.equal(extractDomainStrict('https://PubMed.ncbi.nlm.nih.gov./12345'), 'pubmed.ncbi.nlm.nih.gov');
  });
});

describe('Core Services: History Persistence & Automatic Endpoint Wiring', () => {
  it('persists Search and Investigation responses automatically via HTTP with session isolation and retry idempotency', async () => {
    const env = {
      ...process.env,
      NODE_ENV: 'test',
      STORAGE_BACKEND: 'sqlite',
      STRICT_ENV_VALIDATION: 'false',
    };
    const fixedSearch = makeSearchResponse({ query: 'Clean energy investment' });
    const fixedReport = makeInvestigationReport({ query: 'Dhaka grid solar share' });

    const { app } = await createVeriqApp({
      sqlitePath: ':memory:',
      skipFrontendMiddleware: true,
      getEnv: () => env,
      runSearch: async () => ({
        data: fixedSearch,
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 1200,
        modelUsed: 'mock-search-model',
        usedFallback: false,
      }),
      runInvestigate: async () => ({
        data: fixedReport,
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 1800,
        modelUsed: 'mock-investigate-model',
        usedFallback: false,
      }),
    });

    const srv = await makeHttpServer(app);
    try {
      // 1. POST /api/search with X-Requested-With automatically creates session cookie (Path=/api) & persists
      const searchRes = await fetch(`${srv.baseUrl}/api/search`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ query: fixedSearch.query, uiLanguage: 'en' }),
      });
      assert.equal(searchRes.status, 200);
      assert.equal(searchRes.headers.get('x-veriq-history-persisted'), 'true');
      assert.equal(searchRes.headers.get('x-veriq-history-status'), 'persisted');
      assert.equal(searchRes.headers.get('x-veriq-history-backend'), 'sqlite');
      const searchBody = (await searchRes.json()) as WebSearchResponse;
      assert.equal(isUuidV7(searchBody.id), true);
      assert.equal(searchBody.id, fixedSearch.id);

      const setCookiesA = searchRes.headers.getSetCookie();
      assert.ok(setCookiesA.some((c) => /HttpOnly/i.test(c) && /Path=\/api(?:;|$)/i.test(c)));
      const cookieA = extractCookiePair(setCookiesA, 'veriq_history_sid');
      assert.ok(cookieA);

      // 2. Follow-up POST /api/investigate reusing cookie A adds Investigation alongside Search (no overwrite)
      const invRes = await fetch(`${srv.baseUrl}/api/investigate`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
          Cookie: cookieA,
        },
        body: JSON.stringify({ query: fixedReport.query, uiLanguage: 'en' }),
      });
      assert.equal(invRes.status, 200);
      assert.equal(invRes.headers.get('x-veriq-history-persisted'), 'true');
      const invBody = (await invRes.json()) as InvestigationReport;
      assert.equal(isUuidV7(invBody.id), true);

      // 3. Re-running /api/search with same ID is idempotent (no duplicates created)
      const retrySearchRes = await fetch(`${srv.baseUrl}/api/search`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
          Cookie: cookieA,
        },
        body: JSON.stringify({ query: fixedSearch.query, uiLanguage: 'en' }),
      });
      assert.equal(retrySearchRes.status, 200);
      assert.equal(retrySearchRes.headers.get('x-veriq-history-persisted'), 'true');

      // 4. GET /api/history with cookie A returns both entries (no duplicate search entry)
      const listA = await fetch(`${srv.baseUrl}/api/history`, {
        headers: { Cookie: cookieA },
      });
      assert.equal(listA.status, 200);
      const listABody = (await listA.json()) as {
        entries: Array<{ id: string; type: string }>;
        hasSession: boolean;
      };
      assert.equal(listABody.hasSession, true);
      assert.equal(listABody.entries.length, 2);
      assert.deepEqual(
        new Set(listABody.entries.map((e) => e.id)),
        new Set([fixedSearch.id, fixedReport.id])
      );

      // 5. External caller without X-Requested-With still gets HTTP 200 search payload, but explicit skipped_csrf header
      const externalSearchRes = await fetch(`${srv.baseUrl}/api/search`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: fixedSearch.query, uiLanguage: 'en' }),
      });
      assert.equal(externalSearchRes.status, 200);
      assert.equal(externalSearchRes.headers.get('x-veriq-history-persisted'), 'false');
      assert.equal(externalSearchRes.headers.get('x-veriq-history-status'), 'skipped_csrf');
    } finally {
      await closeHttpServer(srv.server);
    }
  });

  it('reports explicit non-silent failures when database is unconfigured or Postgres fails, and preserves original timestamps on update', async () => {
    // 1. Unconfigured Postgres history store -> explicit not_configured, API still succeeds
    const unconfiguredEnv = {
      ...process.env,
      NODE_ENV: 'test',
      VERIQ_STORAGE_BACKEND: 'postgres',
      STRICT_ENV_VALIDATION: 'false',
      DATABASE_URL: '',
      DATABASE_URL_HISTORY: '',
    };
    const fixedSearch = makeSearchResponse({ query: 'Unconfigured PG test' });
    const unconfiguredStore = createHistoryStore({ getEnv: () => unconfiguredEnv });
    const { app: unconfiguredApp } = await createVeriqApp({
      sqlitePath: ':memory:',
      historyStore: unconfiguredStore,
      skipFrontendMiddleware: true,
      getEnv: () => unconfiguredEnv,
      runSearch: async () => ({
        data: fixedSearch,
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 1200,
        modelUsed: 'mock',
        usedFallback: false,
      }),
    });

    const srvUnconfigured = await makeHttpServer(unconfiguredApp);
    try {
      const res = await fetch(`${srvUnconfigured.baseUrl}/api/search`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ query: fixedSearch.query }),
      });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('x-veriq-history-persisted'), 'false');
      assert.equal(res.headers.get('x-veriq-history-status'), 'not_configured');
      assert.equal(res.headers.get('x-veriq-history-backend'), 'postgres');
    } finally {
      await closeHttpServer(srvUnconfigured.server);
    }

    // 2. Failing PostgreSQL adapter -> explicit database_error, never silently reports persisted=true
    const failingAdapter = {
      isConfigured: () => true,
      async query(sql: string) {
        if (sql.includes('current_user')) {
          return { rows: [{ role_name: 'veriq_api_history' }], rowCount: 1 };
        }
        throw new Error('simulated postgres write failure');
      },
      async transaction() {
        throw new Error('simulated postgres transaction failure');
      },
      async healthCheck() {
        return false;
      },
      async close() {},
    } as unknown as PostgresNodeAdapter;

    const pgEnv = {
      ...process.env,
      NODE_ENV: 'test',
      STORAGE_BACKEND: 'postgres',
      STRICT_ENV_VALIDATION: 'false',
    };
    const failingPgStore = new HistoryPostgresStore({
      adapter: failingAdapter,
      getEnv: () => pgEnv,
    });
    const service = createHistoryPersistenceService(failingPgStore, {
      getEnv: () => pgEnv,
    });
    const mockHeaders: Record<string, string> = {};
    const mockReq = {
      headers: { 'x-requested-with': 'VERIQ-Client' },
      socket: { remoteAddress: '127.0.0.1' },
      ip: '127.0.0.1',
    } as unknown as Parameters<typeof service.persistSearchOutcome>[0];
    const mockRes = {
      setHeader(name: string, val: string) {
        mockHeaders[name.toLowerCase()] = val;
      },
      append() {},
    } as unknown as Parameters<typeof service.persistSearchOutcome>[1];

    const outcome = await service.persistSearchOutcome(mockReq, mockRes, fixedSearch);
    assert.equal(outcome.persisted, false);
    assert.equal(outcome.status, 'database_error');
    assert.equal(mockHeaders['x-veriq-history-persisted'], 'false');
    assert.equal(mockHeaders['x-veriq-history-status'], 'database_error');

    // 3. Updating existing entry with preserveOriginalCreatedAt keeps original createdAt timestamp
    const sqliteStore = createHistoryStore({
      sqlitePath: ':memory:',
      getEnv: () => ({ ...process.env, NODE_ENV: 'test', STORAGE_BACKEND: 'sqlite' }),
    });
    const sqliteService = createHistoryPersistenceService(sqliteStore, {
      getEnv: () => ({ ...process.env, NODE_ENV: 'test', STORAGE_BACKEND: 'sqlite' }),
    });
    const originalCreatedAt = '2026-12-01T10:00:00.000Z';
    const report = makeInvestigationReport({ createdAt: originalCreatedAt });
    const setCookieHeaders: string[] = [];
    const req1 = {
      headers: { 'x-requested-with': 'VERIQ-Client' },
      socket: { remoteAddress: '127.0.0.1' },
      ip: '127.0.0.1',
    } as unknown as Parameters<typeof sqliteService.saveEntryForRequest>[0];
    const res1 = {
      setHeader() {},
      append(_name: string, value: string) {
        setCookieHeaders.push(value);
      },
    } as unknown as Parameters<typeof sqliteService.saveEntryForRequest>[1];

    const initialSave = await sqliteService.saveEntryForRequest(req1, res1, {
      id: report.id,
      type: 'investigation',
      query: report.query,
      language: 'en',
      createdAt: originalCreatedAt,
      assessment: report.assessment,
      sourceCount: report.sections.sourceAnalysis.length,
      report,
    });
    assert.equal(initialSave.ok, true);
    const sidPair = extractCookiePair(setCookieHeaders, 'veriq_history_sid');
    assert.ok(sidPair);

    const updatedReport: InvestigationReport = {
      ...report,
      reportLanguage: 'bn',
      createdAt: '2026-12-23T08:00:00.000Z',
    };
    const req2 = {
      headers: { 'x-requested-with': 'VERIQ-Client', cookie: sidPair },
      socket: { remoteAddress: '127.0.0.1' },
      ip: '127.0.0.1',
    } as unknown as Parameters<typeof sqliteService.saveEntryForRequest>[0];
    const res2 = {
      setHeader() {},
      append() {},
    } as unknown as Parameters<typeof sqliteService.saveEntryForRequest>[1];

    const updatedSave = await sqliteService.saveEntryForRequest(
      req2,
      res2,
      {
        id: updatedReport.id,
        type: 'investigation',
        query: updatedReport.query,
        language: 'bn',
        createdAt: updatedReport.createdAt,
        assessment: updatedReport.assessment,
        sourceCount: updatedReport.sections.sourceAnalysis.length,
        report: updatedReport,
      },
      { preserveOriginalCreatedAt: true }
    );
    assert.equal(updatedSave.ok, true);
    if (updatedSave.ok) {
      assert.equal(updatedSave.entry.id, report.id);
      assert.equal(updatedSave.entry.language, 'bn');
      assert.equal(updatedSave.entry.createdAt, originalCreatedAt);
      assert.equal(updatedSave.entries.length, 1);
    }
  });
});

describe('Session Security Separation: Entity UUIDv7 vs CSPRNG Session Credentials', () => {
  it('generates independent CSPRNG base64url session tokens with >=256 bits entropy, decoupled from UUIDv7 and Math.random()', () => {
    const tokens = Array.from({ length: 120 }, () => generateSecureSessionToken());
    assert.equal(new Set(tokens).size, 120);

    // Leading bytes must vary across consecutive same-ms tokens (no shared timestamp prefix unlike UUIDv7)
    const leadingBytes = new Set<number>();
    for (const token of tokens) {
      assert.equal(isValidSessionTokenFormat(token), true);
      assert.equal(isValidUuid(token), false);
      assert.equal(isUuidV7(token), false);
      assert.match(token, /^[A-Za-z0-9_-]{43}$/);

      const decoded = Buffer.from(token, 'base64url');
      assert.equal(decoded.length, SESSION_TOKEN_BYTES);
      leadingBytes.add(decoded[0]);
    }
    assert.ok(leadingBytes.size > 20, `Expected high random leading-byte diversity, got ${leadingBytes.size}`);

    // Re-export parity check and minimum entropy enforcement
    const opaque = generateOpaqueSessionToken();
    assert.equal(isValidSessionTokenFormat(opaque), true);
    assert.throws(() => generateSecureSessionToken(16), RangeError);

    // Reject UUIDv7 strings as session credentials
    const uuidV7Id = generateUuidV7();
    assert.equal(isUuidV7(uuidV7Id), true);
    assert.equal(isValidSessionTokenFormat(uuidV7Id), false);

    // Ensure sessionToken module is strictly isolated from uuid, idGenerator, Math.random(), and timestamps
    const tokenModuleSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'server/services/sessionToken.ts'),
      'utf8'
    );
    const executableSrc = tokenModuleSrc
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/\/\/.*$/gm, '');
    assert.equal(/\bfrom\s+['"]uuid['"]/.test(executableSrc), false);
    assert.equal(/idGenerator/.test(executableSrc), false);
    assert.equal(/\bMath\.random\s*\(/.test(executableSrc), false);
    assert.equal(/\bDate\.now\s*\(/.test(executableSrc), false);
    assert.equal(/\bcrypto\.randomBytes\s*\(/.test(executableSrc), true);
  });

  it('keeps entity/session primary keys as UUIDv7 while storing only SHA-256 hashes of CSPRNG cookies and rejecting UUID cookies', async () => {
    const store = createHistoryStore({
      sqlitePath: ':memory:',
      getEnv: () => ({ ...process.env, NODE_ENV: 'test', VERIQ_STORAGE_BACKEND: 'sqlite' }),
    });

    const { session, token } = await store.createSession(60_000);
    // DB entity primary key stays UUIDv7
    assert.equal(isUuidV7(session.id), true);
    // Secret credential is an independent CSPRNG base64url token, distinct from UUIDv7
    assert.notEqual(token, session.id);
    assert.equal(isUuidV7(token), false);
    assert.equal(isValidSessionTokenFormat(token), true);
    assert.equal(Buffer.from(token, 'base64url').length, 32);

    // Session lookup works exclusively via hashed opaque credential, not session UUID
    const foundByToken = await store.findActiveSessionByToken(token);
    assert.equal(foundByToken?.id, session.id);
    assert.equal(hashSessionToken(token).length, 64);

    // Attempting to present a UUIDv7 entity ID as a session credential fails validation and is rejected
    assert.equal(await store.findActiveSessionByToken(session.id), null);

    // End-to-end HTTP compatibility: rejects UUIDv7 cookie value and clears it cleanly
    const env = {
      ...process.env,
      NODE_ENV: 'test',
      VERIQ_STORAGE_BACKEND: 'sqlite',
      STRICT_ENV_VALIDATION: 'false',
    };
    const { app } = await createVeriqApp({
      historyStore: store,
      skipFrontendMiddleware: true,
      getEnv: () => env,
    });
    const srv = await makeHttpServer(app);
    try {
      const uuidCookieRes = await fetch(`${srv.baseUrl}/api/history`, {
        headers: {
          Cookie: `veriq_history_sid=${session.id}`,
        },
      });
      assert.equal(uuidCookieRes.status, 200);
      const body = (await uuidCookieRes.json()) as { hasSession: boolean; entries: unknown[] };
      assert.equal(body.hasSession, false);
      assert.deepEqual(body.entries, []);
      assert.ok(
        uuidCookieRes.headers.getSetCookie().some((c) => /Max-Age=0/i.test(c)),
        'Expected UUID-shaped invalid session cookie to be cleared cleanly'
      );
    } finally {
      await closeHttpServer(srv.server);
    }
  });

  it('classifies PostgreSQL 42501 and 42P01 safely without leaking DSNs, passwords, or tokens and emits sanitized event metadata', async () => {
    const secretDsn =
      'postgresql://veriq_api_history:TopSecretPass99!@ep-hidden-123.neon.tech/neondb?sslmode=verify-full&token=tok_secret_xyz';

    const permErr = Object.assign(new Error(`permission denied for ${secretDsn}`), {
      code: '42501',
    });
    const missingTableErr = new Error(`wrapped failure for ${secretDsn}`, {
      cause: Object.assign(new Error(`relation does not exist at ${secretDsn}`), {
        code: '42P01',
      }),
    });

    assert.deepEqual(classifyHistoryPersistenceError(permErr), {
      diagnosticCode: 'PG_42501_PERMISSION_DENIED',
      category: 'permission_denied',
      sqlState: '42501',
    });
    assert.deepEqual(classifyHistoryPersistenceError(missingTableErr), {
      diagnosticCode: 'PG_42P01_UNDEFINED_TABLE',
      category: 'missing_relation',
      sqlState: '42P01',
    });
    assert.deepEqual(
      classifyHistoryPersistenceError(Object.assign(new Error(secretDsn), { code: secretDsn })),
      {
        diagnosticCode: 'HISTORY_STORAGE_UNAVAILABLE',
        category: 'storage_error',
        sqlState: null,
      }
    );

    const emittedEvents: Array<{ eventType: string; metadata: Record<string, unknown> }> = [];
    const eventService = createEventService();
    eventService.on('history.persistence_degraded', async (evt) => {
      emittedEvents.push({
        eventType: evt.eventType,
        metadata: evt.metadata as Record<string, unknown>,
      });
    });

    const pgEnv: NodeJS.ProcessEnv = {
      ...process.env,
      NODE_ENV: 'test',
      STORAGE_BACKEND: 'postgres',
      STRICT_ENV_VALIDATION: 'false',
    };

    for (const [label, errToThrow, expectedCode, expectedCategory] of [
      ['42501', permErr, 'PG_42501_PERMISSION_DENIED', 'permission_denied'],
      ['42P01', missingTableErr, 'PG_42P01_UNDEFINED_TABLE', 'missing_relation'],
    ] as const) {
      emittedEvents.length = 0;
      const adapter = {
        isConfigured: () => true,
        async query(sql: string) {
          if (sql.includes('current_user')) {
            return { rows: [{ role_name: 'veriq_api_history' }], rowCount: 1 };
          }
          throw errToThrow;
        },
        async transaction() {
          throw errToThrow;
        },
        async healthCheck() {
          return false;
        },
        async close() {},
      } as unknown as PostgresNodeAdapter;

      const store = new HistoryPostgresStore({ adapter, getEnv: () => pgEnv });
      const service = createHistoryPersistenceService(store, {
        getEnv: () => pgEnv,
        eventService,
      });

      const warnLogs: string[] = [];
      const origWarn = console.warn;
      console.warn = (...args: unknown[]) => {
        warnLogs.push(args.map((a) => String(a)).join(' '));
      };
      const mockHeaders: Record<string, string> = {};
      const mockReq = {
        headers: { 'x-requested-with': 'VERIQ-Client' },
        socket: { remoteAddress: '127.0.0.1' },
        ip: '127.0.0.1',
      } as unknown as Parameters<typeof service.persistSearchOutcome>[0];
      const mockRes = {
        setHeader(name: string, val: string) {
          mockHeaders[name.toLowerCase()] = val;
        },
        append() {},
      } as unknown as Parameters<typeof service.persistSearchOutcome>[1];

      try {
        const outcome = await service.persistSearchOutcome(
          mockReq,
          mockRes,
          makeSearchResponse({ query: `Sanitized PG ${label}` })
        );
        assert.equal(outcome.persisted, false);
        assert.equal(outcome.status, 'database_error');
        assert.equal(outcome.errorCode, 'HISTORY_STORAGE_UNAVAILABLE');
        assert.equal(outcome.message, 'Persistent history storage write failed.');
        assert.equal(mockHeaders['x-veriq-history-persisted'], 'false');
        assert.equal(mockHeaders['x-veriq-history-status'], 'database_error');
        assert.equal(mockHeaders['x-veriq-history-backend'], 'postgres');

        const combinedLogs = warnLogs.join('\n');
        assert.ok(combinedLogs.includes(`code=${expectedCode}`), `Expected ${expectedCode} in log`);
        assert.ok(
          combinedLogs.includes(`category=${expectedCategory}`),
          `Expected ${expectedCategory} in log`
        );
        assert.equal(combinedLogs.includes('TopSecretPass99!'), false);
        assert.equal(combinedLogs.includes('ep-hidden-123.neon.tech'), false);
        assert.equal(combinedLogs.includes('tok_secret_xyz'), false);
        assert.equal(combinedLogs.includes('postgresql://'), false);

        assert.equal(emittedEvents.length, 1);
        assert.equal(emittedEvents[0]?.eventType, 'history.persistence_degraded');
        assert.equal(emittedEvents[0]?.metadata.operation, 'search');
        assert.equal(emittedEvents[0]?.metadata.errorCode, expectedCode);
      } finally {
        console.warn = origWarn;
      }
    }
  });

  it('avoids redundant POST /api/history retries after skipped_csrf or validation_error', async () => {
    const appSource = fs.readFileSync(path.resolve(process.cwd(), 'src/App.tsx'), 'utf8');
    assert.match(appSource, /statusHeader === 'skipped_csrf'/);
    assert.match(appSource, /statusHeader === 'validation_error'/);
    assert.equal(
      (appSource.match(/resolvePostExecutionHistoryAction\(/g) ?? []).length,
      3,
      'Expected helper definition plus both investigate and search handlers to use it'
    );
    const mod = await import('../src/App.js');
    assert.equal(mod.resolvePostExecutionHistoryAction('true', 'persisted'), 'synced');
    assert.equal(mod.resolvePostExecutionHistoryAction('false', 'not_configured'), 'local_only');
    assert.equal(mod.resolvePostExecutionHistoryAction('false', 'skipped_csrf'), 'skip_retry');
    assert.equal(mod.resolvePostExecutionHistoryAction('false', 'validation_error'), 'skip_retry');
    assert.equal(mod.resolvePostExecutionHistoryAction('false', 'database_error'), 'skip_retry');
    assert.equal(mod.resolvePostExecutionHistoryAction('false', 'rate_limited'), 'skip_retry');
    assert.equal(mod.resolvePostExecutionHistoryAction(null, null), 'retry_upload');
  });
});

describe('Phase 4.6 History Persistence Recovery (Offline)', () => {
  it('logs sanitized PostgreSQL diagnostics on /api/history routes without leaking secrets', async () => {
    const express = (await import('express')).default;
    const cases = [
      { code: '42501', expectedCode: 'PG_42501_PERMISSION_DENIED', expectedCategory: 'permission_denied' },
      { code: '42P01', expectedCode: 'PG_42P01_UNDEFINED_TABLE', expectedCategory: 'missing_relation' },
      { code: '28P01', expectedCode: 'PG_28P01_AUTH_FAILED', expectedCategory: 'auth_failed' },
    ];

    for (const testCase of cases) {
      const pgError = Object.assign(
        new Error(
          `postgresql://veriq_api_history:SuperSecretPw!@ep-secret-123.neon.tech/neondb session=sess_private_999 token=tok_xyz_888 SQL=(alice@example.com)`
        ),
        { code: testCase.code }
      );
      const failingStore: HistoryStore = {
        backend: 'postgres',
        isConfigured: () => true,
        healthCheck: async () => {
          throw pgError;
        },
        inspectSessionToken: async () => {
          throw pgError;
        },
        findActiveSessionByToken: async () => {
          throw pgError;
        },
        findSessionById: async () => {
          throw pgError;
        },
        createSession: async () => {
          throw pgError;
        },
        touchSession: async () => {
          throw pgError;
        },
        renewSession: async () => {
          throw pgError;
        },
        rotateSessionToken: async () => {
          throw pgError;
        },
        listEntries: async () => {
          throw pgError;
        },
        upsertEntry: async () => {
          throw pgError;
        },
        importEntries: async () => {
          throw pgError;
        },
        deleteEntry: async () => {
          throw pgError;
        },
        clearSessionAndEntries: async () => {
          throw pgError;
        },
        close: async () => {},
      };

      const app = express();
      app.use(express.json());
      app.use(
        '/api/history',
        createHistoryRouter(failingStore, {
          getEnv: () => ({ NODE_ENV: 'test', VERIQ_STORAGE_BACKEND: 'postgres' }),
        })
      );
      const server = http.createServer(app);
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const addr = server.address();
      assert.ok(addr && typeof addr !== 'string');
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      const capturedLogs: string[] = [];
      const origWarn = console.warn;
      console.warn = (...args: unknown[]) => {
        capturedLogs.push(args.map(String).join(' '));
      };

      try {
        const res = await fetch(`${baseUrl}/api/history`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Requested-With': 'VERIQ-Client',
          },
          body: JSON.stringify({
            entry: {
              id: 'entry-phase46-err',
              type: 'search',
              query: 'climate adaptation',
              language: 'en',
              createdAt: new Date().toISOString(),
              sourceCount: 1,
              searchResult: makeSearchResponse({ id: 'entry-phase46-err' }),
            },
          }),
        });
        assert.equal(res.status, 503);
        const body = (await res.json()) as { code: string; message: string };
        assert.equal(body.code, 'HISTORY_STORAGE_UNAVAILABLE');
        assert.equal(body.message, 'Persistent history storage is temporarily unavailable.');
        assert.equal(body.message.includes('SuperSecretPw!'), false);
        assert.equal(body.message.includes(testCase.code), false);

        const combined = capturedLogs.join('\n');
        assert.match(combined, /context=history_save/);
        assert.match(combined, /backend=postgres/);
        assert.match(combined, new RegExp(`category=${testCase.expectedCategory}`));
        assert.match(combined, new RegExp(`code=${testCase.expectedCode}`));
        assert.equal(combined.includes('SuperSecretPw!'), false);
        assert.equal(combined.includes('ep-secret-123.neon.tech'), false);
        assert.equal(combined.includes('sess_private_999'), false);
        assert.equal(combined.includes('tok_xyz_888'), false);
        assert.equal(combined.includes('alice@example.com'), false);
        assert.equal(combined.includes('postgresql://'), false);
      } finally {
        console.warn = origWarn;
        await new Promise<void>((resolve, reject) =>
          server.close((err) => (err ? reject(err) : resolve()))
        );
      }
    }
  });

  it('rejects missing DATABASE_URL_HISTORY without falling back to production DATABASE_URL', async () => {
    const prodEnv: NodeJS.ProcessEnv = {
      NODE_ENV: 'production',
      VERIQ_STORAGE_BACKEND: 'postgres',
      DATABASE_URL:
        'postgresql://neondb_owner:OwnerSecret99!@ep-prod-main.neon.tech/neondb?sslmode=verify-full',
      ALLOW_SHARED_HISTORY_DATABASE_URL: 'true',
      HISTORY_REQUIRED_DB_ROLE: 'veriq_api_history',
    };
    const store = new HistoryPostgresStore({ getEnv: () => prodEnv });
    assert.equal(store.isConfigured(), false);
    await assert.rejects(
      () => store.listEntries('01950000-0000-7000-8000-000000000001'),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.equal(err.message.includes('OwnerSecret99!'), false);
        return true;
      }
    );
  });

  it('honors explicit runtime backend and never silently falls back to SQLite in production', () => {
    const sqliteStore = createHistoryStore({
      getEnv: () => ({
        NODE_ENV: 'development',
        VERIQ_STORAGE_BACKEND: 'sqlite',
        DATABASE_URL_HISTORY:
          'postgresql://veriq_api_history:TestPw123456@ep-test.neon.tech/neondb?sslmode=verify-full',
      }),
    });
    assert.equal(sqliteStore.backend, 'sqlite');
    void sqliteStore.close();

    const prodStore = createHistoryStore({
      getEnv: () => ({
        NODE_ENV: 'production',
      }),
    });
    assert.equal(prodStore.backend, 'postgres');
    assert.equal(prodStore.isConfigured(), false);
  });

  it('blocks missing, forbidden, or mismatched database roles pre-connect and post-connect', async () => {
    assert.throws(() =>
      assertHistoryRuntimeDsnRole(
        'postgresql://ep-test.neon.tech/neondb?sslmode=verify-full',
        { NODE_ENV: 'production' }
      )
    );
    assert.throws(() =>
      assertHistoryRuntimeDsnRole(
        'postgresql://neondb_owner:OwnerPw12345@ep-test.neon.tech/neondb?sslmode=verify-full',
        { NODE_ENV: 'production', HISTORY_REQUIRED_DB_ROLE: 'veriq_api_history' }
      )
    );

    const badRoleStore = new HistoryPostgresStore({
      getEnv: () => ({
        NODE_ENV: 'production',
        DATABASE_URL_HISTORY:
          'postgresql://veriq_api_admin:AdminPw12345@ep-test.neon.tech/neondb?sslmode=verify-full',
        HISTORY_REQUIRED_DB_ROLE: 'veriq_api_history',
      }),
    });
    assert.equal(badRoleStore.isConfigured(), false);

    const inheritAdapter = {
      query: async () => ({
        rows: [
          {
            role_name: 'veriq_api_history',
            rolsuper: false,
            rolcreaterole: false,
            rolcreatedb: false,
            rolbypassrls: false,
            rolinherit: true,
          },
        ],
      }),
      transaction: async <T>(fn: (client: unknown) => Promise<T>) =>
        fn({
          query: async () => ({ rows: [] }),
        }),
      close: async () => {},
    } as unknown as PostgresNodeAdapter;

    const inheritStore = new HistoryPostgresStore({
      adapter: inheritAdapter,
      getEnv: () => ({
        NODE_ENV: 'production',
        HISTORY_REQUIRED_DB_ROLE: 'veriq_api_history',
      }),
    });
    await assert.rejects(() =>
      inheritStore.listEntries('01950000-0000-7000-8000-000000000001')
    );
  });

  it('classifies sync errors, unconfigured backend, and offline fallback accurately without masking failure', () => {
    assert.equal(
      resolveHistorySyncStateFromError({ code: 'DATABASE_NOT_CONFIGURED', status: 503 }),
      'not_configured'
    );
    assert.equal(
      resolveHistorySyncStateFromError({ code: 'HISTORY_STORAGE_UNAVAILABLE', status: 503 }),
      'sync_error'
    );
    assert.equal(
      resolveHistorySyncStateFromError({ code: 'API_ERROR', status: 500 }),
      'sync_error'
    );
    assert.equal(
      resolveHistorySyncStateFromError(new TypeError('Failed to fetch')),
      'local_only'
    );
  });

  it('never labels local-only, not-configured, or unknown-backend states as PostgreSQL persistence', () => {
    assert.deepEqual(resolveHistoryStatusDisplay('local_only', null), {
      textKey: 'localOnly',
      tone: 'warn',
    });
    assert.deepEqual(resolveHistoryStatusDisplay('not_configured', null), {
      textKey: 'notConfigured',
      tone: 'warn',
    });
    assert.deepEqual(resolveHistoryStatusDisplay('sync_error', null), {
      textKey: 'syncError',
      tone: 'warn',
    });
    assert.deepEqual(resolveHistoryStatusDisplay('server_synced', null), {
      textKey: 'localOnly',
      tone: 'warn',
    });
    assert.deepEqual(resolveHistoryStatusDisplay('server_synced', 'sqlite'), {
      textKey: 'serverSyncedSqlite',
      tone: 'pending',
    });

    for (const lang of ['en', 'bn'] as const) {
      const status = TRANSLATIONS[lang].hero.historyStatus;
      assert.match(status.serverSyncedPostgres, /SYNCED/i);
      assert.match(status.localOnly, /LOCAL ONLY/i);
      assert.match(status.notConfigured, /NOT CONFIGURED/i);
      assert.match(status.syncError, /SYNC ERROR/i);
      assert.match(status.serverSyncedSqlite, /SQLite/i);
    }
  });

  it('parses X-VERIQ-History-* persistence response headers strictly', () => {
    assert.deepEqual(
      parseHistoryResponseHeaders('true', 'persisted', 'postgres'),
      { persisted: true, status: 'persisted', backend: 'postgres' }
    );
    assert.deepEqual(
      parseHistoryResponseHeaders('true', 'persisted', 'sqlite'),
      { persisted: true, status: 'persisted', backend: 'sqlite' }
    );
    assert.deepEqual(
      parseHistoryResponseHeaders('false', 'not_configured', 'postgres'),
      { persisted: false, status: 'not_configured', backend: 'postgres' }
    );
    assert.deepEqual(
      parseHistoryResponseHeaders('true', 'persisted', 'unknown_backend'),
      { persisted: true, status: 'persisted', backend: null }
    );
    assert.deepEqual(
      parseHistoryResponseHeaders(null, 'weird_status', null),
      { persisted: false, status: null, backend: null }
    );
    assert.deepEqual(resolveHistoryStatusDisplay('server_synced', 'postgres'), {
      textKey: 'serverSyncedPostgres',
      tone: 'ok',
    });
  });
});



