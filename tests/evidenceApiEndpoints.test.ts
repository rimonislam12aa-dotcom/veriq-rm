import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';
import express from 'express';
import { createVeriqApp } from '../server.js';
import type { InvestigationReport } from '../src/types/veriq.js';
import {
  EVIDENCE_API_SCHEMA_VERSION,
  EVIDENCE_VERIFICATION_ENGINE_VERSION,
} from '../server/services/api/apiContracts.js';
import {
  ApiOrchestrator,
  createOrchestratedApiRouter,
} from '../server/services/api/apiOrchestrator.js';
import {
  EvidenceIdParamSchema,
  isValidEvidenceId,
  parseEvidenceVerificationRequest,
} from '../server/services/api/apiValidation.js';
import { validateAndNormalizeHistoryEntry } from '../server/historyStore.js';
import {
  buildInvestigationHistoryEntry,
  buildSearchHistoryEntry,
  createHistoryPersistenceService,
  type HistoryPersistenceService,
} from '../server/services/historyPersistence.js';
import { generateUuidV7 } from '../server/services/idGenerator.js';
import { HISTORY_SESSION_COOKIE_NAME } from '../server/services/sessionLifecycle.js';

function makeEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    VERIQ_SQLITE_PATH: ':memory:',
    HISTORY_SESSION_TTL_HOURS: '24',
    HISTORY_SESSION_MAX_LIFETIME_DAYS: '30',
    GEMINI_API_KEY: 'test-placeholder-gemini-key',
    ADMIN_USERNAME: 'admin_test',
    ADMIN_PASSWORD_HASH: 'hash_test',
    JWT_SECRET: 'test-jwt-secret-placeholder-32bytes!',
    ...overrides,
  };
}

function makeReportFixture(id: string, query: string): InvestigationReport {
  const createdAt = '2026-12-28T12:00:00.000Z';
  return {
    id,
    query,
    detectedLanguage: 'en',
    reportLanguage: 'en',
    createdAt,
    searchQueriesExecuted: [query],
    questionAnalysis: {
      mainClaim: query,
      context: 'Unit test fixture context.',
      subtopics: ['Bangladesh'],
    },
    assessment: 'Strongly Supported',
    evidenceClassification: 'Strong Evidence',
    assessmentRationale: 'Transparent heuristic indicator, not statistically calibrated.',
    sections: {
      directAnswer: 'Test direct answer.',
      supportingEvidence: [],
      contradictingEvidence: [],
      sourceAnalysis: [
        {
          id: 'S1',
          originalTitle: 'Fixture Report',
          url: 'https://example.org/report',
          domain: 'example.org',
          category: 'Academic & Scientific',
          publicationDate: '2024-06-01',
          relevantFinding: 'Fixture finding text.',
          authorityAssessment: 'Peer reviewed fixture.',
          methodologyNote: 'Unit test fixture.',
          evidenceRole: 'supporting',
        },
      ],
      evidenceAssessment: {
        strength: 'strong',
        limitations: 'Unit test fixture only.',
        sourceIndependence: 'Independent fixture source.',
        agreementAndDisagreement: 'Sources agree.',
        unresolvedQuestions: [],
      },
      finalAssessment: 'Fixture conclusion.',
    },
    evidenceMap: { nodes: [], edges: [] },
    processTrace: [],
  };
}

async function startServer(app: express.Express): Promise<{
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') {
    throw new Error('Failed to bind ephemeral HTTP test server.');
  }
  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

async function issueSessionCookie(
  veriq: Awaited<ReturnType<typeof createVeriqApp>>
): Promise<{ cookieHeader: string; sessionId: string }> {
  const headers: string[] = [];
  const req = { headers: {}, socket: { remoteAddress: '127.0.0.1' } } as any;
  const res = {
    setHeader: (name: string, val: string | string[]) => {
      if (name.toLowerCase() === 'set-cookie') {
        if (Array.isArray(val)) headers.push(...val);
        else headers.push(val);
      }
    },
    append: (name: string, val: string | string[]) => {
      if (name.toLowerCase() === 'set-cookie') {
        if (Array.isArray(val)) headers.push(...val);
        else headers.push(val);
      }
    },
  } as any;

  const created = await veriq.sessionLifecycle.createNewSession(req, res);
  assert.equal(created.ok, true);
  if (!created.ok) throw new Error('Failed to create test session');
  const setCookie = headers.find((h) => h.startsWith(`${HISTORY_SESSION_COOKIE_NAME}=`));
  assert.ok(setCookie, 'Expected session cookie to be issued');
  const cookiePair = setCookie.split(';')[0];
  return { cookieHeader: cookiePair, sessionId: created.session.id };
}

function makeMockOrchestratorApp(overrides: {
  historyService?: Partial<HistoryPersistenceService> | null;
  evidenceEngine?: any;
  sessionLifecycle?: any;
  auditService?: any;
  eventService?: any;
}): express.Express {
  const orchestrator = new ApiOrchestrator({
    identityService: {} as any,
    sessionLifecycle:
      overrides.sessionLifecycle === undefined
        ? ({ validateRequestSession: async () => ({ valid: false, status: 'missing', session: null, identity: null, rawToken: null, shouldClearCookie: false }) } as any)
        : overrides.sessionLifecycle,
    historyService:
      overrides.historyService === undefined
        ? ({
            backend: 'sqlite',
            isConfigured: () => true,
            healthCheck: async () => true,
            getInvestigationEntryForRequest: async () => ({
              status: 'not_found',
              entry: null,
              backend: 'sqlite',
              ownerSessionId: generateUuidV7(),
              identity: {} as any,
            }),
          } as any)
        : (overrides.historyService as any),
    jobService: {} as any,
    eventService:
      overrides.eventService === undefined
        ? ({ emitSafe: async () => ({ ok: true }) } as any)
        : overrides.eventService,
    auditService:
      overrides.auditService === undefined
        ? ({ recordAuditEvent: async () => {} } as any)
        : overrides.auditService,
    evidenceEngine:
      overrides.evidenceEngine === undefined
        ? ({ verifyClaim: async () => ({}), extractClaim: () => ({}) } as any)
        : overrides.evidenceEngine,
    getEnv: () => makeEnv(),
  });

  if (overrides.evidenceEngine === null) {
    (orchestrator as any).evidenceEngine = null;
  }
  if (overrides.historyService === null) {
    (orchestrator as any).historyService = null;
  }
  if (overrides.sessionLifecycle === null) {
    (orchestrator as any).sessionLifecycle = null;
  }
  if (overrides.auditService === null) {
    (orchestrator as any).auditService = null;
  }
  if (overrides.eventService === null) {
    (orchestrator as any).eventService = null;
  }

  const app = express();
  app.use(express.json());
  app.use(
    '/api/v1',
    createOrchestratedApiRouter(orchestrator, {
      version: 'v1',
      getEnv: () => makeEnv(),
    })
  );
  return app;
}

describe('VERIQ Phase 2 Batch 2 — Evidence Retrieval & Health Endpoints', () => {
  it('retrieves owner evidence via GET /api/v1/evidence/verify/:id (UUID & legacy ID) without duplicating records', async () => {
    const veriq = await createVeriqApp({
      skipFrontendMiddleware: true,
      getEnv: () => makeEnv(),
    });
    const srv = await startServer(veriq.app);

    try {
      const userA = await issueSessionCookie(veriq);
      const uuidId = generateUuidV7();
      const legacyId = 'inv_legacy_2026_001';

      await veriq.historyStore.upsertEntry(
        userA.sessionId,
        validateAndNormalizeHistoryEntry(
          buildInvestigationHistoryEntry(makeReportFixture(uuidId, 'Solar capacity rose in 2024.'))
        ),
        50
      );
      await veriq.historyStore.upsertEntry(
        userA.sessionId,
        validateAndNormalizeHistoryEntry(
          buildInvestigationHistoryEntry(
            makeReportFixture(legacyId, 'বাংলাদেশে সৌর বিদ্যুৎ উৎপাদন বেড়েছে।')
          )
        ),
        50
      );

      // First retrieval (UUID)
      const res1 = await fetch(`${srv.baseUrl}/api/v1/evidence/verify/${uuidId}`, {
        headers: { cookie: userA.cookieHeader },
      });
      assert.equal(res1.status, 200);
      assert.equal(res1.headers.get('x-veriq-api-version'), EVIDENCE_API_SCHEMA_VERSION);
      assert.ok(res1.headers.get('x-veriq-correlation-id'));
      assert.ok(res1.headers.get('x-veriq-duration-ms') !== null);

      const body1 = (await res1.json()) as any;
      assert.equal(body1.ok, true);
      assert.equal(body1.data.id, uuidId);
      assert.equal(body1.data.query, 'Solar capacity rose in 2024.');
      assert.equal(body1.data.sourceCount, 1);
      assert.equal(body1.data.report.id, uuidId);
      assert.equal(body1.data.engineVersion, EVIDENCE_VERIFICATION_ENGINE_VERSION);
      assert.equal(body1.data.isStatisticallyCalibratedProbability, false);
      assert.equal(body1.meta.apiVersion, EVIDENCE_API_SCHEMA_VERSION);
      assert.equal(body1.meta.engineVersion, EVIDENCE_VERIFICATION_ENGINE_VERSION);
      assert.equal(body1.meta.isStatisticallyCalibratedProbability, false);
      assert.equal('ownerSessionId' in body1.data, false);
      assert.equal('ownerIdentityId' in body1.data, false);
      assert.equal('sessionId' in body1.data, false);

      // Second retrieval (legacy ID) — Bengali preserved verbatim
      const res2 = await fetch(`${srv.baseUrl}/api/v1/evidence/verify/${legacyId}`, {
        headers: { cookie: userA.cookieHeader },
      });
      assert.equal(res2.status, 200);
      const body2 = (await res2.json()) as any;
      assert.equal(body2.ok, true);
      assert.equal(body2.data.id, legacyId);
      assert.equal(body2.data.query, 'বাংলাদেশে সৌর বিদ্যুৎ উৎপাদন বেড়েছে।');

      // Retrieval must not create duplicate evidence records
      const entriesAfter = await veriq.historyStore.listEntries(userA.sessionId, 50);
      assert.equal(entriesAfter.length, 2);
    } finally {
      await srv.close();
      await veriq.historyStore.close();
      await (veriq.store as any)?.close?.();
    }
  });

  it('rejects unauthenticated requests and spoofed identity headers with 401', async () => {
    const veriq = await createVeriqApp({
      skipFrontendMiddleware: true,
      getEnv: () => makeEnv(),
    });
    const srv = await startServer(veriq.app);

    try {
      const validId = generateUuidV7();

      // Missing cookie
      const noAuth = await fetch(`${srv.baseUrl}/api/v1/evidence/verify/${validId}`);
      assert.equal(noAuth.status, 401);
      const noAuthBody = (await noAuth.json()) as any;
      assert.equal(noAuthBody.ok, false);
      assert.equal(noAuthBody.code, 'UNAUTHENTICATED');
      assert.ok(noAuthBody.correlationId);

      // Invalid cookie + spoofed headers
      const spoofed = await fetch(`${srv.baseUrl}/api/v1/evidence/verify/${validId}`, {
        headers: {
          cookie: `${HISTORY_SESSION_COOKIE_NAME}=invalid-token-value`,
          'x-veriq-user-id': 'admin-001',
          'x-actor-kind': 'admin',
          'x-verified-identity': validId,
        },
      });
      assert.equal(spoofed.status, 401);
      const spoofedBody = (await spoofed.json()) as any;
      assert.equal(spoofedBody.ok, false);
      assert.equal(spoofedBody.code, 'UNAUTHENTICATED');
    } finally {
      await srv.close();
      await veriq.historyStore.close();
      await (veriq.store as any)?.close?.();
    }
  });

  it('enforces cross-user session isolation and returns 404 for nonexistent or non-evidence entries', async () => {
    const veriq = await createVeriqApp({
      skipFrontendMiddleware: true,
      getEnv: () => makeEnv(),
    });
    const srv = await startServer(veriq.app);

    try {
      const userA = await issueSessionCookie(veriq);
      const userB = await issueSessionCookie(veriq);
      const privateId = generateUuidV7();
      const searchOnlyId = generateUuidV7();
      const missingId = generateUuidV7();

      await veriq.historyStore.upsertEntry(
        userA.sessionId,
        validateAndNormalizeHistoryEntry(
          buildInvestigationHistoryEntry(
            makeReportFixture(privateId, 'Private claim belonging to User A')
          )
        ),
        50
      );
      await veriq.historyStore.upsertEntry(
        userA.sessionId,
        validateAndNormalizeHistoryEntry(
          buildSearchHistoryEntry({
            id: searchOnlyId,
            query: 'User A search entry',
            detectedLanguage: 'en',
            responseLanguage: 'en',
            createdAt: '2026-12-28T12:00:00.000Z',
            searchQueriesExecuted: ['User A search entry'],
            overview: 'Search overview',
            keyTakeaways: [],
            sources: [],
          })
        ),
        50
      );

      // User B attempting to access User A's private evidence gets 404 (no cross-tenant leakage/enumeration)
      const crossUser = await fetch(`${srv.baseUrl}/api/v1/evidence/verify/${privateId}`, {
        headers: { cookie: userB.cookieHeader },
      });
      assert.equal(crossUser.status, 404);
      const crossBody = (await crossUser.json()) as any;
      assert.equal(crossBody.ok, false);
      assert.equal(crossBody.code, 'EVIDENCE_NOT_FOUND');
      assert.ok(!JSON.stringify(crossBody).includes('Private claim'));

      // Nonexistent valid UUID returns 404
      const missing = await fetch(`${srv.baseUrl}/api/v1/evidence/verify/${missingId}`, {
        headers: { cookie: userA.cookieHeader },
      });
      assert.equal(missing.status, 404);
      const missingBody = (await missing.json()) as any;
      assert.equal(missingBody.ok, false);
      assert.equal(missingBody.code, 'EVIDENCE_NOT_FOUND');

      // Search-only record is not exposed through evidence verification endpoint
      const wrongType = await fetch(`${srv.baseUrl}/api/v1/evidence/verify/${searchOnlyId}`, {
        headers: { cookie: userA.cookieHeader },
      });
      assert.equal(wrongType.status, 404);
    } finally {
      await srv.close();
      await veriq.historyStore.close();
      await (veriq.store as any)?.close?.();
    }
  });

  it('rejects mismatched entry owner metadata in HistoryPersistenceService (defense-in-depth)', async () => {
    const callerSessionId = generateUuidV7();
    const otherSessionId = generateUuidV7();
    const entryId = generateUuidV7();
    const mismatchedEntry = {
      ...buildInvestigationHistoryEntry(makeReportFixture(entryId, 'Private other-tenant claim')),
      ownerSessionId: otherSessionId,
    };
    const fakeStore = {
      backend: 'sqlite' as const,
      isConfigured: () => true,
      healthCheck: async () => true,
      listEntries: async () => [mismatchedEntry],
    } as any;
    const fakeLifecycle = {
      validateRequestSession: async () => ({
        valid: true,
        status: 'active',
        session: { id: callerSessionId },
        identity: {
          identityId: callerSessionId,
          kind: 'anonymous_session',
          verified: true,
          verificationLevel: 'session_token_verified',
          status: 'active',
          activeSessionId: callerSessionId,
          anonymousSessionId: callerSessionId,
          registeredUserId: null,
          capabilities: {
            canPersistHistory: true,
            canRotateSession: true,
            multiDeviceAccountBacked: false,
          },
        },
      }),
    } as any;

    const svc = createHistoryPersistenceService(fakeStore, {
      getEnv: () => makeEnv(),
      sessionLifecycle: fakeLifecycle,
    });
    const res = await svc.getInvestigationEntryForRequest({} as any, {} as any, entryId);
    assert.equal(res.status, 'forbidden');
    assert.equal(res.entry, null);
  });

  it('rejects unauthorized requests (403) when ownership verification fails', async () => {
    const app = makeMockOrchestratorApp({
      historyService: {
        backend: 'sqlite',
        isConfigured: () => true,
        healthCheck: async () => true,
        getInvestigationEntryForRequest: async () => ({
          status: 'forbidden',
          entry: null,
          backend: 'sqlite',
          ownerSessionId: generateUuidV7(),
          identity: {} as any,
        }),
      },
    });
    const srv = await startServer(app);

    try {
      const res = await fetch(`${srv.baseUrl}/api/v1/evidence/verify/${generateUuidV7()}`);
      assert.equal(res.status, 403);
      const body = (await res.json()) as any;
      assert.equal(body.ok, false);
      assert.equal(body.code, 'EVIDENCE_ACCESS_DENIED');
      assert.ok(body.correlationId);
    } finally {
      await srv.close();
    }
  });

  it('rejects invalid evidence IDs with 400 without echoing raw invalid values', async () => {
    const app = makeMockOrchestratorApp({});
    const srv = await startServer(app);

    try {
      assert.equal(isValidEvidenceId('00000000-0000-0000-0000-000000000000'), false);
      assert.equal(isValidEvidenceId('ffffffff-ffff-ffff-ffff-ffffffffffff'), false);
      assert.equal(isValidEvidenceId('a'.repeat(129)), false);
      assert.equal(isValidEvidenceId('bad$id!value'), false);
      assert.equal(EvidenceIdParamSchema.safeParse({ id: 'bad;DROP TABLE' }).success, false);

      for (const badId of [
        '00000000-0000-0000-0000-000000000000',
        'ffffffff-ffff-ffff-ffff-ffffffffffff',
        'bad$secret!token',
        'a'.repeat(130),
      ]) {
        const res = await fetch(`${srv.baseUrl}/api/v1/evidence/verify/${encodeURIComponent(badId)}`);
        assert.equal(res.status, 400, `Expected 400 for invalid id=${badId}`);
        const rawText = await res.text();
        assert.ok(!rawText.includes(badId), 'Invalid evidence ID must not be echoed in error response');
        const body = JSON.parse(rawText);
        assert.equal(body.ok, false);
        assert.ok(body.correlationId);
      }
    } finally {
      await srv.close();
    }
  });

  it('returns 503 when history dependency is missing or unconfigured', async () => {
    const appMissing = makeMockOrchestratorApp({ historyService: null });
    const srvMissing = await startServer(appMissing);
    try {
      const res = await fetch(`${srvMissing.baseUrl}/api/v1/evidence/verify/${generateUuidV7()}`);
      assert.equal(res.status, 503);
      const body = (await res.json()) as any;
      assert.equal(body.ok, false);
      assert.equal(body.code, 'EVIDENCE_STORE_UNAVAILABLE');
    } finally {
      await srvMissing.close();
    }

    const appUnconfigured = makeMockOrchestratorApp({
      historyService: {
        backend: 'postgres',
        isConfigured: () => false,
        healthCheck: async () => false,
        getInvestigationEntryForRequest: async () => {
          throw new Error('should not leak');
        },
      },
    });
    // Use real HistoryPersistenceService-like DatabaseNotConfigured path via unconfigured store check
    const srvUnconf = await startServer(appUnconfigured);
    try {
      const res = await fetch(`${srvUnconf.baseUrl}/api/v1/evidence/health`);
      assert.equal(res.status, 503);
      const body = (await res.json()) as any;
      assert.equal(body.ok, false);
      assert.equal(body.data.status, 'degraded');
      assert.equal(body.data.dependencies.evidenceStore.status, 'unconfigured');
    } finally {
      await srvUnconf.close();
    }
  });

  it('sanitizes unexpected retrieval errors without leaking DSNs, credentials, API keys, or stack traces', async () => {
    const fakeApiKey = ['sk', 'live', 'supersecretkey8899'].join('-');
    const fakeDsn = 'postgresql://veriq_admin:hunter2@ep-private.internal.neon.tech:5432/veriq';
    const app = makeMockOrchestratorApp({
      historyService: {
        backend: 'postgres',
        isConfigured: () => true,
        healthCheck: async () => true,
        getInvestigationEntryForRequest: async () => {
          const err = new Error(`Connection failed: ${fakeDsn} apiKey=${fakeApiKey}`);
          err.stack = `Error: boom ${fakeDsn}\n    at secretInternalFile.ts:42:9`;
          throw err;
        },
      },
    });
    const srv = await startServer(app);

    try {
      const res = await fetch(`${srv.baseUrl}/api/v1/evidence/verify/${generateUuidV7()}`);
      assert.equal(res.status, 500);
      const rawText = await res.text();
      const body = JSON.parse(rawText);
      assert.equal(body.ok, false);
      assert.equal(body.code, 'EVIDENCE_RETRIEVAL_FAILED');
      assert.ok(body.correlationId);
      for (const secret of [fakeApiKey, fakeDsn, 'hunter2', 'ep-private', 'secretInternalFile.ts', 'stack']) {
        assert.ok(!rawText.includes(secret), `Sensitive value leaked: ${secret}`);
      }
    } finally {
      await srv.close();
    }
  });

  it('reports healthy GET /api/v1/evidence/health without exposing secrets or infrastructure details', async () => {
    const veriq = await createVeriqApp({
      skipFrontendMiddleware: true,
      getEnv: () =>
        makeEnv({
          DATABASE_URL: 'postgresql://user:pass@ep-hidden.neon.tech:5432/veriq',
          GEMINI_API_KEY: ['AIza', 'FakeSecretKeyForHealthCheckTest'].join(''),
        }),
    });
    const srv = await startServer(veriq.app);

    try {
      const res = await fetch(`${srv.baseUrl}/api/v1/evidence/health`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('x-veriq-api-version'), EVIDENCE_API_SCHEMA_VERSION);
      assert.ok(res.headers.get('x-veriq-correlation-id'));

      const rawText = await res.text();
      const body = JSON.parse(rawText);
      assert.equal(body.ok, true);
      assert.equal(body.data.status, 'ok');
      assert.equal(body.data.apiVersion, EVIDENCE_API_SCHEMA_VERSION);
      assert.equal(body.data.engineVersion, EVIDENCE_VERIFICATION_ENGINE_VERSION);
      assert.equal(body.data.dependencies.evidenceEngine.status, 'ok');
      assert.equal(body.data.dependencies.evidenceStore.status, 'ok');
      assert.equal(body.data.dependencies.sessionLifecycle.status, 'ok');
      assert.equal(body.data.dependencies.auditService.status, 'ok');
      assert.equal(body.data.dependencies.eventService.status, 'ok');
      assert.equal(body.meta.isStatisticallyCalibratedProbability, false);

      for (const forbidden of ['postgresql://', 'ep-hidden.neon.tech', 'pass', 'AIza', 'DATABASE_URL', 'GEMINI_API_KEY', 'sqlite']) {
        assert.ok(!rawText.includes(forbidden), `Health payload leaked sensitive detail: ${forbidden}`);
      }
    } finally {
      await srv.close();
      await veriq.historyStore.close();
      await (veriq.store as any)?.close?.();
    }
  });

  it('reports degraded 503 on GET /api/v1/evidence/health when any critical dependency fails', async () => {
    const fakeDsn = 'postgresql://user:secretpass@private-host.internal:5432/veriq';

    // Store health check returns false
    const srvStoreDown = await startServer(
      makeMockOrchestratorApp({
        historyService: {
          backend: 'postgres',
          isConfigured: () => true,
          healthCheck: async () => false,
        },
      })
    );
    try {
      const res = await fetch(`${srvStoreDown.baseUrl}/api/v1/evidence/health`);
      assert.equal(res.status, 503);
      const body = (await res.json()) as any;
      assert.equal(body.ok, false);
      assert.equal(body.data.status, 'degraded');
      assert.equal(body.data.dependencies.evidenceStore.status, 'degraded');
      assert.equal(body.meta.apiVersion, EVIDENCE_API_SCHEMA_VERSION);
    } finally {
      await srvStoreDown.close();
    }

    // Store health check throws with secret DSN — must stay sanitized and degraded
    const srvStoreThrow = await startServer(
      makeMockOrchestratorApp({
        historyService: {
          backend: 'postgres',
          isConfigured: () => true,
          healthCheck: async () => {
            throw new Error(`Fatal ${fakeDsn}`);
          },
        },
      })
    );
    try {
      const res = await fetch(`${srvStoreThrow.baseUrl}/api/v1/evidence/health`);
      assert.equal(res.status, 503);
      const text = await res.text();
      assert.ok(!text.includes('secretpass'));
      assert.ok(!text.includes('private-host.internal'));
      const body = JSON.parse(text);
      assert.equal(body.ok, false);
      assert.equal(body.data.status, 'degraded');
    } finally {
      await srvStoreThrow.close();
    }

    // Critical evidenceEngine missing
    const srvEngineMissing = await startServer(
      makeMockOrchestratorApp({ evidenceEngine: null })
    );
    try {
      const res = await fetch(`${srvEngineMissing.baseUrl}/api/v1/evidence/health`);
      assert.equal(res.status, 503);
      const body = (await res.json()) as any;
      assert.equal(body.ok, false);
      assert.equal(body.data.status, 'degraded');
      assert.equal(body.data.dependencies.evidenceEngine.status, 'unavailable');
    } finally {
      await srvEngineMissing.close();
    }
  });

  it('keeps non-critical auditService outage visible without falsely degrading core engine health', async () => {
    const srv = await startServer(makeMockOrchestratorApp({ auditService: null }));
    try {
      const res = await fetch(`${srv.baseUrl}/api/v1/evidence/health`);
      assert.equal(res.status, 200);
      const body = (await res.json()) as any;
      assert.equal(body.ok, true);
      assert.equal(body.data.status, 'ok');
      assert.equal(body.data.dependencies.auditService.status, 'unavailable');
      assert.equal(body.data.dependencies.auditService.required, false);
    } finally {
      await srv.close();
    }
  });

  it('preserves Phase 2 Batch 1 strict request contract validation behavior', () => {
    const ok = parseEvidenceVerificationRequest({
      claim: 'বাংলাদেশে নবায়নযোগ্য জ্বালানি বাড়ছে।',
      executionMode: 'sync',
    });
    assert.equal(ok.success, true);

    const bad = parseEvidenceVerificationRequest({
      claim: 'Valid claim',
      callbackUrl: 'https://evil.example/hook',
    });
    assert.equal(bad.success, false);
    if (!bad.success) {
      assert.ok(!JSON.stringify(bad.error).includes('callbackUrl'));
    }
  });
});
