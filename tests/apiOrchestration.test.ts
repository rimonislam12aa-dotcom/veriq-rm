import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';
import { z } from 'zod';
import { createVeriqApp } from '../server.js';
import type {
  runIntelligentWebSearchWithMeta,
  SearchExecutionResult,
} from '../server/search.js';
import type { Language, WebSearchResponse } from '../src/types/veriq.js';
import { DomainResolutionError } from '../server/services/domainResolver.js';
import { CORRELATION_HEADER } from '../server/services/eventRegistry.js';
import { generateUuidV7, isUuidV7 } from '../server/services/idGenerator.js';
import { JobLifecycleError } from '../server/services/jobLifecycle.js';
import { DatabaseNotConfiguredError, JobConflictError } from '../server/phase2Db.js';
import { HISTORY_SESSION_COOKIE_NAME } from '../server/services/sessionLifecycle.js';
import {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  InternalServerError,
  NotFoundError,
  PayloadTooLargeError,
  RateLimitError,
  AuthenticationError,
  UnauthorizedError,
  UnsupportedMediaTypeError,
  ValidationError,
  classifyError,
} from '../server/services/api/apiError.js';
import {
  sendError,
  sendSuccess,
} from '../server/services/api/apiResponse.js';
import {
  API_DURATION_HEADER,
  API_ENVELOPE_HEADER,
  API_VERSION_HEADER,
  buildSafeCorrelationId,
  createRequestContext,
  resolveApiVersion,
} from '../server/services/api/requestContext.js';
import {
  checkJsonContentType,
  SearchRequestSchema,
  validateRequest,
} from '../server/services/api/apiValidation.js';
import { createOrchestratedApiRouter } from '../server/services/api/apiOrchestrator.js';
import { createEvidenceIntelligenceService } from '../server/services/evidence/evidenceIntelligenceService.js';
import { createUnifiedVerificationWorkflow } from '../server/services/unifiedWorkflow.js';

function makeEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    VERIQ_SQLITE_PATH: ':memory:',
    HISTORY_SESSION_TTL_HOURS: '24',
    HISTORY_SESSION_MAX_LIFETIME_DAYS: '30',
    GEMINI_API_KEY: 'test-gemini-placeholder-key',
    ADMIN_USERNAME: 'admin_test',
    ADMIN_PASSWORD_HASH: 'hash_test',
    JWT_SECRET: 'super-secret-jwt-key-for-test-32bytes-min!',
    ...overrides,
  };
}

describe('VERIQ RequestContext & Correlation Handling', () => {
  it('generates a fresh UUIDv7 correlation ID when header is missing', () => {
    const req = { headers: {} } as any;
    const res = { setHeader: () => {} } as any;

    const cid = buildSafeCorrelationId(req, res);
    assert.equal(isUuidV7(cid), true);
  });

  it('preserves an existing valid UUID correlation ID', () => {
    const validUuid = '018f3a5b-9d4e-7a01-8b2c-3d4e5f6a7b8c';
    let headerSent = '';
    const req = { headers: { [CORRELATION_HEADER]: validUuid } } as any;
    const res = {
      setHeader: (name: string, val: string) => {
        if (name.toLowerCase() === CORRELATION_HEADER) headerSent = val;
      },
    } as any;

    const cid = buildSafeCorrelationId(req, res);
    assert.equal(cid, validUuid);
    assert.equal(headerSent, validUuid);
  });

  it('rejects and replaces token-like strings, 64-hex digests, and control characters with UUIDv7', () => {
    const maliciousValues = [
      'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-ID',
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', // 64-hex SHA-256
      'bad\r\nid\x00',
    ];

    for (const badValue of maliciousValues) {
      let headerSent = '';
      const req = { headers: { [CORRELATION_HEADER]: badValue } } as any;
      const res = {
        setHeader: (name: string, val: string) => {
          if (name.toLowerCase() === CORRELATION_HEADER) headerSent = val;
        },
      } as any;

      const cid = buildSafeCorrelationId(req, res);
      assert.notEqual(cid, badValue);
      assert.equal(isUuidV7(cid), true);
      assert.equal(headerSent, cid);
    }
  });

  it('detects API version from URL path or header', () => {
    assert.equal(resolveApiVersion({ originalUrl: '/api/v1/search' } as any), 'v1');
    assert.equal(resolveApiVersion({ path: '/v1/jobs' } as any), 'v1');
    assert.equal(resolveApiVersion({ headers: { [API_VERSION_HEADER]: 'v1' } } as any), 'v1');
    assert.equal(resolveApiVersion({ headers: { [API_VERSION_HEADER]: '1' } } as any), 'v1');
    assert.equal(resolveApiVersion({ originalUrl: '/api/search' } as any), 'legacy');
  });

  it('ignores spoofed client identity claims and resolves identity only through validated session', async () => {
    const veriq = await createVeriqApp({
      skipFrontendMiddleware: true,
      getEnv: () => makeEnv(),
    });

    const sessionLifecycle = veriq.sessionLifecycle;
    const sessionRes = await sessionLifecycle.createNewSession(
      { headers: {}, socket: { remoteAddress: '127.0.0.1' } } as any,
      { setHeader: () => {}, append: () => {} } as any
    );
    assert.equal(sessionRes.ok, true);
    if (!sessionRes.ok) return;

    const reqWithSpoof = {
      headers: {
        'x-actor-kind': 'admin',
        'x-verified-identity': 'attacker_id',
        'x-veriq-user-id': 'admin_001',
        cookie: `${HISTORY_SESSION_COOKIE_NAME}=dummy_token`,
      },
      method: 'POST',
      path: '/api/v1/search',
      originalUrl: '/api/v1/search',
      socket: { remoteAddress: '127.0.0.1' },
    } as any;

    const ctx = await createRequestContext(reqWithSpoof, { setHeader: () => {}, append: () => {} } as any, {
      sessionLifecycle,
      resolveSession: true,
    });

    assert.equal(ctx.actorKind, 'anonymous_session');
    assert.equal(ctx.identity?.identityId, undefined);

    if (typeof (veriq.store as any)?.close === 'function') {
      await (veriq.store as any).close();
    }
  });
});

describe('VERIQ Typed ApiError Hierarchy & Sanitization', () => {
  it('instantiates specific ApiError subclasses with correct status codes', () => {
    assert.equal(new BadRequestError('Bad').statusCode, 400);
    assert.equal(new UnauthorizedError('Auth').statusCode, 401);
    assert.equal(new ForbiddenError('Forbidden').statusCode, 403);
    assert.equal(new NotFoundError('Not found').statusCode, 404);
    assert.equal(new ConflictError('Conflict').statusCode, 409);
    assert.equal(new PayloadTooLargeError('Too large').statusCode, 413);
    assert.equal(new UnsupportedMediaTypeError('Bad type').statusCode, 415);
    assert.equal(new RateLimitError('Too many', { retryAfterSec: 30 }).statusCode, 429);
    assert.equal(new RateLimitError('Too many', { retryAfterSec: 30 }).retryAfterSec, 30);
    assert.equal(new InternalServerError('Crash').statusCode, 500);
  });

  it('classifies ZodError into structured 400 VALIDATION_FAILED', () => {
    const TestSchema = z.object({
      query: z.string().min(3),
      count: z.number().int().positive(),
    });

    try {
      TestSchema.parse({ query: 'a', count: -5 });
      assert.fail('Should have failed schema parsing');
    } catch (err) {
      const apiErr = classifyError(err, 'en');
      assert.equal(apiErr.statusCode, 400);
      assert.equal(apiErr.code, 'VALIDATION_FAILED');
      assert.ok(Array.isArray(apiErr.details));
      assert.ok(apiErr.details!.length >= 2);
    }
  });

  it('classifies DomainResolutionError into proper status code', () => {
    const blockedErr = new DomainResolutionError('Domain is blocked');
    const classified = classifyError(blockedErr, 'en');
    assert.equal(classified.statusCode, 400);
    assert.equal(classified.code, 'INVALID_OR_UNSAFE_DOMAIN');
  });

  it('classifies DatabaseNotConfiguredError and JobConflictError', () => {
    const dbErr = new DatabaseNotConfiguredError('Missing PG connection string');
    assert.equal(classifyError(dbErr, 'en').statusCode, 503);

    const jobErr = new JobConflictError('JOB_CONFLICT', 'Job running');
    assert.equal(classifyError(jobErr, 'en').statusCode, 409);

    const jobLifeErr = new JobLifecycleError('INVALID_STATE_TRANSITION', 'Cannot complete a queued job');
    assert.equal(classifyError(jobLifeErr, 'en').statusCode, 400);
  });

  it('classifies Gemini errors (quota, timeout, argument)', () => {
    const quotaErr = new Error('Resource has been exhausted (e.g. check quota): 429 ResourceExhausted');
    assert.equal(classifyError(quotaErr, 'en').statusCode, 429);

    const timeoutErr = new Error('Request timed out while waiting for Gemini upstream');
    const classifiedTimeout = classifyError(timeoutErr, 'en');
    assert.ok(classifiedTimeout.statusCode === 503 || classifiedTimeout.statusCode === 504);
  });

  it('deeply redacts DSNs, passwords, API keys, and session tokens from error messages and details', () => {
    const sensitiveMessage =
      'Connection failed to postgres://veriq_user:secretPass123@neon.tech/veriq_db?sslmode=require using API key AIzaSyTestLeakedKey999 and token e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

    const err = new Error(sensitiveMessage);
    const classified = classifyError(err, 'en');

    const errorDump = JSON.stringify(classified);
    assert.equal(errorDump.includes('secretPass123'), false);
    assert.equal(errorDump.includes('AIzaSyTestLeakedKey999'), false);
    assert.equal(errorDump.includes('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'), false);
  });

  it('provides bilingual error messages for Bangla (bn) and English (en)', () => {
    const err = new BadRequestError('Invalid parameter');
    const bnErr = classifyError(err, 'bn');
    const enErr = classifyError(err, 'en');

    assert.ok(bnErr.safeMessage.length > 0);
    assert.ok(enErr.safeMessage.length > 0);
  });
});

describe('VERIQ API Response Standardization & Envelopes', () => {
  it('sends unwrapped legacy format when apiVersion is legacy and no envelope header', () => {
    let capturedBody: any = null;
    let capturedHeaders: Record<string, string> = {};

    const req = {
      headers: {},
      path: '/api/search',
      originalUrl: '/api/search',
    } as any;

    const res = {
      setHeader: (k: string, v: string) => {
        capturedHeaders[k.toLowerCase()] = v;
      },
      status: () => res,
      json: (data: any) => {
        capturedBody = data;
        return res;
      },
    } as any;

    sendSuccess(res, { results: ['one', 'two'] }, { req, apiVersion: 'legacy' });

    assert.deepEqual(capturedBody, { results: ['one', 'two'] });
    assert.ok(capturedHeaders[API_DURATION_HEADER]);
    assert.equal(capturedHeaders[API_VERSION_HEADER], 'legacy');
  });

  it('sends wrapped envelope format when apiVersion is v1', () => {
    let capturedBody: any = null;
    let capturedHeaders: Record<string, string> = {};

    const req = {
      headers: {},
      path: '/api/v1/search',
      originalUrl: '/api/v1/search',
    } as any;

    const res = {
      locals: { veriqApiVersion: 'v1' },
      setHeader: (k: string, v: string) => {
        capturedHeaders[k.toLowerCase()] = v;
      },
      status: () => res,
      json: (data: any) => {
        capturedBody = data;
        return res;
      },
    } as any;

    sendSuccess(res, { results: ['one', 'two'] }, { req, apiVersion: 'v1' });

    assert.equal(capturedBody.ok, true);
    assert.deepEqual(capturedBody.data, { results: ['one', 'two'] });
    assert.equal(typeof capturedBody.meta.correlationId, 'string');
    assert.equal(typeof capturedBody.meta.durationMs, 'number');
    assert.equal(capturedHeaders[API_VERSION_HEADER], '1.0');
  });

  it('sends wrapped envelope format when X-VERIQ-Envelope header is set', () => {
    let capturedBody: any = null;

    const req = {
      headers: { [API_ENVELOPE_HEADER]: 'true' },
      path: '/api/v1/search',
      originalUrl: '/api/v1/search',
    } as any;

    const res = {
      setHeader: () => {},
      status: () => res,
      json: (data: any) => {
        capturedBody = data;
        return res;
      },
    } as any;

    sendSuccess(res, { answer: 42 }, { req, apiVersion: 'v1' });
    assert.equal(capturedBody.ok, true);
    assert.equal(capturedBody.data.answer, 42);
  });

  it('sends standardized error with legacy code/message and sets Retry-After on 429', () => {
    let capturedStatus = 0;
    let capturedBody: any = null;
    let capturedHeaders: Record<string, string> = {};

    const req = {
      headers: {},
      path: '/api/search',
      originalUrl: '/api/search',
    } as any;

    const res = {
      setHeader: (k: string, v: string) => {
        capturedHeaders[k.toLowerCase()] = v;
      },
      status: (st: number) => {
        capturedStatus = st;
        return res;
      },
      json: (data: any) => {
        capturedBody = data;
        return res;
      },
    } as any;

    sendError(res, new RateLimitError('Too many queries', { retryAfterSec: 45 }), {
      req,
      apiVersion: 'legacy',
    });

    assert.equal(capturedStatus, 429);
    assert.equal(capturedHeaders['retry-after'], '45');
    assert.equal(capturedBody.code, 'RATE_LIMITED');
    assert.ok(capturedBody.message);
  });
});

describe('VERIQ Request Validation Middleware', () => {
  it('enforces JSON Content-Type on mutating requests with a body', () => {
    const reqXml = {
      method: 'POST',
      headers: { 'content-type': 'application/xml' },
      body: '<xml/>',
    } as any;
    let thrownErr: any = null;
    try {
      checkJsonContentType(reqXml);
    } catch (e) {
      thrownErr = e;
    }
    assert.ok(thrownErr instanceof UnsupportedMediaTypeError);

    const reqValidJson = {
      method: 'POST',
      headers: { 'content-type': 'application/json; charset=utf-8' },
      body: { query: 'test' },
    } as any;
    assert.doesNotThrow(() => checkJsonContentType(reqValidJson));
  });

  it('validates request bodies using Zod schemas', async () => {
    const middleware = validateRequest({ body: SearchRequestSchema });
    let errorPassed: any = null;

    const badReq = {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: { notAQuery: 123 },
    } as any;

    await new Promise<void>((resolve) => {
      middleware(badReq, {} as any, (err?: any) => {
        errorPassed = err;
        resolve();
      });
    });

    assert.ok(errorPassed instanceof ValidationError);
    assert.equal(errorPassed.statusCode, 400);

    let passedClean = false;
    const goodReq = {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: { query: 'Valid Search Query', language: 'en' },
    } as any;

    await new Promise<void>((resolve) => {
      middleware(goodReq, {} as any, (err?: any) => {
        if (!err) passedClean = true;
        resolve();
      });
    });

    assert.equal(passedClean, true);
    assert.equal(goodReq.body.query, 'Valid Search Query');
  });
});

describe('VERIQ Full HTTP Server Orchestration & Backward Compatibility', () => {
  async function startTestApp(overrides?: {
    runSearch?: typeof runIntelligentWebSearchWithMeta;
  }) {
    const defaultMockRunSearch: typeof runIntelligentWebSearchWithMeta = async (
      query: string,
      language?: Language
    ): Promise<SearchExecutionResult> => {
      const responseLanguage: Language = language ?? 'en';
      const data: WebSearchResponse = {
        id: generateUuidV7(),
        query,
        detectedLanguage: 'en',
        responseLanguage,
        createdAt: new Date().toISOString(),
        searchQueriesExecuted: [query],
        overview: `Deterministic offline API contract fixture for query: ${query}`,
        keyTakeaways: ['Deterministic fixture takeaway'],
        sources: [
          {
            id: 'src-1',
            originalTitle: 'Offline Contract Fixture Source',
            url: 'https://example.org/veriq-offline-fixture',
            domain: 'example.org',
            category: 'Other Web Source',
            publicationDate: '2026-01-01',
            snippet: 'Offline test fixture payload (not real-world evidence).',
            relevanceNote: 'Used solely to verify HTTP API contract & envelope.',
            reliabilityTier: 'priority_4_other',
            verificationStatus: 'unverified',
          },
        ],
      };

      return {
        data,
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 1200,
        modelUsed: 'offline-contract-mock',
        usedFallback: false,
      };
    };

    const veriq = await createVeriqApp({
      skipFrontendMiddleware: true,
      getEnv: () => makeEnv(),
      runSearch: overrides?.runSearch ?? defaultMockRunSearch,
    });
    const server = http.createServer(veriq.app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;
    return {
      baseUrl,
      async close() {
        await new Promise<void>((resolve) => server.close(() => resolve()));
        await veriq.jobService.stopWorker();
        if (typeof (veriq.historyStore as { close?: () => void })?.close === 'function') {
          (veriq.historyStore as { close: () => void }).close();
        }
        if (typeof (veriq.store as { close?: () => void | Promise<void> })?.close === 'function') {
          await (veriq.store as { close: () => void | Promise<void> }).close();
        }
      },
    };
  }

  it('legacy /api/search returns unwrapped search response with correlation ID header', async () => {
    const testApp = await startTestApp();
    try {
      const res = await fetch(`${testApp.baseUrl}/api/search`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ query: 'Verification query' }),
      });

      assert.equal(res.status, 200);
      assert.ok(res.headers.get('x-veriq-correlation-id'));
      assert.equal(isUuidV7(res.headers.get('x-veriq-correlation-id')!), true);

      const json = await res.json();
      assert.equal(json.query, 'Verification query');
      assert.equal(json.ok, undefined);
    } finally {
      await testApp.close();
    }
  });

  it('/api/v1/search returns enveloped response { ok: true, data, meta }', async () => {
    const testApp = await startTestApp();
    try {
      const res = await fetch(`${testApp.baseUrl}/api/v1/search`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ query: 'V1 Orchestration Test' }),
      });

      assert.equal(res.status, 200);
      assert.ok(res.headers.get('x-veriq-correlation-id'));
      assert.equal(res.headers.get('x-veriq-api-version'), '1.0');

      const json = await res.json();
      assert.equal(json.ok, true);
      assert.equal(json.data.query, 'V1 Orchestration Test');
      assert.ok(json.meta.correlationId);
      assert.equal(typeof json.meta.durationMs, 'number');
    } finally {
      await testApp.close();
    }
  });

  it('request with X-VERIQ-Envelope: true returns enveloped format on v1 endpoint', async () => {
    const testApp = await startTestApp();
    try {
      const res = await fetch(`${testApp.baseUrl}/api/v1/search`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-VERIQ-Envelope': 'true',
        },
        body: JSON.stringify({ query: 'Enveloped v1 query' }),
      });

      assert.equal(res.status, 200);
      const json = await res.json();
      assert.equal(json.ok, true);
      assert.equal(json.data.query, 'Enveloped v1 query');
    } finally {
      await testApp.close();
    }
  });

  it('rejects unsupported media type with 415 on mutating routes with invalid Content-Type', async () => {
    const testApp = await startTestApp();
    try {
      const res = await fetch(`${testApp.baseUrl}/api/v1/search`, {
        method: 'POST',
        headers: {
          'Content-Type': 'text/plain',
        },
        body: 'query=hello',
      });

      assert.equal(res.status, 415);
      const json = await res.json();
      assert.equal(json.ok, false);
      assert.equal(json.code, 'UNSUPPORTED_MEDIA_TYPE');
    } finally {
      await testApp.close();
    }
  });

  it('returns standardized 503 when upstream search provider throws an unavailable error', async () => {
    const failingRunSearch: typeof runIntelligentWebSearchWithMeta = async () => {
      throw new Error('503 UNAVAILABLE: upstream search provider overloaded');
    };
    const testApp = await startTestApp({ runSearch: failingRunSearch });
    try {
      const res = await fetch(`${testApp.baseUrl}/api/v1/search`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ query: 'Upstream failure query' }),
      });

      assert.equal(res.status, 503);
      const json = await res.json();
      assert.equal(json.ok, false);
      assert.equal(json.code, 'MODEL_UNAVAILABLE');
      assert.ok(json.correlationId);
    } finally {
      await testApp.close();
    }
  });

  it('returns standardized 404 for nonexistent /api/v1 routes', async () => {
    const testApp = await startTestApp();
    try {
      const res = await fetch(`${testApp.baseUrl}/api/v1/nonexistent-endpoint-route`);
      assert.equal(res.status, 404);
      const json = await res.json();
      assert.equal(json.code, 'API_NOT_FOUND');
    } finally {
      await testApp.close();
    }
  });

  it('logs sanitized diagnostics and always applies fallback X-VERIQ-History-* headers when persistence throws in orchestrator, evidence engine, and unified workflow', async () => {
    const secretDsn =
      'postgresql://veriq_api_history:LeakCheckPw!@ep-private-999.neon.tech/neondb?sslmode=verify-full';
    const throwingErr = Object.assign(new Error(`boom ${secretDsn}`), { code: '42501' });

    const veriq = await createVeriqApp({
      skipFrontendMiddleware: true,
      getEnv: () => makeEnv(),
      runSearch: async (query: string) => ({
        data: {
          id: generateUuidV7(),
          query,
          detectedLanguage: 'en',
          responseLanguage: 'en',
          createdAt: new Date().toISOString(),
          searchQueriesExecuted: [query],
          overview: 'Fallback header test overview',
          keyTakeaways: ['Takeaway'],
          sources: [],
        },
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 1200,
        modelUsed: 'mock-search',
        usedFallback: false,
      }),
      runInvestigate: async (query: string) => ({
        data: {
          id: generateUuidV7(),
          query,
          detectedLanguage: 'en',
          reportLanguage: 'en',
          createdAt: new Date().toISOString(),
          searchQueriesExecuted: [query],
          questionAnalysis: { mainClaim: query, context: 'test', subtopics: [] },
          assessment: 'Not Sufficiently Supported',
          assessmentRationale: 'test',
          sections: {
            directAnswer: 'test',
            supportingEvidence: [],
            contradictingEvidence: [],
            sourceAnalysis: [],
            evidenceAssessment: {
              strength: 'low',
              limitations: 'none',
              sourceIndependence: 'none',
              agreementAndDisagreement: 'none',
              unresolvedQuestions: [],
            },
            finalAssessment: 'test',
          },
          evidenceMap: { nodes: [], edges: [] },
          processTrace: [],
        },
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 1200,
        modelUsed: 'mock-inv',
        usedFallback: false,
      }),
    });

    veriq.historyService.persistSearchOutcome = async () => {
      throw throwingErr;
    };
    veriq.historyService.persistInvestigationOutcome = async () => {
      throw throwingErr;
    };

    const warnLogs: string[] = [];
    const origWarn = console.warn;
    console.warn = (...args: unknown[]) => {
      warnLogs.push(args.map((a) => String(a)).join(' '));
    };

    const server = http.createServer(veriq.app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

    try {
      // 1. /api/v1/search catch path preserves 200 contract and applies fallback history headers
      const searchRes = await fetch(`${baseUrl}/api/v1/search`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ query: 'Fallback search header test' }),
      });
      assert.equal(searchRes.status, 200);
      assert.equal(searchRes.headers.get('x-veriq-history-persisted'), 'false');
      assert.equal(searchRes.headers.get('x-veriq-history-status'), 'database_error');
      assert.equal(searchRes.headers.get('x-veriq-history-backend'), 'sqlite');
      const searchJson = (await searchRes.json()) as { ok: boolean };
      assert.equal(searchJson.ok, true);

      // 2. /api/v1/investigate catch path preserves 200 contract and applies fallback history headers
      const invRes = await fetch(`${baseUrl}/api/v1/investigate`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ query: 'Fallback investigate header test' }),
      });
      assert.equal(invRes.status, 200);
      assert.equal(invRes.headers.get('x-veriq-history-persisted'), 'false');
      assert.equal(invRes.headers.get('x-veriq-history-status'), 'database_error');
      assert.equal(invRes.headers.get('x-veriq-history-backend'), 'sqlite');

      // 3. EvidenceIntelligenceService.verifyClaim catch path applies fallback headers without crashing
      const evidenceHeaders: Record<string, string> = {};
      const evidenceService = createEvidenceIntelligenceService({
        collector: {
          collect: async () => ({
            candidates: [],
            queryExecuted: 'test claim',
            retrievedAt: new Date().toISOString(),
            providerStatuses: [],
          }),
        } as never,
        historyService: veriq.historyService,
      });
      await evidenceService.verifyClaim('Evidence persistence failure test claim', {
        req: { headers: { 'x-requested-with': 'VERIQ-Client' } } as never,
        res: {
          headersSent: false,
          setHeader(name: string, val: string) {
            evidenceHeaders[name.toLowerCase()] = val;
          },
        } as never,
      });
      assert.equal(evidenceHeaders['x-veriq-history-persisted'], 'false');
      assert.equal(evidenceHeaders['x-veriq-history-status'], 'database_error');
      assert.equal(evidenceHeaders['x-veriq-history-backend'], 'sqlite');

      // 4. UnifiedVerificationWorkflow catch path applies fallback headers and returns generic failure
      const workflowHeaders: Record<string, string> = {};
      const workflow = createUnifiedVerificationWorkflow({
        evidenceEngine: evidenceService,
        historyService: veriq.historyService,
        runSearchBundle: async () => ({
          sources: [],
          searchQueriesExecuted: ['workflow test'],
          institutionalStatus: [],
          qualitySummary: { duplicatesRemovedCount: 0 } as never,
        } as never),
      });
      const wfResult = await workflow.runUnifiedInvestigation({
        query: 'Unified workflow persistence failure test',
        req: { headers: { 'x-requested-with': 'VERIQ-Client' } } as never,
        res: {
          headersSent: false,
          setHeader(name: string, val: string) {
            workflowHeaders[name.toLowerCase()] = val;
          },
        } as never,
      });
      assert.equal(wfResult.historyPersistence?.persisted, false);
      assert.equal(wfResult.historyPersistence?.status, 'database_error');
      assert.equal(wfResult.historyPersistence?.errorCode, 'HISTORY_STORAGE_UNAVAILABLE');
      assert.equal(workflowHeaders['x-veriq-history-persisted'], 'false');
      assert.equal(workflowHeaders['x-veriq-history-status'], 'database_error');
      assert.equal(workflowHeaders['x-veriq-history-backend'], 'sqlite');

      const combinedLogs = warnLogs.join('\n');
      assert.ok(combinedLogs.includes('PG_42501_PERMISSION_DENIED'));
      assert.ok(combinedLogs.includes('api_orchestrator.search'));
      assert.ok(combinedLogs.includes('api_orchestrator.investigate'));
      assert.ok(combinedLogs.includes('evidence_intelligence.verify'));
      assert.ok(combinedLogs.includes('unified_workflow.investigate'));
      assert.equal(combinedLogs.includes('LeakCheckPw!'), false);
      assert.equal(combinedLogs.includes('ep-private-999.neon.tech'), false);
      assert.equal(combinedLogs.includes('postgresql://'), false);
    } finally {
      console.warn = origWarn;
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await veriq.jobService.stopWorker();
      if (typeof (veriq.historyStore as { close?: () => void })?.close === 'function') {
        (veriq.historyStore as { close: () => void }).close();
      }
      if (typeof (veriq.store as { close?: () => void | Promise<void> })?.close === 'function') {
        await (veriq.store as { close: () => void | Promise<void> }).close();
      }
    }
  });

  it('createOrchestratedApiRouter propagates injected getEnv instead of hardcoding process.env', async () => {
    let orchestratorEnvCalls = 0;
    let routerOptionEnvCalls = 0;
    const customEnv = makeEnv({ ALLOWED_ORIGINS: 'https://trusted-orchestrator.example' });

    const veriq = await createVeriqApp({
      skipFrontendMiddleware: true,
      getEnv: () => {
        orchestratorEnvCalls += 1;
        return customEnv;
      },
    });

    try {
      const express = (await import('express')).default;

      // 1. Default router inherits orchestrator.getEnvProvider()
      const baselineCalls = orchestratorEnvCalls;
      const app1 = express();
      app1.use(express.json());
      app1.use('/api/v1', createOrchestratedApiRouter(veriq.apiOrchestrator));
      const srv1 = http.createServer(app1);
      await new Promise<void>((resolve) => srv1.listen(0, '127.0.0.1', () => resolve()));
      try {
        await fetch(
          `http://127.0.0.1:${(srv1.address() as { port: number }).port}/api/v1/nonexistent`
        );
        assert.ok(
          orchestratorEnvCalls > baselineCalls,
          'Expected createOrchestratedApiRouter to call orchestrator getEnv provider'
        );
      } finally {
        await new Promise<void>((resolve) => srv1.close(() => resolve()));
      }

      // 2. Explicit options.getEnv overrides orchestrator getEnv inside router middleware
      const app2 = express();
      app2.use(express.json());
      app2.use(
        '/api/v1',
        createOrchestratedApiRouter(veriq.apiOrchestrator, {
          getEnv: () => {
            routerOptionEnvCalls += 1;
            return customEnv;
          },
        })
      );
      const srv2 = http.createServer(app2);
      await new Promise<void>((resolve) => srv2.listen(0, '127.0.0.1', () => resolve()));
      try {
        await fetch(
          `http://127.0.0.1:${(srv2.address() as { port: number }).port}/api/v1/nonexistent`
        );
        assert.ok(
          routerOptionEnvCalls > 0,
          'Expected createOrchestratedApiRouter to call options.getEnv when provided'
        );
      } finally {
        await new Promise<void>((resolve) => srv2.close(() => resolve()));
      }
    } finally {
      await veriq.jobService.stopWorker();
      if (typeof (veriq.historyStore as { close?: () => void })?.close === 'function') {
        (veriq.historyStore as { close: () => void }).close();
      }
      if (typeof (veriq.store as { close?: () => void | Promise<void> })?.close === 'function') {
        await (veriq.store as { close: () => void | Promise<void> }).close();
      }
    }
  });
});


