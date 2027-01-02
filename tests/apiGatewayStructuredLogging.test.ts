import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import express, { type Request, type Response } from 'express';
import { createVeriqApp } from '../server.js';
import {
  apiTrafficLoggingMiddleware,
  generateApiKey,
  normalizeApiRoute,
  resolveRequestAuthState,
  resolveRequestId,
  setTrafficLogSink,
  getTrafficLogSink,
  resetTrafficLogSink,
  logApiAuthSuccess,
  logApiAuthFailed,
  logApiRequestError,
  type ApiTrafficLogEntry,
  type ApiRequestReceivedLog,
  type ApiResponseSentLog,
  type ApiAuthSuccessLog,
  type ApiAuthFailedLog,
  type ApiRequestErrorLog,
} from '../server/services/api/index.js';
import { generateUuidV7 } from '../server/services/idGenerator.js';

const TEST_PEPPER = 'v1-offline-traffic-logging-test-pepper-1234567890!';
const TEST_JWT_SECRET = 'offline-traffic-logging-jwt-secret-min-32-chars!';

function buildEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    VERIQ_API_KEY_PEPPER: TEST_PEPPER,
    VERIQ_API_KEY_PEPPER_VERSION: '1',
    JWT_SECRET: TEST_JWT_SECRET,
    ADMIN_USERNAME: 'veriq-admin',
    ADMIN_PASSWORD_HASH: `scrypt$${'aa'.repeat(16)}$${'bb'.repeat(32)}`,
    ALLOW_INSECURE_DEV_COOKIES: 'true',
    ...overrides,
  };
}

async function startServer(app: express.Express): Promise<{
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

// ---------------------------------------------------------------------------
// 1. ROUTE NORMALIZATION TESTS
// ---------------------------------------------------------------------------
test('normalizeApiRoute correctly sanitizes and normalizes route paths', () => {
  // Query parameters and fragments
  assert.equal(normalizeApiRoute('/api/v1/search?query=hello&lang=en'), '/api/v1/search');
  assert.equal(normalizeApiRoute('/api/v1/jobs#section1'), '/api/v1/jobs');
  assert.equal(normalizeApiRoute('/api/v1/verify?token=secret123#frag'), '/api/v1/verify');

  // Consecutive slashes and trailing slashes
  assert.equal(normalizeApiRoute('//api///v1////developer/'), '/api/v1/developer');
  assert.equal(normalizeApiRoute('/'), '/');
  assert.equal(normalizeApiRoute(''), '/');
  assert.equal(normalizeApiRoute(null), '/');

  // UUID masking (v4 / v7 / generic)
  const uuid = '018f3a21-9989-7389-94b2-a4e1d52df014';
  assert.equal(normalizeApiRoute(`/api/v1/evidence/${uuid}`), '/api/v1/evidence/:id');
  assert.equal(normalizeApiRoute(`/api/v1/evidence/${uuid}/citations`), '/api/v1/evidence/:id/citations');

  // 64-character SHA-256 hex digest masking
  const sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  assert.equal(normalizeApiRoute(`/api/v1/cache/${sha256}`), '/api/v1/cache/:digest');

  // Long token masking
  const longToken = 'abcdefghijklmnopqrstuvwxyz0123456789_ABCD';
  assert.equal(normalizeApiRoute(`/api/tokens/${longToken}`), '/api/tokens/:token');
});

// ---------------------------------------------------------------------------
// 2. AUTH STATE DETECTION TESTS
// ---------------------------------------------------------------------------
test('resolveRequestAuthState detects authState and environment safely', () => {
  // X-API-Key test
  const reqTestKey = {
    headers: { 'x-api-key': 'veriq_test_c7d8e9f0.0123456789abcdef0123456789abcdef' },
  } as unknown as Request;
  assert.deepEqual(resolveRequestAuthState(reqTestKey), {
    authState: 'api_key',
    environment: 'test',
  });

  // X-API-Key live
  const reqLiveKey = {
    headers: { 'x-api-key': 'veriq_live_a1b2c3d4.0123456789abcdef0123456789abcdef' },
  } as unknown as Request;
  assert.deepEqual(resolveRequestAuthState(reqLiveKey), {
    authState: 'api_key',
    environment: 'live',
  });

  // Authorization: Bearer veriq_test_...
  const reqBearerApiKey = {
    headers: { authorization: 'Bearer veriq_test_c7d8e9f0.0123456789abcdef0123456789abcdef' },
  } as unknown as Request;
  assert.deepEqual(resolveRequestAuthState(reqBearerApiKey), {
    authState: 'api_key',
    environment: 'test',
  });

  // Authorization: Bearer generic_jwt
  const reqBearerJwt = {
    headers: { authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.xyz' },
  } as unknown as Request;
  assert.deepEqual(resolveRequestAuthState(reqBearerJwt), {
    authState: 'bearer',
    environment: 'none',
  });

  // Session cookie
  const reqSession = {
    headers: { cookie: 'veriq_session=018f3a21-9989-7389-94b2-a4e1d52df014' },
  } as unknown as Request;
  assert.deepEqual(resolveRequestAuthState(reqSession), {
    authState: 'session',
    environment: 'none',
  });

  // No auth headers
  const reqNone = { headers: {} } as unknown as Request;
  assert.deepEqual(resolveRequestAuthState(reqNone), {
    authState: 'none',
    environment: 'none',
  });

  // Conflicting X-API-Key and Bearer veriq_
  const reqConflict = {
    headers: {
      'x-api-key': 'veriq_test_c7d8e9f0.secret',
      authorization: 'Bearer veriq_live_a1b2c3d4.secret',
    },
  } as unknown as Request;
  assert.deepEqual(resolveRequestAuthState(reqConflict), {
    authState: 'invalid',
    environment: 'none',
  });

  // Malformed X-API-Key header (empty or not starting with veriq_)
  const reqMalformed = {
    headers: { 'x-api-key': 'not-a-veriq-key' },
  } as unknown as Request;
  assert.deepEqual(resolveRequestAuthState(reqMalformed), {
    authState: 'invalid',
    environment: 'none',
  });
});

// ---------------------------------------------------------------------------
// 3. REQUEST & CORRELATION ID HANDLING TESTS
// ---------------------------------------------------------------------------
test('resolveRequestId prioritizes headers, sanitizes, and rejects tokens', () => {
  // Respects X-Request-Id
  const validId = 'req-trace-12345678';
  const req1 = { headers: { 'x-request-id': validId } } as unknown as Request;
  const res1 = { locals: {}, headersSent: false, setHeader: () => {} } as unknown as Response;
  assert.equal(resolveRequestId(req1, res1), validId);

  // Rejects session-token-like ID and falls back to fresh UUID
  const secretLike = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'; // 64 hex
  const req2 = { headers: { 'x-request-id': secretLike } } as unknown as Request;
  const res2 = { locals: {}, headersSent: false, setHeader: () => {} } as unknown as Response;
  const generated = resolveRequestId(req2, res2);
  assert.notEqual(generated, secretLike);
  assert.match(generated, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);

  // Sets both headers on response
  const headerMap: Record<string, string> = {};
  const res3 = {
    locals: {},
    headersSent: false,
    setHeader: (name: string, val: string) => {
      headerMap[name.toLowerCase()] = val;
    },
  } as unknown as Response;
  const req3 = { headers: { 'x-request-id': 'my-custom-corr-id-01' } } as unknown as Request;
  const resolved = resolveRequestId(req3, res3);
  assert.equal(resolved, 'my-custom-corr-id-01');
  assert.equal(headerMap['x-request-id'], 'my-custom-corr-id-01');
  assert.equal(headerMap['x-veriq-correlation-id'], 'my-custom-corr-id-01');
});

// ---------------------------------------------------------------------------
// 4. STANDALONE MIDDLEWARE & MONOTONIC TIMING TESTS
// ---------------------------------------------------------------------------
test('apiTrafficLoggingMiddleware logs received and sent with accurate monotonic timing', async () => {
  const capturedLogs: ApiTrafficLogEntry[] = [];
  setTrafficLogSink((entry) => capturedLogs.push(entry));

  try {
    const app = express();
    app.use(apiTrafficLoggingMiddleware());
    app.get('/test-route', async (_req, res) => {
      await new Promise((resolve) => setTimeout(resolve, 15));
      res.setHeader('Content-Length', '13');
      res.status(200).send('Hello, world!');
    });

    const srv = await startServer(app);
    try {
      const resp = await fetch(`${srv.baseUrl}/test-route`, {
        headers: { 'User-Agent': 'VeriqTestRunner/1.0' },
      });
      assert.equal(resp.status, 200);

      // Verify response headers
      assert.ok(resp.headers.get('x-request-id'));
      assert.ok(resp.headers.get('x-veriq-correlation-id'));
      assert.equal(resp.headers.get('x-request-id'), resp.headers.get('x-veriq-correlation-id'));

      // Verify captured events
      const received = capturedLogs.find((l) => l.event === 'api.request.received') as ApiRequestReceivedLog;
      const sent = capturedLogs.find((l) => l.event === 'api.response.sent') as ApiResponseSentLog;

      assert.ok(received, 'api.request.received must be emitted');
      assert.equal(received.method, 'GET');
      assert.equal(received.httpMethod, 'GET');
      assert.equal(received.route, '/test-route');
      assert.equal(received.path, '/test-route');
      assert.equal(received.authState, 'none');
      assert.equal(received.environment, 'none');
      assert.equal(received.userAgent, 'VeriqTestRunner/1.0');

      assert.ok(sent, 'api.response.sent must be emitted');
      assert.equal(sent.statusCode, 200);
      assert.equal(sent.status, 'success');
      assert.equal(sent.contentLength, 13);
      assert.ok(sent.durationMs >= 10, `durationMs should reflect elapsed time (got ${sent.durationMs})`);
      assert.equal(sent.requestId, received.requestId, 'requestId must match across events');
    } finally {
      await srv.close();
    }
  } finally {
    resetTrafficLogSink();
  }
});

// ---------------------------------------------------------------------------
// 5. DUPLICATE LOG PREVENTION (FINISH + CLOSE)
// ---------------------------------------------------------------------------
test('apiTrafficLoggingMiddleware emits api.response.sent exactly once even if finish and close both fire', async () => {
  const capturedLogs: ApiTrafficLogEntry[] = [];
  setTrafficLogSink((entry) => capturedLogs.push(entry));

  try {
    const app = express();
    app.use(apiTrafficLoggingMiddleware());
    app.get('/dup-check', (_req, res) => {
      res.status(204).end();
      // Simulate socket close after finish
      res.emit('close');
    });

    const srv = await startServer(app);
    try {
      const resp = await fetch(`${srv.baseUrl}/dup-check`);
      assert.equal(resp.status, 204);

      const sentLogs = capturedLogs.filter((l) => l.event === 'api.response.sent');
      assert.equal(sentLogs.length, 1, 'api.response.sent must only be emitted once');
    } finally {
      await srv.close();
    }
  } finally {
    resetTrafficLogSink();
  }
});

// ---------------------------------------------------------------------------
// 6. FAILURE ISOLATION (THROWING SINK MUST NEVER BREAK REQUEST)
// ---------------------------------------------------------------------------
test('Failure isolation: a throwing log sink never interrupts HTTP request completion', async () => {
  setTrafficLogSink(() => {
    throw new Error('Explosion in telemetry pipeline!');
  });

  try {
    const app = express();
    app.use(apiTrafficLoggingMiddleware());
    app.get('/safe-route', (_req, res) => {
      res.status(200).json({ ok: true });
    });

    const srv = await startServer(app);
    try {
      const resp = await fetch(`${srv.baseUrl}/safe-route`);
      assert.equal(resp.status, 200);
      const json = await resp.json() as { ok: boolean };
      assert.equal(json.ok, true);
    } finally {
      await srv.close();
    }
  } finally {
    resetTrafficLogSink();
  }
});

// ---------------------------------------------------------------------------
// 7. STRUCTURED AUTH SUCCESS AND FAILED EVENT SCHEMAS
// ---------------------------------------------------------------------------
test('logApiAuthSuccess and logApiAuthFailed emit valid schema with zero secret leakage', () => {
  const events: ApiTrafficLogEntry[] = [];
  setTrafficLogSink((entry) => events.push(entry));

  try {
    const reqId = 'req-trace-auth-01';
    logApiAuthSuccess({
      requestId: reqId,
      organizationId: 'org_018f3a21',
      environment: 'test',
      consumerId: 'cons_018f3a21',
      scopes: ['evidence:read', 'evidence:verify'],
    });

    assert.equal(events.length, 1);
    const successEvt = events[0] as ApiAuthSuccessLog;
    assert.equal(successEvt.event, 'api.auth.success');
    assert.equal(successEvt.level, 'info');
    assert.equal(successEvt.result, 'success');
    assert.equal(successEvt.requestId, reqId);
    assert.equal(successEvt.organizationId, 'org_018f3a21');
    assert.equal(successEvt.environment, 'test');
    assert.equal(successEvt.consumerId, 'cons_018f3a21');
    assert.deepEqual(successEvt.scopes, ['evidence:read', 'evidence:verify']);

    // Ensure serialized JSON contains no secrets
    const successJson = JSON.stringify(successEvt);
    assert.ok(!successJson.includes('secret'));
    assert.ok(!successJson.includes('pepper'));
    assert.ok(!successJson.includes('hmac'));

    // Test logApiAuthFailed
    logApiAuthFailed({
      requestId: reqId,
      reason: 'INVALID_API_KEY',
      organizationId: null,
    });

    assert.equal(events.length, 2);
    const failedEvt = events[1] as ApiAuthFailedLog;
    assert.equal(failedEvt.event, 'api.auth.failed');
    assert.equal(failedEvt.level, 'warn');
    assert.equal(failedEvt.result, 'failed');
    assert.equal(failedEvt.reason, 'INVALID_API_KEY');
    assert.equal(failedEvt.organizationId, null);

    // Test logApiRequestError
    logApiRequestError({
      requestId: reqId,
      route: '/api/v1/developer',
      errorCode: 'INVALID_API_KEY',
      statusCode: 401,
      message: 'Invalid API credential.',
      stage: 'auth',
    });

    assert.equal(events.length, 3);
    const errorEvt = events[2] as ApiRequestErrorLog;
    assert.equal(errorEvt.event, 'api.request.error');
    assert.equal(errorEvt.level, 'warn');
    assert.equal(errorEvt.stage, 'auth');
    assert.equal(errorEvt.statusCode, 401);
    assert.equal(errorEvt.errorCode, 'INVALID_API_KEY');
    assert.equal(errorEvt.message, 'Invalid API credential.');
  } finally {
    resetTrafficLogSink();
  }
});

// ---------------------------------------------------------------------------
// 8. FULL END-TO-END PIPELINE INTEGRATION WITH VERIQ APP
// ---------------------------------------------------------------------------
test('Full VERIQ Gateway Pipeline: Public, Authenticated, Invalid, and 404 routes emit structured logs', async () => {
  const capturedLogs: ApiTrafficLogEntry[] = [];
  setTrafficLogSink((entry) => capturedLogs.push(entry));

  const env = buildEnv();
  const { app, apiCredentialStore, close } = await createVeriqApp({
    getEnv: () => env,
    skipFrontendMiddleware: true,
  });

  const srv = await startServer(app);

  try {
    // -----------------------------------------------------------------------
    // A. Public health check: /api/health/live
    // -----------------------------------------------------------------------
    capturedLogs.length = 0;
    const healthResp = await fetch(`${srv.baseUrl}/api/health/live`, {
      headers: { 'X-Request-Id': 'req-health-probe-1' },
    });
    assert.equal(healthResp.status, 200);
    assert.equal(healthResp.headers.get('x-request-id'), 'req-health-probe-1');
    assert.equal(healthResp.headers.get('x-veriq-correlation-id'), 'req-health-probe-1');

    assert.equal(capturedLogs.length, 2);
    const healthRecv = capturedLogs[0] as ApiRequestReceivedLog;
    const healthSent = capturedLogs[1] as ApiResponseSentLog;
    assert.equal(healthRecv.event, 'api.request.received');
    assert.equal(healthRecv.route, '/api/health/live');
    assert.equal(healthRecv.authState, 'none');
    assert.equal(healthSent.event, 'api.response.sent');
    assert.equal(healthSent.statusCode, 200);
    assert.equal(healthSent.status, 'success');
    assert.equal(healthSent.requestId, 'req-health-probe-1');

    // -----------------------------------------------------------------------
    // B. Unknown endpoint: /api/v1/nonexistent
    // -----------------------------------------------------------------------
    capturedLogs.length = 0;
    const notFoundResp = await fetch(`${srv.baseUrl}/api/v1/nonexistent`, {
      headers: { 'X-Request-Id': 'req-notfound-probe-1' },
    });
    assert.equal(notFoundResp.status, 404);
    const notFoundJson = await notFoundResp.json() as { code: string };
    assert.equal(notFoundJson.code, 'API_NOT_FOUND');

    const nfRecv = capturedLogs.find((l) => l.event === 'api.request.received');
    const nfErr = capturedLogs.find((l) => l.event === 'api.request.error') as ApiRequestErrorLog;
    const nfSent = capturedLogs.find((l) => l.event === 'api.response.sent') as ApiResponseSentLog;

    assert.ok(nfRecv);
    assert.ok(nfErr, 'api.request.error should be emitted for 404');
    assert.equal(nfErr.errorCode, 'API_NOT_FOUND');
    assert.equal(nfErr.statusCode, 404);
    assert.equal(nfErr.stage, 'handler');
    assert.ok(nfSent);
    assert.equal(nfSent.statusCode, 404);
    assert.equal(nfSent.status, 'failure');

    // -----------------------------------------------------------------------
    // C. Valid Authenticated API Key: GET /api/v1/developer
    // -----------------------------------------------------------------------
    const uniqueSlug = `acme-test-org-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const org = await apiCredentialStore.createOrganization({
      slug: uniqueSlug,
      name: 'Acme Test Corp',
      planTier: 'enterprise',
      rateLimitRpm: 120,
      burstLimit: 30,
      concurrencyLimit: 10,
      dailyQuota: 5000,
      monthlyUnitQuota: 100000,
    });
    const consumer = await apiCredentialStore.createConsumer({
      organizationId: org.id,
      name: 'Test Consumer App',
      environment: 'test',
    });
    const issued = await apiCredentialStore.issueCredential({
      organizationId: org.id,
      consumerId: consumer.id,
      scopes: ['evidence:read', 'evidence:verify'],
      env,
    });
    const orgId = org.id;
    const consumerId = consumer.id;
    const keyMaterial = {
      plaintextKey: issued.apiKey,
      keyPrefix: issued.credential.keyPrefix,
      publicKeyId: issued.credential.publicKeyId,
    };

    capturedLogs.length = 0;
    const authResp = await fetch(`${srv.baseUrl}/api/v1/developer`, {
      headers: {
        'X-API-Key': keyMaterial.plaintextKey,
        'X-Request-Id': 'req-auth-valid-1',
      },
    });
    assert.equal(authResp.status, 200);
    const authJson = await authResp.json() as {
      ok: boolean;
      data: { authMode: string; principal: { consumerId: string } };
    };
    assert.equal(authJson.ok, true);
    assert.equal(authJson.data.authMode, 'api_key');
    assert.equal(authJson.data.principal.consumerId, consumerId);

    const authRecv = capturedLogs.find((l) => l.event === 'api.request.received') as ApiRequestReceivedLog;
    const authSucc = capturedLogs.find((l) => l.event === 'api.auth.success') as ApiAuthSuccessLog;
    const authSent = capturedLogs.find((l) => l.event === 'api.response.sent') as ApiResponseSentLog;

    assert.ok(authRecv);
    assert.equal(authRecv.authState, 'api_key');
    assert.equal(authRecv.environment, 'test');
    assert.equal(authRecv.route, '/api/v1/developer');

    assert.ok(authSucc, 'api.auth.success must be logged');
    assert.equal(authSucc.result, 'success');
    assert.equal('keyPrefix' in authSucc, false, 'keyPrefix must NOT be present in api.auth.success');
    assert.equal(authSucc.organizationId, orgId);
    assert.equal(authSucc.consumerId, consumerId);
    assert.equal(authSucc.environment, 'test');
    assert.deepEqual(authSucc.scopes, ['evidence:read', 'evidence:verify']);

    assert.ok(authSent);
    assert.equal(authSent.statusCode, 200);
    assert.equal(authSent.status, 'success');

    // CRITICAL: Verify NO plaintext key, keyPrefix, pepper, or secret hash appears anywhere in logged payloads
    for (const entry of capturedLogs) {
      const serialized = JSON.stringify(entry);
      assert.ok(!serialized.includes(keyMaterial.plaintextKey), 'Plaintext API key must NEVER appear in traffic logs');
      assert.ok(!serialized.includes(keyMaterial.keyPrefix), 'keyPrefix must NEVER appear in traffic logs');
      assert.ok(!serialized.includes(TEST_PEPPER), 'Server pepper must NEVER appear in traffic logs');
    }

    // -----------------------------------------------------------------------
    // D. Invalid API Key: GET /api/v1/developer
    // -----------------------------------------------------------------------
    capturedLogs.length = 0;
    const badKey = 'veriq_test_badkey00.0123456789abcdef0123456789abcdef';
    const badResp = await fetch(`${srv.baseUrl}/api/v1/developer`, {
      headers: {
        'X-API-Key': badKey,
        'X-Request-Id': 'req-auth-invalid-1',
      },
    });
    assert.equal(badResp.status, 401);

    const badRecv = capturedLogs.find((l) => l.event === 'api.request.received') as ApiRequestReceivedLog;
    const badFailed = capturedLogs.find((l) => l.event === 'api.auth.failed') as ApiAuthFailedLog;
    const badErr = capturedLogs.find((l) => l.event === 'api.request.error') as ApiRequestErrorLog;
    const badSent = capturedLogs.find((l) => l.event === 'api.response.sent') as ApiResponseSentLog;

    assert.ok(badRecv);
    assert.equal(badRecv.authState, 'api_key');
    assert.equal(badRecv.environment, 'test');

    assert.ok(badFailed, 'api.auth.failed must be logged on invalid key');
    assert.equal(badFailed.result, 'failed');
    assert.equal(badFailed.reason, 'INVALID_API_KEY');
    assert.equal(badFailed.organizationId, null, 'api.auth.failed must NOT expose tenant identifiers');

    assert.ok(badErr);
    assert.equal(badErr.errorCode, 'INVALID_API_KEY');
    assert.equal(badErr.statusCode, 401);
    assert.equal(badErr.stage, 'auth');

    assert.ok(badSent);
    assert.equal(badSent.statusCode, 401);
    assert.equal(badSent.status, 'failure');

    // -----------------------------------------------------------------------
    // E. Malformed API Key: GET /api/v1/developer
    // -----------------------------------------------------------------------
    capturedLogs.length = 0;
    const malformedResp = await fetch(`${srv.baseUrl}/api/v1/developer`, {
      headers: {
        'X-API-Key': 'not-a-valid-veriq-key',
        'X-Request-Id': 'req-auth-malformed-1',
      },
    });
    assert.equal(malformedResp.status, 401);

    const malRecv = capturedLogs.find((l) => l.event === 'api.request.received') as ApiRequestReceivedLog;
    const malFailed = capturedLogs.find((l) => l.event === 'api.auth.failed') as ApiAuthFailedLog;
    const malErr = capturedLogs.find((l) => l.event === 'api.request.error') as ApiRequestErrorLog;

    assert.ok(malRecv);
    assert.equal(malRecv.authState, 'invalid');
    assert.ok(malFailed);
    assert.equal(malFailed.reason, 'malformed_api_key');
    assert.ok(malErr);
    assert.equal(malErr.stage, 'auth');
  } finally {
    resetTrafficLogSink();
    await srv.close();
    await close();
  }
});

// ---------------------------------------------------------------------------
// 9. SECURITY REGRESSION TESTS
// ---------------------------------------------------------------------------
test('normalizeApiRoute masks short/dotted API keys, encoded CRLF, and caps length at 256', () => {
  assert.equal(normalizeApiRoute('/api/v1/keys/veriq_test_abcd'), '/api/v1/keys/:key');
  assert.equal(normalizeApiRoute('/api/v1/keys/veriq_live_a1b2.c3d4e5f6'), '/api/v1/keys/:key');
  assert.equal(normalizeApiRoute('/api/v1/test%0d%0aInjected%1b[31mHeader'), '/api/v1/testInjected[31mHeader');

  const overlong = '/api/v1/' + 'a/'.repeat(200);
  const normalized = normalizeApiRoute(overlong);
  assert.ok(normalized.length <= 256, `normalized route length must be <= 256 (got ${normalized.length})`);
});

test('log injection, API keys, digests, and session tokens are stripped/redacted across log helpers', () => {
  const captured: ApiTrafficLogEntry[] = [];
  setTrafficLogSink((entry) => captured.push(entry));

  try {
    const fakeKey = 'veriq_test_abcd1234.secretvalue9876543210';
    const fakeDigest = 'a'.repeat(64);
    const fakeToken = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_AbCdEfG';

    // Simulate hostile requestId, userAgent, and route
    const badReq = {
      method: 'POST\r\nX-Inject:1',
      originalUrl: `/api/v1/items/${fakeKey}\r\n\x00\x1b[31m`,
      headers: {
        'x-request-id': 'bad id\r\nforged-line',
        'user-agent': `Probe/1.0\r\n\x00\x1b[32m key=${fakeKey} digest=${fakeDigest} tok=${fakeToken}`,
        authorization: `Bearer ${fakeKey}`,
        'x-api-key': fakeKey,
        cookie: `veriq_session=${fakeToken}`,
      },
    } as unknown as Request;
    const fakeRes = {
      locals: {},
      headersSent: false,
      statusCode: 200,
      setHeader: () => {},
      getHeader: () => undefined,
      once: () => {},
    } as unknown as Response;

    const mw = apiTrafficLoggingMiddleware();
    mw(badReq, fakeRes, () => {});

    const recv = captured.find((e) => e.event === 'api.request.received') as ApiRequestReceivedLog;
    assert.ok(recv);
    assert.equal(recv.method, 'POSTX-INJECT1');
    assert.ok(!/[\r\n\x00\x1b]/.test(recv.route), 'route must not contain control/ANSI characters');
    assert.ok(!recv.route.includes(fakeKey), 'route must mask API key');
    assert.ok(recv.userAgent && !/[\r\n\x00\x1b]/.test(recv.userAgent), 'userAgent must not contain control/ANSI characters');
    assert.ok(recv.userAgent && !recv.userAgent.includes(fakeKey), 'userAgent must mask API key');
    assert.ok(recv.userAgent && !recv.userAgent.includes(fakeDigest), 'userAgent must mask 64-hex digest');
    assert.ok(recv.userAgent && !recv.userAgent.includes(fakeToken), 'userAgent must mask embedded token');
    assert.ok(!recv.requestId.includes('\r') && !recv.requestId.includes('\n'), 'malformed requestId must be replaced');
    assert.match(recv.requestId, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);

    const serializedRecv = JSON.stringify(recv);
    assert.ok(!serializedRecv.includes(fakeKey));
    assert.ok(!serializedRecv.includes(fakeDigest));
    assert.ok(!serializedRecv.includes(fakeToken));

    // logApiAuthFailed forces organizationId to null even when caller passes one
    logApiAuthFailed({
      requestId: 'req-fail-tenant-check',
      reason: 'INSUFFICIENT_API_SCOPE\r\nforged',
      organizationId: 'org_sensitive_tenant_123',
    });
    const failEvt = captured.find((e) => e.event === 'api.auth.failed') as ApiAuthFailedLog;
    assert.ok(failEvt);
    assert.equal(failEvt.organizationId, null);
    assert.ok(!/[\r\n]/.test(failEvt.reason));

    // logApiRequestError sanitizes messages and masks secrets
    logApiRequestError({
      requestId: 'bad\r\nid',
      route: `/api/v1/keys/${fakeKey}`,
      errorCode: 'ERR\r\nCODE',
      statusCode: 400,
      message: `Bad key ${fakeKey} digest ${fakeDigest}\r\n\x1b[31mstack`,
    });
    const errEvt = captured.find((e) => e.event === 'api.request.error') as ApiRequestErrorLog;
    assert.ok(errEvt);
    assert.ok(!JSON.stringify(errEvt).includes(fakeKey));
    assert.ok(!JSON.stringify(errEvt).includes(fakeDigest));
    assert.ok(!/[\r\n\x00\x1b]/.test(errEvt.message));
    assert.ok(!/[\r\n]/.test(errEvt.errorCode));
    assert.ok(!errEvt.requestId.includes('\r'));
  } finally {
    resetTrafficLogSink();
  }
});

test('logApiRequestError forces generic message on production 5xx errors', () => {
  const captured: ApiTrafficLogEntry[] = [];
  const prevNodeEnv = process.env.NODE_ENV;
  setTrafficLogSink((entry) => captured.push(entry));
  process.env.NODE_ENV = 'production';

  try {
    logApiRequestError({
      requestId: 'req-prod-500-check',
      route: '/api/v1/verify',
      errorCode: 'INTERNAL_SERVER_ERROR',
      statusCode: 500,
      message: 'SELECT password_hash FROM secret_table WHERE id = 1',
      stage: 'unhandled',
    });

    assert.equal(captured.length, 1);
    const errEvt = captured[0] as ApiRequestErrorLog;
    assert.equal(errEvt.level, 'error');
    assert.equal(errEvt.message, 'An unexpected error occurred.');
  } finally {
    process.env.NODE_ENV = prevNodeEnv;
    resetTrafficLogSink();
  }
});

test('apiTrafficLoggingMiddleware options.onLog is scoped and never mutates global sink', async () => {
  resetTrafficLogSink();
  assert.equal(getTrafficLogSink(), null);

  const localLogs: ApiTrafficLogEntry[] = [];
  const app = express();
  app.use(apiTrafficLoggingMiddleware({ onLog: (entry) => localLogs.push(entry) }));
  app.post('/echo', express.json(), (_req, res) => {
    res.status(200).json({ secretResponseField: 'TOP_SECRET_RESPONSE_BODY' });
  });

  const srv = await startServer(app);
  try {
    assert.equal(getTrafficLogSink(), null, 'scoped middleware must not overwrite global sink');
    const resp = await fetch(`${srv.baseUrl}/echo`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer super-secret-bearer-token-value',
        'X-API-Key': 'veriq_test_headkey1.secretpart1234567890',
        Cookie: 'veriq_session=super-secret-cookie-value',
        'X-Request-Id': 'malformed id with spaces and !@#$ chars',
      },
      body: JSON.stringify({ secretRequestField: 'TOP_SECRET_REQUEST_BODY' }),
    });
    assert.equal(resp.status, 200);
    assert.equal(getTrafficLogSink(), null, 'global sink must remain null after request');

    const recv = localLogs.find((e) => e.event === 'api.request.received') as ApiRequestReceivedLog;
    const sent = localLogs.find((e) => e.event === 'api.response.sent') as ApiResponseSentLog;
    assert.ok(recv && sent);
    assert.equal(recv.requestId, sent.requestId, 'regenerated requestId must stay consistent');
    assert.match(recv.requestId, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);

    const allSerialized = JSON.stringify(localLogs);
    assert.ok(!allSerialized.includes('TOP_SECRET_REQUEST_BODY'));
    assert.ok(!allSerialized.includes('TOP_SECRET_RESPONSE_BODY'));
    assert.ok(!allSerialized.includes('super-secret-bearer-token-value'));
    assert.ok(!allSerialized.includes('veriq_test_headkey1'));
    assert.ok(!allSerialized.includes('super-secret-cookie-value'));
  } finally {
    await srv.close();
    resetTrafficLogSink();
  }
});

