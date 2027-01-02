import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import express from 'express';
import { createVeriqApp } from '../server.js';
import {
  createUnifiedAuthService,
  resolveDeploymentApiEnvironment,
  setTrafficLogSink,
  resetTrafficLogSink,
  type ApiTrafficLogEntry,
} from '../server/services/api/index.js';
import {
  createErrorEmailAlertService,
  verifyInternalAlertToken,
} from '../server/services/errorEmailAlert.js';
import { generateUuidV7 } from '../server/services/idGenerator.js';
import type { InvestigationReport, WebSearchResponse } from '../src/types/veriq.js';

const TEST_PEPPER = 'unified-auth-offline-test-pepper-at-least-32-chars!!';
const TEST_JWT_SECRET = 'unified-auth-offline-jwt-secret-min-32-chars-long!';
const TEST_ALERT_TOKEN = 'internal-smtp-alert-test-token-value-9876543210';

function baseEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    VERIQ_API_KEY_PEPPER: TEST_PEPPER,
    VERIQ_API_KEY_PEPPER_VERSION: '1',
    JWT_SECRET: TEST_JWT_SECRET,
    ADMIN_USERNAME: 'veriq-admin',
    ADMIN_PASSWORD_HASH: `scrypt$${'aa'.repeat(16)}$${'bb'.repeat(32)}`,
    ALLOW_INSECURE_DEV_COOKIES: 'true',
    VERIQ_ALERT_TEST_TOKEN: TEST_ALERT_TOKEN,
    ...overrides,
  };
}

function makeCachedSearchResponse(query: string): WebSearchResponse {
  return {
    id: generateUuidV7(),
    query,
    responseLanguage: 'en',
    createdAt: new Date().toISOString(),
    summary: 'Cached search result summary.',
    sources: [
      {
        title: 'Cached Source',
        url: 'https://example.org/cached',
        snippet: 'Cached evidence snippet.',
        domain: 'example.org',
      },
    ],
    followUpQuestions: [],
  } as unknown as WebSearchResponse;
}

function makeCachedReport(query: string): InvestigationReport {
  return {
    id: generateUuidV7(),
    query,
    reportLanguage: 'en',
    createdAt: new Date().toISOString(),
    assessment: 'Supported',
    sections: {
      executiveSummary: 'Cached investigation summary.',
      claimBreakdown: [],
      sourceAnalysis: [
        {
          title: 'Cached Evidence Source',
          url: 'https://example.org/evidence',
          publisher: 'Example Institute',
          reliability: 'high',
          alignment: 'supporting',
          keyFinding: 'Matches claim.',
        },
      ],
      evidenceAssessment: {
        strength: 'high',
        agreementAndDisagreement: 'Sources agree.',
        limitations: 'Synthetic fixture.',
      },
      conclusion: 'Supported by cached fixture.',
    },
    processTrace: [],
  } as unknown as InvestigationReport;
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

test('resolveDeploymentApiEnvironment enforces valid live/test values and fails closed on invalid or conflicting config', () => {
  assert.equal(resolveDeploymentApiEnvironment({}), null);
  assert.equal(resolveDeploymentApiEnvironment({ VERIQ_API_ENVIRONMENT: 'test' }), 'test');
  assert.equal(resolveDeploymentApiEnvironment({ VERIQ_EXPECTED_ENV: 'live' }), 'live');
  assert.equal(
    resolveDeploymentApiEnvironment({ VERIQ_API_ENVIRONMENT: 'TEST', VERIQ_EXPECTED_ENV: 'test' }),
    'test'
  );
  assert.throws(
    () => resolveDeploymentApiEnvironment({ VERIQ_API_ENVIRONMENT: 'staging' }),
    /API_ENVIRONMENT_CONFIG_INVALID|Invalid VERIQ_API_ENVIRONMENT/i
  );
  assert.throws(
    () => resolveDeploymentApiEnvironment({ VERIQ_EXPECTED_ENV: 'prod' }),
    /API_ENVIRONMENT_CONFIG_INVALID|Invalid VERIQ_EXPECTED_ENV/i
  );
  assert.throws(
    () => resolveDeploymentApiEnvironment({ VERIQ_API_ENVIRONMENT: 'live', VERIQ_EXPECTED_ENV: 'test' }),
    /Conflicting API environment configuration/i
  );
});

test('verifyInternalAlertToken accepts valid internal token and strictly rejects external API keys', () => {
  const env = baseEnv();
  const fakeExtKey = 'veriq_test_abcdef12.0123456789abcdef0123456789abcdef0123';

  assert.deepEqual(
    verifyInternalAlertToken({ headers: { authorization: `Bearer ${TEST_ALERT_TOKEN}` } } as never, env),
    { ok: true }
  );
  assert.deepEqual(
    verifyInternalAlertToken({ headers: { 'x-veriq-alert-test-token': TEST_ALERT_TOKEN } } as never, env),
    { ok: true }
  );
  assert.deepEqual(
    verifyInternalAlertToken({ headers: { 'x-api-key': fakeExtKey } } as never, env),
    { ok: false, reason: 'external_key_rejected' }
  );
  assert.deepEqual(
    verifyInternalAlertToken({ headers: { authorization: `Bearer ${fakeExtKey}` } } as never, env),
    { ok: false, reason: 'external_key_rejected' }
  );
  assert.deepEqual(
    verifyInternalAlertToken({ headers: { authorization: `ApiKey ${fakeExtKey}` } } as never, env),
    { ok: false, reason: 'external_key_rejected' }
  );
  assert.deepEqual(
    verifyInternalAlertToken(
      {
        headers: {
          'x-api-key': fakeExtKey,
          'x-veriq-alert-test-token': TEST_ALERT_TOKEN,
        },
      } as never,
      env
    ),
    { ok: false, reason: 'external_key_rejected' }
  );
});

test('Unified auth: external key policies, internal token isolation, legacy route protection, cache-after-auth, env isolation, and cross-tenant isolation', async () => {
  const capturedLogs: ApiTrafficLogEntry[] = [];
  setTrafficLogSink((entry) => capturedLogs.push(entry));

  let searchCalls = 0;
  let investigateCalls = 0;
  const cachedSearch = makeCachedSearchResponse('cached security query');
  const cachedReport = makeCachedReport('cached investigation claim');

  const env = baseEnv();
  const sentAlerts: unknown[] = [];
  const alertService = createErrorEmailAlertService({
    getEnv: () => env,
    createTransport: () => ({
      sendMail: async (mail) => {
        sentAlerts.push(mail);
        return { messageId: 'test-msg-1' };
      },
    }),
  });

  const { app, apiCredentialStore, tenantEvidenceStore, close } = await createVeriqApp({
    getEnv: () => env,
    skipFrontendMiddleware: true,
    errorAlertService: alertService,
    runSearch: async () => {
      searchCalls += 1;
      return {
        data: cachedSearch,
        cacheHit: true,
        ageSeconds: 12,
        ttlRemainingSeconds: 300,
        modelUsed: 'cached-test-model',
        usedFallback: false,
      };
    },
    runInvestigate: async () => {
      investigateCalls += 1;
      return {
        data: cachedReport,
        cacheHit: true,
        ageSeconds: 8,
        ttlRemainingSeconds: 300,
        modelUsed: 'cached-test-model',
        usedFallback: false,
      };
    },
  });

  // Mount a strict external_api_only route for verifying missing-key fail-closed behavior
  const strictApp = express();
  const strictUnified = createUnifiedAuthService({
    apiAuthService: null,
    getEnv: () => env,
  });
  strictApp.get('/strict', strictUnified.middleware({ policy: 'external_api_only' }), (_req, res) => {
    res.json({ ok: true });
  });

  const srv = await startServer(app);
  const strictSrv = await startServer(strictApp);

  try {
    // Provision Org A (test + live consumers) and Org B (test consumer)
    const orgA = await apiCredentialStore.createOrganization({
      slug: `org-a-${Date.now()}`,
      name: 'Org A',
      planTier: 'enterprise',
      rateLimitRpm: 120,
      burstLimit: 30,
      concurrencyLimit: 10,
      dailyQuota: 5000,
      monthlyUnitQuota: 100000,
    });
    const orgB = await apiCredentialStore.createOrganization({
      slug: `org-b-${Date.now()}`,
      name: 'Org B',
      planTier: 'pilot',
      rateLimitRpm: 60,
      burstLimit: 15,
      concurrencyLimit: 5,
      dailyQuota: 1000,
      monthlyUnitQuota: 20000,
    });

    const consumerATest = await apiCredentialStore.createConsumer({
      organizationId: orgA.id,
      name: 'Org A Test',
      environment: 'test',
    });
    const consumerALive = await apiCredentialStore.createConsumer({
      organizationId: orgA.id,
      name: 'Org A Live',
      environment: 'live',
    });
    const consumerBTest = await apiCredentialStore.createConsumer({
      organizationId: orgB.id,
      name: 'Org B Test',
      environment: 'test',
    });

    const validTestKey = await apiCredentialStore.issueCredential({
      organizationId: orgA.id,
      consumerId: consumerATest.id,
      scopes: ['search:run', 'investigate:run', 'translate:run', 'assistant:run', 'evidence:read', 'jobs:read'],
      env,
    });
    const limitedScopeKey = await apiCredentialStore.issueCredential({
      organizationId: orgA.id,
      consumerId: consumerATest.id,
      scopes: ['domain:resolve'],
      env,
    });
    const revokedKey = await apiCredentialStore.issueCredential({
      organizationId: orgA.id,
      consumerId: consumerATest.id,
      scopes: ['search:run', 'evidence:read'],
      env,
    });
    await apiCredentialStore.revokeCredential({
      organizationId: orgA.id,
      credentialId: revokedKey.credential.id,
      reason: 'test revocation',
    });

    const expiredKey = await apiCredentialStore.issueCredential({
      organizationId: orgA.id,
      consumerId: consumerATest.id,
      scopes: ['search:run', 'evidence:read'],
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      env,
    });
    const sqliteCredStore = apiCredentialStore as {
      getDatabase?: () => { prepare: (sql: string) => { run: (...args: unknown[]) => unknown } };
    };
    assert.equal(typeof sqliteCredStore.getDatabase, 'function', 'Expected SQLite credential store in offline test');
    sqliteCredStore
      .getDatabase!()
      .prepare('UPDATE api_credentials SET expires_at = ? WHERE id = ?;')
      .run(new Date(Date.now() - 60_000).toISOString(), expiredKey.credential.id);
    const liveKey = await apiCredentialStore.issueCredential({
      organizationId: orgA.id,
      consumerId: consumerALive.id,
      scopes: ['search:run', 'evidence:read'],
      env,
    });
    const orgBKey = await apiCredentialStore.issueCredential({
      organizationId: orgB.id,
      consumerId: consumerBTest.id,
      scopes: ['evidence:read', 'jobs:read'],
      env,
    });

    // Save a tenant-scoped evidence record owned by Org A
    const evidenceId = generateUuidV7();
    const orgAReport = makeCachedReport('Org A private verification claim');
    await tenantEvidenceStore.upsertRecord({
      organizationId: orgA.id,
      entryId: evidenceId,
      consumerId: consumerATest.id,
      credentialId: validTestKey.credential.id,
      query: 'Org A private verification claim',
      language: 'en',
      assessment: 'Supported',
      sourceCount: 1,
      payloadJson: {
        id: evidenceId,
        createdAt: new Date().toISOString(),
        reportLanguage: 'en',
        detectedLanguage: 'en',
        verificationStatus: 'Supported',
        verificationRationale: 'Org A private verification rationale.',
        claim: {
          id: generateUuidV7(),
          originalText: 'Org A private verification claim',
          normalizedText: 'org a private verification claim',
          language: 'en',
        },
        supportingEvidence: [],
        contradictingEvidence: [],
        contextualEvidence: [],
        sourceAssessments: [],
        matches: [],
        independenceClusters: [],
        contradictions: [],
        confidence: {},
        provenance: {},
        citations: [],
        providerStatuses: [],
        methodology: {},
        limitations: [],
        legacyReport: orgAReport,
      },
    });

    // 1. Strict external_api_only fails closed when auth service unavailable
    const strictFail = await fetch(`${strictSrv.baseUrl}/strict`);
    assert.equal(strictFail.status, 503);

    // 2. Missing key on developer portal returns 401
    const missingDev = await fetch(`${srv.baseUrl}/api/v1/developer`);
    assert.equal(missingDev.status, 401);

    // 3. Internal alert token REJECTED across all external/legacy/session API routes (0 cache calls!)
    const protectedEndpoints: Array<[string, string, unknown?]> = [
      ['POST', '/api/search', { query: 'cached security query', uiLanguage: 'en' }],
      ['POST', '/api/investigate', { query: 'cached investigation claim', uiLanguage: 'en' }],
      ['POST', '/api/investigate/translate', { report: cachedReport, targetLanguage: 'bn' }],
      ['POST', '/api/assistant', { report: cachedReport, question: 'Summary?', language: 'en' }],
      ['POST', '/api/v1/search', { query: 'cached security query', uiLanguage: 'en' }],
      ['POST', '/api/v1/evidence/verify', { claim: 'test claim' }],
      ['GET', '/api/v1/developer'],
      ['GET', '/api/v1/jobs'],
      ['GET', '/api/jobs'],
    ];

    for (const [method, endpoint, body] of protectedEndpoints) {
      const viaBearer = await fetch(`${srv.baseUrl}${endpoint}`, {
        method,
        headers: {
          Authorization: `Bearer ${TEST_ALERT_TOKEN}`,
          ...(body ? { 'Content-Type': 'application/json' } : {}),
        },
        ...(body ? { body: JSON.stringify(body) } : {}),
      });
      assert.equal(viaBearer.status, 401, `${method} ${endpoint} must reject internal alert Bearer token`);
      const viaHeader = await fetch(`${srv.baseUrl}${endpoint}`, {
        method,
        headers: {
          'X-VERIQ-Alert-Test-Token': TEST_ALERT_TOKEN,
          ...(body ? { 'Content-Type': 'application/json' } : {}),
        },
        ...(body ? { body: JSON.stringify(body) } : {}),
      });
      assert.equal(viaHeader.status, 401, `${method} ${endpoint} must reject X-VERIQ-Alert-Test-Token`);
    }
    assert.equal(searchCalls, 0, 'internal alert token must never reach search cache');
    assert.equal(investigateCalls, 0, 'internal alert token must never reach investigate cache');

    // 4. External API keys REJECTED on POST /api/internal/alerts/test when enabled
    env.NODE_ENV = 'production';
    env.VERIQ_ERROR_ALERT_TEST_ENABLED = 'true';
    env.VERIQ_ERROR_ALERT_ENABLED = 'true';
    env.SMTP_HOST = 'smtp.example.internal';
    env.VERIQ_ALERT_EMAIL_FROM = 'alerts@veriq.example';
    env.VERIQ_ALERT_EMAIL_TO = 'ops@veriq.example';

    for (const headers of [
      { 'X-API-Key': validTestKey.apiKey },
      { Authorization: `Bearer ${validTestKey.apiKey}` },
      { Authorization: `ApiKey ${validTestKey.apiKey}` },
      { 'X-API-Key': validTestKey.apiKey, 'X-VERIQ-Alert-Test-Token': TEST_ALERT_TOKEN },
    ] as Array<Record<string, string>>) {
      const extAlertRes = await fetch(`${srv.baseUrl}/api/internal/alerts/test`, {
        method: 'POST',
        headers,
      });
      assert.equal(extAlertRes.status, 401);
    }
    assert.equal(sentAlerts.length, 0);

    // Valid internal alert token STILL works on its own SMTP test endpoint
    const validAlertRes = await fetch(`${srv.baseUrl}/api/internal/alerts/test`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${TEST_ALERT_TOKEN}` },
    });
    assert.equal(validAlertRes.status, 200);
    assert.equal(sentAlerts.length, 1);

    // Restore test env + deployment environment isolation ('test')
    env.NODE_ENV = 'test';
    env.VERIQ_ERROR_ALERT_TEST_ENABLED = 'false';
    env.VERIQ_API_ENVIRONMENT = 'test';

    // 5. Cache security on legacy POST /api/search & POST /api/investigate (all unauthorized fail BEFORE cache!)
    const unauthorizedCases: Array<[string, Record<string, string>, number]> = [
      ['invalid secret', { 'X-API-Key': 'veriq_test_badkey00.0123456789abcdef0123456789abcdef' }, 401],
      ['revoked key', { 'X-API-Key': revokedKey.apiKey }, 401],
      ['expired key', { 'X-API-Key': expiredKey.apiKey }, 401],
      ['wrong environment (live key on test env)', { 'X-API-Key': liveKey.apiKey }, 403],
      ['insufficient scope', { 'X-API-Key': limitedScopeKey.apiKey }, 403],
      [
        'conflicting X-API-Key and Bearer veriq_',
        { 'X-API-Key': validTestKey.apiKey, Authorization: `Bearer ${liveKey.apiKey}` },
        401,
      ],
      [
        'conflicting X-VERIQ-Alert-Test-Token and X-API-Key',
        { 'X-VERIQ-Alert-Test-Token': TEST_ALERT_TOKEN, 'X-API-Key': validTestKey.apiKey },
        401,
      ],
    ];

    for (const [label, headers, expectedStatus] of unauthorizedCases) {
      const sRes = await fetch(`${srv.baseUrl}/api/search`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...headers },
        body: JSON.stringify({ query: 'cached security query', uiLanguage: 'en' }),
      });
      assert.equal(sRes.status, expectedStatus, `POST /api/search (${label})`);

      const iRes = await fetch(`${srv.baseUrl}/api/investigate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...headers },
        body: JSON.stringify({ query: 'cached investigation claim', uiLanguage: 'en' }),
      });
      assert.equal(iRes.status, expectedStatus, `POST /api/investigate (${label})`);
    }
    assert.equal(searchCalls, 0, 'unauthorized callers must NEVER hit search cache');
    assert.equal(investigateCalls, 0, 'unauthorized callers must NEVER hit investigate cache');

    // 6. Invalid VERIQ_API_ENVIRONMENT fails closed with 503 before cache
    env.VERIQ_API_ENVIRONMENT = 'staging';
    const badEnvRes = await fetch(`${srv.baseUrl}/api/search`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': validTestKey.apiKey },
      body: JSON.stringify({ query: 'cached security query', uiLanguage: 'en' }),
    });
    assert.equal(badEnvRes.status, 503);
    assert.equal(searchCalls, 0);
    env.VERIQ_API_ENVIRONMENT = 'test';

    // 7. Valid key via X-API-Key, Bearer veriq_, and ApiKey veriq_ succeeds and hits cache
    for (const authHeaders of [
      { 'X-API-Key': validTestKey.apiKey },
      { Authorization: `Bearer ${validTestKey.apiKey}` },
      { Authorization: `ApiKey ${validTestKey.apiKey}` },
    ] as Array<Record<string, string>>) {
      const okSearch = await fetch(`${srv.baseUrl}/api/search`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({ query: 'cached security query', uiLanguage: 'en' }),
      });
      assert.equal(okSearch.status, 200);
      assert.equal(okSearch.headers.get('x-veriq-cache'), 'HIT');
    }
    assert.equal(searchCalls, 3);

    const okInv = await fetch(`${srv.baseUrl}/api/investigate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': validTestKey.apiKey },
      body: JSON.stringify({ query: 'cached investigation claim', uiLanguage: 'en' }),
    });
    assert.equal(okInv.status, 200);
    assert.equal(okInv.headers.get('x-veriq-cache'), 'HIT');
    assert.equal(investigateCalls, 1);

    // 8. Frontend session workflow remains compatible (no API key, X-Requested-With cookie flow)
    const browserSearch = await fetch(`${srv.baseUrl}/api/search`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'VERIQ-Client' },
      body: JSON.stringify({ query: 'cached security query', uiLanguage: 'en' }),
    });
    assert.equal(browserSearch.status, 200);
    assert.equal(browserSearch.headers.get('x-veriq-cache'), 'HIT');
    assert.equal(searchCalls, 4);

    // Public endpoints stay public
    assert.equal((await fetch(`${srv.baseUrl}/api/health/live`)).status, 200);
    const statusRes = await fetch(`${srv.baseUrl}/api/auth/status`);
    assert.equal(statusRes.status, 200);
    assert.equal(((await statusRes.json()) as { authenticated: boolean }).authenticated, false);

    // 9. Cross-tenant isolation: Org A reads its evidence (200); Org B cannot (404)
    const orgARead = await fetch(`${srv.baseUrl}/api/v1/evidence/verify/${evidenceId}`, {
      headers: { 'X-API-Key': validTestKey.apiKey },
    });
    assert.equal(orgARead.status, 200);

    const orgBRead = await fetch(`${srv.baseUrl}/api/v1/evidence/verify/${evidenceId}`, {
      headers: { 'X-API-Key': orgBKey.apiKey },
    });
    assert.equal(orgBRead.status, 404);

    // 10. Structured traffic logs contain zero secrets, keyPrefixes, peppers, or internal alert tokens
    for (const entry of capturedLogs) {
      const serialized = JSON.stringify(entry);
      assert.ok(!serialized.includes(validTestKey.apiKey), 'plaintext API key leaked into logs');
      assert.ok(!serialized.includes(validTestKey.credential.keyPrefix), 'keyPrefix leaked into logs');
      assert.ok(!serialized.includes(TEST_PEPPER), 'pepper leaked into logs');
      assert.ok(!serialized.includes(TEST_ALERT_TOKEN), 'internal alert token leaked into logs');
    }
  } finally {
    resetTrafficLogSink();
    alertService.close();
    await strictSrv.close();
    await srv.close();
    await close();
  }
});
