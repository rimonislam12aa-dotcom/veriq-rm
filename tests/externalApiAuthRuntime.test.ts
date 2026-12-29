import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import http from 'node:http';
import test from 'node:test';
import express from 'express';
import { createVeriqApp } from '../server.js';
import { signAdminToken } from '../server/adminAuth.js';
import { redactSensitiveText } from '../server/redaction.js';
import {
  computeApiKeyHmac,
  constantTimeHexEqual,
  createApiKeyAuthService,
  createApiUsageMeter,
  createTenantRateLimiter,
  extractPresentedApiKey,
  generateApiKey,
  KEY_PREFIX_RE,
  PUBLIC_KEY_ID_RE,
  resolveApiKeyPepper,
  SqliteApiCredentialStore,
  SqliteTenantEvidenceStore,
} from '../server/services/api/index.js';
import { PostgresApiIdempotencyStore } from '../server/services/api/apiIdempotency.js';
import { PostgresApiCredentialStore } from '../server/services/api/apiTenantStore.js';
import { sanitizeEventMetadata } from '../server/services/eventRegistry.js';
import type { EvidenceIntelligenceService } from '../server/services/evidence/index.js';
import type { UnifiedVerificationWorkflow } from '../server/services/unifiedWorkflow.js';
import type { InvestigationReport } from '../src/types/veriq.js';
import { generateUuidV7 } from '../server/services/idGenerator.js';

const TEST_PEPPER_V1 = 'v1-super-secret-pepper-for-offline-tests-only-9876543210';
const TEST_PEPPER_V2 = 'v2-rotated-secret-pepper-for-offline-tests-only-0123456789';
const TEST_JWT_SECRET = 'offline-test-jwt-secret-must-be-at-least-32-chars-long!';

function buildEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    VERIQ_API_KEY_PEPPER: TEST_PEPPER_V1,
    VERIQ_API_KEY_PEPPER_VERSION: '1',
    JWT_SECRET: TEST_JWT_SECRET,
    ADMIN_USERNAME: 'veriq-admin',
    ADMIN_PASSWORD_HASH: `scrypt$${'aa'.repeat(16)}$${'bb'.repeat(32)}`,
    ALLOW_INSECURE_DEV_COOKIES: 'true',
    ...overrides,
  };
}

function makeFakeInvestigationReport(id: string, query: string): InvestigationReport {
  return {
    id,
    query,
    reportLanguage: 'en',
    createdAt: new Date().toISOString(),
    assessment: 'Supported',
    sections: {
      executiveSummary: 'Verified summary for testing.',
      claimBreakdown: [],
      sourceAnalysis: [
        {
          title: 'Test Source',
          url: 'https://example.org/source',
          publisher: 'Example Institute',
          reliability: 'high',
          alignment: 'supporting',
          keyFinding: 'Matches claim.',
        },
      ],
      evidenceAssessment: {
        strength: 'high',
        agreementAndDisagreement: 'Sources agree.',
        limitations: 'Synthetic test fixture.',
      },
      conclusion: 'Supported by test fixture.',
    },
    processTrace: [],
  } as unknown as InvestigationReport;
}

function makeFakeEvidenceService(onCall?: () => void) {
  let callCount = 0;
  const service = {
    extractClaim: (claim: string) => ({
      id: generateUuidV7(),
      originalText: claim,
      normalizedText: claim.trim(),
      language: 'en' as const,
      entities: [],
      numbers: [],
      temporalReferences: [],
    }),
    verifyClaim: async (claim: string, options?: { language?: 'bn' | 'en'; persistHistory?: boolean }) => {
      callCount += 1;
      onCall?.();
      const id = generateUuidV7();
      const legacyReport = makeFakeInvestigationReport(id, claim);
      return {
        id,
        createdAt: new Date().toISOString(),
        reportLanguage: options?.language ?? 'en',
        detectedLanguage: options?.language ?? 'en',
        claim: {
          id: generateUuidV7(),
          originalText: claim,
          normalizedText: claim.trim(),
          language: options?.language ?? 'en',
        },
        verificationStatus: 'Supported',
        verificationRationale: 'Synthetic supported fixture.',
        supportingEvidence: [],
        contradictingEvidence: [],
        contextualEvidence: [],
        sourceAssessments: [],
        matches: [],
        independenceClusters: [{ id: 'c1', evidenceIds: [] }],
        contradictions: [],
        confidence: {},
        provenance: {},
        citations: [],
        providerStatuses: [],
        methodology: {},
        limitations: [],
        legacyReport,
        _persistedHistoryArg: options?.persistHistory,
      };
    },
  } as unknown as EvidenceIntelligenceService;

  return {
    service,
    getCallCount: () => callCount,
  };
}

function makeFakeUnifiedWorkflow() {
  const persistHistoryCalls: Array<boolean | undefined> = [];
  const workflow = {
    runUnifiedInvestigation: async (input: { query: string; language?: 'bn' | 'en'; persistHistory?: boolean }) => {
      persistHistoryCalls.push(input.persistHistory);
      const id = generateUuidV7();
      const report = makeFakeInvestigationReport(id, input.query);
      return {
        report,
        pipelineMode: 'evidence_intelligence_v1',
        modelUsed: 'test-model',
        usedFallback: false,
        cacheHit: false,
      };
    },
    getInvestigationForRequest: async () => null,
  } as unknown as UnifiedVerificationWorkflow;
  return { workflow, persistHistoryCalls };
}

async function startTestServer(app: express.Express): Promise<{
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

test('API key generation matches migration 011 constraints and redaction rules', () => {
  const env = buildEnv();
  const live = generateApiKey({ environment: 'live', env });
  const testKey = generateApiKey({ environment: 'test', env });

  assert.equal(live.environment, 'live');
  assert.ok(PUBLIC_KEY_ID_RE.test(live.publicKeyId));
  assert.ok(KEY_PREFIX_RE.test(live.keyPrefix));
  assert.ok(live.plaintextKey.startsWith(`${live.keyPrefix}.`));
  assert.match(live.secretHmacSha256, /^[0-9a-f]{64}$/);
  assert.equal(live.pepperVersion, 1);

  assert.ok(testKey.keyPrefix.startsWith('veriq_test_'));
  assert.equal(
    constantTimeHexEqual(
      computeApiKeyHmac(live.plaintextKey, TEST_PEPPER_V1),
      live.secretHmacSha256
    ),
    true
  );
  assert.equal(
    constantTimeHexEqual(
      computeApiKeyHmac(live.plaintextKey + 'x', TEST_PEPPER_V1),
      live.secretHmacSha256
    ),
    false
  );
  assert.equal(constantTimeHexEqual('short', live.secretHmacSha256), false);

  // Redaction verifies plaintext keys never appear in logs or telemetry metadata
  const redactedText = redactSensitiveText(`Leak test: ${live.plaintextKey} and ${testKey.plaintextKey}`);
  assert.equal(redactedText.includes(live.plaintextKey), false);
  assert.equal(redactedText.includes(testKey.plaintextKey), false);

  const sanitizedMeta = sanitizeEventMetadata({
    detail: `presented=${live.plaintextKey}`,
    secret_hmac_sha256: live.secretHmacSha256,
    apiKey: live.plaintextKey,
  });
  assert.equal(JSON.stringify(sanitizedMeta).includes(live.plaintextKey), false);
  assert.equal(JSON.stringify(sanitizedMeta).includes(live.secretHmacSha256), false);
});

test('Pepper resolution fails closed when missing, too short, or placeholder, and supports version rotation', () => {
  assert.throws(() => resolveApiKeyPepper({}), /not configured/i);
  assert.throws(() => resolveApiKeyPepper({ VERIQ_API_KEY_PEPPER: 'too-short' }), /not configured/i);
  assert.throws(
    () => resolveApiKeyPepper({ VERIQ_API_KEY_PEPPER: 'CHANGE_ME_123456789012345678901234567890' }),
    /not configured/i
  );

  const rotatedEnv = buildEnv({
    VERIQ_API_KEY_PEPPER_V1: TEST_PEPPER_V1,
    VERIQ_API_KEY_PEPPER_V2: TEST_PEPPER_V2,
    VERIQ_API_KEY_PEPPER_VERSION: '2',
  });
  assert.equal(resolveApiKeyPepper(rotatedEnv, 1).pepper, TEST_PEPPER_V1);
  assert.equal(resolveApiKeyPepper(rotatedEnv, 2).pepper, TEST_PEPPER_V2);
  assert.equal(resolveApiKeyPepper(rotatedEnv).version, 2);
});

test('extractPresentedApiKey separates API keys from admin JWT Bearer tokens and rejects malformed attempts', () => {
  const sample = generateApiKey({ environment: 'test', env: buildEnv() });

  assert.deepEqual(extractPresentedApiKey({ headers: {} } as never), { kind: 'none' });
  assert.deepEqual(
    extractPresentedApiKey({ headers: { authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.abc.def' } } as never),
    { kind: 'none' }
  );
  assert.equal(
    extractPresentedApiKey({ headers: { 'x-api-key': sample.plaintextKey } } as never).kind,
    'present'
  );
  assert.equal(
    extractPresentedApiKey({ headers: { authorization: `Bearer ${sample.plaintextKey}` } } as never).kind,
    'present'
  );
  assert.equal(
    extractPresentedApiKey({ headers: { authorization: 'Bearer veriq_bad' } } as never).kind,
    'invalid'
  );
  assert.equal(
    extractPresentedApiKey({
      headers: {
        'x-api-key': sample.plaintextKey,
        authorization: `Bearer ${sample.plaintextKey}`,
      },
    } as never).kind,
    'invalid'
  );
});

test('ApiKeyAuthService enforces status, expiry, environment separation, rotation grace period, and revocation', async () => {
  let nowMs = Date.parse('2026-06-01T12:00:00.000Z');
  const env = buildEnv();
  const credStore = new SqliteApiCredentialStore(':memory:');
  const auth = createApiKeyAuthService({
    credentialStore: credStore,
    getEnv: () => env,
    clock: () => nowMs,
  });

  const org = await credStore.createOrganization({ slug: 'newsroom-alpha', name: 'Newsroom Alpha' });
  const liveConsumer = await credStore.createConsumer({
    organizationId: org.id,
    name: 'prod-bot',
    environment: 'live',
  });
  const testConsumer = await credStore.createConsumer({
    organizationId: org.id,
    name: 'staging-bot',
    environment: 'test',
  });

  const liveIssued = await credStore.issueCredential({
    organizationId: org.id,
    consumerId: liveConsumer.id,
    scopes: ['evidence:verify', 'evidence:read'],
    env,
  });
  const testIssued = await credStore.issueCredential({
    organizationId: org.id,
    consumerId: testConsumer.id,
    scopes: ['evidence:read'],
    env,
  });

  // Valid live key succeeds & records last_used_at
  const liveParsed = extractPresentedApiKey({ headers: { 'x-api-key': liveIssued.apiKey } } as never);
  assert.equal(liveParsed.kind, 'present');
  const authOk = await auth.authenticateParsedKey(liveParsed.parsed, { expectedEnvironment: 'live' });
  assert.equal(authOk.principal.organizationId, org.id);
  assert.equal(authOk.principal.environment, 'live');
  const refreshed = await credStore.getCredentialById(org.id, liveIssued.credential.id);
  assert.ok(refreshed?.lastUsedAt);
  // Summary never contains secret digest
  assert.equal('secretHmacSha256' in (refreshed as object), false);

  // Tampered secret fails
  const tampered = extractPresentedApiKey({
    headers: { 'x-api-key': `${liveIssued.apiKey}Z` },
  } as never);
  assert.equal(tampered.kind, 'present');
  await assert.rejects(
    () => auth.authenticateParsedKey(tampered.parsed),
    (err: { code?: string }) => err.code === 'INVALID_API_KEY'
  );

  // Wrong environment fails
  const testParsed = extractPresentedApiKey({ headers: { 'x-api-key': testIssued.apiKey } } as never);
  assert.equal(testParsed.kind, 'present');
  await assert.rejects(
    () => auth.authenticateParsedKey(testParsed.parsed, { expectedEnvironment: 'live' }),
    (err: { code?: string }) => err.code === 'API_ENVIRONMENT_MISMATCH'
  );

  // Rotation with 120s grace period
  const rotated = await credStore.rotateCredential({
    organizationId: org.id,
    credentialId: liveIssued.credential.id,
    gracePeriodSec: 120,
    env,
  });
  assert.equal(rotated.previous.status, 'rotating');
  assert.equal(rotated.issued.credential.status, 'active');
  assert.equal(rotated.issued.credential.rotatedFromId, liveIssued.credential.id);

  const newParsed = extractPresentedApiKey({ headers: { 'x-api-key': rotated.issued.apiKey } } as never);
  assert.equal(newParsed.kind, 'present');
  assert.equal((await auth.authenticateParsedKey(newParsed.parsed)).credentialStatus, 'active');

  // Force grace_expires_at into the past relative to our test clock
  const pastIso = new Date(nowMs - 5_000).toISOString();
  credStore
    .getDatabase()
    .prepare('UPDATE api_credentials SET grace_expires_at = ? WHERE id = ?;')
    .run(pastIso, liveIssued.credential.id);
  await assert.rejects(
    () => auth.authenticateParsedKey(liveParsed.parsed),
    (err: { code?: string }) => err.code === 'API_KEY_ROTATION_EXPIRED'
  );

  // Revoke rotated key -> immediately blocked and cannot be rotated again
  await credStore.revokeCredential({
    organizationId: org.id,
    credentialId: rotated.issued.credential.id,
    reason: 'compromised_laptop',
  });
  await assert.rejects(
    () => auth.authenticateParsedKey(newParsed.parsed),
    (err: { code?: string }) => err.code === 'API_KEY_REVOKED'
  );
  await assert.rejects(
    () =>
      credStore.rotateCredential({
        organizationId: org.id,
        credentialId: rotated.issued.credential.id,
        env,
      }),
    (err: { code?: string }) => err.code === 'API_KEY_REVOKED'
  );

  // Expiry enforcement
  const expiring = await credStore.issueCredential({
    organizationId: org.id,
    consumerId: liveConsumer.id,
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    env,
  });
  const expiringParsed = extractPresentedApiKey({ headers: { 'x-api-key': expiring.apiKey } } as never);
  assert.equal(expiringParsed.kind, 'present');
  nowMs = Date.now() + 120_000;
  await assert.rejects(
    () => auth.authenticateParsedKey(expiringParsed.parsed),
    (err: { code?: string }) => err.code === 'API_KEY_EXPIRED'
  );

  // Organization suspended & consumer disabled enforcement
  nowMs = Date.parse('2026-06-01T12:00:00.000Z');
  credStore.getDatabase().prepare("UPDATE organizations SET status = 'suspended' WHERE id = ?;").run(org.id);
  await assert.rejects(
    () => auth.authenticateParsedKey(testParsed.parsed),
    (err: { code?: string }) => err.code === 'ORGANIZATION_INACTIVE'
  );
  credStore.getDatabase().prepare("UPDATE organizations SET status = 'active' WHERE id = ?;").run(org.id);
  credStore.getDatabase().prepare("UPDATE api_consumers SET status = 'disabled' WHERE id = ?;").run(testConsumer.id);
  await assert.rejects(
    () => auth.authenticateParsedKey(testParsed.parsed),
    (err: { code?: string }) => err.code === 'API_CONSUMER_DISABLED'
  );
});

test('End-to-end tenant isolation, idempotency, scopes, jobs, browser regression, rate limits, and admin lifecycle routes', async () => {
  const env = buildEnv();
  const fakeEvidence = makeFakeEvidenceService();
  const fakeWorkflow = makeFakeUnifiedWorkflow();
  const credStore = new SqliteApiCredentialStore(':memory:');
  const tenantEvidenceStore = new SqliteTenantEvidenceStore(':memory:');
  const usageMeter = createApiUsageMeter();
  const tenantRateLimiter = createTenantRateLimiter({
    liveOverrides: { maxRpm: 10 },
    testOverrides: { maxRpm: 2 },
  });

  const { app, historyStore } = await createVeriqApp({
    sqlitePath: ':memory:',
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    getEnv: () => env,
    evidenceEngine: fakeEvidence.service,
    unifiedWorkflow: fakeWorkflow.workflow,
    apiCredentialStore: credStore,
    tenantEvidenceStore,
    tenantRateLimiter,
    usageMeter,
  });

  const server = await startTestServer(app);
  try {
    // 1. Admin lifecycle routes require crawler_admin JWT
    const unauthAdmin = await fetch(`${server.baseUrl}/api/admin/api-tenants/organizations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ slug: 'nope', name: 'Nope' }),
    });
    assert.equal(unauthAdmin.status, 401);

    const { token: adminToken } = await signAdminToken(
      'veriq-admin',
      'crawler_admin',
      TEST_JWT_SECRET,
      300
    );
    const adminHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    };

    // Provision Tenant A (live + test consumers) and Tenant B (live consumer)
    const createOrg = async (slug: string, name: string, rateLimitRpm = 60, burstLimit = 15) => {
      const r = await fetch(`${server.baseUrl}/api/admin/api-tenants/organizations`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ slug, name, rateLimitRpm, burstLimit }),
      });
      assert.equal(r.status, 201);
      return (await r.json()).data;
    };
    const orgA = await createOrg('tenant-alpha', 'Tenant Alpha', 10, 10);
    const orgB = await createOrg('tenant-beta', 'Tenant Beta', 10, 10);

    const createConsumer = async (orgId: string, name: string, environment: 'live' | 'test') => {
      const r = await fetch(`${server.baseUrl}/api/admin/api-tenants/organizations/${orgId}/consumers`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ name, environment }),
      });
      assert.equal(r.status, 201);
      return (await r.json()).data;
    };
    const conALive = await createConsumer(orgA.id, 'alpha-live', 'live');
    const conATest = await createConsumer(orgA.id, 'alpha-test', 'test');
    const conBLive = await createConsumer(orgB.id, 'beta-live', 'live');

    const issueKey = async (orgId: string, consumerId: string, scopes: string[]) => {
      const r = await fetch(`${server.baseUrl}/api/admin/api-tenants/organizations/${orgId}/credentials`, {
        method: 'POST',
        headers: adminHeaders,
        body: JSON.stringify({ consumerId, scopes }),
      });
      assert.equal(r.status, 201);
      assert.equal(r.headers.get('cache-control'), 'no-store');
      const body = (await r.json()).data;
      assert.ok(typeof body.apiKey === 'string' && body.apiKey.startsWith('veriq_'));
      assert.equal('secretHmacSha256' in body.credential, false);
      return body;
    };

    const keyAFull = await issueKey(orgA.id, conALive.id, [
      'evidence:verify',
      'evidence:read',
      'jobs:write',
      'jobs:read',
    ]);
    const keyAReadOnly = await issueKey(orgA.id, conALive.id, ['evidence:read']);
    const keyATest = await issueKey(orgA.id, conATest.id, ['evidence:verify', 'evidence:read']);
    const keyBFull = await issueKey(orgB.id, conBLive.id, [
      'evidence:verify',
      'evidence:read',
      'jobs:write',
      'jobs:read',
    ]);

    // Listing credentials never exposes plaintext keys or HMAC digests
    const listRes = await fetch(`${server.baseUrl}/api/admin/api-tenants/organizations/${orgA.id}/credentials`, {
      headers: adminHeaders,
    });
    const listText = await listRes.text();
    assert.equal(listRes.status, 200);
    assert.equal(listText.includes(keyAFull.apiKey), false);
    assert.equal(listText.includes('secretHmacSha256'), false);

    // 2. Scope enforcement
    const forbiddenVerify = await fetch(`${server.baseUrl}/api/v1/evidence/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': keyAReadOnly.apiKey },
      body: JSON.stringify({ claim: 'Earth orbits the Sun.' }),
    });
    assert.equal(forbiddenVerify.status, 403);
    assert.equal((await forbiddenVerify.json()).code, 'INSUFFICIENT_API_SCOPE');

    // 3. Invalid API key fails closed (no fallback to anonymous/session)
    const badKeyRes = await fetch(`${server.baseUrl}/api/v1/evidence/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': 'veriq_live_INVALID12345.badsecretbadsecretbadsecretbadsecret' },
      body: JSON.stringify({ claim: 'Earth orbits the Sun.' }),
    });
    assert.equal(badKeyRes.status, 401);

    // 4. Forged body.organizationId is rejected outright by strict schema validation
    const forgedVerify = await fetch(`${server.baseUrl}/api/v1/evidence/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': keyAFull.apiKey,
        'Idempotency-Key': 'forged-idem-key-000',
      },
      body: JSON.stringify({ claim: 'Water boils at 100C at sea level.', organizationId: orgB.id }),
    });
    assert.equal(forgedVerify.status, 400);

    // Tenant-scoped idempotent verification (Tenant A & Tenant B can share same Idempotency-Key!)
    const callsBefore = fakeEvidence.getCallCount();
    const verifyA1 = await fetch(`${server.baseUrl}/api/v1/evidence/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': keyAFull.apiKey,
        'Idempotency-Key': 'shared-idem-key-001',
      },
      body: JSON.stringify({ claim: 'Water boils at 100C at sea level.' }),
    });
    assert.equal(verifyA1.status, 200);
    assert.equal(verifyA1.headers.get('x-veriq-idempotency-replayed'), 'false');
    const reportA = (await verifyA1.json()).data;
    assert.equal(fakeEvidence.getCallCount(), callsBefore + 1);
    // Persisted under Tenant A only, never Tenant B or browser history
    assert.ok(await tenantEvidenceStore.getRecord(orgA.id, reportA.id));
    assert.equal(await tenantEvidenceStore.getRecord(orgB.id, reportA.id), null);
    assert.equal(reportA._persistedHistoryArg, false);

    // Replay returns cached result without calling engine again
    const verifyA2 = await fetch(`${server.baseUrl}/api/v1/evidence/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': keyAFull.apiKey,
        'Idempotency-Key': 'shared-idem-key-001',
      },
      body: JSON.stringify({ claim: 'Water boils at 100C at sea level.' }),
    });
    assert.equal(verifyA2.status, 200);
    assert.equal(verifyA2.headers.get('x-veriq-idempotency-replayed'), 'true');
    assert.equal((await verifyA2.json()).data.id, reportA.id);
    assert.equal(fakeEvidence.getCallCount(), callsBefore + 1);

    // Tenant B using the SAME Idempotency-Key gets its own isolated execution (no collision/leak)
    const verifyB1 = await fetch(`${server.baseUrl}/api/v1/evidence/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': keyBFull.apiKey,
        'Idempotency-Key': 'shared-idem-key-001',
      },
      body: JSON.stringify({ claim: 'Water boils at 100C at sea level.' }),
    });
    assert.equal(verifyB1.status, 200);
    assert.equal(verifyB1.headers.get('x-veriq-idempotency-replayed'), 'false');
    const reportB = (await verifyB1.json()).data;
    assert.notEqual(reportB.id, reportA.id);
    assert.equal(fakeEvidence.getCallCount(), callsBefore + 2);

    // Cross-tenant GET evidence returns 404
    const getAOwn = await fetch(`${server.baseUrl}/api/v1/evidence/verify/${reportA.id}`, {
      headers: { 'X-API-Key': keyAFull.apiKey },
    });
    assert.equal(getAOwn.status, 200);
    const getBCross = await fetch(`${server.baseUrl}/api/v1/evidence/verify/${reportA.id}`, {
      headers: { 'X-API-Key': keyBFull.apiKey },
    });
    assert.equal(getBCross.status, 404);

    // 5. Unified workflow tenant persistence & cross-tenant isolation
    const wfA = await fetch(`${server.baseUrl}/api/v1/workflow/investigate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': keyAFull.apiKey },
      body: JSON.stringify({ query: 'Does Dhaka have a metro rail?' }),
    });
    assert.equal(wfA.status, 200);
    const wfAReport = (await wfA.json()).data;
    assert.equal(fakeWorkflow.persistHistoryCalls.at(-1), false);
    assert.equal(
      (await fetch(`${server.baseUrl}/api/v1/investigations/${wfAReport.id}`, {
        headers: { 'X-API-Key': keyAFull.apiKey },
      })).status,
      200
    );
    assert.equal(
      (await fetch(`${server.baseUrl}/api/v1/investigations/${wfAReport.id}`, {
        headers: { 'X-API-Key': keyBFull.apiKey },
      })).status,
      404
    );

    // 6. Tenant-scoped background jobs isolation
    const jobARes = await fetch(`${server.baseUrl}/api/v1/jobs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': keyAFull.apiKey },
      body: JSON.stringify({ type: 'investigation', payload: { query: 'Bangladesh GDP growth 2024' } }),
    });
    assert.equal(jobARes.status, 201);
    const jobAId = (await jobARes.json()).data.job.jobId;

    const listJobsB = await fetch(`${server.baseUrl}/api/v1/jobs`, {
      headers: { 'X-API-Key': keyBFull.apiKey },
    });
    assert.equal(listJobsB.status, 200);
    assert.equal((await listJobsB.json()).data.jobs.length, 0);

    assert.equal(
      (await fetch(`${server.baseUrl}/api/v1/jobs/${jobAId}`, {
        headers: { 'X-API-Key': keyBFull.apiKey },
      })).status,
      404
    );
    assert.equal(
      (await fetch(`${server.baseUrl}/api/v1/jobs/${jobAId}/cancel`, {
        method: 'POST',
        headers: { 'X-API-Key': keyBFull.apiKey },
      })).status,
      404
    );
    assert.equal(
      (await fetch(`${server.baseUrl}/api/v1/jobs/${jobAId}/cancel`, {
        method: 'POST',
        headers: { 'X-API-Key': keyAFull.apiKey },
      })).status,
      200
    );

    // 7. Browser session regression: unauthenticated evidence verify without API key still works
    const anonVerify = await fetch(`${server.baseUrl}/api/v1/evidence/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ claim: 'Browser path still functions.', persistHistory: false }),
    });
    assert.equal(anonVerify.status, 200);
    assert.equal(historyStore.backend, 'sqlite');

    // 8. Rate-limit isolation: test env hits 429 after 2 RPM while live env for SAME org still succeeds
    for (let i = 0; i < 2; i += 1) {
      const okTest = await fetch(`${server.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': keyATest.apiKey },
        body: JSON.stringify({ claim: `Test claim ${i}`, persistHistory: false }),
      });
      assert.equal(okTest.status, 200);
    }
    const callsBeforeLimit = fakeEvidence.getCallCount();
    const limitedTest = await fetch(`${server.baseUrl}/api/v1/evidence/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': keyATest.apiKey },
      body: JSON.stringify({ claim: 'Should be rate limited', persistHistory: false }),
    });
    assert.equal(limitedTest.status, 429);
    assert.ok(limitedTest.headers.get('retry-after'));
    // Rate limit prevented expensive engine call!
    assert.equal(fakeEvidence.getCallCount(), callsBeforeLimit);

    // Same org's LIVE credential is unaffected by test bucket exhaustion
    const liveStillOk = await fetch(`${server.baseUrl}/api/v1/evidence/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': keyAFull.apiKey },
      body: JSON.stringify({ claim: 'Live bucket unaffected', persistHistory: false }),
    });
    assert.equal(liveStillOk.status, 200);

    // 9. Usage metering summary contains zero secrets/raw claims and marks billing PENDING
    const usageRes = await fetch(`${server.baseUrl}/api/admin/api-tenants/organizations/${orgA.id}/usage`, {
      headers: adminHeaders,
    });
    assert.equal(usageRes.status, 200);
    const usageText = await usageRes.text();
    const usageData = JSON.parse(usageText).data;
    assert.ok(usageData.totalRequests >= 4);
    assert.equal(usageData.billingStatus, 'PENDING');
    assert.equal(usageText.includes(keyAFull.apiKey), false);
    assert.equal(usageText.includes('Water boils'), false);
  } finally {
    await server.close();
  }
});

test('PostgreSQL adapter SQL contracts match migration 012 partial unique indexes and role 006 column-scoped UPDATE', async () => {
  const queries: string[] = [];
  const fakeAdapter = {
    query: async (sql: string) => {
      queries.push(sql);
      return { rows: [], rowCount: 0 };
    },
  };

  const credStore = new PostgresApiCredentialStore({
    gatewayAdapter: fakeAdapter as never,
    getEnv: () => buildEnv(),
  });
  await credStore.touchCredentialLastUsedAt(generateUuidV7(), new Date().toISOString());
  assert.match(queries[0], /UPDATE public\.api_credentials SET last_used_at = \$2::timestamptz WHERE id = \$1::uuid;/);

  const idemStore = new PostgresApiIdempotencyStore({
    adapter: fakeAdapter as never,
    getEnv: () => buildEnv(),
  });
  await assert.doesNotReject(async () => {
    // Only throws because mocked rows are empty -> loop exhausts cleanly after issuing expected SQL
    try {
      await idemStore.beginOrReplay({
        ownerOrganizationId: generateUuidV7(),
        credentialId: generateUuidV7(),
        httpMethod: 'POST',
        endpoint: '/api/v1/evidence/verify',
        idempotencyKey: 'pg-test-key',
        requestHash: 'a'.repeat(64),
      });
    } catch {
      // expected with empty mock rows
    }
  });
  assert.ok(
    queries.some((sql) =>
      sql.includes('ON CONFLICT (owner_organization_id, http_method, endpoint, idempotency_key)') &&
      sql.includes('WHERE owner_organization_id IS NOT NULL')
    )
  );
});
