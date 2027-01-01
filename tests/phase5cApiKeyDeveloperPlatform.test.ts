import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createVeriqApp } from '../server.js';
import { hashAdminPassword } from '../server/adminAuth.js';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import {
  isGlobalApiLimiterExcludedPath,
  validateSecurityEnvironment,
} from '../server/security.js';
import {
  createEvidenceIntelligenceService,
  type EvidenceProviderAdapters,
} from '../server/services/evidence/index.js';
import { createUserIdentityStore } from '../server/services/userIdentityStore.js';
import { AccountDashboardView } from '../src/components/AccountDashboardView.js';
import { UserApiKeysSection } from '../src/components/UserApiKeysSection.js';
import {
  unwrapApiEnvelope,
  type UserOrganizationMembershipItem,
  type UserOwnedApiCredentialSummary,
} from '../src/utils/userApiKeysApi.js';

const TEST_PEPPER = 'veriq_phase5c_test_pepper_at_least_32_characters_long_ok';
const TEST_JWT_SECRET = 'veriq_phase5c_test_jwt_secret_at_least_32_chars_ok';

function buildOfflineEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    VERIQ_API_KEY_PEPPER: TEST_PEPPER,
    VERIQ_API_KEY_PEPPER_VERSION: '1',
    ADMIN_USERNAME: 'admin_tester',
    ADMIN_PASSWORD_HASH: hashAdminPassword('StrongAdminPass!567'),
    JWT_SECRET: TEST_JWT_SECRET,
    JWT_EXPIRES_IN_SEC: '900',
    SESSION_SECRET: 'veriq_phase5c_session_secret_value_32_chars_ok',
    ALLOW_INSECURE_DEV_COOKIES: 'true',
    // Explicitly unset GEMINI_API_KEY to verify independent Evidence Engine execution
    GEMINI_API_KEY: undefined,
    ...overrides,
  };
  return env;
}

function getSetCookies(res: Response): string[] {
  const anyHeaders = res.headers as unknown as { getSetCookie?: () => string[] };
  if (typeof anyHeaders.getSetCookie === 'function') {
    return anyHeaders.getSetCookie();
  }
  const single = res.headers.get('set-cookie');
  return single ? [single] : [];
}

function extractCookiePair(setCookies: string[], name: string): string | null {
  for (const header of setCookies) {
    const first = header.split(';')[0] ?? '';
    const eq = first.indexOf('=');
    if (eq <= 0) continue;
    if (first.slice(0, eq).trim() === name) {
      return `${name}=${first.slice(eq + 1).trim()}`;
    }
  }
  return null;
}

async function reqJson(
  baseUrl: string,
  reqPath: string,
  options?: {
    method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
    body?: unknown;
    headers?: Record<string, string>;
    cookie?: string | null;
    csrf?: boolean;
  }
): Promise<{
  status: number;
  headers: Headers;
  body: any;
  setCookies: string[];
}> {
  const method = options?.method ?? 'GET';
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(options?.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    ...(options?.csrf !== false && method !== 'GET'
      ? { 'X-Requested-With': 'veriq-client' }
      : {}),
    ...(options?.cookie ? { Cookie: options.cookie } : {}),
    ...(options?.headers ?? {}),
  };

  const res = await fetch(`${baseUrl}${reqPath}`, {
    method,
    headers,
    body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = text;
  }
  return {
    status: res.status,
    headers: res.headers,
    body: parsed,
    setCookies: getSetCookies(res),
  };
}

function makeOfflineProviderAdapters(): EvidenceProviderAdapters {
  return {
    wikipedia: async (query: string) => [
      {
        id: 'wiki-ors-1',
        originalTitle: 'WHO Oral Rehydration Salt Recommendation',
        url: 'https://en.wikipedia.org/wiki/Oral_rehydration_therapy',
        domain: 'en.wikipedia.org',
        categoryHint: 'Other Web Source',
        publicationDate: '2026-01-10T00:00:00.000Z',
        publisher: 'Wikipedia',
        extractedText: `World Health Organization guidelines strongly recommend oral rehydration therapy (${query}) for acute diarrhea management.`,
        channel: 'Wikipedia',
      },
    ],
  };
}

async function startTempVeriqServer(overrides: Record<string, string | undefined> = {}) {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-phase5c-'));
  const sqlitePath = path.join(tempDir, 'veriq_phase5c.sqlite3');
  const env = buildOfflineEnv(overrides);
  const evidenceEngine = createEvidenceIntelligenceService({
    providerAdapters: makeOfflineProviderAdapters(),
  });
  const runtime = await createVeriqApp({
    sqlitePath,
    skipFrontendMiddleware: true,
    evidenceEngine,
    getEnv: () => env,
  });

  const server = http.createServer(runtime.app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    baseUrl,
    runtime,
    cleanup: async () => {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
      await runtime.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    },
  };
}

describe('Phase 5C: User API Key Management & Developer API Platform', () => {
  it('enforces PostgreSQL Role 008 lock rules on provisionPersonalDeveloperWorkspace', async () => {
    const executedSql: string[] = [];
    const orgId = '01950000-0000-7000-8000-000000000101';
    const memberId = '01950000-0000-7000-8000-000000000201';
    const testConsumerId = '01950000-0000-7000-8000-000000000301';
    const liveConsumerId = '01950000-0000-7000-8000-000000000302';
    const nowIso = '2027-01-01T00:00:00.000Z';

    const mockClient = {
      query: async (text: string, params?: unknown[]) => {
        executedSql.push(text);
        if (/SELECT current_user/i.test(text)) {
          return {
            rows: [
              {
                current_user: 'veriq_api_control_plane',
                session_user: 'veriq_api_control_plane',
              },
            ],
          };
        }
        if (/FROM public\.users/i.test(text)) {
          return {
            rows: [
              {
                id: '01950000-0000-7000-8000-000000000010',
                display_name: 'Ada Lovelace',
                status: 'active',
              },
            ],
          };
        }
        if (/FROM public\.organizations/i.test(text) && !/INSERT INTO/i.test(text)) {
          return { rows: [] };
        }
        if (/INSERT INTO public\.organizations/i.test(text)) {
          return {
            rows: [
              {
                id: orgId,
                slug: 'dev-0195000000007000',
                name: 'Ada Workspace',
                status: 'active',
                plan_tier: 'pilot',
                rate_limit_rpm: 60,
                burst_limit: 15,
                concurrency_limit: 5,
                daily_quota: 500,
                monthly_unit_quota: 30000,
                created_at: nowIso,
                updated_at: nowIso,
              },
            ],
          };
        }
        if (/FROM public\.organization_members/i.test(text) && !/INSERT INTO/i.test(text)) {
          return { rows: [] };
        }
        if (/INSERT INTO public\.organization_members/i.test(text)) {
          return {
            rows: [
              {
                id: memberId,
                organization_id: orgId,
                user_id: '01950000-0000-7000-8000-000000000010',
                display_name: 'Ada Lovelace',
                role: 'owner',
                status: 'active',
                created_at: nowIso,
                updated_at: nowIso,
              },
            ],
          };
        }
        if (/FROM public\.api_consumers/i.test(text) && !/INSERT INTO/i.test(text)) {
          if (/ORDER BY created_at DESC/i.test(text)) {
            return {
              rows: [
                {
                  id: testConsumerId,
                  organization_id: orgId,
                  name: 'Default Test Consumer',
                  environment: 'test',
                  status: 'active',
                  description: 'Self-service test API consumer',
                  created_at: nowIso,
                  updated_at: nowIso,
                },
                {
                  id: liveConsumerId,
                  organization_id: orgId,
                  name: 'Default Live Consumer',
                  environment: 'live',
                  status: 'active',
                  description: 'Self-service production API consumer',
                  created_at: nowIso,
                  updated_at: nowIso,
                },
              ],
            };
          }
          return { rows: [] };
        }
        if (/INSERT INTO public\.api_consumers/i.test(text)) {
          const envVal = params?.[3] === 'live' ? 'live' : 'test';
          return {
            rows: [
              {
                id: envVal === 'live' ? liveConsumerId : testConsumerId,
                organization_id: orgId,
                name: envVal === 'live' ? 'Default Live Consumer' : 'Default Test Consumer',
                environment: envVal,
                status: 'active',
                description: 'Auto-provisioned consumer',
                created_at: nowIso,
                updated_at: nowIso,
              },
            ],
          };
        }
        return { rows: [] };
      },
      release: () => undefined,
    };

    const mockAdapter = {
      query: mockClient.query,
      transaction: async (fn: (client: typeof mockClient) => Promise<unknown>) => fn(mockClient),
      isAdapterClosed: () => false,
      healthCheck: async () => true,
      close: async () => undefined,
    } as unknown as PostgresNodeAdapter;

    const store = createUserIdentityStore({
      controlPlaneAdapter: mockAdapter,
      enforceControlPlaneRoleVerification: true,
      getEnv: () => buildOfflineEnv({ VERIQ_STORAGE_BACKEND: 'postgres' }),
    });

    const result = await store.provisionPersonalDeveloperWorkspace({
      userId: '01950000-0000-7000-8000-000000000010',
      displayName: 'Ada Lovelace',
    });

    assert.equal(result.created, true);
    assert.equal(result.organization.id, orgId);
    assert.equal(result.membership.role, 'owner');
    assert.equal(result.consumers.length, 2);

    // Role 008 compliance: NEVER acquire FOR SHARE / FOR UPDATE locks on organizations or api_consumers
    for (const sql of executedSql) {
      if (/\borganizations\b|\bapi_consumers\b/i.test(sql)) {
        assert.equal(
          /\bFOR\s+(SHARE|UPDATE|KEY\s+SHARE|NO\s+KEY\s+UPDATE)\b/i.test(sql),
          false,
          `Disallowed row lock found on Role 008 restricted table: ${sql}`
        );
      }
    }
  });

  it('supports end-to-end self-service key lifecycle, RBAC, rotation, revocation, usage metering, and independent /api/v1/evidence/* calls without GEMINI_API_KEY', async () => {
    const srv = await startTempVeriqServer();
    try {
      const { baseUrl, runtime } = srv;

      // 1. Register Owner User (must still start with 0 org memberships)
      const ownerReg = await reqJson(baseUrl, '/api/auth/register', {
        method: 'POST',
        body: {
          email: 'owner.phase5c@example.org',
          password: 'StrongPassword#2027',
          displayName: 'Owner Researcher',
        },
      });
      assert.equal(ownerReg.status, 201);
      const ownerCookie = extractCookiePair(ownerReg.setCookies, 'veriq_user_sid');
      assert.ok(ownerCookie);

      const initialOrgs = await reqJson(baseUrl, '/api/me/organizations', {
        cookie: ownerCookie,
      });
      assert.equal(initialOrgs.status, 200);
      assert.deepEqual(initialOrgs.body.organizations, []);

      // 2. Unauthenticated /api/v1/keys rejects with structured error envelope
      const unauthKeys = await reqJson(baseUrl, '/api/v1/keys');
      assert.equal(unauthKeys.status, 401);
      assert.equal(unauthKeys.body.ok, false);
      assert.equal(unauthKeys.body.code, 'UNAUTHENTICATED');

      // 3. CSRF header missing rejects on /api/me/developer-workspace and /api/v1/keys
      const missingCsrfWorkspace = await reqJson(baseUrl, '/api/me/developer-workspace', {
        method: 'POST',
        cookie: ownerCookie,
        csrf: false,
        body: { name: 'Lab Workspace' },
      });
      assert.equal(missingCsrfWorkspace.status, 403);
      assert.equal(missingCsrfWorkspace.body.code, 'CSRF_VALIDATION_FAILED');

      // 4. Auto-provisioning workspace via POST /api/v1/keys when user has 0 orgs
      const issuedRes = await reqJson(baseUrl, '/api/v1/keys', {
        method: 'POST',
        cookie: ownerCookie,
        body: {
          label: 'Primary Research CI Key',
          environment: 'test',
          scopes: ['evidence:verify', 'evidence:extract', 'evidence:read'],
        },
      });
      assert.equal(issuedRes.status, 201);
      assert.equal(issuedRes.body.ok, true);
      assert.ok(issuedRes.body.meta?.correlationId);
      const apiKeyV1: string = issuedRes.body.data.apiKey;
      const credV1 = issuedRes.body.data.credential;
      const orgId: string = issuedRes.body.data.organizationId;
      assert.match(apiKeyV1, /^veriq_test_[A-Za-z0-9_-]{8,32}\.[A-Za-z0-9_-]{32,128}$/);
      assert.equal(credV1.label, 'Primary Research CI Key');
      assert.equal(credV1.environment, 'test');

      // Calling POST /api/me/developer-workspace again is idempotent (returns 200 created: false)
      const secondWorkspace = await reqJson(baseUrl, '/api/me/developer-workspace', {
        method: 'POST',
        cookie: ownerCookie,
        body: {},
      });
      assert.equal(secondWorkspace.status, 200);
      assert.equal(secondWorkspace.body.created, false);
      assert.equal(secondWorkspace.body.organization.id, orgId);

      // 5. GET /api/v1/keys never exposes secretHmacSha256 or plaintext apiKey
      const listKeysRes = await reqJson(baseUrl, '/api/v1/keys', {
        cookie: ownerCookie,
      });
      assert.equal(listKeysRes.status, 200);
      assert.equal(listKeysRes.body.ok, true);
      assert.equal(listKeysRes.body.data.total, 1);
      const serializedList = JSON.stringify(listKeysRes.body);
      assert.equal(serializedList.includes(apiKeyV1), false);
      assert.equal(serializedList.includes('secretHmacSha256'), false);

      // 6. PATCH /api/v1/keys/:id renames key
      const renameRes = await reqJson(baseUrl, `/api/v1/keys/${credV1.id}`, {
        method: 'PATCH',
        cookie: ownerCookie,
        body: { label: 'Renamed Research Key' },
      });
      assert.equal(renameRes.status, 200);
      assert.equal(renameRes.body.ok, true);
      assert.equal(renameRes.body.data.credential.label, 'Renamed Research Key');

      // 7. Register a second unrelated user -> cross-tenant IDOR attempt returns 404
      const otherReg = await reqJson(baseUrl, '/api/auth/register', {
        method: 'POST',
        body: {
          email: 'other.phase5c@example.org',
          password: 'OtherPassword#2027',
          displayName: 'Other User',
        },
      });
      assert.equal(otherReg.status, 201);
      const otherCookie = extractCookiePair(otherReg.setCookies, 'veriq_user_sid');
      const idorRename = await reqJson(baseUrl, `/api/v1/keys/${credV1.id}`, {
        method: 'PATCH',
        cookie: otherCookie,
        body: { label: 'Hijacked' },
      });
      assert.equal(idorRename.status, 404);
      assert.equal(idorRename.body.code, 'API_CREDENTIAL_NOT_FOUND');

      // 8. Independent Evidence Engine execution with X-API-Key and GEMINI_API_KEY unset
      const extractRes = await reqJson(baseUrl, '/api/v1/evidence/claims/extract', {
        method: 'POST',
        headers: { 'X-API-Key': apiKeyV1 },
        body: {
          claim: 'WHO recommends oral rehydration therapy for acute diarrhea.',
          language: 'en',
        },
      });
      assert.equal(extractRes.status, 200);
      assert.equal(extractRes.body.ok, true);
      assert.ok(extractRes.body.data.normalizedText.includes('oral rehydration'));

      // Verify Bearer token works cleanly on /api/v1/evidence/verify
      const verifyRes = await reqJson(baseUrl, '/api/v1/evidence/verify', {
        method: 'POST',
        headers: { Authorization: `Bearer ${apiKeyV1}` },
        body: {
          claim: 'WHO recommends oral rehydration therapy for acute diarrhea.',
          language: 'en',
        },
      });
      assert.equal(verifyRes.status, 200);
      assert.equal(verifyRes.body.ok, true);
      assert.ok(verifyRes.body.data.verificationStatus);
      assert.ok(verifyRes.body.data.id);
      assert.ok(verifyRes.headers.get('x-veriq-ratelimit-limit'));

      // Developer portal overview & usage via API key
      const devOverviewRes = await reqJson(baseUrl, '/api/v1/developer', {
        headers: { 'X-API-Key': apiKeyV1 },
      });
      assert.equal(devOverviewRes.status, 200);
      assert.equal(devOverviewRes.body.ok, true);
      assert.equal(devOverviewRes.body.data.authMode, 'api_key');
      assert.equal(devOverviewRes.body.data.evidenceEngine.geminiRequired, false);

      const devUsageRes = await reqJson(baseUrl, '/api/v1/developer/usage', {
        headers: { 'X-API-Key': apiKeyV1 },
      });
      assert.equal(devUsageRes.status, 200);
      assert.equal(devUsageRes.body.ok, true);
      assert.ok(devUsageRes.body.data.usage.totalRequests >= 2);
      assert.ok(devUsageRes.body.data.usage.byCredential[credV1.id].requests >= 2);

      // Usage endpoint under /api/me also exposes org metrics
      const meUsageRes = await reqJson(
        baseUrl,
        `/api/me/organizations/${orgId}/usage?environment=test`,
        { cookie: ownerCookie }
      );
      assert.equal(meUsageRes.status, 200);
      assert.ok(meUsageRes.body.usage.totalRequests >= 2);

      // 9. Rotation with grace period keeps old key working; immediate rotation invalidates old key
      const rotateGraceRes = await reqJson(baseUrl, `/api/v1/keys/${credV1.id}/rotate`, {
        method: 'POST',
        cookie: ownerCookie,
        body: { gracePeriodSec: 3600 },
      });
      assert.equal(rotateGraceRes.status, 201);
      const apiKeyV2: string = rotateGraceRes.body.data.apiKey;
      const credV2 = rotateGraceRes.body.data.credential;
      assert.equal(rotateGraceRes.body.data.previous.status, 'rotating');

      // Both v1 (grace) and v2 (active) authenticate on /api/v1/developer
      const checkOldDuringGrace = await reqJson(baseUrl, '/api/v1/developer', {
        headers: { 'X-API-Key': apiKeyV1 },
      });
      assert.equal(checkOldDuringGrace.status, 200);
      const checkNewDuringGrace = await reqJson(baseUrl, '/api/v1/developer', {
        headers: { 'X-API-Key': apiKeyV2 },
      });
      assert.equal(checkNewDuringGrace.status, 200);

      // Immediate rotation (gracePeriodSec: 0) revokes v2 immediately
      const rotateImmediateRes = await reqJson(baseUrl, `/api/v1/keys/${credV2.id}/rotate`, {
        method: 'POST',
        cookie: ownerCookie,
        body: { gracePeriodSec: 0 },
      });
      assert.equal(rotateImmediateRes.status, 201);
      const apiKeyV3: string = rotateImmediateRes.body.data.apiKey;
      const credV3 = rotateImmediateRes.body.data.credential;

      const checkOldAfterImmediate = await reqJson(baseUrl, '/api/v1/developer', {
        headers: { 'X-API-Key': apiKeyV2 },
      });
      assert.equal(checkOldAfterImmediate.status, 401);

      const checkNewAfterImmediate = await reqJson(baseUrl, '/api/v1/developer', {
        headers: { 'X-API-Key': apiKeyV3 },
      });
      assert.equal(checkNewAfterImmediate.status, 200);

      // 10. DELETE /api/v1/keys/:id revokes v3 immediately
      const revokeRes = await reqJson(baseUrl, `/api/v1/keys/${credV3.id}`, {
        method: 'DELETE',
        cookie: ownerCookie,
        body: { reason: 'End of automated verification' },
      });
      assert.equal(revokeRes.status, 200);
      assert.equal(revokeRes.body.data.credential.status, 'revoked');
      assert.equal(
        revokeRes.body.data.credential.revocationReason,
        'End of automated verification'
      );

      const checkRevoked = await reqJson(baseUrl, '/api/v1/developer', {
        headers: { 'X-API-Key': apiKeyV3 },
      });
      assert.equal(checkRevoked.status, 401);

      // 11. Scope & Role RBAC: restricted scopes and viewer/developer permissions
      const limitedKeyRes = await reqJson(baseUrl, '/api/v1/keys', {
        method: 'POST',
        cookie: ownerCookie,
        body: {
          organizationId: orgId,
          label: 'Extract-Only Key',
          environment: 'test',
          scopes: ['evidence:extract'],
        },
      });
      assert.equal(limitedKeyRes.status, 201);
      const limitedKey: string = limitedKeyRes.body.data.apiKey;

      const deniedVerify = await reqJson(baseUrl, '/api/v1/evidence/verify', {
        method: 'POST',
        headers: { 'X-API-Key': limitedKey },
        body: { claim: 'Sample verifiable claim', language: 'en' },
      });
      assert.equal(deniedVerify.status, 403);
      assert.equal(deniedVerify.body.code, 'INSUFFICIENT_API_SCOPE');

      const deniedDevUsage = await reqJson(baseUrl, '/api/v1/developer/usage', {
        headers: { 'X-API-Key': limitedKey },
      });
      assert.equal(deniedDevUsage.status, 403);
      assert.equal(deniedDevUsage.body.code, 'INSUFFICIENT_API_SCOPE');

      // Add a viewer user & developer user to verify RBAC isolation
      const viewerReg = await reqJson(baseUrl, '/api/auth/register', {
        method: 'POST',
        body: {
          email: 'viewer.phase5c@example.org',
          password: 'ViewerPassword#2027',
          displayName: 'Org Viewer',
        },
      });
      const viewerCookie = extractCookiePair(viewerReg.setCookies, 'veriq_user_sid');
      const devReg = await reqJson(baseUrl, '/api/auth/register', {
        method: 'POST',
        body: {
          email: 'dev.phase5c@example.org',
          password: 'DeveloperPassword#2027',
          displayName: 'Org Developer',
        },
      });
      const devCookie = extractCookiePair(devReg.setCookies, 'veriq_user_sid');

      await runtime.userIdentityStore.upsertOrganizationMember({
        organizationId: orgId,
        userId: viewerReg.body.user.id,
        displayName: 'Org Viewer',
        role: 'viewer',
        status: 'active',
      });
      await runtime.userIdentityStore.upsertOrganizationMember({
        organizationId: orgId,
        userId: devReg.body.user.id,
        displayName: 'Org Developer',
        role: 'developer',
        status: 'active',
      });

      const viewerCreateAttempt = await reqJson(baseUrl, '/api/v1/keys', {
        method: 'POST',
        cookie: viewerCookie,
        body: {
          organizationId: orgId,
          label: 'Should Fail',
          environment: 'test',
        },
      });
      assert.equal(viewerCreateAttempt.status, 403);
      assert.equal(viewerCreateAttempt.body.code, 'INSUFFICIENT_ROLE');

      // Developer creates own key and only sees own usage in /api/me/organizations/:id/usage
      const devCreateRes = await reqJson(baseUrl, '/api/v1/keys', {
        method: 'POST',
        cookie: devCookie,
        body: {
          organizationId: orgId,
          label: 'Developer Own Key',
          environment: 'test',
        },
      });
      assert.equal(devCreateRes.status, 201);
      const devCredId = devCreateRes.body.data.credential.id;

      const devUsageCheck = await reqJson(
        baseUrl,
        `/api/me/organizations/${orgId}/usage?environment=test`,
        { cookie: devCookie }
      );
      assert.equal(devUsageCheck.status, 200);
      assert.equal(devUsageCheck.body.usage.byCredential[credV1.id], undefined);
      // Developer cannot rename owner's key (returns 404 to prevent IDOR existence leaks)
      const devRenameOther = await reqJson(baseUrl, `/api/v1/keys/${limitedKeyRes.body.data.credential.id}`, {
        method: 'PATCH',
        cookie: devCookie,
        body: { label: 'Cross-dev rename' },
      });
      assert.equal(devRenameOther.status, 404);
      assert.equal(devRenameOther.body.code, 'API_CREDENTIAL_NOT_FOUND');
      // Developer CAN rename own key
      const devRenameOwn = await reqJson(baseUrl, `/api/v1/keys/${devCredId}`, {
        method: 'PATCH',
        cookie: devCookie,
        body: { label: 'Developer Updated Key' },
      });
      assert.equal(devRenameOwn.status, 200);
    } finally {
      await srv.cleanup();
    }
  });

  it('fails closed on API key verification and creation when VERIQ_API_KEY_PEPPER is missing', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-phase5c-nopepper-'));
    const sqlitePath = path.join(tempDir, 'veriq_phase5c_nopepper.sqlite3');
    const mutableEnv: NodeJS.ProcessEnv = buildOfflineEnv();
    const evidenceEngine = createEvidenceIntelligenceService({
      providerAdapters: makeOfflineProviderAdapters(),
    });
    const runtime = await createVeriqApp({
      sqlitePath,
      skipFrontendMiddleware: true,
      evidenceEngine,
      getEnv: () => mutableEnv,
    });
    const server = http.createServer(runtime.app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    assert(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const reg = await reqJson(baseUrl, '/api/auth/register', {
        method: 'POST',
        body: {
          email: 'nopepper@example.org',
          password: 'NoPepperPassword#2027',
          displayName: 'No Pepper User',
        },
      });
      assert.equal(reg.status, 201);
      const cookie = extractCookiePair(reg.setCookies, 'veriq_user_sid');

      // Issue a valid credential while pepper is present
      const issued = await reqJson(baseUrl, '/api/v1/keys', {
        method: 'POST',
        cookie,
        body: { label: 'Existing Key', environment: 'test' },
      });
      assert.equal(issued.status, 201);
      const issuedKey: string = issued.body.data.apiKey;

      // Remove pepper -> both key creation and runtime verification fail closed with 503 API_AUTH_PEPPER_UNAVAILABLE
      delete mutableEnv.VERIQ_API_KEY_PEPPER;

      const createFail = await reqJson(baseUrl, '/api/v1/keys', {
        method: 'POST',
        cookie,
        body: { label: 'Blocked Without Pepper', environment: 'test' },
      });
      assert.equal(createFail.status, 503);
      assert.equal(createFail.body.code, 'API_AUTH_PEPPER_UNAVAILABLE');

      const authFail = await reqJson(baseUrl, '/api/v1/developer', {
        headers: { 'X-API-Key': issuedKey },
      });
      assert.equal(authFail.status, 503);
      assert.equal(authFail.body.code, 'API_AUTH_PEPPER_UNAVAILABLE');
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
      await runtime.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('validates security environment pepper flag and global rate-limit exclusions', () => {
    const configured = validateSecurityEnvironment(
      buildOfflineEnv({ VERIQ_API_KEY_PEPPER: TEST_PEPPER })
    );
    assert.equal(configured.apiKeyPepperConfigured, true);

    const missing = validateSecurityEnvironment(
      buildOfflineEnv({ VERIQ_API_KEY_PEPPER: undefined })
    );
    assert.equal(missing.apiKeyPepperConfigured, false);

    assert.equal(isGlobalApiLimiterExcludedPath('/api/v1/keys'), true);
    assert.equal(isGlobalApiLimiterExcludedPath('/v1/keys/abc'), true);
    assert.equal(isGlobalApiLimiterExcludedPath('/api/v1/developer/usage'), true);
    assert.equal(isGlobalApiLimiterExcludedPath('/v1/developer'), true);
    assert.equal(isGlobalApiLimiterExcludedPath('/api/v1/evidence/verify'), false);
  });

  it('unwraps /api/v1 envelopes and renders UserApiKeysSection & AccountDashboardView cleanly', () => {
    const wrapped = unwrapApiEnvelope<{ total: number }>({
      ok: true,
      data: { total: 42 },
      meta: { correlationId: 'corr-1' },
    });
    assert.deepEqual(wrapped, { total: 42 });

    const legacy = unwrapApiEnvelope<{ user: string }>({ user: 'legacy-ok' });
    assert.deepEqual(legacy, { user: 'legacy-ok' });

    const zeroOrgHtml = renderToStaticMarkup(
      React.createElement(UserApiKeysSection, {
        uiLanguage: 'en',
        organizations: [],
        organizationsLoaded: true,
        onWorkspaceCreated: () => undefined,
        onSessionExpired: () => undefined,
        onToast: () => undefined,
      })
    );
    assert.match(zeroOrgHtml, /Create Personal Developer Workspace/);

    const sampleOrg: UserOrganizationMembershipItem = {
      organization: {
        id: '01950000-0000-7000-8000-000000000111',
        slug: 'personal-sample',
        name: 'Personal Developer Workspace',
        status: 'active',
        planTier: 'pilot',
        rateLimitRpm: 60,
        burstLimit: 15,
        concurrencyLimit: 5,
        dailyQuota: 500,
        monthlyUnitQuota: 30000,
        createdAt: '2027-01-01T00:00:00.000Z',
        updatedAt: '2027-01-01T00:00:00.000Z',
      },
      membership: {
        id: '01950000-0000-7000-8000-000000000222',
        organizationId: '01950000-0000-7000-8000-000000000111',
        userId: '01950000-0000-7000-8000-000000000333',
        displayName: 'Test Researcher',
        role: 'owner',
        status: 'active',
        createdAt: '2027-01-01T00:00:00.000Z',
        updatedAt: '2027-01-01T00:00:00.000Z',
      },
      permissions: {
        canReadOrg: true,
        canReadConsumers: true,
        listKeysScope: 'org_user_owned',
        canCreateKeys: true,
        manageKeysScope: 'org_user_owned',
      },
    };

    const sampleCred: UserOwnedApiCredentialSummary = {
      id: '01950000-0000-7000-8000-000000000444',
      organizationId: sampleOrg.organization.id,
      consumerId: '01950000-0000-7000-8000-000000000555',
      environment: 'test',
      publicKeyId: 'pub12345',
      keyPrefix: 'veriq_test_pub12345',
      pepperVersion: 1,
      scopes: ['evidence:verify', 'evidence:read'],
      status: 'active',
      ownerUserId: sampleOrg.membership.userId,
      createdByUserId: sampleOrg.membership.userId,
      createdByActorKind: 'registered_user',
      label: 'Verification Worker',
      rotatedFromId: null,
      graceExpiresAt: null,
      expiresAt: null,
      revokedAt: null,
      revocationReason: null,
      lastUsedAt: '2027-01-01T00:00:00.000Z',
      createdAt: '2027-01-01T00:00:00.000Z',
      updatedAt: '2027-01-01T00:00:00.000Z',
    };

    const dashboardHtml = renderToStaticMarkup(
      React.createElement(AccountDashboardView, {
        uiLanguage: 'en',
        user: {
          id: sampleOrg.membership.userId!,
          email: 'researcher@example.org',
          emailVerifiedAt: null,
          displayName: 'Test Researcher',
          status: 'active',
          lastLoginAt: null,
          createdAt: '2027-01-01T00:00:00.000Z',
          updatedAt: '2027-01-01T00:00:00.000Z',
        },
        session: null,
        onUserUpdated: () => undefined,
        onSessionUpdated: () => undefined,
        onLoggedOut: () => undefined,
        onSessionExpired: () => undefined,
        onBack: () => undefined,
        onToast: () => undefined,
        initialDashboardState: {
          organizations: [sampleOrg],
          organizationsLoaded: true,
          sessions: [],
          sessionsLoaded: true,
        },
        initialApiKeysSectionState: {
          selectedOrgId: sampleOrg.organization.id,
          apiKeys: [sampleCred],
          usage: {
            organizationId: sampleOrg.organization.id,
            environment: 'test',
            totalRequests: 17,
            totalUnits: 29,
            errorCount: 1,
            byEndpoint: {
              '/api/v1/evidence/verify': { requests: 17, units: 29, errors: 1 },
            },
            byCredential: {
              [sampleCred.id]: { requests: 17, units: 29, errors: 1 },
            },
            lastRequestAt: '2027-01-01T00:00:00.000Z',
            billingStatus: 'PENDING',
          },
          oneTimeKey: {
            apiKey: 'revealed-once-token',
            keyPrefix: 'veriq_test_pub12345',
            warning: 'Store this key securely now.',
            label: 'Verification Worker',
          },
          showQuickstart: true,
        },
      })
    );

    assert.match(dashboardHtml, /API Keys &amp; Developer Platform/);
    assert.match(dashboardHtml, /Verification Worker/);
    assert.match(dashboardHtml, /veriq_test_pub12345\.\.\./);
    assert.match(dashboardHtml, /Save your API key now/);
    assert.match(dashboardHtml, /revealed-once-token/);
    assert.match(dashboardHtml, /Rename/);
    assert.match(dashboardHtml, /Rotate/);
    assert.match(dashboardHtml, /Revoke/);
    assert.match(dashboardHtml, /\$VERIQ_API_KEY/);
    assert.match(dashboardHtml, /\/api\/v1\/evidence\/verify/);
  });

  it('provisions missing default test consumer idempotently for an existing org and completes API key issuance end-to-end', async () => {
    const srv = await startTempVeriqServer();
    try {
      const { baseUrl, runtime } = srv;

      // Register org owner, viewer, and unrelated outside user
      const ownerReg = await reqJson(baseUrl, '/api/auth/register', {
        method: 'POST',
        body: {
          email: 'owner.missingconsumer@example.org',
          password: 'OwnerPassword#2027',
          displayName: 'Org Owner',
        },
      });
      assert.equal(ownerReg.status, 201);
      const ownerCookie = extractCookiePair(ownerReg.setCookies, 'veriq_user_sid');

      const viewerReg = await reqJson(baseUrl, '/api/auth/register', {
        method: 'POST',
        body: {
          email: 'viewer.missingconsumer@example.org',
          password: 'ViewerPassword#2027',
          displayName: 'Org Viewer',
        },
      });
      assert.equal(viewerReg.status, 201);
      const viewerCookie = extractCookiePair(viewerReg.setCookies, 'veriq_user_sid');

      const outsiderReg = await reqJson(baseUrl, '/api/auth/register', {
        method: 'POST',
        body: {
          email: 'outsider.missingconsumer@example.org',
          password: 'OutsiderPassword#2027',
          displayName: 'Outsider',
        },
      });
      assert.equal(outsiderReg.status, 201);
      const outsiderCookie = extractCookiePair(outsiderReg.setCookies, 'veriq_user_sid');

      // Existing active org with ZERO api_consumers
      const org = await runtime.userIdentityStore.createOrganization({
        slug: 'existing-no-consumer-org',
        name: 'Existing Org Without Consumers',
        planTier: 'pilot',
      });
      await runtime.userIdentityStore.upsertOrganizationMember({
        organizationId: org.id,
        userId: ownerReg.body.user.id,
        displayName: 'Org Owner',
        role: 'owner',
        status: 'active',
      });
      await runtime.userIdentityStore.upsertOrganizationMember({
        organizationId: org.id,
        userId: viewerReg.body.user.id,
        displayName: 'Org Viewer',
        role: 'viewer',
        status: 'active',
      });

      const initialConsumers = await reqJson(
        baseUrl,
        `/api/me/organizations/${org.id}/consumers`,
        { cookie: ownerCookie }
      );
      assert.equal(initialConsumers.status, 200);
      assert.deepEqual(initialConsumers.body.consumers, []);

      // Security checks: missing CSRF -> 403, untrusted claim -> 400, viewer -> 403, cross-org -> 404
      const noCsrf = await reqJson(
        baseUrl,
        `/api/me/organizations/${org.id}/consumers/default`,
        {
          method: 'POST',
          cookie: ownerCookie,
          csrf: false,
          body: { environment: 'test' },
        }
      );
      assert.equal(noCsrf.status, 403);
      assert.equal(noCsrf.body.code, 'CSRF_VALIDATION_FAILED');

      const forgedClaim = await reqJson(
        baseUrl,
        `/api/me/organizations/${org.id}/consumers/default`,
        {
          method: 'POST',
          cookie: ownerCookie,
          body: { environment: 'test', status: 'active' },
        }
      );
      assert.equal(forgedClaim.status, 400);

      const viewerAttempt = await reqJson(
        baseUrl,
        `/api/me/organizations/${org.id}/consumers/default`,
        {
          method: 'POST',
          cookie: viewerCookie,
          body: { environment: 'test' },
        }
      );
      assert.equal(viewerAttempt.status, 403);
      assert.equal(viewerAttempt.body.code, 'INSUFFICIENT_ROLE');

      const outsiderAttempt = await reqJson(
        baseUrl,
        `/api/me/organizations/${org.id}/consumers/default`,
        {
          method: 'POST',
          cookie: outsiderCookie,
          body: { environment: 'test' },
        }
      );
      assert.equal(outsiderAttempt.status, 404);
      assert.equal(outsiderAttempt.body.code, 'ORGANIZATION_NOT_FOUND');

      // Authorized owner provisions default test consumer
      const firstProvision = await reqJson(
        baseUrl,
        `/api/me/organizations/${org.id}/consumers/default`,
        {
          method: 'POST',
          cookie: ownerCookie,
          body: { environment: 'test' },
        }
      );
      assert.equal(firstProvision.status, 200);
      const consumer1 = firstProvision.body.consumer;
      assert.equal(consumer1.organizationId, org.id);
      assert.equal(consumer1.environment, 'test');
      assert.equal(consumer1.status, 'active');

      // Idempotency: second call returns the SAME consumer ID and does not duplicate rows
      const secondProvision = await reqJson(
        baseUrl,
        `/api/me/organizations/${org.id}/consumers/default`,
        {
          method: 'POST',
          cookie: ownerCookie,
          body: { environment: 'test' },
        }
      );
      assert.equal(secondProvision.status, 200);
      assert.equal(secondProvision.body.consumer.id, consumer1.id);

      const afterConsumers = await reqJson(
        baseUrl,
        `/api/me/organizations/${org.id}/consumers`,
        { cookie: ownerCookie }
      );
      assert.equal(afterConsumers.status, 200);
      assert.equal(afterConsumers.body.consumers.length, 1);
      assert.equal(afterConsumers.body.consumers[0].id, consumer1.id);

      // End-to-end API key creation using the newly provisioned active test consumer
      const createdKey = await reqJson(
        baseUrl,
        `/api/me/organizations/${org.id}/api-keys`,
        {
          method: 'POST',
          cookie: ownerCookie,
          body: {
            consumerId: consumer1.id,
            environment: 'test',
            label: 'Provisioned Test Key',
            scopes: ['evidence:extract', 'evidence:read'],
          },
        }
      );
      assert.equal(createdKey.status, 201);
      assert.equal(createdKey.headers.get('cache-control'), 'no-store');
      const apiKey: string = createdKey.body.apiKey;
      assert.match(apiKey, /^veriq_test_[A-Za-z0-9_-]{8,32}\.[A-Za-z0-9_-]{32,128}$/);
      assert.equal(createdKey.body.credential.consumerId, consumer1.id);
      assert.equal(createdKey.body.credential.organizationId, org.id);
      assert.equal(createdKey.body.credential.environment, 'test');

      // Secret is never returned in metadata listing
      const listKeys = await reqJson(
        baseUrl,
        `/api/me/organizations/${org.id}/api-keys`,
        { cookie: ownerCookie }
      );
      assert.equal(listKeys.status, 200);
      assert.equal(listKeys.body.apiKeys.length, 1);
      assert.equal(JSON.stringify(listKeys.body).includes(apiKey), false);

      // Newly issued key authenticates against /api/v1/evidence/claims/extract
      const extractRes = await reqJson(baseUrl, '/api/v1/evidence/claims/extract', {
        method: 'POST',
        headers: { 'X-API-Key': apiKey },
        body: {
          claim: 'Oral rehydration therapy reduces severe dehydration risk.',
          language: 'en',
        },
      });
      assert.equal(extractRes.status, 200);
      assert.equal(extractRes.body.ok, true);
    } finally {
      await srv.cleanup();
    }
  });
});
