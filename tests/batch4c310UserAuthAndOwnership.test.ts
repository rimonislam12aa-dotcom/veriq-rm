import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import express from 'express';
import { hashAdminPassword, signAdminToken } from '../server/adminAuth.js';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import { createApiKeyAuthService, parseApiKeyString } from '../server/services/api/apiAuth.js';
import { createApiCredentialStore } from '../server/services/api/apiTenantStore.js';
import { createApiCredentialAdminRouter } from '../server/services/api/apiCredentialRoutes.js';
import {
  createUserApiKeysRouter,
  createUserAuthRouter,
} from '../server/services/api/userApiKeyRoutes.js';
import { createPhase2Store } from '../server/phase2Db.js';
import { createOrganizationMembershipService } from '../server/services/organizationMembershipService.js';
import {
  buildUserAuthCookieHeader,
  createUserAuthService,
  hashUserPassword,
  USER_AUTH_COOKIE_NAME,
  verifyUserPassword,
} from '../server/services/userAuthService.js';
import {
  ControlPlaneRoleError,
  createUserIdentityStore,
  PostgresUserIdentityStore,
  resolveControlPlaneRequiredDbRole,
  SqliteUserIdentityStore,
  verifyPostgresControlPlaneRoleIdentity,
} from '../server/services/userIdentityStore.js';

const TEST_PEPPER = 'veriq_test_pepper_batch_4c310_secret_value_min_32_chars_ok';
const TEST_JWT_SECRET = 'veriq_test_jwt_secret_batch_4c310_value_min_32_chars_ok';

function makeTestEnv(overrides?: Record<string, string | undefined>): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_API_KEY_PEPPER: TEST_PEPPER,
    VERIQ_API_KEY_PEPPER_VERSION: '1',
    ADMIN_USERNAME: 'admin_tester',
    ADMIN_PASSWORD_HASH: hashAdminPassword('StrongAdminPass!234'),
    JWT_SECRET: TEST_JWT_SECRET,
    JWT_EXPIRES_IN_SEC: '900',
    ...overrides,
  };
}

function extractCookieValue(setCookieHeaders: string[], name: string): string | null {
  for (const header of setCookieHeaders) {
    const first = header.split(';')[0] ?? '';
    const eq = first.indexOf('=');
    if (eq <= 0) continue;
    if (first.slice(0, eq).trim() === name) {
      return decodeURIComponent(first.slice(eq + 1).trim());
    }
  }
  return null;
}

async function withServer(
  app: express.Express,
  fn: (baseUrl: string) => Promise<void>
): Promise<void> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function jsonReq(
  baseUrl: string,
  reqPath: string,
  options?: {
    method?: string;
    body?: unknown;
    headers?: Record<string, string>;
    cookie?: string;
  }
): Promise<{
  status: number;
  body: Record<string, unknown>;
  headers: Headers;
  setCookies: string[];
}> {
  const method = options?.method ?? 'GET';
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(method !== 'GET' ? { 'Content-Type': 'application/json', 'X-Requested-With': 'veriq-client' } : {}),
    ...(options?.headers ?? {}),
  };
  if (options?.cookie) {
    headers.Cookie = options.cookie;
  }
  const res = await fetch(`${baseUrl}${reqPath}`, {
    method,
    headers,
    body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const setCookies =
    typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : res.headers.get('set-cookie')
        ? [res.headers.get('set-cookie')!]
        : [];
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, body, headers: res.headers, setCookies };
}

function createHarness(options?: {
  envOverrides?: Record<string, string | undefined>;
  allowAdminCredentialManagement?: boolean;
  clock?: () => number;
  lockoutMaxAttempts?: number;
}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-4c310-'));
  const phase2DbPath = path.join(tmpDir, 'phase2.sqlite');
  const db = new DatabaseSync(':memory:', { enableForeignKeyConstraints: true });
  const env = makeTestEnv(options?.envOverrides);
  const getEnv = () => env;
  const userStore = new SqliteUserIdentityStore(db);
  const adminCredStore = createApiCredentialStore({ sqliteDb: db, getEnv });
  const phase2Store = createPhase2Store({ sqlitePath: phase2DbPath, getEnv });
  const authService = createUserAuthService({
    store: userStore,
    getEnv,
    now: options?.clock,
    lockoutMaxAttempts: options?.lockoutMaxAttempts ?? 5,
  });
  const membershipService = createOrganizationMembershipService({
    store: userStore,
    allowAdminCredentialManagement: options?.allowAdminCredentialManagement ?? false,
  });
  const apiKeyAuth = createApiKeyAuthService({
    credentialStore: adminCredStore,
    getEnv,
  });

  const app = express();
  app.use('/api/auth', express.json({ limit: '64kb' }), createUserAuthRouter({ authService }));
  app.use(
    '/api/me',
    express.json({ limit: '64kb' }),
    createUserApiKeysRouter({
      authService,
      membershipService,
      store: userStore,
      getEnv,
    })
  );
  app.use(
    '/api/admin/api-tenants',
    express.json({ limit: '64kb' }),
    createApiCredentialAdminRouter({
      adminStore: phase2Store,
      credentialStore: adminCredStore,
      getEnv,
    })
  );

  return {
    db,
    env,
    userStore,
    adminCredStore,
    phase2Store,
    authService,
    membershipService,
    apiKeyAuth,
    app,
    async close() {
      await userStore.close();
      await adminCredStore.close?.();
      await phase2Store.close();
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

describe('Batch 4C.3.10 — End-User Auth, Membership RBAC & API Key Ownership', () => {
  it('hashes and verifies passwords in Migration 015 compatible scrypt format', () => {
    const hash = hashUserPassword('CorrectHorseBatteryStaple!9');
    assert.match(hash, /^scrypt\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
    assert.equal(verifyUserPassword('CorrectHorseBatteryStaple!9', hash), true);
    assert.equal(verifyUserPassword('WrongPassword!9', hash), false);
    assert.equal(verifyUserPassword('CorrectHorseBatteryStaple!9', null), false);
    assert.equal(verifyUserPassword('CorrectHorseBatteryStaple!9', 'invalid$hash'), false);
  });

  it('validates registration, rejects duplicate email and untrusted claims, and creates no auto-org', async () => {
    const h = createHarness();
    try {
      await withServer(h.app, async (baseUrl) => {
        // Weak password
        const weak = await jsonReq(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: { email: 'alice@example.com', password: 'short', displayName: 'Alice' },
        });
        assert.equal(weak.status, 400);

        // Untrusted claim injection
        const injected = await jsonReq(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'alice@example.com',
            password: 'ValidPassword!123',
            displayName: 'Alice',
            role: 'owner',
          },
        });
        assert.equal(injected.status, 400);
        assert.equal(injected.body.code, 'UNTRUSTED_CLAIM_REJECTED');

        // Successful registration with mixed case/whitespace email
        const ok = await jsonReq(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: '  Alice@Example.COM ',
            password: 'ValidPassword!123',
            displayName: 'Alice Reporter',
          },
        });
        assert.equal(ok.status, 201);
        assert.equal(ok.headers.get('cache-control'), 'no-store');
        const user = ok.body.user as Record<string, unknown>;
        assert.equal(user.email, 'alice@example.com');
        assert.equal('passwordHash' in user, false);
        const setCookie = ok.setCookies.find((c) => c.startsWith(`${USER_AUTH_COOKIE_NAME}=`));
        assert(setCookie && setCookie.includes('HttpOnly') && setCookie.includes('Path=/api'));
        const sid = extractCookieValue(ok.setCookies, USER_AUTH_COOKIE_NAME);
        assert(sid);

        // Duplicate normalized email rejected
        const dup = await jsonReq(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'alice@example.com',
            password: 'AnotherValidPassword!1',
            displayName: 'Alice 2',
          },
        });
        assert.equal(dup.status, 409);
        assert.equal(dup.body.code, 'EMAIL_ALREADY_REGISTERED');

        // No auto-created organization on register
        const orgs = await jsonReq(baseUrl, '/api/me/organizations', {
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(sid)}`,
        });
        assert.equal(orgs.status, 200);
        assert.deepEqual(orgs.body.organizations, []);
      });
    } finally {
      await h.close();
    }
  });

  it('enforces login/logout, session expiry/revocation, ambiguous cookies, and anonymous cookie rejection', async () => {
    let nowMs = Date.parse('2026-12-30T00:00:00.000Z');
    const h = createHarness({ clock: () => nowMs });
    try {
      await withServer(h.app, async (baseUrl) => {
        const reg = await jsonReq(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'bob@example.com',
            password: 'BobStrongPassword!1',
            displayName: 'Bob Analyst',
          },
        });
        assert.equal(reg.status, 201);

        // Wrong email & wrong password both return generic 401
        const badEmail = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'nobody@example.com', password: 'BobStrongPassword!1' },
        });
        assert.equal(badEmail.status, 401);
        assert.equal(badEmail.body.code, 'INVALID_CREDENTIALS');

        const badPass = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'bob@example.com', password: 'WrongPassword!123' },
        });
        assert.equal(badPass.status, 401);
        assert.equal(badPass.body.code, 'INVALID_CREDENTIALS');

        // Login succeeds and issues a fresh session
        const login = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'bob@example.com', password: 'BobStrongPassword!1' },
        });
        assert.equal(login.status, 200);
        const sid = extractCookieValue(login.setCookies, USER_AUTH_COOKIE_NAME);
        assert(sid);

        // Anonymous veriq_history_sid must NOT authenticate /api/auth/session or /api/me/*
        const anonOnly = await jsonReq(baseUrl, '/api/auth/session', {
          cookie: `veriq_history_sid=${encodeURIComponent(sid)}`,
        });
        assert.equal(anonOnly.status, 401);

        const anonOrgs = await jsonReq(baseUrl, '/api/me/organizations', {
          cookie: `veriq_history_sid=${encodeURIComponent(sid)}`,
        });
        assert.equal(anonOrgs.status, 401);

        // Ambiguous duplicate cookies rejected
        const dupCookie = await jsonReq(baseUrl, '/api/auth/session', {
          cookie: `${USER_AUTH_COOKIE_NAME}=${sid}; ${USER_AUTH_COOKIE_NAME}=${sid}`,
        });
        assert.equal(dupCookie.status, 401);
        assert.equal(dupCookie.body.code, 'INVALID_SESSION');

        // Active session succeeds
        const sessOk = await jsonReq(baseUrl, '/api/auth/session', {
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(sid)}`,
        });
        assert.equal(sessOk.status, 200);
        assert.equal(sessOk.body.authenticated, true);

        // Password change revokes other sessions while keeping current session valid
        const regSid = extractCookieValue(reg.setCookies, USER_AUTH_COOKIE_NAME)!;
        const loginSessionId = (login.body.session as { id: string }).id;
        const userId = (login.body.user as { id: string }).id;
        await h.authService.changePassword({
          userId,
          currentPassword: 'BobStrongPassword!1',
          newPassword: 'BobNewPassword!234',
          keepSessionId: loginSessionId,
        });
        const oldRegCheck = await jsonReq(baseUrl, '/api/auth/session', {
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(regSid)}`,
        });
        assert.equal(oldRegCheck.status, 401);
        assert.equal(oldRegCheck.body.code, 'SESSION_REVOKED');
        const currentCheck = await jsonReq(baseUrl, '/api/auth/session', {
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(sid)}`,
        });
        assert.equal(currentCheck.status, 200);

        // Logout revokes session
        const logout = await jsonReq(baseUrl, '/api/auth/logout', {
          method: 'POST',
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(sid)}`,
        });
        assert.equal(logout.status, 200);
        assert.equal(logout.body.revoked, true);
        const afterLogout = await jsonReq(baseUrl, '/api/auth/session', {
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(sid)}`,
        });
        assert.equal(afterLogout.status, 401);
        assert.equal(afterLogout.body.code, 'SESSION_REVOKED');

        // Expired session rejected
        const login2 = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'bob@example.com', password: 'BobNewPassword!234' },
        });
        assert.equal(login2.status, 200);
        const sid2 = extractCookieValue(login2.setCookies, USER_AUTH_COOKIE_NAME)!;
        nowMs += 25 * 60 * 60 * 1000;
        const expired = await jsonReq(baseUrl, '/api/auth/session', {
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(sid2)}`,
        });
        assert.equal(expired.status, 401);
        assert.equal(expired.body.code, 'SESSION_EXPIRED');
      });
    } finally {
      await h.close();
    }
  });

  it('enforces CSRF protection and secure cookie attributes in production preview', async () => {
    const prodH = createHarness({
      envOverrides: {
        NODE_ENV: 'production',
        ALLOWED_ORIGIN: 'https://veriq.example.com',
      },
    });
    try {
      const header = buildUserAuthCookieHeader('tok_example', 3600, true, true);
      assert(header.includes('HttpOnly'));
      assert(header.includes('Secure'));
      assert(header.includes('SameSite=None'));
      assert(header.includes('Partitioned'));

      await withServer(prodH.app, async (baseUrl) => {
        // Missing X-Requested-With rejected
        const noHeader = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          headers: { 'X-Requested-With': '', Origin: 'https://veriq.example.com' },
          body: { email: 'a@example.com', password: 'SomePassword!123' },
        });
        assert.equal(noHeader.status, 403);
        assert.equal(noHeader.body.code, 'CSRF_VALIDATION_FAILED');

        // Origin: null rejected
        const nullOrigin = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          headers: { Origin: 'null' },
          body: { email: 'a@example.com', password: 'SomePassword!123' },
        });
        assert.equal(nullOrigin.status, 403);

        // Untrusted origin rejected
        const evilOrigin = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          headers: { Origin: 'https://evil.example.net' },
          body: { email: 'a@example.com', password: 'SomePassword!123' },
        });
        assert.equal(evilOrigin.status, 403);

        // Fetch metadata without Origin in prod rejected
        const noOriginMeta = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          headers: { 'Sec-Fetch-Site': 'same-origin' },
          body: { email: 'a@example.com', password: 'SomePassword!123' },
        });
        assert.equal(noOriginMeta.status, 403);
      });
    } finally {
      await prodH.close();
    }
  });

  it('enforces RBAC, ownership isolation, cross-org isolation, consumer/env validation, rotation & secret redaction', async () => {
    const h = createHarness();
    try {
      const orgA = await h.userStore.createOrganization({ slug: 'org-alpha', name: 'Org Alpha' });
      const orgB = await h.userStore.createOrganization({ slug: 'org-beta', name: 'Org Beta' });
      const consumerALive = await h.userStore.createConsumer({
        organizationId: orgA.id,
        name: 'Alpha Live',
        environment: 'live',
      });
      const consumerATest = await h.userStore.createConsumer({
        organizationId: orgA.id,
        name: 'Alpha Test',
        environment: 'test',
      });
      const consumerBLive = await h.userStore.createConsumer({
        organizationId: orgB.id,
        name: 'Beta Live',
        environment: 'live',
      });

      await withServer(h.app, async (baseUrl) => {
        const register = async (email: string, displayName: string) => {
          const r = await jsonReq(baseUrl, '/api/auth/register', {
            method: 'POST',
            body: { email, password: 'StrongUserPass!123', displayName },
          });
          assert.equal(r.status, 201);
          return {
            id: (r.body.user as { id: string }).id,
            cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(
              extractCookieValue(r.setCookies, USER_AUTH_COOKIE_NAME)!
            )}`,
          };
        };

        const owner = await register('owner@alpha.test', 'Owner');
        const dev1 = await register('dev1@alpha.test', 'Dev 1');
        const dev2 = await register('dev2@alpha.test', 'Dev 2');
        const analyst = await register('analyst@alpha.test', 'Analyst');
        const member = await register('member@alpha.test', 'Member');
        const invited = await register('invited@alpha.test', 'Invited');

        await h.userStore.upsertOrganizationMember({
          organizationId: orgA.id,
          userId: owner.id,
          displayName: 'Owner',
          role: 'owner',
          status: 'active',
        });
        await h.userStore.upsertOrganizationMember({
          organizationId: orgA.id,
          userId: dev1.id,
          displayName: 'Dev 1',
          role: 'developer',
          status: 'active',
        });
        await h.userStore.upsertOrganizationMember({
          organizationId: orgA.id,
          userId: dev2.id,
          displayName: 'Dev 2',
          role: 'developer',
          status: 'active',
        });
        await h.userStore.upsertOrganizationMember({
          organizationId: orgA.id,
          userId: analyst.id,
          displayName: 'Analyst',
          role: 'analyst',
          status: 'active',
        });
        await h.userStore.upsertOrganizationMember({
          organizationId: orgA.id,
          userId: member.id,
          displayName: 'Member',
          role: 'member',
          status: 'active',
        });
        await h.userStore.upsertOrganizationMember({
          organizationId: orgA.id,
          userId: invited.id,
          displayName: 'Invited',
          role: 'developer',
          status: 'invited',
        });

        // Invited user & cross-org access rejected with 404
        assert.equal(
          (await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, { cookie: invited.cookie })).status,
          404
        );
        assert.equal(
          (await jsonReq(baseUrl, `/api/me/organizations/${orgB.id}/consumers`, { cookie: owner.cookie })).status,
          404
        );
        assert.equal(
          (
            await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, {
              method: 'POST',
              cookie: dev1.cookie,
              body: { consumerId: consumerBLive.id, label: 'CrossOrg' },
            })
          ).status,
          404
        );

        // Consumer/environment mismatch rejected with 400
        const envMismatch = await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, {
          method: 'POST',
          cookie: dev1.cookie,
          body: { consumerId: consumerATest.id, environment: 'live', label: 'Mismatch' },
        });
        assert.equal(envMismatch.status, 400);
        assert.equal(envMismatch.body.code, 'CONSUMER_ENVIRONMENT_MISMATCH');

        // Member cannot list or create keys; analyst can list but cannot create
        assert.equal(
          (await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, { cookie: member.cookie })).status,
          403
        );
        assert.equal(
          (
            await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, {
              method: 'POST',
              cookie: member.cookie,
              body: { consumerId: consumerALive.id },
            })
          ).status,
          403
        );
        assert.equal(
          (
            await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, {
              method: 'POST',
              cookie: analyst.cookie,
              body: { consumerId: consumerALive.id },
            })
          ).status,
          403
        );

        // Untrusted owner_user_id claim rejected
        const forgedOwner = await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, {
          method: 'POST',
          cookie: dev1.cookie,
          body: { consumerId: consumerALive.id, ownerUserId: owner.id },
        });
        assert.equal(forgedOwner.status, 400);

        // Dev1 creates own key -> plaintext returned ONCE
        const created1 = await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, {
          method: 'POST',
          cookie: dev1.cookie,
          body: {
            consumerId: consumerALive.id,
            environment: 'live',
            label: 'CI Key',
            scopes: ['evidence:verify', 'evidence:read'],
          },
        });
        assert.equal(created1.status, 201);
        assert.equal(created1.headers.get('cache-control'), 'no-store');
        const plaintextKey1 = String(created1.body.apiKey);
        assert(plaintextKey1.startsWith('veriq_live_'));
        const cred1 = created1.body.credential as Record<string, unknown>;
        const cred1Id = String(cred1.id);
        assert.equal(cred1.ownerUserId, dev1.id);
        assert.equal(cred1.createdByActorKind, 'registered_user');
        assert.equal('secretHmacSha256' in cred1, false);

        // Dev1 listing never leaks plaintext key or secret HMAC
        const listDev1 = await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, {
          cookie: dev1.cookie,
        });
        assert.equal(listDev1.status, 200);
        const listJson = JSON.stringify(listDev1.body);
        assert.equal(listJson.includes(plaintextKey1), false);
        assert.equal(listJson.includes('secretHmacSha256'), false);

        // Dev2 cannot see, rename, rotate, or revoke Dev1's key (404 no IDOR)
        const listDev2 = await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, {
          cookie: dev2.cookie,
        });
        assert.deepEqual(listDev2.body.apiKeys, []);
        assert.equal(
          (
            await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys/${cred1Id}`, {
              method: 'PATCH',
              cookie: dev2.cookie,
              body: { label: 'Hijack' },
            })
          ).status,
          404
        );
        assert.equal(
          (
            await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys/${cred1Id}/rotate`, {
              method: 'POST',
              cookie: dev2.cookie,
              body: { gracePeriodSec: 0 },
            })
          ).status,
          404
        );
        assert.equal(
          (
            await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys/${cred1Id}/revoke`, {
              method: 'POST',
              cookie: dev2.cookie,
              body: {},
            })
          ).status,
          404
        );

        // Analyst can view metadata (read-only) but cannot mutate
        const analystList = await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, {
          cookie: analyst.cookie,
        });
        assert.equal(analystList.status, 200);
        assert.equal((analystList.body.apiKeys as unknown[]).length, 1);
        assert.equal(
          (
            await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys/${cred1Id}/revoke`, {
              method: 'POST',
              cookie: analyst.cookie,
              body: {},
            })
          ).status,
          403
        );

        // Dev1 renames & rotates with grace > 0 without hitting unique-label conflict
        const renamed = await jsonReq(
          baseUrl,
          `/api/me/organizations/${orgA.id}/api-keys/${cred1Id}`,
          {
            method: 'PATCH',
            cookie: dev1.cookie,
            body: { label: 'CI Primary' },
          }
        );
        assert.equal(renamed.status, 200);
        assert.equal((renamed.body.credential as { label: string }).label, 'CI Primary');

        const rotatedGrace = await jsonReq(
          baseUrl,
          `/api/me/organizations/${orgA.id}/api-keys/${cred1Id}/rotate`,
          {
            method: 'POST',
            cookie: dev1.cookie,
            body: { gracePeriodSec: 300 },
          }
        );
        assert.equal(rotatedGrace.status, 201);
        assert.equal((rotatedGrace.body.previous as { status: string }).status, 'rotating');
        assert.equal((rotatedGrace.body.credential as { label: string | null }).label, null);
        const cred2Id = String((rotatedGrace.body.credential as { id: string }).id);
        const plaintextKey2 = String(rotatedGrace.body.apiKey);

        // Rotate with grace = 0 immediately revokes old key
        const rotatedNow = await jsonReq(
          baseUrl,
          `/api/me/organizations/${orgA.id}/api-keys/${cred2Id}/rotate`,
          {
            method: 'POST',
            cookie: dev1.cookie,
            body: { gracePeriodSec: 0 },
          }
        );
        assert.equal(rotatedNow.status, 201);
        assert.equal((rotatedNow.body.previous as { status: string }).status, 'revoked');
        const cred3Id = String((rotatedNow.body.credential as { id: string }).id);
        const plaintextKey3 = String(rotatedNow.body.apiKey);

        // Old grace=0 rotated key immediately rejected by live apiAuth
        await assert.rejects(() =>
          h.apiKeyAuth.authenticateParsedKey(parseApiKeyString(plaintextKey2)!)
        );
        // New active key authenticates against live apiAuth
        const liveAuthOk = await h.apiKeyAuth.authenticateParsedKey(
          parseApiKeyString(plaintextKey3)!
        );
        assert.equal(liveAuthOk.principal.credentialId, cred3Id);

        // Owner revoking Dev1's key works
        const ownerRevoke = await jsonReq(
          baseUrl,
          `/api/me/organizations/${orgA.id}/api-keys/${cred1Id}/revoke`,
          {
            method: 'POST',
            cookie: owner.cookie,
            body: { reason: 'cleanup' },
          }
        );
        assert.equal(ownerRevoke.status, 200);
        assert.equal((ownerRevoke.body.credential as { status: string }).status, 'revoked');

        // Suspending Dev1 atomically revokes active session AND remaining active API key immediately
        const susp = await h.authService.suspendUser(dev1.id, 'suspended', 'policy_violation');
        assert(susp.revokedSessions >= 1);
        assert(susp.revokedCredentials >= 1);
        const dev1SessAfter = await jsonReq(baseUrl, '/api/auth/session', {
          cookie: dev1.cookie,
        });
        assert.equal(dev1SessAfter.status, 401);
        assert.equal(dev1SessAfter.body.code, 'SESSION_REVOKED');
        const dev1LoginAfter = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'dev1@alpha.test', password: 'StrongUserPass!123' },
        });
        assert.equal(dev1LoginAfter.status, 403);
        assert.equal(dev1LoginAfter.body.code, 'ACCOUNT_INACTIVE');
        // Suspended user's API key is immediately rejected in live lookup
        await assert.rejects(() =>
          h.apiKeyAuth.authenticateParsedKey(parseApiKeyString(plaintextKey3)!)
        );

        // Member status update to 'removed' atomically revokes member's owned keys
        const dev2KeyRes = await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, {
          method: 'POST',
          cookie: dev2.cookie,
          body: { consumerId: consumerALive.id, label: 'Dev2 Live' },
        });
        assert.equal(dev2KeyRes.status, 201);
        const dev2PlainKey = String(dev2KeyRes.body.apiKey);
        const removal = await h.userStore.updateMemberStatusAndRevokeKeys({
          organizationId: orgA.id,
          userId: dev2.id,
          status: 'removed',
          reason: 'offboarded',
        });
        assert.equal(removal.revokedCredentials, 1);
        await assert.rejects(() =>
          h.apiKeyAuth.authenticateParsedKey(parseApiKeyString(dev2PlainKey)!)
        );
      });
    } finally {
      await h.close();
    }
  });

  it('strictly separates crawler_admin and end-user auth and protects admin-managed keys', async () => {
    const h = createHarness();
    try {
      const org = await h.userStore.createOrganization({ slug: 'org-sep', name: 'Org Sep' });
      const consumer = await h.userStore.createConsumer({
        organizationId: org.id,
        name: 'Sep Live',
        environment: 'live',
      });
      const adminIssued = await h.adminCredStore.issueCredential({
        organizationId: org.id,
        consumerId: consumer.id,
        scopes: ['evidence:verify'],
        env: h.env,
      });
      const adminJwt = await signAdminToken('admin_tester', 'crawler_admin', TEST_JWT_SECRET, 900);

      await withServer(h.app, async (baseUrl) => {
        // crawler_admin JWT cannot authenticate end-user /api/me/*
        const jwtOnMe = await jsonReq(baseUrl, '/api/me/organizations', {
          headers: { Authorization: `Bearer ${adminJwt.token}` },
        });
        assert.equal(jwtOnMe.status, 401);

        // Existing crawler_admin endpoint continues working normally
        const adminList = await jsonReq(baseUrl, '/api/admin/api-tenants/organizations', {
          headers: { Authorization: `Bearer ${adminJwt.token}` },
        });
        assert.equal(adminList.status, 200);

        // Register org owner
        const reg = await jsonReq(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'owner@sep.test',
            password: 'StrongOwnerPass!123',
            displayName: 'Sep Owner',
          },
        });
        const ownerId = (reg.body.user as { id: string }).id;
        const ownerCookie = `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(
          extractCookieValue(reg.setCookies, USER_AUTH_COOKIE_NAME)!
        )}`;
        await h.userStore.upsertOrganizationMember({
          organizationId: org.id,
          userId: ownerId,
          displayName: 'Sep Owner',
          role: 'owner',
          status: 'active',
        });

        // End-user cookie cannot authenticate /api/admin/api-tenants/*
        const userOnAdmin = await jsonReq(baseUrl, '/api/admin/api-tenants/organizations', {
          cookie: ownerCookie,
        });
        assert.equal(userOnAdmin.status, 401);

        // Org owner cannot mutate crawler_admin-managed credential
        const revokeAdminKey = await jsonReq(
          baseUrl,
          `/api/me/organizations/${org.id}/api-keys/${adminIssued.credential.id}/revoke`,
          {
            method: 'POST',
            cookie: ownerCookie,
            body: {},
          }
        );
        assert.equal(revokeAdminKey.status, 403);
        assert.equal(revokeAdminKey.body.code, 'ADMIN_MANAGED_CREDENTIAL');
      });
    } finally {
      await h.close();
    }
  });

  it('enforces PostgreSQL control-plane role isolation and Role 008 grant parity', async () => {
    // Must reject forbidden roles & never fall back to DATABASE_URL or gateway DSN
    assert.throws(() =>
      resolveControlPlaneRequiredDbRole({
        VERIQ_API_CONTROL_PLANE_REQUIRED_DB_ROLE: 'veriq_api_gateway',
      })
    );
    assert.throws(() =>
      resolveControlPlaneRequiredDbRole({
        VERIQ_API_CONTROL_PLANE_REQUIRED_DB_ROLE: 'postgres',
      })
    );
    assert.equal(resolveControlPlaneRequiredDbRole({}), 'veriq_api_control_plane');

    const pgStoreNoDsn = createUserIdentityStore({
      getEnv: () => ({
        VERIQ_STORAGE_BACKEND: 'postgres',
        DATABASE_URL: 'postgres://user:pass@localhost:5432/db',
        VERIQ_API_GATEWAY_DATABASE_URL: 'postgres://gw:pass@localhost:5432/db',
      }),
    });
    assert.equal(pgStoreNoDsn.backend, 'postgres');
    assert.equal(pgStoreNoDsn.isConfigured(), false);

    // Role identity verification rejects wrong/forbidden roles
    const wrongRoleAdapter = {
      query: async () => ({
        rows: [{ current_user: 'veriq_api_gateway', session_user: 'veriq_api_gateway' }],
        rowCount: 1,
      }),
    } as unknown as Pick<PostgresNodeAdapter, 'query'>;
    await assert.rejects(
      () => verifyPostgresControlPlaneRoleIdentity(wrongRoleAdapter),
      ControlPlaneRoleError
    );

    const validRoleAdapter = {
      query: async () => ({
        rows: [{ current_user: 'veriq_api_control_plane', session_user: 'veriq_api_control_plane' }],
        rowCount: 1,
      }),
    } as unknown as Pick<PostgresNodeAdapter, 'query'>;
    const verified = await verifyPostgresControlPlaneRoleIdentity(validRoleAdapter);
    assert.equal(verified.currentUser, 'veriq_api_control_plane');

    // Mocked PostgresNodeAdapter parity test verifying SQL stays inside Role 008 grants
    const executedSql: string[] = [];
    const mockAdapter = {
      query: async (sql: string) => {
        executedSql.push(sql);
        if (/SELECT current_user/i.test(sql)) {
          return {
            rows: [{ current_user: 'veriq_api_control_plane', session_user: 'veriq_api_control_plane' }],
            rowCount: 1,
          };
        }
        if (/SELECT 1 AS ok/i.test(sql)) {
          return { rows: [{ ok: 1 }], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      },
      transaction: async <T>(fn: (client: { query: (sql: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[]; rowCount: number }> }) => Promise<T>) => {
        return fn({
          query: async (sql: string) => {
            executedSql.push(sql);
            return { rows: [], rowCount: 0 };
          },
        });
      },
      healthCheck: async () => true,
      isAdapterClosed: () => false,
      close: async () => {},
    } as unknown as PostgresNodeAdapter;

    const pgStore = new PostgresUserIdentityStore({
      adapter: mockAdapter,
      enforceControlPlaneRoleVerification: true,
    });
    assert.equal(await pgStore.healthCheck(), true);
    await pgStore.findUserByEmail('test@example.com');
    await pgStore.listActiveUserSessions('11111111-1111-4111-8111-111111111111');
    await pgStore.revokeUserSessionForUser(
      '11111111-1111-4111-8111-111111111111',
      '22222222-2222-4222-8222-222222222222'
    );
    await pgStore.revokeOtherUserSessions(
      '11111111-1111-4111-8111-111111111111',
      '22222222-2222-4222-8222-222222222222'
    );
    await pgStore.close();

    // Verify no DELETE statements and no forbidden table writes exist anywhere in userIdentityStore.ts
    const storeSource = fs.readFileSync(
      path.resolve(process.cwd(), 'server/services/userIdentityStore.ts'),
      'utf8'
    );
    assert.equal(/\bDELETE\s+FROM\s+public\./i.test(storeSource), false);
    assert.equal(/\bUPDATE\s+public\.organizations\b/i.test(storeSource), false);
    assert.equal(/\bUPDATE\s+public\.api_consumers\b/i.test(storeSource), false);
    assert(executedSql.some((s) => /SELECT current_user/i.test(s)));
    assert(executedSql.some((s) => /FROM public\.user_sessions/i.test(s)));
    assert(executedSql.some((s) => /UPDATE public\.user_sessions SET revoked_at/i.test(s)));
  });

  it('keeps frontend userApiKeysApi.ts contract isolated from admin routes and web storage', () => {
    const clientSource = fs.readFileSync(
      path.resolve(process.cwd(), 'src/utils/userApiKeysApi.ts'),
      'utf8'
    );
    assert(clientSource.includes('/api/auth/register'));
    assert(clientSource.includes('/api/auth/login'));
    assert(clientSource.includes('/api/auth/logout'));
    assert(clientSource.includes('/api/auth/session'));
    assert(clientSource.includes('/api/me/profile'));
    assert(clientSource.includes('/api/me/sessions'));
    assert(clientSource.includes('/api/me/sessions/rotate'));
    assert(clientSource.includes('/api/me/sessions/revoke-others'));
    assert(clientSource.includes('/api/me/organizations'));
    assert(clientSource.includes("credentials: 'include'"));
    assert(clientSource.includes('veriq-client'));
    const clientCodeOnly = clientSource
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/\/\/.*$/gm, '');
    assert.equal(clientCodeOnly.includes('/api/admin'), false);
    assert.equal(clientCodeOnly.includes('localStorage'), false);
    assert.equal(clientCodeOnly.includes('sessionStorage'), false);
  });

  it('Batch 4C.3.11: prevents TOCTOU races, role-downgrade/org-suspended/consumer-disabled bypasses, replay rotations, past-expiry rotations, and verifies brute-force lockout & viewer read-only', async () => {
    const h = createHarness({ lockoutMaxAttempts: 3 });
    try {
      const org = await h.userStore.createOrganization({ slug: 'org-adv', name: 'Org Adv' });
      const consumerActive = await h.userStore.createConsumer({
        organizationId: org.id,
        name: 'Adv Live',
        environment: 'live',
      });
      const consumerDisabled = await h.userStore.createConsumer({
        organizationId: org.id,
        name: 'Adv Disabled',
        environment: 'test',
      });
      h.db.prepare("UPDATE api_consumers SET status = 'disabled' WHERE id = ?").run(consumerDisabled.id);

      const dev = await h.authService.registerUser({
        email: 'dev-adv@adv.test',
        password: 'StrongAdvPassword!1',
        displayName: 'Dev Adv',
      });
      const viewer = await h.authService.registerUser({
        email: 'viewer-adv@adv.test',
        password: 'StrongAdvPassword!1',
        displayName: 'Viewer Adv',
      });
      await h.userStore.upsertOrganizationMember({
        organizationId: org.id,
        userId: dev.user.id,
        displayName: 'Dev Adv',
        role: 'developer',
        status: 'active',
      });
      await h.userStore.upsertOrganizationMember({
        organizationId: org.id,
        userId: viewer.user.id,
        displayName: 'Viewer Adv',
        role: 'viewer',
        status: 'active',
      });

      // Disabled consumer fails closed
      await assert.rejects(
        () =>
          h.userStore.issueOwnedCredential({
            organizationId: org.id,
            consumerId: consumerDisabled.id,
            actorUserId: dev.user.id,
            ownerUserId: dev.user.id,
            env: h.env,
          }),
        (err: { code?: string }) => err.code === 'API_CONSUMER_DISABLED'
      );

      // Viewer read-only verified end-to-end
      const issued = await h.userStore.issueOwnedCredential({
        organizationId: org.id,
        consumerId: consumerActive.id,
        actorUserId: dev.user.id,
        ownerUserId: dev.user.id,
        label: 'Adv Key',
        env: h.env,
      });
      await withServer(h.app, async (baseUrl) => {
        const viewerCookie = `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(viewer.rawToken)}`;
        assert.equal(
          (await jsonReq(baseUrl, `/api/me/organizations/${org.id}/api-keys`, { cookie: viewerCookie })).status,
          200
        );
        assert.equal(
          (
            await jsonReq(baseUrl, `/api/me/organizations/${org.id}/api-keys`, {
              method: 'POST',
              cookie: viewerCookie,
              body: { consumerId: consumerActive.id },
            })
          ).status,
          403
        );
        assert.equal(
          (
            await jsonReq(baseUrl, `/api/me/organizations/${org.id}/api-keys/${issued.credential.id}`, {
              method: 'PATCH',
              cookie: viewerCookie,
              body: { label: 'Nope' },
            })
          ).status,
          403
        );
        assert.equal(
          (
            await jsonReq(baseUrl, `/api/me/organizations/${org.id}/api-keys/${issued.credential.id}/rotate`, {
              method: 'POST',
              cookie: viewerCookie,
              body: {},
            })
          ).status,
          403
        );
        assert.equal(
          (
            await jsonReq(baseUrl, `/api/me/organizations/${org.id}/api-keys/${issued.credential.id}/revoke`, {
              method: 'POST',
              cookie: viewerCookie,
              body: {},
            })
          ).status,
          403
        );

        // Brute-force lockout after 3 failures
        for (let i = 0; i < 3; i++) {
          const r = await jsonReq(baseUrl, '/api/auth/login', {
            method: 'POST',
            body: { email: 'dev-adv@adv.test', password: 'WrongPassword!123' },
          });
          assert.equal(r.status, 401);
        }
        const locked = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'dev-adv@adv.test', password: 'StrongAdvPassword!1' },
        });
        assert.equal(locked.status, 429);
        assert.equal(locked.body.code, 'AUTH_LOCKED_OUT');
      });

      // rotateUserSession CAS replay protection
      const rotated = await h.authService.rotateUserSession({
        id: dev.session.id,
        userId: dev.user.id,
        tokenSha256: '0'.repeat(64),
        createdAt: dev.session.createdAt,
        lastSeenAt: dev.session.lastSeenAt,
        expiresAt: dev.session.expiresAt,
        revokedAt: null,
      });
      assert.notEqual(rotated.session.id, dev.session.id);
      await assert.rejects(
        () =>
          h.authService.rotateUserSession({
            id: dev.session.id,
            userId: dev.user.id,
            tokenSha256: '0'.repeat(64),
            createdAt: dev.session.createdAt,
            lastSeenAt: dev.session.lastSeenAt,
            expiresAt: dev.session.expiresAt,
            revokedAt: null,
          }),
        (err: { code?: string }) => err.code === 'SESSION_NOT_ROTATABLE'
      );

      // Past-expiresAt active key cannot be rotated
      h.db
        .prepare("UPDATE api_credentials SET expires_at = '2020-01-01T00:00:00.000Z' WHERE id = ?")
        .run(issued.credential.id);
      await assert.rejects(
        () =>
          h.userStore.rotateOwnedCredential({
            organizationId: org.id,
            credentialId: issued.credential.id,
            actorUserId: dev.user.id,
            env: h.env,
          }),
        (err: { code?: string }) => err.code === 'API_CREDENTIAL_NOT_ROTATABLE'
      );
      h.db.prepare('UPDATE api_credentials SET expires_at = NULL WHERE id = ?').run(issued.credential.id);

      // Direct store TOCTOU simulation: demoted developer cannot issue/rename/rotate/revoke
      await h.userStore.upsertOrganizationMember({
        organizationId: org.id,
        userId: dev.user.id,
        displayName: 'Dev Adv',
        role: 'viewer',
        status: 'active',
      });
      await assert.rejects(
        () =>
          h.userStore.issueOwnedCredential({
            organizationId: org.id,
            consumerId: consumerActive.id,
            actorUserId: dev.user.id,
            ownerUserId: dev.user.id,
            env: h.env,
          }),
        (err: { code?: string }) => err.code === 'INSUFFICIENT_ROLE'
      );
      await assert.rejects(
        () =>
          h.userStore.renameOwnedCredential({
            organizationId: org.id,
            credentialId: issued.credential.id,
            actorUserId: dev.user.id,
            label: 'Demoted Rename',
          }),
        (err: { code?: string }) => err.code === 'INSUFFICIENT_ROLE'
      );
      await assert.rejects(
        () =>
          h.userStore.rotateOwnedCredential({
            organizationId: org.id,
            credentialId: issued.credential.id,
            actorUserId: dev.user.id,
            env: h.env,
          }),
        (err: { code?: string }) => err.code === 'INSUFFICIENT_ROLE'
      );
      await assert.rejects(
        () =>
          h.userStore.revokeOwnedCredential({
            organizationId: org.id,
            credentialId: issued.credential.id,
            actorUserId: dev.user.id,
          }),
        (err: { code?: string }) => err.code === 'INSUFFICIENT_ROLE'
      );

      // Removed member fails closed with 404 inside store transaction
      await h.userStore.updateMemberStatusAndRevokeKeys({
        organizationId: org.id,
        userId: dev.user.id,
        status: 'removed',
      });
      await assert.rejects(
        () =>
          h.userStore.rotateOwnedCredential({
            organizationId: org.id,
            credentialId: issued.credential.id,
            actorUserId: dev.user.id,
            env: h.env,
          }),
        (err: { code?: string }) => err.code === 'ORGANIZATION_NOT_FOUND'
      );

      // Suspended organization fails closed inside store transaction
      await h.userStore.upsertOrganizationMember({
        organizationId: org.id,
        userId: dev.user.id,
        displayName: 'Dev Adv',
        role: 'developer',
        status: 'active',
      });
      h.db.prepare("UPDATE organizations SET status = 'suspended' WHERE id = ?").run(org.id);
      await assert.rejects(
        () =>
          h.userStore.issueOwnedCredential({
            organizationId: org.id,
            consumerId: consumerActive.id,
            actorUserId: dev.user.id,
            ownerUserId: dev.user.id,
            env: h.env,
          }),
        (err: { code?: string }) => err.code === 'ORGANIZATION_INACTIVE'
      );

      // Verify Role 008 row-locking rules statically in userIdentityStore.ts
      const storeSource = fs.readFileSync(
        path.resolve(process.cwd(), 'server/services/userIdentityStore.ts'),
        'utf8'
      );
      assert.equal(/FROM public\.organizations\b[^;]*FOR\s+(SHARE|UPDATE)/i.test(storeSource), false);
      assert.equal(/FROM public\.api_consumers\b[^;]*FOR\s+(SHARE|UPDATE)/i.test(storeSource), false);
      assert(/FROM public\.users\b[^;]*FOR\s+SHARE/i.test(storeSource));
      assert(/FROM public\.organization_members\b[^;]*FOR\s+SHARE/i.test(storeSource));
      assert(/FROM public\.api_credentials\b[^;]*FOR\s+UPDATE/i.test(storeSource));
    } finally {
      await h.close();
    }
  });

  it('supports /api/me profile and session lifecycle endpoints with CSRF, IDOR isolation, and zero secret exposure', async () => {
    let nowMs = Date.parse('2026-07-01T10:00:00.000Z');
    const h = createHarness({ clock: () => nowMs });
    try {
      await withServer(h.app, async (baseUrl) => {
        // Unauthenticated requests to /api/me, /api/me/profile, /api/me/sessions fail closed
        assert.equal((await jsonReq(baseUrl, '/api/me')).status, 401);
        assert.equal((await jsonReq(baseUrl, '/api/me/profile')).status, 401);
        assert.equal((await jsonReq(baseUrl, '/api/me/sessions')).status, 401);

        // Register User A (session 1) and login User A again (session 2) + User B
        const regA = await jsonReq(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'profile-a@example.com',
            password: 'StrongProfilePass!1',
            displayName: 'Profile User A',
          },
        });
        assert.equal(regA.status, 201);
        const sessA1Id = (regA.body.session as { id: string }).id;
        const cookieA1 = `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(
          extractCookieValue(regA.setCookies, USER_AUTH_COOKIE_NAME)!
        )}`;

        nowMs += 10_000;
        const loginA2 = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: {
            email: 'profile-a@example.com',
            password: 'StrongProfilePass!1',
          },
        });
        assert.equal(loginA2.status, 200);
        const sessA2Id = (loginA2.body.session as { id: string }).id;
        const cookieA2 = `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(
          extractCookieValue(loginA2.setCookies, USER_AUTH_COOKIE_NAME)!
        )}`;

        nowMs += 10_000;
        const loginA3 = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: {
            email: 'profile-a@example.com',
            password: 'StrongProfilePass!1',
          },
        });
        assert.equal(loginA3.status, 200);
        const sessA3Id = (loginA3.body.session as { id: string }).id;
        const cookieA3 = `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(
          extractCookieValue(loginA3.setCookies, USER_AUTH_COOKIE_NAME)!
        )}`;

        const regB = await jsonReq(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'profile-b@example.com',
            password: 'StrongProfilePass!2',
            displayName: 'Profile User B',
          },
        });
        assert.equal(regB.status, 201);
        const sessBId = (regB.body.session as { id: string }).id;
        const cookieB = `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(
          extractCookieValue(regB.setCookies, USER_AUTH_COOKIE_NAME)!
        )}`;

        // GET /api/me & GET /api/me/profile never expose passwordHash or tokenSha256
        const meRes = await jsonReq(baseUrl, '/api/me', { cookie: cookieA1 });
        assert.equal(meRes.status, 200);
        assert.equal((meRes.body.user as { email: string }).email, 'profile-a@example.com');
        assert.equal(
          JSON.stringify(meRes.body).includes('passwordHash') ||
            JSON.stringify(meRes.body).includes('tokenSha256'),
          false
        );

        const profileRes = await jsonReq(baseUrl, '/api/me/profile', { cookie: cookieA1 });
        assert.equal(profileRes.status, 200);
        assert.equal((profileRes.body.user as { displayName: string }).displayName, 'Profile User A');

        // PATCH /api/me/profile enforces CSRF & rejects untrusted fields
        const badCsrfProfile = await jsonReq(baseUrl, '/api/me/profile', {
          method: 'PATCH',
          cookie: cookieA1,
          headers: { Origin: 'https://evil.example' },
          body: { displayName: 'Hijacked' },
        });
        assert.equal(badCsrfProfile.status, 403);
        assert.equal(badCsrfProfile.body.code, 'CSRF_VALIDATION_FAILED');

        const untrustedClaimProfile = await jsonReq(baseUrl, '/api/me/profile', {
          method: 'PATCH',
          cookie: cookieA1,
          body: { displayName: 'Valid Name', role: 'owner' },
        });
        assert.equal(untrustedClaimProfile.status, 400);

        const updatedProfile = await jsonReq(baseUrl, '/api/me/profile', {
          method: 'PATCH',
          cookie: cookieA1,
          body: { displayName: 'Renamed Profile User A' },
        });
        assert.equal(updatedProfile.status, 200);
        assert.equal(
          (updatedProfile.body.user as { displayName: string }).displayName,
          'Renamed Profile User A'
        );

        // GET /api/me/sessions lists only User A's active sessions and marks isCurrent accurately
        const listA = await jsonReq(baseUrl, '/api/me/sessions', { cookie: cookieA1 });
        assert.equal(listA.status, 200);
        const sessionsA = listA.body.sessions as Array<{ id: string; isCurrent: boolean }>;
        assert.equal(sessionsA.length, 3);
        assert.equal(sessionsA.some((s) => s.id === sessBId), false);
        assert.equal(sessionsA.find((s) => s.id === sessA1Id)?.isCurrent, true);
        assert.equal(sessionsA.find((s) => s.id === sessA2Id)?.isCurrent, false);
        assert.equal(JSON.stringify(listA.body).includes('tokenSha256'), false);

        // IDOR protection: User B cannot revoke User A's session
        const idorPost = await jsonReq(baseUrl, `/api/me/sessions/${sessA2Id}/revoke`, {
          method: 'POST',
          cookie: cookieB,
          body: {},
        });
        assert.equal(idorPost.status, 404);
        assert.equal(idorPost.body.code, 'USER_SESSION_NOT_FOUND');

        const idorDelete = await jsonReq(baseUrl, `/api/me/sessions/${sessA2Id}`, {
          method: 'DELETE',
          cookie: cookieB,
        });
        assert.equal(idorDelete.status, 404);
        assert.equal(idorDelete.body.code, 'USER_SESSION_NOT_FOUND');

        // User A rotates cookieA1 -> old cookieA1 becomes invalid immediately, new cookie works
        const rotateBadCsrf = await jsonReq(baseUrl, '/api/me/sessions/rotate', {
          method: 'POST',
          cookie: cookieA1,
          headers: { 'X-Requested-With': '' },
          body: {},
        });
        assert.equal(rotateBadCsrf.status, 403);

        const rotated = await jsonReq(baseUrl, '/api/me/sessions/rotate', {
          method: 'POST',
          cookie: cookieA1,
          body: {},
        });
        assert.equal(rotated.status, 200);
        const rotatedId = (rotated.body.session as { id: string }).id;
        assert.notEqual(rotatedId, sessA1Id);
        const cookieA1Rotated = `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(
          extractCookieValue(rotated.setCookies, USER_AUTH_COOKIE_NAME)!
        )}`;

        const oldAfterRotate = await jsonReq(baseUrl, '/api/me/profile', { cookie: cookieA1 });
        assert.equal(oldAfterRotate.status, 401);
        assert.equal(oldAfterRotate.body.code, 'SESSION_REVOKED');

        const newAfterRotate = await jsonReq(baseUrl, '/api/me/profile', {
          cookie: cookieA1Rotated,
        });
        assert.equal(newAfterRotate.status, 200);

        // User A revokes a specific non-current session (sessA2) via DELETE
        const revokeOther = await jsonReq(baseUrl, `/api/me/sessions/${sessA2Id}`, {
          method: 'DELETE',
          cookie: cookieA1Rotated,
        });
        assert.equal(revokeOther.status, 200);
        assert.equal(revokeOther.body.revoked, true);
        assert.equal(revokeOther.body.loggedOutCurrent, false);
        assert.equal((await jsonReq(baseUrl, '/api/me/profile', { cookie: cookieA2 })).status, 401);

        // User A revokes all other sessions -> sessA3 invalidated, rotated & User B untouched
        const revokeOthers = await jsonReq(baseUrl, '/api/me/sessions/revoke-others', {
          method: 'POST',
          cookie: cookieA1Rotated,
          body: {},
        });
        assert.equal(revokeOthers.status, 200);
        assert.equal(revokeOthers.body.revokedCount, 1);
        assert.equal((await jsonReq(baseUrl, '/api/me/profile', { cookie: cookieA3 })).status, 401);
        assert.equal((await jsonReq(baseUrl, '/api/me/profile', { cookie: cookieB })).status, 200);

        // User A revokes current session -> cookie cleared & future request returns 401 SESSION_REVOKED
        const revokeSelf = await jsonReq(baseUrl, `/api/me/sessions/${rotatedId}/revoke`, {
          method: 'POST',
          cookie: cookieA1Rotated,
          body: {},
        });
        assert.equal(revokeSelf.status, 200);
        assert.equal(revokeSelf.body.loggedOutCurrent, true);
        assert(revokeSelf.setCookies.some((c) => c.includes('Max-Age=0')));

        const afterSelfRevoke = await jsonReq(baseUrl, '/api/me/profile', {
          cookie: cookieA1Rotated,
        });
        assert.equal(afterSelfRevoke.status, 401);
        assert.equal(afterSelfRevoke.body.code, 'SESSION_REVOKED');
      });
    } finally {
      await h.close();
    }
  });

  it('Batch 4C.3.11 Audit: rejects empty Origin CSRF bypasses, control chars/null bytes, odd-hex scrypt digests, and analyst/member privilege boundaries', async () => {
    const h = createHarness();
    try {
      // Odd-length hex digest in scrypt verifier must return false cleanly
      assert.equal(
        verifyUserPassword('StrongPassword!123', `scrypt$${'ab'.repeat(16)}$${'cd'.repeat(32)}e`),
        false
      );

      const org = await h.userStore.createOrganization({ slug: 'audit-org', name: 'Audit Org' });
      const consumer = await h.userStore.createConsumer({
        organizationId: org.id,
        name: 'Audit Live',
        environment: 'live',
      });

      const owner = await h.authService.registerUser({
        email: 'audit-owner@example.com',
        password: 'StrongAuditPass!1',
        displayName: 'Audit Owner',
      });
      const analyst = await h.authService.registerUser({
        email: 'audit-analyst@example.com',
        password: 'StrongAuditPass!2',
        displayName: 'Audit Analyst',
      });
      const member = await h.authService.registerUser({
        email: 'audit-member@example.com',
        password: 'StrongAuditPass!3',
        displayName: 'Audit Member',
      });

      await h.userStore.upsertOrganizationMember({
        organizationId: org.id,
        userId: owner.user.id,
        displayName: 'Audit Owner',
        role: 'owner',
        status: 'active',
      });
      await h.userStore.upsertOrganizationMember({
        organizationId: org.id,
        userId: analyst.user.id,
        displayName: 'Audit Analyst',
        role: 'analyst',
        status: 'active',
      });
      await h.userStore.upsertOrganizationMember({
        organizationId: org.id,
        userId: member.user.id,
        displayName: 'Audit Member',
        role: 'member',
        status: 'active',
      });

      await withServer(h.app, async (baseUrl) => {
        const ownerCookie = `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(owner.rawToken)}`;
        const analystCookie = `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(analyst.rawToken)}`;
        const memberCookie = `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(member.rawToken)}`;

        // Empty Origin header must be rejected on CSRF-protected mutations
        const emptyOriginCsrf = await jsonReq(baseUrl, '/api/me/profile', {
          method: 'PATCH',
          cookie: ownerCookie,
          headers: { Origin: '' },
          body: { displayName: 'Should Fail' },
        });
        assert.equal(emptyOriginCsrf.status, 403);
        assert.equal(emptyOriginCsrf.body.code, 'CSRF_VALIDATION_FAILED');

        // Null-byte / control-char payloads rejected with 400 (never 500 PG UTF-8 error)
        const nullByteProfile = await jsonReq(baseUrl, '/api/me/profile', {
          method: 'PATCH',
          cookie: ownerCookie,
          body: { displayName: 'Alice\u0000Bob' },
        });
        assert.equal(nullByteProfile.status, 400);
        assert.equal(nullByteProfile.body.code, 'INVALID_DISPLAY_NAME');

        const nullByteLabel = await jsonReq(
          baseUrl,
          `/api/me/organizations/${org.id}/api-keys`,
          {
            method: 'POST',
            cookie: ownerCookie,
            body: { consumerId: consumer.id, label: 'Prod\nKey' },
          }
        );
        assert.equal(nullByteLabel.status, 400);
        assert.equal(nullByteLabel.body.code, 'INVALID_CREDENTIAL_LABEL');

        // Owner issues a key
        const ownerKeyRes = await jsonReq(
          baseUrl,
          `/api/me/organizations/${org.id}/api-keys`,
          {
            method: 'POST',
            cookie: ownerCookie,
            body: { consumerId: consumer.id, label: 'Audit Key' },
          }
        );
        assert.equal(ownerKeyRes.status, 201);
        const ownerKeyId = (ownerKeyRes.body.credential as { id: string }).id;

        // Analyst can list consumers and user-owned keys, but is blocked (403) on create/rename/rotate/revoke
        assert.equal(
          (await jsonReq(baseUrl, `/api/me/organizations/${org.id}/api-keys`, { cookie: analystCookie })).status,
          200
        );
        assert.equal(
          (
            await jsonReq(baseUrl, `/api/me/organizations/${org.id}/api-keys`, {
              method: 'POST',
              cookie: analystCookie,
              body: { consumerId: consumer.id },
            })
          ).status,
          403
        );
        assert.equal(
          (
            await jsonReq(baseUrl, `/api/me/organizations/${org.id}/api-keys/${ownerKeyId}/revoke`, {
              method: 'POST',
              cookie: analystCookie,
              body: {},
            })
          ).status,
          403
        );

        // Member can read consumers (200), but is denied (403 INSUFFICIENT_ROLE) on keys:list and mutations
        assert.equal(
          (await jsonReq(baseUrl, `/api/me/organizations/${org.id}/consumers`, { cookie: memberCookie })).status,
          200
        );
        const memberList = await jsonReq(
          baseUrl,
          `/api/me/organizations/${org.id}/api-keys`,
          { cookie: memberCookie }
        );
        assert.equal(memberList.status, 403);
        assert.equal(memberList.body.code, 'INSUFFICIENT_ROLE');
      });
    } finally {
      await h.close();
    }
  });
});
