import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import { hashAdminPassword } from '../server/adminAuth.js';
import { createHistoryRouter } from '../server/historyRoutes.js';
import { HistorySqliteStore } from '../server/historyStore.js';
import {
  createUserApiKeysRouter,
  createUserAuthRouter,
} from '../server/services/api/userApiKeyRoutes.js';
import { createHistoryPersistenceService } from '../server/services/historyPersistence.js';
import { createIdentityService } from '../server/services/identityService.js';
import { createOrganizationMembershipService } from '../server/services/organizationMembershipService.js';
import {
  createSessionLifecycleService,
  HISTORY_SESSION_COOKIE_NAME,
} from '../server/services/sessionLifecycle.js';
import {
  createUserAuthService,
  hashUserPassword,
  hashUserPasswordArgon2id,
  needsPasswordRehash,
  USER_AUTH_COOKIE_NAME,
  verifyUserPassword,
  type UserAuthNotificationPayload,
} from '../server/services/userAuthService.js';
import { createUserIdentityStore } from '../server/services/userIdentityStore.js';

const FAST_ARGON2 = { memoryKiB: 8_192, iterations: 1, parallelism: 1 };
const TEST_PEPPER = 'veriq_phase5b_test_pepper_min_32_characters_long_ok';
const TEST_JWT_SECRET = 'veriq_phase5b_test_jwt_secret_min_32_chars_ok';
const UUID_V7_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function makeTestEnv(overrides?: Record<string, string | undefined>): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_API_KEY_PEPPER: TEST_PEPPER,
    VERIQ_API_KEY_PEPPER_VERSION: '1',
    ADMIN_USERNAME: 'admin_tester',
    ADMIN_PASSWORD_HASH: hashAdminPassword('StrongAdminPass!234'),
    JWT_SECRET: TEST_JWT_SECRET,
    JWT_EXPIRES_IN_SEC: '900',
    SESSION_SECRET: 'veriq_phase5b_session_secret_value_min_32_chars_ok',
    ...overrides,
  };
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

function mergeCookies(...pairs: Array<string | null | undefined>): string {
  return pairs.filter((p): p is string => Boolean(p)).join('; ');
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

async function reqJson(
  baseUrl: string,
  reqPath: string,
  options?: {
    method?: string;
    body?: unknown;
    headers?: Record<string, string>;
    cookie?: string | null;
    csrf?: boolean;
  }
): Promise<{
  status: number;
  body: any;
  setCookies: string[];
}> {
  const headers: Record<string, string> = {
    ...(options?.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    ...(options?.csrf !== false && (options?.method ?? 'GET') !== 'GET'
      ? { 'X-Requested-With': 'veriq-client' }
      : {}),
    ...(options?.cookie ? { Cookie: options.cookie } : {}),
    ...(options?.headers ?? {}),
  };

  const res = await fetch(`${baseUrl}${reqPath}`, {
    method: options?.method ?? 'GET',
    headers,
    body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const text = await res.text();
  let body: any = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  return { status: res.status, body, setCookies: getSetCookies(res) };
}

function makeTempDbPath(): { dir: string; dbPath: string; cleanup: () => void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-phase5b-'));
  const dbPath = path.join(dir, 'test.sqlite');
  return {
    dir,
    dbPath,
    cleanup: () => {
      try {
        fs.rmSync(dir, { recursive: true, force: true });
      } catch {
        // ignore temp cleanup errors
      }
    },
  };
}

function buildTestStack(options?: {
  now?: () => number;
  loginRateLimitMax?: number;
  registerRateLimitMax?: number;
  verifyRateLimitMax?: number;
  resetRateLimitMax?: number;
  lockoutMaxAttempts?: number;
  emailVerifyTtlMs?: number;
  passwordResetTtlMs?: number;
}) {
  const tmp = makeTempDbPath();
  const env = makeTestEnv();
  const historyStore = new HistorySqliteStore(tmp.dbPath);
  const userIdentityStore = createUserIdentityStore({
    sqliteDb: historyStore.getDatabase(),
    getEnv: () => env,
  });

  const sentVerify: UserAuthNotificationPayload[] = [];
  const sentReset: UserAuthNotificationPayload[] = [];

  const userAuthService = createUserAuthService({
    store: userIdentityStore,
    getEnv: () => env,
    argon2Options: FAST_ARGON2,
    now: options?.now,
    loginRateLimitMax: options?.loginRateLimitMax,
    registerRateLimitMax: options?.registerRateLimitMax,
    verifyRateLimitMax: options?.verifyRateLimitMax,
    resetRateLimitMax: options?.resetRateLimitMax,
    lockoutMaxAttempts: options?.lockoutMaxAttempts,
    emailVerifyTtlMs: options?.emailVerifyTtlMs,
    passwordResetTtlMs: options?.passwordResetTtlMs,
    notificationSender: {
      sendEmailVerification: (payload) => {
        sentVerify.push(payload);
      },
      sendPasswordReset: (payload) => {
        sentReset.push(payload);
      },
    },
  });

  const identityService = createIdentityService();
  const sessionLifecycle = createSessionLifecycleService(historyStore, {
    getEnv: () => env,
    identityService,
  });
  const historyService = createHistoryPersistenceService(historyStore, {
    getEnv: () => env,
    identityService,
    sessionLifecycle,
    historyOwnershipCheck: {
      getOwnerUserId: (sessionId) => userAuthService.getHistorySessionOwnerUserId(sessionId),
      resolveAuthenticatedUserId: async (req) => {
        const validated = await userAuthService.validateRequestSession(req, { touch: false });
        return validated.valid && validated.user ? validated.user.id : null;
      },
    },
  });

  const membershipService = createOrganizationMembershipService({
    store: userIdentityStore,
    allowAdminCredentialManagement: false,
  });

  const app = express();
  app.use(express.json());
  app.use('/api/auth', createUserAuthRouter({ authService: userAuthService }));
  app.use(
    '/api/me',
    createUserApiKeysRouter({
      authService: userAuthService,
      membershipService,
      store: userIdentityStore,
      getEnv: () => env,
      resolveVerifiedHistorySessionId: async (req) => {
        const { session } = await historyService.resolveExistingSession(req);
        return session?.id ?? null;
      },
    })
  );
  app.use(
    '/api/history',
    createHistoryRouter(historyStore, {
      getEnv: () => env,
      historyService,
    })
  );

  return {
    app,
    historyStore,
    userIdentityStore,
    userAuthService,
    historyService,
    sentVerify,
    sentReset,
    cleanup: () => {
      historyStore.close();
      tmp.cleanup();
    },
  };
}

function makeSampleSearchEntry(id: string, query: string) {
  const createdAt = new Date().toISOString();
  return {
    id,
    type: 'search' as const,
    query,
    language: 'en' as const,
    createdAt,
    sourceCount: 1,
    searchResult: {
      id,
      query,
      detectedLanguage: 'en' as const,
      responseLanguage: 'en' as const,
      createdAt,
      searchQueriesExecuted: [query],
      overview: `Summary for ${query}`,
      keyTakeaways: ['Point A'],
      sources: [
        {
          id: 'S1',
          originalTitle: 'Example Source',
          url: 'https://example.com/article',
          domain: 'example.com',
          category: 'News',
          publicationDate: '2026',
          snippet: 'Snippet text.',
          relevanceNote: 'Direct source',
        },
      ],
    },
  };
}

describe('VERIQ Phase 5B — Argon2id Password Hashing & Legacy Compatibility', () => {
  it('hashes with Argon2id, verifies both Argon2id and legacy scrypt, and rejects malformed params', () => {
    const password = 'StrongPhase5B!Password1';
    const argonHash = hashUserPasswordArgon2id(password, FAST_ARGON2);
    assert.match(argonHash, /^\$argon2id\$v=19\$m=8192,t=1,p=1\$[^$]+\$[^$]+$/);
    assert.equal(verifyUserPassword(password, argonHash), true);
    assert.equal(verifyUserPassword('WrongPassword!123', argonHash), false);
    assert.equal(argonHash.includes(password), false);
    // Lower-than-OWASP test parameters are properly flagged for rehash
    assert.equal(needsPasswordRehash(argonHash), true);
    // Default OWASP baseline parameters do not require rehash
    const defaultArgonHash = hashUserPasswordArgon2id(password);
    assert.equal(needsPasswordRehash(defaultArgonHash), false);
    assert.equal(verifyUserPassword(password, defaultArgonHash), true);

    // Legacy scrypt remains verifiable and is flagged for rehash
    const scryptHash = hashUserPassword(password);
    assert.match(scryptHash, /^scrypt\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
    assert.equal(verifyUserPassword(password, scryptHash), true);
    assert.equal(verifyUserPassword('WrongPassword!123', scryptHash), false);
    assert.equal(needsPasswordRehash(scryptHash), true);

    // Malformed or excessive Argon2id parameters must fail closed without crashing
    assert.equal(
      verifyUserPassword(password, '$argon2id$v=19$m=999999999,t=99,p=1$AAAAAAAAAAAAAAAAAAAAAA$BBBBBBBBBBBBBBBBBBBBBB'),
      false
    );
    assert.equal(verifyUserPassword(password, '$argon2id$v=18$m=8192,t=1,p=1$abc$def'), false);
    assert.equal(verifyUserPassword(password, ''), false);
    assert.equal(verifyUserPassword(password, null), false);
  });
});

describe('VERIQ Phase 5B — Registration, Login, Session & Revocation', () => {
  it('registers with UUIDv7 + Argon2id, enforces uniqueness & validation, omits secrets from /api/auth/me', async () => {
    const stack = buildTestStack();
    try {
      await withServer(stack.app, async (baseUrl) => {
        // Weak password rejected
        const weak = await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: { email: 'alice@example.com', password: 'short', displayName: 'Alice' },
        });
        assert.equal(weak.status, 400);

        // Untrusted ownership claim rejected
        const untrusted = await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'alice@example.com',
            password: 'StrongPassword!123',
            displayName: 'Alice',
            userId: '01950000-0000-7000-8000-000000000001',
          },
        });
        assert.equal(untrusted.status, 400);

        // Valid registration
        const reg = await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: '  Alice@Example.COM ',
            password: 'StrongPassword!123',
            displayName: 'Alice Investigator',
          },
        });
        assert.equal(reg.status, 201);
        assert.equal(reg.body.user.email, 'alice@example.com');
        assert.match(reg.body.user.id, UUID_V7_RE);
        assert.equal('passwordHash' in reg.body.user, false);
        assert.equal(JSON.stringify(reg.body).includes('argon2id'), false);
        assert.equal(JSON.stringify(reg.body).includes('StrongPassword!123'), false);

        const aliceCookie = extractCookiePair(reg.setCookies, USER_AUTH_COOKIE_NAME);
        assert.ok(aliceCookie, 'registration should set HttpOnly auth cookie');
        assert.ok(reg.setCookies.some((c) => /HttpOnly/i.test(c) && /SameSite=/i.test(c)));

        // Database stores Argon2id hash (never plaintext)
        const stored = await stack.userIdentityStore.findUserByEmail('alice@example.com');
        assert.ok(stored);
        assert.match(stored.passwordHash, /^\$argon2id\$v=19\$/);
        assert.equal(stored.emailVerifiedAt, null);

        // Duplicate email rejected (normalized)
        const dup = await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'alice@example.com',
            password: 'AnotherStrongPassword!1',
            displayName: 'Alice Clone',
          },
        });
        assert.equal(dup.status, 409);
        assert.equal(dup.body.code, 'EMAIL_ALREADY_REGISTERED');

        // /api/auth/me and /api/auth/session return current user without sensitive fields
        const me = await reqJson(baseUrl, '/api/auth/me', { cookie: aliceCookie });
        assert.equal(me.status, 200);
        assert.equal(me.body.user.id, reg.body.user.id);
        assert.equal('passwordHash' in me.body.user, false);
        assert.equal('tokenSha256' in me.body.session, false);

        // Logout revokes token so replay fails
        const logout = await reqJson(baseUrl, '/api/auth/logout', {
          method: 'POST',
          cookie: aliceCookie,
        });
        assert.equal(logout.status, 200);

        const afterLogout = await reqJson(baseUrl, '/api/auth/me', { cookie: aliceCookie });
        assert.equal(afterLogout.status, 401);
      });
    } finally {
      stack.cleanup();
    }
  });

  it('prevents enumeration on failed login, supports rotation, and locks out repeated failures', async () => {
    const stack = buildTestStack({ lockoutMaxAttempts: 3 });
    try {
      await withServer(stack.app, async (baseUrl) => {
        await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'bob@example.com',
            password: 'BobStrongPassword!1',
            displayName: 'Bob',
          },
        });

        const unknownLogin = await reqJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'nobody@example.com', password: 'SomePassword!123' },
        });
        const wrongLogin = await reqJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'bob@example.com', password: 'WrongPassword!123' },
        });
        assert.equal(unknownLogin.status, 401);
        assert.equal(wrongLogin.status, 401);
        assert.equal(unknownLogin.body.code, wrongLogin.body.code);

        // Trigger lockout
        await reqJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'bob@example.com', password: 'WrongPassword!456' },
        });
        await reqJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'bob@example.com', password: 'WrongPassword!789' },
        });
        const locked = await reqJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'bob@example.com', password: 'BobStrongPassword!1' },
        });
        assert.equal(locked.status, 429);
      });
    } finally {
      stack.cleanup();
    }
  });
});

describe('VERIQ Phase 5B — Email Verification & Password Reset Tokens', () => {
  it('issues single-use expiring email verification tokens hashed with SHA-256 and never leaks them', async () => {
    let nowMs = Date.UTC(2026, 0, 1, 0, 0, 0);
    const stack = buildTestStack({
      now: () => nowMs,
      emailVerifyTtlMs: 60 * 60 * 1000,
    });
    try {
      await withServer(stack.app, async (baseUrl) => {
        await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'verify@example.com',
            password: 'VerifyStrongPassword!1',
            displayName: 'Verify User',
          },
        });

        // Request for unknown email returns identical generic response
        const unknownReq = await reqJson(baseUrl, '/api/auth/verify-email/request', {
          method: 'POST',
          body: { email: 'missing@example.com' },
        });
        assert.equal(unknownReq.status, 200);
        assert.deepEqual(unknownReq.body, { accepted: true });
        assert.equal(stack.sentVerify.length, 0);

        // First request
        const firstReq = await reqJson(baseUrl, '/api/auth/verify-email/request', {
          method: 'POST',
          body: { email: 'verify@example.com' },
        });
        assert.equal(firstReq.status, 200);
        assert.deepEqual(firstReq.body, { accepted: true });
        assert.equal(stack.sentVerify.length, 1);
        const firstToken = stack.sentVerify[0].token;
        assert.equal(JSON.stringify(firstReq.body).includes(firstToken), false);

        // Raw token must never be stored in SQLite
        const dbRow = stack.historyStore
          .getDatabase()
          .prepare('SELECT token_sha256 FROM user_auth_tokens LIMIT 1')
          .get() as { token_sha256: string };
        assert.ok(dbRow);
        assert.notEqual(dbRow.token_sha256, firstToken);
        assert.match(dbRow.token_sha256, /^[0-9a-f]{64}$/);

        // Second request supersedes the first token
        await reqJson(baseUrl, '/api/auth/verify-email/request', {
          method: 'POST',
          body: { email: 'verify@example.com' },
        });
        assert.equal(stack.sentVerify.length, 2);
        const secondToken = stack.sentVerify[1].token;

        const oldAttempt = await reqJson(baseUrl, '/api/auth/verify-email/confirm', {
          method: 'POST',
          body: { token: firstToken },
        });
        assert.equal(oldAttempt.status, 400);

        // Confirm with valid token
        const confirmOk = await reqJson(baseUrl, '/api/auth/verify-email/confirm', {
          method: 'POST',
          body: { token: secondToken },
        });
        assert.equal(confirmOk.status, 200);
        assert.equal(confirmOk.body.verified, true);
        assert.ok(confirmOk.body.user.emailVerifiedAt);

        // Single-use: reuse fails
        const reuse = await reqJson(baseUrl, '/api/auth/verify-email/confirm', {
          method: 'POST',
          body: { token: secondToken },
        });
        assert.equal(reuse.status, 400);

        // Expiration test for a new user
        await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'expire@example.com',
            password: 'ExpireStrongPassword!1',
            displayName: 'Expire User',
          },
        });
        await reqJson(baseUrl, '/api/auth/verify-email/request', {
          method: 'POST',
          body: { email: 'expire@example.com' },
        });
        const expiringToken = stack.sentVerify[2].token;
        nowMs += 2 * 60 * 60 * 1000;
        const expiredAttempt = await reqJson(baseUrl, '/api/auth/verify-email/confirm', {
          method: 'POST',
          body: { token: expiringToken },
        });
        assert.equal(expiredAttempt.status, 400);
      });
    } finally {
      stack.cleanup();
    }
  });

  it('handles password reset atomically, updates Argon2id hash, revokes all sessions, rejects reuse/wrong purpose/expiry', async () => {
    let nowMs = Date.UTC(2026, 0, 2, 0, 0, 0);
    const stack = buildTestStack({
      now: () => nowMs,
      passwordResetTtlMs: 30 * 60 * 1000,
    });
    try {
      await withServer(stack.app, async (baseUrl) => {
        const reg = await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'reset@example.com',
            password: 'OldStrongPassword!1',
            displayName: 'Reset User',
          },
        });
        const session1 = extractCookiePair(reg.setCookies, USER_AUTH_COOKIE_NAME);
        assert.ok(session1);

        const login2 = await reqJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'reset@example.com', password: 'OldStrongPassword!1' },
        });
        const session2 = extractCookiePair(login2.setCookies, USER_AUTH_COOKIE_NAME);
        assert.ok(session2);

        // Request an email verification token and ensure it cannot be used for password reset
        await reqJson(baseUrl, '/api/auth/verify-email/request', {
          method: 'POST',
          body: { email: 'reset@example.com' },
        });
        const wrongPurposeToken = stack.sentVerify[0].token;
        const crossPurpose = await reqJson(baseUrl, '/api/auth/password-reset/confirm', {
          method: 'POST',
          body: { token: wrongPurposeToken, newPassword: 'NewStrongPassword!99' },
        });
        assert.equal(crossPurpose.status, 400);

        // Unknown email returns generic accepted
        const missingReq = await reqJson(baseUrl, '/api/auth/password-reset/request', {
          method: 'POST',
          body: { email: 'no-such-user@example.com' },
        });
        assert.equal(missingReq.status, 200);
        assert.deepEqual(missingReq.body, { accepted: true });
        assert.equal(stack.sentReset.length, 0);

        // Request reset token
        const resetReq = await reqJson(baseUrl, '/api/auth/password-reset/request', {
          method: 'POST',
          body: { email: 'reset@example.com' },
        });
        assert.equal(resetReq.status, 200);
        assert.deepEqual(resetReq.body, { accepted: true });
        const resetToken = stack.sentReset[0].token;
        assert.equal(JSON.stringify(resetReq.body).includes(resetToken), false);

        // Confirm password reset
        const confirm = await reqJson(baseUrl, '/api/auth/password-reset/confirm', {
          method: 'POST',
          body: { token: resetToken, newPassword: 'NewStrongPassword!99' },
        });
        assert.equal(confirm.status, 200);
        assert.equal(confirm.body.reset, true);

        // Both prior active sessions must be revoked
        assert.equal((await reqJson(baseUrl, '/api/auth/me', { cookie: session1 })).status, 401);
        assert.equal((await reqJson(baseUrl, '/api/auth/me', { cookie: session2 })).status, 401);

        // Reuse rejected
        const reuse = await reqJson(baseUrl, '/api/auth/password-reset/confirm', {
          method: 'POST',
          body: { token: resetToken, newPassword: 'AnotherStrongPassword!7' },
        });
        assert.equal(reuse.status, 400);

        // Old password fails, new password succeeds, stored hash is Argon2id
        const oldLogin = await reqJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'reset@example.com', password: 'OldStrongPassword!1' },
        });
        assert.equal(oldLogin.status, 401);

        const newLogin = await reqJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: 'reset@example.com', password: 'NewStrongPassword!99' },
        });
        assert.equal(newLogin.status, 200);

        const updated = await stack.userIdentityStore.findUserByEmail('reset@example.com');
        assert.ok(updated);
        assert.match(updated.passwordHash, /^\$argon2id\$v=19\$/);

        // Expired reset token fails
        await reqJson(baseUrl, '/api/auth/password-reset/request', {
          method: 'POST',
          body: { email: 'reset@example.com' },
        });
        const expiringResetToken = stack.sentReset[1].token;
        nowMs += 31 * 60 * 1000;
        const expired = await reqJson(baseUrl, '/api/auth/password-reset/confirm', {
          method: 'POST',
          body: { token: expiringResetToken, newPassword: 'FinalStrongPassword!1' },
        });
        assert.equal(expired.status, 400);
      });
    } finally {
      stack.cleanup();
    }
  });
});

describe('VERIQ Phase 5B — History Ownership & Cross-User Access Prevention', () => {
  it('keeps unlinked anonymous history working, lets User A claim it, and blocks User B & anonymous replay', async () => {
    const stack = buildTestStack();
    try {
      await withServer(stack.app, async (baseUrl) => {
        // 1. Anonymous user saves history (backward compatible)
        const saveAnon = await reqJson(baseUrl, '/api/history', {
          method: 'POST',
          body: { entry: makeSampleSearchEntry('hist-entry-1', 'anonymous query') },
        });
        assert.equal(saveAnon.status, 201);
        assert.equal(saveAnon.body.persisted, true);
        const histCookie = extractCookiePair(saveAnon.setCookies, HISTORY_SESSION_COOKIE_NAME);
        assert.ok(histCookie, 'anonymous save should issue history cookie');

        const anonList = await reqJson(baseUrl, '/api/history', { cookie: histCookie });
        assert.equal(anonList.status, 200);
        assert.equal(anonList.body.entries.length, 1);

        // 2. Register User A and User B
        const regA = await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'owner@example.com',
            password: 'OwnerStrongPassword!1',
            displayName: 'Owner A',
          },
        });
        const cookieA = extractCookiePair(regA.setCookies, USER_AUTH_COOKIE_NAME);
        const regB = await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: {
            email: 'other@example.com',
            password: 'OtherStrongPassword!1',
            displayName: 'Other B',
          },
        });
        const cookieB = extractCookiePair(regB.setCookies, USER_AUTH_COOKIE_NAME);
        assert.ok(cookieA && cookieB);

        // Client-supplied sessionId in request body is rejected (must use verified cookie)
        const spoofClaim = await reqJson(baseUrl, '/api/me/history/claim-session', {
          method: 'POST',
          cookie: mergeCookies(cookieA, histCookie),
          body: { sessionId: '00000000-0000-0000-0000-000000000000' },
        });
        assert.equal(spoofClaim.status, 400);

        // 3. User A claims the anonymous history session via verified cookie
        const claimA = await reqJson(baseUrl, '/api/me/history/claim-session', {
          method: 'POST',
          cookie: mergeCookies(cookieA, histCookie),
          body: {},
        });
        assert.equal(claimA.status, 200);
        assert.equal(claimA.body.linked, true);

        const sessionsA = await reqJson(baseUrl, '/api/me/history/sessions', { cookie: cookieA });
        assert.equal(sessionsA.status, 200);
        assert.equal(sessionsA.body.sessions.length, 1);

        // User A retains full access
        const listA = await reqJson(baseUrl, '/api/history', {
          cookie: mergeCookies(cookieA, histCookie),
        });
        assert.equal(listA.status, 200);
        assert.equal(listA.body.entries.length, 1);

        // 4. User B cannot claim User A's history session (409)
        const claimB = await reqJson(baseUrl, '/api/me/history/claim-session', {
          method: 'POST',
          cookie: mergeCookies(cookieB, histCookie),
          body: {},
        });
        assert.equal(claimB.status, 409);

        // 5. User B cannot read (non-enumerating empty result) or mutate (403) User A's history
        const listB = await reqJson(baseUrl, '/api/history', {
          cookie: mergeCookies(cookieB, histCookie),
        });
        assert.equal(listB.status, 200);
        assert.deepEqual(listB.body.entries, []);
        assert.equal(listB.body.hasSession, false);
        assert.equal(
          (
            await reqJson(baseUrl, '/api/history', {
              method: 'POST',
              cookie: mergeCookies(cookieB, histCookie),
              body: { entry: makeSampleSearchEntry('hist-entry-b', 'intrusion') },
            })
          ).status,
          403
        );
        assert.equal(
          (
            await reqJson(baseUrl, '/api/history/hist-entry-1', {
              method: 'DELETE',
              cookie: mergeCookies(cookieB, histCookie),
            })
          ).status,
          403
        );
        assert.equal(
          (
            await reqJson(baseUrl, '/api/history', {
              method: 'DELETE',
              cookie: mergeCookies(cookieB, histCookie),
            })
          ).status,
          403
        );

        // 6. Unauthenticated caller with copied history cookie is also blocked from reading & mutating
        const listUnauth = await reqJson(baseUrl, '/api/history', { cookie: histCookie });
        assert.equal(listUnauth.status, 200);
        assert.deepEqual(listUnauth.body.entries, []);
        assert.equal(listUnauth.body.hasSession, false);
        assert.equal(
          (
            await reqJson(baseUrl, '/api/history/hist-entry-1', {
              method: 'DELETE',
              cookie: histCookie,
            })
          ).status,
          403
        );

        // 7. User A can still delete their own entry
        const delA = await reqJson(baseUrl, '/api/history/hist-entry-1', {
          method: 'DELETE',
          cookie: mergeCookies(cookieA, histCookie),
        });
        assert.equal(delA.status, 200);
      });
    } finally {
      stack.cleanup();
    }
  });
});

describe('VERIQ Phase 5B — CSRF & Rate Limits', () => {
  it('enforces CSRF header/origin checks and rate limits on auth endpoints', async () => {
    const stack = buildTestStack({
      registerRateLimitMax: 2,
      loginRateLimitMax: 2,
      verifyRateLimitMax: 1,
      resetRateLimitMax: 1,
    });
    try {
      await withServer(stack.app, async (baseUrl) => {
        // Missing CSRF header -> 403
        const noCsrf = await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          csrf: false,
          body: { email: 'csrf@example.com', password: 'CsrfStrongPassword!1', displayName: 'CSRF' },
        });
        assert.equal(noCsrf.status, 403);

        // Cross-origin mismatch -> 403
        const badOrigin = await reqJson(baseUrl, '/api/auth/login', {
          method: 'POST',
          headers: { Origin: 'https://evil.example.org' },
          body: { email: 'csrf@example.com', password: 'CsrfStrongPassword!1' },
        });
        assert.equal(badOrigin.status, 403);

        // Register rate limit (max 2)
        await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: { email: 'r1@example.com', password: 'RateStrongPassword!1', displayName: 'R1' },
        });
        await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: { email: 'r2@example.com', password: 'RateStrongPassword!1', displayName: 'R2' },
        });
        const regLimited = await reqJson(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: { email: 'r3@example.com', password: 'RateStrongPassword!1', displayName: 'R3' },
        });
        assert.equal(regLimited.status, 429);

        // Verify-email rate limit (max 1)
        await reqJson(baseUrl, '/api/auth/verify-email/request', {
          method: 'POST',
          body: { email: 'r1@example.com' },
        });
        const verifyLimited = await reqJson(baseUrl, '/api/auth/verify-email/request', {
          method: 'POST',
          body: { email: 'r1@example.com' },
        });
        assert.equal(verifyLimited.status, 429);

        // Password-reset rate limit (max 1)
        await reqJson(baseUrl, '/api/auth/password-reset/request', {
          method: 'POST',
          body: { email: 'r1@example.com' },
        });
        const resetLimited = await reqJson(baseUrl, '/api/auth/password-reset/request', {
          method: 'POST',
          body: { email: 'r1@example.com' },
        });
        assert.equal(resetLimited.status, 429);
      });
    } finally {
      stack.cleanup();
    }
  });
});

describe('VERIQ Phase 5B — Static Migration 016 & Least-Privilege Role Checks', () => {
  it('verifies additive migration 016 preserves 014 reservation and contains no destructive SQL', () => {
    const sql016 = fs.readFileSync(
      path.resolve(process.cwd(), 'db/migrations/016_user_auth_tokens_and_history_ownership.sql'),
      'utf8'
    );
    assert.match(sql016, /public\.user_auth_tokens/);
    assert.match(sql016, /public\.investigation_history_account_links/);
    assert.match(sql016, /pg_advisory_xact_lock/);
    assert.match(sql016, /'016'/);
    assert.match(sql016, /'015'/);
    const sql016Executable = sql016.replace(/--.*$/gm, '');
    assert.doesNotMatch(sql016Executable, /WHERE version = '014'|'014',/i);
    assert.doesNotMatch(sql016Executable, /\bDROP\s+TABLE\b|\bTRUNCATE\s+/i);

    const role009 = fs.readFileSync(
      path.resolve(process.cwd(), 'db/roles/009_user_auth_tokens_grants.sql'),
      'utf8'
    );
    const role009Executable = role009.replace(/--.*$/gm, '');
    assert.match(role009, /veriq_api_control_plane/);
    assert.match(role009, /user_auth_tokens/);
    assert.match(role009, /investigation_history_account_links/);
    assert.doesNotMatch(role009Executable, /\bDELETE\b|\bTRUNCATE\b|\bDROP\b/i);
  });
});
