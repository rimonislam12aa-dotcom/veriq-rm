import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import { createUserAuthRouter } from '../server/services/api/userApiKeyRoutes.js';
import {
  createUserAuthService,
  hashUserPassword,
  hashUserPasswordArgon2id,
  USER_AUTH_COOKIE_NAME,
} from '../server/services/userAuthService.js';
import {
  createUserIdentityStore,
  PostgresUserIdentityStore,
  type UserIdentityStore,
} from '../server/services/userIdentityStore.js';

const FAST_ARGON2 = { memoryKiB: 8_192, iterations: 1, parallelism: 1 };
const UUID_V7_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
// Exact regex from db/migrations/015_end_user_identity_and_api_key_ownership.sql
const MIGRATION_015_PASSWORD_HASH_PHC_RE = /^\$(?:scrypt|argon2id)\$[^\s]+$/;
const MIGRATION_015_EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

interface CapturedLog {
  level: 'warn' | 'error' | 'log';
  raw: string;
  parsed: Record<string, any> | null;
}

async function captureConsoleLogs<T>(fn: () => Promise<T>): Promise<{ result: T; logs: CapturedLog[] }> {
  const logs: CapturedLog[] = [];
  const origWarn = console.warn;
  const origError = console.error;
  const origLog = console.log;

  const record = (level: 'warn' | 'error' | 'log', args: unknown[]) => {
    const raw = args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ');
    let parsed: Record<string, any> | null = null;
    try {
      const candidate = JSON.parse(raw);
      if (candidate && typeof candidate === 'object') parsed = candidate;
    } catch {
      parsed = null;
    }
    logs.push({ level, raw, parsed });
  };

  console.warn = (...args: unknown[]) => record('warn', args);
  console.error = (...args: unknown[]) => record('error', args);
  console.log = (...args: unknown[]) => record('log', args);

  try {
    const result = await fn();
    return { result, logs };
  } finally {
    console.warn = origWarn;
    console.error = origError;
    console.log = origLog;
  }
}

async function withServer<T>(
  app: express.Express,
  fn: (baseUrl: string) => Promise<T>
): Promise<T> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    return await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function postJson(
  baseUrl: string,
  reqPath: string,
  body: Record<string, unknown>,
  options?: { csrf?: boolean; cookie?: string }
): Promise<{ status: number; body: any; setCookies: string[]; rawText: string }> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options?.csrf === false ? {} : { 'X-Requested-With': 'veriq-client' }),
    ...(options?.cookie ? { Cookie: options.cookie } : {}),
  };
  const res = await fetch(`${baseUrl}${reqPath}`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
  });
  const anyHeaders = res.headers as unknown as { getSetCookie?: () => string[] };
  const setCookies =
    typeof anyHeaders.getSetCookie === 'function'
      ? anyHeaders.getSetCookie()
      : res.headers.get('set-cookie')
        ? [res.headers.get('set-cookie') as string]
        : [];
  const rawText = await res.text();
  let parsed: any = null;
  try {
    parsed = rawText ? JSON.parse(rawText) : null;
  } catch {
    parsed = rawText;
  }
  return { status: res.status, body: parsed, setCookies, rawText };
}

function makeFakePgAdapter(
  handler: (sql: string, params?: any[]) => Promise<{ rows: any[]; rowCount: number }>
): PostgresNodeAdapter {
  return {
    isAdapterClosed: () => false,
    query: async (sql: string, params?: any[]) => handler(sql, params),
    readOnlyQuery: async (sql: string, params?: any[]) => handler(sql, params),
    transaction: async (cb: any) =>
      cb({
        query: async (sql: string, params?: any[]) => handler(sql, params),
      }),
    healthCheck: async () => true,
    close: async () => {},
  } as unknown as PostgresNodeAdapter;
}

function buildApp(store: UserIdentityStore, envOverrides?: Record<string, string | undefined>) {
  const env: NodeJS.ProcessEnv = {
    NODE_ENV: 'test',
    ...envOverrides,
  };
  const authService = createUserAuthService({
    store,
    getEnv: () => env,
    argon2Options: FAST_ARGON2,
    lockoutMaxAttempts: 10,
    registerRateLimitMax: 20,
    loginRateLimitMax: 20,
  });
  const app = express();
  app.use(express.json({ limit: '64kb' }));
  app.use('/api/auth', createUserAuthRouter({ authService }));
  return { app, authService };
}

function assertLogsContainNoSecrets(logs: CapturedLog[], secrets: string[]): void {
  for (const entry of logs) {
    for (const secret of secrets) {
      assert.equal(
        entry.raw.includes(secret),
        false,
        `Structured log leaked sensitive value: ${secret.slice(0, 4)}***`
      );
    }
  }
}

describe('VERIQ Auth Root-Cause & Regression Suite', () => {
  it('succeeds on registration against mocked Postgres control-plane matching Migration 015 column/type constraints', async () => {
    const queries: Array<{ sql: string; params: any[] }> = [];
    const usersByEmail = new Map<string, any>();
    const sessionsByHash = new Map<string, any>();

    const adapter = makeFakePgAdapter(async (sql, params = []) => {
      queries.push({ sql, params });
      if (/SELECT current_user/i.test(sql)) {
        return {
          rows: [{ current_user: 'veriq_api_control_plane', session_user: 'veriq_api_control_plane' }],
          rowCount: 1,
        };
      }
      if (/INSERT INTO public\.users/i.test(sql)) {
        const [id, emailNormalized, passwordHash, displayName, status] = params;
        assert.match(id, UUID_V7_RE);
        assert.equal(emailNormalized, emailNormalized.trim().toLowerCase());
        assert.match(emailNormalized, MIGRATION_015_EMAIL_RE);
        assert.ok(passwordHash.length >= 32 && passwordHash.length <= 512);
        assert.match(passwordHash, MIGRATION_015_PASSWORD_HASH_PHC_RE);
        assert.ok(displayName.trim().length >= 1 && displayName.trim().length <= 120);
        assert.equal(status, 'active');

        const now = new Date().toISOString();
        const row = {
          id,
          email_normalized: emailNormalized,
          email_verified_at: null,
          password_hash: passwordHash,
          display_name: displayName,
          status,
          last_login_at: null,
          created_at: now,
          updated_at: now,
        };
        usersByEmail.set(emailNormalized, row);
        return { rows: [row], rowCount: 1 };
      }
      if (/INSERT INTO public\.user_sessions/i.test(sql)) {
        const [id, userId, tokenSha256, nowIso, expiresAtIso] = params;
        assert.match(id, UUID_V7_RE);
        assert.match(userId, UUID_V7_RE);
        assert.match(tokenSha256, SHA256_HEX_RE);
        assert.ok(Date.parse(expiresAtIso) > Date.parse(nowIso));
        const row = {
          id,
          user_id: userId,
          token_sha256: tokenSha256,
          created_at: nowIso,
          last_seen_at: nowIso,
          expires_at: expiresAtIso,
          revoked_at: null,
        };
        sessionsByHash.set(tokenSha256, row);
        return { rows: [row], rowCount: 1 };
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    });

    const store = new PostgresUserIdentityStore({ adapter });
    const { app } = buildApp(store);
    const { result, logs } = await captureConsoleLogs(async () =>
      withServer(app, async (baseUrl) =>
        postJson(baseUrl, '/api/auth/register', {
          email: '  New.User@Example.COM ',
          password: 'ValidStrongPassword!123',
          displayName: 'New User',
        })
      )
    );

    assert.equal(result.status, 201);
    assert.equal(result.body.user.email, 'new.user@example.com');
    assert.match(result.body.user.id, UUID_V7_RE);
    assert.ok(result.setCookies.some((c) => c.startsWith(`${USER_AUTH_COOKIE_NAME}=`) && /HttpOnly/i.test(c)));
    assert.equal(usersByEmail.size, 1);
    assert.equal(sessionsByHash.size, 1);
    assert.equal(
      logs.filter((l) => l.parsed?.event === 'auth.register.failed').length,
      0
    );
    assert.ok(queries.some((q) => /SELECT current_user/i.test(q.sql)));
  });

  it('logs safe auth.register.failed event on duplicate email without leaking email, password, cookie, or body', async () => {
    const email = 'dup.user@example.com';
    const password = 'SuperSecretRegisterPass!9';
    const adapter = makeFakePgAdapter(async (sql) => {
      if (/SELECT current_user/i.test(sql)) {
        return {
          rows: [{ current_user: 'veriq_api_control_plane', session_user: 'veriq_api_control_plane' }],
          rowCount: 1,
        };
      }
      if (/INSERT INTO public\.users/i.test(sql)) {
        const err = Object.assign(new Error(`duplicate key value violates unique constraint (${email})`), {
          code: '23505',
        });
        throw err;
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    });

    const store = new PostgresUserIdentityStore({ adapter });
    const { app } = buildApp(store);
    const { result, logs } = await captureConsoleLogs(async () =>
      withServer(app, async (baseUrl) =>
        postJson(
          baseUrl,
          '/api/auth/register',
          { email, password, displayName: 'Dup User' },
          { cookie: 'veriq_user_sid=secret_cookie_value_123' }
        )
      )
    );

    assert.equal(result.status, 409);
    assert.equal(result.body.code, 'EMAIL_ALREADY_REGISTERED');
    const failLog = logs.find((l) => l.parsed?.event === 'auth.register.failed');
    assert.ok(failLog, 'expected auth.register.failed log entry');
    assert.equal(failLog.parsed?.level, 'warn');
    assert.equal(failLog.parsed?.context?.stage, 'user_insert');
    assert.equal(failLog.parsed?.context?.errorCode, 'EMAIL_ALREADY_REGISTERED');
    assert.equal(failLog.parsed?.context?.statusCode, 409);
    assert.equal(failLog.parsed?.context?.storageBackend, 'postgres');
    assertLogsContainNoSecrets(logs, [email, password, 'secret_cookie_value_123', 'Dup User']);
  });

  it('logs safe stage and pgCode on user INSERT failure without leaking DSN, password, or email', async () => {
    const email = 'perm.fail@example.com';
    const password = 'AnotherSecretPassword!88';
    const fakeDsn = 'postgresql://veriq_api_control_plane:TopSecretDbPass@db.internal:5432/veriq';
    const adapter = makeFakePgAdapter(async (sql) => {
      if (/SELECT current_user/i.test(sql)) {
        return {
          rows: [{ current_user: 'veriq_api_control_plane', session_user: 'veriq_api_control_plane' }],
          rowCount: 1,
        };
      }
      if (/INSERT INTO public\.users/i.test(sql)) {
        throw Object.assign(
          new Error(`permission denied for table users via ${fakeDsn} (${email})`),
          { code: '42501' }
        );
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    });

    const store = new PostgresUserIdentityStore({ adapter });
    const { app } = buildApp(store);
    const { result, logs } = await captureConsoleLogs(async () =>
      withServer(app, async (baseUrl) =>
        postJson(baseUrl, '/api/auth/register', { email, password, displayName: 'Perm User' })
      )
    );

    assert.equal(result.status, 500);
    assert.equal(result.body.code, 'INTERNAL_SERVER_ERROR');
    assert.equal(result.rawText.includes('TopSecretDbPass'), false);
    assert.equal(result.rawText.includes(email), false);
    const failLog = logs.find((l) => l.parsed?.event === 'auth.register.failed');
    assert.ok(failLog, 'expected auth.register.failed log entry');
    assert.equal(failLog.parsed?.level, 'error');
    assert.equal(failLog.parsed?.context?.stage, 'user_insert');
    assert.equal(failLog.parsed?.context?.pgCode, '42501');
    assert.equal(failLog.parsed?.context?.statusCode, 500);
    assert.equal(failLog.parsed?.context?.storageBackend, 'postgres');
    assertLogsContainNoSecrets(logs, [email, password, fakeDsn, 'TopSecretDbPass']);
  });

  it('logs stage=session_insert and pgCode when user INSERT succeeds but session INSERT fails', async () => {
    const email = 'session.fail@example.com';
    const password = 'SessionFailPassword!77';
    let capturedTokenSha = '';
    const adapter = makeFakePgAdapter(async (sql, params = []) => {
      if (/SELECT current_user/i.test(sql)) {
        return {
          rows: [{ current_user: 'veriq_api_control_plane', session_user: 'veriq_api_control_plane' }],
          rowCount: 1,
        };
      }
      if (/INSERT INTO public\.users/i.test(sql)) {
        const now = new Date().toISOString();
        return {
          rows: [
            {
              id: params[0],
              email_normalized: params[1],
              email_verified_at: null,
              password_hash: params[2],
              display_name: params[3],
              status: params[4],
              last_login_at: null,
              created_at: now,
              updated_at: now,
            },
          ],
          rowCount: 1,
        };
      }
      if (/INSERT INTO public\.user_sessions/i.test(sql)) {
        capturedTokenSha = String(params[2]);
        throw Object.assign(
          new Error(`new row violates check constraint chk_user_sessions_expiry token=${capturedTokenSha}`),
          { code: '23514' }
        );
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    });

    const store = new PostgresUserIdentityStore({ adapter });
    const { app } = buildApp(store);
    const { result, logs } = await captureConsoleLogs(async () =>
      withServer(app, async (baseUrl) =>
        postJson(baseUrl, '/api/auth/register', { email, password, displayName: 'Session Fail' })
      )
    );

    assert.equal(result.status, 500);
    assert.equal(result.setCookies.length, 0);
    const failLog = logs.find((l) => l.parsed?.event === 'auth.register.failed');
    assert.ok(failLog, 'expected auth.register.failed log entry');
    assert.equal(failLog.parsed?.level, 'error');
    assert.equal(failLog.parsed?.context?.stage, 'session_insert');
    assert.equal(failLog.parsed?.context?.pgCode, '23514');
    assert.equal(failLog.parsed?.context?.storageBackend, 'postgres');
    assertLogsContainNoSecrets(logs, [email, password, capturedTokenSha]);
  });

  it('never falls back to DATABASE_URL or SQLite when control-plane DSN is missing or role mismatches', async () => {
    const genericDsn = 'postgresql://veriq_api_admin:GenericPass@db.internal:5432/veriq';
    const missingEnv: NodeJS.ProcessEnv = {
      NODE_ENV: 'production',
      APP_URL: 'https://veriq.example.test',
      VERIQ_STORAGE_BACKEND: 'postgres',
      DATABASE_URL: genericDsn,
    };
    const missingStore = createUserIdentityStore({ getEnv: () => missingEnv });
    assert.equal(missingStore.backend, 'postgres');
    const { app: missingApp } = buildApp(missingStore, missingEnv);
    const missingRun = await captureConsoleLogs(async () =>
      withServer(missingApp, async (baseUrl) =>
        fetch(`${baseUrl}/api/auth/register`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Requested-With': 'veriq-client',
            Origin: 'https://veriq.example.test',
          },
          body: JSON.stringify({
            email: 'noconfig@example.com',
            password: 'ValidStrongPassword!123',
            displayName: 'No Config',
          }),
        }).then(async (res) => ({
          status: res.status,
          body: await res.json(),
        }))
      )
    );
    assert.equal(missingRun.result.status, 503);
    assert.equal(missingRun.result.body.code, 'DATABASE_NOT_CONFIGURED');
    const dbLog = missingRun.logs.find((l) => l.parsed?.event === 'auth.register.failed');
    assert.ok(dbLog);
    assert.equal(dbLog.parsed?.context?.stage, 'db_connect');
    assertLogsContainNoSecrets(missingRun.logs, [genericDsn, 'GenericPass', 'noconfig@example.com']);

    // Role mismatch must return 503 CONTROL_PLANE_ROLE_INVALID (not generic 500)
    const wrongRoleAdapter = makeFakePgAdapter(async (sql) => {
      if (/SELECT current_user/i.test(sql)) {
        return {
          rows: [{ current_user: 'veriq_api_gateway', session_user: 'veriq_api_gateway' }],
          rowCount: 1,
        };
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    });
    const wrongRoleStore = new PostgresUserIdentityStore({ adapter: wrongRoleAdapter });
    const { app: wrongRoleApp } = buildApp(wrongRoleStore);
    const roleRun = await captureConsoleLogs(async () =>
      withServer(wrongRoleApp, async (baseUrl) =>
        postJson(baseUrl, '/api/auth/login', {
          email: 'rolecheck@example.com',
          password: 'ValidStrongPassword!123',
        })
      )
    );
    assert.equal(roleRun.result.status, 503);
    assert.equal(roleRun.result.body.code, 'CONTROL_PLANE_ROLE_INVALID');
    const roleLog = roleRun.logs.find((l) => l.parsed?.event === 'auth.login.failed');
    assert.ok(roleLog);
    assert.equal(roleLog.parsed?.context?.stage, 'role_check');
    assert.equal(roleLog.parsed?.context?.errorCode, 'CONTROL_PLANE_ROLE_INVALID');
  });

  it('verifies Argon2id and legacy scrypt login passwords, uses GREATEST(created_at, ...) for clock skew, and logs failed logins safely', async () => {
    const argonUserEmail = 'argon@example.com';
    const argonPassword = 'ArgonValidPassword!123';
    const legacyUserEmail = 'legacy@example.com';
    const legacyPassword = 'LegacyValidPassword!123';
    const userCreatedAtFuture = new Date(Date.now() + 60_000).toISOString();
    let updateLastLoginSql = '';

    const users = new Map<string, any>([
      [
        argonUserEmail,
        {
          id: '01950000-0000-7000-8000-000000000010',
          email_normalized: argonUserEmail,
          email_verified_at: null,
          password_hash: hashUserPasswordArgon2id(argonPassword, FAST_ARGON2),
          display_name: 'Argon User',
          status: 'active',
          last_login_at: null,
          created_at: userCreatedAtFuture,
          updated_at: userCreatedAtFuture,
        },
      ],
      [
        legacyUserEmail,
        {
          id: '01950000-0000-7000-8000-000000000011',
          email_normalized: legacyUserEmail,
          email_verified_at: null,
          password_hash: hashUserPassword(legacyPassword),
          display_name: 'Legacy User',
          status: 'active',
          last_login_at: null,
          created_at: userCreatedAtFuture,
          updated_at: userCreatedAtFuture,
        },
      ],
    ]);

    const adapter = makeFakePgAdapter(async (sql, params = []) => {
      if (/SELECT current_user/i.test(sql)) {
        return {
          rows: [{ current_user: 'veriq_api_control_plane', session_user: 'veriq_api_control_plane' }],
          rowCount: 1,
        };
      }
      if (/SELECT \* FROM public\.users WHERE email_normalized = \$1/i.test(sql)) {
        const row = users.get(String(params[0]));
        return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
      }
      if (/INSERT INTO public\.user_sessions/i.test(sql)) {
        const [id, userId, tokenSha256, nowIso, expiresAtIso] = params;
        return {
          rows: [
            {
              id,
              user_id: userId,
              token_sha256: tokenSha256,
              created_at: nowIso,
              last_seen_at: nowIso,
              expires_at: expiresAtIso,
              revoked_at: null,
            },
          ],
          rowCount: 1,
        };
      }
      if (/UPDATE public\.users SET last_login_at/i.test(sql)) {
        updateLastLoginSql = sql;
        // Simulate enforcing chk_users_last_login_after_creation when app clock lags DB clock
        const target = Array.from(users.values()).find((u) => u.id === params[0]);
        if (target && !/GREATEST\s*\(\s*created_at\s*,/i.test(sql)) {
          if (Date.parse(String(params[1])) < Date.parse(target.created_at)) {
            throw Object.assign(new Error('chk_users_last_login_after_creation violated'), {
              code: '23514',
            });
          }
        }
        return { rows: [], rowCount: 1 };
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    });

    const store = new PostgresUserIdentityStore({ adapter });
    const { app } = buildApp(store);
    const { result, logs } = await captureConsoleLogs(async () =>
      withServer(app, async (baseUrl) => {
        const okArgon = await postJson(baseUrl, '/api/auth/login', {
          email: argonUserEmail,
          password: argonPassword,
        });
        const okLegacy = await postJson(baseUrl, '/api/auth/login', {
          email: legacyUserEmail,
          password: legacyPassword,
        });
        const badPass = await postJson(baseUrl, '/api/auth/login', {
          email: argonUserEmail,
          password: 'WrongLoginPassword!999',
        });
        const missingUser = await postJson(baseUrl, '/api/auth/login', {
          email: 'missing.account@example.com',
          password: 'WrongMissingPassword!888',
        });
        const noCsrf = await postJson(
          baseUrl,
          '/api/auth/login',
          { email: argonUserEmail, password: argonPassword },
          { csrf: false }
        );
        return { okArgon, okLegacy, badPass, missingUser, noCsrf };
      })
    );

    assert.equal(result.okArgon.status, 200);
    assert.equal(result.okLegacy.status, 200);
    assert.match(updateLastLoginSql, /GREATEST\s*\(\s*created_at\s*,\s*\$2::timestamptz\s*\)/i);

    assert.equal(result.badPass.status, 401);
    assert.equal(result.badPass.body.code, 'INVALID_CREDENTIALS');
    assert.equal(result.missingUser.status, 401);
    assert.equal(result.missingUser.body.code, 'INVALID_CREDENTIALS');
    assert.equal(result.noCsrf.status, 403);
    assert.equal(result.noCsrf.body.code, 'CSRF_VALIDATION_FAILED');

    const loginFailLogs = logs.filter((l) => l.parsed?.event === 'auth.login.failed');
    assert.equal(loginFailLogs.length, 3);
    assert.equal(loginFailLogs[0].parsed?.context?.stage, 'password_verify');
    assert.equal(loginFailLogs[1].parsed?.context?.stage, 'password_verify');
    assert.equal(loginFailLogs[2].parsed?.context?.stage, 'csrf');
    assertLogsContainNoSecrets(logs, [
      argonUserEmail,
      argonPassword,
      legacyUserEmail,
      legacyPassword,
      'WrongLoginPassword!999',
      'WrongMissingPassword!888',
      'missing.account@example.com',
    ]);
  });

  it('matches Migration 015 users/user_sessions columns and Role 008 least-privilege grants', () => {
    const mig015 = fs.readFileSync(
      path.resolve(process.cwd(), 'db/migrations/015_end_user_identity_and_api_key_ownership.sql'),
      'utf8'
    );
    const role008 = fs.readFileSync(
      path.resolve(process.cwd(), 'db/roles/008_user_auth_and_control_plane_grants.sql'),
      'utf8'
    );

    for (const col of [
      'id UUID PRIMARY KEY',
      'email_normalized TEXT NOT NULL UNIQUE',
      'password_hash TEXT NOT NULL',
      'display_name TEXT NOT NULL',
      'status TEXT NOT NULL',
      'last_login_at TIMESTAMPTZ',
      'created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()',
      'updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()',
      'chk_users_last_login_after_creation',
    ]) {
      assert.ok(mig015.includes(col), `Migration 015 missing expected definition: ${col}`);
    }
    assert.match(role008, /GRANT SELECT, INSERT, UPDATE ON TABLE public\.users TO veriq_api_control_plane;/);
    assert.match(
      role008,
      /GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public\.user_sessions TO veriq_api_control_plane;/
    );
  });
});
