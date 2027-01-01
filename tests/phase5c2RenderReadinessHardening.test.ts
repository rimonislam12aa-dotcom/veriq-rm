import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import { createVeriqApp } from '../server.js';
import { hashAdminPassword } from '../server/adminAuth.js';
import { DatabaseNotConfiguredError } from '../server/phase2Db.js';
import { validateSecurityEnvironment } from '../server/security.js';
import {
  ApiGatewayRoleError,
  ApiKeyAuthService,
  FORBIDDEN_API_GATEWAY_DB_ROLES,
  PostgresApiCredentialStore,
  createTenantRateLimiter,
  generateApiKey,
  resolveActivePepperVersion,
  resolveApiGatewayDsn,
  resolveApiKeyPepper,
  type ApiCredentialPrincipal,
  type ApiCredentialStore,
} from '../server/services/api/index.js';
import { classifyError, ServiceUnavailableError } from '../server/services/api/apiError.js';
import { requestContextMiddleware } from '../server/services/api/requestContext.js';
import { runReleaseReadinessChecks } from '../scripts/check-release-readiness.js';

const VALID_PEPPER_V1 = 'veriq_offline_v1_pepper_9c3f1a8b7d2e4056123456789abcdef0';
const VALID_PEPPER_V2 = 'veriq_offline_v2_pepper_4a7e9b2c1d8f3065abcdef0123456789';
const TEST_JWT_SECRET = 'veriq_phase5c2_jwt_secret_at_least_32_characters_long';

function buildBaseEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    ADMIN_USERNAME: 'admin_tester',
    ADMIN_PASSWORD_HASH: hashAdminPassword('StrongAdminPass!567'),
    JWT_SECRET: TEST_JWT_SECRET,
    JWT_EXPIRES_IN_SEC: '900',
    VERIQ_API_KEY_PEPPER: VALID_PEPPER_V1,
    VERIQ_API_KEY_PEPPER_VERSION: '1',
    ...overrides,
  };
}

describe('Phase 5C.2: Render Readiness Hardening', () => {
  it('enforces placeholder parity between security.ts and apiAuth.ts across all placeholder patterns', () => {
    const placeholderSamples = [
      'CHANGE_ME_with_extra_padding_to_exceed_32_chars',
      'prefix_change_me_padding_to_exceed_32_characters',
      'your_secret_pepper_padding_to_exceed_32_characters',
      'prefix_your_pepper_padding_to_exceed_32_characters',
      'my_secret_pepper_padding_to_exceed_32_characters',
      'prefix_my_pepper_padding_to_exceed_32_characters',
      'prod_placeholder_pepper_over_32_characters_long',
      'this_is_example_pepper_over_32_characters_long',
      'this_is_default_pepper_over_32_characters_long',
      'todo_replace_pepper_with_real_random_value_32ch',
      'REPLACE_WITH_REAL_PEPPER_32_CHARACTERS_LONG_001',
      'EXAMPLE_PEPPER_VALUE_THAT_IS_OVER_32_CHARACTERS',
      'dev-secret-not-for-production-use-over-32-chars',
      'secret123-padding-to-make-this-over-32-chars-ok',
      'password-padding-to-make-this-over-32-chars-ok',
      'admin123-padding-to-make-this-over-32-chars-ok',
      'too-short-pepper',
    ];

    for (const candidate of placeholderSamples) {
      const env = buildBaseEnv({ VERIQ_API_KEY_PEPPER: candidate });
      const sec = validateSecurityEnvironment(env);
      assert.equal(
        sec.apiKeyPepperConfigured,
        false,
        `Expected security.ts to reject candidate "${candidate}"`
      );
      assert.ok(
        sec.issues.some((msg) => msg.includes('VERIQ_API_KEY_PEPPER')),
        `Expected security.ts issues to mention VERIQ_API_KEY_PEPPER for "${candidate}"`
      );
      assert.throws(
        () => resolveApiKeyPepper(env),
        (err: unknown) =>
          err instanceof ServiceUnavailableError &&
          err.statusCode === 503 &&
          err.code === 'API_AUTH_PEPPER_UNAVAILABLE'
      );
    }

    const clean = validateSecurityEnvironment(buildBaseEnv());
    assert.equal(clean.apiKeyPepperConfigured, true);
    assert.equal(clean.issues.length, 0);
  });

  it('validates VERIQ_API_KEY_PEPPER_VERSION and versioned VERIQ_API_KEY_PEPPER_V<N> consistently', () => {
    // Valid rotation setup without default VERIQ_API_KEY_PEPPER: active V2 + legacy V1
    const rotationEnv = buildBaseEnv({
      VERIQ_API_KEY_PEPPER: undefined,
      VERIQ_API_KEY_PEPPER_VERSION: '2',
      VERIQ_API_KEY_PEPPER_V1: VALID_PEPPER_V1,
      VERIQ_API_KEY_PEPPER_V2: VALID_PEPPER_V2,
    });
    const secRotation = validateSecurityEnvironment(rotationEnv);
    assert.equal(secRotation.apiKeyPepperConfigured, true);
    assert.equal(secRotation.issues.length, 0);
    assert.equal(resolveApiKeyPepper(rotationEnv).version, 2);
    assert.equal(resolveApiKeyPepper(rotationEnv).pepper, VALID_PEPPER_V2);
    assert.equal(resolveApiKeyPepper(rotationEnv, 1).pepper, VALID_PEPPER_V1);

    // Invalid active pepper version values (including scientific notation / decimals / out-of-range)
    for (const badVersion of ['', '0', '-1', '1001', '1.5', '1e2', 'abc']) {
      const env = buildBaseEnv({ VERIQ_API_KEY_PEPPER_VERSION: badVersion });
      const sec = validateSecurityEnvironment(env);
      assert.equal(sec.apiKeyPepperConfigured, false);
      assert.ok(sec.issues.some((m) => m.includes('VERIQ_API_KEY_PEPPER_VERSION')));
      assert.throws(
        () => resolveActivePepperVersion(env),
        (err: unknown) =>
          err instanceof ServiceUnavailableError &&
          err.code === 'API_AUTH_PEPPER_UNAVAILABLE'
      );
    }

    // Weak or placeholder historical versioned pepper flagged even when active version is valid
    const badHistorical = validateSecurityEnvironment(
      buildBaseEnv({
        VERIQ_API_KEY_PEPPER: VALID_PEPPER_V2,
        VERIQ_API_KEY_PEPPER_VERSION: '2',
        VERIQ_API_KEY_PEPPER_V1: 'short-v1',
        VERIQ_API_KEY_PEPPER_V2: VALID_PEPPER_V2,
      })
    );
    assert.equal(badHistorical.apiKeyPepperConfigured, false);
    assert.ok(badHistorical.issues.some((m) => m.includes('VERIQ_API_KEY_PEPPER_V1')));

    // Malformed / out-of-range VERIQ_API_KEY_PEPPER_V* suffixes flagged
    const badSuffix = validateSecurityEnvironment(
      buildBaseEnv({
        VERIQ_API_KEY_PEPPER_V0: VALID_PEPPER_V1,
        VERIQ_API_KEY_PEPPER_Vabc: VALID_PEPPER_V1,
      })
    );
    assert.equal(badSuffix.apiKeyPepperConfigured, false);
    assert.ok(badSuffix.issues.some((m) => m.includes('VERIQ_API_KEY_PEPPER_V0')));
    assert.ok(badSuffix.issues.some((m) => m.includes('VERIQ_API_KEY_PEPPER_Vabc')));
  });

  it('fails closed with HTTP 503 when API gateway credentials or role checks fail', async () => {
    // 1. FORBIDDEN_API_GATEWAY_DB_ROLES & DSN username separation guard
    assert.equal(FORBIDDEN_API_GATEWAY_DB_ROLES.has('veriq_api_control_plane'), true);
    assert.throws(
      () =>
        resolveApiGatewayDsn({
          VERIQ_API_CONTROL_PLANE_DATABASE_URL:
            'postgresql://veriq_api_control_plane:passA@cp.internal:5432/veriq?sslmode=verify-full',
          VERIQ_API_GATEWAY_DATABASE_URL:
            'postgresql://veriq_api_control_plane:passB@gw.internal:5432/veriq?sslmode=verify-full',
        }),
      DatabaseNotConfiguredError
    );

    // 2. classifyError maps ApiGatewayRoleError to 503 API_GATEWAY_ROLE_MISMATCH
    const roleClassified = classifyError(new ApiGatewayRoleError('wrong role'));
    assert.equal(roleClassified.statusCode, 503);
    assert.equal(roleClassified.code, 'API_GATEWAY_ROLE_MISMATCH');

    // 3. createOptionalAuthMiddleware returns 503 (never 401 INVALID_API_KEY) when gateway fails
    const sampleKey = generateApiKey({
      environment: 'test',
      env: buildBaseEnv(),
    }).plaintextKey;

    const throwingCases: Array<{ err: unknown; expectedCode: string }> = [
      {
        err: new DatabaseNotConfiguredError('VERIQ_API_GATEWAY_DATABASE_URL missing'),
        expectedCode: 'DATABASE_NOT_CONFIGURED',
      },
      {
        err: new ApiGatewayRoleError('Role mismatch'),
        expectedCode: 'API_GATEWAY_ROLE_MISMATCH',
      },
      {
        err: new Error('ECONNREFUSED'),
        expectedCode: 'API_AUTH_STORE_UNAVAILABLE',
      },
    ];

    for (const testCase of throwingCases) {
      const brokenStore = {
        backend: 'postgres',
        isConfigured: () => true,
        findAuthRecordByPublicKeyId: async () => {
          throw testCase.err;
        },
        touchCredentialLastUsedAt: async () => undefined,
        close: async () => undefined,
      } as unknown as ApiCredentialStore;

      const authService = new ApiKeyAuthService({
        credentialStore: brokenStore,
        getEnv: () => buildBaseEnv(),
      });

      const app = express();
      app.use(requestContextMiddleware());
      app.use('/api/v1', authService.createOptionalAuthMiddleware());
      app.get('/api/v1/developer', (_req, res) => res.json({ ok: true }));

      const server = http.createServer(app);
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const addr = server.address() as { port: number };
      try {
        const res = await fetch(`http://127.0.0.1:${addr.port}/api/v1/developer`, {
          headers: { 'X-API-Key': sampleKey },
        });
        assert.equal(res.status, 503);
        const body = (await res.json()) as { ok: boolean; code: string };
        assert.equal(body.ok, false);
        assert.equal(body.code, testCase.expectedCode);
      } finally {
        await new Promise<void>((resolve, reject) =>
          server.close((e) => (e ? reject(e) : resolve()))
        );
      }
    }

    // 4. Full Postgres app with missing VERIQ_API_GATEWAY_DATABASE_URL (even when DATABASE_URL & control-plane exist)
    const missingGatewayEnv = buildBaseEnv({
      NODE_ENV: 'production',
      VERIQ_STORAGE_BACKEND: 'postgres',
      DATABASE_URL: 'postgresql://veriq_crawler_rw:pass1@db.internal:5432/veriq?sslmode=verify-full',
      VERIQ_API_CONTROL_PLANE_DATABASE_URL:
        'postgresql://veriq_api_control_plane:pass2@db.internal:5432/veriq?sslmode=verify-full',
      VERIQ_API_GATEWAY_DATABASE_URL: undefined,
      ALLOWED_ORIGIN: 'https://app.example.org',
      APP_URL: 'https://app.example.org',
    });
    const pgStore = new PostgresApiCredentialStore({ getEnv: () => missingGatewayEnv });
    assert.equal(pgStore.isGatewayConfigured(), false);
    assert.equal(pgStore.isConfigured(), false);

    const pgAuthService = new ApiKeyAuthService({
      credentialStore: pgStore,
      getEnv: () => missingGatewayEnv,
    });
    const pgApp = express();
    pgApp.use(requestContextMiddleware({ getEnv: () => missingGatewayEnv }));
    pgApp.use('/api/v1', pgAuthService.createOptionalAuthMiddleware());
    pgApp.get('/api/v1/developer', (_req, res) => res.json({ ok: true }));
    const pgServer = http.createServer(pgApp);
    await new Promise<void>((resolve) => pgServer.listen(0, '127.0.0.1', resolve));
    const pgAddr = pgServer.address() as { port: number };
    try {
      const res = await fetch(`http://127.0.0.1:${pgAddr.port}/api/v1/developer`, {
        headers: { Authorization: `Bearer ${sampleKey}` },
      });
      assert.equal(res.status, 503);
      const body = (await res.json()) as { ok: boolean; code: string };
      assert.equal(body.ok, false);
      assert.equal(body.code, 'API_AUTH_STORE_UNAVAILABLE');
    } finally {
      await new Promise<void>((resolve, reject) =>
        pgServer.close((e) => (e ? reject(e) : resolve()))
      );
    }

    const prodLimiter = createTenantRateLimiter({ getEnv: () => missingGatewayEnv });
    const dummyPrincipal: ApiCredentialPrincipal = {
      organizationId: '01950000-0000-7000-8000-000000000001',
      organizationSlug: 'org',
      organizationName: 'Org',
      planTier: 'pilot',
      consumerId: '01950000-0000-7000-8000-000000000002',
      consumerName: 'default',
      credentialId: '01950000-0000-7000-8000-000000000003',
      publicKeyId: 'pub12345',
      keyPrefix: 'veriq_live_pub12345',
      environment: 'live',
      scopes: ['evidence:verify'],
      rateLimitRpm: 60,
      burstLimit: 15,
      concurrencyLimit: 5,
      dailyQuota: 500,
      monthlyUnitQuota: 30000,
    };
    await assert.rejects(
      () => prodLimiter.checkAndAcquireAsync(dummyPrincipal),
      (err: unknown) =>
        err instanceof ServiceUnavailableError &&
        err.statusCode === 503 &&
        err.code === 'API_RATE_LIMIT_BACKEND_UNAVAILABLE'
    );
  });

  it('matches actual /api/health schema and keeps all secret variables server-only', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-phase5c2-'));
    const sqlitePath = path.join(tempDir, 'health.sqlite3');
    const env = buildBaseEnv();
    const runtime = await createVeriqApp({
      sqlitePath,
      skipFrontendMiddleware: true,
      getEnv: () => env,
    });
    const server = http.createServer(runtime.app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };

    try {
      const res = await fetch(`http://127.0.0.1:${addr.port}/api/health`);
      assert.equal(res.status, 200);
      const raw = await res.text();
      assert.equal(raw.includes(VALID_PEPPER_V1), false);
      assert.equal(raw.includes(TEST_JWT_SECRET), false);
      const body = JSON.parse(raw) as Record<string, unknown>;
      assert.equal(body.ok, true);
      assert.equal(body.status, 'ok');
      assert.equal('security' in body, false);
      assert.equal('apiKeyPepperConfigured' in body, false);
      assert.equal(typeof body.historyConfigured, 'boolean');
      assert.equal(typeof body.adminAuthConfigured, 'boolean');
      assert.equal(typeof body.searchConfigured, 'boolean');
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((e) => (e ? reject(e) : resolve()))
      );
      await runtime.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }

    // Verify client source contains no server-only secret env variable names
    const rootDir = process.cwd();
    const srcFiles: string[] = [];
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (/\.(ts|tsx)$/.test(entry.name)) srcFiles.push(full);
      }
    };
    walk(path.join(rootDir, 'src'));
    const forbiddenClientTokens = [
      'VERIQ_API_KEY_PEPPER',
      'VERIQ_API_CONTROL_PLANE_DATABASE_URL',
      'VERIQ_API_GATEWAY_DATABASE_URL',
      'DATABASE_URL_HISTORY',
      'DATABASE_URL_READONLY',
      'ADMIN_PASSWORD_HASH',
      'CRAWLER_WORKER_HMAC_SECRET',
      'SMTP_PASS',
      'JWT_SECRET',
    ];
    for (const file of srcFiles) {
      const text = fs.readFileSync(file, 'utf8');
      for (const token of forbiddenClientTokens) {
        assert.equal(text.includes(token), false, `Client file ${file} must never reference ${token}`);
      }
    }

    // Verify synchronized docs and render.yaml
    const secretsDoc = fs.readFileSync(path.join(rootDir, 'RENDER_API_SECRETS.md'), 'utf8');
    const apiDoc = fs.readFileSync(path.join(rootDir, 'API_KEY_MANAGEMENT.md'), 'utf8');
    const renderYaml = fs.readFileSync(path.join(rootDir, 'render.yaml'), 'utf8');
    assert.match(secretsDoc, /DATABASE_URL_HISTORY/);
    assert.match(secretsDoc, /VERIQ_API_KEY_PEPPER_V<N>/);
    assert.match(secretsDoc, /API_AUTH_PEPPER_UNAVAILABLE/);
    assert.match(secretsDoc, /does \*\*not\*\* emit `security\.apiKeyPepperConfigured`/);
    assert.match(apiDoc, /API_AUTH_PEPPER_UNAVAILABLE/);
    assert.doesNotMatch(apiDoc, /503 SERVICE_UNAVAILABLE/);
    assert.match(renderYaml, /key:\s*DATABASE_URL_HISTORY/);

    // Verify release check catches pepper leak in a synthetic temp dist/ copy
    const fakeProject = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-release-leak-'));
    try {
      for (const rel of fs.readdirSync(rootDir)) {
        if (rel === 'node_modules' || rel === '.git' || rel === 'dist' || rel === 'data') continue;
        const srcPath = path.join(rootDir, rel);
        const dstPath = path.join(fakeProject, rel);
        if (fs.lstatSync(srcPath).isDirectory()) {
          fs.cpSync(srcPath, dstPath, { recursive: true });
        } else {
          fs.copyFileSync(srcPath, dstPath);
        }
      }
      fs.mkdirSync(path.join(fakeProject, 'dist', 'assets'), { recursive: true });
      fs.writeFileSync(
        path.join(fakeProject, 'dist', 'assets', 'leak.js'),
        'console.log("VERIQ_API_KEY_PEPPER");\n',
        'utf8'
      );
      const res = runReleaseReadinessChecks({ rootDir: fakeProject, requireDist: true });
      assert.equal(res.passed, false);
      assert.ok(res.findings.some((f) => f.includes('dist/assets/leak.js')));
    } finally {
      fs.rmSync(fakeProject, { recursive: true, force: true });
    }
  });
});
