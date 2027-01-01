import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { createVeriqApp } from '../server.js';
import { hashAdminPassword } from '../server/adminAuth.js';
import { createEvidenceIntelligenceService } from '../server/services/evidence/index.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import {
  DEVELOPER_ONLY_DISCLOSURE,
  parseCliArgs,
  redactVerificationText,
  runApiKeyVerification,
  validateTargetBaseUrl,
} from '../scripts/verify-api-key.js';

const execFileAsync = promisify(execFile);

const TEST_PEPPER = 'TestPepperForApiKeyVerifyScript_2027_AtLeast32Chars!';

async function startTempServer() {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-key-verify-'));
  const sqlitePath = path.join(tempDir, 'verify.sqlite3');
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    VERIQ_API_KEY_PEPPER: TEST_PEPPER,
    VERIQ_API_KEY_PEPPER_VERSION: '1',
    ADMIN_USERNAME: 'admin_tester',
    ADMIN_PASSWORD_HASH: hashAdminPassword('StrongAdminPass!567'),
    JWT_SECRET: 'TestJwtSecret_2027_AtLeast32CharactersLong!',
    JWT_EXPIRES_IN_SEC: '900',
    SESSION_SECRET: 'TestSessionSecret_2027_AtLeast32Characters!',
    ALLOW_INSECURE_DEV_COOKIES: 'true',
    GEMINI_API_KEY: undefined,
  };
  const runtime = await createVeriqApp({
    sqlitePath,
    skipFrontendMiddleware: true,
    evidenceEngine: createEvidenceIntelligenceService({ providerAdapters: {} }),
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

describe('scripts/verify-api-key.ts', () => {
  it('blocks safely when VERIQ_API_KEY is unset and enforces target URL guards', async () => {
    const blocked = await runApiKeyVerification({
      env: { VERIQ_API_BASE_URL: 'https://example.org' },
    });
    assert.equal(blocked.overall, 'BLOCKED');
    assert.equal(blocked.keyPrefix, null);

    assert.equal(validateTargetBaseUrl('https://veriq.example.org').ok, true);
    assert.equal(validateTargetBaseUrl('http://127.0.0.1:3000').ok, true);
    assert.equal(validateTargetBaseUrl('http://localhost:3000').ok, true);
    assert.equal(validateTargetBaseUrl('http://example.org').ok, false);
    assert.equal(validateTargetBaseUrl('https://169.254.169.254').ok, false);
    assert.equal(validateTargetBaseUrl('https://user:pass@example.org').ok, false);
    assert.equal(validateTargetBaseUrl('file:///etc/passwd').ok, false);

    const sampleKey = 'veriq_test_abcd1234efgh.secretpart_123456789012345678901234567890';
    const redacted = redactVerificationText(
      `leak=${sampleKey} hash=${'a'.repeat(64)}`,
      sampleKey
    );
    assert.equal(redacted.includes(sampleKey), false);
    assert.equal(redacted.includes('a'.repeat(64)), false);
    assert.match(redacted, /\[REDACTED_API_KEY\]/);
    assert.match(redacted, /\[REDACTED_HEX_DIGEST\]/);
  });

  it('verifies valid key, invalid key rejection, org/consumer/env binding, scope enforcement, and zero secret exposure against a real local VERIQ server', async () => {
    const srv = await startTempServer();
    try {
      const { baseUrl, runtime } = srv;

      const regRes = await fetch(`${baseUrl}/api/auth/register`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-Requested-With': 'veriq-client',
        },
        body: JSON.stringify({
          email: 'verify.script@example.org',
          password: 'VerifyPassword#2027',
          displayName: 'Verify User',
        }),
      });
      assert.equal(regRes.status, 201);
      const regJson = (await regRes.json()) as { user: { id: string } };
      const userId = regJson.user.id;

      const provisioned = await runtime.userIdentityStore.provisionPersonalDeveloperWorkspace({
        userId,
        displayName: 'Verify User',
        name: 'Verify Script Org',
      });
      const org = provisioned.organization;
      const consumer = provisioned.consumers.find(
        (c) => c.environment === 'test' && c.status === 'active'
      );
      assert.ok(consumer);

      // Full-scope test key (evidence:read + evidence:extract)
      const fullIssued = await runtime.userIdentityStore.issueOwnedCredential({
        organizationId: org.id,
        consumerId: consumer.id,
        actorUserId: userId,
        ownerUserId: userId,
        scopes: ['evidence:read', 'evidence:extract'],
        label: 'Full Verify Probe Key',
        env: { VERIQ_API_KEY_PEPPER: TEST_PEPPER, VERIQ_API_KEY_PEPPER_VERSION: '1' },
      });

      const passReport = await runApiKeyVerification({
        env: {
          VERIQ_API_BASE_URL: baseUrl,
          VERIQ_API_KEY: fullIssued.apiKey,
          VERIQ_EXPECTED_ENV: 'test',
          VERIQ_EXPECTED_ORG_ID: org.id,
          VERIQ_EXPECTED_CONSUMER_ID: consumer.id,
          VERIQ_EXPECTED_SCOPES: 'evidence:read,evidence:extract',
        },
      });
      assert.equal(passReport.overall, 'PASS');
      assert.equal(passReport.principal?.organizationId, org.id);
      assert.equal(passReport.principal?.consumerId, consumer.id);
      assert.equal(passReport.principal?.environment, 'test');

      // Ensure raw key & secret digest never appear anywhere in the report
      const serializedPass = JSON.stringify(passReport);
      assert.equal(serializedPass.includes(fullIssued.apiKey), false);
      assert.equal(serializedPass.includes('secretHmacSha256'), false);

      // Confirm invalid & missing keys returned 401
      const invalidCheck = passReport.checks.find((c) => c.name === 'invalid_key_rejected');
      const missingCheck = passReport.checks.find((c) => c.name === 'missing_key_rejected');
      assert.equal(invalidCheck?.httpStatus, 401);
      assert.equal(invalidCheck?.status, 'PASS');
      assert.equal(missingCheck?.httpStatus, 401);
      assert.equal(missingCheck?.status, 'PASS');

      // Restricted-scope key (no evidence:read, no evidence:extract) -> must enforce 403 INSUFFICIENT_API_SCOPE
      const restrictedIssued = await runtime.userIdentityStore.issueOwnedCredential({
        organizationId: org.id,
        consumerId: consumer.id,
        actorUserId: userId,
        ownerUserId: userId,
        scopes: ['domain:resolve'],
        label: 'Restricted Probe Key',
        env: { VERIQ_API_KEY_PEPPER: TEST_PEPPER, VERIQ_API_KEY_PEPPER_VERSION: '1' },
      });

      const restrictedReport = await runApiKeyVerification({
        env: {
          VERIQ_API_BASE_URL: baseUrl,
          VERIQ_API_KEY: restrictedIssued.apiKey,
          VERIQ_EXPECTED_ENV: 'test',
        },
      });
      assert.equal(restrictedReport.overall, 'PASS');
      assert.equal(
        restrictedReport.checks.find((c) => c.name === 'scope_evidence_read_usage')?.httpStatus,
        403
      );
      assert.equal(
        restrictedReport.checks.find((c) => c.name === 'scope_evidence_extract')?.httpStatus,
        403
      );

      // Mismatched expected org / env fails cleanly without exposing secret
      const mismatchReport = await runApiKeyVerification({
        env: {
          VERIQ_API_BASE_URL: baseUrl,
          VERIQ_API_KEY: fullIssued.apiKey,
          VERIQ_EXPECTED_ENV: 'live',
          VERIQ_EXPECTED_ORG_ID: '01950000-0000-7000-8000-000000000999',
        },
      });
      assert.equal(mismatchReport.overall, 'FAIL');
      assert.equal(
        mismatchReport.checks.find((c) => c.name === 'environment_enforcement')?.status,
        'FAIL'
      );
      assert.equal(
        mismatchReport.checks.find((c) => c.name === 'organization_binding')?.status,
        'FAIL'
      );
      assert.equal(JSON.stringify(mismatchReport).includes(fullIssued.apiKey), false);
    } finally {
      await srv.cleanup();
    }
  });

  it('fails closed on invalid VERIQ_EXPECTED_ENV without falling back or issuing network requests', async () => {
    const sampleTestKey = `veriq_test_envguard1234.${'x'.repeat(43)}`;
    for (const invalidEnv of ['staging', 'prod', 'production', 'dev', 'test-2']) {
      let fetchCalls = 0;
      const report = await runApiKeyVerification({
        developerOnly: true,
        env: {
          VERIQ_API_BASE_URL: 'https://veriq.example.org',
          VERIQ_API_KEY: sampleTestKey,
          VERIQ_EXPECTED_ENV: invalidEnv,
        },
        fetchImpl: async () => {
          fetchCalls += 1;
          throw new Error('fetch should not be called');
        },
      });
      assert.equal(report.overall, 'BLOCKED');
      assert.equal(report.requestsExecuted, 0);
      assert.equal(fetchCalls, 0);
      assert.match(report.reason ?? '', /VERIQ_EXPECTED_ENV/i);
      assert.equal(JSON.stringify(report).includes(sampleTestKey), false);
      assert.equal(report.checks[0]?.name, 'expected_env_validation');
    }

    // Verify CLI exits non-zero (2) for invalid VERIQ_EXPECTED_ENV and unknown flags
    const tsxBin = path.resolve('node_modules/.bin/tsx');
    let cliExitCode = 0;
    let cliStdout = '';
    try {
      await execFileAsync(tsxBin, ['scripts/verify-api-key.ts', '--developer-only'], {
        env: {
          ...process.env,
          VERIQ_API_BASE_URL: 'https://veriq.example.org',
          VERIQ_API_KEY: sampleTestKey,
          VERIQ_EXPECTED_ENV: 'staging',
        },
      });
    } catch (err) {
      const e = err as { code?: number; stdout?: string };
      cliExitCode = e.code ?? -1;
      cliStdout = e.stdout ?? '';
    }
    assert.equal(cliExitCode, 2);
    assert.equal(cliStdout.includes(sampleTestKey), false);
    const parsedCli = JSON.parse(cliStdout) as { overall: string; mode: string; requestsExecuted: number };
    assert.equal(parsedCli.overall, 'BLOCKED');
    assert.equal(parsedCli.mode, 'developer_only');
    assert.equal(parsedCli.requestsExecuted, 0);

    const parsedUnknown = parseCliArgs(['--unknown', sampleTestKey]);
    assert.equal(parsedUnknown.ok, false);
    if (!parsedUnknown.ok) {
      assert.equal(parsedUnknown.reason.includes(sampleTestKey), false);
    }
  });

  it('executes strictly one GET /api/v1/developer request in developer-only mode for valid test and live keys', async () => {
    const orgId = '01950000-0000-7000-8000-000000000101';
    const consumerId = '01950000-0000-7000-8000-000000000202';
    const credentialId = '01950000-0000-7000-8000-000000000303';

    for (const targetEnv of ['test', 'live'] as const) {
      const prefix = `veriq_${targetEnv}_devonly0001`;
      const rawKey = `${prefix}.${'K'.repeat(43)}`;
      const calls: Array<{ url: string; method: string; hasApiKeyHeader: boolean }> = [];

      const report = await runApiKeyVerification({
        developerOnly: true,
        env: {
          VERIQ_API_BASE_URL: 'https://veriq.example.org',
          VERIQ_API_KEY: rawKey,
          VERIQ_EXPECTED_ENV: targetEnv,
          VERIQ_EXPECTED_ORG_ID: orgId,
          VERIQ_EXPECTED_CONSUMER_ID: consumerId,
          VERIQ_EXPECTED_SCOPES: 'evidence:read,evidence:verify',
        },
        fetchImpl: async (input, init) => {
          const url = String(input);
          const method = init?.method ?? 'GET';
          const headers = new Headers(init?.headers);
          calls.push({
            url,
            method,
            hasApiKeyHeader: headers.get('x-api-key') === rawKey,
          });
          return new Response(
            JSON.stringify({
              ok: true,
              data: {
                authMode: 'api_key',
                principal: {
                  organizationId: orgId,
                  organizationSlug: 'veriq-test-org',
                  planTier: 'pilot',
                  consumerId,
                  consumerName: `${targetEnv} app`,
                  credentialId,
                  keyPrefix: prefix,
                  environment: targetEnv,
                  scopes: ['evidence:read', 'evidence:verify'],
                },
              },
              meta: { correlationId: 'corr-devonly-1234' },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        },
      });

      assert.equal(report.overall, 'PASS');
      assert.equal(report.mode, 'developer_only');
      assert.equal(report.requestsExecuted, 1);
      assert.equal(report.disclosure, DEVELOPER_ONLY_DISCLOSURE);
      assert.deepEqual(calls, [
        {
          url: 'https://veriq.example.org/api/v1/developer',
          method: 'GET',
          hasApiKeyHeader: true,
        },
      ]);

      const checkNames = report.checks.map((c) => c.name);
      assert.equal(checkNames.includes('invalid_key_rejected'), false);
      assert.equal(checkNames.includes('missing_key_rejected'), false);
      assert.equal(checkNames.includes('scope_evidence_read_usage'), false);
      assert.equal(checkNames.includes('scope_evidence_extract'), false);
      assert.equal(checkNames.includes('valid_key_auth'), true);
      assert.equal(checkNames.includes('environment_enforcement'), true);
      assert.equal(checkNames.includes('organization_binding'), true);
      assert.equal(checkNames.includes('consumer_binding'), true);
      assert.equal(checkNames.includes('expected_scopes_present'), true);

      const serialized = JSON.stringify(report);
      assert.equal(serialized.includes(rawKey), false);
      assert.equal(serialized.toLowerCase().includes('authorization'), false);
      assert.equal(serialized.toLowerCase().includes('secrethmacsha256'), false);
    }
  });

  it('does not follow redirects when sending an API key', async () => {
    const rawKey = `veriq_test_redirect0001.${'R'.repeat(43)}`;
    const calls: Array<{ url: string; redirect: RequestRedirect | undefined }> = [];
    const report = await runApiKeyVerification({
      developerOnly: true,
      env: {
        VERIQ_API_BASE_URL: 'https://veriq.example.org',
        VERIQ_API_KEY: rawKey,
      },
      fetchImpl: async (input, init) => {
        calls.push({
          url: String(input),
          redirect: init?.redirect,
        });
        return new Response(null, {
          status: 302,
          headers: { Location: 'https://attacker.example/collect' },
        });
      },
    });

    assert.deepEqual(calls, [
      {
        url: 'https://veriq.example.org/api/v1/developer',
        redirect: 'manual',
      },
    ]);
    assert.equal(report.overall, 'FAIL');
    assert.equal(report.checks[0]?.httpStatus, 302);
    assert.equal(report.requestsExecuted, 1);
    assert.equal(JSON.stringify(report).includes(rawKey), false);
  });

  it('handles HTTP 401, 403, 503, missing authMode, invalid principal.environment, missing scopes, and secret echoes cleanly', async () => {
    const prefix = 'veriq_test_errprobe0001';
    const rawKey = `${prefix}.${'Z'.repeat(43)}`;
    const orgId = '01950000-0000-7000-8000-000000000111';
    const consumerId = '01950000-0000-7000-8000-000000000222';

    const statusCases: Array<{ status: number; code: string; expectedLabel: RegExp }> = [
      { status: 401, code: 'INVALID_API_KEY', expectedLabel: /HTTP 401 \(INVALID_API_KEY\)/ },
      { status: 403, code: 'API_CONSUMER_DISABLED', expectedLabel: /HTTP 403 \(API_CONSUMER_DISABLED\)/ },
      { status: 503, code: 'API_AUTH_PEPPER_UNAVAILABLE', expectedLabel: /HTTP 503 \(API_AUTH_PEPPER_UNAVAILABLE\)/ },
    ];

    for (const tc of statusCases) {
      let calls = 0;
      const report = await runApiKeyVerification({
        developerOnly: true,
        env: {
          VERIQ_API_BASE_URL: 'https://veriq.example.org',
          VERIQ_API_KEY: rawKey,
          VERIQ_EXPECTED_ENV: 'test',
        },
        fetchImpl: async () => {
          calls += 1;
          return new Response(
            JSON.stringify({
              ok: false,
              code: tc.code,
              message: `Denied for key=${rawKey} digest=${'f'.repeat(64)}`,
            }),
            { status: tc.status, headers: { 'Content-Type': 'application/json' } }
          );
        },
      });
      assert.equal(calls, 1);
      assert.equal(report.requestsExecuted, 1);
      assert.equal(report.overall, 'FAIL');
      const authCheck = report.checks.find((c) => c.name === 'valid_key_auth');
      assert.equal(authCheck?.httpStatus, tc.status);
      assert.equal(authCheck?.errorCode, tc.code);
      assert.equal(JSON.stringify(report).includes(rawKey), false);
      assert.equal(JSON.stringify(report).includes('f'.repeat(64)), false);
      // Either flagged as secret echo leak or classified with redacted HTTP status
      assert.ok(
        /echoed the raw API key/i.test(authCheck?.evidence ?? '') ||
          tc.expectedLabel.test(authCheck?.evidence ?? '')
      );
    }

    // HTTP 401/403/503 without echoed secret produces exact classification
    for (const tc of statusCases) {
      const report = await runApiKeyVerification({
        developerOnly: true,
        env: {
          VERIQ_API_BASE_URL: 'https://veriq.example.org',
          VERIQ_API_KEY: rawKey,
          VERIQ_EXPECTED_ENV: 'test',
        },
        fetchImpl: async () =>
          new Response(
            JSON.stringify({ ok: false, code: tc.code, message: 'Safe denial message.' }),
            { status: tc.status, headers: { 'Content-Type': 'application/json' } }
          ),
      });
      assert.equal(report.overall, 'FAIL');
      assert.match(report.checks[0]?.evidence ?? '', tc.expectedLabel);
    }

    // HTTP 200 with wrong authMode must fail
    const wrongModeReport = await runApiKeyVerification({
      developerOnly: true,
      env: {
        VERIQ_API_BASE_URL: 'https://veriq.example.org',
        VERIQ_API_KEY: rawKey,
        VERIQ_EXPECTED_ENV: 'test',
      },
      fetchImpl: async () =>
        new Response(
          JSON.stringify({ ok: true, data: { authMode: 'user_session', principal: {} } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        ),
    });
    assert.equal(wrongModeReport.overall, 'FAIL');
    assert.equal(wrongModeReport.requestsExecuted, 1);
    assert.match(wrongModeReport.checks[0]?.evidence ?? '', /authMode/i);

    // HTTP 200 with invalid principal.environment must fail closed (never coerce to 'test')
    const badEnvReport = await runApiKeyVerification({
      developerOnly: true,
      env: {
        VERIQ_API_BASE_URL: 'https://veriq.example.org',
        VERIQ_API_KEY: rawKey,
        VERIQ_EXPECTED_ENV: 'test',
      },
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            ok: true,
            data: {
              authMode: 'api_key',
              principal: {
                organizationId: orgId,
                consumerId,
                keyPrefix: prefix,
                environment: 'staging',
                scopes: ['evidence:read'],
              },
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        ),
    });
    assert.equal(badEnvReport.overall, 'FAIL');
    assert.equal(badEnvReport.principal, null);

    // Mismatched consumer & missing expected scope in developer-only mode
    const bindingFailReport = await runApiKeyVerification({
      developerOnly: true,
      env: {
        VERIQ_API_BASE_URL: 'https://veriq.example.org',
        VERIQ_API_KEY: rawKey,
        VERIQ_EXPECTED_ENV: 'test',
        VERIQ_EXPECTED_ORG_ID: orgId,
        VERIQ_EXPECTED_CONSUMER_ID: '01950000-0000-7000-8000-000000000999',
        VERIQ_EXPECTED_SCOPES: 'evidence:read,evidence:extract',
      },
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            ok: true,
            data: {
              authMode: 'api_key',
              principal: {
                organizationId: orgId,
                consumerId,
                keyPrefix: prefix,
                environment: 'test',
                scopes: ['evidence:read'],
              },
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        ),
    });
    assert.equal(bindingFailReport.overall, 'FAIL');
    assert.equal(bindingFailReport.requestsExecuted, 1);
    assert.equal(bindingFailReport.checks.find((c) => c.name === 'organization_binding')?.status, 'PASS');
    assert.equal(bindingFailReport.checks.find((c) => c.name === 'consumer_binding')?.status, 'FAIL');
    assert.equal(bindingFailReport.checks.find((c) => c.name === 'expected_scopes_present')?.status, 'FAIL');
  });
});
