import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync, type SpawnOptions } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import { SignJWT } from 'jose';
import { createVeriqApp } from '../server.js';
import {
  createAdminAuthRouter,
  hashAdminPassword,
  verifyAdminPassword,
} from '../server/adminAuth.js';
import { validatePublicTargetUrlWithDns } from '../server/crawlerWorkerClient.js';
import { JobConflictError, Phase2SqliteStore } from '../server/phase2Db.js';
import {
  redactSensitiveText,
  validateSecurityEnvironment,
  type RedactionOptions,
} from '../server/security.js';
import { DatabaseSync } from 'node:sqlite';

const TEST_JWT_SECRET = 'veriq-phase2-super-strong-jwt-secret-key-2026-0123456789';
const TEST_ADMIN_PASS = 'VeriqStrongAdminPass!2026';
const TEST_ADMIN_HASH = hashAdminPassword(TEST_ADMIN_PASS);

function makeTestEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    ADMIN_USERNAME: 'veriq_admin',
    ADMIN_PASSWORD_HASH: TEST_ADMIN_HASH,
    JWT_SECRET: TEST_JWT_SECRET,
    JWT_EXPIRES_IN_SEC: '900',
    STRICT_ENV_VALIDATION: 'false',
    GEMINI_API_KEY: ['AIza', 'SyTestFakeSecretKeyShouldNeverLeak123456'].join(''),
    ...overrides,
  };
}

async function startTestHttpServer(options?: Parameters<typeof createVeriqApp>[0]) {
  const { app, store } = await createVeriqApp({
    skipFrontendMiddleware: true,
    ...options,
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    store: store as Phase2SqliteStore,
    async close() {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await store.close();
    },
  };
}

async function issueCustomRoleToken(role: string, expiresOffsetSec = 600): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  return new SignJWT({ role })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setSubject('non_admin_user')
    .setJti(`test-jti-${Math.random().toString(36).slice(2)}`)
    .setIssuer('veriq-api')
    .setAudience('veriq-admin')
    .setIssuedAt(nowSec)
    .setExpirationTime(nowSec + expiresOffsetSec)
    .sign(new TextEncoder().encode(TEST_JWT_SECRET));
}

test('Password hashing uses salted scrypt and verifies timing-safely', () => {
  const h1 = hashAdminPassword('AnotherStrongPass!99');
  const h2 = hashAdminPassword('AnotherStrongPass!99');
  assert.match(h1, /^scrypt\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
  assert.notEqual(h1, h2);
  assert.equal(verifyAdminPassword('AnotherStrongPass!99', h1), true);
  assert.equal(verifyAdminPassword('WrongPassword!99', h1), false);
});

test('Environment validation fails closed under STRICT_ENV_VALIDATION=true when secrets missing or placeholders', () => {
  assert.throws(
    () =>
      validateSecurityEnvironment({
        STRICT_ENV_VALIDATION: 'true',
        ADMIN_USERNAME: 'admin',
        ADMIN_PASSWORD_HASH: 'not-a-hash',
        JWT_SECRET: 'MY_DEV_SECRET',
      }),
    /STRICT_ENV_VALIDATION_FAILED/
  );

  const permissive = validateSecurityEnvironment({ STRICT_ENV_VALIDATION: 'false' });
  assert.equal(permissive.adminAuthConfigured, false);
});

test('Secret redaction masks API keys, scrypt hashes, PostgreSQL DSNs, Bearer JWTs, and filesystem paths', () => {
  const syntheticApiKey = ['AIza', 'SyDummySecretValue1234567890'].join('');
  const leaked =
    `err ${syntheticApiKey} postgresql://user:pass@db.host/veriq Bearer abc.def.ghi /app/applet/server.ts scrypt$aaaa$bbbb`;
  const clean = redactSensitiveText(leaked);
  assert.doesNotMatch(clean, /AIzaSyDummy|user:pass|abc\.def\.ghi|\/app\/applet|scrypt\$aaaa/);
});

test('DNS-aware URL SSRF validator blocks private hostnames, DNS rebinding IPs, and non-HTTP schemes', async () => {
  const loopbackDns = async () => [{ address: '127.0.0.1', family: 4 }];
  const metadataDns = async () => [{ address: '169.254.169.254', family: 4 }];
  const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];

  const r1 = await validatePublicTargetUrlWithDns('http://127.0.0.1/admin', publicDns);
  assert.equal(r1.valid, false);

  const r2 = await validatePublicTargetUrlWithDns('https://rebind.who.int/page', loopbackDns);
  assert.equal(r2.valid, false);

  const r3 = await validatePublicTargetUrlWithDns('https://meta.who.int/latest', metadataDns);
  assert.equal(r3.valid, false);

  const r4 = await validatePublicTargetUrlWithDns('file:///etc/passwd', publicDns);
  assert.equal(r4.valid, false);

  const r5 = await validatePublicTargetUrlWithDns('https://www.who.int/news', publicDns);
  assert.equal(r5.valid, true);
  assert.equal(r5.hostname, 'who.int');
});

test('Fail-closed 503 when admin secrets are absent, while /api/health and /api/search stay intact', async () => {
  const srv = await startTestHttpServer({
    sqlitePath: ':memory:',
    getEnv: () => ({
      NODE_ENV: 'test',
      VERIQ_STORAGE_BACKEND: 'sqlite',
      STRICT_ENV_VALIDATION: 'false',
    }),
  });
  try {
    const healthRes = await fetch(`${srv.baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthBody = (await healthRes.json()) as { ok: boolean; adminAuthConfigured: boolean };
    assert.equal(healthBody.ok, true);
    assert.equal(healthBody.adminAuthConfigured, false);
    assert.ok(healthRes.headers.get('x-content-type-options') === 'nosniff');
    assert.equal(healthRes.headers.get('x-frame-options'), null); // Must not block AI Studio iframe

    const loginRes = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    assert.equal(loginRes.status, 503);

    const jobsRes = await fetch(`${srv.baseUrl}/api/admin/jobs`);
    assert.equal(jobsRes.status, 503);
  } finally {
    await srv.close();
  }
});

test('Full Admin Auth RBAC, short-lived JWT, logout revocation, lockout, and no registration endpoint', async () => {
  const srv = await startTestHttpServer({
    sqlitePath: ':memory:',
    getEnv: () => makeTestEnv(),
    loginRateLimitMax: 20,
    lockoutMaxAttempts: 4,
    adminRouteOptions: {
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
    },
  });

  try {
    // No signup/registration route exists
    const registerRes = await fetch(`${srv.baseUrl}/api/admin/auth/register`, { method: 'POST' });
    assert.equal(registerRes.status, 404);

    // Unauthenticated request rejected with 401
    const unauthRes = await fetch(`${srv.baseUrl}/api/admin/jobs`);
    assert.equal(unauthRes.status, 401);

    // Non-admin role JWT rejected with 403
    const viewerJwt = await issueCustomRoleToken('viewer', 600);
    const forbiddenRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      headers: { Authorization: `Bearer ${viewerJwt}` },
    });
    assert.equal(forbiddenRes.status, 403);

    // Expired JWT rejected with 401
    const expiredJwt = await issueCustomRoleToken('crawler_admin', -60);
    const expiredRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      headers: { Authorization: `Bearer ${expiredJwt}` },
    });
    assert.equal(expiredRes.status, 401);

    // Wrong password returns generic 401 INVALID_CREDENTIALS
    const badLogin = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: 'WrongPassword123' }),
    });
    assert.equal(badLogin.status, 401);
    const badBody = (await badLogin.json()) as { code: string };
    assert.equal(badBody.code, 'INVALID_CREDENTIALS');

    // Valid login issues short-lived Bearer JWT without exposing hash or secret
    const okLogin = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    assert.equal(okLogin.status, 200);
    const okRaw = await okLogin.text();
    assert.doesNotMatch(okRaw, new RegExp(TEST_JWT_SECRET));
    assert.doesNotMatch(okRaw, /scrypt\$/);
    const okData = JSON.parse(okRaw) as { token: string; expiresInSec: number; admin: { role: string } };
    assert.equal(okData.admin.role, 'crawler_admin');
    assert.equal(okData.expiresInSec, 900);

    // Logout revokes token persistently in DB
    const logoutRes = await fetch(`${srv.baseUrl}/api/admin/auth/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${okData.token}` },
    });
    assert.equal(logoutRes.status, 200);

    const afterLogout = await fetch(`${srv.baseUrl}/api/admin/auth/me`, {
      headers: { Authorization: `Bearer ${okData.token}` },
    });
    assert.equal(afterLogout.status, 401);

    // Brute-force lockout after repeated failures returns 429
    let lockStatus = 0;
    for (let i = 0; i < 4; i++) {
      const r = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'veriq_admin', password: `Wrong-${i}` }),
      });
      lockStatus = r.status;
    }
    assert.equal(lockStatus, 429);
  } finally {
    await srv.close();
  }
});

test('Job Control API validates SSRF, allowlist, duplicates, concurrency, worker dispatch, cancellation, audit logs, and CORS', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-phase2-api-'));
  const dbPath = path.join(tmpDir, 'phase2_api.sqlite3');

  // Spawn real Python worker subprocess against shared SQLite DB with fail-closed offline DNS + fetcher isolation
  const srv = await startTestHttpServer({
    sqlitePath: dbPath,
    getEnv: () =>
      makeTestEnv({
        ALLOWED_ORIGIN: 'https://veriq.vercel.app',
      }),
    adminRouteOptions: {
      dnsLookupFn: async (host) =>
        host === 'rebind.who.int'
          ? [{ address: '10.0.0.5', family: 4 }]
          : [{ address: '93.184.216.34', family: 4 }],
      workerOptions: {
        spawnChild: ((
          command: string,
          argsOrOpts?: readonly string[] | SpawnOptions,
          maybeOpts?: SpawnOptions
        ) => {
          const args = Array.isArray(argsOrOpts) ? argsOrOpts : [];
          const spawnOptions: SpawnOptions = Array.isArray(argsOrOpts)
            ? (maybeOpts ?? {})
            : ((argsOrOpts as SpawnOptions | undefined) ?? {});
          assert.deepEqual(args.slice(0, 4), ['-m', 'crawler.cli', 'run-job', '--job-id']);
          const jobIdIdx = args.indexOf('--job-id');
          const sqliteIdx = args.indexOf('--sqlite-path');
          const targetJobId = jobIdIdx >= 0 ? (args[jobIdIdx + 1] ?? '') : '';
          const targetSqlitePath = sqliteIdx >= 0 ? (args[sqliteIdx + 1] ?? dbPath) : dbPath;
          const offlineWorkerScript = [
            'import json, socket, sys',
            'import crawler.security as sec',
            'from crawler.security import HttpResponseData',
            'from crawler.worker import run_crawl_job',
            'def _offline_getaddrinfo(host, port, *rest, **kwargs):',
            '    clean = (host or "").strip().lower()',
            '    if clean == "who.int" or clean.endswith(".who.int"):',
            '        return [(sec.socket.AF_INET, sec.socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 443))]',
            '    raise socket.gaierror(f"offline test blocked unexpected DNS lookup: {clean}")',
            'sec.socket.getaddrinfo = _offline_getaddrinfo',
            'def _offline_fetcher(url, _timeout):',
            '    if url == "https://who.int/robots.txt" or url == "https://www.who.int/robots.txt":',
            '        return HttpResponseData(final_url=url, status=200, headers={"content-type": "text/plain"}, body=b"User-agent: *\\nAllow: /\\n")',
            '    return HttpResponseData(final_url=url, status=404, headers={"content-type": "text/html"}, body=b"")',
            'res = run_crawl_job(sys.argv[1], sqlite_path=sys.argv[2], enforce_rate_limit=False, fetcher=_offline_fetcher)',
            'print(json.dumps(res))',
            'sys.exit(0 if res.get("ok") or res.get("status") == "cancelled" else 1)',
          ].join('\n');
          return spawn(
            command,
            ['-c', offlineWorkerScript, targetJobId, targetSqlitePath],
            spawnOptions
          );
        }) as unknown as typeof spawn,
      },
    },
  });

  try {
    // CORS rejects unknown origin, permits configured Vercel frontend with Authorization header
    const badCors = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      headers: { Origin: 'https://evil.example.com' },
    });
    assert.equal(badCors.status, 403);

    const preflight = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://veriq.vercel.app' },
    });
    assert.equal(preflight.status, 204);
    assert.match(preflight.headers.get('access-control-allow-headers') ?? '', /Authorization/);

    // Login as admin
    const loginRes = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    const { token } = (await loginRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    };

    // Rejects invalid/disallowed/SSRF seed URLs
    const ssrfRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ seedUrls: ['https://rebind.who.int/secret'] }),
    });
    assert.equal(ssrfRes.status, 400);

    const unapprovedDomain = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ seedUrls: ['https://example.org/article'] }),
    });
    assert.equal(unapprovedDomain.status, 400);

    // Rejects invalid UUID params
    const badId = await fetch(`${srv.baseUrl}/api/admin/jobs/not-a-uuid`, {
      headers: authHeaders,
    });
    assert.equal(badId.status, 400);

    // Creates valid queued job
    const createRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        runLabel: 'who-pilot-check',
        seedUrls: ['https://www.who.int/news/air-quality-2025'],
        maxDocuments: 5,
        maxDepth: 0,
        timeoutSec: 60,
      }),
    });
    assert.equal(createRes.status, 201);
    const { job: job1 } = (await createRes.json()) as { job: { id: string; status: string } };
    assert.equal(job1.status, 'queued');

    // Prevents duplicate active job with same URL set
    const dupRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        runLabel: 'dup-check',
        seedUrls: ['https://www.who.int/news/air-quality-2025'],
      }),
    });
    assert.equal(dupRes.status, 409);

    // Stop queued job transitions immediately to cancelled
    const stopQueuedRes = await fetch(`${srv.baseUrl}/api/admin/jobs/${job1.id}/stop`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.equal(stopQueuedRes.status, 200);
    const stopQueuedData = (await stopQueuedRes.json()) as {
      outcome: string;
      job: { status: string; errorCode: string };
    };
    assert.equal(stopQueuedData.outcome, 'cancelled_immediately');
    assert.equal(stopQueuedData.job.status, 'cancelled');

    // Create a second job and run real Python worker CLI subprocess against shared SQLite DB (with DNS blocked/offline safe error capture)
    const create2Res = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        runLabel: 'real-worker-exec',
        seedUrls: ['https://who.int/robots-check-missing'],
        maxDocuments: 1,
        timeoutSec: 30,
      }),
    });
    assert.equal(create2Res.status, 201);
    const { job: job2 } = (await create2Res.json()) as { job: { id: string } };

    // Real Python worker subprocess executes and persists status & crawl_run_id into SQLite
    const startRes = await fetch(`${srv.baseUrl}/api/admin/jobs/${job2.id}/start`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.equal(startRes.status, 200);
    const startData = (await startRes.json()) as {
      ok: boolean;
      job: { status: string; workerPid: number | null };
    };
    assert.ok(['running', 'completed'].includes(startData.job.status));
    assert.ok(startData.job.workerPid !== null);

    // Wait briefly until Python run-job subprocess exits cleanly
    const waitDeadline = Date.now() + 8000;
    let finalStatus = startData.job.status;
    while (finalStatus === 'running' && Date.now() < waitDeadline) {
      await new Promise((r) => setTimeout(r, 150));
      const st = await fetch(`${srv.baseUrl}/api/admin/jobs/${job2.id}/status`, {
        headers: authHeaders,
      });
      const stJson = (await st.json()) as { status: string };
      finalStatus = stJson.status;
    }
    assert.equal(finalStatus, 'completed');

    // Audit logs recorded creation, login, stop, start, and job lifecycle without exposing secrets
    const auditRes = await fetch(`${srv.baseUrl}/api/admin/audit-logs?limit=30`, {
      headers: authHeaders,
    });
    assert.equal(auditRes.status, 200);
    const auditRaw = await auditRes.text();
    assert.doesNotMatch(auditRaw, new RegExp(TEST_JWT_SECRET));
    assert.doesNotMatch(auditRaw, /AIzaSyTestFakeSecret/);
    assert.doesNotMatch(auditRaw, /scrypt\$/);
    const { logs } = JSON.parse(auditRaw) as { logs: Array<{ eventType: string }> };
    const eventTypes = new Set(logs.map((l) => l.eventType));
    assert.ok(eventTypes.has('admin_login_success'));
    assert.ok(eventTypes.has('job_created'));
    assert.ok(eventTypes.has('job_cancelled'));
    assert.ok(eventTypes.has('job_started'));
    assert.ok(eventTypes.has('job_completed'));

    // Exceeding 64kb JSON body limit on /api/admin returns 413 PAYLOAD_TOO_LARGE JSON
    const hugePayload = JSON.stringify({ runLabel: 'a'.repeat(70 * 1024) });
    const tooLargeRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: hugePayload,
    });
    assert.equal(tooLargeRes.status, 413);
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Serverless Vercel deployment fails closed (503) on /start unless CRAWLER_WORKER_URL is configured', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-vercel-guard-'));
  const dbPath = path.join(tmpDir, 'vercel_guard.sqlite3');

  const srv = await startTestHttpServer({
    sqlitePath: dbPath,
    getEnv: () => makeTestEnv({ VERCEL: '1' }),
    adminRouteOptions: {
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
    },
  });

  try {
    const loginRes = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    const { token } = (await loginRes.json()) as { token: string };

    const createRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ seedUrls: ['https://www.who.int/news'] }),
    });
    assert.equal(createRes.status, 201);
    const { job } = (await createRes.json()) as { job: { id: string } };

    const startRes = await fetch(`${srv.baseUrl}/api/admin/jobs/${job.id}/start`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(startRes.status, 503);
    const startBody = (await startRes.json()) as { code: string; job: { status: string } };
    assert.equal(startBody.code, 'WORKER_UNAVAILABLE_ON_SERVERLESS');
    assert.equal(startBody.job.status, 'queued'); // Never falsely transitions to running
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Phase 2 PostgreSQL migration & admin role scripts contain valid SQL and least-privilege grants', () => {
  const mig = fs.readFileSync(path.resolve(process.cwd(), 'db/migrations/002_phase2_jobs_audit.sql'), 'utf8');
  assert.match(mig, /CREATE TABLE IF NOT EXISTS public\.crawl_jobs/i);
  assert.match(mig, /CREATE TABLE IF NOT EXISTS public\.revoked_tokens/i);
  assert.match(mig, /CREATE TABLE IF NOT EXISTS public\.audit_logs/i);

  const roles = fs.readFileSync(path.resolve(process.cwd(), 'db/roles/003_phase2_admin_roles.sql'), 'utf8');
  assert.match(roles, /veriq_api_admin/);
  assert.match(roles, /NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION/);
  assert.doesNotMatch(roles, /GRANT CONNECT ON DATABASE\s+current_database\(\)/i);
  assert.match(
    roles,
    /SELECT format\('GRANT CONNECT ON DATABASE %I TO veriq_api_admin', current_database\(\)\)\s*\r?\n\\gexec/i
  );
  assert.match(roles, /REVOKE ALL ON TABLE public\.crawl_jobs, public\.revoked_tokens, public\.audit_logs FROM veriq_api_ro/);
  assert.match(roles, /REVOKE ALL ON TABLE public\.audit_logs FROM veriq_crawler_rw/);
  assert.match(roles, /GRANT INSERT\s+ON TABLE public\.audit_logs\s+TO veriq_crawler_rw/is);
  assert.doesNotMatch(
    roles,
    /GRANT[^;]*\b(?:SELECT|UPDATE|DELETE)\b[^;]*ON TABLE[^;]*public\.audit_logs[^;]*TO veriq_crawler_rw/is
  );
  assert.match(roles, /REVOKE ALL ON TABLE public\.revoked_tokens FROM veriq_crawler_rw/);
  assert.doesNotMatch(roles, /PASSWORD\s+'[^:]/i);
});

test('Phase2SqliteStore seeds sreda.gov.bd disabled by default while keeping valid domains enabled', async () => {
  const srv = await startTestHttpServer({
    sqlitePath: ':memory:',
    getEnv: () => makeTestEnv(),
  });
  try {
    assert.equal(srv.store.isDomainAllowed('sreda.gov.bd'), false);
    assert.equal(srv.store.isDomainAllowed('who.int'), true);
    assert.equal(srv.store.isDomainAllowed('worldbank.org'), true);
    assert.equal(srv.store.isDomainAllowed('bn.wikipedia.org'), true);
  } finally {
    await srv.close();
  }
});

test('Password hash CLI script generates valid scrypt hash via environment input', () => {
  const out = spawnSync('npx', ['tsx', 'scripts/hash-admin-password.ts'], {
    cwd: process.cwd(),
    env: { ...process.env, VERIQ_ADMIN_PASSWORD_INPUT: 'CliStrongSecretPass!2026' },
    encoding: 'utf8',
  });
  assert.equal(out.status, 0);
  assert.match(out.stdout, /scrypt\$[0-9a-f]{32}\$[0-9a-f]{128}/);
  assert.equal(out.stdout.includes('CliStrongSecretPass!2026'), false);
});

test('PostgreSQL SCRAM-SHA-256 CLI script generates RFC 7677 verifier without echoing password', () => {
  const secretInput = 'PgRoleStrongSecret!2026';
  const out = spawnSync('npx', ['tsx', 'scripts/hash-pg-scram.ts'], {
    cwd: process.cwd(),
    env: { ...process.env, VERIQ_PG_PASSWORD_INPUT: secretInput },
    encoding: 'utf8',
  });
  assert.equal(out.status, 0);
  assert.match(
    out.stdout.trim(),
    /^SCRAM-SHA-256\$4096:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/
  );
  assert.equal(out.stdout.includes(secretInput), false);
  assert.equal(out.stderr.includes(secretInput), false);
});

test('Authorized admin frontier observability endpoints expose safe counts without leaking secrets or paths', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-frontier-obs-'));
  const dbPath = path.join(tmpDir, 'frontier_obs.sqlite3');

  const srv = await startTestHttpServer({
    sqlitePath: dbPath,
    getEnv: () => makeTestEnv(),
  });

  try {
    // Seed SQLite frontier & worker heartbeat rows directly via sqlite connection
    const rawDb = new DatabaseSync(dbPath);
    try {
      rawDb.exec(`
        CREATE TABLE IF NOT EXISTS crawl_urls (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          domain_id INTEGER NOT NULL,
          canonical_url TEXT NOT NULL UNIQUE,
          url_hash TEXT NOT NULL UNIQUE,
          status TEXT NOT NULL,
          last_crawled_at TEXT,
          lease_owner TEXT
        );
        CREATE TABLE IF NOT EXISTS crawler_workers (
          worker_id TEXT PRIMARY KEY,
          pid INTEGER,
          status TEXT NOT NULL,
          active_tasks INTEGER NOT NULL DEFAULT 0,
          max_concurrency INTEGER NOT NULL DEFAULT 2,
          last_heartbeat_at TEXT NOT NULL
        );
      `);
      rawDb
        .prepare(
          "INSERT INTO crawl_urls (domain_id, canonical_url, url_hash, status, last_crawled_at, lease_owner) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .run(1, 'https://who.int/p1', 'a'.repeat(64), 'pending', null, null);
      rawDb
        .prepare(
          "INSERT INTO crawl_urls (domain_id, canonical_url, url_hash, status, last_crawled_at, lease_owner) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .run(1, 'https://who.int/p2', 'b'.repeat(64), 'processing', null, 'worker-alpha');
      rawDb
        .prepare(
          "INSERT INTO crawl_urls (domain_id, canonical_url, url_hash, status, last_crawled_at, lease_owner) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .run(1, 'https://who.int/p3', 'c'.repeat(64), 'retry_scheduled', null, null);
      rawDb
        .prepare(
          "INSERT INTO crawl_urls (domain_id, canonical_url, url_hash, status, last_crawled_at, lease_owner) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .run(1, 'https://who.int/p4', 'd'.repeat(64), 'fetched', '2026-12-16T08:30:00Z', null);
      rawDb
        .prepare(
          "INSERT INTO crawl_urls (domain_id, canonical_url, url_hash, status, last_crawled_at, lease_owner) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .run(1, 'https://who.int/p5', 'e'.repeat(64), 'failed', null, null);
      rawDb
        .prepare(
          "INSERT INTO crawler_workers (worker_id, pid, status, active_tasks, max_concurrency, last_heartbeat_at) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .run('worker-alpha', 4321, 'running', 1, 2, new Date().toISOString());
    } finally {
      rawDb.close();
    }

    // Unauthenticated & non-admin blocked cleanly
    const unauth = await fetch(`${srv.baseUrl}/api/admin/frontier/status`);
    assert.equal(unauth.status, 401);

    const viewerJwt = await issueCustomRoleToken('viewer', 600);
    const nonAdmin = await fetch(`${srv.baseUrl}/api/admin/frontier/status`, {
      headers: { Authorization: `Bearer ${viewerJwt}` },
    });
    assert.equal(nonAdmin.status, 403);

    // Admin login
    const loginRes = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    const { token } = (await loginRes.json()) as { token: string };
    const authHeaders = { Authorization: `Bearer ${token}` };

    const statusRes = await fetch(`${srv.baseUrl}/api/admin/frontier/status`, { headers: authHeaders });
    assert.equal(statusRes.status, 200);
    const statusText = await statusRes.text();
    assert.doesNotMatch(statusText, /sqlite3|frontier_obs|AIza|JWT|scrypt|postgresql:/i);
    const statusJson = JSON.parse(statusText) as {
      frontier: {
        pending: number;
        processing: number;
        completed: number;
        failed: number;
        retryScheduled: number;
        activeWorkers: number;
        activeLeases: number;
        lastSuccessfulProcessingAt: string | null;
      };
    };
    assert.deepEqual(statusJson.frontier, {
      pending: 1,
      processing: 1,
      completed: 1,
      failed: 1,
      retryScheduled: 1,
      activeWorkers: 1,
      activeLeases: 1,
      lastSuccessfulProcessingAt: '2026-12-16T08:30:00Z',
    });

    const jobsRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, { headers: authHeaders });
    assert.equal(jobsRes.status, 200);
    const jobsJson = (await jobsRes.json()) as { frontier: typeof statusJson.frontier };
    assert.deepEqual(jobsJson.frontier, statusJson.frontier);
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Step 4.2: security.ts delegates to central redaction with backward-compatible 1-arg and additive options support', () => {
  const synOpenAi = ['sk-', 'proj-synTestKey1234567890'].join('');
  const synApiHeader = 'syn-x-api-key-99887766';
  const input = [
    `x-api-key: ${synApiHeader}`,
    'Authorization: Token topSecretHeaderVal',
    `url=https://site.example.org/cb?next=https%253A%252F%252Fu%253Ap%2540int.example.invalid%252Fp&q=air`,
    `payload={"nested":{"token":"${synOpenAi}"}}`,
    'host=203.0.113.45 peer=2001:db8::1',
    'SQLSTATE 42501 at 2026-12-19 06:12:34',
    '    at handleRequest (/app/applet/server/crawlerAdminRoutes.ts:145:12)',
  ].join('\n');

  // 1-argument backward compatibility
  const cleanDefault = redactSensitiveText(input);
  assert.doesNotMatch(cleanDefault, new RegExp(synApiHeader));
  assert.doesNotMatch(cleanDefault, /topSecretHeaderVal/);
  assert.doesNotMatch(cleanDefault, /u:p@int\.example\.invalid/);
  assert.doesNotMatch(cleanDefault, new RegExp(synOpenAi));
  assert.doesNotMatch(cleanDefault, /203\.0\.113\.45|2001:db8::1/);
  assert.doesNotMatch(cleanDefault, /crawlerAdminRoutes\.ts/);
  assert.match(cleanDefault, /SQLSTATE 42501/);
  assert.match(cleanDefault, /q=air/);
  assert.equal(redactSensitiveText(cleanDefault), cleanDefault);

  // Additive RedactionOptions support
  const opts: RedactionOptions = { maxLength: 90, stripStacks: true };
  const cleanBounded = redactSensitiveText(input, opts);
  assert.ok(cleanBounded.length <= 90);
});

test('Step 4.2 + AUD-SEC-005: Phase2SqliteStore.appendAuditLog redacts entry.detail and client ipAddress before persistence', async () => {
  const srv = await startTestHttpServer({
    sqlitePath: ':memory:',
    getEnv: () => makeTestEnv(),
  });
  try {
    const synKey = ['AIza', 'SyAuditDetailSecret1234567890'].join('');
    const padding = 'diagnostic-context-'.repeat(35);
    const rawDetail = [
      `x-api-key: ${synKey}`,
      'postgresql://aud_user:aud_pass@db.example.invalid:5432/veriq_audit',
      padding,
      '    at Object.run (/home/alice/veriq/server/phase2Db.ts:629:5)',
    ].join(' ');

    srv.store.appendAuditLog({
      eventType: 'step42_audit_test',
      actor: 'veriq_admin',
      role: 'crawler_admin',
      ipAddress: '203.0.113.88',
      status: 'failure',
      detail: rawDetail,
    });

    const logs = srv.store.listAuditLogs(10, 0);
    const entry = logs.find((l) => l.eventType === 'step42_audit_test');
    assert.ok(entry, 'Expected stored audit log entry');
    assert.equal(entry.ipAddress, '[REDACTED_IP]');
    assert.ok(entry.detail !== null);
    assert.ok(entry.detail.length <= 500, `Expected detail <= 500 chars, got ${entry.detail.length}`);
    assert.doesNotMatch(entry.detail, /AIzaSyAuditDetailSecret/);
    assert.doesNotMatch(entry.detail, /aud_user|aud_pass/);
    assert.doesNotMatch(entry.detail, /phase2Db\.ts/);
  } finally {
    await srv.close();
  }
});

test('Step 4.2: crawlerAdminRoutes redacts secrets in JobConflictError HTTP responses while preserving static messages and status codes', async () => {
  const srv = await startTestHttpServer({
    sqlitePath: ':memory:',
    getEnv: () => makeTestEnv(),
    adminRouteOptions: {
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
    },
  });

  try {
    const loginRes = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    const { token } = (await loginRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    };

    // 1. Static JobConflictError from real store remains clear & intact
    const job1Res = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ seedUrls: ['https://www.who.int/news/static-conflict-test'] }),
    });
    assert.equal(job1Res.status, 201);
    const dupRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ seedUrls: ['https://www.who.int/news/static-conflict-test'] }),
    });
    assert.equal(dupRes.status, 409);
    const dupBody = (await dupRes.json()) as { code: string; message: string };
    assert.equal(dupBody.code, 'DUPLICATE_ACTIVE_JOB');
    assert.equal(dupBody.message, 'An active or queued crawl job with the same seed URLs already exists.');

    // 2. Secret-bearing JobConflictError on /jobs POST is redacted while preserving 409 + code
    const synSecret = ['sk-', 'proj-ConflictSecretValue9999'].join('');
    const origCreateJob = srv.store.createJob.bind(srv.store);
    srv.store.createJob = () => {
      throw new JobConflictError(
        'DUPLICATE_ACTIVE_JOB',
        `Conflict on postgresql://job_u:job_p@db.example.invalid/veriq x-api-key: ${synSecret}\n    at createJob (/app/applet/server/phase2Db.ts:400:1)`
      );
    };
    const redactedCreateConflict = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ seedUrls: ['https://www.who.int/news/secret-conflict-test'] }),
    });
    srv.store.createJob = origCreateJob;
    assert.equal(redactedCreateConflict.status, 409);
    const redactedCreateBody = (await redactedCreateConflict.json()) as { code: string; message: string };
    assert.equal(redactedCreateBody.code, 'DUPLICATE_ACTIVE_JOB');
    assert.doesNotMatch(redactedCreateBody.message, /job_u|job_p|db\.example\.invalid|phase2Db\.ts/);
    assert.doesNotMatch(redactedCreateBody.message, new RegExp(synSecret));

    // 3. Secret-bearing JobConflictError on /jobs/:id/stop is redacted while preserving 409 + code
    const validUuid = '00000000-0000-4000-8000-000000000001';
    const origStopJob = srv.store.requestStopJob.bind(srv.store);
    srv.store.requestStopJob = () => {
      throw new JobConflictError(
        'JOB_ALREADY_TERMINAL',
        `Cannot stop job; peer=198.51.100.77 token=${synSecret}\n    at stop (/app/applet/server/phase2Db.ts:570:1)`
      );
    };
    const redactedStopConflict = await fetch(`${srv.baseUrl}/api/admin/jobs/${validUuid}/stop`, {
      method: 'POST',
      headers: authHeaders,
    });
    srv.store.requestStopJob = origStopJob;
    assert.equal(redactedStopConflict.status, 409);
    const redactedStopBody = (await redactedStopConflict.json()) as { code: string; message: string };
    assert.equal(redactedStopBody.code, 'JOB_ALREADY_TERMINAL');
    assert.doesNotMatch(redactedStopBody.message, /198\.51\.100\.77|phase2Db\.ts/);
    assert.doesNotMatch(redactedStopBody.message, new RegExp(synSecret));
  } finally {
    await srv.close();
  }
});

test('R-05 Test A: Blocked admin route requests strip query/fragment/credentials from audit_logs.target_id while preserving safe pathname', async () => {
  const srv = await startTestHttpServer({
    sqlitePath: ':memory:',
    getEnv: () => makeTestEnv(),
  });

  try {
    // 1. Missing Bearer token -> 401 with ?token=secret123&custom=raw_val#frag
    const missingRes = await fetch(
      `${srv.baseUrl}/api/admin/jobs?token=secret123&custom=raw_leak#fragSecret`
    );
    assert.equal(missingRes.status, 401);

    // 2. Invalid JWT -> 401 with ?api_key=secretApiVal
    const invalidRes = await fetch(
      `${srv.baseUrl}/api/admin/jobs?api_key=secretApiVal`,
      { headers: { Authorization: 'Bearer not-a-valid.jwt.token' } }
    );
    assert.equal(invalidRes.status, 401);

    // 3. Wrong role -> 403 with redundant slashes and query secret
    const viewerJwt = await issueCustomRoleToken('viewer', 600);
    const forbiddenRes = await fetch(
      `${srv.baseUrl}/api/admin//audit-logs?token=secret123`,
      { headers: { Authorization: `Bearer ${viewerJwt}` } }
    );
    assert.equal(forbiddenRes.status, 403);

    // 4. Revoked token -> 401 with ?access_token=secretRevoked
    const loginRes = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    assert.equal(loginRes.status, 200);
    const { token } = (await loginRes.json()) as { token: string };
    await fetch(`${srv.baseUrl}/api/admin/auth/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });
    const revokedRes = await fetch(
      `${srv.baseUrl}/api/admin/jobs?access_token=secretRevoked`,
      { headers: { Authorization: `Bearer ${token}` } }
    );
    assert.equal(revokedRes.status, 401);

    const logs = srv.store.listAuditLogs(20, 0);
    const routeEvents = logs.filter((entry) => entry.targetType === 'route');
    assert.equal(routeEvents.length, 4);

    for (const entry of routeEvents) {
      assert.ok(entry.targetId, 'Expected sanitized targetId on route audit entry');
      assert.doesNotMatch(
        entry.targetId,
        /secret123|raw_leak|fragSecret|secretApiVal|secretRevoked|\?|#/
      );
    }

    assert.equal(
      routeEvents.find((e) => e.eventType === 'forbidden_role_attempt')?.targetId,
      '/api/admin/audit-logs'
    );
    assert.equal(
      routeEvents.find((e) => e.eventType === 'revoked_token_attempt')?.targetId,
      '/api/admin/jobs'
    );
  } finally {
    await srv.close();
  }
});

test('R-05 Test B: Failed and locked logins redact DSN/credential/token usernames in audit_logs.actor while preserving safe attribution and lockout', async () => {
  const srv = await startTestHttpServer({
    sqlitePath: ':memory:',
    getEnv: () => makeTestEnv(),
    loginRateLimitMax: 20,
    lockoutMaxAttempts: 2,
  });

  try {
    const dsnUsername = 'postgresql://aud_user:AudSecret99@db.example.invalid/veriq';
    const colonCredUsername = 'ops_user:RawInlinePassword!99';
    const tokenUsername = ['AIza', 'SyActorSecretKey1234567890abcd'].join('');

    // 1. DSN-like username (twice to also trigger lockout)
    const r1 = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: dsnUsername, password: 'WrongPassword1' }),
    });
    assert.equal(r1.status, 401);

    const r2 = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: dsnUsername, password: 'WrongPassword2' }),
    });
    assert.equal(r2.status, 429);

    const rLocked = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: dsnUsername, password: 'WrongPassword3' }),
    });
    assert.equal(rLocked.status, 429);

    // 2. Colon-delimited and API-key usernames
    const rColon = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: colonCredUsername, password: 'WrongPassword1' }),
    });
    assert.equal(rColon.status, 401);

    const rToken = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: tokenUsername, password: 'WrongPassword1' }),
    });
    assert.equal(rToken.status, 401);

    // 3. Legitimate/safe operator username remains attributable
    const rSafeWrongPass = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: 'WrongPassword1' }),
    });
    assert.equal(rSafeWrongPass.status, 401);

    const logs = srv.store.listAuditLogs(20, 0);
    for (const entry of logs) {
      assert.doesNotMatch(
        entry.actor,
        /aud_user|AudSecret99|db\.example\.invalid|RawInlinePassword|AIzaSyActorSecretKey/
      );
    }

    const lockedEntry = logs.find((e) => e.eventType === 'admin_login_locked');
    assert.ok(lockedEntry);
    assert.equal(lockedEntry.actor, '[REDACTED_DSN]');

    const safeFailEntry = logs.find(
      (e) => e.eventType === 'admin_login_failed' && e.actor === 'veriq_admin'
    );
    assert.ok(safeFailEntry, 'Legitimate safe actor attribution must remain functional');

    const anonColonEntry = logs.find(
      (e) => e.eventType === 'admin_login_failed' && e.actor === 'anonymous'
    );
    assert.ok(anonColonEntry, 'Unsafe credential-like actor must fall back to safe representation');
  } finally {
    await srv.close();
  }
});

test('R-05 Test C: Unified audit protection prevents secret/IP leakage across actor, ipAddress, targetId, and detail while preserving UUID targets', async () => {
  const srv = await startTestHttpServer({
    sqlitePath: ':memory:',
    getEnv: () => makeTestEnv(),
  });

  try {
    const synApiKey = ['AIza', 'SyUnifiedAuditKey1234567890'].join('');
    const synOpenAi = ['sk-', 'proj-UnifiedAuditSecret999999'].join('');
    const jobUuid = '11111111-2222-4333-8444-555555555555';

    // Direct store insertion with secrets across all fields
    srv.store.appendAuditLog({
      eventType: 'unified_bypass_probe',
      actor: `postgresql://bypass_u:BypassPass!@db.example.invalid/veriq`,
      role: null,
      ipAddress: '203.0.113.55',
      targetType: 'route',
      targetId: `//u:p@internal.example.invalid/api/admin/jobs?token=secret123&x=${synApiKey}#frag`,
      status: 'blocked',
      detail: `Error connecting from 10.24.0.8 key=${synOpenAi}\n    at handler (/app/applet/server/adminAuth.ts:229:7)`,
    });

    // Normal UUID target + safe actor stays intact
    srv.store.appendAuditLog({
      eventType: 'unified_safe_probe',
      actor: 'veriq_admin',
      role: 'crawler_admin',
      ipAddress: '203.0.113.55',
      targetType: 'crawl_job',
      targetId: jobUuid,
      status: 'success',
      detail: 'Normal job audit entry',
    });

    const logs = srv.store.listAuditLogs(10, 0);
    const probe = logs.find((e) => e.eventType === 'unified_bypass_probe');
    assert.ok(probe);
    assert.doesNotMatch(probe.actor, /bypass_u|BypassPass|db\.example\.invalid/);
    assert.ok(probe.targetId !== null);
    assert.doesNotMatch(probe.targetId, /u:p|secret123|frag|\?|#/);
    assert.doesNotMatch(probe.targetId, new RegExp(synApiKey));
    assert.ok(probe.detail !== null);
    assert.doesNotMatch(probe.detail, /10\.24\.0\.8|adminAuth\.ts/);
    assert.doesNotMatch(probe.detail, new RegExp(synOpenAi));
    assert.equal(probe.ipAddress, '[REDACTED_IP]');

    const safe = logs.find((e) => e.eventType === 'unified_safe_probe');
    assert.ok(safe);
    assert.equal(safe.actor, 'veriq_admin');
    assert.equal(safe.ipAddress, '[REDACTED_IP]');
    assert.equal(safe.targetId, jobUuid);
    assert.equal(safe.detail, 'Normal job audit entry');
  } finally {
    await srv.close();
  }
});

test('R-05 Test D: Login handles token-signing failures safely without leaking secrets or issuing tokens', async () => {
  const store = new Phase2SqliteStore(':memory:');
  store.initialize();
  const app = express();
  app.use(express.json());
  app.use(
    '/api/admin/auth',
    createAdminAuthRouter(store, {
      getEnv: () => makeTestEnv(),
      signTokenFn: async () => {
        throw new Error(
          `JWT signing failure with JWT_SECRET=${TEST_JWT_SECRET} postgresql://sign_u:sign_p@db.example.invalid/veriq\n    at signAdminToken (/app/applet/server/adminAuth.ts:152:1)`
        );
      },
    })
  );

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const res = await fetch(`${baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    assert.equal(res.status, 500);
    const rawBody = await res.text();
    assert.doesNotMatch(rawBody, new RegExp(TEST_JWT_SECRET));
    assert.doesNotMatch(rawBody, /sign_u|sign_p|adminAuth\.ts|tokenType|Bearer/);
    const json = JSON.parse(rawBody) as { code: string; message: string; token?: string };
    assert.equal(json.code, 'AUTH_LOGIN_FAILED');
    assert.equal(json.token, undefined);

    const logs = store.listAuditLogs(10, 0);
    assert.equal(
      logs.some((e) => e.eventType === 'admin_login_success'),
      false,
      'Failed token signing must not record admin_login_success'
    );
    const errEntry = logs.find((e) => e.eventType === 'admin_login_error');
    assert.ok(errEntry, 'Expected admin_login_error audit record');
    assert.equal(errEntry.actor, 'veriq_admin');
    assert.equal(errEntry.status, 'failure');
    assert.ok(errEntry.detail !== null);
    assert.doesNotMatch(errEntry.detail, new RegExp(TEST_JWT_SECRET));
    assert.doesNotMatch(errEntry.detail, /sign_u|sign_p|adminAuth\.ts/);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    store.close();
  }
});

test('R-05 Test E: Admin authentication, /me, audit-logs endpoint, and job audit UUIDs remain compatible', async () => {
  const srv = await startTestHttpServer({
    sqlitePath: ':memory:',
    getEnv: () => makeTestEnv(),
    adminRouteOptions: {
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
    },
  });

  try {
    const loginRes = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    assert.equal(loginRes.status, 200);
    const loginData = (await loginRes.json()) as {
      token: string;
      tokenType: string;
      admin: { username: string; role: string };
    };
    assert.equal(loginData.tokenType, 'Bearer');
    assert.equal(loginData.admin.username, 'veriq_admin');
    assert.equal(loginData.admin.role, 'crawler_admin');

    const meRes = await fetch(`${srv.baseUrl}/api/admin/auth/me`, {
      headers: { Authorization: `Bearer ${loginData.token}` },
    });
    assert.equal(meRes.status, 200);
    const meData = (await meRes.json()) as { username: string; role: string };
    assert.equal(meData.username, 'veriq_admin');
    assert.equal(meData.role, 'crawler_admin');

    const jobRes = await fetch(`${srv.baseUrl}/api/admin/jobs`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${loginData.token}`,
      },
      body: JSON.stringify({ seedUrls: ['https://www.who.int/news/compat-check'] }),
    });
    assert.equal(jobRes.status, 201);
    const { job } = (await jobRes.json()) as { job: { id: string } };

    const auditRes = await fetch(`${srv.baseUrl}/api/admin/audit-logs?limit=20`, {
      headers: { Authorization: `Bearer ${loginData.token}` },
    });
    assert.equal(auditRes.status, 200);
    const { logs } = (await auditRes.json()) as {
      logs: Array<{ eventType: string; actor: string; targetType: string | null; targetId: string | null }>;
    };
    assert.ok(logs.some((l) => l.eventType === 'admin_login_success' && l.actor === 'veriq_admin'));
    assert.ok(
      logs.some(
        (l) =>
          l.eventType === 'job_created' &&
          l.actor === 'veriq_admin' &&
          l.targetType === 'crawl_job' &&
          l.targetId === job.id
      )
    );
  } finally {
    await srv.close();
  }
});

test('R-05 Closure A: reconcileTimedOutJobs() routes audit writes through appendAuditLog sanitization while preserving semantics', () => {
  const store = new Phase2SqliteStore(':memory:');
  store.initialize();

  try {
    const synKey = ['AIza', 'SyTimeoutSecretKey1234567890'].join('');
    const dsnActor = 'postgresql://timeout_u:TimeoutPass!@db.example.invalid/veriq';
    const emailActor = 'ops.lead@example.org';

    const specs: Array<{ url: string; requestedBy: string }> = [
      { url: 'https://www.who.int/news/timeout-dsn', requestedBy: dsnActor },
      { url: 'https://www.who.int/news/timeout-email', requestedBy: emailActor },
      { url: 'https://www.who.int/news/timeout-key', requestedBy: synKey },
      { url: 'https://www.who.int/news/timeout-safe', requestedBy: 'veriq_admin' },
    ];

    const createdIds: string[] = [];
    for (let i = 0; i < specs.length; i++) {
      const job = store.createJob({
        runLabel: `timeout-${i}`,
        seedUrls: [specs[i]!.url],
        maxDocuments: 5,
        maxDepth: 0,
        followLinks: false,
        timeoutSec: 10,
        requestedBy: specs[i]!.requestedBy,
      });
      createdIds.push(job.id);
    }

    const rawDb = (store as unknown as { db: DatabaseSync }).db;
    const expireStmt = rawDb.prepare(
      "UPDATE crawl_jobs SET status = 'running', started_at = datetime('now', '-120 seconds') WHERE id = ?"
    );
    for (const id of createdIds) {
      expireStmt.run(id);
    }

    const reconciledCount = store.reconcileTimedOutJobs();
    assert.equal(reconciledCount, 4);

    const logs = store.listAuditLogs(20, 0).filter((l) => l.eventType === 'job_timeout_reconciled');
    assert.equal(logs.length, 4);

    for (const entry of logs) {
      assert.doesNotMatch(entry.actor, /timeout_u|TimeoutPass|db\.example\.invalid|ops\.lead@example\.org/);
      assert.equal(entry.actor.includes(synKey), false);
      assert.equal(entry.role, 'crawler_admin');
      assert.equal(entry.targetType, 'crawl_job');
      assert.equal(entry.status, 'failure');
      assert.equal(entry.detail, 'Marked failed after exceeding timeout_sec');
      assert.ok(entry.targetId && createdIds.includes(entry.targetId));
    }

    assert.equal(logs.find((l) => l.targetId === createdIds[0])?.actor, '[REDACTED_DSN]');
    assert.equal(logs.find((l) => l.targetId === createdIds[1])?.actor, '[REDACTED_EMAIL]');
    assert.equal(logs.find((l) => l.targetId === createdIds[2])?.actor, '[REDACTED_KEY]');
    assert.equal(logs.find((l) => l.targetId === createdIds[3])?.actor, 'veriq_admin');
  } finally {
    store.close();
  }
});

test('R-05 Closure B: queued-job requestStopJob() sanitizes audit writes while preserving safe attribution, UUIDs, and appendAuditLog idempotency', () => {
  const store = new Phase2SqliteStore(':memory:');
  store.initialize();

  try {
    const synOpenAi = ['sk-', 'proj-StopQueueSecret9876543210'].join('');
    const job1 = store.createJob({
      runLabel: 'stop-secret-actor',
      seedUrls: ['https://www.who.int/news/stop-1'],
      maxDocuments: 5,
      maxDepth: 0,
      followLinks: false,
      timeoutSec: 60,
      requestedBy: 'veriq_admin',
    });
    const job2 = store.createJob({
      runLabel: 'stop-email-actor',
      seedUrls: ['https://www.who.int/news/stop-2'],
      maxDocuments: 5,
      maxDepth: 0,
      followLinks: false,
      timeoutSec: 60,
      requestedBy: 'veriq_admin',
    });
    const job3 = store.createJob({
      runLabel: 'stop-safe-actor',
      seedUrls: ['https://www.who.int/news/stop-3'],
      maxDocuments: 5,
      maxDepth: 0,
      followLinks: false,
      timeoutSec: 60,
      requestedBy: 'veriq_admin',
    });

    const res1 = store.requestStopJob(
      job1.id,
      `postgresql://stop_u:StopPass!@db.example.invalid/veriq?token=${synOpenAi}`,
      '203.0.113.10'
    );
    assert.equal(res1.outcome, 'cancelled_immediately');
    assert.equal(res1.job.status, 'cancelled');

    const res2 = store.requestStopJob(job2.id, 'crawler.operator@example.org', '203.0.113.11');
    assert.equal(res2.outcome, 'cancelled_immediately');

    const res3 = store.requestStopJob(job3.id, 'veriq_admin', '203.0.113.12');
    assert.equal(res3.outcome, 'cancelled_immediately');

    // Confirm existing appendAuditLog preserves already-redacted markers idempotently
    store.appendAuditLog({
      eventType: 'idempotency_probe',
      actor: '[REDACTED_DSN]',
      role: 'crawler_admin',
      ipAddress: '203.0.113.13',
      targetType: 'route',
      targetId: '/api/admin/jobs?token=shouldStrip#frag',
      status: 'blocked',
      detail: 'Already redacted: [REDACTED_KEY] and [REDACTED_DSN]',
    });

    const logs = store.listAuditLogs(20, 0);
    const cancels = logs.filter((l) => l.eventType === 'job_cancelled');
    assert.equal(cancels.length, 3);

    const c1 = cancels.find((l) => l.targetId === job1.id);
    assert.ok(c1);
    assert.equal(c1.actor, '[REDACTED_DSN]');
    assert.equal(c1.ipAddress, '[REDACTED_IP]');
    assert.equal(c1.role, 'crawler_admin');
    assert.equal(c1.targetType, 'crawl_job');
    assert.equal(c1.status, 'success');
    assert.equal(c1.detail, 'Cancelled queued job before execution');
    assert.doesNotMatch(c1.actor, /stop_u|StopPass/);
    assert.equal(c1.actor.includes(synOpenAi), false);

    const c2 = cancels.find((l) => l.targetId === job2.id);
    assert.ok(c2);
    assert.equal(c2.actor, '[REDACTED_EMAIL]');
    assert.equal(c2.ipAddress, '[REDACTED_IP]');

    const c3 = cancels.find((l) => l.targetId === job3.id);
    assert.ok(c3);
    assert.equal(c3.actor, 'veriq_admin');
    assert.equal(c3.ipAddress, '[REDACTED_IP]');

    const idem = logs.find((l) => l.eventType === 'idempotency_probe');
    assert.ok(idem);
    assert.equal(idem.actor, '[REDACTED_DSN]');
    assert.equal(idem.ipAddress, '[REDACTED_IP]');
    assert.equal(idem.targetId, '/api/admin/jobs');
    assert.equal(idem.detail, 'Already redacted: [REDACTED_KEY] and [REDACTED_DSN]');
  } finally {
    store.close();
  }
});

test('AUD-SEC-005: audit_logs never persists raw IPv4, IPv6, CIDR, missing, or malformed IP addresses (including via HTTP auth)', async () => {
  const { sanitizeAuditIpAddress } = await import('../server/phase2Db.js');
  assert.equal(sanitizeAuditIpAddress(null), null);
  assert.equal(sanitizeAuditIpAddress(undefined), null);
  assert.equal(sanitizeAuditIpAddress(''), null);
  assert.equal(sanitizeAuditIpAddress('   \r\n '), null);
  assert.equal(sanitizeAuditIpAddress('unknown'), null);
  assert.equal(sanitizeAuditIpAddress('[REDACTED_IP]'), '[REDACTED_IP]');

  for (const validIp of [
    '203.0.113.88',
    '127.0.0.1:8080',
    '203.0.113.0/24',
    '::1',
    '::ffff:203.0.113.42',
    '2001:0db8:85a3:0000:0000:8a2e:0370:7334',
    '[2001:db8::1]:5432',
    'fe80::1%eth0',
    '2001:db8::/32',
    '198.51.100.1, 10.0.0.1',
  ]) {
    assert.equal(sanitizeAuditIpAddress(validIp), '[REDACTED_IP]', `Expected [REDACTED_IP] for ${validIp}`);
  }

  for (const malformedIp of [
    '999.999.999.999',
    '192.168.1',
    '2001:db8::zzzz',
    'not-an-ip-address',
    'postgresql://u:p@db.example.invalid/veriq',
  ]) {
    assert.equal(sanitizeAuditIpAddress(malformedIp), null, `Expected null for malformed IP ${malformedIp}`);
  }

  const srv = await startTestHttpServer({
    sqlitePath: ':memory:',
    getEnv: () => makeTestEnv(),
  });
  try {
    const loginRes = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'veriq_admin', password: TEST_ADMIN_PASS }),
    });
    assert.equal(loginRes.status, 200);

    for (const [idx, ipInput] of [
      '198.51.100.42',
      '2001:db8::42',
      '::ffff:192.0.2.128',
      '999.999.999.999',
      null,
    ].entries()) {
      srv.store.appendAuditLog({
        eventType: `ip_privacy_probe_${idx}`,
        actor: 'veriq_admin',
        role: 'crawler_admin',
        ipAddress: ipInput,
        status: 'success',
      });
    }

    const logs = srv.store.listAuditLogs(20, 0);
    const loginLog = logs.find((l) => l.eventType === 'admin_login_success');
    assert.ok(loginLog);
    assert.equal(loginLog.ipAddress, '[REDACTED_IP]');

    for (const entry of logs) {
      if (entry.ipAddress !== null) {
        assert.equal(entry.ipAddress, '[REDACTED_IP]');
      }
      assert.doesNotMatch(
        String(entry.ipAddress ?? ''),
        /127\.0\.0\.1|::1|198\.51\.100\.42|2001:db8|192\.0\.2\.128|999\.999/
      );
    }
  } finally {
    await srv.close();
  }
});




