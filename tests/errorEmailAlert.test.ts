import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import type { SendMailOptions } from 'nodemailer';
import {
  createErrorEmailAlertService,
  extractSafeHttpAlertContext,
  resolveErrorEmailAlertConfig,
  shouldAlertForHttpError,
  type ErrorEmailAlertService,
  type MailTransportFactory,
} from '../server/services/errorEmailAlert.js';
import { createVeriqApp, runBoundedShutdownWithAlerts } from '../server.js';

function makeEnabledEnv(overrides: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'production',
    VERIQ_SERVICE_NAME: 'VERIQ',
    VERIQ_ERROR_ALERT_ENABLED: 'true',
    SMTP_HOST: 'smtp.example.test',
    SMTP_PORT: '587',
    SMTP_SECURE: 'false',
    SMTP_USER: 'alert-relay-user',
    SMTP_PASS: 'super-secret-smtp-password-xyz',
    VERIQ_ALERT_EMAIL_FROM: 'VERIQ Alerts <alerts@example.test>',
    VERIQ_ALERT_EMAIL_TO: 'ops-a@example.test, ops-b@example.test',
    ...overrides,
  };
}

function makeTempSqlitePath(): { dir: string; sqlitePath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-alert-test-'));
  return { dir, sqlitePath: path.join(dir, 'test.sqlite3') };
}

test('SMTP disabled by default or false sends no email and never initializes transport', async () => {
  let transportCalls = 0;
  const createTransport: MailTransportFactory = () => {
    transportCalls += 1;
    return { sendMail: async () => ({ messageId: 'unexpected' }) };
  };

  for (const env of [
    {},
    makeEnabledEnv({ VERIQ_ERROR_ALERT_ENABLED: 'false' }),
    makeEnabledEnv({ VERIQ_ERROR_ALERT_ENABLED: '0' }),
    makeEnabledEnv({ VERIQ_ERROR_ALERT_ENABLED: '' }),
  ]) {
    const service = createErrorEmailAlertService({
      getEnv: () => env,
      createTransport,
      logger: () => undefined,
    });
    const notifyResult = service.notify({
      eventType: 'http.unhandled_error',
      error: new Error('Unexpected failure'),
    });
    assert.equal(notifyResult.status, 'disabled');

    const fatalResult = await service.notifyFatal({
      eventType: 'process.uncaught_exception',
      error: new Error('Fatal crash'),
    });
    assert.equal(fatalResult.status, 'disabled');
    assert.equal(transportCalls, 0);
    service.close();
  }
});

test('SMTP configuration validation rejects incomplete or malformed settings safely', () => {
  assert.equal(resolveErrorEmailAlertConfig(makeEnabledEnv()).configured, true);

  const invalidCases: Array<[NodeJS.ProcessEnv, string]> = [
    [makeEnabledEnv({ SMTP_HOST: '' }), 'missing_smtp_host'],
    [makeEnabledEnv({ SMTP_HOST: 'smtp://smtp.example.test' }), 'invalid_smtp_host'],
    [makeEnabledEnv({ SMTP_HOST: 'smtp.example.test\r\nBcc:evil@x.test' }), 'invalid_smtp_host'],
    [makeEnabledEnv({ SMTP_PORT: '70000' }), 'invalid_smtp_port'],
    [makeEnabledEnv({ SMTP_PORT: 'abc' }), 'invalid_smtp_port'],
    [makeEnabledEnv({ SMTP_SECURE: 'maybe' }), 'invalid_smtp_secure'],
    [makeEnabledEnv({ SMTP_USER: 'only-user', SMTP_PASS: '' }), 'incomplete_smtp_auth'],
    [makeEnabledEnv({ SMTP_USER: '', SMTP_PASS: 'only-pass' }), 'incomplete_smtp_auth'],
    [makeEnabledEnv({ SMTP_PASS: 'bad\r\npass' }), 'invalid_smtp_credentials'],
    [makeEnabledEnv({ VERIQ_ALERT_EMAIL_FROM: '' }), 'missing_alert_from'],
    [makeEnabledEnv({ VERIQ_ALERT_EMAIL_FROM: 'not-an-email' }), 'invalid_alert_from'],
    [makeEnabledEnv({ VERIQ_ALERT_EMAIL_FROM: 'VERIQ <a@b.test>\r\nInjected: 1' }), 'invalid_alert_from'],
    [makeEnabledEnv({ VERIQ_ALERT_EMAIL_TO: '' }), 'missing_alert_to'],
    [makeEnabledEnv({ VERIQ_ALERT_EMAIL_TO: 'ops@example.test, bad-addr' }), 'invalid_alert_to'],
    [makeEnabledEnv({ VERIQ_ALERT_EMAIL_TO: 'ops@example.test\r\nBcc:x@y.test' }), 'invalid_alert_to'],
  ];

  for (const [env, expectedReason] of invalidCases) {
    const resolved = resolveErrorEmailAlertConfig(env);
    assert.equal(resolved.configured, false, `Expected unconfigured for ${expectedReason}`);
    assert.equal(resolved.reason, expectedReason);
    assert.equal(resolved.pass, '');
  }
});

test('Successful mocked delivery formats alert content properly and reuses transporter', async () => {
  const sent: SendMailOptions[] = [];
  let createdCount = 0;
  let fixedTime = Date.parse('2026-06-15T12:34:56.789Z');

  const service = createErrorEmailAlertService({
    getEnv: () => makeEnabledEnv(),
    now: () => fixedTime,
    logger: () => undefined,
    createTransport: () => {
      createdCount += 1;
      return {
        sendMail: async (mailOptions) => {
          sent.push(mailOptions);
          return { messageId: `mock-${sent.length}` };
        },
        close: () => undefined,
      };
    },
  });

  const first = await service.notifyFatal({
    eventType: 'process.uncaught_exception',
    error: new Error('Database pool exhausted unexpectedly'),
    requestId: 'req-abc-123',
    context: { phase: 'shutdown_check', activeJobs: 2, degraded: true },
  });
  assert.equal(first.status, 'sent');

  fixedTime += 1000;
  const second = service.notify({
    eventType: 'http.unhandled_error',
    error: new Error('Route exploded'),
    http: { method: 'POST', route: '/api/jobs', statusCode: 500, requestId: 'req-http-999' },
  });
  assert.equal(second.status, 'queued');
  await service.flush();

  assert.equal(createdCount, 1, 'Transporter should be reused across alerts');
  assert.equal(sent.length, 2);

  assert.equal(sent[0].subject, '[VERIQ ALERT] CRITICAL — Uncaught Exception');
  assert.equal(sent[0].from, 'VERIQ Alerts <alerts@example.test>');
  assert.equal(sent[0].to, 'ops-a@example.test, ops-b@example.test');
  const body0 = String(sent[0].text ?? '');
  assert.match(body0, /Service: VERIQ/);
  assert.match(body0, /Environment: production/);
  assert.match(body0, /Severity: CRITICAL/);
  assert.match(body0, /Event Type: process\.uncaught_exception/);
  assert.match(body0, /Timestamp \(UTC\): 2026-06-15T12:34:56\.789Z/);
  assert.match(body0, /Request ID: req-abc-123/);
  assert.match(body0, /phase: shutdown_check/);

  assert.equal(sent[1].subject, '[VERIQ ALERT] HIGH — Unhandled HTTP Error');
  const body1 = String(sent[1].text ?? '');
  assert.match(body1, /Method: POST/);
  assert.match(body1, /Route: \/api\/jobs/);
  assert.match(body1, /Status Code: 500/);
  assert.match(body1, /Request ID: req-http-999/);

  const status = service.getStatus();
  assert.equal(status.sentCount, 2);
  assert.equal(status.failedCount, 0);
  assert.equal(JSON.stringify(status).includes('super-secret-smtp-password-xyz'), false);
  assert.equal(JSON.stringify(status).includes('smtp.example.test'), false);
  assert.equal(JSON.stringify(status).includes('ops-a@example.test'), false);
  service.close();
});

test('SMTP authentication failure fails gracefully without logging credentials', async () => {
  const logs: string[] = [];
  const service = createErrorEmailAlertService({
    getEnv: () => makeEnabledEnv(),
    logger: (level, event, message, opts) => {
      logs.push(JSON.stringify({ level, event, message, opts }));
    },
    createTransport: () => ({
      sendMail: async () => {
        const err = new Error('535 Invalid login for alert-relay-user:super-secret-smtp-password-xyz') as Error & {
          code?: string;
          responseCode?: number;
        };
        err.code = 'EAUTH';
        err.responseCode = 535;
        throw err;
      },
    }),
  });

  const result = await service.notifyFatal({
    eventType: 'http.unhandled_error',
    error: new Error('Boom'),
  });

  assert.equal(result.status, 'failed');
  assert.equal(result.reason, 'smtp_auth_failed');
  assert.equal(service.getStatus().failedCount, 1);

  const combinedLogs = logs.join('\n');
  assert.match(combinedLogs, /smtp_auth_failed/);
  assert.equal(combinedLogs.includes('super-secret-smtp-password-xyz'), false);
  assert.equal(combinedLogs.includes('alert-relay-user'), false);
  assert.equal(combinedLogs.includes('smtp.example.test'), false);
  service.close();
});

test('SMTP timeout resolves cleanly within bound and suppresses late rejection recursion', async () => {
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => unhandled.push(reason);
  process.on('unhandledRejection', onUnhandled);

  try {
    const logs: string[] = [];
    const service = createErrorEmailAlertService({
      getEnv: () => makeEnabledEnv(),
      sendTimeoutMs: 500,
      logger: (level, event, message, opts) => {
        logs.push(JSON.stringify({ level, event, message, opts }));
      },
      createTransport: () => ({
        sendMail: () =>
          new Promise((_resolve, reject) => {
            const t = setTimeout(() => reject(new Error('late socket error')), 400);
            t.unref?.();
          }),
      }),
    });

    const start = Date.now();
    const result = await service.notifyFatal(
      { eventType: 'process.uncaught_exception', error: new Error('Crash') },
      250
    );
    const elapsed = Date.now() - start;

    assert.equal(result.status, 'timeout');
    assert.equal(result.reason, 'smtp_timeout');
    assert.ok(elapsed < 1000, `Expected bounded timeout, took ${elapsed}ms`);
    assert.match(logs.join('\n'), /smtp_timeout/);

    // Allow late rejection timer to fire and verify it does not escape as unhandledRejection
    await new Promise((resolve) => setTimeout(resolve, 250));
    assert.equal(unhandled.length, 0);
    service.close();
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
});

test('Secret redaction strips DSNs, credentials, JWTs, cookies, query secrets, and sensitive keys', async () => {
  const sent: SendMailOptions[] = [];
  const service = createErrorEmailAlertService({
    getEnv: () => makeEnabledEnv({ VERIQ_SERVICE_NAME: 'VERIQ\r\nInjected' }),
    logger: () => undefined,
    createTransport: () => ({
      sendMail: async (mailOptions) => {
        sent.push(mailOptions);
        return { messageId: 'ok' };
      },
    }),
  });

  const fakeJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123signatureXYZ';
  const result = await service.notifyFatal({
    eventType: 'http.unhandled_error',
    error: new Error(
      `Failed connecting to postgresql://admin:TopSecretDbPass@db.internal:5432/veriq ` +
        `using smtp=super-secret-smtp-password-xyz user=alert-relay-user ` +
        `host=smtp.example.test Authorization: Bearer ${fakeJwt} apiKey=AIzaSySecretKey123456`
    ),
    http: {
      method: 'POST',
      route: '/search?token=secret-query-token&email=person@example.org',
      statusCode: 500,
    },
    context: {
      safeStage: 'render',
      password: 'should-never-appear-password',
      cookie: 'session=should-never-appear-cookie',
      authorization: 'Bearer should-never-appear',
      userEmail: 'alice@example.org',
      body: '{"secret":"payload"}',
      smtpPass: 'super-secret-smtp-password-xyz',
    },
  });

  assert.equal(result.status, 'sent');
  assert.equal(sent.length, 1);

  const subject = String(sent[0].subject ?? '');
  const text = String(sent[0].text ?? '');
  assert.equal(/[\r\n]/.test(subject), false, 'Subject must not contain CR/LF');

  for (const forbidden of [
    'TopSecretDbPass',
    'super-secret-smtp-password-xyz',
    'alert-relay-user',
    'smtp.example.test',
    fakeJwt,
    'AIzaSySecretKey123456',
    'secret-query-token',
    'person@example.org',
    'should-never-appear-password',
    'should-never-appear-cookie',
    'should-never-appear',
    'alice@example.org',
    'payload',
  ]) {
    assert.equal(text.includes(forbidden), false, `Redaction leaked forbidden token: ${forbidden}`);
  }
  assert.match(text, /Route: \/search/);
  assert.match(text, /safeStage: render/);
  service.close();
});

test('Duplicate suppression cooldown and rate limiting prevent alert storms', async () => {
  const sent: SendMailOptions[] = [];
  let nowMs = 1_000_000;

  const service = createErrorEmailAlertService({
    getEnv: () => makeEnabledEnv(),
    now: () => nowMs,
    cooldownMs: 60_000,
    rateLimitMax: 2,
    rateLimitWindowMs: 120_000,
    logger: () => undefined,
    createTransport: () => ({
      sendMail: async (mailOptions) => {
        sent.push(mailOptions);
        return { messageId: 'ok' };
      },
    }),
  });

  const r1 = await service.notifyFatal({
    eventType: 'http.unhandled_error',
    error: new Error('Failure for request 11111111-1111-1111-1111-111111111111 id=98765'),
    http: { method: 'GET', route: '/api/items', statusCode: 500 },
  });
  assert.equal(r1.status, 'sent');

  // Same bug with different UUID & numeric ID within cooldown -> suppressed
  nowMs += 10_000;
  const r2 = await service.notifyFatal({
    eventType: 'http.unhandled_error',
    error: new Error('Failure for request 22222222-2222-2222-2222-222222222222 id=43210'),
    http: { method: 'GET', route: '/api/items', statusCode: 500 },
  });
  assert.equal(r2.status, 'suppressed_duplicate');
  assert.equal(r2.suppressedCount, 1);

  // Different error succeeds (2nd email in window)
  const r3 = await service.notifyFatal({
    eventType: 'server.shutdown_error',
    error: new Error('Distinct shutdown error'),
  });
  assert.equal(r3.status, 'sent');

  // 3rd distinct alert within rate window -> suppressed by rate limit
  const r4 = await service.notifyFatal({
    eventType: 'server.shutdown_incomplete',
    message: 'Shutdown left pool open',
  });
  assert.equal(r4.status, 'suppressed_rate_limit');

  // Advance past cooldown and rate window -> original fingerprint sends again with suppressedCount=1
  nowMs += 130_000;
  const r5 = await service.notifyFatal({
    eventType: 'http.unhandled_error',
    error: new Error('Failure for request 33333333-3333-3333-3333-333333333333 id=55555'),
    http: { method: 'GET', route: '/api/items', statusCode: 500 },
  });
  assert.equal(r5.status, 'sent');
  assert.equal(r5.suppressedCount, 1);
  assert.match(String(sent[2].text ?? ''), /Suppressed Duplicates Since Last Alert: 1/);
  service.close();
});

test('Bounded alert queue drops excess alerts without poisoning dedup state', async () => {
  let releaseFirst!: () => void;
  const sent: SendMailOptions[] = [];

  const service = createErrorEmailAlertService({
    getEnv: () => makeEnabledEnv(),
    maxQueueSize: 2,
    rateLimitMax: 10,
    logger: () => undefined,
    createTransport: () => ({
      sendMail: async (mailOptions) => {
        if (sent.length === 0) {
          await new Promise<void>((resolve) => {
            releaseFirst = resolve;
          });
        }
        sent.push(mailOptions);
        return { messageId: 'ok' };
      },
    }),
  });

  const q1 = service.notify({ eventType: 'http.unhandled_error', error: new Error('Err A') });
  const q2 = service.notify({ eventType: 'http.unhandled_error', error: new Error('Err B') });
  const q3 = service.notify({ eventType: 'http.unhandled_error', error: new Error('Err C') });
  assert.equal(q1.status, 'queued');
  assert.equal(q2.status, 'queued');
  assert.equal(q3.status, 'dropped_queue_full');
  assert.equal(service.getStatus().droppedCount, 1);

  // Flush the queued items (wait a tick so sendMail starts, then release it)
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));
  releaseFirst();
  await service.flush();

  assert.equal(sent.length, 2);

  // Because Err C was dropped due to full queue, it must NOT have poisoned dedup state
  const retryC = service.notify({ eventType: 'http.unhandled_error', error: new Error('Err C') });
  assert.equal(retryC.status, 'queued');
  await service.flush();
  assert.equal(sent.length, 3);
  service.close();
});

test('HTTP error middleware alerts on 5xx with sanitized context and ignores 4xx', async () => {
  const { dir, sqlitePath } = makeTempSqlitePath();
  const sent: SendMailOptions[] = [];
  const alertService = createErrorEmailAlertService({
    getEnv: () => makeEnabledEnv(),
    logger: () => undefined,
    createTransport: () => ({
      sendMail: async (mailOptions) => {
        sent.push(mailOptions);
        return { messageId: 'ok' };
      },
    }),
  });

  const veriq = await createVeriqApp({
    sqlitePath,
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    errorAlertService: alertService,
    getEnv: () => ({
      NODE_ENV: 'test',
      VERIQ_STORAGE_BACKEND: 'sqlite',
      STRICT_ENV_VALIDATION: 'false',
    }),
  });

  // Insert test-only routes immediately before the real global error middleware
  const stack = (veriq.app as unknown as {
    _router: { stack: Array<{ handle: Function; route?: unknown }> };
  })._router.stack;
  const errorMwIndex = stack.findIndex((layer) => layer.handle.length === 4 && !layer.route);
  assert.ok(errorMwIndex >= 0, 'Expected global Express error handler middleware');

  veriq.app.get('/__test_500', (_req, _res, next) => {
    next(new Error('Real global 500 boom postgresql://u:HiddenPass@h/db'));
  });
  veriq.app.get('/__test_400', (_req, _res, next) => {
    const err = new Error('Client validation error') as Error & { status?: number };
    err.status = 400;
    next(err);
  });
  const testRouteLayers = stack.splice(stack.length - 2, 2);
  stack.splice(errorMwIndex, 0, ...testRouteLayers);

  const server = http.createServer(veriq.app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    // 4xx error must be ignored by email alert service
    const res400 = await fetch(`${baseUrl}/__test_400?secret=ignoreme`, {
      headers: { 'x-request-id': 'req-400-check' },
    });
    assert.equal(res400.status, 500); // Existing Express handler always sends safe 500 JSON
    await alertService.flush();
    assert.equal(sent.length, 0, '4xx errors must never send alert emails');

    // 5xx error must trigger sanitized alert email asynchronously
    const res500 = await fetch(`${baseUrl}/__test_500?token=topsecretquery`, {
      headers: {
        'x-request-id': 'req-500-check',
        cookie: 'session=should-not-leak',
        authorization: 'Bearer should-not-leak-jwt',
      },
    });
    assert.equal(res500.status, 500);
    await alertService.flush();

    assert.equal(sent.length, 1);
    const body = String(sent[0].text ?? '');
    assert.match(body, /Event Type: http\.unhandled_error/);
    assert.match(body, /Method: GET/);
    assert.match(body, /Route: \/__test_500/);
    assert.match(body, /Request ID: req-500-check/);
    assert.equal(body.includes('HiddenPass'), false);
    assert.equal(body.includes('topsecretquery'), false);
    assert.equal(body.includes('should-not-leak'), false);
    assert.equal(body.includes('should-not-leak-jwt'), false);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await veriq.close();
    alertService.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('shouldAlertForHttpError and extractSafeHttpAlertContext behave safely', () => {
  assert.equal(shouldAlertForHttpError({ status: 404 }), false);
  assert.equal(shouldAlertForHttpError({ statusCode: 400 }), false);
  assert.equal(shouldAlertForHttpError({ statusCode: 429 }), false);
  assert.equal(shouldAlertForHttpError({ status: 500 }), true);
  assert.equal(shouldAlertForHttpError({ statusCode: 503 }), true);
  assert.equal(shouldAlertForHttpError(new Error('Unknown error')), true);

  const ctx = extractSafeHttpAlertContext(
    {
      method: 'post',
      baseUrl: '/v1',
      path: '/verify?apiKey=secret',
      headers: { 'x-request-id': 'valid-id_123' },
    } as never,
    500
  );
  assert.deepEqual(ctx, {
    method: 'POST',
    route: '/v1/verify',
    statusCode: 500,
    requestId: 'valid-id_123',
  });
});

test('Fatal crash sends one bounded email and email failure does not prevent graceful shutdown exit', async () => {
  const events: string[] = [];
  let closed = false;
  const failingAlertService: ErrorEmailAlertService = {
    notify: () => ({ status: 'disabled' }),
    notifyFatal: async (input) => {
      events.push(`alert:${input.eventType}`);
      throw new Error('SMTP exploded during crash');
    },
    flush: async () => undefined,
    getStatus: () => ({
      enabled: true,
      configured: true,
      reason: null,
      serviceName: 'VERIQ',
      environment: 'test',
      queueSize: 0,
      sentCount: 0,
      suppressedCount: 0,
      droppedCount: 0,
      failedCount: 1,
    }),
    close: () => {
      closed = true;
    },
  };

  let exitedWith: number | null = null;
  const res = await runBoundedShutdownWithAlerts({
    reason: 'uncaughtException',
    forceFailureExit: true,
    fatalAlert: {
      eventType: 'process.uncaught_exception',
      severity: 'CRITICAL',
      error: new Error('Fatal boom'),
    },
    shutdown: async () => {
      events.push('shutdown');
      return { state: 'failed', poolsClosed: false, timedOut: false };
    },
    waitForDrainCompletion: async () => ({ state: 'failed', poolsClosed: false, timedOut: false }),
    getShutdownStatus: () => ({ state: 'failed', poolsClosed: false, timedOut: false }),
    forceExitCapMs: 500,
    alertService: failingAlertService,
    fatalAlertTimeoutMs: 250,
    exit: (code) => {
      exitedWith = code;
    },
  });

  assert.equal(res.exitCode, 1);
  assert.equal(exitedWith, 1);
  assert.equal(closed, true);
  assert.deepEqual([...events].sort(), ['alert:process.uncaught_exception', 'shutdown']);
});

test('Shutdown error and non-crash incomplete shutdown each notify once before exit(1)', async () => {
  const seenIncomplete: string[] = [];
  let exitCode1: number | null = null;
  await runBoundedShutdownWithAlerts({
    reason: 'SIGTERM',
    forceFailureExit: false,
    shutdown: async () => ({ state: 'blocked_drain_timeout', poolsClosed: false, timedOut: true }),
    waitForDrainCompletion: async () => ({ state: 'failed', poolsClosed: false, timedOut: true }),
    getShutdownStatus: () => ({ state: 'failed', poolsClosed: false, timedOut: true }),
    forceExitCapMs: 500,
    alertService: {
      notify: () => ({ status: 'disabled' }),
      notifyFatal: async (input) => {
        seenIncomplete.push(input.eventType);
        return { status: 'sent' };
      },
      flush: async () => undefined,
      getStatus: () => ({
        enabled: true,
        configured: true,
        reason: null,
        serviceName: 'VERIQ',
        environment: 'test',
        queueSize: 0,
        sentCount: 1,
        suppressedCount: 0,
        droppedCount: 0,
        failedCount: 0,
      }),
      close: () => undefined,
    },
    exit: (code) => {
      exitCode1 = code;
    },
  });
  assert.equal(exitCode1, 1);
  assert.deepEqual(seenIncomplete, ['server.shutdown_incomplete']);

  const seenError: string[] = [];
  let exitCode2: number | null = null;
  await runBoundedShutdownWithAlerts({
    reason: 'SIGTERM',
    forceFailureExit: false,
    shutdown: async () => {
      throw new Error('close pools failed');
    },
    waitForDrainCompletion: async () => ({ state: 'failed', poolsClosed: false, timedOut: false }),
    getShutdownStatus: () => ({ state: 'failed', poolsClosed: false, timedOut: false }),
    forceExitCapMs: 500,
    alertService: {
      notify: () => ({ status: 'disabled' }),
      notifyFatal: async (input) => {
        seenError.push(input.eventType);
        return { status: 'sent' };
      },
      flush: async () => undefined,
      getStatus: () => ({
        enabled: true,
        configured: true,
        reason: null,
        serviceName: 'VERIQ',
        environment: 'test',
        queueSize: 0,
        sentCount: 1,
        suppressedCount: 0,
        droppedCount: 0,
        failedCount: 0,
      }),
      close: () => undefined,
    },
    exit: (code) => {
      exitCode2 = code;
    },
  });
  assert.equal(exitCode2, 1);
  assert.deepEqual(seenError, ['server.shutdown_error']);
});

test('No recursive notification occurs when logger re-enters notify during delivery failure', async () => {
  let sendAttempts = 0;
  let recursiveStatus: string | undefined;

  const service = createErrorEmailAlertService({
    getEnv: () => makeEnabledEnv(),
    logger: () => {
      const r = service.notify({
        eventType: 'http.unhandled_error',
        error: new Error('Recursive error triggered by logger'),
      });
      recursiveStatus = r.status;
    },
    createTransport: () => ({
      sendMail: async () => {
        sendAttempts += 1;
        throw new Error('SMTP connection refused');
      },
    }),
  });

  const result = await service.notifyFatal({
    eventType: 'http.unhandled_error',
    error: new Error('Initial error'),
  });
  await service.flush();

  assert.equal(result.status, 'failed');
  assert.equal(recursiveStatus, 'reentrant_blocked');
  assert.equal(sendAttempts, 1, 'Delivery failure must never cause recursive email attempts');
  service.close();
});
