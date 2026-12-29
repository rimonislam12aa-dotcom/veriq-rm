import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createVeriqApp } from '../server.js';
import { HistorySqliteStore } from '../server/historyStore.js';
import {
  DatabaseNotConfiguredError,
  Phase2SqliteStore,
} from '../server/phase2Db.js';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import {
  AuditService,
  createAuditService,
  sanitizeAuditDetail,
  toAuditLogEventType,
} from '../server/services/auditService.js';
import { resolvePublicDomainWithEvents } from '../server/services/domainResolver.js';
import {
  EventDispatcher,
  EventDispatchRecursionError,
} from '../server/services/eventDispatcher.js';
import {
  CORRELATION_HEADER,
  EVENT_CATEGORIES,
  EVENT_REGISTRY,
  EventValidationError,
  getRegisteredEventTypes,
  sanitizeCorrelationId,
  sanitizeEventMetadata,
  sanitizeUrlReference,
  validateAndBuildEvent,
  type VeriqDomainEvent,
} from '../server/services/eventRegistry.js';
import {
  createDurableEventStore,
  createEventService,
  PostgresDurableEventStore,
  SqliteDurableEventStore,
} from '../server/services/eventService.js';
import { generateUuidV7, isUuidV7, isValidUuid } from '../server/services/idGenerator.js';
import {
  createSessionLifecycleService,
  HISTORY_SESSION_COOKIE_NAME,
} from '../server/services/sessionLifecycle.js';
import {
  generateSecureSessionToken,
  hashSessionToken,
} from '../server/services/sessionToken.js';

function makeEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    VERIQ_SQLITE_PATH: ':memory:',
    HISTORY_SESSION_TTL_HOURS: '24',
    HISTORY_SESSION_MAX_LIFETIME_DAYS: '30',
    ...overrides,
  };
}

function extractCookieToken(setCookieHeaders: string[]): string | null {
  for (const header of setCookieHeaders) {
    const match = header.match(new RegExp(`^${HISTORY_SESSION_COOKIE_NAME}=([^;]+)`));
    if (match && !header.includes('Max-Age=0')) {
      return decodeURIComponent(match[1]);
    }
  }
  return null;
}

async function startTestServer(app: unknown) {
  const server = http.createServer(app as http.RequestListener);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as { port: number };
  return { server, baseUrl: `http://127.0.0.1:${address.port}` };
}

async function httpRequest(
  baseUrl: string,
  method: string,
  routePath: string,
  options?: {
    cookieToken?: string | null;
    body?: unknown;
    includeCsrf?: boolean;
    extraHeaders?: Record<string, string>;
  }
): Promise<{
  status: number;
  headers: http.IncomingHttpHeaders;
  setCookies: string[];
  body: Record<string, unknown>;
}> {
  const headers: Record<string, string> = {
    Origin: baseUrl,
    ...(options?.extraHeaders ?? {}),
  };
  if (options?.includeCsrf ?? (method === 'POST' || method === 'DELETE')) {
    headers['X-Requested-With'] = 'VERIQ-Client';
  }
  if (options?.cookieToken) {
    headers.Cookie = `${HISTORY_SESSION_COOKIE_NAME}=${encodeURIComponent(options.cookieToken)}`;
  }
  const hasBody = options?.body !== undefined;
  const payload =
    typeof options?.body === 'string'
      ? options.body
      : hasBody
        ? JSON.stringify(options.body)
        : undefined;
  if (hasBody) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(`${baseUrl}${routePath}`, {
    method,
    headers,
    body: payload,
  });

  const setCookies =
    typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  const rawText = await res.text();
  let parsed: Record<string, unknown> = {};
  try {
    parsed = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {};
  } catch {
    parsed = { rawText };
  }

  return {
    status: res.status,
    headers: Object.fromEntries(res.headers.entries()),
    setCookies,
    body: parsed,
  };
}

describe('VERIQ Event Registry, Validation & Metadata Sanitization', () => {
  it('covers all 8 required VERIQ domains in EVENT_REGISTRY', () => {
    const types = getRegisteredEventTypes();
    assert.ok(types.length >= 30);

    const coveredCategories = new Set(types.map((t) => EVENT_REGISTRY[t].category));
    for (const cat of EVENT_CATEGORIES) {
      assert.ok(coveredCategories.has(cat), `Missing category in registry: ${cat}`);
    }
  });

  it('auto-generates UUIDv7 eventId and validates typed event structures', () => {
    const built = validateAndBuildEvent({
      eventType: 'search.requested',
      correlationId: generateUuidV7(),
      idempotencyKey: 'search-req-001',
      actor: {
        actorKind: 'anonymous_session',
        identityId: generateUuidV7(),
        sessionId: generateUuidV7(),
        verified: true,
        ipAddress: '203.0.113.42',
      },
      resource: {
        type: 'search',
        id: generateUuidV7(),
      },
      metadata: {
        queryLength: 42,
        language: 'en',
        forceRefresh: false,
      },
    });

    assert.equal(isUuidV7(built.eventId), true);
    assert.equal(built.category, 'search');
    assert.equal(built.actor.ipAddress, '[REDACTED_IP]');
    assert.ok(Date.parse(built.timestamp) > 0);
  });

  it('rejects unregistered event types, non-UUIDv7 eventId, invalid timestamps, and invalid metadata', () => {
    assert.throws(
      () =>
        validateAndBuildEvent({
          eventType: 'unknown.magic_event' as never,
          resource: { type: 'test', id: '1' },
          metadata: {} as never,
        }),
      (err: unknown) => err instanceof EventValidationError && err.code === 'UNREGISTERED_EVENT_TYPE'
    );

    assert.throws(
      () =>
        validateAndBuildEvent({
          eventId: '550e8400-e29b-41d4-a716-446655440000', // UUIDv4, not v7
          eventType: 'session.created',
          resource: { type: 'session', id: generateUuidV7() },
          metadata: { backend: 'sqlite', ttlDays: 7 },
        }),
      (err: unknown) => err instanceof EventValidationError && err.code === 'INVALID_EVENT_ID'
    );

    assert.throws(
      () =>
        validateAndBuildEvent({
          eventType: 'session.created',
          timestamp: 'not-a-date',
          resource: { type: 'session', id: generateUuidV7() },
          metadata: { backend: 'sqlite', ttlDays: 7 },
        }),
      (err: unknown) => err instanceof EventValidationError && err.code === 'INVALID_EVENT_TIMESTAMP'
    );

    assert.throws(
      () =>
        validateAndBuildEvent({
          eventType: 'session.created',
          resource: { type: 'session', id: generateUuidV7() },
          metadata: { backend: 'sqlite', ttlDays: 9999 } as never,
        }),
      (err: unknown) => err instanceof EventValidationError && err.code === 'INVALID_EVENT_METADATA'
    );
  });

  it('redacts tokens, 64-hex digests, DSNs, emails, and query/fragment URL parts in metadata and correlation IDs', () => {
    const rawSessionToken = generateSecureSessionToken();
    const rawTokenDigest = hashSessionToken(rawSessionToken);

    // Correlation sanitizer must reject opaque session tokens and 64-hex hashes
    assert.equal(sanitizeCorrelationId(rawSessionToken), null);
    assert.equal(sanitizeCorrelationId(rawTokenDigest), null);
    assert.equal(sanitizeCorrelationId('bad\r\ncrlf'), null);
    const validUuid = generateUuidV7();
    assert.equal(sanitizeCorrelationId(validUuid.toUpperCase()), validUuid.toLowerCase());
    assert.equal(sanitizeCorrelationId('corr_request_abc_123'), 'corr_request_abc_123');

    assert.equal(
      sanitizeUrlReference('https://user:pass@example.com/api/search?token=secret123#frag'),
      'https://example.com/api/search'
    );
    assert.equal(
      sanitizeUrlReference('postgresql://admin:hunter2@db.neon.tech:5432/veriq?sslmode=require'),
      '[REDACTED_DSN]'
    );

    const sanitizedMeta = sanitizeEventMetadata({
      rawToken: rawSessionToken,
      tokenHash: rawTokenDigest,
      dsn: 'postgresql://user:secret@host/db',
      reason: `rejected token=${rawSessionToken} digest=${rawTokenDigest} contact=ops@example.com`,
      urlPreview: 'https://user:pass@evil.example/cb?code=xyz#hash',
      querySha256: rawTokenDigest, // explicitly allowlisted query content hash key
    });

    assert.equal(sanitizedMeta.rawToken, '[REDACTED]');
    assert.equal(sanitizedMeta.tokenHash, '[REDACTED]');
    assert.equal(sanitizedMeta.dsn, '[REDACTED]');
    assert.equal(sanitizedMeta.querySha256, rawTokenDigest);

    const reasonText = String(sanitizedMeta.reason);
    assert.ok(!reasonText.includes(rawSessionToken));
    assert.ok(!reasonText.includes(rawTokenDigest));
    assert.ok(!reasonText.includes('ops@example.com'));

    const urlPreview = String(sanitizedMeta.urlPreview);
    assert.ok(!urlPreview.includes('user:pass'));
    assert.ok(!urlPreview.includes('code=xyz'));
    assert.ok(!urlPreview.includes('#hash'));

    // VERIQ B2B API credentials (veriq_live_*, veriq_test_*) must be rejected in correlation IDs and scrubbed in metadata/audit detail
    const synLiveApiKey = ['veriq_live_', 'SynAuditKeyToken123456'].join('');
    const synTestApiKey = ['veriq_test_', 'pk000001.SynTestSecret9988'].join('');
    assert.equal(sanitizeCorrelationId(synLiveApiKey), null);
    assert.equal(sanitizeCorrelationId(synTestApiKey), null);

    const apiMeta = sanitizeEventMetadata({
      x_api_key: synLiveApiKey,
      secret_hmac_sha256: rawTokenDigest,
      reason: `Rejected ${synLiveApiKey} and ${synTestApiKey}`,
    });
    assert.equal(apiMeta.x_api_key, '[REDACTED]');
    assert.equal(apiMeta.secret_hmac_sha256, '[REDACTED]');
    assert.equal(String(apiMeta.reason).includes(synLiveApiKey), false);
    assert.equal(String(apiMeta.reason).includes(synTestApiKey), false);

    const scrubbedDetail = sanitizeAuditDetail(
      `Auth failed for ${synLiveApiKey} via https://api.example.invalid/v1/evidence?x-api-key=${synTestApiKey}`
    );
    assert.ok(scrubbedDetail);
    assert.equal(scrubbedDetail.includes(synLiveApiKey), false);
    assert.equal(scrubbedDetail.includes(synTestApiKey), false);
  });
});

describe('VERIQ EventDispatcher Ordering, Deduplication, Retries & Isolation', () => {
  it('executes matching type/category/wildcard handlers in priority + FIFO order', async () => {
    const dispatcher = new EventDispatcher();
    const trace: string[] = [];

    dispatcher.on('job.created', () => {
      trace.push('type-default-1');
    });
    dispatcher.onCategory(
      'jobs',
      () => {
        trace.push('cat-high');
      },
      { priority: 10 }
    );
    dispatcher.onAny(
      () => {
        trace.push('any-low');
      },
      { priority: 200 }
    );
    dispatcher.on(
      'job.created',
      () => {
        trace.push('type-default-2');
      }
    );

    const event = validateAndBuildEvent({
      eventType: 'job.created',
      resource: { type: 'background_job', id: generateUuidV7() },
      metadata: { jobType: 'search', maxAttempts: 3 },
    });

    const report = await dispatcher.dispatch(event);
    assert.equal(report.deduplicated, false);
    assert.equal(report.executedHandlers, 4);
    assert.equal(report.failedHandlers, 0);
    assert.deepEqual(trace, ['cat-high', 'type-default-1', 'type-default-2', 'any-low']);
  });

  it('isolates handler failures and retries failed handlers according to bounded retryPolicy', async () => {
    const seenErrors: string[] = [];
    const dispatcher = new EventDispatcher({
      onHandlerError: (info) => {
        seenErrors.push(`${info.handlerId}#${info.attempt}`);
      },
    });

    let transientAttempts = 0;
    let siblingExecuted = false;

    dispatcher.on(
      'search.completed',
      () => {
        throw new Error('boom with secret postgresql://u:p@db/app');
      },
      { id: 'always-fails' }
    );
    dispatcher.on(
      'search.completed',
      () => {
        transientAttempts += 1;
        if (transientAttempts < 3) {
          throw new Error('transient error');
        }
      },
      {
        id: 'transient-retries',
        retryPolicy: { maxAttempts: 3, baseDelayMs: 2, maxDelayMs: 10 },
      }
    );
    dispatcher.on(
      'search.completed',
      () => {
        siblingExecuted = true;
      },
      { id: 'healthy-sibling' }
    );

    const event = validateAndBuildEvent({
      eventType: 'search.completed',
      resource: { type: 'search', id: generateUuidV7() },
      metadata: { queryLength: 10, language: 'en' },
    });

    const report = await dispatcher.dispatch(event);
    assert.equal(siblingExecuted, true);
    assert.equal(transientAttempts, 3);
    assert.equal(report.executedHandlers, 3);
    assert.equal(report.failedHandlers, 1);
    assert.equal(report.errors.length, 1);
    assert.equal(report.errors[0].handlerId, 'always-fails');
    assert.ok(!report.errors[0].error.includes('u:p@db'));
    assert.deepEqual(seenErrors, ['always-fails#1', 'transient-retries#1', 'transient-retries#2']);
  });

  it('suppresses duplicate eventIds & idempotencyKeys and enforces recursion depth cap', async () => {
    const dispatcher = new EventDispatcher({ maxDispatchDepth: 2 });
    let count = 0;
    dispatcher.on('domain.resolved', () => {
      count += 1;
    });

    const first = validateAndBuildEvent({
      eventType: 'domain.resolved',
      idempotencyKey: 'dom-resolve-who-int',
      resource: { type: 'domain', id: 'who.int' },
      metadata: { domain: 'who.int', tier: 'tier1', verified: true },
    });

    const r1 = await dispatcher.dispatch(first);
    const r2 = await dispatcher.dispatch(first);
    const secondSameIdemp = validateAndBuildEvent({
      eventType: 'domain.resolved',
      idempotencyKey: 'dom-resolve-who-int',
      resource: { type: 'domain', id: 'who.int' },
      metadata: { domain: 'who.int', tier: 'tier1', verified: true },
    });
    const r3 = await dispatcher.dispatch(secondSameIdemp);

    assert.equal(r1.deduplicated, false);
    assert.equal(r2.deduplicated, true);
    assert.equal(r2.skippedReason, 'duplicate_event');
    assert.equal(r3.deduplicated, true);
    assert.equal(r3.skippedReason, 'duplicate_idempotency_key');
    assert.equal(count, 1);

    // Recursion guard: dispatcher captures inner EventDispatchRecursionError cleanly without crashing
    let recursiveCalls = 0;
    dispatcher.on('history.cleared', async () => {
      recursiveCalls += 1;
      await dispatcher.dispatch(
        validateAndBuildEvent({
          eventType: 'history.cleared',
          resource: { type: 'history_session', id: generateUuidV7() },
          metadata: { backend: 'sqlite', deletedCount: 0 },
        })
      );
    });

    await dispatcher.dispatch(
      validateAndBuildEvent({
        eventType: 'history.cleared',
        resource: { type: 'history_session', id: generateUuidV7() },
        metadata: { backend: 'sqlite', deletedCount: 0 },
      })
    );
    assert.equal(recursiveCalls, 2);

    const singleDepthDispatcher = new EventDispatcher({ maxDispatchDepth: 1 });
    singleDepthDispatcher.on('history.cleared', async () => {
      await singleDepthDispatcher.dispatch(
        validateAndBuildEvent({
          eventType: 'history.cleared',
          resource: { type: 'history_session', id: generateUuidV7() },
          metadata: { backend: 'sqlite', deletedCount: 0 },
        })
      );
    });
    const recursionReport = await singleDepthDispatcher.dispatch(
      validateAndBuildEvent({
        eventType: 'history.cleared',
        resource: { type: 'history_session', id: generateUuidV7() },
        metadata: { backend: 'sqlite', deletedCount: 0 },
      })
    );
    assert.equal(recursionReport.failedHandlers, 1);
    assert.ok(recursionReport.errors[0].error.includes('recursion depth'));
    assert.equal(new EventDispatchRecursionError(3, 2).code, 'EVENT_DISPATCH_RECURSION_LIMIT');
  });
});

describe('VERIQ AuditService Centralization, Redaction & Legacy Compatibility', () => {
  it('preserves legacy audit_logs.event_type mappings and scrubs sensitive fields', async () => {
    const legacyPairs: Array<[keyof typeof EVENT_REGISTRY, string]> = [
      ['admin.login_failed', 'admin_login_failed'],
      ['admin.login_locked', 'admin_login_locked'],
      ['admin.login_success', 'admin_login_success'],
      ['admin.logout', 'admin_logout'],
      ['admin.unauthorized_access', 'unauthorized_access_attempt'],
      ['admin.revoked_token_attempt', 'revoked_token_attempt'],
      ['admin.forbidden_role', 'forbidden_role_attempt'],
      ['admin.crawl_job_blocked', 'job_create_blocked'],
      ['admin.crawl_job_created', 'job_created'],
      ['admin.crawl_job_dispatched', 'job_start_dispatched'],
      ['admin.crawl_job_start_failed', 'job_start_failed'],
      ['admin.crawl_job_cancelled', 'job_cancelled'],
      ['admin.crawl_job_stop_requested', 'job_stop_requested'],
    ];
    for (const [domainEvt, expectedAuditType] of legacyPairs) {
      assert.equal(toAuditLogEventType(domainEvt), expectedAuditType);
    }

    const phase2Store = new Phase2SqliteStore(':memory:');
    phase2Store.initialize();
    const auditService = createAuditService({ auditStore: phase2Store });
    const rawToken = generateSecureSessionToken();
    const digest = hashSessionToken(rawToken);
    const corrId = generateUuidV7();

    const sanitized = sanitizeAuditDetail(
      `Attempted https://user:pw@site.org/admin?token=${rawToken}#frag hash=${digest} ip=198.51.100.7`
    );
    assert.ok(sanitized);
    assert.ok(!sanitized.includes(rawToken));
    assert.ok(!sanitized.includes(digest));
    assert.ok(!sanitized.includes('token='));
    assert.ok(!sanitized.includes('198.51.100.7'));

    const res = await auditService.recordAuditEvent({
      eventType: 'admin_login_failed',
      actor: 'admin@example.com',
      role: 'admin',
      ipAddress: '198.51.100.7',
      targetType: 'route',
      targetId: '/api/admin/login?secret=xyz#frag',
      status: 'failure',
      detail: `token=${rawToken} dsn=postgresql://a:b@host/db`,
      correlationId: corrId,
    });

    assert.equal(res.persisted, true);
    const logs = await auditService.listAuditLogs(10, 0);
    assert.equal(logs.length, 1);
    assert.equal(logs[0].eventType, 'admin_login_failed');
    assert.equal(logs[0].ipAddress, '[REDACTED_IP]');
    assert.equal(logs[0].targetId, '/api/admin/login');
    assert.ok(logs[0].detail?.includes(`[corr:${corrId}]`));
    assert.ok(!logs[0].detail?.includes(rawToken));
    assert.ok(!logs[0].detail?.includes('a:b@host'));

    const strictFailService = new AuditService({ auditStore: null });
    await assert.rejects(() =>
      strictFailService.recordAuditEvent({
        eventType: 'job_created',
        status: 'success',
        strict: true,
      })
    );

    phase2Store.close();
  });
});

describe('VERIQ Durable Event Outbox, Retries, Fencing, Recovery & Queue Integration', () => {
  it('supports publishDurable -> worker processing -> processed with idempotency dedupe', async () => {
    const db = new DatabaseSync(':memory:');
    const durableStore = new SqliteDurableEventStore(db);
    const eventService = createEventService({ durableStore });

    const handled: VeriqDomainEvent[] = [];
    eventService.on('investigation.completed', (evt) => {
      handled.push(evt);
    });

    const corrId = generateUuidV7();
    const res1 = await eventService.publishDurable({
      eventType: 'investigation.completed',
      correlationId: corrId,
      idempotencyKey: 'inv-done-100',
      resource: { type: 'investigation', id: generateUuidV7() },
      metadata: {
        queryLength: 25,
        assessment: 'Verified',
        sourceCount: 4,
      },
    });
    const res2 = await eventService.publishDurable({
      eventType: 'investigation.completed',
      correlationId: corrId,
      idempotencyKey: 'inv-done-100',
      resource: { type: 'investigation', id: generateUuidV7() },
      metadata: {
        queryLength: 25,
        assessment: 'Verified',
        sourceCount: 4,
      },
    });

    assert.equal(res1.deduplicated, false);
    assert.equal(res2.deduplicated, true);
    assert.equal(res2.record.id, res1.record.id);

    const outcome = await eventService.processPendingDurableEvents({ maxEvents: 10 });
    assert.equal(outcome.claimedCount, 1);
    assert.equal(outcome.processedCount, 1);
    assert.equal(handled.length, 1);
    assert.equal(handled[0].correlationId, corrId);

    const loaded = await durableStore.getEventById(res1.record.id);
    assert.equal(loaded?.status, 'processed');
    assert.ok(loaded?.processedAt);

    const correlated = await durableStore.listEventsByCorrelation(corrId);
    assert.equal(correlated.length, 1);
    db.close();
  });

  it('retries failed durable events with exponential backoff and marks permanently failed once exhausted', async () => {
    const db = new DatabaseSync(':memory:');
    const durableStore = new SqliteDurableEventStore(db);
    const eventService = createEventService({
      durableStore,
      outboxRetryBaseDelayMs: 25,
    });

    eventService.on('search.failed', () => {
      throw new Error('downstream sink unavailable');
    });

    const pub = await eventService.publishDurable(
      {
        eventType: 'search.failed',
        resource: { type: 'search', id: generateUuidV7() },
        metadata: { queryLength: 12, errorCode: 'SEARCH_TIMEOUT' },
      },
      { maxAttempts: 2 }
    );

    // Attempt 1 fails -> status resets to 'created' for retry
    const tick1 = await eventService.processPendingDurableEvents({ maxEvents: 5 });
    assert.equal(tick1.claimedCount, 1);
    assert.equal(tick1.retriedCount, 1);
    assert.equal(tick1.failedCount, 0);

    const afterAttempt1 = await durableStore.getEventById(pub.record.id);
    assert.equal(afterAttempt1?.status, 'created');
    assert.equal(afterAttempt1?.attemptCount, 1);

    // Fast-forward next_attempt_at so Attempt 2 executes immediately
    db.prepare('UPDATE domain_events SET next_attempt_at = ? WHERE id = ?').run(
      new Date(Date.now() - 1000).toISOString(),
      pub.record.id
    );

    const tick2 = await eventService.processPendingDurableEvents({ maxEvents: 5 });
    assert.equal(tick2.claimedCount, 1);
    assert.equal(tick2.retriedCount, 0);
    assert.equal(tick2.failedCount, 1);

    const afterAttempt2 = await durableStore.getEventById(pub.record.id);
    assert.equal(afterAttempt2?.status, 'failed');
    assert.equal(afterAttempt2?.attemptCount, 2);
    db.close();
  });

  it('recovers abandoned processing leases, prevents stale worker fencing overwrite, and prevents concurrent double claims', async () => {
    const db = new DatabaseSync(':memory:');
    const durableStore = new SqliteDurableEventStore(db);

    const evt1 = validateAndBuildEvent({
      eventType: 'job.created',
      resource: { type: 'background_job', id: generateUuidV7() },
      metadata: { jobType: 'search', maxAttempts: 2 },
    });
    const evt2 = validateAndBuildEvent({
      eventType: 'job.created',
      resource: { type: 'background_job', id: generateUuidV7() },
      metadata: { jobType: 'investigation', maxAttempts: 2 },
    });
    await durableStore.enqueueEvent({ event: evt1, maxAttempts: 2 });
    await durableStore.enqueueEvent({ event: evt2, maxAttempts: 2 });

    // Concurrent claimers receive distinct events
    const [claimA, claimB, claimC] = await Promise.all([
      durableStore.claimNextEvent({ workerId: 'worker-a', leaseDurationMs: 5000 }),
      durableStore.claimNextEvent({ workerId: 'worker-b', leaseDurationMs: 5000 }),
      durableStore.claimNextEvent({ workerId: 'worker-c', leaseDurationMs: 5000 }),
    ]);
    assert.ok(claimA);
    assert.ok(claimB);
    assert.equal(claimC, null);
    assert.notEqual(claimA.record.id, claimB.record.id);

    // Wrong lease token cannot complete claimA
    const staleReject = await durableStore.completeEvent(
      claimA.record.id,
      hashSessionToken(generateSecureSessionToken())
    );
    assert.equal(staleReject.applied, false);
    assert.equal(staleReject.reason, 'stale_worker_or_invalid_state');

    // Simulate worker crash (expired lease on claimA) -> recovery requeues claimA
    db.prepare('UPDATE domain_events SET lease_expires_at = ? WHERE id = ?').run(
      new Date(Date.now() - 5000).toISOString(),
      claimA.record.id
    );
    const recovered = await durableStore.recoverAbandonedEvents(10);
    assert.equal(recovered.requeuedCount, 1);
    assert.equal(recovered.requeuedIds[0], claimA.record.id);

    // Old worker A trying to complete after crash recovery is fenced out
    const lateWorkerComplete = await durableStore.completeEvent(
      claimA.record.id,
      claimA.leaseTokenHash
    );
    assert.equal(lateWorkerComplete.applied, false);
    assert.equal(lateWorkerComplete.reason, 'stale_worker_or_invalid_state');

    // Exhausted abandoned lease transitions to 'failed'
    db.prepare(
      'UPDATE domain_events SET attempt_count = max_attempts, lease_expires_at = ? WHERE id = ?'
    ).run(new Date(Date.now() - 5000).toISOString(), claimB.record.id);
    const recoveredExhausted = await durableStore.recoverAbandonedEvents(10);
    assert.equal(recoveredExhausted.failedCount, 1);
    assert.equal(recoveredExhausted.failedIds[0], claimB.record.id);

    db.close();
  });

  it('integrates durable outbox processing with BackgroundJobService maintenance queue', async () => {
    const env = makeEnv();
    const historyStore = new HistorySqliteStore(':memory:');
    const phase2Store = new Phase2SqliteStore(':memory:');
    phase2Store.initialize();
    const durableStore = new SqliteDurableEventStore(historyStore.getDatabase());
    const auditService = createAuditService({ auditStore: phase2Store });
    const eventService = createEventService({ auditService, durableStore });

    const dispatched: string[] = [];
    eventService.on('admin.crawl_job_created', (evt) => {
      dispatched.push(evt.eventId);
    });

    await eventService.publishDurable({
      eventType: 'admin.crawl_job_created',
      resource: { type: 'crawl_job', id: generateUuidV7() },
      metadata: { seedCount: 3, maxDocuments: 50 },
    });

    const veriq = await createVeriqApp({
      getEnv: () => env,
      sqlitePath: ':memory:',
      historyStore,
      auditService,
      durableEventStore: durableStore,
      eventService,
      skipFrontendMiddleware: true,
    });

    const { server, baseUrl } = await startTestServer(veriq.app);
    try {
      const submitRes = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        body: {
          type: 'maintenance',
          payload: { action: 'process_event_outbox', maxEvents: 10 },
        },
      });
      assert.equal(submitRes.status, 201);

      const processedJobs = await veriq.jobService.runWorkerTick();
      assert.equal(processedJobs, 1);
      assert.equal(dispatched.length, 1);

      const cookieToken = extractCookieToken(submitRes.setCookies);
      const jobObj = submitRes.body.job as { jobId: string };
      const getRes = await httpRequest(baseUrl, 'GET', `/api/jobs/${jobObj.jobId}`, {
        cookieToken,
      });
      assert.equal(getRes.status, 200);
      const fetchedJob = getRes.body.job as {
        status: string;
        result: { processedCount?: number; action?: string };
      };
      assert.equal(fetchedJob.status, 'completed');
      assert.equal(fetchedJob.result.action, 'process_event_outbox');
      assert.equal(fetchedJob.result.processedCount, 1);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await veriq.jobService.stopWorker();
      historyStore.close();
      phase2Store.close();
    }
  });

  it('fails closed in PostgresDurableEventStore when unconfigured and issues FOR UPDATE SKIP LOCKED when mocked', async () => {
    const unconfigured = new PostgresDurableEventStore({
      getEnv: () => ({ NODE_ENV: 'production' }),
    });
    assert.equal(unconfigured.isConfigured(), false);
    await assert.rejects(
      () => unconfigured.claimNextEvent({ workerId: 'w1' }),
      (err: unknown) => err instanceof DatabaseNotConfiguredError
    );

    const queries: string[] = [];
    const nowIso = new Date().toISOString();
    const evt = validateAndBuildEvent({
      eventType: 'domain.resolved',
      resource: { type: 'domain', id: 'un.org' },
      metadata: { domain: 'un.org', tier: 'tier1', verified: true },
    });

    const mockClient = {
      async query(sql: string) {
        queries.push(sql);
        if (sql.includes('FOR UPDATE SKIP LOCKED')) {
          return { rows: [{ id: evt.eventId }] };
        }
        return {
          rows: [
            {
              id: evt.eventId,
              event_type: evt.eventType,
              category: evt.category,
              status: 'processing',
              correlation_id: null,
              idempotency_key: null,
              actor: evt.actor.actorId,
              identity_id: null,
              target_type: 'domain',
              target_id: 'un.org',
              payload_json: evt,
              attempt_count: 1,
              max_attempts: 5,
              next_attempt_at: nowIso,
              lease_owner: 'pg-worker-1',
              lease_token: 'mock-hash',
              lease_expires_at: nowIso,
              error_code: null,
              error_message: null,
              processed_at: null,
              created_at: nowIso,
              updated_at: nowIso,
            },
          ],
        };
      },
    };

    const mockAdapter = {
      async transaction<T>(fn: (client: typeof mockClient) => Promise<T>): Promise<T> {
        return fn(mockClient);
      },
      async query() {
        return { rows: [{ ok: 1 }] };
      },
    } as unknown as PostgresNodeAdapter;

    const pgStore = createDurableEventStore({ postgresAdapter: mockAdapter });
    assert.equal(pgStore.backend, 'postgres');
    const claimed = await pgStore.claimNextEvent({ workerId: 'pg-worker-1' });
    assert.ok(claimed);
    assert.equal(claimed.record.id, evt.eventId);
    assert.ok(queries.some((q) => q.includes('FOR UPDATE SKIP LOCKED')));
  });
});

describe('VERIQ End-to-End Correlation, Domain Resolver & Multi-Service Integration', () => {
  it('propagates safe X-VERIQ-Correlation-Id across HTTP requests and replaces token-like headers', async () => {
    const veriq = await createVeriqApp({
      getEnv: () => makeEnv(),
      skipFrontendMiddleware: true,
    });
    const capturedEvents: VeriqDomainEvent[] = [];
    veriq.eventService.onAny((evt) => {
      capturedEvents.push(evt);
    });

    const { server, baseUrl } = await startTestServer(veriq.app);
    try {
      const requestedCorr = generateUuidV7();
      const createRes = await httpRequest(baseUrl, 'POST', '/api/sessions', {
        extraHeaders: { [CORRELATION_HEADER]: requestedCorr },
      });
      assert.equal(createRes.status, 201);
      assert.equal(createRes.headers[CORRELATION_HEADER], requestedCorr);

      // Sending a raw session token as correlation ID must be rejected & replaced cleanly
      const secretToken = generateSecureSessionToken();
      const unsafeCorrRes = await httpRequest(baseUrl, 'GET', '/api/sessions/current', {
        extraHeaders: { [CORRELATION_HEADER]: secretToken },
      });
      assert.equal(unsafeCorrRes.status, 200);
      const returnedCorr = String(unsafeCorrRes.headers[CORRELATION_HEADER] ?? '');
      assert.notEqual(returnedCorr, secretToken);
      assert.equal(isUuidV7(returnedCorr), true);

      // Submit duplicate jobs with different correlation IDs: deduplication must still match identical requests
      const cookieToken = extractCookieToken(createRes.setCookies);
      const corr1 = generateUuidV7();
      const corr2 = generateUuidV7();
      const jobRes1 = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        cookieToken,
        extraHeaders: { [CORRELATION_HEADER]: corr1 },
        body: {
          type: 'maintenance',
          idempotencyKey: 'dedup-corr-check',
          payload: { action: 'noop' },
        },
      });
      const jobRes2 = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        cookieToken,
        extraHeaders: { [CORRELATION_HEADER]: corr2 },
        body: {
          type: 'maintenance',
          idempotencyKey: 'dedup-corr-check',
          payload: { action: 'noop' },
        },
      });

      assert.equal(jobRes1.status, 201);
      assert.equal(jobRes1.body.deduplicated, false);
      assert.equal(jobRes2.status, 200);
      assert.equal(jobRes2.body.deduplicated, true);
      assert.equal(
        (jobRes2.body.job as { jobId: string }).jobId,
        (jobRes1.body.job as { jobId: string }).jobId
      );

      assert.ok(
        capturedEvents.some((e) => e.eventType === 'job.created' && e.correlationId === corr1)
      );
      assert.ok(
        capturedEvents.some((e) => e.eventType === 'job.deduplicated' && e.correlationId === corr2)
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await veriq.jobService.stopWorker();
      veriq.historyStore.close();
      veriq.store.close();
    }
  });

  it('emits domain.resolved, domain.blocked, and domain.validation_failed via resolvePublicDomainWithEvents', async () => {
    const eventService = createEventService();
    const events: VeriqDomainEvent[] = [];
    eventService.onCategory('domain', (evt) => {
      events.push(evt);
    });

    const ok = await resolvePublicDomainWithEvents('https://WWW.WHO.INT./health?a=1', {
      tier: 'tier1',
      verified: true,
      correlationId: generateUuidV7(),
      eventService,
    });
    assert.equal(ok.valid, true);
    assert.equal(ok.normalizedDomain, 'who.int');

    const blocked = await resolvePublicDomainWithEvents('http://127.0.0.1:8080/internal', {
      eventService,
    });
    assert.equal(blocked.valid, false);

    const invalid = await resolvePublicDomainWithEvents('ftp://user:secret@files.example.org/x?k=v', {
      eventService,
    });
    assert.equal(invalid.valid, false);

    assert.deepEqual(
      events.map((e) => e.eventType),
      ['domain.resolved', 'domain.blocked', 'domain.validation_failed']
    );
    const failedEvent = events[2];
    const preview = String((failedEvent.metadata as { urlPreview?: string }).urlPreview ?? '');
    assert.ok(!preview.includes('user:secret'));
    assert.ok(!preview.includes('k=v'));
  });

  it('emits session lifecycle audit and typed events while preserving cookie & ownership isolation', async () => {
    const historyStore = new HistorySqliteStore(':memory:');
    const phase2Store = new Phase2SqliteStore(':memory:');
    phase2Store.initialize();
    const auditService = createAuditService({ auditStore: phase2Store });
    const eventService = createEventService({ auditService });

    const seenTypes: string[] = [];
    eventService.onAny((evt) => {
      seenTypes.push(evt.eventType);
    });

    const lifecycle = createSessionLifecycleService(historyStore, {
      getEnv: () => makeEnv(),
      auditService,
      eventService,
    });

    const fakeResHeaders: Record<string, string | string[]> = {};
    const makeRes = () =>
      ({
        locals: {},
        setHeader(name: string, val: string | string[]) {
          fakeResHeaders[name.toLowerCase()] = val;
        },
        append(name: string, val: string) {
          const key = name.toLowerCase();
          const cur = fakeResHeaders[key];
          if (Array.isArray(cur)) {
            cur.push(val);
          } else if (typeof cur === 'string') {
            fakeResHeaders[key] = [cur, val];
          } else {
            fakeResHeaders[key] = [val];
          }
        },
        getHeader(name: string) {
          return fakeResHeaders[name.toLowerCase()];
        },
      }) as unknown as import('express').Response;

    const req1 = { headers: { origin: 'http://localhost:3000' } } as unknown as import('express').Request;
    const res1 = makeRes();
    const created = await lifecycle.ensureActiveSession(req1, res1);
    assert.equal(created.ok, true);
    if (created.ok) {
      assert.ok(seenTypes.includes('session.created'));
      assert.ok(seenTypes.includes('identity.verified'));

      const issuedHeaders = fakeResHeaders['set-cookie'];
      const cookieHeader = Array.isArray(issuedHeaders)
        ? issuedHeaders.find((h) => h.startsWith(`${HISTORY_SESSION_COOKIE_NAME}=`) && !h.includes('Max-Age=0'))?.split(';')[0]
        : undefined;
      assert.ok(cookieHeader);

      const req2 = {
        headers: { origin: 'http://localhost:3000', cookie: cookieHeader },
      } as unknown as import('express').Request;
      const rotated = await lifecycle.rotateCurrentSession(req2, makeRes());
      assert.equal(rotated.ok, true);
      assert.ok(seenTypes.includes('session.rotated'));

      const logs = await auditService.listAuditLogs(20, 0);
      assert.ok(logs.some((l) => l.eventType === 'session_rotated'));
    }

    historyStore.close();
    phase2Store.close();
  });
});
