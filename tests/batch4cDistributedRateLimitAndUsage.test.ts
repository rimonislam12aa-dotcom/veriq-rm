/**
 * OFFLINE / MOCKED MULTI-INSTANCE DETERMINISTIC TESTS FOR BATCH 4C.
 *
 * IMPORTANT: These tests validate runtime contracts, fail-closed semantics,
 * timeout handling, idempotent deduplication, and multi-instance coordination
 * against in-process MOCKED shared backends.
 *
 * They are NOT live PostgreSQL/Redis integration tests. Live distributed
 * persistence remains BLOCKED pending approved migration 013 + least-privilege
 * grants (or an approved external Redis deployment).
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import express from 'express';
import {
  createApiUsageMeter,
  createTenantRateLimiter,
  ServiceUnavailableError,
  type ApiCredentialPrincipal,
  type ApiEnvironment,
  type ApiUsageEvent,
  type ApiUsageMeterBackend,
  type ApiUsageSummary,
  type EffectiveTenantLimits,
  type TenantRateLimitAcquireContext,
  type TenantRateLimitBackend,
  type TenantRateLimitDecision,
} from '../server/services/api/index.js';
import { createRequestContext } from '../server/services/api/requestContext.js';
import { generateUuidV7 } from '../server/services/idGenerator.js';

function makePrincipal(overrides: Partial<ApiCredentialPrincipal> = {}): ApiCredentialPrincipal {
  return {
    organizationId: generateUuidV7(),
    organizationSlug: 'batch4c-tenant',
    organizationName: 'Batch 4C Tenant',
    planTier: 'newsroom',
    consumerId: generateUuidV7(),
    consumerName: 'consumer-live',
    credentialId: generateUuidV7(),
    environment: 'live',
    publicKeyId: 'B4CTEST12345',
    keyPrefix: 'veriq_live_B4CTEST12345',
    scopes: ['evidence:verify', 'evidence:read'],
    rateLimitRpm: 10,
    burstLimit: 5,
    concurrencyLimit: 2,
    dailyQuota: 20,
    monthlyUnitQuota: 500,
    ...overrides,
  };
}

interface MockBucketState {
  minuteWindowStartMs: number;
  minuteCount: number;
  burstWindowStartMs: number;
  burstCount: number;
  dayKey: string;
  dailyCount: number;
  inFlight: number;
}

/**
 * Deterministic in-process mock of a shared atomic distributed backend.
 * Simulates a single authoritative store shared across multiple app instances.
 */
function createMockSharedRateLimitBackend(options?: {
  throwOnAcquire?: Error;
  acquireDelayMs?: number;
  throwOnRelease?: boolean;
  healthy?: boolean;
  healthDelayMs?: number;
  throwOnHealth?: boolean;
  onAcquire?: (
    bucketKey: string,
    limits: EffectiveTenantLimits,
    context?: TenantRateLimitAcquireContext
  ) => void;
}): TenantRateLimitBackend & {
  getInFlight(bucketKey: string): number;
  getMinuteCount(bucketKey: string): number;
  getReleaseCalls(): number;
} {
  const buckets = new Map<string, MockBucketState>();
  const credWindows = new Map<string, { startMs: number; count: number }>();
  let releaseCalls = 0;

  const getOrCreate = (key: string, nowMs: number): MockBucketState => {
    const dayKey = new Date(nowMs).toISOString().slice(0, 10);
    let b = buckets.get(key);
    if (!b) {
      b = {
        minuteWindowStartMs: nowMs,
        minuteCount: 0,
        burstWindowStartMs: nowMs,
        burstCount: 0,
        dayKey,
        dailyCount: 0,
        inFlight: 0,
      };
      buckets.set(key, b);
    }
    if (nowMs - b.minuteWindowStartMs >= 60_000) {
      b.minuteWindowStartMs = nowMs;
      b.minuteCount = 0;
    }
    if (nowMs - b.burstWindowStartMs >= 10_000) {
      b.burstWindowStartMs = nowMs;
      b.burstCount = 0;
    }
    if (b.dayKey !== dayKey) {
      b.dayKey = dayKey;
      b.dailyCount = 0;
    }
    return b;
  };

  return {
    getBackendInfo() {
      return {
        kind: 'external',
        distributed: true,
        distributedEnforcementStatus: 'ACTIVE_SHARED_BACKEND',
      };
    },
    async healthCheck() {
      if (options?.healthDelayMs) {
        await new Promise((r) => setTimeout(r, options.healthDelayMs));
      }
      if (options?.throwOnHealth) {
        throw new Error('redis://secret:password@internal:6379 refused');
      }
      return options?.healthy ?? true;
    },
    async checkAndAcquire(
      bucketKey,
      limits,
      nowMs,
      context
    ): Promise<TenantRateLimitDecision> {
      options?.onAcquire?.(bucketKey, limits, context);
      if (options?.acquireDelayMs) {
        await new Promise((r) => setTimeout(r, options.acquireDelayMs));
      }
      if (options?.throwOnAcquire) {
        throw options.throwOnAcquire;
      }

      // Synchronous atomic critical section (simulates SQL row lock / Redis Lua script)
      const b = getOrCreate(bucketKey, nowMs);
      const noop = () => {};

      if (context?.credentialRpmLimit !== undefined) {
        const credKey = `${bucketKey}:cred:${context.credentialId}`;
        let cw = credWindows.get(credKey);
        if (!cw || nowMs - cw.startMs >= 60_000) {
          cw = { startMs: nowMs, count: 0 };
          credWindows.set(credKey, cw);
        }
        if (cw.count >= context.credentialRpmLimit) {
          return {
            allowed: false,
            reason: 'rpm_exceeded',
            limit: context.credentialRpmLimit,
            remaining: 0,
            resetAtIso: new Date(cw.startMs + 60_000).toISOString(),
            retryAfterSec: Math.max(1, Math.ceil((cw.startMs + 60_000 - nowMs) / 1000)),
            release: noop,
          };
        }
      }

      if (b.dailyCount >= limits.dailyQuota) {
        const d = new Date(nowMs);
        const resetMs = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
        return {
          allowed: false,
          reason: 'daily_quota_exceeded',
          limit: limits.dailyQuota,
          remaining: 0,
          resetAtIso: new Date(resetMs).toISOString(),
          retryAfterSec: Math.max(1, Math.ceil((resetMs - nowMs) / 1000)),
          release: noop,
        };
      }

      if (b.minuteCount >= limits.rpm) {
        const resetMs = b.minuteWindowStartMs + 60_000;
        return {
          allowed: false,
          reason: 'rpm_exceeded',
          limit: limits.rpm,
          remaining: 0,
          resetAtIso: new Date(resetMs).toISOString(),
          retryAfterSec: Math.max(1, Math.ceil((resetMs - nowMs) / 1000)),
          release: noop,
        };
      }

      if (b.burstCount >= limits.burst) {
        const resetMs = b.burstWindowStartMs + 10_000;
        return {
          allowed: false,
          reason: 'burst_exceeded',
          limit: limits.burst,
          remaining: 0,
          resetAtIso: new Date(resetMs).toISOString(),
          retryAfterSec: Math.max(1, Math.ceil((resetMs - nowMs) / 1000)),
          release: noop,
        };
      }

      if (b.inFlight >= limits.concurrency) {
        return {
          allowed: false,
          reason: 'concurrency_exceeded',
          limit: limits.concurrency,
          remaining: 0,
          resetAtIso: new Date(nowMs + 2_000).toISOString(),
          retryAfterSec: 2,
          release: noop,
        };
      }

      b.minuteCount += 1;
      b.burstCount += 1;
      b.dailyCount += 1;
      b.inFlight += 1;

      if (context?.credentialRpmLimit !== undefined) {
        const credKey = `${bucketKey}:cred:${context.credentialId}`;
        const cw = credWindows.get(credKey)!;
        cw.count += 1;
      }

      return {
        allowed: true,
        limit: limits.rpm,
        remaining: Math.max(0, limits.rpm - b.minuteCount),
        resetAtIso: new Date(b.minuteWindowStartMs + 60_000).toISOString(),
        retryAfterSec: 0,
        release: () => {
          releaseCalls += 1;
          if (options?.throwOnRelease) {
            throw new Error('lease release connection dropped');
          }
          b.inFlight = Math.max(0, b.inFlight - 1);
        },
      };
    },
    getInFlight(bucketKey) {
      return buckets.get(bucketKey)?.inFlight ?? 0;
    },
    getMinuteCount(bucketKey) {
      return buckets.get(bucketKey)?.minuteCount ?? 0;
    },
    getReleaseCalls() {
      return releaseCalls;
    },
  };
}

function createMockSharedUsageBackend(options?: {
  throwSync?: boolean;
  rejectAsync?: boolean;
  healthy?: boolean;
  throwOnHealth?: boolean;
}): ApiUsageMeterBackend & { recordedEvents: ApiUsageEvent[] } {
  const seenKeys = new Set<string>();
  const recordedEvents: ApiUsageEvent[] = [];

  return {
    recordedEvents,
    getBackendInfo() {
      return {
        kind: 'external',
        distributed: true,
        distributedEnforcementStatus: 'ACTIVE_SHARED_BACKEND',
      };
    },
    async healthCheck() {
      if (options?.throwOnHealth) {
        throw new Error('postgresql://secret_user:secret_pw@db.internal/veriq');
      }
      return options?.healthy ?? true;
    },
    record(event: ApiUsageEvent) {
      if (options?.throwSync) {
        throw new Error('usage backend sync write failed');
      }
      if (options?.rejectAsync) {
        return Promise.reject(new Error('usage backend async write failed'));
      }
      if (event.eventIdempotencyKey) {
        const scoped = `${event.organizationId}:${event.environment}:${event.eventIdempotencyKey}`;
        if (seenKeys.has(scoped)) return;
        seenKeys.add(scoped);
      }
      recordedEvents.push(event);
    },
    getSummary(organizationId: string, environment?: ApiEnvironment): ApiUsageSummary {
      const filtered = recordedEvents.filter(
        (ev) =>
          ev.organizationId === organizationId &&
          (!environment || ev.environment === environment)
      );
      const byEndpoint: Record<string, { requests: number; units: number; errors: number }> = {};
      const byCredential: Record<string, { requests: number; units: number; errors: number }> = {};
      let totalUnits = 0;
      let errorCount = 0;
      let lastRequestAt: string | null = null;
      for (const ev of filtered) {
        totalUnits += ev.units;
        if (ev.statusCode >= 400) errorCount += 1;
        if (!lastRequestAt || ev.timestamp > lastRequestAt) lastRequestAt = ev.timestamp;
        const ep = byEndpoint[ev.endpoint] ?? { requests: 0, units: 0, errors: 0 };
        ep.requests += 1;
        ep.units += ev.units;
        if (ev.statusCode >= 400) ep.errors += 1;
        byEndpoint[ev.endpoint] = ep;

        const cred = byCredential[ev.credentialId] ?? { requests: 0, units: 0, errors: 0 };
        cred.requests += 1;
        cred.units += ev.units;
        if (ev.statusCode >= 400) cred.errors += 1;
        byCredential[ev.credentialId] = cred;
      }
      return {
        organizationId,
        environment: environment ?? 'all',
        totalRequests: filtered.length,
        totalUnits,
        errorCount,
        byEndpoint,
        byCredential,
        lastRequestAt,
        billingStatus: 'PENDING',
      };
    },
  };
}

async function startMiddlewareTestServer(
  limiter: ReturnType<typeof createTenantRateLimiter>,
  principal: ApiCredentialPrincipal,
  handlerDelayMs = 0
): Promise<{ url: string; close: () => Promise<void> }> {
  const app = express();
  app.use((req, res, next) => {
    void createRequestContext(req, res).then((ctx) => {
      ctx.apiPrincipal = principal;
      (req as unknown as { requestContext: typeof ctx }).requestContext = ctx;
      next();
    }, next);
  });
  app.use(limiter.middleware());
  app.get('/api/v1/test', async (_req, res) => {
    if (handlerDelayMs > 0) {
      await new Promise((r) => setTimeout(r, handlerDelayMs));
    }
    res.json({ ok: true });
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}/api/v1/test`,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('multi-instance limiters sharing a mocked atomic backend enforce combined RPM and concurrency', async () => {
  const now = Date.UTC(2026, 5, 1, 12, 0, 0);
  const shared = createMockSharedRateLimitBackend();
  const limiterA = createTenantRateLimiter({ backend: shared, clock: () => now, requireDistributedBackend: true });
  const limiterB = createTenantRateLimiter({ backend: shared, clock: () => now, requireDistributedBackend: true });

  const principal = makePrincipal({
    rateLimitRpm: 4,
    burstLimit: 4,
    concurrencyLimit: 2,
    dailyQuota: 100,
  });
  const bucketKey = `${principal.organizationId}:${principal.environment}`;

  // Concurrent requests across two separate limiter instances
  const results = await Promise.all([
    limiterA.checkAndAcquireAsync(principal),
    limiterB.checkAndAcquireAsync(principal),
    limiterA.checkAndAcquireAsync(principal),
    limiterB.checkAndAcquireAsync(principal),
    limiterA.checkAndAcquireAsync(principal),
    limiterB.checkAndAcquireAsync(principal),
  ]);

  const allowed = results.filter((r) => r.allowed);
  const rejected = results.filter((r) => !r.allowed);
  assert.equal(allowed.length, 2, 'Concurrency cap of 2 must hold across both instances');
  assert.equal(rejected.length, 4);
  assert.ok(rejected.every((r) => r.reason === 'concurrency_exceeded'));
  assert.equal(shared.getInFlight(bucketKey), 2);

  // Release both active leases; idempotent repeat release must not decrement twice or invoke backend twice
  allowed[0].release();
  allowed[0].release();
  allowed[1].release();
  assert.equal(shared.getInFlight(bucketKey), 0);
  assert.equal(shared.getReleaseCalls(), 2);

  // Remaining RPM budget is 2 (4 total - 2 previously admitted)
  const r3 = await limiterB.checkAndAcquireAsync(principal);
  const r4 = await limiterA.checkAndAcquireAsync(principal);
  assert.equal(r3.allowed, true);
  assert.equal(r4.allowed, true);
  r3.release();
  r4.release();

  const r5 = await limiterB.checkAndAcquireAsync(principal);
  assert.equal(r5.allowed, false);
  assert.equal(r5.reason, 'rpm_exceeded');
  assert.equal(shared.getMinuteCount(bucketKey), 4);
});

test('two Express app instances share atomic backend enforcement and set rate-limit headers', async () => {
  const shared = createMockSharedRateLimitBackend();
  const principal = makePrincipal({
    rateLimitRpm: 3,
    burstLimit: 3,
    concurrencyLimit: 3,
    dailyQuota: 10,
  });
  const now = Date.UTC(2026, 5, 1, 14, 0, 0);
  const instance1 = await startMiddlewareTestServer(
    createTenantRateLimiter({ backend: shared, clock: () => now, requireDistributedBackend: true }),
    principal
  );
  const instance2 = await startMiddlewareTestServer(
    createTenantRateLimiter({ backend: shared, clock: () => now, requireDistributedBackend: true }),
    principal
  );

  try {
    const res1 = await fetch(instance1.url);
    const res2 = await fetch(instance2.url);
    const res3 = await fetch(instance1.url);
    const res4 = await fetch(instance2.url);

    assert.equal(res1.status, 200);
    assert.equal(res1.headers.get('x-veriq-ratelimit-limit'), '3');
    assert.equal(res1.headers.get('x-veriq-ratelimit-remaining'), '2');
    assert.equal(res2.status, 200);
    assert.equal(res2.headers.get('x-veriq-ratelimit-remaining'), '1');
    assert.equal(res3.status, 200);
    assert.equal(res3.headers.get('x-veriq-ratelimit-remaining'), '0');
    assert.equal(res4.status, 429);
    const body = (await res4.json()) as { ok?: boolean; code?: string };
    assert.equal(body.ok, false);
    assert.equal(body.code, 'API_RATE_LIMIT_EXCEEDED');
  } finally {
    await Promise.all([instance1.close(), instance2.close()]);
  }
});

test('credentialRpmCap passes credentialRpmLimit and isolates noisy credentials within the same org', async () => {
  const shared = createMockSharedRateLimitBackend();
  const now = Date.UTC(2026, 5, 1, 15, 0, 0);
  const limiter = createTenantRateLimiter({
    backend: shared,
    clock: () => now,
    credentialRpmCap: 2,
    requireDistributedBackend: true,
  });

  const orgId = generateUuidV7();
  const cred1 = makePrincipal({
    organizationId: orgId,
    credentialId: generateUuidV7(),
    rateLimitRpm: 10,
    burstLimit: 10,
    concurrencyLimit: 10,
    dailyQuota: 50,
  });
  const cred2 = makePrincipal({
    organizationId: orgId,
    credentialId: generateUuidV7(),
    rateLimitRpm: 10,
    burstLimit: 10,
    concurrencyLimit: 10,
    dailyQuota: 50,
  });

  const d1 = await limiter.checkAndAcquireAsync(cred1);
  const d2 = await limiter.checkAndAcquireAsync(cred1);
  const d3 = await limiter.checkAndAcquireAsync(cred1);
  assert.equal(d1.allowed, true);
  assert.equal(d2.allowed, true);
  assert.equal(d3.allowed, false);
  assert.equal(d3.reason, 'rpm_exceeded');
  assert.equal(d3.limit, 2);

  // Second credential in the same org/environment is still allowed
  const dOther = await limiter.checkAndAcquireAsync(cred2);
  assert.equal(dOther.allowed, true);
  d1.release();
  d2.release();
  dOther.release();
});

test('tenant and environment isolation plus deterministic minute, burst, and daily window rollovers', async () => {
  let now = Date.UTC(2026, 5, 1, 23, 59, 0);
  const shared = createMockSharedRateLimitBackend();
  const limiter = createTenantRateLimiter({ backend: shared, clock: () => now });

  const orgA = generateUuidV7();
  const orgB = generateUuidV7();
  const orgALive = makePrincipal({
    organizationId: orgA,
    environment: 'live',
    rateLimitRpm: 2,
    burstLimit: 2,
    concurrencyLimit: 2,
    dailyQuota: 3,
  });
  const orgATest = makePrincipal({
    organizationId: orgA,
    environment: 'test',
    rateLimitRpm: 4, // test multiplier 0.5 -> effective 2
    burstLimit: 2,
    concurrencyLimit: 2,
    dailyQuota: 3,
  });
  const orgBLive = makePrincipal({
    organizationId: orgB,
    environment: 'live',
    rateLimitRpm: 2,
    burstLimit: 2,
    concurrencyLimit: 2,
    dailyQuota: 3,
  });

  const a1 = await limiter.checkAndAcquireAsync(orgALive);
  const a2 = await limiter.checkAndAcquireAsync(orgALive);
  const a3 = await limiter.checkAndAcquireAsync(orgALive);
  assert.equal(a1.allowed, true);
  assert.equal(a2.allowed, true);
  assert.equal(a3.allowed, false);
  assert.equal(a3.reason, 'rpm_exceeded');

  // orgA:test and orgB:live are completely unaffected
  const t1 = await limiter.checkAndAcquireAsync(orgATest);
  const b1 = await limiter.checkAndAcquireAsync(orgBLive);
  assert.equal(t1.allowed, true);
  assert.equal(b1.allowed, true);
  a1.release();
  a2.release();
  t1.release();
  b1.release();

  // Advance 61s across UTC midnight: minute + burst + daily windows all reset
  now += 61_000;
  const aNextDay = await limiter.checkAndAcquireAsync(orgALive);
  assert.equal(aNextDay.allowed, true);
  aNextDay.release();
});

test('throwing lease release is swallowed safely and never crashes caller', async () => {
  const shared = createMockSharedRateLimitBackend({ throwOnRelease: true });
  const limiter = createTenantRateLimiter({ backend: shared, requireDistributedBackend: true });
  const decision = await limiter.checkAndAcquireAsync(makePrincipal());
  assert.equal(decision.allowed, true);
  assert.doesNotThrow(() => decision.release());
  assert.doesNotThrow(() => decision.release());
  assert.equal(shared.getReleaseCalls(), 1);
});

test('backend timeout fails closed with 503 API_RATE_LIMIT_BACKEND_TIMEOUT', async () => {
  const slow = createMockSharedRateLimitBackend({ acquireDelayMs: 120 });
  const limiter = createTenantRateLimiter({
    backend: slow,
    backendTimeoutMs: 30,
    requireDistributedBackend: true,
  });

  await assert.rejects(
    () => limiter.checkAndAcquireAsync(makePrincipal()),
    (err: unknown) => {
      assert.ok(err instanceof ServiceUnavailableError);
      assert.equal(err.statusCode, 503);
      assert.equal(err.code, 'API_RATE_LIMIT_BACKEND_TIMEOUT');
      return true;
    }
  );
});

test('backend error fails closed with 503 API_RATE_LIMIT_BACKEND_UNAVAILABLE and hides raw secret text', async () => {
  const secretMsg = 'postgresql://veriq_api_gateway:SuperSecretPw99@private.db:5432/veriq failed';
  const broken = createMockSharedRateLimitBackend({ throwOnAcquire: new Error(secretMsg) });
  const limiter = createTenantRateLimiter({
    backend: broken,
    requireDistributedBackend: true,
  });
  const server = await startMiddlewareTestServer(limiter, makePrincipal());
  try {
    const res = await fetch(server.url);
    assert.equal(res.status, 503);
    const raw = await res.text();
    assert.ok(!raw.includes('SuperSecretPw99'), 'Raw secret/DSN must never leak');
    const parsed = JSON.parse(raw) as { ok?: boolean; code?: string };
    assert.equal(parsed.ok, false);
    assert.equal(parsed.code, 'API_RATE_LIMIT_BACKEND_UNAVAILABLE');
  } finally {
    await server.close();
  }
});

test('production mode refuses silent in-memory fallback and fails closed with 503', async () => {
  const limiter = createTenantRateLimiter({
    getEnv: () => ({ NODE_ENV: 'production' }),
  });

  assert.equal(limiter.getBackendInfo().distributed, false);
  assert.equal(limiter.getBackendInfo().distributedEnforcementStatus, 'PENDING_SHARED_BACKEND');

  const health = await limiter.healthCheck();
  assert.equal(health.healthy, false);
  assert.match(health.reason ?? '', /production/i);

  await assert.rejects(
    () => limiter.checkAndAcquireAsync(makePrincipal()),
    (err: unknown) => {
      assert.ok(err instanceof ServiceUnavailableError);
      assert.equal(err.statusCode, 503);
      assert.equal(err.code, 'API_RATE_LIMIT_BACKEND_UNAVAILABLE');
      return true;
    }
  );

  const server = await startMiddlewareTestServer(limiter, makePrincipal());
  try {
    const res = await fetch(server.url);
    assert.equal(res.status, 503);
    const body = (await res.json()) as { ok?: boolean; code?: string };
    assert.equal(body.ok, false);
    assert.equal(body.code, 'API_RATE_LIMIT_BACKEND_UNAVAILABLE');
  } finally {
    await server.close();
  }
});

test('shared ApiUsageMeterBackend coordinates across instances, suppresses duplicates, tracks credentials, and preserves billingStatus PENDING', async () => {
  const sharedUsage = createMockSharedUsageBackend();
  const meterA = createApiUsageMeter({ backend: sharedUsage });
  const meterB = createApiUsageMeter({ backend: sharedUsage });

  const orgId = generateUuidV7();
  const cred1 = makePrincipal({ organizationId: orgId, credentialId: generateUuidV7(), environment: 'live' });
  const cred2 = makePrincipal({ organizationId: orgId, credentialId: generateUuidV7(), environment: 'live' });

  const first = meterA.record({
    principal: cred1,
    endpoint: `/api/v1/evidence/${generateUuidV7()}`,
    method: 'POST',
    statusCode: 200,
    units: 2,
    durationMs: 42,
    eventIdempotencyKey: 'req-dedupe-001',
  });
  const dupSameInstance = meterA.record({
    principal: cred1,
    endpoint: `/api/v1/evidence/${generateUuidV7()}`,
    method: 'POST',
    statusCode: 200,
    units: 2,
    durationMs: 42,
    eventIdempotencyKey: 'req-dedupe-001',
  });
  // Simulated retry reaching a second instance with the same idempotency key
  const dupOtherInstance = meterB.record({
    principal: cred1,
    endpoint: `/api/v1/evidence/${generateUuidV7()}`,
    method: 'POST',
    statusCode: 200,
    units: 2,
    durationMs: 42,
    eventIdempotencyKey: 'req-dedupe-001',
  });
  const secondUnique = meterB.record({
    principal: cred2,
    endpoint: '/api/v1/workflow/investigate',
    method: 'POST',
    statusCode: 500,
    units: 1,
    durationMs: 120,
    eventIdempotencyKey: 'req-unique-002',
  });

  assert.equal(first, true);
  assert.equal(dupSameInstance, false);
  assert.equal(dupOtherInstance, true, 'Process-local ring only sees instance B; shared backend deduplicates globally');
  assert.equal(secondUnique, true);

  await new Promise((r) => setTimeout(r, 10));
  const summary = await meterA.getSummaryAsync(orgId, 'live');
  assert.equal(summary.totalRequests, 2);
  assert.equal(summary.totalUnits, 3);
  assert.equal(summary.errorCount, 1);
  assert.equal(summary.billingStatus, 'PENDING');
  assert.equal(summary.byEndpoint['/api/v1/evidence/:id']?.requests, 1);
  assert.equal(summary.byEndpoint['/api/v1/workflow/investigate']?.errors, 1);
  assert.equal(summary.byCredential?.[cred1.credentialId]?.units, 2);
  assert.equal(summary.byCredential?.[cred2.credentialId]?.units, 1);
});

test('throwing or rejecting usage backend never breaks caller recording', async () => {
  const syncBroken = createMockSharedUsageBackend({ throwSync: true });
  const asyncBroken = createMockSharedUsageBackend({ rejectAsync: true });
  const meterSync = createApiUsageMeter({ backend: syncBroken });
  const meterAsync = createApiUsageMeter({ backend: asyncBroken });
  const principal = makePrincipal();

  assert.doesNotThrow(() => {
    meterSync.record({
      principal,
      endpoint: '/api/v1/evidence',
      method: 'POST',
      statusCode: 200,
      units: 1,
      durationMs: 10,
    });
  });
  assert.doesNotThrow(() => {
    meterAsync.record({
      principal,
      endpoint: '/api/v1/evidence',
      method: 'POST',
      statusCode: 200,
      units: 1,
      durationMs: 10,
    });
  });
  await new Promise((r) => setTimeout(r, 10));
});

test('healthCheck reports healthy, unhealthy, and timeout states for rate limiter and usage meter', async () => {
  const okLimiter = createTenantRateLimiter({
    backend: createMockSharedRateLimitBackend({ healthy: true }),
  });
  assert.equal((await okLimiter.healthCheck()).healthy, true);

  const unhealthyLimiter = createTenantRateLimiter({
    backend: createMockSharedRateLimitBackend({ healthy: false }),
  });
  const badHealth = await unhealthyLimiter.healthCheck();
  assert.equal(badHealth.healthy, false);
  assert.match(badHealth.reason ?? '', /unhealthy/i);

  const timedOutLimiter = createTenantRateLimiter({
    backend: createMockSharedRateLimitBackend({ healthDelayMs: 100 }),
    backendTimeoutMs: 30,
  });
  const toHealth = await timedOutLimiter.healthCheck();
  assert.equal(toHealth.healthy, false);
  assert.match(toHealth.reason ?? '', /timed out/i);

  const throwingLimiter = createTenantRateLimiter({
    backend: createMockSharedRateLimitBackend({ throwOnHealth: true }),
  });
  const errHealth = await throwingLimiter.healthCheck();
  assert.equal(errHealth.healthy, false);
  assert.ok(!errHealth.reason?.includes('password'));

  const okMeter = createApiUsageMeter({
    backend: createMockSharedUsageBackend({ healthy: true }),
  });
  assert.equal((await okMeter.healthCheck()).healthy, true);

  const badMeter = createApiUsageMeter({
    backend: createMockSharedUsageBackend({ throwOnHealth: true }),
  });
  const badMeterHealth = await badMeter.healthCheck();
  assert.equal(badMeterHealth.healthy, false);
  assert.ok(!badMeterHealth.reason?.includes('secret_pw'));
});
