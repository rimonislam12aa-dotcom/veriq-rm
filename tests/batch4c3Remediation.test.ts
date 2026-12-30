/**
 * Batch 4C.3 Critical Runtime Defect Remediation — Regression Tests (A–K)
 *
 * Strictly offline / mocked PostgreSQL pool tests. Zero live database connections.
 * Scenarios A and B intentionally exercise the REAL PostgresNodeAdapter.transaction()
 * implementation with a mocked pg.Pool so transaction error-preservation bugs
 * cannot hide behind simplified mock transaction wrappers.
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createVeriqApp } from '../server.js';
import { PostgresAdapterClosedError, PostgresNodeAdapter } from '../server/postgresAdapter.js';
import {
  ConflictError,
  createApiCredentialStore,
  createApiIdempotencyStore,
  createApiKeyAuthService,
  createApiUsageMeter,
  createPostgresApiUsageMeterBackend,
  createPostgresTenantRateLimitBackend,
  createTenantRateLimiter,
  normalizeUsageEventIdempotencyKey,
  NotFoundError,
  PostgresApiCredentialStore,
  PostgresApiIdempotencyStore,
  PostgresApiUsageMeterBackend,
  PostgresTenantEvidenceStore,
  PostgresTenantRateLimitBackend,
  scopeIdempotencyEndpointForStorage,
  ServiceUnavailableError,
  SQL_CLEANUP_ALL_EXPIRED_BUCKETS,
  SQL_CLEANUP_EXPIRED_BUCKETS,
  SQL_CLEANUP_EXPIRED_LEASES,
  SQL_COUNT_ACTIVE_LEASES,
  SQL_INSERT_CONCURRENCY_LEASE,
  SQL_RELEASE_CONCURRENCY_LEASE,
  SQL_UPSERT_RATE_LIMIT_BUCKET,
  SqliteApiCredentialStore,
  SqliteApiIdempotencyStore,
  SqliteTenantEvidenceStore,
  unscopeIdempotencyEndpoint,
  type ApiCredentialPrincipal,
  type ApiUsageSummary,
  type PostgresQueryExecutor,
} from '../server/services/api/index.js';
import { generateUuidV7 } from '../server/services/idGenerator.js';
import { signAdminToken } from '../server/adminAuth.js';
import { createApiCredentialAdminRouter } from '../server/services/api/apiCredentialRoutes.js';
import { Phase2PostgresStore, Phase2SqliteStore } from '../server/phase2Db.js';
import { HistoryPostgresStore, HistorySqliteStore } from '../server/historyStore.js';
import { PostgresThreadStore, SqliteThreadStore } from '../server/threadStore.js';
import { PostgresBackgroundJobStore, SqliteBackgroundJobStore } from '../server/services/jobQueue.js';
import { PostgresDurableEventStore, SqliteDurableEventStore } from '../server/services/eventService.js';
import express from 'express';

const TEST_PEPPER = 'b4c3-test-pepper-at-least-32-chars-long-xxxx!!';
const TEST_ENV: NodeJS.ProcessEnv = {
  NODE_ENV: 'test',
  VERIQ_API_KEY_PEPPER: TEST_PEPPER,
  ADMIN_USERNAME: 'admin',
  ADMIN_PASSWORD_HASH: `scrypt$${'aa'.repeat(16)}$${'bb'.repeat(32)}`,
  JWT_SECRET: 'b4c3-jwt-secret-at-least-32-chars-long-xxxxxx!',
};

function makePrincipal(overrides?: Partial<ApiCredentialPrincipal>): ApiCredentialPrincipal {
  return {
    organizationId: overrides?.organizationId ?? generateUuidV7(),
    organizationSlug: 'acme-b4c3',
    organizationName: 'Acme Corp',
    planTier: 'pro',
    consumerId: overrides?.consumerId ?? generateUuidV7(),
    consumerName: 'primary-consumer',
    credentialId: overrides?.credentialId ?? generateUuidV7(),
    environment: overrides?.environment ?? 'live',
    publicKeyId: 'B4C3TESTKEY1',
    keyPrefix: 'veriq_live_B4C3TESTKEY1',
    scopes: ['evidence:verify'],
    rateLimitRpm: overrides?.rateLimitRpm ?? 60,
    burstLimit: overrides?.burstLimit ?? 15,
    concurrencyLimit: overrides?.concurrencyLimit ?? 5,
    dailyQuota: overrides?.dailyQuota ?? 1000,
    monthlyUnitQuota: overrides?.monthlyUnitQuota ?? 30_000,
  };
}

function createRealPostgresAdapterWithMockPool(
  queryHandler: (
    sql: string,
    params?: unknown[]
  ) => Promise<{ rows: Record<string, unknown>[]; rowCount: number }>,
  options?: { connectionString?: string }
): {
  adapter: PostgresNodeAdapter;
  txCommands: string[];
  releasedClients: number;
  destroyedClients: number;
} {
  const adapter = new PostgresNodeAdapter({
    connectionString:
      options?.connectionString ?? 'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq',
    env: { NODE_ENV: 'test' },
  });
  const txCommands: string[] = [];
  let releasedClients = 0;
  let destroyedClients = 0;

  const mockPool = {
    async query(sql: string, params?: unknown[]) {
      return queryHandler(sql, params);
    },
    async connect() {
      return {
        async query(sql: string, params?: unknown[]) {
          const trimmed = sql.trim().toUpperCase();
          if (trimmed === 'BEGIN' || trimmed === 'COMMIT' || trimmed === 'ROLLBACK') {
            txCommands.push(trimmed);
            return { rows: [], rowCount: 0 };
          }
          return queryHandler(sql, params);
        },
        release(err?: Error) {
          releasedClients += 1;
          if (err) destroyedClients += 1;
        },
      };
    },
    on() {
      return mockPool;
    },
    async end() {},
  };

  (adapter as unknown as { pool: unknown }).pool = mockPool;
  return {
    adapter,
    txCommands,
    get releasedClients() {
      return releasedClients;
    },
    get destroyedClients() {
      return destroyedClients;
    },
  };
}

// A. Rate-limit rejection preserves 429 through real PostgresNodeAdapter.transaction()
test('A: RateLimitBucketRejectedError survives real PostgresNodeAdapter.transaction() and returns HTTP 429 decision', async () => {
  const mockWrap = createRealPostgresAdapterWithMockPool(async (sql) => {
    if (/^SET LOCAL\s+/i.test(sql.trim())) return { rows: [], rowCount: 0 };
    if (sql.includes('pg_advisory_xact_lock')) return { rows: [], rowCount: 0 };
    if (sql === SQL_CLEANUP_EXPIRED_LEASES) return { rows: [], rowCount: 0 };
    if (sql === SQL_COUNT_ACTIVE_LEASES) return { rows: [{ active_count: 3 }], rowCount: 1 };
    throw new Error(`Unexpected SQL: ${sql}`);
  });

  const backend = createPostgresTenantRateLimitBackend({
    adapter: mockWrap.adapter,
    enforceGatewayRoleVerification: false,
  });

  const orgId = generateUuidV7();
  const credId = generateUuidV7();
  const decision = await backend.checkAndAcquire(
    `${orgId}:live`,
    { rpm: 10, burst: 5, concurrency: 2, dailyQuota: 100 },
    Date.now(),
    { organizationId: orgId, environment: 'live', credentialId: credId }
  );

  assert.equal(decision.allowed, false);
  assert.equal(decision.reason, 'concurrency_exceeded');
  assert.equal(decision.limit, 2);
  assert.deepEqual(mockWrap.txCommands, ['BEGIN', 'ROLLBACK']);
  assert.equal(mockWrap.releasedClients, 1);
  assert.equal(mockWrap.destroyedClients, 0);
});

// A (raw DB error still sanitized)
test('A2: raw database error inside real PostgresNodeAdapter.transaction() remains sanitized and fails closed as 503', async () => {
  const secretPw = 'TopSecretDbPassword!99';
  const { adapter } = createRealPostgresAdapterWithMockPool(async (sql) => {
    if (/^SET LOCAL\s+/i.test(sql.trim())) return { rows: [], rowCount: 0 };
    if (sql.includes('pg_advisory_xact_lock')) {
      throw new Error(`FATAL password authentication failed postgresql://user:${secretPw}@db/veriq`);
    }
    return { rows: [], rowCount: 0 };
  });

  const backend = createPostgresTenantRateLimitBackend({
    adapter,
    enforceGatewayRoleVerification: false,
  });

  await assert.rejects(
    () =>
      backend.checkAndAcquire(
        `${generateUuidV7()}:live`,
        { rpm: 10, burst: 5, concurrency: 2, dailyQuota: 100 },
        Date.now(),
        { organizationId: generateUuidV7(), environment: 'live', credentialId: generateUuidV7() }
      ),
    (err: unknown) => {
      assert.ok(err instanceof ServiceUnavailableError);
      assert.equal(err.statusCode, 503);
      assert.equal(err.code, 'API_RATE_LIMIT_BACKEND_UNAVAILABLE');
      assert.ok(!err.message.includes(secretPw));
      return true;
    }
  );
});

// B. rotateCredential() preserves NotFoundError (404) and ConflictError (409) through real PostgresNodeAdapter.transaction()
test('B: PostgresApiCredentialStore.rotateCredential() preserves 404 NotFoundError and 409 ConflictError across real PostgresNodeAdapter.transaction()', async () => {
  const orgId = generateUuidV7();
  const missingCredId = generateUuidV7();
  const revokedCredId = generateUuidV7();

  const missingWrap = createRealPostgresAdapterWithMockPool(
    async () => ({ rows: [], rowCount: 0 }),
    { connectionString: 'postgresql://veriq_api_control_plane:pw@127.0.0.1:5432/veriq' }
  );
  const missingStore = createApiCredentialStore({
    adminAdapter: missingWrap.adapter,
    getEnv: () => ({ ...TEST_ENV, VERIQ_STORAGE_BACKEND: 'postgres' }),
  });

  await assert.rejects(
    () =>
      missingStore.rotateCredential({
        organizationId: orgId,
        credentialId: missingCredId,
      }),
    (err: unknown) => {
      assert.ok(err instanceof NotFoundError, `Expected NotFoundError, got ${String(err)}`);
      assert.equal(err.statusCode, 404);
      assert.equal(err.code, 'API_CREDENTIAL_NOT_FOUND');
      return true;
    }
  );
  assert.deepEqual(missingWrap.txCommands, ['BEGIN', 'ROLLBACK']);

  const revokedWrap = createRealPostgresAdapterWithMockPool(
    async () => ({
      rows: [
        {
          id: revokedCredId,
          organization_id: orgId,
          consumer_id: generateUuidV7(),
          environment: 'live',
          public_key_id: 'REVOKEDKEY1',
          key_prefix: 'veriq_live_REVOKEDKEY1',
          secret_hmac_sha256: 'a'.repeat(64),
          pepper_version: 'v1',
          scopes: ['evidence:verify'],
          status: 'revoked',
          rotated_from_id: null,
          grace_expires_at: null,
          expires_at: null,
          last_used_at: null,
          revoked_at: new Date().toISOString(),
          revocation_reason: 'manual_revoke',
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        },
      ],
      rowCount: 1,
    }),
    { connectionString: 'postgresql://veriq_api_control_plane:pw@127.0.0.1:5432/veriq' }
  );
  const revokedStore = createApiCredentialStore({
    adminAdapter: revokedWrap.adapter,
    getEnv: () => ({ ...TEST_ENV, VERIQ_STORAGE_BACKEND: 'postgres' }),
  });

  await assert.rejects(
    () =>
      revokedStore.rotateCredential({
        organizationId: orgId,
        credentialId: revokedCredId,
      }),
    (err: unknown) => {
      assert.ok(err instanceof ConflictError, `Expected ConflictError, got ${String(err)}`);
      assert.equal(err.statusCode, 409);
      assert.equal(err.code, 'API_KEY_REVOKED');
      return true;
    }
  );
  assert.deepEqual(revokedWrap.txCommands, ['BEGIN', 'ROLLBACK']);
});

// C. Admin usage endpoint reads durable getSummaryAsync()
test('C: GET /organizations/:organizationId/usage awaits usageMeter.getSummaryAsync() for durable multi-instance totals', async () => {
  const orgId = generateUuidV7();
  let asyncSummaryCalled = false;
  const durableSummary: ApiUsageSummary = {
    organizationId: orgId,
    environment: 'live',
    totalRequests: 42,
    totalUnits: 17,
    errorCount: 3,
    byEndpoint: { '/api/v1/evidence/verify': { requests: 42, units: 17, errors: 3 } },
    lastRequestAt: new Date().toISOString(),
    billingStatus: 'PENDING',
  };

  const usageMeter = createApiUsageMeter({
    backend: {
      getBackendInfo: () => ({
        kind: 'external',
        distributed: true,
        distributedEnforcementStatus: 'ACTIVE_SHARED_BACKEND',
      }),
      record: async () => {},
      getSummary: async (requestedOrgId, env) => {
        asyncSummaryCalled = true;
        assert.equal(requestedOrgId, orgId);
        assert.equal(env, 'live');
        return durableSummary;
      },
    },
  });

  // Intentionally leave process-local memory meter empty!
  const app = express();
  app.use(express.json());
  const adminStore = new Phase2SqliteStore(':memory:');
  adminStore.initialize();
  app.use(
    '/api/admin/api-tenants',
    createApiCredentialAdminRouter({
      adminStore,
      credentialStore: createApiCredentialStore({ sqlitePath: ':memory:' }),
      usageMeter,
      getEnv: () => TEST_ENV,
    })
  );

  const { token: adminToken } = await signAdminToken(
    'admin',
    'crawler_admin',
    TEST_ENV.JWT_SECRET!,
    300
  );
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const addr = server.address() as { port: number };
    const res = await fetch(
      `http://127.0.0.1:${addr.port}/api/admin/api-tenants/organizations/${orgId}/usage?environment=live`,
      { headers: { Authorization: `Bearer ${adminToken}` } }
    );
    assert.equal(res.status, 200);
    const body = (await res.json()) as { data: ApiUsageSummary };
    assert.equal(asyncSummaryCalled, true);
    assert.equal(body.data.totalRequests, 42);
    assert.equal(body.data.totalUnits, 17);
    assert.equal(body.data.errorCount, 3);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  }
});

// D. Failed durable usage write does NOT permanently suppress retries
test('D: ApiUsageMeter.record() keeps failed writes retryable and only caches idempotency key after backend resolve', async () => {
  let attempts = 0;
  const recorded: string[] = [];

  const meter = createApiUsageMeter({
    backend: {
      getBackendInfo: () => ({
        kind: 'external',
        distributed: true,
        distributedEnforcementStatus: 'ACTIVE_SHARED_BACKEND',
      }),
      record: async (event) => {
        attempts += 1;
        if (attempts === 1) {
          throw new Error('transient DB disconnect');
        }
        recorded.push(event.eventIdempotencyKey ?? '');
      },
      getSummary: async (organizationId, environment) => ({
        organizationId,
        environment: environment ?? 'all',
        totalRequests: recorded.length,
        totalUnits: recorded.length,
        errorCount: 0,
        byEndpoint: {},
        lastRequestAt: null,
        billingStatus: 'PENDING',
      }),
    },
  });

  const principal = makePrincipal();
  const key = 'usage-retry-test-key-001';

  // Attempt 1 fails transiently
  meter.record({
    principal,
    endpoint: '/api/v1/evidence/verify',
    method: 'POST',
    statusCode: 200,
    units: 1,
    durationMs: 15,
    eventIdempotencyKey: key,
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(attempts, 1);
  assert.equal(recorded.length, 0);

  // Attempt 2 (retry with same key) MUST reach backend and succeed
  meter.record({
    principal,
    endpoint: '/api/v1/evidence/verify',
    method: 'POST',
    statusCode: 200,
    units: 1,
    durationMs: 15,
    eventIdempotencyKey: key,
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(attempts, 2);
  assert.deepEqual(recorded, [key]);

  // Attempt 3 (duplicate after durable success) IS suppressed
  meter.record({
    principal,
    endpoint: '/api/v1/evidence/verify',
    method: 'POST',
    statusCode: 200,
    units: 1,
    durationMs: 15,
    eventIdempotencyKey: key,
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(attempts, 2);
});

// E. Deterministic SHA-256 hashing prevents >160-char eventIdempotencyKey truncation collisions
test('E: normalizeUsageEventIdempotencyKey hashes keys > 160 chars deterministically without truncation collisions', () => {
  const sharedPrefix = 'a'.repeat(170);
  const key1 = `${sharedPrefix}:request-one`;
  const key2 = `${sharedPrefix}:request-two`;

  const norm1 = normalizeUsageEventIdempotencyKey(key1);
  const norm2 = normalizeUsageEventIdempotencyKey(key2);

  assert.match(norm1, /^sha256:[0-9a-f]{64}$/);
  assert.match(norm2, /^sha256:[0-9a-f]{64}$/);
  assert.notEqual(norm1, norm2);
  assert.equal(norm1, normalizeUsageEventIdempotencyKey(key1));

  // Keys <= 160 chars pass through unchanged
  assert.equal(normalizeUsageEventIdempotencyKey('short-key'), 'short-key');
});

// F. Strict test vs live idempotency namespace isolation without schema 014
test('F: test and live idempotency namespaces remain isolated for the same org/method/endpoint/key', async () => {
  const store = createApiIdempotencyStore({ sqlitePath: ':memory:' });
  const orgId = generateUuidV7();
  const hashLive = '1'.repeat(64);
  const hashTest = '2'.repeat(64);

  const liveBegin = await store.beginOrReplay({
    ownerOrganizationId: orgId,
    credentialId: generateUuidV7(),
    environment: 'live',
    httpMethod: 'POST',
    endpoint: '/api/v1/evidence/verify',
    idempotencyKey: 'shared-idem-key',
    requestHash: hashLive,
  });
  assert.equal(liveBegin.outcome, 'acquired');
  if (liveBegin.outcome === 'acquired') {
    // Public API view strips internal prefix
    assert.equal(liveBegin.record.endpoint, '/api/v1/evidence/verify');
  }

  // Same org, method, endpoint, idempotencyKey in 'test' MUST NOT conflict with 'live'
  const testBegin = await store.beginOrReplay({
    ownerOrganizationId: orgId,
    credentialId: generateUuidV7(),
    environment: 'test',
    httpMethod: 'POST',
    endpoint: '/api/v1/evidence/verify',
    idempotencyKey: 'shared-idem-key',
    requestHash: hashTest,
  });
  assert.equal(testBegin.outcome, 'acquired');
  if (testBegin.outcome === 'acquired') {
    assert.equal(testBegin.record.endpoint, '/api/v1/evidence/verify');
  }

  // Same 'live' key with different hash still conflicts inside 'live'
  const liveConflict = await store.beginOrReplay({
    ownerOrganizationId: orgId,
    credentialId: generateUuidV7(),
    environment: 'live',
    httpMethod: 'POST',
    endpoint: '/api/v1/evidence/verify',
    idempotencyKey: 'shared-idem-key',
    requestHash: hashTest,
  });
  assert.equal(liveConflict.outcome, 'conflict');

  // Helper bounds long endpoints safely <= 200 chars
  const longEp = `/api/v1/${'x'.repeat(190)}`;
  const scopedLive = scopeIdempotencyEndpointForStorage(longEp, orgId, 'live');
  const scopedTest = scopeIdempotencyEndpointForStorage(longEp, orgId, 'test');
  assert.ok(scopedLive.length <= 200);
  assert.ok(scopedTest.length <= 200);
  assert.notEqual(scopedLive, scopedTest);
  assert.ok(unscopeIdempotencyEndpoint(scopedLive).startsWith('/api/v1/'));
});

// G. Adapter lacking .transaction() fails closed with 503 and executes ZERO SQL
test('G: PostgresTenantRateLimitBackend fails closed with 503 when adapter lacks transaction()', async () => {
  let queryCalls = 0;
  const noTxAdapter: PostgresQueryExecutor = {
    async query() {
      queryCalls += 1;
      return { rows: [], rowCount: 0 };
    },
  };
  const backend = createPostgresTenantRateLimitBackend({
    adapter: noTxAdapter,
    enforceGatewayRoleVerification: false,
  });

  await assert.rejects(
    () =>
      backend.checkAndAcquire(
        `${generateUuidV7()}:live`,
        { rpm: 10, burst: 5, concurrency: 2, dailyQuota: 100 },
        Date.now(),
        { organizationId: generateUuidV7(), environment: 'live', credentialId: generateUuidV7() }
      ),
    (err: unknown) => {
      assert.ok(err instanceof ServiceUnavailableError);
      assert.equal(err.statusCode, 503);
      assert.equal(err.code, 'API_RATE_LIMIT_BACKEND_UNAVAILABLE');
      return true;
    }
  );
  assert.equal(queryCalls, 0);
});

// H. Adapter role-verification timeout preserves API_RATE_LIMIT_BACKEND_TIMEOUT
test('H: resolveAdapter() timeout preserves API_RATE_LIMIT_BACKEND_TIMEOUT instead of rewriting to UNAVAILABLE', async () => {
  const slowRoleAdapter: PostgresQueryExecutor = {
    async query<T extends Record<string, unknown>>() {
      await new Promise((r) => setTimeout(r, 150));
      return {
        rows: [{ current_user: 'veriq_api_gateway', session_user: 'veriq_api_gateway' } as unknown as T],
        rowCount: 1,
      };
    },
    async transaction(cb) {
      return cb({ query: async () => ({ rows: [], rowCount: 0 }) });
    },
  };
  const backend = createPostgresTenantRateLimitBackend({
    adapter: slowRoleAdapter,
    enforceGatewayRoleVerification: true,
    queryTimeoutMs: 30,
  });

  await assert.rejects(
    () =>
      backend.checkAndAcquire(
        `${generateUuidV7()}:live`,
        { rpm: 10, burst: 5, concurrency: 2, dailyQuota: 100 },
        Date.now(),
        { organizationId: generateUuidV7(), environment: 'live', credentialId: generateUuidV7() }
      ),
    (err: unknown) => {
      assert.ok(err instanceof ServiceUnavailableError);
      assert.equal(err.code, 'API_RATE_LIMIT_BACKEND_TIMEOUT');
      return true;
    }
  );
});

// I. Bounded expired-bucket cleanup uses NOW(), never deletes active buckets, and guards re-entry
test('I: cleanupExpiredBuckets and cleanupAllExpiredBuckets use NOW(), stay bounded, and preserve active buckets', async () => {
  const executed: Array<{ sql: string; params: unknown[] }> = [];
  const nowMs = Date.now();
  const buckets = [
    { id: 'exp-1', window_end: nowMs - 120_000 },
    { id: 'exp-2', window_end: nowMs - 60_000 },
    { id: 'active-1', window_end: nowMs + 60_000 },
  ];

  const adapter: PostgresQueryExecutor = {
    async query(sql, params = []) {
      executed.push({ sql, params });
      if (sql === SQL_CLEANUP_ALL_EXPIRED_BUCKETS) {
        const [limit] = params as [number];
        const drop = buckets.filter((b) => b.window_end <= Date.now()).slice(0, limit);
        const dropIds = new Set(drop.map((d) => d.id));
        const before = buckets.length;
        for (let i = buckets.length - 1; i >= 0; i -= 1) {
          if (dropIds.has(buckets[i].id)) buckets.splice(i, 1);
        }
        return { rows: [], rowCount: before - buckets.length };
      }
      if (sql === SQL_CLEANUP_EXPIRED_BUCKETS) {
        return { rows: [], rowCount: 0 };
      }
      return { rows: [], rowCount: 0 };
    },
  };

  const backend = createPostgresTenantRateLimitBackend({
    adapter,
    enforceGatewayRoleVerification: false,
  });

  const removed = await backend.cleanupAllExpiredBuckets(1);
  assert.equal(removed, 1);
  assert.ok(executed[0].sql.includes('window_end <= NOW()'));
  assert.ok(buckets.some((b) => b.id === 'active-1'));

  const removed2 = await backend.cleanupAllExpiredBuckets(10);
  assert.equal(removed2, 1);
  assert.deepEqual(buckets.map((b) => b.id), ['active-1']);

  await backend.cleanupExpiredBuckets(generateUuidV7(), 'live', nowMs, 50);
  assert.ok(executed[2].sql.includes('window_end <= NOW()'));
});

// J. Post-timeout late transaction commit triggers best-effort lease release (no orphan leak)
test('J: transaction resolving after timeout triggers best-effort lease release to prevent orphaned leases', async () => {
  const releasedLeaseParams: unknown[][] = [];
  const adapter: PostgresQueryExecutor = {
    async query(sql, params = []) {
      if (sql === SQL_RELEASE_CONCURRENCY_LEASE) {
        releasedLeaseParams.push(params);
      }
      return { rows: [], rowCount: 1 };
    },
    async transaction(cb) {
      await new Promise((r) => setTimeout(r, 80));
      return cb({
        query: async <R extends Record<string, unknown>>(sql: string) => {
          if (sql === SQL_COUNT_ACTIVE_LEASES) {
            return { rows: [{ active_count: 0 } as unknown as R], rowCount: 1 };
          }
          if (sql === SQL_UPSERT_RATE_LIMIT_BUCKET) {
            return {
              rows: [
                {
                  request_count: 1,
                  window_start: new Date().toISOString(),
                  window_end: new Date(Date.now() + 60_000).toISOString(),
                } as unknown as R,
              ],
              rowCount: 1,
            };
          }
          if (sql === SQL_INSERT_CONCURRENCY_LEASE) return { rows: [], rowCount: 1 };
          return { rows: [], rowCount: 0 };
        },
      });
    },
  };

  const backend = createPostgresTenantRateLimitBackend({
    adapter,
    enforceGatewayRoleVerification: false,
    queryTimeoutMs: 30,
  });

  await assert.rejects(
    () =>
      backend.checkAndAcquire(
        `${generateUuidV7()}:live`,
        { rpm: 10, burst: 5, concurrency: 2, dailyQuota: 100 },
        Date.now(),
        { organizationId: generateUuidV7(), environment: 'live', credentialId: generateUuidV7() }
      ),
    (err: unknown) => {
      assert.ok(err instanceof ServiceUnavailableError);
      assert.equal(err.code, 'API_RATE_LIMIT_BACKEND_TIMEOUT');
      return true;
    }
  );

  // Wait for the late transaction to finish so the orphan-release callback fires
  await new Promise((r) => setTimeout(r, 120));
  assert.equal(releasedLeaseParams.length, 1);
});

// K. server.ts wires credentialRpmCap from VERIQ_API_CREDENTIAL_RPM_CAP / options
test('K: createVeriqApp wires VERIQ_API_CREDENTIAL_RPM_CAP into tenantRateLimiter', async () => {
  const { tenantRateLimiter } = await createVeriqApp({
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    sqlitePath: ':memory:',
    getEnv: () => ({
      ...TEST_ENV,
      VERIQ_API_CREDENTIAL_RPM_CAP: '2',
    }),
  });

  const principal = makePrincipal({ rateLimitRpm: 100, burstLimit: 50, dailyQuota: 500 });
  const r1 = await tenantRateLimiter.checkAndAcquireAsync(principal);
  const r2 = await tenantRateLimiter.checkAndAcquireAsync(principal);
  const r3 = await tenantRateLimiter.checkAndAcquireAsync(principal);
  assert.equal(r1.allowed, true);
  assert.equal(r2.allowed, true);
  assert.equal(r3.allowed, false);
  assert.equal(r3.reason, 'rpm_exceeded');
  assert.equal(r3.limit, 2);
  r1.release();
  r2.release();
});

// Double-check createTenantRateLimiter export remains untouched
test('K2: createTenantRateLimiter enforces credentialRpmCap independently of org limit', async () => {
  const limiter = createTenantRateLimiter({ credentialRpmCap: 1 });
  const p = makePrincipal({ rateLimitRpm: 100, burstLimit: 50, dailyQuota: 500 });
  const first = await limiter.checkAndAcquireAsync(p);
  const second = await limiter.checkAndAcquireAsync(p);
  assert.equal(first.allowed, true);
  assert.equal(second.allowed, false);
  assert.equal(second.limit, 1);
  first.release();
});

// ---------------------------------------------------------------------------
// Batch 4C.3.1 Targeted Runtime Lifecycle Remediation Tests (L – R)
// ---------------------------------------------------------------------------

// L. Outer TenantRateLimiter timeout fires BEFORE inner Postgres timeout while tx later commits
test('L: outer TenantRateLimiter timeout fires first while late PG commit still releases only its own lease (no orphan)', async () => {
  const orgId = generateUuidV7();
  const credId = generateUuidV7();
  const otherLeaseId = generateUuidV7();
  const activeLeases = new Map<string, { orgId: string; env: string }>([
    [otherLeaseId, { orgId, env: 'live' }],
  ]);

  let delayedBeforeCommit = false;
  const { adapter, txCommands } = createRealPostgresAdapterWithMockPool(async (sql, params = []) => {
    const trimmed = sql.trim();
    if (/^SET LOCAL\s+/i.test(trimmed)) return { rows: [], rowCount: 0 };
    if (trimmed.includes('pg_advisory_xact_lock')) return { rows: [], rowCount: 0 };
    if (trimmed === SQL_CLEANUP_EXPIRED_LEASES) return { rows: [], rowCount: 0 };
    if (trimmed === SQL_COUNT_ACTIVE_LEASES) {
      return { rows: [{ active_count: activeLeases.size }], rowCount: 1 };
    }
    if (trimmed === SQL_UPSERT_RATE_LIMIT_BUCKET) {
      return {
        rows: [
          {
            request_count: 1,
            window_start: new Date().toISOString(),
            window_end: new Date(Date.now() + 60_000).toISOString(),
          },
        ],
        rowCount: 1,
      };
    }
    if (trimmed === SQL_INSERT_CONCURRENCY_LEASE) {
      activeLeases.set(String(params[0]), {
        orgId: String(params[1]),
        env: String(params[2]),
      });
      if (!delayedBeforeCommit) {
        delayedBeforeCommit = true;
        await new Promise((r) => setTimeout(r, 80));
      }
      return { rows: [], rowCount: 1 };
    }
    if (trimmed === SQL_RELEASE_CONCURRENCY_LEASE) {
      activeLeases.delete(String(params[0]));
      return { rows: [], rowCount: 1 };
    }
    return { rows: [], rowCount: 0 };
  });

  const pgBackend = createPostgresTenantRateLimitBackend({
    adapter,
    enforceGatewayRoleVerification: false,
    queryTimeoutMs: 500, // Inner timeout stays slower than outer timeout
  });
  const limiter = createTenantRateLimiter({
    backend: pgBackend,
    backendTimeoutMs: 25, // Outer timeout fires first
  });

  const principal = makePrincipal({
    organizationId: orgId,
    credentialId: credId,
    environment: 'live',
  });

  await assert.rejects(
    () => limiter.checkAndAcquireAsync(principal),
    (err: unknown) => {
      assert.ok(err instanceof ServiceUnavailableError);
      assert.equal(err.code, 'API_RATE_LIMIT_BACKEND_TIMEOUT');
      return true;
    }
  );

  // Wait for the late PG transaction to commit and best-effort release to execute
  await new Promise((r) => setTimeout(r, 140));
  assert.deepEqual(txCommands, ['BEGIN', 'COMMIT']);
  assert.equal(activeLeases.size, 1);
  assert.equal(activeLeases.has(otherLeaseId), true);
});

// M. Pre-insert outer AbortSignal cancellation aborts inside Postgres transaction and rolls back with zero leases inserted
test('M: outer timeout before SQL_INSERT_CONCURRENCY_LEASE aborts inside transaction and rolls back with zero leases inserted', async () => {
  const orgId = generateUuidV7();
  const credId = generateUuidV7();
  let insertAttempted = false;

  const { adapter, txCommands } = createRealPostgresAdapterWithMockPool(async (sql, params = []) => {
    const trimmed = sql.trim();
    if (/^SET LOCAL\s+/i.test(trimmed)) return { rows: [], rowCount: 0 };
    if (trimmed.includes('pg_advisory_xact_lock')) return { rows: [], rowCount: 0 };
    if (trimmed === SQL_CLEANUP_EXPIRED_LEASES) return { rows: [], rowCount: 0 };
    if (trimmed === SQL_COUNT_ACTIVE_LEASES) return { rows: [{ active_count: 0 }], rowCount: 1 };
    if (trimmed === SQL_UPSERT_RATE_LIMIT_BUCKET) {
      // Delay once on burst bucket long enough for outer AbortSignal (25ms) to fire before lease insert
      if (params[3] === 'burst') {
        await new Promise((r) => setTimeout(r, 70));
      }
      return {
        rows: [
          {
            request_count: 1,
            window_start: new Date().toISOString(),
            window_end: new Date(Date.now() + 60_000).toISOString(),
          },
        ],
        rowCount: 1,
      };
    }
    if (trimmed === SQL_INSERT_CONCURRENCY_LEASE) {
      insertAttempted = true;
      return { rows: [], rowCount: 1 };
    }
    return { rows: [], rowCount: 0 };
  });

  const pgBackend = createPostgresTenantRateLimitBackend({
    adapter,
    enforceGatewayRoleVerification: false,
    queryTimeoutMs: 500,
  });
  const limiter = createTenantRateLimiter({
    backend: pgBackend,
    backendTimeoutMs: 25,
  });

  await assert.rejects(
    () =>
      limiter.checkAndAcquireAsync(
        makePrincipal({ organizationId: orgId, credentialId: credId, environment: 'live' })
      ),
    (err: unknown) => {
      assert.ok(err instanceof ServiceUnavailableError);
      assert.equal(err.code, 'API_RATE_LIMIT_BACKEND_TIMEOUT');
      return true;
    }
  );

  await new Promise((r) => setTimeout(r, 120));
  assert.equal(insertAttempted, false);
  assert.deepEqual(txCommands, ['BEGIN', 'ROLLBACK']);
});

// N. Graceful shutdown stops cleanup loop, drains cleanly, never closes injected adapters, and is idempotent
test('N: apiOrchestrator.registerGracefulShutdown stops distributed cleanup loop, never closes injected adapter, and is idempotent', async () => {
  let injectedEndCalls = 0;
  const injectedAdapter = {
    query: async () => ({ rows: [], rowCount: 0 }),
    transaction: async <T>(cb: (client: PostgresQueryExecutor) => Promise<T>) =>
      cb({ query: async () => ({ rows: [], rowCount: 0 }) }),
    close: async () => {
      injectedEndCalls += 1;
    },
  } as unknown as PostgresNodeAdapter;

  const { app, apiOrchestrator, tenantRateLimiter, close } = await createVeriqApp({
    skipFrontendMiddleware: true,
    autoStartJobWorker: true,
    sqlitePath: ':memory:',
    apiGatewayPostgresAdapter: injectedAdapter,
    enforceApiGatewayRoleVerification: false,
    getEnv: () => TEST_ENV,
  });

  const rlBackend = tenantRateLimiter.getBackend() as PostgresTenantRateLimitBackend;
  assert.equal(rlBackend instanceof PostgresTenantRateLimitBackend, true);
  assert.equal(rlBackend.isBucketCleanupLoopRunning(), true);

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));

  const shutdown = apiOrchestrator.registerGracefulShutdown(server, { timeoutMs: 250 });
  await Promise.all([shutdown(), shutdown(), close()]);

  assert.equal(rlBackend.isBucketCleanupLoopRunning(), false);
  assert.equal(injectedEndCalls, 0);
  await assert.rejects(
    () => tenantRateLimiter.checkAndAcquireAsync(makePrincipal()),
    (err: unknown) => err instanceof ServiceUnavailableError
  );
});

// O. Owned PostgresTenantRateLimitBackend stops loop BEFORE closing owned adapter and never double-closes
test('O: PostgresTenantRateLimitBackend.close() stops cleanup loop before closing owned adapter and executes end() once', async () => {
  const events: string[] = [];
  let cleanupStarted!: () => void;
  const cleanupStartedPromise = new Promise<void>((resolve) => {
    cleanupStarted = resolve;
  });

  const fakeOwnedAdapter = {
    async query(sql: string) {
      if (sql === SQL_CLEANUP_ALL_EXPIRED_BUCKETS) {
        events.push('cleanup:start');
        cleanupStarted();
        await new Promise((r) => setTimeout(r, 50));
        events.push('cleanup:end');
        return { rows: [], rowCount: 2 };
      }
      return { rows: [], rowCount: 0 };
    },
    async transaction() {
      return {};
    },
    async close() {
      events.push('pool:close');
    },
  } as unknown as PostgresNodeAdapter;

  const backend = createPostgresTenantRateLimitBackend({
    enforceGatewayRoleVerification: false,
    getEnv: () => ({
      ...TEST_ENV,
      VERIQ_API_GATEWAY_DATABASE_URL:
        'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq',
    }),
  });
  // Inject internal ownedAdapter state for offline verification without live PG TCP dial
  (backend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    fakeOwnedAdapter;
  (backend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq';

  backend.startBucketCleanupLoop(15_000, 50);
  assert.equal(backend.isBucketCleanupLoopRunning(), true);

  const inFlightCleanup = backend.cleanupAllExpiredBuckets(50);
  await cleanupStartedPromise;

  const closePromise = Promise.all([backend.close(), backend.close()]);
  assert.equal(backend.isBucketCleanupLoopRunning(), false);

  await Promise.all([inFlightCleanup, closePromise]);
  assert.deepEqual(events, ['cleanup:start', 'cleanup:end', 'pool:close']);
});

// P. SQLite legacy unprefixed idempotency compatibility (same-credential replay, conflict, reclaim, expired bypass)
test('P: SqliteApiIdempotencyStore safely handles legacy unprefixed org records for matching credential and bypasses expired rows', async () => {
  const db = new DatabaseSync(':memory:');
  const store = createApiIdempotencyStore({ sqliteDb: db });
  const orgId = generateUuidV7();
  const credA = generateUuidV7();
  const nowIso = new Date().toISOString();
  const futureIso = new Date(Date.now() + 60_000).toISOString();
  const pastIso = new Date(Date.now() - 60_000).toISOString();
  const hash1 = 'a'.repeat(64);
  const hash2 = 'b'.repeat(64);

  // 1. Legacy completed record
  const legacyCompletedId = generateUuidV7();
  db.prepare(
    `INSERT INTO api_idempotency_keys (
      id, owner_session_id, owner_organization_id, credential_id,
      http_method, endpoint, idempotency_key, request_hash,
      status, response_status_code, response_body_json, response_headers_json,
      failure_code, retryable, response_too_large,
      expires_at, created_at, updated_at, completed_at
    ) VALUES (?, NULL, ?, ?, 'POST', '/api/v1/evidence/verify', 'legacy-completed', ?, 'completed', 200, ?, NULL, NULL, 0, 0, ?, ?, ?, ?)`
  ).run(
    legacyCompletedId,
    orgId,
    credA,
    hash1,
    JSON.stringify({ format: 'evidence_report', data: { id: 'rep-legacy-1' } }),
    futureIso,
    nowIso,
    nowIso,
    nowIso
  );

  const replayRes = await store.beginOrReplay({
    ownerOrganizationId: orgId,
    credentialId: credA,
    environment: 'live',
    httpMethod: 'POST',
    endpoint: '/api/v1/evidence/verify',
    idempotencyKey: 'legacy-completed',
    requestHash: hash1,
  });
  assert.equal(replayRes.outcome, 'replay');
  if (replayRes.outcome === 'replay') {
    assert.equal(replayRes.record.id, legacyCompletedId);
    assert.equal(replayRes.record.endpoint, '/api/v1/evidence/verify');
    assert.deepEqual(replayRes.record.responseBodyJson?.data, { id: 'rep-legacy-1' });
  }

  // Same key + same credential + different payload hash => conflict
  const conflictRes = await store.beginOrReplay({
    ownerOrganizationId: orgId,
    credentialId: credA,
    environment: 'live',
    httpMethod: 'POST',
    endpoint: '/api/v1/evidence/verify',
    idempotencyKey: 'legacy-completed',
    requestHash: hash2,
  });
  assert.equal(conflictRes.outcome, 'conflict');

  // 2. Legacy retryable failed record => cleanly reclaimed and completable
  const legacyFailedId = generateUuidV7();
  db.prepare(
    `INSERT INTO api_idempotency_keys (
      id, owner_session_id, owner_organization_id, credential_id,
      http_method, endpoint, idempotency_key, request_hash,
      status, response_status_code, response_body_json, response_headers_json,
      failure_code, retryable, response_too_large,
      expires_at, created_at, updated_at, completed_at
    ) VALUES (?, NULL, ?, ?, 'POST', '/api/v1/evidence/verify', 'legacy-retryable', ?, 'failed', 503, NULL, NULL, 'UPSTREAM_TIMEOUT', 1, 0, ?, ?, ?, NULL)`
  ).run(legacyFailedId, orgId, credA, hash1, futureIso, nowIso, nowIso);

  const reclaimed = await store.beginOrReplay({
    ownerOrganizationId: orgId,
    credentialId: credA,
    environment: 'live',
    httpMethod: 'POST',
    endpoint: '/api/v1/evidence/verify',
    idempotencyKey: 'legacy-retryable',
    requestHash: hash1,
  });
  assert.equal(reclaimed.outcome, 'acquired');
  if (reclaimed.outcome === 'acquired') {
    const completed = await store.complete({
      recordId: reclaimed.record.id,
      ownerOrganizationId: orgId,
      requestHash: hash1,
      statusCode: 200,
      body: { format: 'evidence_report', data: { ok: true } },
    });
    assert.equal(completed.stored, true);
  }

  // 3. Expired legacy record => ignored, fresh env:live slot acquired cleanly
  const legacyExpiredId = generateUuidV7();
  db.prepare(
    `INSERT INTO api_idempotency_keys (
      id, owner_session_id, owner_organization_id, credential_id,
      http_method, endpoint, idempotency_key, request_hash,
      status, response_status_code, response_body_json, response_headers_json,
      failure_code, retryable, response_too_large,
      expires_at, created_at, updated_at, completed_at
    ) VALUES (?, NULL, ?, ?, 'POST', '/api/v1/evidence/verify', 'legacy-expired', ?, 'completed', 200, NULL, NULL, NULL, 0, 0, ?, ?, ?, ?)`
  ).run(legacyExpiredId, orgId, credA, hash1, pastIso, pastIso, pastIso, pastIso);

  const freshAcquired = await store.beginOrReplay({
    ownerOrganizationId: orgId,
    credentialId: credA,
    environment: 'live',
    httpMethod: 'POST',
    endpoint: '/api/v1/evidence/verify',
    idempotencyKey: 'legacy-expired',
    requestHash: hash2,
  });
  assert.equal(freshAcquired.outcome, 'acquired');
  if (freshAcquired.outcome === 'acquired') {
    assert.notEqual(freshAcquired.record.id, legacyExpiredId);
  }
});

// Q. SQLite fails closed on ambiguous / cross-credential legacy unprefixed rows while keeping browser sessions intact
test('Q: legacy cross-credential or null-credential unprefixed rows fail closed (409) without leaking live/test, and browser sessions remain untouched', async () => {
  const db = new DatabaseSync(':memory:');
  const store = createApiIdempotencyStore({ sqliteDb: db });
  const orgId = generateUuidV7();
  const credLive = generateUuidV7();
  const credTest = generateUuidV7();
  const sessionId = generateUuidV7();
  const nowIso = new Date().toISOString();
  const futureIso = new Date(Date.now() + 60_000).toISOString();
  const hash1 = 'c'.repeat(64);

  db.prepare(
    `INSERT INTO api_idempotency_keys (
      id, owner_session_id, owner_organization_id, credential_id,
      http_method, endpoint, idempotency_key, request_hash,
      status, response_status_code, response_body_json, response_headers_json,
      failure_code, retryable, response_too_large,
      expires_at, created_at, updated_at, completed_at
    ) VALUES (?, NULL, ?, ?, 'POST', '/api/v1/evidence/verify', 'legacy-cross-env', ?, 'completed', 200, ?, NULL, NULL, 0, 0, ?, ?, ?, ?)`
  ).run(
    generateUuidV7(),
    orgId,
    credLive,
    hash1,
    JSON.stringify({ format: 'evidence_report', data: { secret: 'live-only' } }),
    futureIso,
    nowIso,
    nowIso,
    nowIso
  );

  // Different credential (e.g. test env or rotated cred) MUST fail closed instead of cross-env replay
  await assert.rejects(
    () =>
      store.beginOrReplay({
        ownerOrganizationId: orgId,
        credentialId: credTest,
        environment: 'test',
        httpMethod: 'POST',
        endpoint: '/api/v1/evidence/verify',
        idempotencyKey: 'legacy-cross-env',
        requestHash: hash1,
      }),
    (err: unknown) => {
      assert.ok(err instanceof ConflictError);
      assert.equal(err.statusCode, 409);
      assert.equal(err.code, 'IDEMPOTENCY_LEGACY_SCOPE_AMBIGUOUS');
      return true;
    }
  );

  // Null credential_id on unexpired legacy row ALSO fails closed
  db.prepare(
    `INSERT INTO api_idempotency_keys (
      id, owner_session_id, owner_organization_id, credential_id,
      http_method, endpoint, idempotency_key, request_hash,
      status, response_status_code, response_body_json, response_headers_json,
      failure_code, retryable, response_too_large,
      expires_at, created_at, updated_at, completed_at
    ) VALUES (?, NULL, ?, NULL, 'POST', '/api/v1/evidence/verify', 'legacy-null-cred', ?, 'completed', 200, NULL, NULL, NULL, 0, 0, ?, ?, ?, ?)`
  ).run(generateUuidV7(), orgId, hash1, futureIso, nowIso, nowIso, nowIso);

  await assert.rejects(
    () =>
      store.beginOrReplay({
        ownerOrganizationId: orgId,
        credentialId: credLive,
        environment: 'live',
        httpMethod: 'POST',
        endpoint: '/api/v1/evidence/verify',
        idempotencyKey: 'legacy-null-cred',
        requestHash: hash1,
      }),
    (err: unknown) => {
      assert.ok(err instanceof ConflictError);
      assert.equal(err.statusCode, 409);
      assert.equal(err.code, 'IDEMPOTENCY_LEGACY_SCOPE_AMBIGUOUS');
      return true;
    }
  );

  // Browser-session-owned idempotency remains 100% unaffected
  const sessionAcquire = await store.beginOrReplay({
    ownerSessionId: sessionId,
    httpMethod: 'POST',
    endpoint: '/api/v1/evidence/verify',
    idempotencyKey: 'browser-key',
    requestHash: hash1,
  });
  assert.equal(sessionAcquire.outcome, 'acquired');
  if (sessionAcquire.outcome === 'acquired') {
    await store.complete({
      recordId: sessionAcquire.record.id,
      ownerSessionId: sessionId,
      requestHash: hash1,
      statusCode: 200,
      body: { format: 'evidence_report', data: { source: 'browser' } },
    });
  }
  const sessionReplay = await store.beginOrReplay({
    ownerSessionId: sessionId,
    httpMethod: 'POST',
    endpoint: '/api/v1/evidence/verify',
    idempotencyKey: 'browser-key',
    requestHash: hash1,
  });
  assert.equal(sessionReplay.outcome, 'replay');
});

// R. PostgresApiIdempotencyStore legacy unprefixed compatibility & fail-closed provenance checks
test('R: PostgresApiIdempotencyStore replays matching-credential legacy row, fails closed on mismatch, and bypasses expired legacy row', async () => {
  const orgId = generateUuidV7();
  const credLive = generateUuidV7();
  const credTest = generateUuidV7();
  const hash1 = 'd'.repeat(64);
  const nowIso = new Date().toISOString();
  const futureIso = new Date(Date.now() + 60_000).toISOString();
  const pastIso = new Date(Date.now() - 60_000).toISOString();

  let mockRows: Record<string, unknown>[] = [];
  let insertCalled = false;

  const store = new PostgresApiIdempotencyStore({
    adapter: {
      async query(sql: string, params: unknown[] = []) {
        if (sql.includes('endpoint IN ($3, $4)')) {
          return { rows: mockRows, rowCount: mockRows.length };
        }
        if (sql.includes('INSERT INTO public.api_idempotency_keys')) {
          insertCalled = true;
          return {
            rows: [
              {
                id: params[0],
                owner_session_id: null,
                owner_organization_id: params[1],
                credential_id: params[2],
                http_method: params[3],
                endpoint: params[4],
                idempotency_key: params[5],
                request_hash: params[6],
                status: 'in_progress',
                response_status_code: null,
                response_body_json: null,
                response_headers_json: null,
                failure_code: null,
                retryable: false,
                response_too_large: false,
                expires_at: params[7],
                created_at: params[8],
                updated_at: params[8],
                completed_at: null,
              },
            ],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 0 };
      },
    } as never,
    getEnv: () => TEST_ENV,
  });

  // 1. Unexpired legacy completed record owned by credLive -> replays cleanly without INSERT
  const legacyRowId = generateUuidV7();
  mockRows = [
    {
      id: legacyRowId,
      owner_session_id: null,
      owner_organization_id: orgId,
      credential_id: credLive,
      http_method: 'POST',
      endpoint: '/api/v1/evidence/verify',
      idempotency_key: 'pg-legacy-1',
      request_hash: hash1,
      status: 'completed',
      response_status_code: 200,
      response_body_json: { format: 'evidence_report', data: { ok: 'pg-legacy' } },
      response_headers_json: null,
      failure_code: null,
      retryable: false,
      response_too_large: false,
      expires_at: futureIso,
      created_at: nowIso,
      updated_at: nowIso,
      completed_at: nowIso,
    },
  ];
  const pgReplay = await store.beginOrReplay({
    ownerOrganizationId: orgId,
    credentialId: credLive,
    environment: 'live',
    httpMethod: 'POST',
    endpoint: '/api/v1/evidence/verify',
    idempotencyKey: 'pg-legacy-1',
    requestHash: hash1,
  });
  assert.equal(pgReplay.outcome, 'replay');
  assert.equal(insertCalled, false);

  // 2. Different credential probing the same unexpired legacy row -> fails closed (409) without INSERT
  await assert.rejects(
    () =>
      store.beginOrReplay({
        ownerOrganizationId: orgId,
        credentialId: credTest,
        environment: 'test',
        httpMethod: 'POST',
        endpoint: '/api/v1/evidence/verify',
        idempotencyKey: 'pg-legacy-1',
        requestHash: hash1,
      }),
    (err: unknown) => {
      assert.ok(err instanceof ConflictError);
      assert.equal(err.statusCode, 409);
      assert.equal(err.code, 'IDEMPOTENCY_LEGACY_SCOPE_AMBIGUOUS');
      return true;
    }
  );
  assert.equal(insertCalled, false);

  // 3. Expired legacy row -> acquires fresh env:live:/api/v1/evidence/verify record cleanly
  mockRows = [
    {
      ...mockRows[0],
      expires_at: pastIso,
    },
  ];
  const pgFresh = await store.beginOrReplay({
    ownerOrganizationId: orgId,
    credentialId: credLive,
    environment: 'live',
    httpMethod: 'POST',
    endpoint: '/api/v1/evidence/verify',
    idempotencyKey: 'pg-legacy-1',
    requestHash: hash1,
  });
  assert.equal(pgFresh.outcome, 'acquired');
  assert.equal(insertCalled, true);
});

async function httpJsonRequest(options: {
  port: number;
  method: 'GET' | 'POST';
  path: string;
  body?: unknown;
  agent?: http.Agent;
}): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const payload = options.body !== undefined ? JSON.stringify(options.body) : undefined;
    const req = http.request(
      {
        host: '127.0.0.1',
        port: options.port,
        method: options.method,
        path: options.path,
        agent: options.agent,
        headers: payload
          ? {
              'content-type': 'application/json',
              'content-length': Buffer.byteLength(payload),
            }
          : undefined,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    if (payload) {
      req.write(payload);
    }
    req.end();
  });
}

const SHUTDOWN_TEST_ENV: NodeJS.ProcessEnv = {
  ...TEST_ENV,
  VERIQ_STORAGE_BACKEND: 'sqlite',
  VERIQ_SQLITE_PATH: ':memory:',
  GEMINI_API_KEY: 'test-gemini-key',
  STRICT_ENV_VALIDATION: 'false',
};

function makeFakeSearchResult(query: string) {
  return {
    data: {
      id: generateUuidV7(),
      query,
      responseLanguage: 'en' as const,
      summary: 'ok',
      sources: [],
      searchQueries: [query],
      createdAt: new Date().toISOString(),
    },
    modelUsed: 'gemini-2.5-flash',
    cacheHit: false,
    ageSeconds: 0,
    ttlRemainingSeconds: 300,
    usedFallback: false,
  };
}

function sendHttpOverSocket(options: {
  socket: net.Socket;
  method: 'GET' | 'POST';
  path: string;
  body?: unknown;
}): Promise<{ statusCode: number; headers: Record<string, string>; body: string }> {
  return new Promise((resolve, reject) => {
    const payload = options.body !== undefined ? JSON.stringify(options.body) : '';
    const headers = [
      `${options.method} ${options.path} HTTP/1.1`,
      'Host: 127.0.0.1',
      'Connection: keep-alive',
      ...(payload
        ? ['Content-Type: application/json', `Content-Length: ${Buffer.byteLength(payload)}`]
        : []),
      '',
      payload,
    ].join('\r\n');

    let buffer = Buffer.alloc(0);
    const cleanup = () => {
      options.socket.off('data', onData);
      options.socket.off('error', onError);
    };
    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };
    const tryParse = (): boolean => {
      const headerEnd = buffer.indexOf('\r\n\r\n');
      if (headerEnd === -1) return false;
      const rawHeaders = buffer.subarray(0, headerEnd).toString('utf8');
      const lines = rawHeaders.split('\r\n');
      const statusMatch = lines[0]?.match(/^HTTP\/\d\.\d\s+(\d+)/);
      const statusCode = statusMatch ? Number(statusMatch[1]) : 0;
      const parsedHeaders: Record<string, string> = {};
      for (const line of lines.slice(1)) {
        const sep = line.indexOf(':');
        if (sep > 0) {
          parsedHeaders[line.slice(0, sep).trim().toLowerCase()] = line.slice(sep + 1).trim();
        }
      }

      const rest = buffer.subarray(headerEnd + 4);
      const contentLen = parsedHeaders['content-length']
        ? Number(parsedHeaders['content-length'])
        : undefined;
      if (contentLen !== undefined && Number.isFinite(contentLen)) {
        if (rest.length < contentLen) return false;
        const body = rest.subarray(0, contentLen).toString('utf8');
        cleanup();
        resolve({ statusCode, headers: parsedHeaders, body });
        return true;
      }

      if (parsedHeaders['transfer-encoding']?.toLowerCase().includes('chunked')) {
        const decoded: Buffer[] = [];
        let cursor = 0;
        while (cursor < rest.length) {
          const lineEnd = rest.indexOf('\r\n', cursor);
          if (lineEnd === -1) return false;
          const sizeHex = rest.subarray(cursor, lineEnd).toString('utf8').split(';')[0]?.trim();
          const chunkSize = Number.parseInt(sizeHex || '', 16);
          if (!Number.isFinite(chunkSize)) return false;
          cursor = lineEnd + 2;
          if (chunkSize === 0) {
            if (rest.length < cursor + 2) return false;
            cleanup();
            resolve({ statusCode, headers: parsedHeaders, body: Buffer.concat(decoded).toString('utf8') });
            return true;
          }
          if (rest.length < cursor + chunkSize + 2) return false;
          decoded.push(rest.subarray(cursor, cursor + chunkSize));
          cursor += chunkSize + 2;
        }
        return false;
      }

      return false;
    };
    const onData = (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      tryParse();
    };
    options.socket.on('data', onData);
    options.socket.on('error', onError);
    options.socket.write(headers);
  });
}

function beginHalfSentHttpOverSocket(options: {
  socket: net.Socket;
  method: 'GET' | 'POST';
  path: string;
  body?: unknown;
}): () => Promise<{ statusCode: number; headers: Record<string, string>; body: string }> {
  const payload = options.body !== undefined ? JSON.stringify(options.body) : '';
  const headPart = `${options.method} ${options.path} HTTP/1.1\r\n`;
  const restPart = [
    'Host: 127.0.0.1',
    'Connection: close',
    ...(payload
      ? ['Content-Type: application/json', `Content-Length: ${Buffer.byteLength(payload)}`]
      : []),
    '',
    payload,
  ].join('\r\n');

  // Sending the request line marks the socket as actively in-flight at TCP/HTTP parser level
  options.socket.write(headPart);

  return () =>
    new Promise((resolve, reject) => {
      let buffer = Buffer.alloc(0);
      const cleanup = () => {
        options.socket.off('data', onData);
        options.socket.off('error', onError);
      };
      const onError = (err: Error) => {
        cleanup();
        reject(err);
      };
      const tryParse = (): boolean => {
        const headerEnd = buffer.indexOf('\r\n\r\n');
        if (headerEnd === -1) return false;
        const rawHeaders = buffer.subarray(0, headerEnd).toString('utf8');
        const lines = rawHeaders.split('\r\n');
        const statusMatch = lines[0]?.match(/^HTTP\/\d\.\d\s+(\d+)/);
        const statusCode = statusMatch ? Number(statusMatch[1]) : 0;
        const parsedHeaders: Record<string, string> = {};
        for (const line of lines.slice(1)) {
          const sep = line.indexOf(':');
          if (sep > 0) {
            parsedHeaders[line.slice(0, sep).trim().toLowerCase()] = line.slice(sep + 1).trim();
          }
        }
        const rest = buffer.subarray(headerEnd + 4);
        const contentLen = parsedHeaders['content-length']
          ? Number(parsedHeaders['content-length'])
          : undefined;
        if (contentLen !== undefined && Number.isFinite(contentLen)) {
          if (rest.length < contentLen) return false;
          cleanup();
          resolve({ statusCode, headers: parsedHeaders, body: rest.subarray(0, contentLen).toString('utf8') });
          return true;
        }
        return false;
      };
      const onData = (chunk: Buffer) => {
        buffer = Buffer.concat([buffer, chunk]);
        tryParse();
      };
      options.socket.on('data', onData);
      options.socket.on('error', onError);
      options.socket.write(restPart);
    });
}

// S (Task 2 Scenario A): New HTTP requests during shutdown get 503 + Connection: close,
// never touch DB-backed routes/services, and do not increment in-flight count.
test('S: new HTTP requests arriving during shutdown receive 503 and Connection: close without reaching DB routes or incrementing in-flight count', async () => {
  let slowStarted!: () => void;
  const slowStartedPromise = new Promise<void>((r) => {
    slowStarted = r;
  });
  let releaseSlow!: () => void;
  const releaseSlowPromise = new Promise<void>((r) => {
    releaseSlow = r;
  });

  let searchCallCount = 0;
  let dbQueryCount = 0;

  const spyAdapter = {
    query: async () => {
      dbQueryCount += 1;
      return { rows: [], rowCount: 0 };
    },
    transaction: async <T>(cb: (client: PostgresQueryExecutor) => Promise<T>) => {
      dbQueryCount += 1;
      return cb({ query: async () => ({ rows: [], rowCount: 0 }) });
    },
    close: async () => {},
  } as unknown as PostgresNodeAdapter;

  const veriq = await createVeriqApp({
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    sqlitePath: ':memory:',
    apiGatewayPostgresAdapter: spyAdapter,
    enforceApiGatewayRoleVerification: false,
    getEnv: () => SHUTDOWN_TEST_ENV,
    runSearch: (async (query: string) => {
      searchCallCount += 1;
      if (query === 'slow-inflight-query') {
        slowStarted();
        await releaseSlowPromise;
      }
      return makeFakeSearchResult(query);
    }) as never,
  });

  const server = http.createServer(veriq.app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;

  const keepAliveSocket = net.connect(port, '127.0.0.1');
  await new Promise<void>((resolve, reject) => {
    keepAliveSocket.once('connect', resolve);
    keepAliveSocket.once('error', reject);
  });

  let slowResPromise: Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> | null = null;
  try {
    const warmupRes = await sendHttpOverSocket({
      socket: keepAliveSocket,
      method: 'GET',
      path: '/api/health',
    });
    assert.equal(warmupRes.statusCode, 200);
    const dbQueriesAfterWarmup = dbQueryCount;
    const searchCallsBeforeInFlight = searchCallCount;

    slowResPromise = httpJsonRequest({
      port,
      method: 'POST',
      path: '/api/search',
      body: { query: 'slow-inflight-query', language: 'en' },
    });
    slowResPromise.catch(() => {});
    await slowStartedPromise;
    assert.ok(veriq.apiOrchestrator.getInFlightCount() >= 1);

    // Begin sending a second request line just before shutdown begins (not yet dispatched to Express)
    const finishRejectedRequest = beginHalfSentHttpOverSocket({
      socket: keepAliveSocket,
      method: 'POST',
      path: '/api/search',
      body: { query: 'post-shutdown-rejected-query', language: 'en' },
    });
    await new Promise((r) => setTimeout(r, 10));

    const shutdown = veriq.apiOrchestrator.registerGracefulShutdown(server, { timeoutMs: 2_000 });
    const shutdownPromise = shutdown();
    assert.equal(server.listening, false);

    // New TCP connections are immediately refused by server.close()
    await assert.rejects(() =>
      httpJsonRequest({
        port,
        method: 'GET',
        path: '/api/health',
      })
    );

    // Completed HTTP request hits createShutdownGateMiddleware() and receives 503 + Connection: close
    const inFlightBeforeReject = veriq.apiOrchestrator.getInFlightCount();
    const rejectedRes = await finishRejectedRequest();

    assert.equal(rejectedRes.statusCode, 503);
    assert.equal(rejectedRes.headers['connection'], 'close');
    const parsedRejected = JSON.parse(rejectedRes.body);
    assert.equal(parsedRejected.code, 'SERVER_SHUTTING_DOWN');
    // Only the initial slow search ran; rejected post-shutdown request never touched search or DB queries
    assert.equal(searchCallCount, searchCallsBeforeInFlight + 1);
    assert.equal(dbQueryCount, dbQueriesAfterWarmup);
    assert.equal(veriq.apiOrchestrator.getInFlightCount(), inFlightBeforeReject);

    releaseSlow();
    const slowRes = await slowResPromise;
    assert.equal(slowRes.statusCode, 200);
    await shutdownPromise;
    assert.equal(veriq.apiOrchestrator.getInFlightCount(), 0);
  } finally {
    releaseSlow();
    await slowResPromise?.catch(() => {});
    keepAliveSocket.destroy();
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    veriq.historyStore.close();
    await veriq.store.close();
  }
});

// T (Task 2 Scenario B): server.close() is initiated BEFORE request draining starts
test('T: registerGracefulShutdown initiates server.close() before draining begins and awaits completion after pool close', async () => {
  const events: string[] = [];
  let slowStarted!: () => void;
  const slowStartedPromise = new Promise<void>((r) => {
    slowStarted = r;
  });
  let releaseSlow!: () => void;
  const releaseSlowPromise = new Promise<void>((r) => {
    releaseSlow = r;
  });

  const veriq = await createVeriqApp({
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    sqlitePath: ':memory:',
    getEnv: () => SHUTDOWN_TEST_ENV,
    runSearch: (async (query: string) => {
      slowStarted();
      await releaseSlowPromise;
      events.push('inflight:handler-resolved');
      return makeFakeSearchResult(query);
    }) as never,
  });

  const rawServer = http.createServer(veriq.app);
  await new Promise<void>((resolve) => rawServer.listen(0, '127.0.0.1', resolve));
  const port = (rawServer.address() as { port: number }).port;

  try {
    const instrumentedServer = {
      close(cb?: (err?: Error) => void) {
        events.push('server.close:initiated');
        rawServer.close((err) => {
          events.push('server.close:completed');
          cb?.(err);
        });
      },
      closeIdleConnections() {
        events.push('server.closeIdleConnections');
        rawServer.closeIdleConnections?.();
      },
    };

    const inflightPromise = httpJsonRequest({
      port,
      method: 'POST',
      path: '/api/search',
      body: { query: 'drain-order-check', language: 'en' },
    });
    await slowStartedPromise;

    const shutdown = veriq.apiOrchestrator.registerGracefulShutdown(instrumentedServer, {
      timeoutMs: 2_000,
      onShutdown: async () => {
        events.push('pool:close');
      },
    });

    const shutdownPromise = shutdown();
    // Synchronous initiation happens immediately before request drain finishes
    assert.equal(events[0], 'server.close:initiated');
    assert.equal(rawServer.listening, false);
    assert.equal(events.includes('pool:close'), false);

    await new Promise((r) => setTimeout(r, 40));
    assert.equal(events.includes('pool:close'), false);

    releaseSlow();
    const res = await inflightPromise;
    assert.equal(res.statusCode, 200);
    await shutdownPromise;

    const initIdx = events.indexOf('server.close:initiated');
    const doneIdx = events.indexOf('inflight:handler-resolved');
    const poolIdx = events.indexOf('pool:close');
    const closedIdx = events.indexOf('server.close:completed');
    assert.ok(initIdx >= 0 && doneIdx > initIdx);
    assert.ok(poolIdx > doneIdx);
    assert.ok(closedIdx > poolIdx);
  } finally {
    releaseSlow();
    rawServer.closeAllConnections?.();
    await new Promise<void>((resolve) => rawServer.close(() => resolve()));
    veriq.historyStore.close();
    await veriq.store.close();
  }
});

// U (Task 2 Scenario C) & V (Task 2 Scenario D): Bucket cleanup stops BEFORE draining starts,
// active requests finish BEFORE owned PostgreSQL pools close.
test('U & V: bucket cleanup scheduling stops before draining starts, and accepted in-flight requests finish before owned pools close', async () => {
  const events: string[] = [];
  let slowStarted!: () => void;
  const slowStartedPromise = new Promise<void>((r) => {
    slowStarted = r;
  });
  let releaseSlow!: () => void;
  const releaseSlowPromise = new Promise<void>((r) => {
    releaseSlow = r;
  });

  const veriq = await createVeriqApp({
    skipFrontendMiddleware: true,
    autoStartJobWorker: true,
    sqlitePath: ':memory:',
    enforceApiGatewayRoleVerification: false,
    getEnv: () => ({
      ...SHUTDOWN_TEST_ENV,
      VERIQ_API_GATEWAY_DATABASE_URL:
        'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq',
    }),
    runSearch: (async (query: string) => {
      slowStarted();
      await releaseSlowPromise;
      events.push('inflight:request-completed');
      return makeFakeSearchResult(query);
    }) as never,
  });

  const rlBackend = veriq.tenantRateLimiter.getBackend() as PostgresTenantRateLimitBackend;
  assert.equal(rlBackend instanceof PostgresTenantRateLimitBackend, true);
  assert.equal(rlBackend.isBucketCleanupLoopRunning(), true);

  let ownedCloseCalls = 0;
  const fakeOwnedAdapter = {
    query: async () => ({ rows: [], rowCount: 0 }),
    transaction: async <T>(cb: (client: PostgresQueryExecutor) => Promise<T>) =>
      cb({ query: async () => ({ rows: [], rowCount: 0 }) }),
    close: async () => {
      ownedCloseCalls += 1;
      events.push('owned-adapter:close');
    },
  } as unknown as PostgresNodeAdapter;

  (rlBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    fakeOwnedAdapter;
  (rlBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq';

  const origStopLoop = rlBackend.stopBucketCleanupLoop.bind(rlBackend);
  rlBackend.stopBucketCleanupLoop = () => {
    if (rlBackend.isBucketCleanupLoopRunning()) {
      events.push('cleanup-loop:stopped');
    }
    origStopLoop();
  };

  const server = http.createServer(veriq.app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;

  try {
    const inflightPromise = httpJsonRequest({
      port,
      method: 'POST',
      path: '/api/search',
      body: { query: 'owned-pool-drain-check', language: 'en' },
    });
    await slowStartedPromise;

    const shutdown = veriq.apiOrchestrator.registerGracefulShutdown(server, { timeoutMs: 2_000 });
    const shutdownPromise = shutdown();

    // Immediately as shutdown enters pre-drain phase, cleanup loop must already be stopped
    // while the in-flight request is still open and owned DB pool MUST still be open.
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(rlBackend.isBucketCleanupLoopRunning(), false);
    assert.equal(ownedCloseCalls, 0);
    assert.ok(events.includes('cleanup-loop:stopped'));

    releaseSlow();
    const res = await inflightPromise;
    assert.equal(res.statusCode, 200);
    await shutdownPromise;

    assert.equal(ownedCloseCalls, 1);
    assert.deepEqual(events, [
      'cleanup-loop:stopped',
      'inflight:request-completed',
      'owned-adapter:close',
    ]);
  } finally {
    releaseSlow();
    rlBackend.stopBucketCleanupLoop();
    await veriq.jobService.stopWorker();
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    veriq.historyStore.close();
    await veriq.store.close();
  }
});

// W (Task 2 Scenario E): Concurrent shutdown calls do not duplicate cleanup or pool closure
test('W: concurrent shutdown calls run worker stop, cleanup, and owned pool closure exactly once and preserve injected adapter ownership', async () => {
  let ownedCloseCount = 0;
  let injectedCloseCount = 0;
  let workerStopCount = 0;
  let onShutdownHookCount = 0;

  const fakeOwnedAdapter = {
    query: async () => ({ rows: [], rowCount: 0 }),
    transaction: async <T>(cb: (client: PostgresQueryExecutor) => Promise<T>) =>
      cb({ query: async () => ({ rows: [], rowCount: 0 }) }),
    close: async () => {
      ownedCloseCount += 1;
      await new Promise((r) => setTimeout(r, 20));
    },
  } as unknown as PostgresNodeAdapter;

  const fakeInjectedAdapter = {
    query: async () => ({ rows: [], rowCount: 0 }),
    transaction: async <T>(cb: (client: PostgresQueryExecutor) => Promise<T>) =>
      cb({ query: async () => ({ rows: [], rowCount: 0 }) }),
    close: async () => {
      injectedCloseCount += 1;
    },
  } as unknown as PostgresNodeAdapter;

  const veriq = await createVeriqApp({
    skipFrontendMiddleware: true,
    autoStartJobWorker: true,
    sqlitePath: ':memory:',
    enforceApiGatewayRoleVerification: false,
    getEnv: () => ({
      ...SHUTDOWN_TEST_ENV,
      VERIQ_API_GATEWAY_DATABASE_URL:
        'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq',
    }),
  });

  const rlBackend = veriq.tenantRateLimiter.getBackend() as PostgresTenantRateLimitBackend;
  (rlBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    fakeOwnedAdapter;
  (rlBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq';

  const origStopWorker = veriq.jobService.stopWorker.bind(veriq.jobService);
  veriq.jobService.stopWorker = async () => {
    workerStopCount += 1;
    return origStopWorker();
  };

  // Separate injected-adapter backend to ensure injected ownership is never violated
  const injectedBackend = createPostgresTenantRateLimitBackend({
    adapter: fakeInjectedAdapter,
    enforceGatewayRoleVerification: false,
    getEnv: () => SHUTDOWN_TEST_ENV,
  });

  const server = http.createServer(veriq.app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));

  try {
    const shutdown = veriq.apiOrchestrator.registerGracefulShutdown(server, {
      timeoutMs: 500,
      onShutdown: async () => {
        onShutdownHookCount += 1;
        await veriq.close();
        await injectedBackend.close();
      },
    });

    await Promise.all([shutdown(), shutdown(), shutdown(), shutdown()]);

    assert.equal(workerStopCount, 1);
    assert.equal(onShutdownHookCount, 1);
    assert.equal(ownedCloseCount, 1);
    assert.equal(injectedCloseCount, 0);
  } finally {
    rlBackend.stopBucketCleanupLoop();
    await veriq.jobService.stopWorker();
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    veriq.historyStore.close();
    await veriq.store.close();
  }
});

// X (Batch 4C.3.5 updated): Shutdown drain timeout keeps required owned pools open while
// active accepted requests are still executing, rejects new requests with 503 + Connection: close,
// and closes owned pools only after waitForDrainCompletion() observes active work hitting zero.
test('X: shutdown drain timeout retains required owned pools until accepted requests finish while blocking new requests with 503', async () => {
  let slowStarted!: () => void;
  const slowStartedPromise = new Promise<void>((r) => {
    slowStarted = r;
  });
  let releaseSlow!: () => void;
  const releaseSlowPromise = new Promise<void>((r) => {
    releaseSlow = r;
  });

  let postCloseQueryCount = 0;
  let searchInvocations = 0;
  let ownedClosed = false;

  const veriq = await createVeriqApp({
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    sqlitePath: ':memory:',
    enforceApiGatewayRoleVerification: false,
    getEnv: () => ({
      ...SHUTDOWN_TEST_ENV,
      VERIQ_API_GATEWAY_DATABASE_URL:
        'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq',
    }),
    runSearch: (async (query: string) => {
      searchInvocations += 1;
      if (query === 'stalled-timeout-query') {
        slowStarted();
        await releaseSlowPromise;
      }
      return makeFakeSearchResult(query);
    }) as never,
  });

  const rlBackend = veriq.tenantRateLimiter.getBackend() as PostgresTenantRateLimitBackend;
  const fakeOwnedAdapter = {
    query: async () => {
      if (ownedClosed) postCloseQueryCount += 1;
      return { rows: [], rowCount: 0 };
    },
    transaction: async <T>(cb: (client: PostgresQueryExecutor) => Promise<T>) => {
      if (ownedClosed) postCloseQueryCount += 1;
      return cb({ query: async () => ({ rows: [], rowCount: 0 }) });
    },
    close: async () => {
      ownedClosed = true;
    },
  } as unknown as PostgresNodeAdapter;
  (rlBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    fakeOwnedAdapter;
  (rlBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq';

  const server = http.createServer(veriq.app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;

  const keepAliveSocket = net.connect(port, '127.0.0.1');
  await new Promise<void>((resolve, reject) => {
    keepAliveSocket.once('connect', resolve);
    keepAliveSocket.once('error', reject);
  });

  let stalledReq: Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> | null = null;
  try {
    const warmup = await sendHttpOverSocket({
      socket: keepAliveSocket,
      method: 'GET',
      path: '/api/health',
    });
    assert.equal(warmup.statusCode, 200);

    stalledReq = httpJsonRequest({
      port,
      method: 'POST',
      path: '/api/search',
      body: { query: 'stalled-timeout-query', language: 'en' },
    });
    stalledReq.catch(() => {});
    await slowStartedPromise;

    const finishPostTimeoutReq = beginHalfSentHttpOverSocket({
      socket: keepAliveSocket,
      method: 'POST',
      path: '/api/search',
      body: { query: 'after-timeout-query', language: 'en' },
    });
    await new Promise((r) => setTimeout(r, 10));

    const shutdown = veriq.apiOrchestrator.registerGracefulShutdown(server, {
      timeoutMs: 40,
      onShutdown: async () => {
        await veriq.close();
      },
    });
    const statusAtTimeout = await shutdown();

    // Batch 4C.3.5: Timeout expired while stalledReq is active -> blocked_drain_timeout & pools STILL OPEN
    assert.equal(statusAtTimeout.state, 'blocked_drain_timeout');
    assert.equal(statusAtTimeout.timedOut, true);
    assert.equal(statusAtTimeout.poolsClosed, false);
    assert.ok(statusAtTimeout.remainingInFlightAtTimeout >= 1);
    assert.equal(ownedClosed, false);
    const searchCallsAtTimeout = searchInvocations;

    // Subsequent HTTP request across active socket MUST get 503 + Connection: close
    const afterTimeoutRes = await finishPostTimeoutReq();
    assert.equal(afterTimeoutRes.statusCode, 503);
    assert.equal(afterTimeoutRes.headers['connection'], 'close');
    const afterBody = JSON.parse(afterTimeoutRes.body);
    assert.equal(afterBody.code, 'SERVER_SHUTTING_DOWN');
    assert.equal(searchInvocations, searchCallsAtTimeout);

    // Accepted stalled request completes cleanly against still-open runtime resources
    releaseSlow();
    const stalledRes = await stalledReq;
    assert.equal(stalledRes.statusCode, 200);

    const finalStatus = await veriq.apiOrchestrator.waitForDrainCompletion();
    assert.equal(finalStatus.state, 'completed_after_timeout');
    assert.equal(finalStatus.timedOut, true);
    assert.equal(finalStatus.poolsClosed, true);
    assert.equal(ownedClosed, true);

    // Once owned dependencies close after drain completion, direct distributed limiter calls fail closed (503)
    await assert.rejects(
      () => veriq.tenantRateLimiter.checkAndAcquireAsync(makePrincipal()),
      (err: unknown) => err instanceof ServiceUnavailableError && err.statusCode === 503
    );
    assert.equal(postCloseQueryCount, 0);
  } finally {
    releaseSlow();
    await stalledReq?.catch(() => {});
    keepAliveSocket.destroy();
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await veriq.close().catch(() => {});
  }
});

// =============================================================================
// BATCH 4C.3.5 REGRESSION SUITE — Scenarios A through J
// =============================================================================

function createSpyOwnedPostgresAdapter(options?: {
  onQuery?: (sql: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[]; rowCount: number }>;
  onClose?: () => Promise<void> | void;
}): {
  adapter: PostgresNodeAdapter;
  getCloseCalls: () => number;
  getQueryCalls: () => number;
} {
  let closeCalls = 0;
  let queryCalls = 0;
  const baseQuery =
    options?.onQuery ?? (async () => ({ rows: [], rowCount: 0 }));

  const adapter = new PostgresNodeAdapter({
    connectionString: 'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq',
    env: { NODE_ENV: 'test' },
  });

  const mockPool = {
    async query(sql: string, params?: unknown[]) {
      queryCalls += 1;
      return baseQuery(sql, params);
    },
    async connect() {
      return {
        async query(sql: string, params?: unknown[]) {
          const trimmed = sql.trim().toUpperCase();
          if (trimmed === 'BEGIN' || trimmed === 'COMMIT' || trimmed === 'ROLLBACK') {
            return { rows: [], rowCount: 0 };
          }
          queryCalls += 1;
          return baseQuery(sql, params);
        },
        release() {},
      };
    },
    on() {
      return mockPool;
    },
    async end() {
      closeCalls += 1;
      await options?.onClose?.();
    },
  };
  (adapter as unknown as { pool: unknown }).pool = mockPool;

  return {
    adapter,
    getCloseCalls: () => closeCalls,
    getQueryCalls: () => queryCalls,
  };
}

// Scenario A (Y): Accepted authenticated /api/v1/search request exceeding timeoutMs finishes
// DB transaction, lease release, and usage metering against still-open owned pools BEFORE closure.
test('Y (4C.3.5 Scenario A): accepted /api/v1/* request extending past timeoutMs releases lease & records usage before owned pools close', async () => {
  const events: string[] = [];
  let slowStarted!: () => void;
  const slowStartedPromise = new Promise<void>((r) => {
    slowStarted = r;
  });
  let releaseSlow!: () => void;
  const releaseSlowPromise = new Promise<void>((r) => {
    releaseSlow = r;
  });

  let releaseLeaseGate!: () => void;
  const releaseLeaseGatePromise = new Promise<void>((r) => {
    releaseLeaseGate = r;
  });
  let leaseReleasedStarted!: () => void;
  const leaseReleasedStartedPromise = new Promise<void>((r) => {
    leaseReleasedStarted = r;
  });

  let usageInsertGate!: () => void;
  const usageInsertGatePromise = new Promise<void>((r) => {
    usageInsertGate = r;
  });
  let usageInsertStarted!: () => void;
  const usageInsertStartedPromise = new Promise<void>((r) => {
    usageInsertStarted = r;
  });

  const credStore = createApiCredentialStore({
    sqlitePath: ':memory:',
    getEnv: () => TEST_ENV,
  });
  const org = await credStore.createOrganization({
    slug: 'b4c35-scenario-a',
    name: 'Scenario A Newsroom',
    planTier: 'newsroom',
    rateLimitRpm: 100,
    burstLimit: 20,
    concurrencyLimit: 4,
    dailyQuota: 1000,
    monthlyUnitQuota: 10_000,
  });
  const consumer = await credStore.createConsumer({
    organizationId: org.id,
    name: 'scenario-a-worker',
    environment: 'live',
  });
  const issued = await credStore.issueCredential({
    organizationId: org.id,
    consumerId: consumer.id,
    scopes: ['search:run'],
    env: TEST_ENV,
  });

  const authService = createApiKeyAuthService({
    credentialStore: credStore,
    getEnv: () => TEST_ENV,
  });

  const rlOwned = createSpyOwnedPostgresAdapter({
    onQuery: async (sql) => {
      if (/^SET LOCAL\s+/i.test(sql.trim()) || sql.includes('pg_advisory_xact_lock')) {
        return { rows: [], rowCount: 0 };
      }
      if (sql === SQL_CLEANUP_EXPIRED_LEASES) return { rows: [], rowCount: 0 };
      if (sql === SQL_COUNT_ACTIVE_LEASES) return { rows: [{ active_count: 0 }], rowCount: 1 };
      if (sql === SQL_INSERT_CONCURRENCY_LEASE) {
        return { rows: [{ id: generateUuidV7() }], rowCount: 1 };
      }
      if (sql === SQL_UPSERT_RATE_LIMIT_BUCKET) {
        return { rows: [{ request_count: 1 }], rowCount: 1 };
      }
      if (sql === SQL_RELEASE_CONCURRENCY_LEASE) {
        leaseReleasedStarted();
        await releaseLeaseGatePromise;
        events.push('lease:released');
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
    onClose: () => {
      events.push('rl-pool:closed');
    },
  });

  const meterOwned = createSpyOwnedPostgresAdapter({
    onQuery: async (sql) => {
      if (sql.includes('INSERT INTO public.api_usage_events')) {
        usageInsertStarted();
        await usageInsertGatePromise;
        events.push('usage:recorded');
        return { rows: [{ id: generateUuidV7() }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
    onClose: () => {
      events.push('meter-pool:closed');
    },
  });

  const pgEnv: NodeJS.ProcessEnv = {
    ...SHUTDOWN_TEST_ENV,
    VERIQ_API_GATEWAY_DATABASE_URL:
      'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq',
  };

  const rlBackend = createPostgresTenantRateLimitBackend({
    enforceGatewayRoleVerification: false,
    getEnv: () => pgEnv,
  });
  (rlBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    rlOwned.adapter;
  (rlBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    pgEnv.VERIQ_API_GATEWAY_DATABASE_URL!;
  const rateLimiter = createTenantRateLimiter({
    backend: rlBackend,
  });

  const meterBackend = createPostgresApiUsageMeterBackend({
    enforceGatewayRoleVerification: false,
    getEnv: () => pgEnv,
  });
  (meterBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    meterOwned.adapter;
  (meterBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    pgEnv.VERIQ_API_GATEWAY_DATABASE_URL!;
  const usageMeter = createApiUsageMeter({ backend: meterBackend });

  const veriq = await createVeriqApp({
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    sqlitePath: ':memory:',
    apiCredentialStore: credStore,
    apiAuthService: authService,
    tenantRateLimiter: rateLimiter,
    usageMeter,
    getEnv: () => SHUTDOWN_TEST_ENV,
    runSearch: (async (query: string) => {
      slowStarted();
      await releaseSlowPromise;
      events.push('handler:resolved');
      return makeFakeSearchResult(query);
    }) as never,
  });

  const server = http.createServer(veriq.app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;

  let reqPromise: Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> | null =
    null;
  try {
    reqPromise = new Promise((resolve, reject) => {
      const payload = JSON.stringify({ query: 'b4c35-v1-drain-safety', language: 'en' });
      const req = http.request(
        {
          host: '127.0.0.1',
          port,
          method: 'POST',
          path: '/api/v1/search',
          headers: {
            'x-api-key': issued.apiKey,
            'content-type': 'application/json',
            'content-length': Buffer.byteLength(payload),
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
          res.on('end', () =>
            resolve({
              statusCode: res.statusCode ?? 0,
              headers: res.headers,
              body: Buffer.concat(chunks).toString('utf8'),
            })
          );
        }
      );
      req.on('error', reject);
      req.write(payload);
      req.end();
    });

    await slowStartedPromise;
    const shutdown = veriq.apiOrchestrator.registerGracefulShutdown(server, {
      timeoutMs: 30,
      onShutdown: async () => {
        await veriq.close();
        await Promise.all([rateLimiter.close(), usageMeter.close()]);
      },
    });
    const statusAtTimeout = await shutdown();
    assert.equal(statusAtTimeout.state, 'blocked_drain_timeout');
    assert.equal(statusAtTimeout.poolsClosed, false);
    assert.equal(rlOwned.getCloseCalls(), 0);
    assert.equal(meterOwned.getCloseCalls(), 0);

    // Let request respond while lease release and usage insert are still gated
    releaseSlow();
    const res = await reqPromise;
    assert.equal(res.statusCode, 200);

    await leaseReleasedStartedPromise;
    await usageInsertStartedPromise;
    // Even after HTTP response was sent, owned pools MUST stay open until lease release & usage metering finish!
    assert.equal(rlOwned.getCloseCalls(), 0);
    assert.equal(meterOwned.getCloseCalls(), 0);

    releaseLeaseGate();
    usageInsertGate();

    const finalStatus = await veriq.apiOrchestrator.waitForDrainCompletion();
    assert.equal(finalStatus.state, 'completed_after_timeout');
    assert.equal(finalStatus.poolsClosed, true);
    assert.equal(rlOwned.getCloseCalls(), 1);
    assert.equal(meterOwned.getCloseCalls(), 1);

    const leaseIdx = events.indexOf('lease:released');
    const usageIdx = events.indexOf('usage:recorded');
    const rlCloseIdx = events.indexOf('rl-pool:closed');
    const meterCloseIdx = events.indexOf('meter-pool:closed');
    assert.ok(leaseIdx >= 0 && usageIdx >= 0);
    assert.ok(rlCloseIdx > leaseIdx);
    assert.ok(meterCloseIdx > usageIdx);
  } finally {
    releaseSlow();
    releaseLeaseGate();
    usageInsertGate();
    await reqPromise?.catch(() => {});
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await veriq.close().catch(() => {});
  }
});

// Scenario B (Z): Real PostgresNodeAdapter active transaction blocks pool.end() until COMMIT + release(),
// and post-close queries/transactions fail closed with POSTGRES_ADAPTER_CLOSED (503).
test('Z (4C.3.5 Scenario B): real PostgresNodeAdapter defers pool.end() until active COMMIT+release finishes and fails closed post-close', async () => {
  const events: string[] = [];
  let txEntered!: () => void;
  const txEnteredPromise = new Promise<void>((r) => {
    txEntered = r;
  });
  let finishTx!: () => void;
  const finishTxPromise = new Promise<void>((r) => {
    finishTx = r;
  });
  let endCalls = 0;

  const adapter = new PostgresNodeAdapter({
    connectionString: 'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq',
    env: { NODE_ENV: 'test' },
  });
  const mockPool = {
    async query() {
      return { rows: [{ ok: 1 }], rowCount: 1 };
    },
    async connect() {
      return {
        async query(sql: string) {
          events.push(`client:${sql.trim().toUpperCase()}`);
          return { rows: [], rowCount: 0 };
        },
        release() {
          events.push('client:released');
        },
      };
    },
    on() {
      return mockPool;
    },
    async end() {
      endCalls += 1;
      events.push('pool:end');
    },
  };
  (adapter as unknown as { pool: unknown }).pool = mockPool;

  const txPromise = adapter.transaction(async (client) => {
    txEntered();
    await finishTxPromise;
    await client.query('SELECT 1');
    return 'committed';
  });

  await txEnteredPromise;
  const closePromise1 = adapter.close();
  const closePromise2 = adapter.close();

  // Flush microtasks: adapter is marked closed immediately, yet pool.end() MUST wait for active tx
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(adapter.isAdapterClosed(), true);
  assert.equal(adapter.getActiveOperationCount(), 1);
  assert.equal(endCalls, 0);

  // Post-close calls must fail closed immediately without touching the draining pool
  await assert.rejects(
    () => adapter.query('SELECT 1'),
    (err: unknown) => err instanceof PostgresAdapterClosedError && err.statusCode === 503
  );
  await assert.rejects(
    () => adapter.transaction(async () => 'never'),
    (err: unknown) => err instanceof PostgresAdapterClosedError && err.code === 'POSTGRES_ADAPTER_CLOSED'
  );
  assert.equal(await adapter.healthCheck(), false);

  finishTx();
  assert.equal(await txPromise, 'committed');
  await Promise.all([closePromise1, closePromise2]);

  assert.equal(endCalls, 1);
  assert.equal(adapter.getActiveOperationCount(), 0);
  const releaseIdx = events.indexOf('client:released');
  const endIdx = events.indexOf('pool:end');
  assert.ok(events.includes('client:COMMIT'));
  assert.ok(releaseIdx >= 0 && endIdx > releaseIdx);
});

// Scenario C (AA): Owned vs Injected PG adapter safety across Phase2, History, Thread, BackgroundJob, DurableEvent stores
test('AA (4C.3.5 Scenario C): Phase2, History, Thread, Job, and DurableEvent PG stores close owned pools once, never close injected pools, and fail closed post-close', async () => {
  const injected = createSpyOwnedPostgresAdapter();

  const phase2Injected = new Phase2PostgresStore({ adapter: injected.adapter });
  const historyInjected = new HistoryPostgresStore({ adapter: injected.adapter });
  const threadInjected = new PostgresThreadStore({ adapter: injected.adapter });
  const jobInjected = new PostgresBackgroundJobStore({ adapter: injected.adapter });
  const eventInjected = new PostgresDurableEventStore({ adapter: injected.adapter });

  await Promise.all([
    phase2Injected.close(),
    historyInjected.close(),
    threadInjected.close(),
    jobInjected.close(),
    eventInjected.close(),
  ]);
  assert.equal(injected.getCloseCalls(), 0);
  assert.equal(injected.adapter.isAdapterClosed(), false);

  // Verify owned pools close once (idempotently), report unhealthy, and fail closed after close()
  const pgEnv: NodeJS.ProcessEnv = {
    NODE_ENV: 'test',
    DATABASE_URL: 'postgresql://postgres:pw@127.0.0.1:5432/veriq',
    DATABASE_URL_HISTORY: 'postgresql://veriq_api_history:pw@127.0.0.1:5432/veriq',
  };

  const spyPhase2 = createSpyOwnedPostgresAdapter();
  const phase2Owned = new Phase2PostgresStore({ getEnv: () => pgEnv });
  (phase2Owned as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    spyPhase2.adapter;
  (phase2Owned as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    pgEnv.DATABASE_URL!;
  await Promise.all([phase2Owned.close(), phase2Owned.close()]);
  assert.equal(spyPhase2.getCloseCalls(), 1);
  assert.equal(await phase2Owned.healthCheck(), false);
  await assert.rejects(() => phase2Owned.isDomainAllowed('example.com'), PostgresAdapterClosedError);

  const spyHistory = createSpyOwnedPostgresAdapter();
  const historyOwned = new HistoryPostgresStore({ getEnv: () => pgEnv });
  (historyOwned as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    spyHistory.adapter;
  (historyOwned as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    pgEnv.DATABASE_URL_HISTORY!;
  await Promise.all([historyOwned.close(), historyOwned.close()]);
  assert.equal(spyHistory.getCloseCalls(), 1);
  assert.equal(await historyOwned.healthCheck(), false);
  await assert.rejects(
    () => historyOwned.findSessionById(generateUuidV7()),
    PostgresAdapterClosedError
  );

  const spyThread = createSpyOwnedPostgresAdapter();
  const threadOwned = new PostgresThreadStore({ getEnv: () => pgEnv });
  (threadOwned as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    spyThread.adapter;
  (threadOwned as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    pgEnv.DATABASE_URL_HISTORY!;
  await Promise.all([threadOwned.close(), threadOwned.close()]);
  assert.equal(spyThread.getCloseCalls(), 1);
  assert.equal(await threadOwned.healthCheck(), false);
  await assert.rejects(
    () => threadOwned.listThreads(generateUuidV7()),
    PostgresAdapterClosedError
  );

  const spyJob = createSpyOwnedPostgresAdapter();
  const jobOwned = new PostgresBackgroundJobStore({ getEnv: () => pgEnv });
  (jobOwned as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    spyJob.adapter;
  (jobOwned as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    pgEnv.DATABASE_URL_HISTORY!;
  await Promise.all([jobOwned.close(), jobOwned.close()]);
  assert.equal(spyJob.getCloseCalls(), 1);
  assert.equal(await jobOwned.healthCheck(), false);
  await assert.rejects(() => jobOwned.cleanupExpiredJobs(10), PostgresAdapterClosedError);

  const spyEvent = createSpyOwnedPostgresAdapter();
  const eventOwned = new PostgresDurableEventStore({ getEnv: () => pgEnv });
  (eventOwned as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    spyEvent.adapter;
  (eventOwned as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    pgEnv.DATABASE_URL_HISTORY!;
  await Promise.all([eventOwned.close(), eventOwned.close()]);
  assert.equal(spyEvent.getCloseCalls(), 1);
  assert.equal(await eventOwned.healthCheck(), false);
  await assert.rejects(() => eventOwned.recoverAbandonedEvents(), PostgresAdapterClosedError);
});

// Scenario D (AB): Owned vs Injected PG adapter safety across Idempotency, Credential (dual pools),
// TenantEvidence, RateLimitBackend, and UsageMeterBackend.
test('AB (4C.3.5 Scenario D): API PG stores and dual-pool PostgresApiCredentialStore close owned pools idempotently and never close injected pools', async () => {
  const injectedGw = createSpyOwnedPostgresAdapter();
  const injectedAdmin = createSpyOwnedPostgresAdapter();

  const idemInjected = new PostgresApiIdempotencyStore({ adapter: injectedGw.adapter });
  const credInjected = new PostgresApiCredentialStore({
    gatewayAdapter: injectedGw.adapter,
    adminAdapter: injectedAdmin.adapter,
    enforceGatewayRoleVerification: false,
  });
  const evidenceInjected = new PostgresTenantEvidenceStore({
    adapter: injectedGw.adapter,
    enforceGatewayRoleVerification: false,
  });
  const rlInjected = createPostgresTenantRateLimitBackend({
    adapter: injectedGw.adapter,
    enforceGatewayRoleVerification: false,
  });
  const meterInjected = createPostgresApiUsageMeterBackend({
    adapter: injectedGw.adapter,
    enforceGatewayRoleVerification: false,
  });

  await Promise.all([
    idemInjected.close(),
    credInjected.close(),
    evidenceInjected.close(),
    rlInjected.close(),
    meterInjected.close(),
  ]);
  assert.equal(injectedGw.getCloseCalls(), 0);
  assert.equal(injectedAdmin.getCloseCalls(), 0);

  const apiPgEnv: NodeJS.ProcessEnv = {
    NODE_ENV: 'test',
    DATABASE_URL_HISTORY: 'postgresql://veriq_api_history:pw@127.0.0.1:5432/veriq',
    VERIQ_API_GATEWAY_DATABASE_URL: 'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq',
    VERIQ_API_CONTROL_PLANE_DATABASE_URL:
      'postgresql://veriq_api_control_plane:pw@127.0.0.1:5432/veriq',
  };

  // Dual-pool credential store closes BOTH owned gateway & admin adapters idempotently
  const spyCredGw = createSpyOwnedPostgresAdapter();
  const spyCredAdmin = createSpyOwnedPostgresAdapter();
  const credOwned = new PostgresApiCredentialStore({
    enforceGatewayRoleVerification: false,
    getEnv: () => apiPgEnv,
  });
  (credOwned as unknown as { ownedGatewayAdapter: PostgresNodeAdapter }).ownedGatewayAdapter =
    spyCredGw.adapter;
  (credOwned as unknown as { ownedAdminAdapter: PostgresNodeAdapter }).ownedAdminAdapter =
    spyCredAdmin.adapter;
  await Promise.all([credOwned.close(), credOwned.close()]);
  assert.equal(spyCredGw.getCloseCalls(), 1);
  assert.equal(spyCredAdmin.getCloseCalls(), 1);
  assert.equal(await credOwned.healthCheck(), false);
  await assert.rejects(
    () => credOwned.findAuthRecordByPublicKeyId('B4C3TESTKEY1'),
    PostgresAdapterClosedError
  );

  // Idempotency store
  const spyIdem = createSpyOwnedPostgresAdapter();
  const idemOwned = new PostgresApiIdempotencyStore({ getEnv: () => apiPgEnv });
  (idemOwned as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    spyIdem.adapter;
  (idemOwned as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    apiPgEnv.DATABASE_URL_HISTORY!;
  await Promise.all([idemOwned.close(), idemOwned.close()]);
  assert.equal(spyIdem.getCloseCalls(), 1);
  assert.equal(await idemOwned.healthCheck(), false);
  await assert.rejects(() => idemOwned.cleanupExpired(5), PostgresAdapterClosedError);

  // Tenant evidence store
  const spyEvidence = createSpyOwnedPostgresAdapter();
  const evidenceOwned = new PostgresTenantEvidenceStore({
    enforceGatewayRoleVerification: false,
    getEnv: () => apiPgEnv,
  });
  (evidenceOwned as unknown as { ownedAdapter: PostgresNodeAdapter }).ownedAdapter =
    spyEvidence.adapter;
  await Promise.all([evidenceOwned.close(), evidenceOwned.close()]);
  assert.equal(spyEvidence.getCloseCalls(), 1);
  assert.equal(await evidenceOwned.healthCheck(), false);
  await assert.rejects(
    () => evidenceOwned.getRecord(generateUuidV7(), 'ev-1'),
    PostgresAdapterClosedError
  );

  // Distributed rate-limit & usage backends
  const spyRl = createSpyOwnedPostgresAdapter();
  const rlOwned = new PostgresTenantRateLimitBackend({
    enforceGatewayRoleVerification: false,
    getEnv: () => apiPgEnv,
  });
  (rlOwned as unknown as { ownedAdapter: PostgresNodeAdapter }).ownedAdapter = spyRl.adapter;
  await Promise.all([rlOwned.close(), rlOwned.close()]);
  assert.equal(spyRl.getCloseCalls(), 1);
  assert.equal(await rlOwned.healthCheck(), false);

  const spyMeter = createSpyOwnedPostgresAdapter();
  const meterOwned = new PostgresApiUsageMeterBackend({
    enforceGatewayRoleVerification: false,
    getEnv: () => apiPgEnv,
  });
  (meterOwned as unknown as { ownedAdapter: PostgresNodeAdapter }).ownedAdapter = spyMeter.adapter;
  await Promise.all([meterOwned.close(), meterOwned.close()]);
  assert.equal(spyMeter.getCloseCalls(), 1);
  assert.equal(await meterOwned.healthCheck(), false);
});

// Scenario E (AC): Pending concurrency-lease release & pending usage-meter write delay backend pool close
test('AC (4C.3.5 Scenario E): TenantRateLimiter and ApiUsageMeter drain in-flight lease release & usage write before closing owned PG pool', async () => {
  const events: string[] = [];
  let releaseGate!: () => void;
  const releaseGatePromise = new Promise<void>((r) => {
    releaseGate = r;
  });
  let releaseStarted!: () => void;
  const releaseStartedPromise = new Promise<void>((r) => {
    releaseStarted = r;
  });
  let usageGate!: () => void;
  const usageGatePromise = new Promise<void>((r) => {
    usageGate = r;
  });
  let usageStarted!: () => void;
  const usageStartedPromise = new Promise<void>((r) => {
    usageStarted = r;
  });

  const pgEnv: NodeJS.ProcessEnv = {
    NODE_ENV: 'test',
    VERIQ_API_GATEWAY_DATABASE_URL: 'postgresql://veriq_api_gateway:pw@127.0.0.1:5432/veriq',
  };

  const spyRl = createSpyOwnedPostgresAdapter({
    onQuery: async (sql) => {
      if (/^SET LOCAL\s+/i.test(sql.trim()) || sql.includes('pg_advisory_xact_lock')) {
        return { rows: [], rowCount: 0 };
      }
      if (sql === SQL_CLEANUP_EXPIRED_LEASES) return { rows: [], rowCount: 0 };
      if (sql === SQL_COUNT_ACTIVE_LEASES) return { rows: [{ active_count: 0 }], rowCount: 1 };
      if (sql === SQL_INSERT_CONCURRENCY_LEASE) {
        return { rows: [{ id: generateUuidV7() }], rowCount: 1 };
      }
      if (sql === SQL_UPSERT_RATE_LIMIT_BUCKET) return { rows: [{ request_count: 1 }], rowCount: 1 };
      if (sql === SQL_RELEASE_CONCURRENCY_LEASE) {
        releaseStarted();
        await releaseGatePromise;
        events.push('lease:released');
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
    onClose: () => {
      events.push('rl-pool:closed');
    },
  });
  const rlBackend = createPostgresTenantRateLimitBackend({
    enforceGatewayRoleVerification: false,
    getEnv: () => pgEnv,
  });
  (rlBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    spyRl.adapter;
  (rlBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    pgEnv.VERIQ_API_GATEWAY_DATABASE_URL!;
  const limiter = createTenantRateLimiter({ backend: rlBackend });

  const spyMeter = createSpyOwnedPostgresAdapter({
    onQuery: async (sql) => {
      if (sql.includes('INSERT INTO public.api_usage_events')) {
        usageStarted();
        await usageGatePromise;
        events.push('usage:inserted');
        return { rows: [{ id: generateUuidV7() }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
    onClose: () => {
      events.push('meter-pool:closed');
    },
  });
  const meterBackend = createPostgresApiUsageMeterBackend({
    enforceGatewayRoleVerification: false,
    getEnv: () => pgEnv,
  });
  (meterBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedAdapter =
    spyMeter.adapter;
  (meterBackend as unknown as { ownedAdapter: PostgresNodeAdapter; ownedDsn: string }).ownedDsn =
    pgEnv.VERIQ_API_GATEWAY_DATABASE_URL!;
  const meter = createApiUsageMeter({ backend: meterBackend });

  const principal = makePrincipal();
  const decision = await limiter.checkAndAcquireAsync(principal);
  assert.equal(decision.allowed, true);

  const releasePromise = decision.release();
  await releaseStartedPromise;
  meter.record({
    principal,
    endpoint: '/api/v1/search',
    method: 'POST',
    statusCode: 200,
    units: 1,
    durationMs: 25,
  });
  await usageStartedPromise;

  const closeAllPromise = Promise.all([limiter.close(), meter.close()]);
  await Promise.resolve();
  assert.equal(spyRl.getCloseCalls(), 0);
  assert.equal(spyMeter.getCloseCalls(), 0);

  releaseGate();
  usageGate();
  await releasePromise;
  await closeAllPromise;

  assert.equal(spyRl.getCloseCalls(), 1);
  assert.equal(spyMeter.getCloseCalls(), 1);
  assert.ok(events.indexOf('rl-pool:closed') > events.indexOf('lease:released'));
  assert.ok(events.indexOf('meter-pool:closed') > events.indexOf('usage:inserted'));
});

// Scenario F (AD): SQLite shared DatabaseSync instances are NEVER closed by store.close(),
// whereas owned SQLite stores close cleanly and fail safely post-close.
test('AD (4C.3.5 Scenario F): shared SQLite DatabaseSync survives store.close() across all SQLite stores while owned stores close safely', async () => {
  const sharedDb = new DatabaseSync(':memory:');
  const p2Owned = new Phase2SqliteStore(':memory:');
  const hsOwned = new HistorySqliteStore(':memory:');
  const ts = new SqliteThreadStore({ db: sharedDb });
  const js = new SqliteBackgroundJobStore(sharedDb);
  const es = new SqliteDurableEventStore(sharedDb);
  const is = new SqliteApiIdempotencyStore(sharedDb);
  const cs = new SqliteApiCredentialStore(sharedDb);
  const tes = new SqliteTenantEvidenceStore(sharedDb);

  await Promise.all([
    p2Owned.close(),
    p2Owned.close(),
    hsOwned.close(),
    hsOwned.close(),
    ts.close(),
    js.close(),
    es.close(),
    is.close(),
    cs.close(),
    tes.close(),
  ]);

  assert.equal(p2Owned.isConfigured(), false);
  // Shared handle MUST remain open and operational for caller
  const row = sharedDb.prepare('SELECT 1 AS alive;').get() as { alive: number };
  assert.equal(row.alive, 1);

  // Owned SQLite store closes cleanly and rejects post-close writes fail-closed
  const ownedIdem = new SqliteApiIdempotencyStore(':memory:');
  assert.equal(ownedIdem.isConfigured(), true);
  await ownedIdem.close();
  assert.equal(ownedIdem.isConfigured(), false);
  await assert.rejects(() =>
    ownedIdem.beginOrReplay({
      ownerSessionId: generateUuidV7(),
      httpMethod: 'POST',
      endpoint: '/api/v1/evidence/verify',
      idempotencyKey: 'closed-check-1',
      requestHash: 'a'.repeat(64),
    })
  );
  sharedDb.close();
});

// Scenario G (AE): createVeriqApp.close() closes owned runtime stores cleanly without closing caller-injected pools
test('AE (4C.3.5 Scenario G): createVeriqApp.close() closes all owned resources idempotently and never closes caller-injected adapters', async () => {
  const injected = createSpyOwnedPostgresAdapter();

  const veriq = await createVeriqApp({
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    sqlitePath: ':memory:',
    apiGatewayPostgresAdapter: injected.adapter,
    enforceApiGatewayRoleVerification: false,
    getEnv: () => SHUTDOWN_TEST_ENV,
  });

  await Promise.all([veriq.close(), veriq.close(), veriq.close()]);
  assert.equal(injected.getCloseCalls(), 0);
  assert.equal(injected.adapter.isAdapterClosed(), false);
});

// Scenario H (AF): Concurrent & repeated shutdown() and waitForDrainCompletion() calls are idempotent under blocked drain timeout
test('AF (4C.3.5 Scenario H): concurrent shutdown() calls share single blocked_drain_timeout status and resolve identically on waitForDrainCompletion()', async () => {
  let slowStarted!: () => void;
  const slowStartedPromise = new Promise<void>((r) => {
    slowStarted = r;
  });
  let releaseSlow!: () => void;
  const releaseSlowPromise = new Promise<void>((r) => {
    releaseSlow = r;
  });
  let onShutdownCalls = 0;

  const veriq = await createVeriqApp({
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    sqlitePath: ':memory:',
    getEnv: () => SHUTDOWN_TEST_ENV,
    runSearch: (async (query: string) => {
      slowStarted();
      await releaseSlowPromise;
      return makeFakeSearchResult(query);
    }) as never,
  });

  const server = http.createServer(veriq.app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;

  let inflightPromise: Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> | null =
    null;
  try {
    inflightPromise = httpJsonRequest({
      port,
      method: 'POST',
      path: '/api/search',
      body: { query: 'concurrent-shutdown-timeout', language: 'en' },
    });
    await slowStartedPromise;

    const shutdown = veriq.apiOrchestrator.registerGracefulShutdown(server, {
      timeoutMs: 30,
      onShutdown: async () => {
        onShutdownCalls += 1;
        await veriq.close();
      },
    });

    const statuses = await Promise.all([shutdown(), shutdown(), shutdown()]);
    for (const st of statuses) {
      assert.equal(st.state, 'blocked_drain_timeout');
      assert.equal(st.poolsClosed, false);
    }
    assert.equal(onShutdownCalls, 0);

    releaseSlow();
    const res = await inflightPromise;
    assert.equal(res.statusCode, 200);

    const finals = await Promise.all([
      veriq.apiOrchestrator.waitForDrainCompletion(),
      veriq.apiOrchestrator.waitForDrainCompletion(),
      veriq.apiOrchestrator.waitForDrainCompletion(),
    ]);
    for (const fin of finals) {
      assert.equal(fin.state, 'completed_after_timeout');
      assert.equal(fin.poolsClosed, true);
    }
    assert.equal(onShutdownCalls, 1);
  } finally {
    releaseSlow();
    await inflightPromise?.catch(() => {});
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await veriq.close().catch(() => {});
  }
});

// Scenario I (AG): Shutdown gate preserves zero DB/search execution and zero in-flight increment across concurrent 503 rejections
test('AG (4C.3.5 Scenario I): shutdown gate rejects new HTTP requests with 503 and Connection: close cleanly while idle or draining', async () => {
  let dbCalls = 0;
  const spyAdapter = {
    query: async () => {
      dbCalls += 1;
      return { rows: [], rowCount: 0 };
    },
    transaction: async <T>(cb: (client: PostgresQueryExecutor) => Promise<T>) => {
      dbCalls += 1;
      return cb({ query: async () => ({ rows: [], rowCount: 0 }) });
    },
    close: async () => {},
  } as unknown as PostgresNodeAdapter;

  const veriq = await createVeriqApp({
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    sqlitePath: ':memory:',
    apiGatewayPostgresAdapter: spyAdapter,
    enforceApiGatewayRoleVerification: false,
    getEnv: () => SHUTDOWN_TEST_ENV,
  });

  const server = http.createServer(veriq.app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;

  const socket = net.connect(port, '127.0.0.1');
  await new Promise<void>((resolve, reject) => {
    socket.once('connect', resolve);
    socket.once('error', reject);
  });

  try {
    const finishReq = beginHalfSentHttpOverSocket({
      socket,
      method: 'GET',
      path: '/api/v1/evidence/health',
    });
    await new Promise((r) => setTimeout(r, 10));

    const shutdown = veriq.apiOrchestrator.registerGracefulShutdown(server, {
      timeoutMs: 200,
    });
    const shutdownPromise = shutdown();

    const beforeStatus = veriq.apiOrchestrator.getShutdownStatus();
    assert.equal(beforeStatus.shuttingDown, true);

    const dbBefore = dbCalls;
    const rejected = await finishReq();
    assert.equal(rejected.statusCode, 503);
    assert.equal(rejected.headers['connection'], 'close');
    assert.equal(JSON.parse(rejected.body).code, 'SERVER_SHUTTING_DOWN');
    assert.equal(dbCalls, dbBefore);

    const status = await shutdownPromise;
    assert.equal(status.state, 'completed');
    assert.equal(status.activeRequests, 0);
  } finally {
    socket.destroy();
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await veriq.close().catch(() => {});
  }
});

// Scenario J (AH): Idle keep-alive sockets are closed via closeIdleConnections without terminating active accepted sockets
test('AH (4C.3.5 Scenario J): closeIdleConnections closes idle keep-alive sockets cleanly without dropping active in-flight responses', async () => {
  let activeStarted!: () => void;
  const activeStartedPromise = new Promise<void>((r) => {
    activeStarted = r;
  });
  let releaseActive!: () => void;
  const releaseActivePromise = new Promise<void>((r) => {
    releaseActive = r;
  });

  const veriq = await createVeriqApp({
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    sqlitePath: ':memory:',
    getEnv: () => SHUTDOWN_TEST_ENV,
    runSearch: (async (query: string) => {
      activeStarted();
      await releaseActivePromise;
      return makeFakeSearchResult(query);
    }) as never,
  });

  const server = http.createServer(veriq.app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;

  const idleSocket = net.connect(port, '127.0.0.1');
  await new Promise<void>((resolve, reject) => {
    idleSocket.once('connect', resolve);
    idleSocket.once('error', reject);
  });
  const idleClosedPromise = new Promise<void>((resolve) => {
    idleSocket.once('close', () => resolve());
  });

  let activeReqPromise: Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> | null =
    null;
  try {
    // Warm up Socket 1 then leave it idle
    const warmup = await sendHttpOverSocket({
      socket: idleSocket,
      method: 'GET',
      path: '/api/health',
    });
    assert.equal(warmup.statusCode, 200);

    // Start an active request on Socket 2
    activeReqPromise = httpJsonRequest({
      port,
      method: 'POST',
      path: '/api/search',
      body: { query: 'keepalive-active-socket', language: 'en' },
    });
    await activeStartedPromise;

    const shutdown = veriq.apiOrchestrator.registerGracefulShutdown(server, {
      timeoutMs: 2_000,
    });
    const shutdownPromise = shutdown();

    // Idle keep-alive socket MUST close promptly without disturbing the active request
    await idleClosedPromise;
    assert.equal(veriq.apiOrchestrator.getShutdownStatus().activeHttpResponses, 1);

    releaseActive();
    const activeRes = await activeReqPromise;
    assert.equal(activeRes.statusCode, 200);
    const parsed = JSON.parse(activeRes.body);
    assert.equal(parsed.query, 'keepalive-active-socket');

    const status = await shutdownPromise;
    assert.equal(status.state, 'completed');
    assert.equal(status.poolsClosed, true);
  } finally {
    releaseActive();
    await activeReqPromise?.catch(() => {});
    idleSocket.destroy();
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await veriq.close().catch(() => {});
  }
});



