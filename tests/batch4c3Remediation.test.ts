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
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createVeriqApp } from '../server.js';
import { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import {
  ConflictError,
  createApiCredentialStore,
  createApiIdempotencyStore,
  createApiUsageMeter,
  createPostgresTenantRateLimitBackend,
  createTenantRateLimiter,
  normalizeUsageEventIdempotencyKey,
  NotFoundError,
  PostgresApiIdempotencyStore,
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
  unscopeIdempotencyEndpoint,
  type ApiCredentialPrincipal,
  type ApiUsageSummary,
  type PostgresQueryExecutor,
} from '../server/services/api/index.js';
import { generateUuidV7 } from '../server/services/idGenerator.js';
import { signAdminToken } from '../server/adminAuth.js';
import { createApiCredentialAdminRouter } from '../server/services/api/apiCredentialRoutes.js';
import { Phase2SqliteStore } from '../server/phase2Db.js';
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

