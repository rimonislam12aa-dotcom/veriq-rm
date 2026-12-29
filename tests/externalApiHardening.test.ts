import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import express from 'express';
import { createVeriqApp } from '../server.js';
import { signAdminToken } from '../server/adminAuth.js';
import { DatabaseNotConfiguredError, createPhase2Store } from '../server/phase2Db.js';
import {
  ApiGatewayRoleError,
  API_CONTROL_PLANE_RBAC_STATUS,
  API_GATEWAY_DEFAULT_REQUIRED_DB_ROLE,
  createApiCredentialAdminRouter,
  createApiCredentialStore,
  createApiUsageMeter,
  createTenantEvidenceStore,
  createTenantRateLimiter,
  PostgresApiCredentialStore,
  PostgresTenantEvidenceStore,
  resolveApiControlPlaneDsn,
  resolveApiGatewayDsn,
  resolveApiGatewayRequiredDbRole,
  SqliteApiCredentialStore,
  verifyPostgresGatewayRoleIdentity,
  type ApiCredentialPrincipal,
  type TenantRateLimitBackend,
} from '../server/services/api/index.js';
import { generateUuidV7 } from '../server/services/idGenerator.js';

const TEST_PEPPER = 'hardening-offline-test-pepper-at-least-32-chars-012345';
const TEST_JWT_SECRET = 'hardening-offline-jwt-secret-must-be-32-chars-long!!';
const SECRET_GW_PW = 'UltraSecretGwPw!991';
const SECRET_ADMIN_PW = 'UltraSecretAdminPw!882';
const SECRET_GENERIC_PW = 'UltraSecretGenericPw!773';

const GW_DSN = `postgresql://veriq_api_gateway:${encodeURIComponent(SECRET_GW_PW)}@gw.example.internal:5432/veriq?sslmode=verify-full`;
const CP_DSN = `postgresql://veriq_api_control_plane:${encodeURIComponent(SECRET_ADMIN_PW)}@cp.example.internal:5432/veriq?sslmode=verify-full`;
const GENERIC_DSN = `postgresql://neondb_owner:${encodeURIComponent(SECRET_GENERIC_PW)}@owner.example.internal:5432/veriq?sslmode=verify-full`;

function baseEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'postgres',
    VERIQ_API_KEY_PEPPER: TEST_PEPPER,
    VERIQ_API_KEY_PEPPER_VERSION: '1',
    JWT_SECRET: TEST_JWT_SECRET,
    ADMIN_USERNAME: 'veriq-admin',
    ADMIN_PASSWORD_HASH: `scrypt$${'aa'.repeat(16)}$${'bb'.repeat(32)}`,
    ...overrides,
  };
}

function makeFakeOrgRow(id: string, slug = 'alpha-org') {
  const now = new Date().toISOString();
  return {
    id,
    slug,
    name: 'Alpha Organization',
    status: 'active',
    plan_tier: 'newsroom',
    rate_limit_rpm: 60,
    burst_limit: 15,
    concurrency_limit: 5,
    daily_quota: 1000,
    monthly_unit_quota: 30000,
    created_at: now,
    updated_at: now,
  };
}

function makeFakeConsumerRow(id: string, orgId: string, env: 'live' | 'test' = 'live', status = 'active') {
  const now = new Date().toISOString();
  return {
    id,
    organization_id: orgId,
    name: `consumer-${env}`,
    environment: env,
    status,
    description: null,
    created_at: now,
    updated_at: now,
  };
}

function makeFakeCredentialRow(overrides: Record<string, unknown> = {}) {
  const now = new Date().toISOString();
  return {
    id: generateUuidV7(),
    organization_id: generateUuidV7(),
    consumer_id: generateUuidV7(),
    environment: 'live',
    public_key_id: 'ABCDEF123456',
    key_prefix: 'veriq_live_ABCDEF123456',
    secret_hmac_sha256: 'a'.repeat(64),
    pepper_version: 1,
    scopes: ['evidence:verify', 'evidence:read'],
    status: 'active',
    rotated_from_id: null,
    grace_expires_at: null,
    expires_at: null,
    revoked_at: null,
    revocation_reason: null,
    last_used_at: null,
    created_at: now,
    updated_at: now,
    ...overrides,
  };
}

function makePrincipal(overrides: Partial<ApiCredentialPrincipal> = {}): ApiCredentialPrincipal {
  return {
    organizationId: generateUuidV7(),
    organizationSlug: 'tenant-one',
    organizationName: 'Tenant One',
    planTier: 'pilot',
    consumerId: generateUuidV7(),
    consumerName: 'consumer-live',
    credentialId: generateUuidV7(),
    environment: 'live',
    publicKeyId: 'TEST12345678',
    keyPrefix: 'veriq_live_TEST12345678',
    scopes: ['evidence:verify', 'evidence:read'],
    rateLimitRpm: 10,
    burstLimit: 5,
    concurrencyLimit: 3,
    dailyQuota: 50,
    monthlyUnitQuota: 1000,
    ...overrides,
  };
}

test('DSN resolvers enforce strict separation, forbid DATABASE_URL fallback, and redact secrets', () => {
  // DATABASE_URL alone must NEVER satisfy gateway or control-plane DSNs
  const onlyGenericEnv = baseEnv({ DATABASE_URL: GENERIC_DSN });
  assert.equal(resolveApiGatewayDsn(onlyGenericEnv), null);
  assert.equal(resolveApiControlPlaneDsn(onlyGenericEnv), null);

  // Separate valid DSNs succeed
  const separatedEnv = baseEnv({
    DATABASE_URL: GENERIC_DSN,
    VERIQ_API_GATEWAY_DATABASE_URL: GW_DSN,
    VERIQ_API_CONTROL_PLANE_DATABASE_URL: CP_DSN,
  });
  assert.equal(resolveApiGatewayDsn(separatedEnv), GW_DSN);
  assert.equal(resolveApiControlPlaneDsn(separatedEnv), CP_DSN);
  assert.equal(resolveApiGatewayRequiredDbRole(separatedEnv), API_GATEWAY_DEFAULT_REQUIRED_DB_ROLE);

  // Identical DSNs for gateway and control plane must fail closed without leaking passwords
  assert.throws(
    () =>
      resolveApiGatewayDsn(
        baseEnv({
          VERIQ_API_GATEWAY_DATABASE_URL: GW_DSN,
          VERIQ_API_CONTROL_PLANE_DATABASE_URL: GW_DSN,
        })
      ),
    (err: unknown) => {
      assert.ok(err instanceof DatabaseNotConfiguredError);
      assert.equal(err.message.includes(SECRET_GW_PW), false);
      return true;
    }
  );

  // Same username on distinct URLs must fail closed for control plane
  const sameUserCp = `postgresql://veriq_api_gateway:${encodeURIComponent(SECRET_ADMIN_PW)}@cp.example.internal:5432/veriq?sslmode=verify-full`;
  assert.throws(
    () =>
      resolveApiControlPlaneDsn(
        baseEnv({
          VERIQ_API_GATEWAY_DATABASE_URL: GW_DSN,
          VERIQ_API_CONTROL_PLANE_DATABASE_URL: sameUserCp,
        })
      ),
    (err: unknown) => {
      assert.ok(err instanceof DatabaseNotConfiguredError);
      assert.match(err.message, /separate database role/i);
      assert.equal(err.message.includes(SECRET_ADMIN_PW), false);
      assert.equal(err.message.includes(SECRET_GW_PW), false);
      return true;
    }
  );

  // Placeholder and invalid schemes fail closed without leaking input
  assert.throws(
    () =>
      resolveApiControlPlaneDsn(
        baseEnv({ VERIQ_API_CONTROL_PLANE_DATABASE_URL: 'postgresql://user:CHANGE_ME@host/db' })
      ),
    DatabaseNotConfiguredError
  );
  assert.throws(
    () =>
      resolveApiGatewayDsn(
        baseEnv({ VERIQ_API_GATEWAY_DATABASE_URL: `http://secret:${SECRET_GW_PW}@host/db` })
      ),
    (err: unknown) => {
      assert.ok(err instanceof DatabaseNotConfiguredError);
      assert.equal(err.message.includes(SECRET_GW_PW), false);
      return true;
    }
  );

  // Privileged/unrelated gateway required roles are rejected
  for (const forbiddenRole of [
    'postgres',
    'neondb_owner',
    'veriq_admin',
    'veriq_api_admin',
    'veriq_crawler_rw',
    'veriq_api_history',
    'veriq_api_ro',
    'veriq_backup_ro',
  ]) {
    assert.throws(
      () =>
        resolveApiGatewayRequiredDbRole(
          baseEnv({ VERIQ_API_GATEWAY_REQUIRED_DB_ROLE: forbiddenRole })
        ),
      DatabaseNotConfiguredError
    );
  }
});

test('Missing gateway/admin adapters fail closed with no fallback to DATABASE_URL or cross-adapter reuse', async () => {
  const onlyGenericEnv = baseEnv({ DATABASE_URL: GENERIC_DSN });
  const credStore = new PostgresApiCredentialStore({ getEnv: () => onlyGenericEnv });
  assert.equal(credStore.isGatewayConfigured(), false);
  assert.equal(credStore.isAdminConfigured(), false);
  assert.equal(credStore.isConfigured(), false);

  await assert.rejects(
    () => credStore.findAuthRecordByPublicKeyId('ABCDEF123456'),
    (err: unknown) => {
      assert.ok(err instanceof DatabaseNotConfiguredError);
      assert.match(err.message, /VERIQ_API_GATEWAY_DATABASE_URL/);
      assert.equal(err.message.includes(SECRET_GENERIC_PW), false);
      return true;
    }
  );

  await assert.rejects(
    () => credStore.createOrganization({ slug: 'test-org', name: 'Test Org' }),
    (err: unknown) => {
      assert.ok(err instanceof DatabaseNotConfiguredError);
      assert.match(err.message, /VERIQ_API_CONTROL_PLANE_DATABASE_URL/);
      assert.equal(err.message.includes(SECRET_GENERIC_PW), false);
      return true;
    }
  );

  // Even when a gatewayAdapter IS injected, control-plane writes MUST fail closed without adminAdapter
  const gwOnlyStore = new PostgresApiCredentialStore({
    gatewayAdapter: {
      query: async () => {
        throw new Error('Gateway adapter must never be called for control-plane writes');
      },
    } as never,
    getEnv: () => onlyGenericEnv,
  });
  assert.equal(gwOnlyStore.isGatewayConfigured(), true);
  assert.equal(gwOnlyStore.isAdminConfigured(), false);
  await assert.rejects(
    () => gwOnlyStore.createOrganization({ slug: 'blocked-org', name: 'Blocked Org' }),
    DatabaseNotConfiguredError
  );
  await assert.rejects(
    () =>
      gwOnlyStore.createConsumer({
        organizationId: generateUuidV7(),
        name: 'blocked',
        environment: 'live',
      }),
    DatabaseNotConfiguredError
  );
  await assert.rejects(
    () =>
      gwOnlyStore.issueCredential({
        organizationId: generateUuidV7(),
        consumerId: generateUuidV7(),
      }),
    DatabaseNotConfiguredError
  );
  await assert.rejects(
    () => gwOnlyStore.listCredentials(generateUuidV7()),
    DatabaseNotConfiguredError
  );

  // PostgresTenantEvidenceStore must also refuse DATABASE_URL fallback
  const evidenceStore = new PostgresTenantEvidenceStore({ getEnv: () => onlyGenericEnv });
  assert.equal(evidenceStore.isConfigured(), false);
  await assert.rejects(
    () => evidenceStore.getRecord(generateUuidV7(), 'entry-1'),
    (err: unknown) => {
      assert.ok(err instanceof DatabaseNotConfiguredError);
      assert.match(err.message, /VERIQ_API_GATEWAY_DATABASE_URL/);
      assert.equal(err.message.includes(SECRET_GENERIC_PW), false);
      return true;
    }
  );
});

test('Strict adapter isolation: gateway never executes control-plane writes and admin handles all lifecycle operations', async () => {
  const gwQueries: string[] = [];
  const adminQueries: string[] = [];
  const orgId = generateUuidV7();
  const consumerId = generateUuidV7();
  const credId = generateUuidV7();

  // Mock gateway strictly enforces role 006 privileges (SELECT + UPDATE(last_used_at) only)
  const gatewayAdapter = {
    query: async (sql: string) => {
      const normalized = sql.replace(/\s+/g, ' ').trim();
      gwQueries.push(normalized);
      if (/SELECT current_user AS current_user/i.test(normalized)) {
        return { rows: [{ current_user: 'veriq_api_gateway', session_user: 'veriq_api_gateway' }], rowCount: 1 };
      }
      if (/^\s*INSERT\b|^\s*DELETE\b|^\s*TRUNCATE\b/i.test(normalized)) {
        throw new Error('42501: permission denied for role veriq_api_gateway');
      }
      if (/^\s*UPDATE\b/i.test(normalized) && !/^UPDATE public\.api_credentials SET last_used_at = /i.test(normalized)) {
        throw new Error('42501: permission denied for non-last_used_at UPDATE');
      }
      return { rows: [], rowCount: 0 };
    },
  };

  let txCount = 0;
  const adminAdapter = {
    query: async (sql: string) => {
      const normalized = sql.replace(/\s+/g, ' ').trim();
      adminQueries.push(normalized);
      if (/INSERT INTO public\.organizations/i.test(normalized)) {
        return { rows: [makeFakeOrgRow(orgId)], rowCount: 1 };
      }
      if (/SELECT \* FROM public\.organizations/i.test(normalized)) {
        return { rows: [makeFakeOrgRow(orgId)], rowCount: 1 };
      }
      if (/INSERT INTO public\.api_consumers/i.test(normalized)) {
        return { rows: [makeFakeConsumerRow(consumerId, orgId, 'live')], rowCount: 1 };
      }
      if (/SELECT \* FROM public\.api_consumers/i.test(normalized)) {
        return { rows: [makeFakeConsumerRow(consumerId, orgId, 'live')], rowCount: 1 };
      }
      if (/INSERT INTO public\.api_credentials/i.test(normalized)) {
        return { rows: [makeFakeCredentialRow({ id: credId, organization_id: orgId, consumer_id: consumerId })], rowCount: 1 };
      }
      if (/SELECT \* FROM public\.api_credentials/i.test(normalized)) {
        return { rows: [makeFakeCredentialRow({ id: credId, organization_id: orgId, consumer_id: consumerId })], rowCount: 1 };
      }
      if (/UPDATE public\.api_credentials/i.test(normalized)) {
        return { rows: [makeFakeCredentialRow({ id: credId, organization_id: orgId, consumer_id: consumerId, status: 'revoked', revoked_at: new Date().toISOString() })], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
    transaction: async <T>(fn: (client: { query: (sql: string) => Promise<unknown> }) => Promise<T>) => {
      txCount += 1;
      return fn({ query: adminAdapter.query });
    },
  };

  const store = new PostgresApiCredentialStore({
    gatewayAdapter: gatewayAdapter as never,
    adminAdapter: adminAdapter as never,
    enforceGatewayRoleVerification: true,
    getEnv: () => baseEnv(),
  });

  // Control-plane operations must touch ONLY adminAdapter
  const org = await store.createOrganization({ slug: 'alpha-org', name: 'Alpha Organization' });
  assert.equal(org.id, orgId);
  assert.equal((await store.getOrganizationById(orgId))?.id, orgId);
  const con = await store.createConsumer({ organizationId: orgId, name: 'consumer-live', environment: 'live' });
  assert.equal(con.id, consumerId);
  assert.equal((await store.getConsumerById(orgId, consumerId))?.id, consumerId);
  const issued = await store.issueCredential({ organizationId: orgId, consumerId, env: baseEnv() });
  assert.ok(issued.apiKey.startsWith('veriq_live_'));
  const rotated = await store.rotateCredential({ organizationId: orgId, credentialId: credId, env: baseEnv() });
  assert.ok(rotated.issued.apiKey.startsWith('veriq_live_'));
  assert.equal(txCount, 1);
  const revoked = await store.revokeCredential({ organizationId: orgId, credentialId: credId, reason: 'compromised' });
  assert.equal(revoked.status, 'revoked');
  assert.equal((await store.getCredentialById(orgId, credId))?.id, credId);
  assert.equal((await store.listCredentials(orgId)).length, 1);

  assert.equal(gwQueries.length, 0, 'Control-plane operations must never touch gatewayAdapter');
  assert.ok(adminQueries.length >= 9);

  // Gateway operations must touch ONLY gatewayAdapter and verify role identity first
  const adminCountBeforeGw = adminQueries.length;
  await store.findAuthRecordByPublicKeyId('ABCDEF123456');
  await store.touchCredentialLastUsedAt(credId, new Date().toISOString());
  assert.equal(adminQueries.length, adminCountBeforeGw, 'Gateway operations must never touch adminAdapter');
  assert.match(gwQueries[0], /SELECT current_user AS current_user/i);
  assert.match(gwQueries[1], /FROM public\.api_credentials c/i);
  assert.match(gwQueries[2], /^UPDATE public\.api_credentials SET last_used_at = \$2::timestamptz WHERE id = \$1::uuid;$/i);
});

test('Gateway role identity verification rejects privileged and mismatched PostgreSQL roles', async () => {
  const okAdapter = {
    query: async () => ({
      rows: [{ current_user: 'veriq_api_gateway', session_user: 'veriq_api_gateway' }],
      rowCount: 1,
    }),
  };
  const verified = await verifyPostgresGatewayRoleIdentity(okAdapter as never);
  assert.equal(verified.verified, true);
  assert.equal(verified.currentUser, 'veriq_api_gateway');

  for (const badRole of ['neondb_owner', 'postgres', 'veriq_api_admin', 'veriq_api_history', 'veriq_crawler_rw', 'some_other_role']) {
    const badAdapter = {
      query: async () => ({
        rows: [{ current_user: badRole, session_user: badRole }],
        rowCount: 1,
      }),
    };
    await assert.rejects(
      () => verifyPostgresGatewayRoleIdentity(badAdapter as never),
      ApiGatewayRoleError
    );
  }

  // SET ROLE spoofing where session_user is privileged must also fail closed
  const spoofedAdapter = {
    query: async () => ({
      rows: [{ current_user: 'veriq_api_gateway', session_user: 'neondb_owner' }],
      rowCount: 1,
    }),
  };
  await assert.rejects(
    () => verifyPostgresGatewayRoleIdentity(spoofedAdapter as never),
    ApiGatewayRoleError
  );
});

test('Control-plane mutation error handling: rollback on rotate failure, 23505 conflict mapping, and secret redaction', async () => {
  const orgId = generateUuidV7();
  const credId = generateUuidV7();
  const consumerId = generateUuidV7();
  let rolledBack = false;

  const failingAdmin = {
    query: async (sql: string) => {
      if (/INSERT INTO public\.organizations/i.test(sql)) {
        const err = new Error('duplicate key value violates unique constraint') as Error & { code?: string };
        err.code = '23505';
        throw err;
      }
      if (/INSERT INTO public\.api_consumers/i.test(sql)) {
        throw new Error(`connection failed for ${CP_DSN} with pepper=${TEST_PEPPER}`);
      }
      if (/SELECT \* FROM public\.api_consumers/i.test(sql)) {
        return { rows: [makeFakeConsumerRow(consumerId, orgId, 'live', 'disabled')], rowCount: 1 };
      }
      if (/SELECT \* FROM public\.api_credentials/i.test(sql)) {
        return { rows: [makeFakeCredentialRow({ id: credId, organization_id: orgId, status: 'revoked', revoked_at: new Date().toISOString() })], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
    transaction: async <T>(fn: (client: { query: (sql: string) => Promise<unknown> }) => Promise<T>) => {
      try {
        return await fn({
          query: async (sql: string) => {
            if (/SELECT \* FROM public\.api_credentials/i.test(sql)) {
              return { rows: [makeFakeCredentialRow({ id: credId, organization_id: orgId, consumer_id: consumerId })], rowCount: 1 };
            }
            if (/UPDATE public\.api_credentials/i.test(sql)) {
              return { rows: [makeFakeCredentialRow({ id: credId, organization_id: orgId, status: 'rotating' })], rowCount: 1 };
            }
            throw new Error(`insert exploded: ${GW_DSN} api_key=veriq_live_SECRET123456.supersecretvalue`);
          },
        });
      } catch (err) {
        rolledBack = true;
        throw err;
      }
    },
  };

  const store = new PostgresApiCredentialStore({
    adminAdapter: failingAdmin as never,
    getEnv: () => baseEnv(),
  });

  // 23505 maps to ConflictError
  await assert.rejects(
    () => store.createOrganization({ slug: 'dup-org', name: 'Duplicate Org' }),
    (err: { code?: string }) => err.code === 'ORGANIZATION_SLUG_CONFLICT'
  );

  // Raw DSN password and pepper are redacted from control-plane errors
  await assert.rejects(
    () => store.createConsumer({ organizationId: orgId, name: 'leaky', environment: 'live' }),
    (err: Error) => {
      assert.equal(err.message.includes(SECRET_ADMIN_PW), false);
      assert.equal(err.message.includes(TEST_PEPPER), false);
      return true;
    }
  );

  // Issuing for disabled consumer fails closed
  await assert.rejects(
    () => store.issueCredential({ organizationId: orgId, consumerId, env: baseEnv() }),
    (err: { code?: string }) => err.code === 'API_CONSUMER_DISABLED'
  );

  // Rotation runs inside transaction, rolls back on INSERT failure, and redacts secrets
  await assert.rejects(
    () => store.rotateCredential({ organizationId: orgId, credentialId: credId, env: baseEnv() }),
    (err: Error) => {
      assert.equal(rolledBack, true);
      assert.equal(err.message.includes(SECRET_GW_PW), false);
      assert.equal(err.message.includes('supersecretvalue'), false);
      return true;
    }
  );
});

test('createVeriqApp never binds generic options.postgresAdapter to external API gateway/control-plane stores', async () => {
  const genericQueries: string[] = [];
  const genericAdapter = {
    query: async (sql: string) => {
      genericQueries.push(sql);
      return { rows: [], rowCount: 0 };
    },
    healthCheck: async () => true,
  };

  const env = baseEnv({
    DATABASE_URL: GENERIC_DSN,
    ALLOW_INSECURE_DEV_COOKIES: 'true',
  });

  const { apiCredentialStore, tenantEvidenceStore, app } = await createVeriqApp({
    postgresAdapter: genericAdapter as never,
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    getEnv: () => env,
  });

  assert.equal(apiCredentialStore instanceof PostgresApiCredentialStore, true);
  assert.equal((apiCredentialStore as PostgresApiCredentialStore).isGatewayConfigured(), false);
  assert.equal((apiCredentialStore as PostgresApiCredentialStore).isAdminConfigured(), false);
  assert.equal(tenantEvidenceStore instanceof PostgresTenantEvidenceStore, true);
  assert.equal(tenantEvidenceStore.isConfigured(), false);
  assert.equal(genericQueries.length, 0);

  // Browser session path remains healthy; admin lifecycle fails closed cleanly (no DATABASE_URL fallback)
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = (server.address() as AddressInfo).port;
    const { token } = await signAdminToken('veriq-admin', 'crawler_admin', TEST_JWT_SECRET, 300);
    const res = await fetch(`http://127.0.0.1:${port}/api/admin/api-tenants/organizations`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ slug: 'must-fail-closed', name: 'Must Fail Closed' }),
    });
    assert.equal(res.status, 503);
    const bodyText = await res.text();
    assert.equal(bodyText.includes(SECRET_GENERIC_PW), false);

    // Invalid API key on /api/v1 still fails closed with 401
    const badKey = await fetch(`http://127.0.0.1:${port}/api/v1/evidence/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': 'veriq_live_UNKNOWN12345.badsecretbadsecretbadsecretbadsecret',
      },
      body: JSON.stringify({ claim: 'Test claim' }),
    });
    assert.ok(badKey.status === 401 || badKey.status === 503);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Rate limiter backend interface, honest non-distributed status, tenant/env isolation, and admin RBAC permission hook', async () => {
  const defaultLimiter = createTenantRateLimiter();
  assert.deepEqual(defaultLimiter.getBackendInfo(), {
    kind: 'memory',
    distributed: false,
    distributedEnforcementStatus: 'PENDING_SHARED_BACKEND',
  });

  const defaultMeter = createApiUsageMeter();
  assert.deepEqual(defaultMeter.getBackendInfo(), {
    kind: 'memory',
    distributed: false,
    distributedEnforcementStatus: 'PENDING_SHARED_BACKEND',
  });

  // Verify strict tenant + environment bucket isolation in default limiter
  const orgA = generateUuidV7();
  const orgB = generateUuidV7();
  const aTest = makePrincipal({ organizationId: orgA, environment: 'test', rateLimitRpm: 2, burstLimit: 2 });
  const aLive = makePrincipal({ organizationId: orgA, environment: 'live', rateLimitRpm: 2, burstLimit: 2 });
  const bTest = makePrincipal({ organizationId: orgB, environment: 'test', rateLimitRpm: 2, burstLimit: 2 });

  // test env defaults to 0.5x multiplier -> rpm 1 for rateLimitRpm=2
  assert.equal(defaultLimiter.checkAndAcquire(aTest).allowed, true);
  assert.equal(defaultLimiter.checkAndAcquire(aTest).allowed, false);
  assert.equal(defaultLimiter.checkAndAcquire(aLive).allowed, true);
  assert.equal(defaultLimiter.checkAndAcquire(bTest).allowed, true);

  // Verify pluggable TenantRateLimitBackend contract
  const seenKeys: string[] = [];
  const customBackend: TenantRateLimitBackend = {
    getBackendInfo: () => ({
      kind: 'external',
      distributed: true,
      distributedEnforcementStatus: 'ACTIVE_SHARED_BACKEND',
    }),
    checkAndAcquire: async (bucketKey, limits) => {
      seenKeys.push(bucketKey);
      return {
        allowed: true,
        limit: limits.rpm,
        remaining: limits.rpm - 1,
        resetAtIso: new Date(Date.now() + 60_000).toISOString(),
        retryAfterSec: 0,
        release: () => {},
      };
    },
  };
  const pluggedLimiter = createTenantRateLimiter({ backend: customBackend });
  assert.equal(pluggedLimiter.getBackendInfo().kind, 'external');
  assert.equal((await pluggedLimiter.checkAndAcquireAsync(aLive)).allowed, true);
  assert.deepEqual(seenKeys, [`${orgA}:live`]);

  // Verify RBAC permission hook fails closed while preserving crawler_admin JWT auth
  assert.equal(API_CONTROL_PLANE_RBAC_STATUS, 'PENDING_DEDICATED_API_ADMIN_ROLE');
  const app = express();
  app.use(express.json());
  const credStore = new SqliteApiCredentialStore(':memory:');
  const env = baseEnv({ VERIQ_STORAGE_BACKEND: 'sqlite' });
  app.use(
    '/api/admin/api-tenants',
    createApiCredentialAdminRouter({
      adminStore: createPhase2Store({ sqlitePath: ':memory:', getEnv: () => env }),
      credentialStore: credStore,
      getEnv: () => env,
      authorizePermission: (_req, permission) => permission === 'api:usage:read',
    })
  );
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = (server.address() as AddressInfo).port;
    const { token } = await signAdminToken('veriq-admin', 'crawler_admin', TEST_JWT_SECRET, 300);

    const denied = await fetch(`http://127.0.0.1:${port}/api/admin/api-tenants/organizations`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ slug: 'rbac-blocked', name: 'RBAC Blocked' }),
    });
    assert.equal(denied.status, 403);
    assert.equal((await denied.json()).code, 'API_CONTROL_PLANE_PERMISSION_DENIED');

    const allowed = await fetch(`http://127.0.0.1:${port}/api/admin/api-tenants/organizations/${orgA}/usage`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(allowed.status, 200);
    assert.equal((await allowed.json()).data.billingStatus, 'PENDING');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('createApiCredentialStore and createTenantEvidenceStore do not silently select Postgres from generic DATABASE_URL alone', () => {
  const env = baseEnv({
    VERIQ_STORAGE_BACKEND: '',
    DATABASE_URL: GENERIC_DSN,
  });
  const credStore = createApiCredentialStore({ getEnv: () => env, sqlitePath: ':memory:' });
  assert.equal(credStore.backend, 'sqlite');
  const evidenceStore = createTenantEvidenceStore({ getEnv: () => env, sqlitePath: ':memory:' });
  assert.equal(evidenceStore.backend, 'sqlite');
});
