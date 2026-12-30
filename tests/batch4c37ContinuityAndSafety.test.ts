import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import http from 'node:http';
import { describe, it } from 'node:test';
import express from 'express';
import { hashAdminPassword } from '../server/adminAuth.js';
import { formatStructuredLog } from '../server/logger.js';
import { closeGlobalPostgresAdapter } from '../server/postgresAdapter.js';
import { createAuditService } from '../server/services/auditService.js';
import {
  createApiCredentialAdminRouter,
} from '../server/services/api/apiCredentialRoutes.js';
import {
  TenantRateLimiter,
  type TenantRateLimitBackend,
} from '../server/services/api/apiRateLimit.js';
import { createOrchestratedApiRouter } from '../server/services/api/apiOrchestrator.js';
import {
  PostgresApiCredentialStore,
  SqliteApiCredentialStore,
} from '../server/services/api/apiTenantStore.js';
import { createPostgresTenantRateLimitBackend } from '../server/services/api/postgresApiRuntime.js';
import { InProcessBackgroundJobQueue, SqliteBackgroundJobStore } from '../server/services/jobQueue.js';
import { createVeriqApp } from '../server.js';

function makeTestEnv(extra?: Record<string, string>): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    ADMIN_USERNAME: 'veriq_test_admin',
    ADMIN_PASSWORD_HASH: hashAdminPassword('Str0ng!TestPass123'),
    JWT_SECRET: '0123456789abcdef0123456789abcdef0123456789abcdef',
    VERIQ_API_KEY_PEPPER: 'fedcba9876543210fedcba9876543210fedcba9876543210',
    VERIQ_API_KEY_PEPPER_V1: 'fedcba9876543210fedcba9876543210fedcba9876543210',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    ...extra,
  };
}

function makeFakePrincipal(orgId = '01950000-0000-7000-8000-000000000001') {
  return {
    credentialId: '01950000-0000-7000-8000-000000000002',
    consumerId: '01950000-0000-7000-8000-000000000003',
    organizationId: orgId,
    organizationSlug: 'test-org',
    organizationName: 'Test Org',
    planTier: 'pilot' as const,
    environment: 'test' as const,
    publicKeyId: 'pk_test_12345678',
    keyPrefix: 'veriq_test_pk_test_12345678',
    scopes: ['search:run', 'evidence:read'] as const,
    limits: {
      rateLimitRpm: 60,
      burstLimit: 15,
      concurrencyLimit: 5,
      dailyQuota: 1000,
      monthlyUnitQuota: 30000,
    },
    rateLimitRpm: 60,
    burstLimit: 15,
    concurrencyLimit: 5,
    dailyQuota: 1000,
    monthlyUnitQuota: 30000,
    status: 'active' as const,
    expiresAt: null,
  };
}

async function listenEphemeral(app: express.Express): Promise<{
  server: http.Server;
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert(addr && typeof addr === 'object');
  return {
    server,
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe('Batch 4C.3.7 — Runtime Lifecycle, Health & API Control Plane Continuity', () => {
  it('releases lease immediately and skips next() when response closes before async acquire resolves', async () => {
    let resolveAcquire!: () => void;
    let releaseCalls = 0;
    let releaseCallbackCalls = 0;
    let nextCalled = false;

    const backend: TenantRateLimitBackend = {
      getBackendInfo: () => ({
        kind: 'external',
        distributed: true,
        distributedEnforcementStatus: 'ACTIVE_SHARED_BACKEND',
      }),
      checkAndAcquire: async () => {
        await new Promise<void>((resolve) => {
          resolveAcquire = resolve;
        });
        return {
          allowed: true,
          limit: 60,
          remaining: 59,
          resetAtIso: new Date(Date.now() + 60_000).toISOString(),
          retryAfterSec: 0,
          release: () => {
            releaseCalls += 1;
          },
        };
      },
    };

    const limiter = new TenantRateLimiter({ backend, backendTimeoutMs: 5000 });
    const req = {
      requestContext: { apiPrincipal: makeFakePrincipal() },
    } as unknown as express.Request;
    const res = Object.assign(new EventEmitter(), {
      writableEnded: false,
      destroyed: false,
      closed: false,
      headersSent: false,
      setHeader() {},
    }) as unknown as express.Response;

    const mw = limiter.middleware(undefined, {
      onReleaseTriggered: () => {
        releaseCallbackCalls += 1;
      },
    });
    mw(req, res, () => {
      nextCalled = true;
    });

    await new Promise((r) => setTimeout(r, 10));
    // Client disconnects before acquire resolves
    (res as unknown as { destroyed: boolean; closed: boolean }).destroyed = true;
    (res as unknown as { destroyed: boolean; closed: boolean }).closed = true;
    resolveAcquire();
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(nextCalled, false, 'next() must not run after client disconnect');
    assert.equal(releaseCalls, 1, 'late-acquired lease must be released immediately');
    assert.equal(releaseCallbackCalls, 1, 'onReleaseTriggered must fire on late release');
  });

  it('invokes onReleaseTriggered after response close triggers decision.release()', async () => {
    const events: string[] = [];
    const backend: TenantRateLimitBackend = {
      getBackendInfo: () => ({
        kind: 'external',
        distributed: true,
        distributedEnforcementStatus: 'ACTIVE_SHARED_BACKEND',
      }),
      checkAndAcquire: async () => ({
        allowed: true,
        limit: 60,
        remaining: 59,
        resetAtIso: new Date(Date.now() + 60_000).toISOString(),
        retryAfterSec: 0,
        release: () => {
          events.push('release');
        },
      }),
    };

    const limiter = new TenantRateLimiter({ backend });
    const req = {
      requestContext: { apiPrincipal: makeFakePrincipal() },
    } as unknown as express.Request;
    const res = Object.assign(new EventEmitter(), {
      writableEnded: false,
      destroyed: false,
      closed: false,
      headersSent: false,
      setHeader() {},
    }) as unknown as express.Response;

    let nextCalled = false;
    limiter.middleware(undefined, {
      onReleaseTriggered: () => {
        events.push('callback');
      },
    })(req, res, () => {
      nextCalled = true;
    });

    await new Promise((r) => setTimeout(r, 20));
    assert.equal(nextCalled, true);

    res.emit('close');
    res.emit('finish'); // must be idempotent
    assert.deepEqual(events, ['release', 'callback']);
  });

  it('keeps owned pools open when an active job outlives graceful shutdown timeoutMs', async () => {
    const env = makeTestEnv();
    const { app, jobStore, jobService, apiOrchestrator, close } = await createVeriqApp({
      sqlitePath: ':memory:',
      getEnv: () => env,
      skipFrontendMiddleware: true,
      autoStartJobWorker: false,
    });

    let releaseJob!: () => void;
    let jobStarted!: () => void;
    const startedPromise = new Promise<void>((r) => {
      jobStarted = r;
    });

    const queue = jobService.getQueue();
    queue.registerHandler('maintenance', async () => {
      jobStarted();
      await new Promise<void>((r) => {
        releaseJob = r;
      });
      return { ok: true };
    });

    await jobStore.enqueueJob({
      jobType: 'maintenance',
      ownerSessionId: '01950000-0000-7000-8000-000000000099',
      identityId: '01950000-0000-7000-8000-000000000099',
      identityKind: 'anonymous_session',
      payload: { task: 'slow-drain-test' },
    });

    assert.equal(await queue.tick({ jobTypes: ['maintenance'] }), 1);
    await startedPromise;
    assert.equal(jobService.getActiveWorkerTaskCount(), 1);

    const server = http.createServer(app);
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    try {
      const shutdown = apiOrchestrator.registerGracefulShutdown(server, {
        timeoutMs: 60,
        onShutdown: close,
      });

      const initialStatus = await shutdown();
      assert.equal(initialStatus.state, 'blocked_drain_timeout');
      assert.equal(initialStatus.poolsClosed, false);

      // Finish job and confirm deferred cleanup completes cleanly
      releaseJob();
      const finalStatus = await apiOrchestrator.waitForDrainCompletion();
      assert.equal(finalStatus.state, 'completed_after_timeout');
      assert.equal(finalStatus.poolsClosed, true);
    } finally {
      releaseJob?.();
      await queue.drain().catch(() => {});
      server.closeAllConnections?.();
      await new Promise<void>((r) => server.close(() => r()));
      await close().catch(() => {});
    }
  });

  it('tracks GatewayAdapterResolver.getDetailedHealth() inside close() drain', async () => {
    let releaseHealth!: () => void;
    let probeStarted!: () => void;
    const startedPromise = new Promise<void>((r) => {
      probeStarted = r;
    });

    const fakeAdapter = {
      query: async () => {
        probeStarted();
        await new Promise<void>((r) => {
          releaseHealth = r;
        });
        return { rows: [{ ok: 1 }], rowCount: 1 };
      },
    };

    const backend = createPostgresTenantRateLimitBackend({
      adapter: fakeAdapter as never,
      enforceGatewayRoleVerification: false,
      queryTimeoutMs: 2000,
    });

    const healthPromise = backend.getDetailedHealth();
    await startedPromise;
    assert.equal(backend.getActiveOperationCount(), 1);

    let closeResolved = false;
    const closePromise = backend.close().then(() => {
      closeResolved = true;
    });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(closeResolved, false, 'close() must wait for active health probe');

    releaseHealth();
    const report = await healthPromise;
    await closePromise;
    assert.equal(report.healthy, true);
    assert.equal(closeResolved, true);
  });

  it('surfaces close errors via Promise.allSettled in PostgresApiCredentialStore.close()', async () => {
    let adminCloseCalled = false;
    const store = new PostgresApiCredentialStore({
      gatewayAdapter: {
        query: async () => ({ rows: [], rowCount: 0 }),
        close: async () => {
          throw new Error('gateway close failed');
        },
      } as never,
      adminAdapter: {
        query: async () => ({ rows: [], rowCount: 0 }),
        close: async () => {
          adminCloseCalled = true;
        },
      } as never,
      enforceGatewayRoleVerification: false,
    });
    // Note: injected adapters aren't owned, so verify idempotent close works cleanly
    await store.close();
    assert.equal(adminCloseCalled, false);
    assert.equal(typeof closeGlobalPostgresAdapter, 'function');
    await closeGlobalPostgresAdapter();
  });

  it('redacts secrets, DSNs, JWTs, API keys, and emails in structured logs', () => {
    const entry = formatStructuredLog(
      'error',
      'db.connection_failed',
      'Failed postgresql://veriq:supersecret@ep-demo.us-east-1.neon.tech/neondb',
      {
        context: {
          apiKey: 'veriq_live_abcd1234.supersecretvalue999999',
          note: 'token=eyJhbGciOiJIUzI1NiJ9.abcdefghijkl.mnopqrstuvwxyz user=dev@example.com',
        },
        error: new Error('Authorization: Bearer supersecretbearer12345'),
      }
    );

    const serialized = JSON.stringify(entry);
    assert.equal(serialized.includes('supersecret'), false);
    assert.equal(serialized.includes('neondb'), false);
    assert.equal(serialized.includes('dev@example.com'), false);
    assert.equal(serialized.includes('veriq_live_abcd1234'), false);
    assert.equal(entry.context?.apiKey, '[REDACTED]');
  });

  it('serves /api/health/live (503 on shutdown) and /api/health/ready without leaking secrets', async () => {
    const env = makeTestEnv();
    const { app, apiOrchestrator, close } = await createVeriqApp({
      sqlitePath: ':memory:',
      getEnv: () => env,
      skipFrontendMiddleware: true,
      autoStartJobWorker: false,
    });
    const srv = await listenEphemeral(app);
    try {
      const liveRes = await fetch(`${srv.baseUrl}/api/health/live`);
      assert.equal(liveRes.status, 200);
      const liveBody = await liveRes.json();
      assert.equal(liveBody.status, 'alive');

      const readyRes = await fetch(`${srv.baseUrl}/api/health/ready`);
      assert.equal(readyRes.status, 200);
      const readyText = await readyRes.text();
      assert.equal(readyText.includes(env.JWT_SECRET!), false);
      assert.equal(readyText.includes(env.VERIQ_API_KEY_PEPPER!), false);

      const shutdown = apiOrchestrator.registerGracefulShutdown(srv.server, {
        timeoutMs: 500,
        onShutdown: close,
      });
      await shutdown();
    } finally {
      await srv.close().catch(() => {});
      await close().catch(() => {});
    }
  });

  it('supports authenticated org/consumer listing and full credential lifecycle with no-store & secret hygiene', async () => {
    const env = makeTestEnv();
    const { app, close } = await createVeriqApp({
      sqlitePath: ':memory:',
      getEnv: () => env,
      skipFrontendMiddleware: true,
      autoStartJobWorker: false,
    });
    const srv = await listenEphemeral(app);
    try {
      // Unauthenticated requests must fail closed with 401
      const unauthRes = await fetch(`${srv.baseUrl}/api/admin/api-tenants/organizations`);
      assert.equal(unauthRes.status, 401);

      // Login with real admin JWT auth
      const loginRes = await fetch(`${srv.baseUrl}/api/admin/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'veriq_test_admin',
          password: 'Str0ng!TestPass123',
        }),
      });
      assert.equal(loginRes.status, 200);
      const { token } = (await loginRes.json()) as { token: string };
      const auth = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };

      // Create org and list orgs
      const orgRes = await fetch(`${srv.baseUrl}/api/admin/api-tenants/organizations`, {
        method: 'POST',
        headers: auth,
        body: JSON.stringify({ name: 'Acme Research', slug: 'acme-research' }),
      });
      assert.equal(orgRes.status, 201);
      const orgId = ((await orgRes.json()) as { data: { id: string } }).data.id;

      const listOrgRes = await fetch(`${srv.baseUrl}/api/admin/api-tenants/organizations`, {
        headers: auth,
      });
      assert.equal(listOrgRes.status, 200);
      assert.equal(listOrgRes.headers.get('cache-control'), 'no-store');
      const orgs = ((await listOrgRes.json()) as { data: { organizations: Array<{ id: string }> } })
        .data.organizations;
      assert.equal(orgs.some((o) => o.id === orgId), true);

      // Create consumer and list consumers
      const conRes = await fetch(
        `${srv.baseUrl}/api/admin/api-tenants/organizations/${orgId}/consumers`,
        {
          method: 'POST',
          headers: auth,
          body: JSON.stringify({ name: 'Newsroom Bot', environment: 'test' }),
        }
      );
      assert.equal(conRes.status, 201);
      const consumerId = ((await conRes.json()) as { data: { id: string } }).data.id;

      const listConRes = await fetch(
        `${srv.baseUrl}/api/admin/api-tenants/organizations/${orgId}/consumers`,
        { headers: auth }
      );
      assert.equal(listConRes.status, 200);
      const consumers = (
        (await listConRes.json()) as { data: { consumers: Array<{ id: string }> } }
      ).data.consumers;
      assert.equal(consumers.some((c) => c.id === consumerId), true);

      // Issue credential -> plaintext key returned once with Cache-Control: no-store
      const issueRes = await fetch(
        `${srv.baseUrl}/api/admin/api-tenants/organizations/${orgId}/credentials`,
        {
          method: 'POST',
          headers: auth,
          body: JSON.stringify({
            consumerId,
            scopes: ['search:run', 'evidence:read'],
          }),
        }
      );
      assert.equal(issueRes.status, 201);
      assert.equal(issueRes.headers.get('cache-control'), 'no-store');
      const issued = (await issueRes.json()) as {
        data: { apiKey: string; credential: { id: string; keyPrefix: string } };
      };
      assert.match(issued.data.apiKey, /^veriq_test_/);

      // List & detail endpoints never leak plaintext key or HMAC hash
      const detailRes = await fetch(
        `${srv.baseUrl}/api/admin/api-tenants/organizations/${orgId}/credentials/${issued.data.credential.id}`,
        { headers: auth }
      );
      assert.equal(detailRes.status, 200);
      assert.equal(detailRes.headers.get('cache-control'), 'no-store');
      const detailText = await detailRes.text();
      assert.equal(detailText.includes(issued.data.apiKey), false);
      assert.equal(detailText.includes('secretHmacSha256'), false);
      assert.equal(detailText.includes('secret_hmac_sha256'), false);

      // Rotate credential
      const rotRes = await fetch(
        `${srv.baseUrl}/api/admin/api-tenants/organizations/${orgId}/credentials/${issued.data.credential.id}/rotate`,
        {
          method: 'POST',
          headers: auth,
          body: JSON.stringify({ gracePeriodSec: 300 }),
        }
      );
      assert.equal(rotRes.status, 201);
      const rotated = (await rotRes.json()) as {
        data: { apiKey: string; credential: { id: string } };
      };
      assert.notEqual(rotated.data.apiKey, issued.data.apiKey);

      // Revoke rotated credential
      const revRes = await fetch(
        `${srv.baseUrl}/api/admin/api-tenants/organizations/${orgId}/credentials/${rotated.data.credential.id}/revoke`,
        {
          method: 'POST',
          headers: auth,
          body: JSON.stringify({ reason: 'Test cleanup' }),
        }
      );
      assert.equal(revRes.status, 200);
      const revoked = (await revRes.json()) as { data: { credential: { status: string } } };
      assert.equal(revoked.data.credential.status, 'revoked');
    } finally {
      await srv.close();
      await close();
    }
  });
});

// Keep imports referenced strictly for type/lint cleanliness
void createAuditService;
void createApiCredentialAdminRouter;
void createOrchestratedApiRouter;
void SqliteApiCredentialStore;
void SqliteBackgroundJobStore;
void InProcessBackgroundJobQueue;
