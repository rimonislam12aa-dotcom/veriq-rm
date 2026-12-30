import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { describe, it } from 'node:test';
import express from 'express';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import {
  connectVerifiedLiveNeonAdapter,
  NeonBranchGuardError,
  validateLiveNeonTarget,
  type ValidatedLiveNeonTarget,
} from '../server/services/neonBranchGuard.js';
import { createOrganizationMembershipService } from '../server/services/organizationMembershipService.js';
import {
  computeApiKeyHmac,
  parseApiKeyString,
  resolveApiKeyPepper,
} from '../server/services/api/apiAuth.js';
import { ConflictError } from '../server/services/api/apiError.js';
import { resolveApiControlPlaneDsn } from '../server/services/api/apiTenantStore.js';
import {
  createUserApiKeysRouter,
  createUserAuthRouter,
} from '../server/services/api/userApiKeyRoutes.js';
import {
  createUserAuthService,
  USER_AUTH_COOKIE_NAME,
} from '../server/services/userAuthService.js';
import {
  CONTROL_PLANE_DEFAULT_REQUIRED_DB_ROLE,
  PostgresUserIdentityStore,
  resolveControlPlaneRequiredDbRole,
} from '../server/services/userIdentityStore.js';

/**
 * Opt-in LIVE PostgreSQL integration suite for Batch 4C.3.10 + 4C.3.12
 * (End-User Auth, Sessions, RBAC, Owned API Keys & Role 008 Control-Plane Store).
 *
 * Strictly skipped unless BOTH:
 *   VERIQ_CONTROL_PLANE_LIVE_TESTS=1
 *   VERIQ_CONTROL_PLANE_LIVE_TEST_CONFIRM=RUN_CONTROL_PLANE_NEON_TEST
 * are explicitly set for an isolated Neon `migration-test` branch.
 *
 * Required env vars when live tests are enabled:
 *   VERIQ_API_CONTROL_PLANE_DATABASE_URL     Dedicated veriq_api_control_plane DSN (direct, sslmode=verify-full)
 *   VERIQ_API_CONTROL_PLANE_REQUIRED_DB_ROLE Must be "veriq_api_control_plane"
 *   VERIQ_API_KEY_PEPPER                     32+ char non-placeholder API key HMAC pepper
 *   VERIQ_HISTORY_LIVE_ALLOWED_HOST          Exact approved bare hostname of Neon migration-test
 *   VERIQ_HISTORY_LIVE_BLOCKED_HOSTS         Comma-separated Production/blocked bare hostnames
 *   VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID Expected server-reported neon.project_id
 *   VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID  Expected server-reported neon.branch_id
 */

export const CONTROL_PLANE_LIVE_CONFIRM_TOKEN = 'RUN_CONTROL_PLANE_NEON_TEST';

export const FORBIDDEN_CONTROL_PLANE_TEST_ROLES = new Set<string>([
  'postgres',
  'neondb_owner',
  'neon_superuser',
  'veriq_admin',
  'veriq_api_admin',
  'veriq_api_gateway',
  'veriq_api_ro',
  'veriq_crawler_rw',
  'veriq_api_history',
  'veriq_backup_ro',
]);

export function validateControlPlaneLiveTestEnv(
  env: NodeJS.ProcessEnv = process.env
): {
  dsn: string;
  requiredRole: string;
  target: ValidatedLiveNeonTarget;
} {
  const confirm = (env.VERIQ_CONTROL_PLANE_LIVE_TEST_CONFIRM ?? '').trim();
  if (confirm !== CONTROL_PLANE_LIVE_CONFIRM_TOKEN) {
    throw new NeonBranchGuardError(
      `Control-plane live test blocked: VERIQ_CONTROL_PLANE_LIVE_TEST_CONFIRM must equal "${CONTROL_PLANE_LIVE_CONFIRM_TOKEN}".`
    );
  }

  const requiredRoleRaw = (env.VERIQ_API_CONTROL_PLANE_REQUIRED_DB_ROLE ?? '').trim();
  if (requiredRoleRaw !== CONTROL_PLANE_DEFAULT_REQUIRED_DB_ROLE) {
    throw new NeonBranchGuardError(
      `Control-plane live test blocked: VERIQ_API_CONTROL_PLANE_REQUIRED_DB_ROLE must explicitly equal "${CONTROL_PLANE_DEFAULT_REQUIRED_DB_ROLE}".`
    );
  }
  const requiredRole = resolveControlPlaneRequiredDbRole(env);

  let dsn: string | null = null;
  try {
    dsn = resolveApiControlPlaneDsn(env);
  } catch (err) {
    throw new NeonBranchGuardError(
      err instanceof Error ? err.message : 'Invalid VERIQ_API_CONTROL_PLANE_DATABASE_URL.'
    );
  }
  if (!dsn) {
    throw new NeonBranchGuardError(
      'Control-plane live test blocked: VERIQ_API_CONTROL_PLANE_DATABASE_URL is mandatory (DATABASE_URL fallback is disabled).'
    );
  }

  const pepper = (env.VERIQ_API_KEY_PEPPER ?? '').trim();
  if (
    pepper.length < 32 ||
    /(?:change_me|your_|my_|placeholder|example_pepper|default_pepper|todo)/i.test(pepper)
  ) {
    throw new NeonBranchGuardError(
      'Control-plane live test blocked: VERIQ_API_KEY_PEPPER must be a 32+ character non-placeholder secret.'
    );
  }

  const target = validateLiveNeonTarget({
    dsn,
    dsnLabel: 'VERIQ_API_CONTROL_PLANE_DATABASE_URL',
    requireDirect: true,
    expectedUsername: requiredRole,
    forbiddenUsernames: FORBIDDEN_CONTROL_PLANE_TEST_ROLES,
    env,
  });

  return { dsn, requiredRole, target };
}

function makeOfflineGuardEnv(overrides?: Record<string, string | undefined>): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'production',
    VERIQ_CONTROL_PLANE_LIVE_TEST_CONFIRM: CONTROL_PLANE_LIVE_CONFIRM_TOKEN,
    VERIQ_API_CONTROL_PLANE_REQUIRED_DB_ROLE: CONTROL_PLANE_DEFAULT_REQUIRED_DB_ROLE,
    VERIQ_API_CONTROL_PLANE_DATABASE_URL:
      'postgresql://veriq_api_control_plane:veriq_test_placeholder@ep-test-branch.us-east-1.aws.neon.tech/veriq_test?sslmode=verify-full',
    VERIQ_API_KEY_PEPPER: 'veriq_test_pepper_for_offline_guard_validation_min_32_chars',
    VERIQ_HISTORY_LIVE_ALLOWED_HOST: 'ep-test-branch.us-east-1.aws.neon.tech',
    VERIQ_HISTORY_LIVE_BLOCKED_HOSTS:
      'ep-prod-primary.us-east-1.aws.neon.tech,ep-prod-primary-pooler.us-east-1.aws.neon.tech',
    VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID: 'proj-migration-test-001',
    VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID: 'br-migration-test-001',
    ...overrides,
  };
}

function extractCookieValue(setCookieHeaders: string[], name: string): string | null {
  for (const header of setCookieHeaders) {
    const first = header.split(';')[0] ?? '';
    const eq = first.indexOf('=');
    if (eq <= 0) continue;
    if (first.slice(0, eq).trim() === name) {
      return decodeURIComponent(first.slice(eq + 1).trim());
    }
  }
  return null;
}

async function withServer(
  app: express.Express,
  fn: (baseUrl: string) => Promise<void>
): Promise<void> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function jsonReq(
  baseUrl: string,
  reqPath: string,
  options?: {
    method?: string;
    body?: unknown;
    headers?: Record<string, string>;
    cookie?: string;
  }
): Promise<{
  status: number;
  body: Record<string, unknown>;
  headers: Headers;
  setCookies: string[];
}> {
  const method = options?.method ?? 'GET';
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(method !== 'GET'
      ? { 'Content-Type': 'application/json', 'X-Requested-With': 'veriq-client' }
      : {}),
    ...(options?.headers ?? {}),
  };
  if (options?.cookie) {
    headers.Cookie = options.cookie;
  }
  const res = await fetch(`${baseUrl}${reqPath}`, {
    method,
    headers,
    body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const setCookies =
    typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : res.headers.get('set-cookie')
        ? [res.headers.get('set-cookie')!]
        : [];
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, body, headers: res.headers, setCookies };
}

describe('Batch 4C.3.12 Control-Plane Neon Migration-Test Fail-Closed Guards (Offline)', () => {
  it('accepts a valid isolated migration-test control-plane environment without connecting', () => {
    const validated = validateControlPlaneLiveTestEnv(makeOfflineGuardEnv());
    assert.equal(validated.requiredRole, 'veriq_api_control_plane');
    assert.equal(validated.target.hostname, 'ep-test-branch.us-east-1.aws.neon.tech');
    assert.equal(validated.target.expectedUsername, 'veriq_api_control_plane');
  });

  it('rejects missing confirmation, missing control-plane DSN, and DATABASE_URL/gateway fallback', () => {
    assert.throws(
      () =>
        validateControlPlaneLiveTestEnv(
          makeOfflineGuardEnv({ VERIQ_CONTROL_PLANE_LIVE_TEST_CONFIRM: '' })
        ),
      NeonBranchGuardError
    );

    assert.throws(
      () =>
        validateControlPlaneLiveTestEnv(
          makeOfflineGuardEnv({
            VERIQ_API_CONTROL_PLANE_DATABASE_URL: undefined,
            DATABASE_URL:
              'postgresql://neondb_owner:veriq_test_placeholder@ep-test-branch.us-east-1.aws.neon.tech/veriq_test?sslmode=verify-full',
          })
        ),
      NeonBranchGuardError
    );

    assert.throws(
      () =>
        validateControlPlaneLiveTestEnv(
          makeOfflineGuardEnv({
            VERIQ_API_GATEWAY_DATABASE_URL:
              'postgresql://veriq_api_control_plane:veriq_test_placeholder@ep-test-branch.us-east-1.aws.neon.tech/veriq_test?sslmode=verify-full',
          })
        ),
      NeonBranchGuardError
    );
  });

  it('rejects privileged roles, gateway role, pooler hostnames, blocked prod hosts, and insecure TLS', () => {
    for (const forbiddenRole of ['postgres', 'neondb_owner', 'veriq_api_gateway', 'veriq_api_history']) {
      assert.throws(
        () =>
          validateControlPlaneLiveTestEnv(
            makeOfflineGuardEnv({ VERIQ_API_CONTROL_PLANE_REQUIRED_DB_ROLE: forbiddenRole })
          ),
        NeonBranchGuardError
      );
      assert.throws(
        () =>
          validateControlPlaneLiveTestEnv(
            makeOfflineGuardEnv({
              VERIQ_API_CONTROL_PLANE_DATABASE_URL: `postgresql://${forbiddenRole}:veriq_test_placeholder@ep-test-branch.us-east-1.aws.neon.tech/veriq_test?sslmode=verify-full`,
            })
          ),
        NeonBranchGuardError
      );
    }

    // Reject Neon pooler hostname
    assert.throws(
      () =>
        validateControlPlaneLiveTestEnv(
          makeOfflineGuardEnv({
            VERIQ_HISTORY_LIVE_ALLOWED_HOST: 'ep-test-branch-pooler.us-east-1.aws.neon.tech',
            VERIQ_API_CONTROL_PLANE_DATABASE_URL:
              'postgresql://veriq_api_control_plane:veriq_test_placeholder@ep-test-branch-pooler.us-east-1.aws.neon.tech/veriq_test?sslmode=verify-full',
          })
        ),
      NeonBranchGuardError
    );

    // Reject Production host token or blocked host
    assert.throws(
      () =>
        validateControlPlaneLiveTestEnv(
          makeOfflineGuardEnv({
            VERIQ_API_CONTROL_PLANE_DATABASE_URL:
              'postgresql://veriq_api_control_plane:veriq_test_placeholder@ep-prod-primary.us-east-1.aws.neon.tech/veriq_prod?sslmode=verify-full',
          })
        ),
      NeonBranchGuardError
    );

    // Reject non-verify-full sslmode
    assert.throws(
      () =>
        validateControlPlaneLiveTestEnv(
          makeOfflineGuardEnv({
            VERIQ_API_CONTROL_PLANE_DATABASE_URL:
              'postgresql://veriq_api_control_plane:veriq_test_placeholder@ep-test-branch.us-east-1.aws.neon.tech/veriq_test?sslmode=require',
          })
        ),
      NeonBranchGuardError
    );
  });

  it('closes adapter and aborts before queries when Neon project/branch ID or role identity mismatches', async () => {
    let closedCount = 0;
    await assert.rejects(
      () =>
        connectVerifiedLiveNeonAdapter({
          dsn: 'postgresql://veriq_api_control_plane:veriq_test_placeholder@ep-test-branch.us-east-1.aws.neon.tech/veriq_test?sslmode=verify-full',
          dsnLabel: 'VERIQ_API_CONTROL_PLANE_DATABASE_URL',
          requireDirect: true,
          expectedUsername: 'veriq_api_control_plane',
          forbiddenUsernames: FORBIDDEN_CONTROL_PLANE_TEST_ROLES,
          env: makeOfflineGuardEnv(),
          createAdapter: () => ({
            query: async () => ({
              rows: [
                {
                  db_name: 'veriq_test',
                  schema_name: 'public',
                  db_user: 'veriq_api_control_plane',
                  neon_project_id: 'proj-migration-test-001',
                  neon_branch_id: 'br-WRONG-BRANCH',
                },
              ],
            }),
            close: async () => {
              closedCount += 1;
            },
          }),
        }),
      NeonBranchGuardError
    );
    assert.equal(closedCount, 1);
  });
});

const LIVE_ENABLED = process.env.VERIQ_CONTROL_PLANE_LIVE_TESTS === '1';

describe('Batch 4C.3.12 Control-Plane Live Neon Migration-Test Integration', {
  skip: LIVE_ENABLED
    ? false
    : 'Requires VERIQ_CONTROL_PLANE_LIVE_TESTS=1 against isolated Neon migration-test branch.',
}, () => {
  it('verifies Role 008 boundaries and executes end-to-end PostgreSQL user auth, RBAC, keys, and concurrency tests', async () => {
    const { dsn, target } = validateControlPlaneLiveTestEnv(process.env);
    const { adapter, identity } = await connectVerifiedLiveNeonAdapter<PostgresNodeAdapter>({
      dsn,
      dsnLabel: 'VERIQ_API_CONTROL_PLANE_DATABASE_URL',
      requireDirect: true,
      expectedUsername: CONTROL_PLANE_DEFAULT_REQUIRED_DB_ROLE,
      forbiddenUsernames: FORBIDDEN_CONTROL_PLANE_TEST_ROLES,
      env: process.env,
    });

    assert.equal(identity.databaseUser, 'veriq_api_control_plane');
    assert.equal(identity.schemaName, 'public');
    assert.equal(identity.neonProjectId, target.expectedNeonProjectId);
    assert.equal(identity.neonBranchId, target.expectedNeonBranchId);

    const store = new PostgresUserIdentityStore({
      adapter,
      enforceControlPlaneRoleVerification: true,
      expectedControlPlaneRole: 'veriq_api_control_plane',
      getEnv: () => process.env,
    });
    const authService = createUserAuthService({
      store,
      getEnv: () => process.env,
      loginRateLimitMax: 200,
      registerRateLimitMax: 200,
      lockoutMaxAttempts: 20,
    });
    const membershipService = createOrganizationMembershipService({ store });

    const app = express();
    app.use(express.json({ limit: '256kb' }));
    app.use('/api/auth', createUserAuthRouter({ authService }));
    app.use(
      '/api/me',
      createUserApiKeysRouter({
        authService,
        membershipService,
        store,
        getEnv: () => process.env,
      })
    );

    const createdUserIds: string[] = [];

    try {
      // 0. Live Role 008 negative privilege enforcement checks (SQLSTATE 42501 expected)
      const negativeChecks: Array<{ label: string; sql: string }> = [
        { label: 'DELETE public.users', sql: 'DELETE FROM public.users WHERE id = gen_random_uuid();' },
        {
          label: 'DELETE public.organizations',
          sql: 'DELETE FROM public.organizations WHERE id = gen_random_uuid();',
        },
        {
          label: 'UPDATE public.organizations',
          sql: "UPDATE public.organizations SET plan_tier = 'enterprise' WHERE id = gen_random_uuid();",
        },
        {
          label: 'UPDATE public.api_consumers',
          sql: "UPDATE public.api_consumers SET status = 'disabled' WHERE id = gen_random_uuid();",
        },
        {
          label: 'DELETE public.api_credentials',
          sql: 'DELETE FROM public.api_credentials WHERE id = gen_random_uuid();',
        },
        {
          label: 'UPDATE immutable secret_hmac_sha256',
          sql: "UPDATE public.api_credentials SET secret_hmac_sha256 = 'deadbeef' WHERE id = gen_random_uuid();",
        },
        { label: 'SELECT public.client_sessions', sql: 'SELECT COUNT(*) FROM public.client_sessions;' },
        { label: 'SELECT public.schema_migrations', sql: 'SELECT version FROM public.schema_migrations LIMIT 1;' },
      ];
      for (const check of negativeChecks) {
        await assert.rejects(
          () => adapter.query(check.sql),
          (err: unknown) => {
            const code = (err as { code?: string })?.code;
            assert.equal(code, '42501', `${check.label} should fail with SQLSTATE 42501 (got ${code})`);
            return true;
          }
        );
      }

      const nonce = crypto.randomUUID().slice(0, 8);
      const emailOwner = `cp-owner-${nonce}@example.test`;
      const emailDev = `cp-dev-${nonce}@example.test`;
      const emailViewer = `cp-viewer-${nonce}@example.test`;
      const emailMember = `cp-member-${nonce}@example.test`;
      const password = `StrongTestPass!${nonce}99`;

      await withServer(app, async (baseUrl) => {
        // 1. User registration & duplicate conflict
        const regOwner = await jsonReq(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: { email: emailOwner, password, displayName: 'Owner User' },
        });
        assert.equal(regOwner.status, 201);
        const ownerUser = (regOwner.body.data as { user: { id: string } }).user;
        createdUserIds.push(ownerUser.id);
        let ownerSid = extractCookieValue(regOwner.setCookies, USER_AUTH_COOKIE_NAME);
        assert.ok(ownerSid);

        const dupReg = await jsonReq(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: { email: emailOwner.toUpperCase(), password, displayName: 'Duplicate' },
        });
        assert.equal(dupReg.status, 409);

        // 2. Login, wrong-password rejection & logout
        const badLogin = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: emailOwner, password: 'WrongPassword!12345' },
        });
        assert.equal(badLogin.status, 401);

        const logoutRes = await jsonReq(baseUrl, '/api/auth/logout', {
          method: 'POST',
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(ownerSid)}`,
        });
        assert.equal(logoutRes.status, 200);

        const replayAfterLogout = await jsonReq(baseUrl, '/api/auth/session', {
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(ownerSid)}`,
        });
        assert.equal(replayAfterLogout.status, 401);

        const loginOwner = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: emailOwner, password },
        });
        assert.equal(loginOwner.status, 200);
        ownerSid = extractCookieValue(loginOwner.setCookies, USER_AUTH_COOKIE_NAME);
        assert.ok(ownerSid);

        // 3. Session rotation & replay rejection
        const rotSessRes = await jsonReq(baseUrl, '/api/me/sessions/rotate', {
          method: 'POST',
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(ownerSid)}`,
        });
        assert.equal(rotSessRes.status, 200);
        const rotatedOwnerSid = extractCookieValue(rotSessRes.setCookies, USER_AUTH_COOKIE_NAME);
        assert.ok(rotatedOwnerSid);
        assert.notEqual(rotatedOwnerSid, ownerSid);

        const oldReplay = await jsonReq(baseUrl, '/api/me/profile', {
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(ownerSid)}`,
        });
        assert.equal(oldReplay.status, 401);
        ownerSid = rotatedOwnerSid;

        // 4. Session listing & revocation
        const secondLogin = await jsonReq(baseUrl, '/api/auth/login', {
          method: 'POST',
          body: { email: emailOwner, password },
        });
        assert.equal(secondLogin.status, 200);
        const extraSid = extractCookieValue(secondLogin.setCookies, USER_AUTH_COOKIE_NAME);
        const extraSessionId = (secondLogin.body.data as { session: { id: string } }).session.id;
        assert.ok(extraSid);

        const sessionsList = await jsonReq(baseUrl, '/api/me/sessions', {
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(ownerSid)}`,
        });
        assert.equal(sessionsList.status, 200);
        const activeSessions = (sessionsList.body.data as { sessions: Array<{ id: string }> }).sessions;
        assert.ok(activeSessions.length >= 2);

        const revokeOne = await jsonReq(baseUrl, `/api/me/sessions/${extraSessionId}/revoke`, {
          method: 'POST',
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(ownerSid)}`,
        });
        assert.equal(revokeOne.status, 200);
        const extraAfterRevoke = await jsonReq(baseUrl, '/api/me/profile', {
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(extraSid)}`,
        });
        assert.equal(extraAfterRevoke.status, 401);

        // 5. Profile updates (triggers trg_users_updated_at & persists)
        const patchProfile = await jsonReq(baseUrl, '/api/me/profile', {
          method: 'PATCH',
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(ownerSid)}`,
          body: { displayName: `Owner Updated ${nonce}` },
        });
        assert.equal(patchProfile.status, 200);
        const reloadedProfile = await jsonReq(baseUrl, '/api/me/profile', {
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(ownerSid)}`,
        });
        assert.equal(reloadedProfile.status, 200);
        assert.equal(
          (reloadedProfile.body.data as { user: { displayName: string } }).user.displayName,
          `Owner Updated ${nonce}`
        );

        // Register developer, viewer, and plain member users
        const regDev = await jsonReq(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: { email: emailDev, password, displayName: 'Dev User' },
        });
        const regViewer = await jsonReq(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: { email: emailViewer, password, displayName: 'Viewer User' },
        });
        const regMember = await jsonReq(baseUrl, '/api/auth/register', {
          method: 'POST',
          body: { email: emailMember, password, displayName: 'Member User' },
        });
        assert.equal(regDev.status, 201);
        assert.equal(regViewer.status, 201);
        assert.equal(regMember.status, 201);

        const devUserId = (regDev.body.data as { user: { id: string } }).user.id;
        const viewerUserId = (regViewer.body.data as { user: { id: string } }).user.id;
        const memberUserId = (regMember.body.data as { user: { id: string } }).user.id;
        createdUserIds.push(devUserId, viewerUserId, memberUserId);

        const devSid = extractCookieValue(regDev.setCookies, USER_AUTH_COOKIE_NAME)!;
        const viewerSid = extractCookieValue(regViewer.setCookies, USER_AUTH_COOKIE_NAME)!;
        const memberSid = extractCookieValue(regMember.setCookies, USER_AUTH_COOKIE_NAME)!;

        // 6. Organization membership setup
        const orgA = await store.createOrganization({
          slug: `cp-test-org-a-${nonce}`,
          name: `CP Test Org A ${nonce}`,
          planTier: 'pilot',
        });
        const orgB = await store.createOrganization({
          slug: `cp-test-org-b-${nonce}`,
          name: `CP Test Org B ${nonce}`,
          planTier: 'pilot',
        });
        const consumerA = await store.createConsumer({
          organizationId: orgA.id,
          name: `Consumer A ${nonce}`,
          environment: 'test',
        });
        const consumerB = await store.createConsumer({
          organizationId: orgB.id,
          name: `Consumer B ${nonce}`,
          environment: 'test',
        });

        await store.upsertOrganizationMember({
          organizationId: orgA.id,
          userId: ownerUser.id,
          displayName: 'Owner',
          role: 'owner',
        });
        await store.upsertOrganizationMember({
          organizationId: orgA.id,
          userId: devUserId,
          displayName: 'Dev',
          role: 'developer',
        });
        await store.upsertOrganizationMember({
          organizationId: orgA.id,
          userId: viewerUserId,
          displayName: 'Viewer',
          role: 'viewer',
        });
        await store.upsertOrganizationMember({
          organizationId: orgA.id,
          userId: memberUserId,
          displayName: 'Member',
          role: 'member',
        });
        await store.upsertOrganizationMember({
          organizationId: orgB.id,
          userId: devUserId,
          displayName: 'Dev Org B',
          role: 'owner',
        });

        const ownerOrgs = await jsonReq(baseUrl, '/api/me/organizations', {
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(ownerSid)}`,
        });
        assert.equal(ownerOrgs.status, 200);
        assert.equal(
          (ownerOrgs.body.data as { organizations: unknown[] }).organizations.length,
          1
        );

        // 7 & 8. API key creation (digest-only storage), RBAC enforcement, rename, rotation, revocation
        const ownerCreateKey = await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, {
          method: 'POST',
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(ownerSid)}`,
          body: { consumerId: consumerA.id, label: 'Owner Key' },
        });
        assert.equal(ownerCreateKey.status, 201);
        const ownerKeyData = ownerCreateKey.body.data as {
          apiKey: string;
          credential: { id: string; publicKeyId: string; ownerUserId: string; pepperVersion: number };
        };
        const parsedOwnerKey = parseApiKeyString(ownerKeyData.apiKey);
        assert.ok(parsedOwnerKey);
        const { pepper } = resolveApiKeyPepper(process.env, ownerKeyData.credential.pepperVersion);
        const expectedDigest = computeApiKeyHmac(ownerKeyData.apiKey, pepper);
        const storedHashRow = await adapter.query(
          'SELECT secret_hmac_sha256, owner_user_id, created_by_actor_kind FROM public.api_credentials WHERE id = $1::uuid;',
          [ownerKeyData.credential.id]
        );
        assert.equal(storedHashRow.rows[0]?.secret_hmac_sha256, expectedDigest);
        assert.equal(storedHashRow.rows[0]?.owner_user_id, ownerUser.id);
        assert.equal(storedHashRow.rows[0]?.created_by_actor_kind, 'registered_user');

        const devCreateKey = await jsonReq(baseUrl, `/api/me/organizations/${orgA.id}/api-keys`, {
          method: 'POST',
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(devSid)}`,
          body: { consumerId: consumerA.id, label: 'Dev Key' },
        });
        assert.equal(devCreateKey.status, 201);
        const devKeyId = (devCreateKey.body.data as { credential: { id: string } }).credential.id;

        // Viewer cannot create/revoke; member cannot list; developer cannot revoke owner's key
        const viewerCreateDenied = await jsonReq(
          baseUrl,
          `/api/me/organizations/${orgA.id}/api-keys`,
          {
            method: 'POST',
            cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(viewerSid)}`,
            body: { consumerId: consumerA.id, label: 'Denied' },
          }
        );
        assert.equal(viewerCreateDenied.status, 403);

        const memberListDenied = await jsonReq(
          baseUrl,
          `/api/me/organizations/${orgA.id}/api-keys`,
          { cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(memberSid)}` }
        );
        assert.equal(memberListDenied.status, 403);

        const devRevokeOwnerDenied = await jsonReq(
          baseUrl,
          `/api/me/organizations/${orgA.id}/api-keys/${ownerKeyData.credential.id}/revoke`,
          {
            method: 'POST',
            cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(devSid)}`,
            body: { reason: 'unauthorized_attempt' },
          }
        );
        assert.equal(devRevokeOwnerDenied.status, 403);

        // Developer renames & revokes own key
        const devRename = await jsonReq(
          baseUrl,
          `/api/me/organizations/${orgA.id}/api-keys/${devKeyId}`,
          {
            method: 'PATCH',
            cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(devSid)}`,
            body: { label: 'Dev Key Renamed' },
          }
        );
        assert.equal(devRename.status, 200);

        const devRevoke = await jsonReq(
          baseUrl,
          `/api/me/organizations/${orgA.id}/api-keys/${devKeyId}/revoke`,
          {
            method: 'POST',
            cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(devSid)}`,
            body: { reason: 'test_cleanup' },
          }
        );
        assert.equal(devRevoke.status, 200);

        // 9. Cross-user session IDOR & cross-tenant isolation
        const ownerSessId = (
          (await jsonReq(baseUrl, '/api/auth/session', {
            cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(ownerSid)}`,
          })).body.data as { session: { id: string } }
        ).session.id;

        const crossUserRevoke = await jsonReq(baseUrl, `/api/me/sessions/${ownerSessId}/revoke`, {
          method: 'POST',
          cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(devSid)}`,
        });
        assert.equal(crossUserRevoke.status, 404);

        const crossTenantAccess = await jsonReq(
          baseUrl,
          `/api/me/organizations/${orgB.id}/api-keys`,
          { cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(ownerSid)}` }
        );
        assert.equal(crossTenantAccess.status, 404);

        const orgBKey = await store.issueOwnedCredential({
          organizationId: orgB.id,
          consumerId: consumerB.id,
          actorUserId: devUserId,
          ownerUserId: devUserId,
          label: 'Org B Isolation Key',
          env: process.env,
        });
        const crossTenantKeyRead = await jsonReq(
          baseUrl,
          `/api/me/organizations/${orgA.id}/api-keys/${orgBKey.credential.id}/revoke`,
          {
            method: 'POST',
            cookie: `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(ownerSid)}`,
            body: { reason: 'cross_tenant_probe' },
          }
        );
        assert.equal(crossTenantKeyRead.status, 404);

        // 10. PostgreSQL concurrency & transaction atomicity
        const rotTargets = await Promise.allSettled([
          store.rotateUserSession(ownerSessId, {
            userId: ownerUser.id,
            tokenSha256: crypto.randomBytes(32).toString('hex'),
            expiresAtIso: new Date(Date.now() + 3600_000).toISOString(),
          }),
          store.rotateUserSession(ownerSessId, {
            userId: ownerUser.id,
            tokenSha256: crypto.randomBytes(32).toString('hex'),
            expiresAtIso: new Date(Date.now() + 3600_000).toISOString(),
          }),
        ]);
        const sessFulfilled = rotTargets.filter((r) => r.status === 'fulfilled');
        const sessRejected = rotTargets.filter((r) => r.status === 'rejected');
        assert.equal(sessFulfilled.length, 1);
        assert.equal(sessRejected.length, 1);
        assert.ok(sessRejected[0].reason instanceof ConflictError);

        const credRotTargets = await Promise.allSettled([
          store.rotateOwnedCredential({
            organizationId: orgA.id,
            credentialId: ownerKeyData.credential.id,
            actorUserId: ownerUser.id,
            gracePeriodSec: 0,
            env: process.env,
          }),
          store.rotateOwnedCredential({
            organizationId: orgA.id,
            credentialId: ownerKeyData.credential.id,
            actorUserId: ownerUser.id,
            gracePeriodSec: 0,
            env: process.env,
          }),
        ]);
        const credFulfilled = credRotTargets.filter((r) => r.status === 'fulfilled');
        const credRejected = credRotTargets.filter((r) => r.status === 'rejected');
        assert.equal(credFulfilled.length, 1);
        assert.equal(credRejected.length, 1);
        assert.ok(credRejected[0].reason instanceof ConflictError);

        // Concurrent duplicate active label conflict on partial unique index
        const dupLabelTargets = await Promise.allSettled([
          store.issueOwnedCredential({
            organizationId: orgB.id,
            consumerId: consumerB.id,
            actorUserId: devUserId,
            ownerUserId: devUserId,
            label: `Concurrent-${nonce}`,
            env: process.env,
          }),
          store.issueOwnedCredential({
            organizationId: orgB.id,
            consumerId: consumerB.id,
            actorUserId: devUserId,
            ownerUserId: devUserId,
            label: `concurrent-${nonce}`,
            env: process.env,
          }),
        ]);
        assert.equal(dupLabelTargets.filter((r) => r.status === 'fulfilled').length, 1);
        assert.equal(dupLabelTargets.filter((r) => r.status === 'rejected').length, 1);
      });
    } finally {
      // Soft-revoke sessions/credentials & disable synthetic test accounts (Role 008 allows no DELETE on users)
      for (const uid of createdUserIds) {
        try {
          await store.suspendUserAndRevokeAccess(uid, 'disabled', 'migration_test_cleanup');
        } catch {
          // best-effort cleanup
        }
      }
      await store.close();
      await adapter.close();
    }
  });
});
