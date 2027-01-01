import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import express from 'express';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  discoverMigrations,
  MIGRATION_ALLOWED_HOST_ENV,
  MIGRATION_BLOCKED_HOSTS_ENV,
  MIGRATION_CONFIRM_ENV,
  MIGRATION_CONFIRM_VALUE,
  MIGRATION_EXPECTED_NEON_BRANCH_ID_ENV,
  MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV,
  MIGRATION_LOCK_TIMEOUT_MS_ENV,
  MIGRATION_STATEMENT_TIMEOUT_MS_ENV,
  runMigrations,
  runStaticMigrationChecks,
} from '../scripts/run-migrations.js';
import {
  AccountDashboardView,
  loadDashboardSections,
  type DashboardLoadState,
} from '../src/components/AccountDashboardView.js';
import {
  UserApiKeysClientError,
  buildDashboardDiagnosticLogEntry,
  listMyOrganizations,
  listMySessions,
  logDashboardDiagnosticFailure,
  type PublicUserSessionListItem,
  type PublicUserSessionSummary,
  type PublicUserSummary,
  type UserOrganizationMembershipItem,
} from '../src/utils/userApiKeysApi.js';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import { createCorsAndSecurityMiddleware } from '../server/security.js';
import { requestContextMiddleware } from '../server/services/api/requestContext.js';
import {
  createUserApiKeysRouter,
  createUserAuthRouter,
} from '../server/services/api/userApiKeyRoutes.js';
import { createOrganizationMembershipService } from '../server/services/organizationMembershipService.js';
import {
  createUserAuthService,
  USER_AUTH_COOKIE_NAME,
} from '../server/services/userAuthService.js';
import { PostgresUserIdentityStore } from '../server/services/userIdentityStore.js';

const FAST_ARGON2 = { memoryKiB: 8_192, iterations: 1, parallelism: 1 };

const SAMPLE_USER: PublicUserSummary = {
  id: '01950000-0000-7000-8000-000000000021',
  email: 'dashboard.tester@veriq.example',
  emailVerifiedAt: null,
  displayName: 'Dashboard Tester',
  status: 'active',
  lastLoginAt: '2026-12-30T10:00:00.000Z',
  createdAt: '2026-12-01T08:00:00.000Z',
  updatedAt: '2026-12-30T10:00:00.000Z',
};

const SAMPLE_SESSION: PublicUserSessionSummary = {
  id: '01950000-0000-7000-8000-000000000031',
  userId: SAMPLE_USER.id,
  createdAt: '2026-12-30T10:00:00.000Z',
  lastSeenAt: '2026-12-30T10:05:00.000Z',
  expiresAt: '2026-12-31T10:00:00.000Z',
};

const SAMPLE_SESSIONS_LIST: PublicUserSessionListItem[] = [
  {
    ...SAMPLE_SESSION,
    isCurrent: true,
  },
  {
    id: '01950000-0000-7000-8000-000000000032',
    userId: SAMPLE_USER.id,
    createdAt: '2026-12-29T09:00:00.000Z',
    lastSeenAt: '2026-12-29T12:00:00.000Z',
    expiresAt: '2026-12-31T09:00:00.000Z',
    isCurrent: false,
  },
];

const SAMPLE_ORG_ITEM: UserOrganizationMembershipItem = {
  organization: {
    id: '01950000-0000-7000-8000-000000000041',
    slug: 'veriq-editorial-lab',
    name: 'VERIQ Editorial Lab',
    status: 'active',
    planTier: 'newsroom',
    rateLimitRpm: 120,
    burstLimit: 30,
    concurrencyLimit: 10,
    dailyQuota: 5000,
    monthlyUnitQuota: 100000,
    createdAt: '2026-12-01T00:00:00.000Z',
    updatedAt: '2026-12-01T00:00:00.000Z',
  },
  membership: {
    id: '01950000-0000-7000-8000-000000000051',
    organizationId: '01950000-0000-7000-8000-000000000041',
    userId: SAMPLE_USER.id,
    displayName: 'Dashboard Tester',
    role: 'developer',
    status: 'active',
    createdAt: '2026-12-01T00:00:00.000Z',
    updatedAt: '2026-12-01T00:00:00.000Z',
  },
  permissions: {
    canReadOrg: true,
    canReadConsumers: true,
    listKeysScope: 'own',
    canCreateKeys: true,
    manageKeysScope: 'own',
  },
};

function emptyPreviousState(): Pick<
  DashboardLoadState,
  'user' | 'session' | 'organizations' | 'sessions' | 'organizationsLoaded' | 'sessionsLoaded'
> {
  return {
    user: SAMPLE_USER,
    session: SAMPLE_SESSION,
    organizations: [],
    sessions: [],
    organizationsLoaded: false,
    sessionsLoaded: false,
  };
}

function renderDashboardHtml(initialDashboardState: Partial<DashboardLoadState>): string {
  return renderToStaticMarkup(
    React.createElement(AccountDashboardView, {
      uiLanguage: 'en',
      user: initialDashboardState.user ?? SAMPLE_USER,
      session: initialDashboardState.session ?? SAMPLE_SESSION,
      onUserUpdated: () => {},
      onSessionUpdated: () => {},
      onLoggedOut: () => {},
      onSessionExpired: () => {},
      onBack: () => {},
      onToast: () => {},
      initialDashboardState,
    })
  );
}

interface CapturedLog {
  level: 'warn' | 'error' | 'log';
  raw: string;
  parsed: Record<string, any> | null;
}

async function captureConsoleLogs<T>(
  fn: () => Promise<T>
): Promise<{ result: T; logs: CapturedLog[] }> {
  const logs: CapturedLog[] = [];
  const origWarn = console.warn;
  const origError = console.error;
  const origLog = console.log;

  const record = (level: 'warn' | 'error' | 'log', args: unknown[]) => {
    const raw = args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ');
    let parsed: Record<string, any> | null = null;
    try {
      const candidate = JSON.parse(raw);
      if (candidate && typeof candidate === 'object') parsed = candidate;
    } catch {
      parsed = null;
    }
    logs.push({ level, raw, parsed });
  };

  console.warn = (...args: unknown[]) => record('warn', args);
  console.error = (...args: unknown[]) => record('error', args);
  console.log = (...args: unknown[]) => record('log', args);

  try {
    const result = await fn();
    return { result, logs };
  } finally {
    console.warn = origWarn;
    console.error = origError;
    console.log = origLog;
  }
}

function assertLogsContainNoSecrets(logs: CapturedLog[], secrets: string[]): void {
  for (const entry of logs) {
    for (const secret of secrets) {
      assert.equal(
        entry.raw.includes(secret),
        false,
        `Log output leaked forbidden secret substring (${secret.slice(0, 6)}...)`
      );
    }
  }
}

function makeFakePgAdapter(
  handler: (sql: string, params?: any[]) => Promise<{ rows: any[]; rowCount: number }>
): PostgresNodeAdapter {
  return {
    isAdapterClosed: () => false,
    query: async (sql: string, params?: any[]) => handler(sql, params),
    readOnlyQuery: async (sql: string, params?: any[]) => handler(sql, params),
    transaction: async (cb: any) =>
      cb({
        query: async (sql: string, params?: any[]) => handler(sql, params),
      }),
    healthCheck: async () => true,
    close: async () => {},
  } as unknown as PostgresNodeAdapter;
}

async function withServer<T>(
  app: express.Express,
  fn: (baseUrl: string) => Promise<T>
): Promise<T> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    return await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

describe('Phase 5B.2: Dashboard Partial Failure Isolation & Backend Root-Cause Verification', () => {
  it('Scenario A: loads profile, organizations, and sessions cleanly when all three APIs succeed', async () => {
    const logged: Array<{ endpoint: string; err: unknown }> = [];
    const state = await loadDashboardSections(
      emptyPreviousState(),
      'en',
      {
        getMyAccount: async () => ({ user: SAMPLE_USER, session: SAMPLE_SESSION }),
        listMyOrganizations: async () => ({ organizations: [SAMPLE_ORG_ITEM] }),
        listMySessions: async () => ({ sessions: SAMPLE_SESSIONS_LIST }),
      },
      (endpoint, err) => logged.push({ endpoint, err })
    );

    assert.equal(logged.length, 0);
    assert.equal(state.sessionExpiredMessage, null);
    assert.equal(state.accountError, null);
    assert.equal(state.organizationsError, null);
    assert.equal(state.sessionsError, null);
    assert.equal(state.organizationsLoaded, true);
    assert.equal(state.sessionsLoaded, true);
    assert.equal(state.user?.email, SAMPLE_USER.email);
    assert.equal(state.organizations.length, 1);
    assert.equal(state.sessions.length, 2);

    const html = renderDashboardHtml(state);
    assert.equal(html.includes('data-section-error='), false);
    assert.match(html, /VERIQ Editorial Lab/);
    assert.match(html, /Current session/);
    assert.match(html, /Other session/);
  });

  it('Scenario B: isolates HTTP 500 from GET /api/me/organizations while keeping profile & sessions visible', async () => {
    const logged: Array<{ endpoint: string; status: number; code: string; correlationId?: string }> = [];
    const state = await loadDashboardSections(
      emptyPreviousState(),
      'en',
      {
        getMyAccount: async () => ({ user: SAMPLE_USER, session: SAMPLE_SESSION }),
        listMyOrganizations: async () => {
          throw new UserApiKeysClientError(
            500,
            'INTERNAL_SERVER_ERROR',
            'An unexpected internal server error occurred.',
            'corr-org-500-abc'
          );
        },
        listMySessions: async () => ({ sessions: SAMPLE_SESSIONS_LIST }),
      },
      (endpoint, err) => {
        const entry = buildDashboardDiagnosticLogEntry(endpoint, err);
        logged.push({
          endpoint: entry.endpoint,
          status: entry.status,
          code: entry.errorCode,
          correlationId: entry.correlationId,
        });
      }
    );

    assert.equal(state.sessionExpiredMessage, null);
    assert.equal(state.accountError, null);
    assert.equal(state.sessionsError, null);
    assert.ok(state.organizationsError);
    assert.equal(state.organizationsLoaded, false);
    assert.equal(state.sessionsLoaded, true);
    assert.equal(state.user?.id, SAMPLE_USER.id);
    assert.equal(state.sessions.length, 2);
    assert.deepEqual(logged, [
      {
        endpoint: '/api/me/organizations',
        status: 500,
        code: 'INTERNAL_SERVER_ERROR',
        correlationId: 'corr-org-500-abc',
      },
    ]);

    const html = renderDashboardHtml(state);
    assert.match(html, /data-section-error="organizations"/);
    assert.doesNotMatch(html, /data-section-error="account"/);
    assert.doesNotMatch(html, /data-section-error="sessions"/);
    assert.match(html, /Dashboard Tester/);
    assert.match(html, /Current session/);
    assert.doesNotMatch(html, /You do not belong to any organization yet/);
  });

  it('Scenario C: isolates HTTP 500 from GET /api/me/sessions while keeping profile & organizations visible', async () => {
    const logged: Array<{ endpoint: string; status: number; correlationId?: string }> = [];
    const state = await loadDashboardSections(
      emptyPreviousState(),
      'en',
      {
        getMyAccount: async () => ({ user: SAMPLE_USER, session: SAMPLE_SESSION }),
        listMyOrganizations: async () => ({ organizations: [SAMPLE_ORG_ITEM] }),
        listMySessions: async () => {
          throw new UserApiKeysClientError(
            500,
            'INTERNAL_SERVER_ERROR',
            'Internal error.',
            'corr-sess-500-xyz'
          );
        },
      },
      (endpoint, err) => {
        const entry = buildDashboardDiagnosticLogEntry(endpoint, err);
        logged.push({
          endpoint: entry.endpoint,
          status: entry.status,
          correlationId: entry.correlationId,
        });
      }
    );

    assert.equal(state.accountError, null);
    assert.equal(state.organizationsError, null);
    assert.ok(state.sessionsError);
    assert.equal(state.organizationsLoaded, true);
    assert.equal(state.sessionsLoaded, false);
    assert.equal(state.organizations.length, 1);
    assert.deepEqual(logged, [
      {
        endpoint: '/api/me/sessions',
        status: 500,
        correlationId: 'corr-sess-500-xyz',
      },
    ]);

    const html = renderDashboardHtml(state);
    assert.match(html, /data-section-error="sessions"/);
    assert.doesNotMatch(html, /data-section-error="organizations"/);
    assert.doesNotMatch(html, /data-section-error="account"/);
    assert.match(html, /VERIQ Editorial Lab/);
    assert.doesNotMatch(html, /No active sessions returned/);
  });

  it('Scenario D: isolates HTTP 500 from GET /api/me while loading organizations and sessions independently', async () => {
    const state = await loadDashboardSections(
      emptyPreviousState(),
      'en',
      {
        getMyAccount: async () => {
          throw new UserApiKeysClientError(500, 'INTERNAL_SERVER_ERROR', 'Internal error.', 'corr-me-500');
        },
        listMyOrganizations: async () => ({ organizations: [SAMPLE_ORG_ITEM] }),
        listMySessions: async () => ({ sessions: SAMPLE_SESSIONS_LIST }),
      },
      () => {}
    );

    assert.ok(state.accountError);
    assert.equal(state.organizationsError, null);
    assert.equal(state.sessionsError, null);
    assert.equal(state.organizationsLoaded, true);
    assert.equal(state.sessionsLoaded, true);
    assert.equal(state.user?.id, SAMPLE_USER.id);
    assert.equal(state.organizations.length, 1);
    assert.equal(state.sessions.length, 2);

    const html = renderDashboardHtml(state);
    assert.match(html, /data-section-error="account"/);
    assert.doesNotMatch(html, /data-section-error="organizations"/);
    assert.doesNotMatch(html, /data-section-error="sessions"/);
    assert.match(html, /Dashboard Tester/);
    assert.match(html, /VERIQ Editorial Lab/);
    assert.match(html, /Current session/);
  });

  it('Scenario E: handles HTTP 401 session expiration cleanly regardless of which dashboard endpoint rejects', async () => {
    for (const failingEndpoint of ['account', 'organizations', 'sessions'] as const) {
      const state = await loadDashboardSections(
        emptyPreviousState(),
        'en',
        {
          getMyAccount: async () => {
            if (failingEndpoint === 'account') {
              throw new UserApiKeysClientError(401, 'SESSION_EXPIRED', 'Session expired.');
            }
            return { user: SAMPLE_USER, session: SAMPLE_SESSION };
          },
          listMyOrganizations: async () => {
            if (failingEndpoint === 'organizations') {
              throw new UserApiKeysClientError(401, 'UNAUTHENTICATED', 'Authentication required.');
            }
            return { organizations: [] };
          },
          listMySessions: async () => {
            if (failingEndpoint === 'sessions') {
              throw new UserApiKeysClientError(401, 'SESSION_REVOKED', 'Session revoked.');
            }
            return { sessions: SAMPLE_SESSIONS_LIST };
          },
        },
        () => {}
      );

      assert.ok(
        state.sessionExpiredMessage,
        `expected sessionExpiredMessage when ${failingEndpoint} returns 401`
      );
      assert.match(state.sessionExpiredMessage, /session has expired or was revoked/i);
    }
  });

  it('Scenario F: treats zero organization memberships (HTTP 200 { organizations: [] }) as valid empty state without error', async () => {
    const state = await loadDashboardSections(
      emptyPreviousState(),
      'en',
      {
        getMyAccount: async () => ({ user: SAMPLE_USER, session: SAMPLE_SESSION }),
        listMyOrganizations: async () => ({ organizations: [] }),
        listMySessions: async () => ({ sessions: [SAMPLE_SESSIONS_LIST[0]] }),
      },
      () => {}
    );

    assert.equal(state.organizationsError, null);
    assert.equal(state.organizationsLoaded, true);
    assert.deepEqual(state.organizations, []);

    const html = renderDashboardHtml(state);
    assert.equal(html.includes('data-section-error='), false);
    assert.match(html, /You do not belong to any organization yet/);
  });

  it('preserves previously loaded organizations and sessions when a subsequent manual refresh fails with 500', async () => {
    const populatedPrev: DashboardLoadState = {
      user: SAMPLE_USER,
      session: SAMPLE_SESSION,
      organizations: [SAMPLE_ORG_ITEM],
      sessions: SAMPLE_SESSIONS_LIST,
      organizationsLoaded: true,
      sessionsLoaded: true,
      accountError: null,
      organizationsError: null,
      sessionsError: null,
      sessionExpiredMessage: null,
    };

    const nextState = await loadDashboardSections(
      populatedPrev,
      'en',
      {
        getMyAccount: async () => ({
          user: { ...SAMPLE_USER, displayName: 'Refreshed Name' },
          session: SAMPLE_SESSION,
        }),
        listMyOrganizations: async () => {
          throw new UserApiKeysClientError(500, 'INTERNAL_SERVER_ERROR', 'Org query failed.');
        },
        listMySessions: async () => {
          throw new UserApiKeysClientError(500, 'INTERNAL_SERVER_ERROR', 'Session query failed.');
        },
      },
      () => {}
    );

    assert.equal(nextState.user?.displayName, 'Refreshed Name');
    assert.equal(nextState.accountError, null);
    assert.ok(nextState.organizationsError);
    assert.ok(nextState.sessionsError);
    assert.equal(nextState.organizationsLoaded, true);
    assert.equal(nextState.sessionsLoaded, true);
    assert.equal(nextState.organizations.length, 1);
    assert.equal(nextState.organizations[0].organization.id, SAMPLE_ORG_ITEM.organization.id);
    assert.equal(nextState.sessions.length, 2);

    const html = renderDashboardHtml(nextState);
    assert.match(html, /data-section-error="organizations"/);
    assert.match(html, /data-section-error="sessions"/);
    assert.match(html, /VERIQ Editorial Lab/);
    assert.match(html, /Current session/);
  });

  it('extracts correlationId safely on frontend API errors and emits sanitized diagnostic logs without PII/secrets', async () => {
    const originalFetch = globalThis.fetch;
    const rawSecretEmail = 'sensitive.user@example.com';
    const rawSecretToken = 'veriq_session_secret_token_987654321';
    const rawSecretHash = '$argon2id$v=19$m=8192,t=1,p=1$c29tZXNhbHQxMjM0NTY3OA$BBBB';
    const rawSecretDsn = 'postgresql://veriq_api_control_plane:TopSecretPw@db.internal:5432/veriq';
    const hex64Digest = 'a'.repeat(64);

    try {
      // 1. Header X-VERIQ-Correlation-Id captured
      globalThis.fetch = (async () =>
        new Response(
          JSON.stringify({
            code: 'INTERNAL_SERVER_ERROR',
            message: 'An unexpected internal server error occurred.',
          }),
          {
            status: 500,
            headers: {
              'Content-Type': 'application/json',
              'X-VERIQ-Correlation-Id': '01950000-0000-7000-8000-abcdef123456',
            },
          }
        )) as typeof fetch;

      let capturedErr: unknown = null;
      try {
        await listMyOrganizations();
      } catch (err) {
        capturedErr = err;
      }
      assert.ok(capturedErr instanceof UserApiKeysClientError);
      assert.equal(capturedErr.correlationId, '01950000-0000-7000-8000-abcdef123456');

      const { logs } = await captureConsoleLogs(async () => {
        logDashboardDiagnosticFailure('/api/me/organizations?ignore=secret', capturedErr);
      });
      assert.equal(logs.length, 1);
      assert.deepEqual(logs[0].parsed, {
        event: 'dashboard.api.failed',
        endpoint: '/api/me/organizations',
        status: 500,
        errorCode: 'INTERNAL_SERVER_ERROR',
        correlationId: '01950000-0000-7000-8000-abcdef123456',
      });

      // 2. Reject 64-hex digests as correlation IDs and never leak raw body fields into diagnostic logs
      globalThis.fetch = (async () =>
        new Response(
          JSON.stringify({
            code: 'INTERNAL_SERVER_ERROR',
            message: `Leaked internal text ${rawSecretEmail} ${rawSecretToken} ${rawSecretHash} ${rawSecretDsn}`,
            correlationId: hex64Digest,
          }),
          {
            status: 500,
            headers: {
              'Content-Type': 'application/json',
              'X-Request-Id': hex64Digest,
            },
          }
        )) as typeof fetch;

      let taintedErr: unknown = null;
      try {
        await listMySessions();
      } catch (err) {
        taintedErr = err;
      }
      assert.ok(taintedErr instanceof UserApiKeysClientError);
      assert.equal(taintedErr.correlationId, undefined);

      const safeLogRun = await captureConsoleLogs(async () => {
        logDashboardDiagnosticFailure('/api/me/sessions', taintedErr);
      });
      assert.equal(safeLogRun.logs.length, 1);
      assert.deepEqual(safeLogRun.logs[0].parsed, {
        event: 'dashboard.api.failed',
        endpoint: '/api/me/sessions',
        status: 500,
        errorCode: 'INTERNAL_SERVER_ERROR',
      });
      assertLogsContainNoSecrets(safeLogRun.logs, [
        rawSecretEmail,
        rawSecretToken,
        rawSecretHash,
        rawSecretDsn,
        hex64Digest,
      ]);

      // 3. Invalid timestamp string renders gracefully without crashing AccountDashboardView
      const badDateHtml = renderDashboardHtml({
        user: {
          ...SAMPLE_USER,
          createdAt: 'not-a-valid-iso-date',
          lastLoginAt: null,
        },
      });
      assert.match(badDateHtml, /not-a-valid-iso-date/);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('fails closed in getRolePermissions for any unexpected organization role', () => {
    const svc = createOrganizationMembershipService({
      store: {} as any,
    });
    const unexpected = svc.getRolePermissions('superadmin' as never);
    assert.deepEqual(unexpected, {
      canReadOrg: false,
      canReadConsumers: false,
      listKeysScope: 'none',
      canCreateKeys: false,
      manageKeysScope: 'none',
    });
  });

  it('verifies PostgreSQL control-plane queries, zero-org 200 response, GREATEST session touch, CORS exposure, and safe 42501 diagnostics', async () => {
    const usersByEmail = new Map<string, any>();
    const usersById = new Map<string, any>();
    const sessionsByHash = new Map<string, any>();
    const sqlHistory: string[] = [];
    let simulateOrgPermDenied = false;
    let simulateSessionPermDenied = false;
    let touchLastSeenSql = '';
    const leakedDsn = 'postgresql://veriq_api_control_plane:VerySecretDbPw!@db.internal:5432/veriq';

    const adapter = makeFakePgAdapter(async (sql, params = []) => {
      sqlHistory.push(sql);

      if (/SELECT current_user/i.test(sql)) {
        return {
          rows: [{ current_user: 'veriq_api_control_plane', session_user: 'veriq_api_control_plane' }],
          rowCount: 1,
        };
      }
      if (/INSERT INTO public\.users/i.test(sql)) {
        const [id, emailNormalized, passwordHash, displayName, status] = params;
        const now = new Date().toISOString();
        const row = {
          id,
          email_normalized: emailNormalized,
          email_verified_at: null,
          password_hash: passwordHash,
          display_name: displayName,
          status,
          last_login_at: null,
          created_at: now,
          updated_at: now,
        };
        usersByEmail.set(emailNormalized, row);
        usersById.set(id, row);
        return { rows: [row], rowCount: 1 };
      }
      if (/INSERT INTO public\.user_sessions/i.test(sql)) {
        const [id, userId, tokenSha256, nowIso, expiresAtIso] = params;
        // Backdate last_seen_at by 120s only on initial test row after update hook, or keep created_at
        const row = {
          id,
          user_id: userId,
          token_sha256: tokenSha256,
          created_at: nowIso,
          last_seen_at: nowIso,
          expires_at: expiresAtIso,
          revoked_at: null,
        };
        sessionsByHash.set(tokenSha256, row);
        return { rows: [row], rowCount: 1 };
      }
      if (/FROM public\.user_sessions s\s+JOIN public\.users u/i.test(sql)) {
        if (simulateSessionPermDenied) {
          throw Object.assign(
            new Error(`permission denied for table user_sessions via ${leakedDsn}`),
            {
              code: '42501',
              table: 'user_sessions',
              detail: 'Role veriq_api_control_plane lacks privilege SELECT on user_sessions.',
            }
          );
        }
        const sess = sessionsByHash.get(String(params[0]));
        if (!sess) return { rows: [], rowCount: 0 };
        const user = usersById.get(sess.user_id);
        if (!user) return { rows: [], rowCount: 0 };
        return {
          rows: [
            {
              sess_id: sess.id,
              sess_user_id: sess.user_id,
              sess_token_sha256: sess.token_sha256,
              sess_created_at: sess.created_at,
              sess_last_seen_at: sess.last_seen_at,
              sess_expires_at: sess.expires_at,
              sess_revoked_at: sess.revoked_at,
              user_id: user.id,
              user_email_normalized: user.email_normalized,
              user_email_verified_at: user.email_verified_at,
              user_password_hash: user.password_hash,
              user_display_name: user.display_name,
              user_status: user.status,
              user_last_login_at: user.last_login_at,
              user_created_at: user.created_at,
              user_updated_at: user.updated_at,
            },
          ],
          rowCount: 1,
        };
      }
      if (/UPDATE public\.user_sessions SET last_seen_at/i.test(sql)) {
        touchLastSeenSql = sql;
        const sess = Array.from(sessionsByHash.values()).find((s) => s.id === params[0]);
        if (sess && !/GREATEST\s*\(\s*created_at\s*,/i.test(sql)) {
          if (Date.parse(String(params[1])) < Date.parse(sess.created_at)) {
            throw Object.assign(new Error('chk_user_sessions_last_seen_after_creation violated'), {
              code: '23514',
              table: 'user_sessions',
              constraint: 'chk_user_sessions_last_seen_after_creation',
            });
          }
        }
        return { rows: [], rowCount: 1 };
      }
      if (/FROM public\.organization_members m\s+JOIN public\.organizations o/i.test(sql)) {
        if (simulateOrgPermDenied) {
          throw Object.assign(
            new Error(`permission denied for table organization_members (${leakedDsn})`),
            {
              code: '42501',
              table: 'organization_members',
              detail: 'permission denied for relation organization_members',
            }
          );
        }
        return { rows: [], rowCount: 0 };
      }
      if (/SELECT \* FROM public\.user_sessions\s+WHERE user_id = \$1::uuid/i.test(sql)) {
        const rows = Array.from(sessionsByHash.values()).filter((s) => s.user_id === params[0]);
        return { rows, rowCount: rows.length };
      }
      throw new Error(`Unexpected SQL in dashboard root-cause test: ${sql}`);
    });

    const env: NodeJS.ProcessEnv = {
      NODE_ENV: 'production',
      APP_URL: 'https://veriq.example.test',
      CORS_ALLOWED_ORIGINS: 'https://veriq.example.test',
    };
    const store = new PostgresUserIdentityStore({ adapter });
    const authService = createUserAuthService({
      store,
      getEnv: () => env,
      argon2Options: FAST_ARGON2,
    });
    const membershipService = createOrganizationMembershipService({ store });

    const app = express();
    app.use(createCorsAndSecurityMiddleware(() => env));
    app.use(requestContextMiddleware({ getEnv: () => env }));
    app.use(express.json({ limit: '64kb' }));
    app.use('/api/auth', createUserAuthRouter({ authService }));
    app.use(
      '/api/me',
      createUserApiKeysRouter({ authService, membershipService, store, getEnv: () => env })
    );

    const testEmail = 'pg.dashboard@example.com';
    const testPassword = 'PgDashboardPassword!123';

    await withServer(app, async (baseUrl) => {
      // 1. Register user (0 organizations by default)
      const regRes = await fetch(`${baseUrl}/api/auth/register`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'veriq-client',
          Origin: 'https://veriq.example.test',
        },
        body: JSON.stringify({
          email: testEmail,
          password: testPassword,
          displayName: 'PG Dashboard User',
        }),
      });
      assert.equal(regRes.status, 201);
      const setCookieHeader = regRes.headers.get('set-cookie') || '';
      const cookiePair = setCookieHeader.split(';')[0];
      assert.ok(cookiePair.startsWith(`${USER_AUTH_COOKIE_NAME}=`));
      const rawSessionToken = cookiePair.slice(`${USER_AUTH_COOKIE_NAME}=`.length);

      // Force session into stale touch window AND slightly future created_at to test clock-skew safety
      for (const s of sessionsByHash.values()) {
        s.created_at = new Date(Date.now() + 30_000).toISOString();
        s.last_seen_at = new Date(Date.now() - 120_000).toISOString();
      }

      // 2. Verify all three /api/me* endpoints return 200 and expose X-VERIQ-Correlation-Id over CORS
      const meRes = await fetch(`${baseUrl}/api/me`, {
        headers: {
          Cookie: cookiePair,
          Origin: 'https://veriq.example.test',
        },
      });
      assert.equal(meRes.status, 200);
      assert.ok(meRes.headers.get('x-veriq-correlation-id'));
      assert.match(
        meRes.headers.get('access-control-expose-headers') || '',
        /X-VERIQ-Correlation-Id/i
      );
      assert.match(touchLastSeenSql, /GREATEST\s*\(\s*created_at\s*,\s*\$2::timestamptz\s*\)/i);

      const orgsRes = await fetch(`${baseUrl}/api/me/organizations`, {
        headers: { Cookie: cookiePair, Origin: 'https://veriq.example.test' },
      });
      assert.equal(orgsRes.status, 200);
      const orgsBody = (await orgsRes.json()) as { organizations: unknown[] };
      assert.deepEqual(orgsBody.organizations, []);

      const sessRes = await fetch(`${baseUrl}/api/me/sessions`, {
        headers: { Cookie: cookiePair, Origin: 'https://veriq.example.test' },
      });
      assert.equal(sessRes.status, 200);
      const sessBody = (await sessRes.json()) as { sessions: unknown[] };
      assert.equal(sessBody.sessions.length, 1);

      // Verify all non-session-introspection PG SQL queries qualify public.* for search_path = pg_catalog
      const controlQueries = sqlHistory.filter((q) => !/SELECT current_user/i.test(q));
      for (const q of controlQueries) {
        assert.match(
          q,
          /\bpublic\.(users|user_sessions|organizations|organization_members|api_consumers|api_credentials)\b/,
          `PG control-plane SQL must schema-qualify public.* table: ${q}`
        );
      }

      // 3. Simulate PG 42501 permission denied on organization_members -> /api/me/organizations returns 500 + safe log
      simulateOrgPermDenied = true;
      const orgFailRun = await captureConsoleLogs(async () => {
        const res = await fetch(`${baseUrl}/api/me/organizations`, {
          headers: {
            Cookie: cookiePair,
            Origin: 'https://veriq.example.test',
            'X-VERIQ-Correlation-Id': 'corr-pg-org-42501',
          },
        });
        return {
          status: res.status,
          correlationId: res.headers.get('x-veriq-correlation-id'),
          text: await res.text(),
        };
      });
      assert.equal(orgFailRun.result.status, 500);
      assert.equal(orgFailRun.result.correlationId, 'corr-pg-org-42501');
      assert.equal(orgFailRun.result.text.includes('VerySecretDbPw!'), false);

      const apiFailLog = orgFailRun.logs.find((l) => l.parsed?.event === 'account.api.failed');
      assert.ok(apiFailLog, 'expected account.api.failed structured log');
      assert.equal(apiFailLog.parsed?.context?.endpoint, '/api/me/organizations');
      assert.equal(apiFailLog.parsed?.context?.pgCode, '42501');
      assert.equal(apiFailLog.parsed?.context?.sqlStateCategory, 'insufficient_privilege');
      assert.equal(apiFailLog.parsed?.context?.table, 'organization_members');
      assert.equal(apiFailLog.parsed?.context?.correlationId, 'corr-pg-org-42501');
      assert.equal(apiFailLog.parsed?.context?.storageBackend, 'postgres');
      assertLogsContainNoSecrets(orgFailRun.logs, [
        testEmail,
        testPassword,
        rawSessionToken,
        leakedDsn,
        'VerySecretDbPw!',
      ]);

      // 4. Simulate PG 42501 in requireUserAuth middleware -> logs account.auth.middleware_failed safely
      simulateOrgPermDenied = false;
      simulateSessionPermDenied = true;
      const mwFailRun = await captureConsoleLogs(async () => {
        const res = await fetch(`${baseUrl}/api/me/sessions`, {
          headers: {
            Cookie: cookiePair,
            Origin: 'https://veriq.example.test',
            'X-VERIQ-Correlation-Id': 'corr-pg-sess-42501',
          },
        });
        return {
          status: res.status,
          correlationId: res.headers.get('x-veriq-correlation-id'),
          text: await res.text(),
        };
      });
      assert.equal(mwFailRun.result.status, 500);
      assert.equal(mwFailRun.result.correlationId, 'corr-pg-sess-42501');
      const mwFailLog = mwFailRun.logs.find(
        (l) => l.parsed?.event === 'account.auth.middleware_failed'
      );
      assert.ok(mwFailLog, 'expected account.auth.middleware_failed structured log');
      assert.equal(mwFailLog.parsed?.context?.endpoint, '/api/me/sessions');
      assert.equal(mwFailLog.parsed?.context?.stage, 'session_validate');
      assert.equal(mwFailLog.parsed?.context?.pgCode, '42501');
      assert.equal(mwFailLog.parsed?.context?.table, 'user_sessions');
      assert.equal(mwFailLog.parsed?.context?.correlationId, 'corr-pg-sess-42501');
      assertLogsContainNoSecrets(mwFailRun.logs, [
        testEmail,
        testPassword,
        rawSessionToken,
        leakedDsn,
        'VerySecretDbPw!',
      ]);
    });

    // Ensure Role 008 grant script preserves required SELECT privileges for dashboard tables
    const role008 = fs.readFileSync(
      path.resolve(process.cwd(), 'db/roles/008_user_auth_and_control_plane_grants.sql'),
      'utf8'
    );
    assert.match(role008, /GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public\.user_sessions TO veriq_api_control_plane;/);
    assert.match(role008, /GRANT SELECT, INSERT ON TABLE public\.organizations TO veriq_api_control_plane;/);
    assert.match(role008, /GRANT SELECT, INSERT, UPDATE ON TABLE public\.organization_members TO veriq_api_control_plane;/);
  });

  it('Migration 018 is additive, transactional, advisory-locked, preserves rows/ownership/roles, and restores missing organization quota columns', async () => {
    const mig018Path = path.resolve(
      process.cwd(),
      'db/migrations/018_restore_organization_quota_columns.sql'
    );
    const mig018 = fs.readFileSync(mig018Path, 'utf8');
    const codeOnly = mig018
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .split('\n')
      .filter((line) => !line.trimStart().startsWith('--'))
      .join('\n');

    // Registered cleanly with the existing migration runner & static checker
    const discovered = discoverMigrations();
    const entry018 = discovered.find((m) => m.version === '018');
    assert.ok(entry018, 'Migration 018 must be discovered by run-migrations.ts');
    assert.equal(entry018.filename, '018_restore_organization_quota_columns.sql');
    const [staticCheck] = runStaticMigrationChecks([entry018]);
    assert.equal(
      staticCheck.passed,
      true,
      `Migration 018 static check failed: ${staticCheck.issues.join('; ')}`
    );

    // Transaction, advisory lock before ledger check, lock/statement timeouts
    const beginIdx = codeOnly.search(/^\s*BEGIN\s*;/im);
    const lockIdx = codeOnly.search(
      /SELECT\s+pg_advisory_xact_lock\(hashtextextended\('veriq_schema_migrations',\s*0\)\);/i
    );
    const ledgerCheckIdx = codeOnly.search(
      /IF EXISTS\s*\(\s*SELECT 1 FROM public\.schema_migrations WHERE version = '018'\s*\)/i
    );
    assert.ok(beginIdx >= 0 && lockIdx > beginIdx && ledgerCheckIdx > lockIdx);
    assert.match(codeOnly, /^\s*COMMIT\s*;/im);
    assert.match(codeOnly, /SET LOCAL lock_timeout = '5s';/i);
    assert.match(codeOnly, /SET LOCAL statement_timeout = '60s';/i);

    // Prerequisites check 001..013, 015..017 while keeping 014 reserved
    for (const ver of [
      '001', '002', '003', '004', '005', '006', '007',
      '008', '009', '010', '011', '012', '013', '015', '016', '017',
    ]) {
      assert.match(codeOnly, new RegExp(`'${ver}'`), `Migration 018 must verify prerequisite ${ver}`);
    }
    assert.doesNotMatch(
      codeOnly.split("'018'")[0],
      /'014'/,
      'Migration 018 must keep version 014 reserved and excluded from prerequisites'
    );

    // Exact idempotent ADD COLUMN IF NOT EXISTS + defaults & CHECK bounds matching Migration 011
    assert.match(
      codeOnly,
      /ALTER TABLE public\.organizations\s+ADD COLUMN IF NOT EXISTS burst_limit INTEGER NOT NULL DEFAULT 15;/i
    );
    assert.match(
      codeOnly,
      /ALTER TABLE public\.organizations\s+ADD COLUMN IF NOT EXISTS concurrency_limit INTEGER NOT NULL DEFAULT 5;/i
    );
    assert.match(
      codeOnly,
      /ALTER TABLE public\.organizations\s+ADD COLUMN IF NOT EXISTS monthly_unit_quota INTEGER NOT NULL DEFAULT 30000;/i
    );
    assert.match(codeOnly, /CHECK\s*\(\s*burst_limit BETWEEN 1 AND 100000\s*\)/i);
    assert.match(codeOnly, /CHECK\s*\(\s*concurrency_limit BETWEEN 1 AND 10000\s*\)/i);
    assert.match(codeOnly, /CHECK\s*\(\s*monthly_unit_quota BETWEEN 1 AND 1000000000\s*\)/i);

    // Post-DDL catalog verification & schema_migrations '018' ledger insert
    assert.match(codeOnly, /pg_catalog\.pg_attribute/i);
    assert.match(codeOnly, /pg_catalog\.pg_constraint/i);
    assert.match(
      codeOnly,
      /INSERT INTO public\.schema_migrations[\s\S]*'018'[\s\S]*'018_restore_organization_quota_columns\.sql'/i
    );

    // Must never alter ownership, grant SUPERUSER/broad privileges, or run destructive SQL
    assert.doesNotMatch(codeOnly, /\bOWNER\s+TO\b/i);
    assert.doesNotMatch(codeOnly, /\bSUPERUSER\b/i);
    assert.doesNotMatch(codeOnly, /\bGRANT\b/i);
    assert.doesNotMatch(
      codeOnly,
      /\b(?:DELETE\s+FROM|TRUNCATE|DROP\s+TABLE|DROP\s+COLUMN|UPDATE\s+public\.organizations)\b/i
    );

    // Runner executes 018 and 019 in order when 001..013, 015..017 are already applied
    const appliedSqlStatements: string[] = [];
    const testHost = 'ep-veriq-rm-test.us-east-2.aws.neon.tech';
    const runnerAdapter = makeFakePgAdapter(async (sql) => {
      appliedSqlStatements.push(sql);
      if (sql.includes('current_database()')) {
        return {
          rows: [
            {
              db_name: 'neondb',
              schema_name: 'public',
              db_user: 'neondb_owner',
              neon_project_id: 'proj_test',
              neon_branch_id: 'br_test',
            },
          ],
          rowCount: 1,
        };
      }
      if (sql.includes("to_regclass('public.schema_migrations')")) {
        return { rows: [{ tbl: 'public.schema_migrations' }], rowCount: 1 };
      }
      if (sql.includes('SELECT version FROM public.schema_migrations')) {
        const applied018 = appliedSqlStatements.some((s) =>
          s.includes('018_restore_organization_quota_columns.sql')
        );
        const applied019 = appliedSqlStatements.some((s) =>
          s.includes('019_api_gateway_security_hardening.sql')
        );
        const versions = [
          '001', '002', '003', '004', '005', '006', '007',
          '008', '009', '010', '011', '012', '013', '015', '016', '017',
          ...(applied018 ? ['018'] : []),
          ...(applied019 ? ['019'] : []),
        ];
        return { rows: versions.map((version) => ({ version })), rowCount: versions.length };
      }
      return { rows: [], rowCount: 0 };
    });
    (runnerAdapter as unknown as { getPool: () => unknown }).getPool = () => ({
      connect: async () => ({
        query: (sql: string) => runnerAdapter.query(sql),
        release: () => {},
      }),
    });

    const migrationRun = await runMigrations({
      adapter: runnerAdapter,
      env: {
        DATABASE_URL: `postgresql://neondb_owner:SafeTestSecret@${testHost}:5432/neondb?sslmode=verify-full`,
        [MIGRATION_ALLOWED_HOST_ENV]: testHost,
        [MIGRATION_BLOCKED_HOSTS_ENV]: 'ep-prod.us-east-2.aws.neon.tech',
        [MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV]: 'proj_test',
        [MIGRATION_EXPECTED_NEON_BRANCH_ID_ENV]: 'br_test',
        [MIGRATION_LOCK_TIMEOUT_MS_ENV]: '5000',
        [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: '60000',
        [MIGRATION_CONFIRM_ENV]: MIGRATION_CONFIRM_VALUE,
      } as NodeJS.ProcessEnv,
    });
    assert.deepEqual(migrationRun.applied, [
      '018_restore_organization_quota_columns.sql',
      '019_api_gateway_security_hardening.sql',
    ]);
    assert.equal(migrationRun.skipped.length, 16);
  });

  it('preserves existing organization rows when adding burst_limit, concurrency_limit, and monthly_unit_quota and fixes listOrganizationsForUser()', async () => {
    const db = new DatabaseSync(':memory:');
    try {
      // Simulate drifted organizations table missing the 3 quota columns, WITH pre-existing data
      db.exec(`
        CREATE TABLE organizations (
          id TEXT PRIMARY KEY,
          slug TEXT NOT NULL UNIQUE,
          name TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'active',
          plan_tier TEXT NOT NULL DEFAULT 'pilot',
          rate_limit_rpm INTEGER NOT NULL DEFAULT 60,
          daily_quota INTEGER NOT NULL DEFAULT 1000,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        INSERT INTO organizations (
          id, slug, name, status, plan_tier, rate_limit_rpm, daily_quota, created_at, updated_at
        ) VALUES (
          '01950000-0000-7000-8000-000000000041',
          'veriq-editorial-lab',
          'VERIQ Editorial Lab',
          'active',
          'newsroom',
          120,
          5000,
          '2026-12-01T00:00:00.000Z',
          '2026-12-01T00:00:00.000Z'
        );
      `);

      // Apply additive Migration 018 columns & constraints cleanly over existing rows
      db.exec(`
        ALTER TABLE organizations
          ADD COLUMN burst_limit INTEGER NOT NULL DEFAULT 15 CHECK (burst_limit BETWEEN 1 AND 100000);
        ALTER TABLE organizations
          ADD COLUMN concurrency_limit INTEGER NOT NULL DEFAULT 5 CHECK (concurrency_limit BETWEEN 1 AND 10000);
        ALTER TABLE organizations
          ADD COLUMN monthly_unit_quota INTEGER NOT NULL DEFAULT 30000 CHECK (monthly_unit_quota BETWEEN 1 AND 1000000000);
      `);

      const existingRows = db.prepare('SELECT * FROM organizations;').all() as Array<
        Record<string, unknown>
      >;
      assert.equal(existingRows.length, 1);
      assert.equal(existingRows[0].id, '01950000-0000-7000-8000-000000000041');
      assert.equal(existingRows[0].slug, 'veriq-editorial-lab');
      assert.equal(existingRows[0].name, 'VERIQ Editorial Lab');
      assert.equal(existingRows[0].plan_tier, 'newsroom');
      assert.equal(existingRows[0].rate_limit_rpm, 120);
      assert.equal(existingRows[0].daily_quota, 5000);
      assert.equal(existingRows[0].burst_limit, 15);
      assert.equal(existingRows[0].concurrency_limit, 5);
      assert.equal(existingRows[0].monthly_unit_quota, 30000);

      // Verify CHECK bounds reject invalid quota inserts
      assert.throws(() =>
        db.exec(`
          INSERT INTO organizations (id, slug, name, burst_limit, created_at, updated_at)
          VALUES ('01950000-0000-7000-8000-000000000042', 'bad-burst', 'Bad Burst', 0, '2026-12-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z');
        `)
      );
      assert.throws(() =>
        db.exec(`
          INSERT INTO organizations (id, slug, name, concurrency_limit, created_at, updated_at)
          VALUES ('01950000-0000-7000-8000-000000000043', 'bad-conc', 'Bad Conc', 10001, '2026-12-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z');
        `)
      );
      assert.throws(() =>
        db.exec(`
          INSERT INTO organizations (id, slug, name, monthly_unit_quota, created_at, updated_at)
          VALUES ('01950000-0000-7000-8000-000000000044', 'bad-quota', 'Bad Quota', 0, '2026-12-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z');
        `)
      );

      // Feed restored row into PostgresUserIdentityStore.listOrganizationsForUser() query contract
      const restoredOrg = existingRows[0];
      const pgAdapter = makeFakePgAdapter(async (sql, params = []) => {
        if (/SELECT current_user/i.test(sql)) {
          return {
            rows: [
              { current_user: 'veriq_api_control_plane', session_user: 'veriq_api_control_plane' },
            ],
            rowCount: 1,
          };
        }
        if (/FROM public\.organization_members m\s+JOIN public\.organizations o/i.test(sql)) {
          // Assert the exact three restored columns are present in SELECT projection
          assert.match(sql, /\bo\.burst_limit\b/);
          assert.match(sql, /\bo\.concurrency_limit\b/);
          assert.match(sql, /\bo\.monthly_unit_quota\b/);
          assert.equal(params[0], SAMPLE_USER.id);
          return {
            rows: [
              {
                org_id: restoredOrg.id,
                org_slug: restoredOrg.slug,
                org_name: restoredOrg.name,
                org_status: restoredOrg.status,
                org_plan_tier: restoredOrg.plan_tier,
                org_rate_limit_rpm: restoredOrg.rate_limit_rpm,
                org_burst_limit: restoredOrg.burst_limit,
                org_concurrency_limit: restoredOrg.concurrency_limit,
                org_daily_quota: restoredOrg.daily_quota,
                org_monthly_unit_quota: restoredOrg.monthly_unit_quota,
                org_created_at: restoredOrg.created_at,
                org_updated_at: restoredOrg.updated_at,
                mem_id: '01950000-0000-7000-8000-000000000051',
                mem_organization_id: restoredOrg.id,
                mem_user_id: SAMPLE_USER.id,
                mem_display_name: SAMPLE_USER.displayName,
                mem_role: 'developer',
                mem_status: 'active',
                mem_created_at: restoredOrg.created_at,
                mem_updated_at: restoredOrg.updated_at,
              },
            ],
            rowCount: 1,
          };
        }
        throw new Error(`Unexpected SQL: ${sql}`);
      });

      const store = new PostgresUserIdentityStore({ adapter: pgAdapter });
      const orgs = await store.listOrganizationsForUser(SAMPLE_USER.id);
      assert.equal(orgs.length, 1);
      assert.equal(orgs[0].organization.id, restoredOrg.id);
      assert.equal(orgs[0].organization.burstLimit, 15);
      assert.equal(orgs[0].organization.concurrencyLimit, 5);
      assert.equal(orgs[0].organization.monthlyUnitQuota, 30000);
      assert.equal(orgs[0].membership.role, 'developer');
    } finally {
      db.close();
    }
  });
});
