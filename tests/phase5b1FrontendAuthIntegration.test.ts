import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { AccountDashboardView } from '../src/components/AccountDashboardView.js';
import { AuthView } from '../src/components/AuthView.js';
import {
  UserApiKeysClientError,
  getEndUserAuthStatus,
  getEndUserMe,
  getMyAccount,
  listMyOrganizations,
  listMySessions,
  loginEndUser,
  logoutEndUser,
  registerEndUser,
  revokeMySession,
  revokeOtherMySessions,
  rotateMySession,
  updateMyProfile,
  type PublicUserSessionSummary,
  type PublicUserSummary,
} from '../src/utils/userApiKeysApi.js';
import {
  formatPermissionRows,
  getRoleLabel,
  isUnauthenticatedError,
  mapAuthErrorMessage,
  resolveAccountRouteAccess,
  validateLoginForm,
  validateRegisterForm,
} from '../src/utils/userAuthState.js';
import {
  createOrganizationMembershipService,
  ORG_ROLE_PERMISSION_MATRIX,
} from '../server/services/organizationMembershipService.js';
import {
  createUserApiKeysRouter,
  createUserAuthRouter,
} from '../server/services/api/userApiKeyRoutes.js';
import { HistorySqliteStore } from '../server/historyStore.js';
import { createUserAuthService } from '../server/services/userAuthService.js';
import { createUserIdentityStore } from '../server/services/userIdentityStore.js';

function readProjectFile(relPath: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), relPath), 'utf8');
}

function stripComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
}

const SAMPLE_USER: PublicUserSummary = {
  id: '01950000-0000-7000-8000-000000000010',
  email: 'researcher@veriq.example',
  emailVerifiedAt: null,
  displayName: 'Nadia Rahman',
  status: 'active',
  lastLoginAt: '2026-12-30T10:00:00.000Z',
  createdAt: '2026-12-01T08:00:00.000Z',
  updatedAt: '2026-12-30T10:00:00.000Z',
};

const SAMPLE_SESSION: PublicUserSessionSummary = {
  id: '01950000-0000-7000-8000-000000000099',
  userId: SAMPLE_USER.id,
  createdAt: '2026-12-30T10:00:00.000Z',
  lastSeenAt: '2026-12-30T10:05:00.000Z',
  expiresAt: '2026-12-31T10:00:00.000Z',
};

describe('Phase 5B.1: Frontend Auth & Organization-Aware Dashboard Integration', () => {
  it('validates login and register inputs in alignment with backend rules', () => {
    assert.equal(validateLoginForm('user@example.com', 'validpass123', 'en').valid, true);
    assert.equal(validateLoginForm('bad-email', 'validpass123', 'en').valid, false);
    assert.equal(validateLoginForm('user@example.com', '', 'en').valid, false);
    assert.equal(validateLoginForm('user@example.com', 'x'.repeat(257), 'bn').valid, false);

    assert.equal(
      validateRegisterForm('Nadia Rahman', 'nadia@example.com', 'StrongPass123!', 'StrongPass123!', 'en').valid,
      true
    );
    const shortPw = validateRegisterForm('Nadia', 'nadia@example.com', 'short', 'short', 'en');
    assert.equal(shortPw.valid, false);
    assert.ok(shortPw.errors.password);

    const mismatch = validateRegisterForm('Nadia', 'nadia@example.com', 'StrongPass123!', 'OtherPass123!', 'bn');
    assert.equal(mismatch.valid, false);
    assert.ok(mismatch.errors.confirmPassword);

    const badName = validateRegisterForm('   ', 'nadia@example.com', 'StrongPass123!', 'StrongPass123!', 'en');
    assert.equal(badName.valid, false);
    assert.ok(badName.errors.displayName);

    const ctrlName = validateRegisterForm('Bad\nName', 'nadia@example.com', 'StrongPass123!', 'StrongPass123!', 'en');
    assert.equal(ctrlName.valid, false);
    assert.ok(ctrlName.errors.displayName);
  });

  it('enforces protected dashboard and authenticated auth-view redirects', () => {
    assert.equal(resolveAccountRouteAccess('checking', 'account'), 'wait');
    assert.equal(resolveAccountRouteAccess('unauthenticated', 'account'), 'redirect_login');
    assert.equal(resolveAccountRouteAccess('authenticated', 'account'), 'allow');
    assert.equal(resolveAccountRouteAccess('authenticated', 'auth'), 'redirect_account');
    assert.equal(resolveAccountRouteAccess('unauthenticated', 'auth'), 'allow');
    assert.equal(resolveAccountRouteAccess('unauthenticated', 'home'), 'allow');
  });

  it('maps backend auth error codes accurately including CSRF rejection', () => {
    assert.match(
      mapAuthErrorMessage(new UserApiKeysClientError(401, 'INVALID_CREDENTIALS', 'bad'), 'en'),
      /Invalid email or password/i
    );
    assert.match(
      mapAuthErrorMessage(new UserApiKeysClientError(403, 'CSRF_VALIDATION_FAILED', 'csrf'), 'en'),
      /CSRF/i
    );
    assert.match(
      mapAuthErrorMessage(new UserApiKeysClientError(429, 'AUTH_RATE_LIMITED', 'rate'), 'en'),
      /Too many attempts/i
    );
    assert.match(
      mapAuthErrorMessage(new UserApiKeysClientError(429, 'AUTH_LOCKED_OUT', 'locked'), 'en'),
      /temporarily locked/i
    );
    assert.match(
      mapAuthErrorMessage(new UserApiKeysClientError(409, 'EMAIL_EXISTS', 'dup'), 'en'),
      /already exists/i
    );
    assert.equal(
      isUnauthenticatedError(new UserApiKeysClientError(401, 'SESSION_EXPIRED', 'exp')),
      true
    );
    assert.equal(
      isUnauthenticatedError(new UserApiKeysClientError(403, 'CSRF_VALIDATION_FAILED', 'csrf')),
      false
    );
  });

  it('renders exact backend organization roles and permission matrix faithfully', () => {
    const roles = ['owner', 'admin', 'developer', 'analyst', 'viewer', 'member'] as const;
    for (const role of roles) {
      assert.ok(getRoleLabel(role, 'en').length > 0);
      assert.ok(getRoleLabel(role, 'bn').length > 0);
      const rows = formatPermissionRows(ORG_ROLE_PERMISSION_MATRIX[role], 'en');
      assert.equal(rows.length, 5);
      const map = new Map(rows.map((r) => [r.key, r]));
      assert.equal(map.get('canReadOrg')?.allowed, ORG_ROLE_PERMISSION_MATRIX[role].canReadOrg);
      assert.equal(
        map.get('canReadConsumers')?.allowed,
        ORG_ROLE_PERMISSION_MATRIX[role].canReadConsumers
      );
      assert.equal(
        map.get('canCreateKeys')?.allowed,
        ORG_ROLE_PERMISSION_MATRIX[role].canCreateKeys
      );
      assert.equal(
        map.get('listKeysScope')?.allowed,
        ORG_ROLE_PERMISSION_MATRIX[role].listKeysScope !== 'none'
      );
      assert.equal(
        map.get('manageKeysScope')?.allowed,
        ORG_ROLE_PERMISSION_MATRIX[role].manageKeysScope !== 'none'
      );
    }
  });

  it('sends credentials: include and X-Requested-With: veriq-client on auth/dashboard API calls and handles CSRF & non-JSON errors', async () => {
    const originalFetch = globalThis.fetch;
    const calls: Array<{ url: string; method: string; credentials: string | undefined; csrf: string | undefined; body: string | undefined }> = [];

    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      calls.push({
        url,
        method,
        credentials: init?.credentials,
        csrf: headers.get('X-Requested-With') ?? undefined,
        body: typeof init?.body === 'string' ? init.body : undefined,
      });

      if (url.endsWith('/api/auth/register')) {
        return new Response(JSON.stringify({ user: SAMPLE_USER, session: SAMPLE_SESSION }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/auth/login')) {
        return new Response(JSON.stringify({ user: SAMPLE_USER, session: SAMPLE_SESSION }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/auth/me') || url.endsWith('/api/me')) {
        return new Response(
          JSON.stringify({ authenticated: true, user: SAMPLE_USER, session: SAMPLE_SESSION }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.endsWith('/api/me/profile') && method === 'PATCH') {
        return new Response(
          JSON.stringify({ user: { ...SAMPLE_USER, displayName: 'Updated Name' } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.endsWith('/api/me/organizations')) {
        return new Response(JSON.stringify({ organizations: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/me/sessions')) {
        return new Response(
          JSON.stringify({ sessions: [{ ...SAMPLE_SESSION, isCurrent: true }] }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.endsWith('/api/me/sessions/rotate')) {
        return new Response(JSON.stringify({ session: SAMPLE_SESSION }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/api/me/sessions/revoke-others')) {
        return new Response(JSON.stringify({ revokedCount: 1 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/revoke')) {
        return new Response(
          JSON.stringify({ revoked: true, sessionId: SAMPLE_SESSION.id, loggedOutCurrent: false }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.endsWith('/api/auth/logout')) {
        return new Response(JSON.stringify({ loggedOut: true, revoked: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('<html>404 Not Found</html>', {
        status: 404,
        headers: { 'Content-Type': 'text/html' },
      });
    }) as typeof fetch;

    try {
      await registerEndUser({
        displayName: 'Nadia Rahman',
        email: 'researcher@veriq.example',
        password: 'StrongPassword123!',
      });
      await loginEndUser({
        email: 'researcher@veriq.example',
        password: 'StrongPassword123!',
      });
      const me = await getEndUserMe();
      assert.equal(me.authenticated, true);
      const acct = await getMyAccount();
      assert.equal(acct.user.id, SAMPLE_USER.id);
      await updateMyProfile({ displayName: 'Updated Name' });
      await listMyOrganizations();
      await listMySessions();
      await rotateMySession();
      await revokeOtherMySessions();
      await revokeMySession(SAMPLE_SESSION.id);
      await logoutEndUser();

      for (const call of calls) {
        assert.equal(call.credentials, 'include', `missing credentials: include on ${call.url}`);
        if (call.method !== 'GET') {
          assert.equal(call.csrf, 'veriq-client', `missing CSRF header on ${call.method} ${call.url}`);
        }
      }

      // Ensure registration body never includes org/role fields
      const regBody = JSON.parse(calls[0].body ?? '{}') as Record<string, unknown>;
      assert.equal('role' in regBody, false);
      assert.equal('organizationId' in regBody, false);

      // Verify non-JSON 404 error fails gracefully as UserApiKeysClientError
      globalThis.fetch = (async () =>
        new Response('<html>Not Found</html>', {
          status: 404,
          headers: { 'Content-Type': 'text/html' },
        })) as typeof fetch;

      await assert.rejects(
        () => listMyOrganizations(),
        (err: unknown) =>
          err instanceof UserApiKeysClientError &&
          err.status === 404 &&
          err.code === 'BACKEND_UNREACHABLE'
      );

      // Verify CSRF rejection (403) surfaces cleanly
      globalThis.fetch = (async () =>
        new Response(
          JSON.stringify({
            code: 'CSRF_VALIDATION_FAILED',
            message: 'Request failed CSRF origin validation.',
          }),
          { status: 403, headers: { 'Content-Type': 'application/json' } }
        )) as typeof fetch;

      await assert.rejects(
        () => updateMyProfile({ displayName: 'Test' }),
        (err: unknown) =>
          err instanceof UserApiKeysClientError &&
          err.status === 403 &&
          err.code === 'CSRF_VALIDATION_FAILED'
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('completes real end-to-end HTTP flow against Phase 5B auth & dashboard routers', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-phase5b1-'));
    const sqlitePath = path.join(tmpDir, 'test.sqlite3');
    const env: NodeJS.ProcessEnv = { NODE_ENV: 'test' };
    const historyStore = new HistorySqliteStore(sqlitePath);
    const store = createUserIdentityStore({
      sqliteDb: historyStore.getDatabase(),
      getEnv: () => env,
    });
    const authService = createUserAuthService({
      store,
      getEnv: () => env,
      argon2Options: { memoryKiB: 8_192, iterations: 1, parallelism: 1 },
    });
    const membershipService = createOrganizationMembershipService({ store });

    const org = await store.createOrganization({
      slug: 'veriq-newsroom',
      name: 'VERIQ Newsroom',
    });

    const app = express();
    app.use(express.json());
    app.use('/api/auth', createUserAuthRouter({ authService }));
    app.use(
      '/api/me',
      createUserApiKeysRouter({ authService, membershipService, store, getEnv: () => env })
    );

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr !== 'string');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    let cookie = '';
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const target = url.startsWith('http') ? url : `${baseUrl}${url}`;
      const headers = new Headers(init?.headers);
      if (cookie) headers.set('cookie', cookie);
      const res = await originalFetch(target, { ...init, headers });
      const setCookie = res.headers.get('set-cookie');
      if (setCookie) {
        const pair = setCookie.split(';')[0];
        if (pair.endsWith('=')) {
          cookie = '';
        } else {
          cookie = pair;
        }
      }
      return res;
    }) as typeof fetch;

    try {
      // Unauthenticated auth status probe returns 200 authenticated:false without 401 noise
      const signedOutStatus = await getEndUserAuthStatus();
      assert.equal(signedOutStatus.authenticated, false);
      assert.equal(signedOutStatus.user, null);
      assert.equal(signedOutStatus.session, null);

      // Unauthenticated dashboard call still returns 401
      await assert.rejects(
        () => getEndUserMe(),
        (err: unknown) => err instanceof UserApiKeysClientError && err.status === 401
      );

      // Register via real router
      const reg = await registerEndUser({
        displayName: 'Test Analyst',
        email: 'analyst@veriq.example',
        password: 'StrongPassword123!',
      });
      assert.equal(reg.user.email, 'analyst@veriq.example');
      assert.ok(cookie.startsWith('veriq_user_sid='));

      // Restore session status on reload via /api/auth/status and /api/auth/me
      const signedInStatus = await getEndUserAuthStatus();
      assert.equal(signedInStatus.authenticated, true);
      assert.equal(signedInStatus.user?.id, reg.user.id);

      const restored = await getEndUserMe();
      assert.equal(restored.authenticated, true);
      assert.equal(restored.user.id, reg.user.id);

      // Assign active analyst membership (server-side only)
      await store.upsertOrganizationMember({
        organizationId: org.id,
        userId: reg.user.id,
        displayName: 'Test Analyst',
        role: 'analyst',
        status: 'active',
      });

      const orgsRes = await listMyOrganizations();
      assert.equal(orgsRes.organizations.length, 1);
      assert.equal(orgsRes.organizations[0].membership.role, 'analyst');
      assert.equal(orgsRes.organizations[0].permissions.canCreateKeys, false);
      assert.equal(orgsRes.organizations[0].permissions.listKeysScope, 'org_user_owned');

      // CSRF rejection when X-Requested-With is omitted on PATCH /api/me/profile
      const csrfFailRes = await originalFetch(`${baseUrl}/api/me/profile`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          cookie,
        },
        body: JSON.stringify({ displayName: 'Blocked' }),
      });
      assert.equal(csrfFailRes.status, 403);

      // Logout revokes active session
      const out = await logoutEndUser();
      assert.equal(out.loggedOut, true);
      assert.equal(out.revoked, true);

      // Revoked session cannot access dashboard
      await assert.rejects(
        () => getMyAccount(),
        (err: unknown) => err instanceof UserApiKeysClientError && err.status === 401
      );
    } finally {
      globalThis.fetch = originalFetch;
      await new Promise<void>((resolve) => server.close(() => resolve()));
      historyStore.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('renders accessible AuthView and AccountDashboardView without org mutations or storage leaks', () => {
    const loginHtml = renderToStaticMarkup(
      React.createElement(AuthView, {
        uiLanguage: 'en',
        initialMode: 'login',
        onAuthenticated: () => {},
        onBack: () => {},
      })
    );
    assert.match(loginHtml, /Sign in to VERIQ/);
    assert.match(loginHtml, /autoComplete="current-password"|autocomplete="current-password"/);
    assert.equal(/Create organization/i.test(loginHtml), false);

    const registerHtml = renderToStaticMarkup(
      React.createElement(AuthView, {
        uiLanguage: 'en',
        initialMode: 'register',
        onAuthenticated: () => {},
        onBack: () => {},
      })
    );
    assert.match(registerHtml, /Create your VERIQ account/);
    assert.match(registerHtml, /Display name/);
    assert.match(registerHtml, /Confirm password/);
    assert.equal(/<select\b/i.test(registerHtml), false);

    const dashboardHtml = renderToStaticMarkup(
      React.createElement(AccountDashboardView, {
        uiLanguage: 'en',
        user: SAMPLE_USER,
        session: SAMPLE_SESSION,
        onUserUpdated: () => {},
        onSessionUpdated: () => {},
        onLoggedOut: () => {},
        onSessionExpired: () => {},
        onBack: () => {},
        onToast: () => {},
      })
    );
    assert.match(dashboardHtml, /Account Dashboard/);
    assert.match(dashboardHtml, /Nadia Rahman/);
    assert.match(dashboardHtml, /researcher@veriq\.example/);
    assert.match(dashboardHtml, /Not verified/);
    assert.match(dashboardHtml, /Organization Memberships/);
    assert.match(dashboardHtml, /Active Sessions/);
    assert.match(dashboardHtml, /Account Security/);
    assert.match(dashboardHtml, /Sign out/);
    assert.equal(/Create organization|Invite member/i.test(dashboardHtml), false);

    for (const relPath of ['src/utils/userApiKeysApi.ts', 'src/utils/userAuthState.ts']) {
      const code = stripComments(readProjectFile(relPath));
      assert.equal(code.includes('localStorage'), false, `${relPath} must not touch localStorage`);
      assert.equal(code.includes('sessionStorage'), false, `${relPath} must not touch sessionStorage`);
      assert.equal(code.includes('/api/admin'), false, `${relPath} must not call /api/admin`);
    }

    for (const relPath of ['src/components/AuthView.tsx', 'src/components/AccountDashboardView.tsx']) {
      const code = stripComments(readProjectFile(relPath));
      assert.equal(
        /\b(localStorage|sessionStorage)\.(getItem|setItem|removeItem|clear|key|length)\b|\b(localStorage|sessionStorage)\[|\bwindow\.(localStorage|sessionStorage)\b/.test(
          code
        ),
        false,
        `${relPath} must not access browser web storage`
      );
      assert.equal(code.includes('/api/admin'), false, `${relPath} must not call /api/admin`);
    }

    const profileSheetSrc = readProjectFile('src/components/ProfileSheet.tsx');
    assert.equal(/There is no account sign-in yet/i.test(profileSheetSrc), false);
    assert.equal(/No password account login is configured/i.test(profileSheetSrc), false);

    const apiKeysPanelSrc = readProjectFile('src/components/ApiKeysPanel.tsx');
    assert.equal(/End-user account sign-in is not yet implemented/i.test(apiKeysPanelSrc), false);
  });
});
