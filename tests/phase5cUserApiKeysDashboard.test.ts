import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { describe, it } from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  API_SCOPES as BACKEND_API_SCOPES,
} from '../server/services/api/apiAuth.js';
import {
  MAX_ROTATION_GRACE_SEC as BACKEND_MAX_ROTATION_GRACE_SEC,
} from '../server/services/api/apiTenantStore.js';
import { UserApiKeysSection } from '../src/components/UserApiKeysSection.js';
import {
  API_KEY_SCOPE_OPTIONS,
  MAX_ROTATION_GRACE_SEC as FRONTEND_MAX_ROTATION_GRACE_SEC,
  USER_SELF_SERVICE_API_SCOPES,
  UserApiKeysClientError,
  createMyOrgApiKey,
  ensureMyOrgDefaultConsumer,
  isValidRotationGracePeriodSec,
  listMyOrgApiKeys,
  listMyOrgConsumers,
  renameMyOrgApiKey,
  revokeMyOrgApiKey,
  rotateMyOrgApiKey,
  type UserApiConsumerRecord,
  type UserOrganizationMembershipItem,
  type UserOwnedApiCredentialSummary,
} from '../src/utils/userApiKeysApi.js';
import { isUnauthenticatedError } from '../src/utils/userAuthState.js';

const ORG_ID = '01950000-0000-7000-8000-000000000101';
const OTHER_ORG_ID = '01950000-0000-7000-8000-000000000199';
const CONSUMER_ID = '01950000-0000-7000-8000-000000000201';
const OWNER_USER_ID = '01950000-0000-7000-8000-000000000301';
const DEV_USER_ID = '01950000-0000-7000-8000-000000000302';
const NOW = '2027-01-01T12:00:00.000Z';

function makeOrg(
  role: 'owner' | 'developer' | 'viewer',
  permissions: UserOrganizationMembershipItem['permissions'],
  userId: string
): UserOrganizationMembershipItem {
  return {
    organization: {
      id: ORG_ID,
      slug: 'veriq-test-lab',
      name: 'VERIQ Test Lab',
      status: 'active',
      planTier: 'pilot',
      rateLimitRpm: 60,
      burstLimit: 15,
      concurrencyLimit: 5,
      dailyQuota: 500,
      monthlyUnitQuota: 30000,
      createdAt: NOW,
      updatedAt: NOW,
    },
    membership: {
      id: '01950000-0000-7000-8000-000000000401',
      organizationId: ORG_ID,
      userId,
      displayName: `User ${role}`,
      role,
      status: 'active',
      createdAt: NOW,
      updatedAt: NOW,
    },
    permissions,
  };
}

function makeCred(
  overrides: Partial<UserOwnedApiCredentialSummary> = {}
): UserOwnedApiCredentialSummary {
  return {
    id: '01950000-0000-7000-8000-000000000501',
    organizationId: ORG_ID,
    consumerId: CONSUMER_ID,
    environment: 'test',
    publicKeyId: 'pubabcd1234',
    keyPrefix: 'veriq_test_pubabcd1234',
    pepperVersion: 1,
    scopes: ['evidence:verify', 'evidence:read'],
    status: 'active',
    ownerUserId: DEV_USER_ID,
    createdByUserId: DEV_USER_ID,
    createdByActorKind: 'registered_user',
    label: 'Lab Worker Key',
    rotatedFromId: null,
    graceExpiresAt: null,
    expiresAt: '2027-06-01T00:00:00.000Z',
    revokedAt: null,
    revocationReason: null,
    lastUsedAt: NOW,
    createdAt: NOW,
    updatedAt: NOW,
    ...overrides,
  };
}

const SAMPLE_CONSUMERS: UserApiConsumerRecord[] = [
  {
    id: CONSUMER_ID,
    organizationId: ORG_ID,
    name: 'Sandbox App',
    environment: 'test',
    status: 'active',
    description: 'Primary test consumer',
    createdAt: NOW,
    updatedAt: NOW,
  },
];

describe('Phase 5C: User API Key Management Dashboard', () => {
  it('keeps MAX_ROTATION_GRACE_SEC and API scopes synchronized with backend constants', () => {
    assert.equal(FRONTEND_MAX_ROTATION_GRACE_SEC, BACKEND_MAX_ROTATION_GRACE_SEC);
    assert.equal(FRONTEND_MAX_ROTATION_GRACE_SEC, 7 * 24 * 3600);

    const backendSet = new Set<string>(BACKEND_API_SCOPES);
    assert.ok(USER_SELF_SERVICE_API_SCOPES.length > 0);
    for (const scope of USER_SELF_SERVICE_API_SCOPES) {
      assert.equal(backendSet.has(scope), true, `Unknown frontend scope: ${scope}`);
    }
    assert.equal(
      USER_SELF_SERVICE_API_SCOPES.includes('credentials:manage'),
      false,
      'Admin credentials:manage scope must not be exposed in self-service UI'
    );
    for (const opt of API_KEY_SCOPE_OPTIONS) {
      assert.ok(opt.labelEn.trim().length > 0);
      assert.ok(opt.labelBn.trim().length > 0);
    }

    assert.equal(isValidRotationGracePeriodSec(0), true);
    assert.equal(isValidRotationGracePeriodSec(3600), true);
    assert.equal(isValidRotationGracePeriodSec(FRONTEND_MAX_ROTATION_GRACE_SEC), true);
    assert.equal(isValidRotationGracePeriodSec(-1), false);
    assert.equal(isValidRotationGracePeriodSec(FRONTEND_MAX_ROTATION_GRACE_SEC + 1), false);
    assert.equal(isValidRotationGracePeriodSec(12.5), false);
    assert.equal(isValidRotationGracePeriodSec(Number.NaN), false);
    assert.equal(isValidRotationGracePeriodSec(Number.POSITIVE_INFINITY), false);
  });

  it('wires UserApiKeysSection to org-scoped /api/me client functions without secret persistence or logging', () => {
    const src = fs.readFileSync(
      path.join(process.cwd(), 'src/components/UserApiKeysSection.tsx'),
      'utf8'
    );
    for (const fnName of [
      'createMyOrgApiKey',
      'ensureMyOrgDefaultConsumer',
      'renameMyOrgApiKey',
      'rotateMyOrgApiKey',
      'revokeMyOrgApiKey',
      'listMyOrgApiKeys',
      'listMyOrgConsumers',
      'MAX_ROTATION_GRACE_SEC',
    ]) {
      assert.ok(src.includes(fnName), `UserApiKeysSection must reference ${fnName}`);
    }
    assert.doesNotMatch(src, /\blocalStorage\b|\bsessionStorage\b/);
    assert.doesNotMatch(src, /console\.(?:log|info|warn|error|debug)\s*\(/);
    assert.match(src, /setOneTimeKey\(null\)/);
    assert.match(src, /Confirm revoke/);
    assert.match(src, /Confirm rotate/);
  });

  it('renders loading, zero-org onboarding, unauthorized listing, and bilingual EN/BN views', () => {
    const loadingHtml = renderToStaticMarkup(
      React.createElement(UserApiKeysSection, {
        uiLanguage: 'en',
        organizations: [],
        organizationsLoaded: false,
        onWorkspaceCreated: () => undefined,
        onSessionExpired: () => undefined,
        onToast: () => undefined,
      })
    );
    assert.match(loadingHtml, /aria-busy="true"/);

    const zeroOrgBnHtml = renderToStaticMarkup(
      React.createElement(UserApiKeysSection, {
        uiLanguage: 'bn',
        organizations: [],
        organizationsLoaded: true,
        onWorkspaceCreated: () => undefined,
        onSessionExpired: () => undefined,
        onToast: () => undefined,
      })
    );
    assert.match(zeroOrgBnHtml, /ব্যক্তিগত ডেভেলপার ওয়ার্কস্পেস তৈরি করুন/);

    const noListOrg = makeOrg(
      'viewer',
      {
        canReadOrg: true,
        canReadConsumers: false,
        listKeysScope: 'none',
        canCreateKeys: false,
        manageKeysScope: 'none',
      },
      DEV_USER_ID
    );
    const noListHtml = renderToStaticMarkup(
      React.createElement(UserApiKeysSection, {
        uiLanguage: 'en',
        organizations: [noListOrg],
        organizationsLoaded: true,
        onWorkspaceCreated: () => undefined,
        onSessionExpired: () => undefined,
        onToast: () => undefined,
        initialSectionState: {
          selectedOrgId: ORG_ID,
          apiKeys: [],
          consumers: [],
        },
      })
    );
    assert.match(noListHtml, /does not include API key listing/);
    assert.doesNotMatch(noListHtml, /Create new API key/);
  });

  it('enforces organization role permissions for create, rename, rotate, and revoke actions', () => {
    const ownKey = makeCred({ id: '01950000-0000-7000-8000-000000000511', ownerUserId: DEV_USER_ID, label: 'Own Dev Key' });
    const otherUserKey = makeCred({ id: '01950000-0000-7000-8000-000000000512', ownerUserId: OWNER_USER_ID, label: 'Owner Key' });
    const adminKey = makeCred({
      id: '01950000-0000-7000-8000-000000000513',
      ownerUserId: null,
      createdByActorKind: 'crawler_admin',
      label: 'Admin Managed Key',
    });
    const revokedKey = makeCred({
      id: '01950000-0000-7000-8000-000000000514',
      ownerUserId: DEV_USER_ID,
      status: 'revoked',
      revocationReason: 'Compromised token',
      label: 'Revoked Key',
    });
    const rotatingKey = makeCred({
      id: '01950000-0000-7000-8000-000000000515',
      ownerUserId: DEV_USER_ID,
      status: 'rotating',
      graceExpiresAt: '2027-01-02T12:00:00.000Z',
      expiresAt: null,
      label: 'Rotating Key',
    });

    // Viewer: cannot create or manage any keys
    const viewerOrg = makeOrg(
      'viewer',
      {
        canReadOrg: true,
        canReadConsumers: true,
        listKeysScope: 'org_user_owned',
        canCreateKeys: false,
        manageKeysScope: 'none',
      },
      DEV_USER_ID
    );
    const viewerHtml = renderToStaticMarkup(
      React.createElement(UserApiKeysSection, {
        uiLanguage: 'en',
        organizations: [viewerOrg],
        organizationsLoaded: true,
        onWorkspaceCreated: () => undefined,
        onSessionExpired: () => undefined,
        onToast: () => undefined,
        initialSectionState: {
          selectedOrgId: ORG_ID,
          apiKeys: [ownKey, revokedKey, rotatingKey],
          consumers: SAMPLE_CONSUMERS,
        },
      })
    );
    assert.doesNotMatch(viewerHtml, /Create new API key/);
    assert.doesNotMatch(viewerHtml, />Rename</);
    assert.doesNotMatch(viewerHtml, />Rotate</);
    assert.doesNotMatch(viewerHtml, />Revoke</);
    assert.match(viewerHtml, /Compromised token/);
    assert.match(viewerHtml, /Rotating \(Grace\)/);
    assert.match(viewerHtml, /Grace ends:/);
    assert.match(viewerHtml, /Expires: Never/);

    // Developer: only manages OWN active/rotating registered_user keys
    const devOrg = makeOrg(
      'developer',
      {
        canReadOrg: true,
        canReadConsumers: true,
        listKeysScope: 'own',
        canCreateKeys: true,
        manageKeysScope: 'own',
      },
      DEV_USER_ID
    );
    const devHtml = renderToStaticMarkup(
      React.createElement(UserApiKeysSection, {
        uiLanguage: 'en',
        organizations: [devOrg],
        organizationsLoaded: true,
        onWorkspaceCreated: () => undefined,
        onSessionExpired: () => undefined,
        onToast: () => undefined,
        initialSectionState: {
          selectedOrgId: ORG_ID,
          apiKeys: [ownKey, otherUserKey, adminKey, revokedKey],
          consumers: SAMPLE_CONSUMERS,
        },
      })
    );
    assert.match(devHtml, /Create new API key/);
    const renameButtons = devHtml.match(/>Rename</g) ?? [];
    const rotateButtons = devHtml.match(/>Rotate</g) ?? [];
    const revokeButtons = devHtml.match(/>Revoke</g) ?? [];
    assert.equal(renameButtons.length, 1, 'Developer sees Rename only on own active key');
    assert.equal(rotateButtons.length, 1, 'Developer sees Rotate only on own active key');
    assert.equal(revokeButtons.length, 1, 'Developer sees Revoke only on own active key');
  });

  it('exercises org-scoped client functions (list, create, rename, rotate, revoke, CSRF, errors, session expiry)', async () => {
    const requests: Array<{
      method: string;
      url: string;
      csrf: string | undefined;
      credentials?: string;
      body: any;
    }> = [];

    const origFetch = globalThis.fetch;
    const server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const rawBody = Buffer.concat(chunks).toString('utf8');
      const parsedBody = rawBody ? JSON.parse(rawBody) : undefined;
      const url = req.url ?? '';
      const method = req.method ?? 'GET';
      const csrf = typeof req.headers['x-requested-with'] === 'string' ? req.headers['x-requested-with'] : undefined;
      requests.push({ method, url, csrf, body: parsedBody });

      res.setHeader('Content-Type', 'application/json');

      if (url.includes(OTHER_ORG_ID)) {
        res.statusCode = 403;
        res.end(JSON.stringify({ code: 'CROSS_ORG_DENIED', error: 'Forbidden' }));
        return;
      }

      if (url.includes('expired-key')) {
        res.statusCode = 401;
        res.end(JSON.stringify({ code: 'UNAUTHENTICATED', error: 'Session expired' }));
        return;
      }

      if (method === 'GET' && url === `/api/me/organizations/${ORG_ID}/consumers`) {
        res.end(JSON.stringify({ consumers: SAMPLE_CONSUMERS }));
        return;
      }
      if (method === 'POST' && url === `/api/me/organizations/${ORG_ID}/consumers/default`) {
        res.end(
          JSON.stringify({
            consumer: {
              ...SAMPLE_CONSUMERS[0],
              environment: parsedBody.environment,
              name: parsedBody.environment === 'live' ? 'Default Live Consumer' : 'Default Test Consumer',
            },
          })
        );
        return;
      }
      if (method === 'GET' && url === `/api/me/organizations/${ORG_ID}/api-keys`) {
        res.end(JSON.stringify({ apiKeys: [makeCred()] }));
        return;
      }
      if (method === 'POST' && url === `/api/me/organizations/${ORG_ID}/api-keys`) {
        res.statusCode = 201;
        res.end(
          JSON.stringify({
            apiKey: 'veriq_test_pubnewkey.secretvalue1234567890abcdef1234567890',
            credential: makeCred({ label: parsedBody.label, environment: parsedBody.environment }),
          })
        );
        return;
      }
      if (method === 'PATCH' && url.startsWith(`/api/me/organizations/${ORG_ID}/api-keys/`)) {
        res.end(JSON.stringify({ credential: makeCred({ label: parsedBody.label }) }));
        return;
      }
      if (method === 'POST' && url.endsWith('/rotate')) {
        if (parsedBody.gracePeriodSec > BACKEND_MAX_ROTATION_GRACE_SEC) {
          res.statusCode = 400;
          res.end(JSON.stringify({ code: 'VALIDATION_ERROR', error: 'gracePeriodSec out of range' }));
          return;
        }
        res.statusCode = 201;
        res.end(
          JSON.stringify({
            previous: makeCred({ status: parsedBody.gracePeriodSec > 0 ? 'rotating' : 'revoked' }),
            apiKey: 'veriq_test_pubrotkey.secretrotated1234567890abcdef1234567890',
            credential: makeCred({ keyPrefix: 'veriq_test_pubrotkey' }),
          })
        );
        return;
      }
      if (method === 'POST' && url.endsWith('/revoke')) {
        res.end(
          JSON.stringify({
            credential: makeCred({ status: 'revoked', revocationReason: parsedBody.reason ?? null }),
          })
        );
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'Not found' }));
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    assert(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
      const target = typeof input === 'string' && input.startsWith('/') ? `${baseUrl}${input}` : input;
      if (requests.length >= 0 && init?.credentials) {
        // verify credentials: 'include' is passed
        assert.equal(init.credentials, 'include');
      }
      return origFetch(target, init);
    }) as typeof fetch;

    try {
      const cons = await listMyOrgConsumers(ORG_ID);
      assert.equal(cons.consumers.length, 1);

      const provisionedConsumer = await ensureMyOrgDefaultConsumer(ORG_ID, 'test');
      assert.equal(provisionedConsumer.consumer.environment, 'test');
      assert.equal(provisionedConsumer.consumer.status, 'active');
      assert.equal(provisionedConsumer.consumer.organizationId, ORG_ID);

      const list = await listMyOrgApiKeys(ORG_ID);
      assert.equal(list.apiKeys.length, 1);

      const created = await createMyOrgApiKey(ORG_ID, {
        consumerId: CONSUMER_ID,
        environment: 'test',
        label: 'CI Bot',
        scopes: ['evidence:verify', 'evidence:read'],
      });
      assert.match(created.apiKey, /^veriq_test_/);

      const renamed = await renameMyOrgApiKey(ORG_ID, created.credential.id, 'CI Bot v2');
      assert.equal(renamed.credential.label, 'CI Bot v2');

      const rotated = await rotateMyOrgApiKey(ORG_ID, created.credential.id, {
        gracePeriodSec: FRONTEND_MAX_ROTATION_GRACE_SEC,
      });
      assert.equal(rotated.previous.status, 'rotating');

      await assert.rejects(
        () =>
          rotateMyOrgApiKey(ORG_ID, created.credential.id, {
            gracePeriodSec: FRONTEND_MAX_ROTATION_GRACE_SEC + 1,
          }),
        (err: unknown) => err instanceof UserApiKeysClientError && err.status === 400
      );

      const revoked = await revokeMyOrgApiKey(ORG_ID, created.credential.id, 'Routine teardown');
      assert.equal(revoked.credential.status, 'revoked');
      assert.equal(revoked.credential.revocationReason, 'Routine teardown');

      await assert.rejects(
        () => listMyOrgApiKeys(OTHER_ORG_ID),
        (err: unknown) =>
          err instanceof UserApiKeysClientError &&
          err.status === 403 &&
          err.code === 'CROSS_ORG_DENIED'
      );

      await assert.rejects(
        () => renameMyOrgApiKey(ORG_ID, 'expired-key', 'New Label'),
        (err: unknown) => isUnauthenticatedError(err)
      );

      // Every mutating request sends X-Requested-With CSRF header
      for (const r of requests) {
        if (r.method !== 'GET') {
          assert.equal(r.csrf, 'veriq-client', `Missing CSRF header on ${r.method} ${r.url}`);
        }
      }
    } finally {
      globalThis.fetch = origFetch;
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
    }
  });

  it('renders missing/disabled consumer provisioning CTA only for authorized creators and filters consumers by active org', () => {
    const ownerOrg = makeOrg(
      'owner',
      {
        canReadOrg: true,
        canReadConsumers: true,
        listKeysScope: 'org_user_owned',
        canCreateKeys: true,
        manageKeysScope: 'org_user_owned',
      },
      OWNER_USER_ID
    );

    const missingBnHtml = renderToStaticMarkup(
      React.createElement(UserApiKeysSection, {
        uiLanguage: 'bn',
        organizations: [ownerOrg],
        organizationsLoaded: true,
        onWorkspaceCreated: () => undefined,
        onSessionExpired: () => undefined,
        onToast: () => undefined,
        initialSectionState: {
          selectedOrgId: ORG_ID,
          apiKeys: [],
          consumers: [
            {
              ...SAMPLE_CONSUMERS[0],
              id: '01950000-0000-7000-8000-000000000299',
              organizationId: OTHER_ORG_ID,
              name: 'Foreign Org Consumer',
            },
          ],
          createOpen: true,
        },
      })
    );
    assert.match(missingBnHtml, /নির্বাচিত &quot;test&quot; এনভায়রনমেন্টে কোনো সক্রিয় কনজিউমার অ্যাপ নেই।/);
    assert.match(missingBnHtml, /data-provision-default-consumer="true"/);
    assert.match(missingBnHtml, /ডিফল্ট &quot;test&quot; কনজিউমার অ্যাপ তৈরি করুন/);
    assert.doesNotMatch(missingBnHtml, /Foreign Org Consumer/);

    const disabledEnHtml = renderToStaticMarkup(
      React.createElement(UserApiKeysSection, {
        uiLanguage: 'en',
        organizations: [ownerOrg],
        organizationsLoaded: true,
        onWorkspaceCreated: () => undefined,
        onSessionExpired: () => undefined,
        onToast: () => undefined,
        initialSectionState: {
          selectedOrgId: ORG_ID,
          apiKeys: [],
          consumers: [
            {
              ...SAMPLE_CONSUMERS[0],
              status: 'disabled',
            },
          ],
          createOpen: true,
        },
      })
    );
    assert.match(disabledEnHtml, /are disabled, and no active consumer app is available/);
    assert.match(disabledEnHtml, /Provision default &quot;test&quot; consumer app/);

    const activeEnHtml = renderToStaticMarkup(
      React.createElement(UserApiKeysSection, {
        uiLanguage: 'en',
        organizations: [ownerOrg],
        organizationsLoaded: true,
        onWorkspaceCreated: () => undefined,
        onSessionExpired: () => undefined,
        onToast: () => undefined,
        initialSectionState: {
          selectedOrgId: ORG_ID,
          apiKeys: [],
          consumers: SAMPLE_CONSUMERS,
          createOpen: true,
        },
      })
    );
    assert.match(activeEnHtml, /Sandbox App \(test\)/);
    assert.doesNotMatch(activeEnHtml, /data-provision-default-consumer="true"/);
  });
});
