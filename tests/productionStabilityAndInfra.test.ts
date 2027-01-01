import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import React, { useState } from 'react';
import { createRoot } from 'react-dom/client';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  AccountDashboardView,
  type DashboardSectionLoaders,
} from '../src/components/AccountDashboardView.js';
import {
  UserApiKeysClientError,
  type PublicUserSessionListItem,
  type PublicUserSessionSummary,
  type PublicUserSummary,
  type UserOrganizationMembershipItem,
} from '../src/utils/userApiKeysApi.js';
import {
  buildAuthenticatedUserRateLimitKey,
  createRateLimiter,
  isGlobalApiLimiterExcludedPath,
  sanitizeRateLimitEndpoint,
} from '../server/security.js';
import { createVeriqApp } from '../server.js';
import {
  REQUIRED_VERSIONS,
  discoverMigrations,
  runMigrations,
  runStaticMigrationChecks,
} from '../scripts/run-migrations.js';
import {
  CONTROL_PLANE_ADMIN_DSN_ENV,
  CONTROL_PLANE_PROD_APPROVAL_ENV,
  CONTROL_PLANE_PROD_APPROVAL_VALUE,
  CONTROL_PLANE_ROLE_PROVISION_CONFIRM_ENV,
  CONTROL_PLANE_ROLE_PROVISION_CONFIRM_VALUE,
  CONTROL_PLANE_TARGET_ENV,
  CONTROL_PLANE_VERIFIER_ENV,
  MIGRATION_ALLOWED_HOST_ENV,
  MIGRATION_BLOCKED_HOSTS_ENV,
  PROD_ALLOWED_HOST_ENV,
  PROD_EXPECTED_BRANCH_ID_ENV,
  PROD_EXPECTED_PROJECT_ID_ENV,
  buildSafeControlPlanePsqlInvocation,
  runGuardedControlPlaneRoleProvision,
  validateControlPlaneRoleProvisionConfig,
} from '../scripts/provision-control-plane-role.js';
import {
  EXPECTED_NEON_BRANCH_ID_ENV,
  EXPECTED_NEON_PROJECT_ID_ENV,
  NeonBranchGuardError,
} from '../server/services/neonBranchGuard.js';
import { PostgresNodeAdapter } from '../server/postgresAdapter.js';

function readProjectFile(relPath: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), relPath), 'utf8');
}

const SAMPLE_USER: PublicUserSummary = {
  id: '01950000-0000-7000-8000-000000000101',
  email: 'very.long.researcher.address+verification@veriq-newsroom.example.org',
  emailVerifiedAt: '2026-12-01T10:00:00.000Z',
  displayName: 'Nadia Rahman',
  status: 'active',
  lastLoginAt: '2026-12-30T10:00:00.000Z',
  createdAt: '2026-12-01T08:00:00.000Z',
  updatedAt: '2026-12-30T10:00:00.000Z',
};

const SAMPLE_SESSION: PublicUserSessionSummary = {
  id: '01950000-0000-7000-8000-000000000201',
  userId: SAMPLE_USER.id,
  createdAt: '2026-12-30T09:00:00.000Z',
  lastSeenAt: '2026-12-30T10:00:00.000Z',
  expiresAt: '2026-12-31T09:00:00.000Z',
};

const SAMPLE_SESSION_LIST_ITEM: PublicUserSessionListItem = {
  ...SAMPLE_SESSION,
  isCurrent: true,
};

const SAMPLE_ORG: UserOrganizationMembershipItem = {
  organization: {
    id: '01950000-0000-7000-8000-000000000301',
    slug: 'veriq-editorial-investigative-desks-global',
    name: 'VERIQ Editorial Investigative Lab',
    status: 'active',
    planTier: 'newsroom',
    rateLimitRpm: 120,
    burstLimit: 15,
    concurrencyLimit: 5,
    dailyQuota: 5000,
    monthlyUnitQuota: 30000,
    createdAt: '2026-12-01T08:00:00.000Z',
    updatedAt: '2026-12-30T10:00:00.000Z',
  },
  membership: {
    id: '01950000-0000-7000-8000-000000000401',
    organizationId: '01950000-0000-7000-8000-000000000301',
    userId: SAMPLE_USER.id,
    displayName: SAMPLE_USER.displayName,
    role: 'owner',
    status: 'active',
    createdAt: '2026-12-01T08:00:00.000Z',
    updatedAt: '2026-12-30T10:00:00.000Z',
  },
  permissions: {
    canReadOrg: true,
    canReadConsumers: true,
    listKeysScope: 'org_user_owned',
    canCreateKeys: true,
    manageKeysScope: 'org_user_owned',
  },
};

interface TinyDomElement {
  nodeType: number;
  tagName: string;
  nodeName: string;
  parentNode: TinyDomNode | null;
  childNodes: TinyDomNode[];
  ownerDocument: TinyDomDocument;
  attributes: Map<string, string>;
  listeners: Map<string, Set<(ev: { type: string; target: unknown; currentTarget: unknown; preventDefault: () => void; stopPropagation: () => void }) => void>>;
  style: Record<string, string>;
  value: string;
  checked: boolean;
  disabled: boolean;
  textContent: string;
  innerHTML: string;
  id: string;
  className: string;
  readonly firstChild: TinyDomNode | null;
  readonly lastChild: TinyDomNode | null;
  readonly nextSibling: TinyDomNode | null;
  readonly previousSibling: TinyDomNode | null;
  appendChild: <T extends TinyDomNode>(child: T) => T;
  insertBefore: <T extends TinyDomNode>(child: T, ref: TinyDomNode | null) => T;
  removeChild: <T extends TinyDomNode>(child: T) => T;
  setAttribute: (k: string, v: string) => void;
  getAttribute: (k: string) => string | null;
  removeAttribute: (k: string) => void;
  hasAttribute: (k: string) => boolean;
  addEventListener: (type: string, fn: (ev: any) => void) => void;
  removeEventListener: (type: string, fn: (ev: any) => void) => void;
  dispatchEvent: (ev: { type: string }) => boolean;
  focus: () => void;
}

type TinyDomNode = TinyDomElement;

interface TinyDomDocument {
  nodeType: number;
  documentElement: TinyDomElement;
  body: TinyDomElement;
  addEventListener: (type: string, fn: (ev: any) => void) => void;
  removeEventListener: (type: string, fn: (ev: any) => void) => void;
  createElement: (tag: string) => TinyDomElement;
  createElementNS: (_ns: string, tag: string) => TinyDomElement;
  createTextNode: (text: string) => TinyDomElement;
  createComment: (text: string) => TinyDomElement;
  createEvent: (type: string) => { initEvent: (name: string) => void };
}

function createTinyDom(): { window: Record<string, unknown>; document: TinyDomDocument } {
  const doc = {} as TinyDomDocument;

  const makeNode = (nodeType: number, tagName: string, text = ''): TinyDomElement => {
    const childNodes: TinyDomElement[] = [];
    const attrs = new Map<string, string>();
    const listeners = new Map<string, Set<(ev: any) => void>>();
    let textVal = text;

    const el: TinyDomElement = {
      nodeType,
      tagName: tagName.toUpperCase(),
      nodeName: nodeType === 3 ? '#text' : nodeType === 8 ? '#comment' : tagName.toUpperCase(),
      parentNode: null,
      childNodes,
      ownerDocument: doc,
      attributes: attrs,
      listeners,
      style: {},
      value: '',
      checked: false,
      disabled: false,
      get textContent() {
        if (nodeType === 3 || nodeType === 8) return textVal;
        return childNodes.map((c) => c.textContent).join('');
      },
      set textContent(v: string) {
        const s = String(v ?? '');
        textVal = s;
        if (nodeType === 1) {
          childNodes.length = 0;
          if (s) {
            const txt = makeNode(3, '#text', s);
            txt.parentNode = el;
            childNodes.push(txt);
          }
        }
      },
      get innerHTML() {
        return '';
      },
      set innerHTML(_v: string) {
        childNodes.length = 0;
      },
      get id() {
        return attrs.get('id') ?? '';
      },
      set id(v: string) {
        attrs.set('id', String(v));
      },
      get className() {
        return attrs.get('class') ?? '';
      },
      set className(v: string) {
        attrs.set('class', String(v));
      },
      get firstChild() {
        return childNodes[0] ?? null;
      },
      get lastChild() {
        return childNodes[childNodes.length - 1] ?? null;
      },
      get nextSibling() {
        if (!this.parentNode) return null;
        const idx = this.parentNode.childNodes.indexOf(this);
        return idx >= 0 ? (this.parentNode.childNodes[idx + 1] ?? null) : null;
      },
      get previousSibling() {
        if (!this.parentNode) return null;
        const idx = this.parentNode.childNodes.indexOf(this);
        return idx > 0 ? (this.parentNode.childNodes[idx - 1] ?? null) : null;
      },
      appendChild(child) {
        if (child.parentNode) {
          child.parentNode.removeChild(child);
        }
        child.parentNode = this;
        childNodes.push(child);
        return child;
      },
      insertBefore(child, ref) {
        if (child.parentNode) {
          child.parentNode.removeChild(child);
        }
        child.parentNode = this;
        if (!ref) {
          childNodes.push(child);
          return child;
        }
        const idx = childNodes.indexOf(ref);
        if (idx === -1) {
          childNodes.push(child);
        } else {
          childNodes.splice(idx, 0, child);
        }
        return child;
      },
      removeChild(child) {
        const idx = childNodes.indexOf(child);
        if (idx !== -1) {
          childNodes.splice(idx, 1);
          child.parentNode = null;
        }
        return child;
      },
      setAttribute(k, v) {
        const str = String(v);
        attrs.set(k, str);
        if (k === 'disabled') this.disabled = true;
      },
      getAttribute(k) {
        return attrs.get(k) ?? null;
      },
      removeAttribute(k) {
        attrs.delete(k);
        if (k === 'disabled') this.disabled = false;
      },
      hasAttribute(k) {
        return attrs.has(k);
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, new Set());
        listeners.get(type)!.add(fn);
      },
      removeEventListener(type, fn) {
        listeners.get(type)?.delete(fn);
      },
      dispatchEvent(ev) {
        const eventObj = {
          ...ev,
          target: this,
          currentTarget: this,
          preventDefault: () => {},
          stopPropagation: () => {},
        };
        let node: TinyDomElement | null = this;
        while (node) {
          const set = node.listeners.get(ev.type);
          if (set) {
            for (const fn of set) {
              fn({ ...eventObj, currentTarget: node });
            }
          }
          node = node.parentNode;
        }
        return true;
      },
      focus() {},
    };
    return el;
  };

  doc.nodeType = 9;
  doc.documentElement = makeNode(1, 'html');
  doc.body = makeNode(1, 'body');
  doc.documentElement.appendChild(doc.body);
  const docListeners = new Map<string, Set<(ev: any) => void>>();
  doc.addEventListener = (type, fn) => {
    if (!docListeners.has(type)) docListeners.set(type, new Set());
    docListeners.get(type)!.add(fn);
  };
  doc.removeEventListener = (type, fn) => {
    docListeners.get(type)?.delete(fn);
  };
  doc.createElement = (tag) => makeNode(1, tag);
  doc.createElementNS = (_ns, tag) => makeNode(1, tag);
  doc.createTextNode = (text) => makeNode(3, '#text', text);
  doc.createComment = (text) => makeNode(8, '#comment', text);
  doc.createEvent = () => ({ initEvent: () => {} });

  const win: Record<string, unknown> = {
    document: doc,
    Node: class {},
    Element: class {},
    HTMLElement: class {},
    HTMLIFrameElement: class {},
    getComputedStyle: () => ({}),
    addEventListener: () => {},
    removeEventListener: () => {},
    event: undefined,
  };
  return { window: win, document: doc };
}

function findButtonsByText(root: TinyDomElement, match: RegExp): TinyDomElement[] {
  const out: TinyDomElement[] = [];
  const walk = (node: TinyDomElement) => {
    if (node.tagName === 'BUTTON' && match.test(node.textContent)) {
      out.push(node);
    }
    for (const child of node.childNodes) {
      walk(child);
    }
  };
  walk(root);
  return out;
}

describe('Phase A: AccountDashboardView request loop prevention', () => {
  it('App.tsx and AccountDashboardView.tsx enforce memoized handlers and per-mount / in-flight guards', () => {
    const appSrc = readProjectFile('src/App.tsx');
    const dashSrc = readProjectFile('src/components/AccountDashboardView.tsx');

    assert.match(appSrc, /const handleAccountLoggedOut = useCallback\(/);
    assert.match(appSrc, /const handleAccountSessionExpired = useCallback\(/);
    assert.match(appSrc, /const handleAccountBack = useCallback\(/);
    assert.match(appSrc, /key=\{authUser\.id\}/);

    assert.match(dashSrc, /initialLoadStartedRef/);
    assert.match(dashSrc, /inFlightLoadRef/);
    assert.match(dashSrc, /callbacksRef\.current/);
    assert.doesNotMatch(dashSrc, /Promise\.all\(/);
    assert.match(dashSrc, /Promise\.allSettled\(/);
  });

  it('mounts once even when parent callback identities change on every render, dedupes manual refresh, and never retries 429', async () => {
    const prevGlobals = {
      window: (globalThis as Record<string, unknown>).window,
      document: (globalThis as Record<string, unknown>).document,
      IS_REACT_ACT_ENVIRONMENT: (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT,
    };
    const { window: win, document: doc } = createTinyDom();
    (globalThis as Record<string, unknown>).window = win;
    (globalThis as Record<string, unknown>).document = doc;
    (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;

    const container = doc.createElement('div');
    doc.body.appendChild(container);
    const root = createRoot(container as unknown as Element);

    try {
      const counts = { account: 0, orgs: 0, sessions: 0 };
      const loaders: DashboardSectionLoaders = {
        getMyAccount: async () => {
          counts.account += 1;
          return { authenticated: true, user: SAMPLE_USER, session: SAMPLE_SESSION };
        },
        listMyOrganizations: async () => {
          counts.orgs += 1;
          return { organizations: [SAMPLE_ORG] };
        },
        listMySessions: async () => {
          counts.sessions += 1;
          return { sessions: [SAMPLE_SESSION_LIST_ITEM] };
        },
      };

      let triggerParentRerender: (() => void) | null = null;
      let parentRenderCount = 0;

      function ParentHarness() {
        const [tick, setTick] = useState(0);
        parentRenderCount += 1;
        triggerParentRerender = () => setTick((t) => t + 1);
        return React.createElement(AccountDashboardView, {
          user: SAMPLE_USER,
          session: SAMPLE_SESSION,
          uiLanguage: tick % 2 === 0 ? 'en' : 'bn',
          sectionLoaders: loaders,
          // Deliberately pass brand-new inline lambdas on every parent render!
          onUserUpdated: () => setTick((t) => t + 1),
          onSessionUpdated: () => setTick((t) => t + 1),
          onSessionExpired: () => setTick((t) => t + 1),
          onLoggedOut: () => {},
          onBack: () => {},
          onToast: () => {},
        });
      }

      await React.act(async () => {
        root.render(React.createElement(ParentHarness));
      });
      await React.act(async () => {
        triggerParentRerender?.();
      });
      await React.act(async () => {
        triggerParentRerender?.();
      });

      assert.ok(parentRenderCount >= 3, `Expected multiple parent re-renders, got ${parentRenderCount}`);
      assert.equal(counts.account, 1);
      assert.equal(counts.orgs, 1);
      assert.equal(counts.sessions, 1);

      // Simulate overlapping manual refresh while previous request is still pending
      let resolveRefresh!: () => void;
      const pendingRefreshPromise = new Promise<void>((resolve) => {
        resolveRefresh = resolve;
      });
      loaders.getMyAccount = async () => {
        counts.account += 1;
        await pendingRefreshPromise;
        return { authenticated: true, user: SAMPLE_USER, session: SAMPLE_SESSION };
      };

      const refreshButtons = findButtonsByText(container, /Refresh|রিফ্রেশ/i);
      assert.ok(refreshButtons.length >= 1, 'Refresh button must be rendered');
      const refreshBtn = refreshButtons[0];

      await React.act(async () => {
        refreshBtn.dispatchEvent({ type: 'click' });
        refreshBtn.dispatchEvent({ type: 'click' });
      });

      assert.equal(counts.account, 2, 'Overlapping double-click must trigger only one reload');
      assert.equal(counts.orgs, 2);
      assert.equal(counts.sessions, 2);

      await React.act(async () => {
        resolveRefresh();
      });

      // Simulate HTTP 429 on organizations & verify ZERO automatic retries occur
      const orgsBefore429 = counts.orgs;
      loaders.getMyAccount = async () => {
        counts.account += 1;
        return { authenticated: true, user: SAMPLE_USER, session: SAMPLE_SESSION };
      };
      loaders.listMyOrganizations = async () => {
        counts.orgs += 1;
        throw new UserApiKeysClientError(429, 'HTTP_RATE_LIMIT', 'Too many requests');
      };

      await React.act(async () => {
        refreshBtn.dispatchEvent({ type: 'click' });
      });

      assert.equal(counts.orgs, orgsBefore429 + 1, 'HTTP 429 must NOT enter an automatic retry loop');
      assert.match(container.textContent, /Nadia Rahman/);
    } finally {
      await React.act(async () => {
        root.unmount();
      });
      (globalThis as Record<string, unknown>).window = prevGlobals.window;
      (globalThis as Record<string, unknown>).document = prevGlobals.document;
      (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT =
        prevGlobals.IS_REACT_ACT_ENVIRONMENT;
    }
  });
});

describe('Phase B: Mobile Organization UI visibility & flex/wrap layout', () => {
  it('ensures CSS keeps #veriq-chat scrollable without hiding organizations at 320px..430px', () => {
    const css = readProjectFile('src/index.css');

    assert.match(css, /#veriq-app\s*\{[^}]*width:\s*100%/i);
    assert.match(css, /#veriq-chat\s*\{[^}]*min-height:\s*0/i);
    assert.match(css, /#veriq-chat\s*\{[^}]*overflow-y:\s*auto/i);
    assert.match(css, /#veriq-chat\s*\{[^}]*overflow-x:\s*hidden/i);
    assert.match(css, /\.veriq-wrap-anywhere\s*\{[^}]*overflow-wrap:\s*anywhere/i);
    assert.match(css, /\.veriq-session-kv\s*\{[^}]*flex-wrap:\s*wrap/i);
    assert.doesNotMatch(
      css,
      /(?:#veriq-orgs-section|\.veriq-orgs-card)[^}]*(?:display:\s*none|visibility:\s*hidden)/i
    );
  });

  it('renders visible Organization Memberships & long tokens with safe wrapping classes at mobile widths', () => {
    const markup = renderToStaticMarkup(
      React.createElement(AccountDashboardView, {
        user: SAMPLE_USER,
        session: SAMPLE_SESSION,
        uiLanguage: 'en',
        initialDashboardState: {
          user: SAMPLE_USER,
          session: SAMPLE_SESSION,
          organizations: [SAMPLE_ORG],
          sessions: [SAMPLE_SESSION_LIST_ITEM],
          organizationsLoaded: true,
          sessionsLoaded: true,
        },
        onUserUpdated: () => {},
        onSessionUpdated: () => {},
        onSessionExpired: () => {},
        onLoggedOut: () => {},
        onBack: () => {},
        onToast: () => {},
      })
    );

    assert.match(markup, /id="veriq-orgs-section"/);
    assert.match(markup, /data-dashboard-section="organizations"/);
    assert.match(markup, /Organization Memberships/);
    assert.match(markup, /VERIQ Editorial Investigative Lab/);
    assert.match(markup, /veriq-wrap-anywhere/);
    assert.match(markup, /veriq-orgs-card/);
    // Ensure long email/ID/slug elements use overflow-wrap: anywhere instead of brittle clipping
    assert.match(markup, /veriq-wrap-anywhere/);
    // Also verify zero-org empty state renders visibly without errors
    const zeroOrgMarkup = renderToStaticMarkup(
      React.createElement(AccountDashboardView, {
        user: SAMPLE_USER,
        session: SAMPLE_SESSION,
        uiLanguage: 'en',
        initialDashboardState: {
          user: SAMPLE_USER,
          session: SAMPLE_SESSION,
          organizations: [],
          sessions: [SAMPLE_SESSION_LIST_ITEM],
          organizationsLoaded: true,
          sessionsLoaded: true,
        },
        onUserUpdated: () => {},
        onSessionUpdated: () => {},
        onSessionExpired: () => {},
        onLoggedOut: () => {},
        onBack: () => {},
        onToast: () => {},
      })
    );
    assert.match(zeroOrgMarkup, /id="veriq-orgs-section"/);
    assert.match(zeroOrgMarkup, /You do not belong to any organization yet/i);
  });
});

describe('Phase C: Rate limiting isolation and safe structured HTTP_RATE_LIMIT logging', () => {
  it('excludes /api/me* and /api/health* from global IP bucket and hashes session keys safely', () => {
    assert.equal(isGlobalApiLimiterExcludedPath('/me'), true);
    assert.equal(isGlobalApiLimiterExcludedPath('/me/organizations'), true);
    assert.equal(isGlobalApiLimiterExcludedPath('/api/me/sessions'), true);
    assert.equal(isGlobalApiLimiterExcludedPath('/health'), true);
    assert.equal(isGlobalApiLimiterExcludedPath('/health/live'), true);
    assert.equal(isGlobalApiLimiterExcludedPath('/api/health/ready'), true);
    assert.equal(isGlobalApiLimiterExcludedPath('/search'), false);
    assert.equal(isGlobalApiLimiterExcludedPath('/investigate'), false);

    const rawSecretSession = 'secret_session_token_value_1234567890abcdef';
    const key1 = buildAuthenticatedUserRateLimitKey({
      headers: { cookie: `veriq_user_sid=${rawSecretSession}` },
      ip: '10.0.0.1',
    } as unknown as express.Request);
    const key2 = buildAuthenticatedUserRateLimitKey({
      headers: { cookie: `veriq_user_sid=another_session_token_value_abcdef123456` },
      ip: '10.0.0.1',
    } as unknown as express.Request);

    assert.match(key1, /^user_sid:[0-9a-f]{16}$/);
    assert.notEqual(key1, key2);
    assert.equal(key1.includes(rawSecretSession), false);
  });

  it('sanitizes UUID/token segments in endpoints and emits secret-free http.rate_limit structured logs', () => {
    const endpoint = sanitizeRateLimitEndpoint({
      originalUrl:
        '/api/me/organizations/01950000-0000-7000-8000-000000000301/users/alice@example.com?token=secret123',
      method: 'GET',
    } as unknown as express.Request);

    assert.equal(endpoint.includes('?'), false);
    assert.equal(endpoint.includes('secret123'), false);
    assert.equal(endpoint.includes('01950000-0000-7000-8000-000000000301'), false);
    assert.equal(endpoint.includes('alice@example.com'), false);
    assert.match(endpoint, /:id/);
    assert.match(endpoint, /:email/);

    const warnings: string[] = [];
    const origWarn = console.warn;
    console.warn = (...args: unknown[]) => {
      warnings.push(args.map(String).join(' '));
    };

    try {
      const limiter = createRateLimiter({
        name: 'test_limiter',
        limiterScope: 'ip',
        windowMs: 60_000,
        maxRequests: 1,
      });

      const makeReq = (cid: string) =>
        ({
          method: 'POST',
          originalUrl: '/api/investigate?Authorization=Bearer+secret999',
          path: '/investigate',
          ip: '198.51.100.10',
          socket: { remoteAddress: '198.51.100.10' },
          headers: {
            cookie: 'veriq_user_sid=SuperSecretCookieValue123456',
            authorization: 'Bearer SuperSecretBearerToken',
          },
          requestContext: { correlationId: cid },
        }) as unknown as express.Request;

      const makeRes = () => {
        const headers = new Map<string, string>();
        let statusCode = 200;
        let body: unknown = null;
        return {
          locals: { veriqCorrelationId: 'corr-429-test' },
          setHeader: (k: string, v: string) => headers.set(k.toLowerCase(), v),
          status: (s: number) => {
            statusCode = s;
            return {
              json: (b: unknown) => {
                body = b;
              },
            };
          },
          get statusCode() {
            return statusCode;
          },
          get body() {
            return body;
          },
          headers,
        };
      };

      const res1 = makeRes();
      let nextCalled = false;
      limiter.middleware(makeReq('corr-429-test'), res1 as unknown as express.Response, () => {
        nextCalled = true;
      });
      assert.equal(nextCalled, true);

      const res2 = makeRes();
      limiter.middleware(makeReq('corr-429-test'), res2 as unknown as express.Response, () => {
        assert.fail('2nd request should be rate-limited');
      });

      assert.equal(res2.statusCode, 429);
      assert.deepEqual((res2.body as { code: string }).code, 'HTTP_RATE_LIMIT');
      assert.ok(Number(res2.headers.get('retry-after')) >= 1);
      assert.equal(warnings.length, 1);

      const parsed = JSON.parse(warnings[0]);
      assert.equal(parsed.level, 'warn');
      assert.equal(parsed.event, 'http.rate_limit');
      assert.equal(parsed.context.code, 'HTTP_RATE_LIMIT');
      assert.equal(parsed.context.limiterName, 'test_limiter');
      assert.equal(parsed.context.limiterScope, 'ip');
      assert.equal(parsed.context.statusCode, 429);
      assert.equal(parsed.context.endpoint, '/api/investigate');
      assert.equal(parsed.context.correlationId, 'corr-429-test');
      assert.equal(warnings[0].includes('SuperSecretCookieValue123456'), false);
      assert.equal(warnings[0].includes('SuperSecretBearerToken'), false);
    } finally {
      console.warn = origWarn;
    }
  });

  it('isolates /api/health* and /api/me* from 60 req/min global IP bucket in real Express app', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-ratelimit-'));
    const sqlitePath = path.join(tmpDir, 'test.sqlite3');
    const veriq = await createVeriqApp({
      sqlitePath,
      skipFrontendMiddleware: true,
      getEnv: () => ({
        ...process.env,
        NODE_ENV: 'test',
        VERIQ_STORAGE_BACKEND: 'sqlite',
      }),
    });
    const server = http.createServer(veriq.app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as import('net').AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // Send 65 GET /api/health/live calls — must NEVER trigger global 60 req/min limit
      for (let i = 0; i < 65; i++) {
        const res = await fetch(`${baseUrl}/api/health/live`);
        assert.equal(res.status, 200, `/api/health/live request #${i + 1} returned ${res.status}`);
      }

      // Send 65 GET /api/me calls — must be isolated by dashboardRateLimiter (120/min)
      for (let i = 0; i < 65; i++) {
        const res = await fetch(`${baseUrl}/api/me`);
        assert.notEqual(res.status, 429, `/api/me request #${i + 1} unexpectedly hit 429`);
      }

      // Global IP bucket is STILL fresh because /api/health/live and /api/me did not consume it!
      const probeNonExcluded = await fetch(`${baseUrl}/api/nonexistent-probe`);
      assert.equal(probeNonExcluded.status, 404);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await veriq.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('Phase D: Permanent migration sequence 001..019 (014 reserved)', () => {
  it('discovers all 18 migrations cleanly, verifies static safety, and keeps 014 reserved', () => {
    const discovered = discoverMigrations();
    const expectedVersions = [
      '001', '002', '003', '004', '005', '006', '007', '008', '009',
      '010', '011', '012', '013', '015', '016', '017', '018', '019',
    ];
    assert.deepEqual(
      discovered.map((m) => m.version),
      expectedVersions
    );
    assert.deepEqual([...REQUIRED_VERSIONS], expectedVersions);
    assert.equal(discovered.some((m) => m.version === '014'), false);

    const staticResults = runStaticMigrationChecks(discovered);
    for (const check of staticResults) {
      assert.equal(check.passed, true, `Static check failed on ${check.filename}: ${check.issues.join('; ')}`);
    }
  });

  it('applies full sequence 009..019 in order leaving 014 reserved and verifying ledger completion', async () => {
    const adapter = new PostgresNodeAdapter({
      connectionString: 'postgresql://veriq_admin:DummyPass123@127.0.0.1:5432/veriq_test?sslmode=verify-full',
      nodeEnv: 'test',
    });
    const pool = adapter.getPool();
    const origConnect = pool.connect;
    const appliedVersions = new Set<string>(['001', '002', '003', '004', '005', '006', '007', '008']);

    (pool as unknown as { connect: () => Promise<unknown> }).connect = async () => ({
      query: async (sql: string) => {
        if (sql.includes('current_database()') && !sql.includes('INSERT INTO public.schema_migrations')) {
          return {
            rows: [{
              db_name: 'veriq_test',
              schema_name: 'public',
              db_user: 'veriq_admin',
              neon_project_id: 'proj_test',
              neon_branch_id: 'br_test',
            }],
            rowCount: 1,
          };
        }
        if (sql.includes("to_regclass('public.schema_migrations')") && !sql.includes('INSERT')) {
          return { rows: [{ tbl: 'public.schema_migrations' }], rowCount: 1 };
        }
        if (sql.includes('SELECT version FROM public.schema_migrations')) {
          return {
            rows: Array.from(appliedVersions).sort().map((version) => ({ version })),
            rowCount: appliedVersions.size,
          };
        }
        for (const v of ['009', '010', '011', '012', '013', '015', '016', '017', '018', '019']) {
          if (sql.includes(`'${v}'`) && sql.includes('INSERT INTO public.schema_migrations')) {
            appliedVersions.add(v);
          }
        }
        return { rows: [], rowCount: 0 };
      },
      release: () => {},
    });

    try {
      const result = await runMigrations({
        adapter,
        env: {
          DATABASE_URL: 'postgresql://veriq_admin:DummyPass123@127.0.0.1:5432/veriq_test?sslmode=verify-full',
          VERIQ_MIGRATION_ALLOWED_HOST: '127.0.0.1',
          VERIQ_MIGRATION_BLOCKED_HOSTS: 'ep-prod.us-east-2.aws.neon.tech',
          VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID: 'proj_test',
          VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID: 'br_test',
          VERIQ_MIGRATION_LOCK_TIMEOUT_MS: '5000',
          VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS: '60000',
          VERIQ_MIGRATION_CONFIRM: 'RUN_MIGRATIONS',
        } as NodeJS.ProcessEnv,
      });

      assert.deepEqual(
        result.applied.map((f) => f.slice(0, 3)),
        ['009', '010', '011', '012', '013', '015', '016', '017', '018', '019']
      );
      assert.equal(appliedVersions.has('014'), false);
    } finally {
      (pool as unknown as { connect: typeof origConnect }).connect = origConnect;
      await adapter.close();
    }
  });
});

describe('Phase E: Guarded control-plane role provisioning script & workflow', () => {
  const TEST_HOST = 'ep-veriq-rm-test.us-east-2.aws.neon.tech';
  const PROD_HOST = 'ep-veriq-rm-prod.us-east-2.aws.neon.tech';
  const PROD_POOLER_HOST = 'ep-veriq-rm-prod-pooler.us-east-2.aws.neon.tech';
  const VALID_SCRAM = ['SCRAM-SHA-256', '$4096:c2FsdA==$c3RvcmVk:c2VydmVy'].join('');

  function makeTestEnv(overrides?: Record<string, string | undefined>): NodeJS.ProcessEnv {
    return {
      [CONTROL_PLANE_ROLE_PROVISION_CONFIRM_ENV]: CONTROL_PLANE_ROLE_PROVISION_CONFIRM_VALUE,
      [CONTROL_PLANE_TARGET_ENV]: 'migration-test',
      [CONTROL_PLANE_ADMIN_DSN_ENV]: `postgresql://neondb_owner:TestAdminPass99@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
      [CONTROL_PLANE_VERIFIER_ENV]: VALID_SCRAM,
      [MIGRATION_ALLOWED_HOST_ENV]: TEST_HOST,
      [MIGRATION_BLOCKED_HOSTS_ENV]: `${PROD_HOST},${PROD_POOLER_HOST}`,
      [EXPECTED_NEON_PROJECT_ID_ENV]: 'proj_test_01',
      [EXPECTED_NEON_BRANCH_ID_ENV]: 'br_test_01',
      ...overrides,
    } as NodeJS.ProcessEnv;
  }

  function makeProdEnv(overrides?: Record<string, string | undefined>): NodeJS.ProcessEnv {
    return {
      [CONTROL_PLANE_ROLE_PROVISION_CONFIRM_ENV]: CONTROL_PLANE_ROLE_PROVISION_CONFIRM_VALUE,
      [CONTROL_PLANE_TARGET_ENV]: 'production',
      [CONTROL_PLANE_PROD_APPROVAL_ENV]: CONTROL_PLANE_PROD_APPROVAL_VALUE,
      [CONTROL_PLANE_ADMIN_DSN_ENV]: `postgresql://neondb_owner:ProdAdminPass99@${PROD_HOST}:5432/neondb?sslmode=verify-full`,
      [CONTROL_PLANE_VERIFIER_ENV]: VALID_SCRAM,
      [PROD_ALLOWED_HOST_ENV]: PROD_HOST,
      [PROD_EXPECTED_PROJECT_ID_ENV]: 'proj_prod_01',
      [PROD_EXPECTED_BRANCH_ID_ENV]: 'br_prod_01',
      ...overrides,
    } as NodeJS.ProcessEnv;
  }

  it('validates migration-test and approval-gated production configs without exposing secrets', () => {
    const testCfg = validateControlPlaneRoleProvisionConfig(makeTestEnv());
    assert.equal(testCfg.targetEnvironment, 'migration-test');
    assert.equal(testCfg.target.hostname, TEST_HOST);

    const prodCfg = validateControlPlaneRoleProvisionConfig(makeProdEnv());
    assert.equal(prodCfg.targetEnvironment, 'production');
    assert.equal(prodCfg.target.hostname, PROD_HOST);

    // Reject missing confirmation
    assert.throws(
      () => validateControlPlaneRoleProvisionConfig(makeTestEnv({ [CONTROL_PLANE_ROLE_PROVISION_CONFIRM_ENV]: 'NO' })),
      NeonBranchGuardError
    );

    // Reject production target without explicit second approval gate
    assert.throws(
      () => validateControlPlaneRoleProvisionConfig(makeProdEnv({ [CONTROL_PLANE_PROD_APPROVAL_ENV]: '' })),
      /APPROVE_PRODUCTION_CONTROL_PLANE_ROLE/
    );

    // Reject plaintext verifier
    assert.throws(
      () => validateControlPlaneRoleProvisionConfig(makeTestEnv({ [CONTROL_PLANE_VERIFIER_ENV]: 'plaintext_pw' })),
      /SCRAM-SHA-256/
    );

    // Reject runtime control-plane role trying to run provisioning
    assert.throws(
      () =>
        validateControlPlaneRoleProvisionConfig(
          makeTestEnv({
            [CONTROL_PLANE_ADMIN_DSN_ENV]: `postgresql://veriq_api_control_plane:RuntimePass@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
          })
        ),
      /NOCREATEROLE/
    );

    // Reject pooler endpoint
    assert.throws(
      () =>
        validateControlPlaneRoleProvisionConfig(
          makeTestEnv({
            [CONTROL_PLANE_ADMIN_DSN_ENV]: `postgresql://neondb_owner:TestAdminPass99@ep-veriq-rm-test-pooler.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full`,
          })
        ),
      NeonBranchGuardError
    );

    // Strip password from CLI args & pass solely via PGPASSWORD
    const plan = buildSafeControlPlanePsqlInvocation({
      adminDsn: testCfg.adminDsn,
      sqlFilePath: testCfg.primarySqlFilePath,
      verifier: VALID_SCRAM,
    });
    assert.equal(plan.args.some((a) => a.includes('TestAdminPass99')), false);
    assert.equal(plan.envOverrides.PGPASSWORD, 'TestAdminPass99');
    assert.equal(plan.envOverrides.PGSSLMODE, 'verify-full');
    assert.equal(plan.envOverrides.PGHOST, undefined);
  });

  it('executes 008 + 009 against verified mock Neon server and verifies workflow security rules', async () => {
    const executedFiles: string[] = [];
    const result = await runGuardedControlPlaneRoleProvision({
      env: makeProdEnv(),
      createAdapter: () => ({
        query: async (sql: string) => {
          if (sql.includes('current_database()')) {
            return {
              rows: [{
                db_name: 'neondb',
                schema_name: 'public',
                db_user: 'neondb_owner',
                neon_project_id: 'proj_prod_01',
                neon_branch_id: 'br_prod_01',
              }],
            };
          }
          if (sql.includes('public.user_auth_tokens')) {
            return {
              rows: [{
                tok_tbl: 'public.user_auth_tokens',
                link_tbl: 'public.investigation_history_account_links',
              }],
            };
          }
          if (sql.includes('FROM pg_catalog.pg_roles')) {
            return {
              rows: [{
                rolname: 'veriq_api_control_plane',
                rolcanlogin: true,
                rolinherit: false,
                rolsuper: false,
                rolcreatedb: false,
                rolcreaterole: false,
                rolreplication: false,
                rolbypassrls: false,
                membership_count: 0,
                users_ok: true,
                sessions_ok: true,
                orgs_ok: true,
                org_members_ok: true,
                consumers_ok: true,
                creds_ok: true,
                leaks_migrations: false,
                leaks_documents: false,
              }],
            };
          }
          return { rows: [] };
        },
        close: async () => {},
      }),
      executePsql: ({ sqlFilePath }) => {
        executedFiles.push(path.basename(sqlFilePath));
      },
    });

    assert.equal(result.mode, 'provisioned');
    assert.deepEqual(executedFiles, [
      '008_user_auth_and_control_plane_grants.sql',
      '009_user_auth_tokens_grants.sql',
    ]);
    assert.equal(result.report?.noInherit, true);
    assert.equal(result.report?.roleMembershipCount, 0);
    assert.equal(result.report?.tokensGrantsApplied, true);

    const wf = readProjectFile('.github/workflows/provision-control-plane-role.yml');
    assert.match(wf, /workflow_dispatch:/);
    assert.match(wf, /permissions:\s*[\r\n]+\s*contents:\s*read/);
    assert.match(wf, /::add-mask::/);
    assert.match(wf, /\bnpm ci\b/);
    assert.match(wf, /environment:\s*production/);
    assert.match(wf, /APPROVE_PRODUCTION_CONTROL_PLANE_ROLE/);
  });
});
