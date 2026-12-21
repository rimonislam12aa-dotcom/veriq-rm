import test from 'node:test';
import assert from 'node:assert/strict';
import { RequestThrottleQueue, SmartTtlCache } from '../server/cache.js';
import {
  classifyGeminiError,
  getErrorText,
  isGeminiConfigured,
  isNonRetryableQuotaError,
  isTimeoutError,
} from '../server/gemini.js';
import { planInstitutionalRouting } from '../server/institutionalSources.js';
import { NodeRobotsComplianceGuard } from '../server/robotsCompliance.js';
import {
  buildEvidenceIntegrityBrief,
  calibrateAssessmentLabel,
} from '../server/investigator.js';
import {
  buildQueryProfile,
  detectLikelySyndicationClusters,
  inferSourceCategoryHint,
  verifyPublicationDateAgainstSource,
} from '../server/searchQuality.js';
import {
  createCorsAndSecurityMiddleware,
  createHelmetMiddleware,
  createRateLimiter,
  isOriginAllowed,
  resolveAllowedOrigins,
  validateSecurityEnvironment,
} from '../server/security.js';
import type { GroundedSearchBundle } from '../server/search.js';
import type { VerifiedSource } from '../src/types/veriq.js';
import { apiUrl, ApiClientError, parseJsonResponse, resolveApiBase, sanitizeApiBase } from '../src/utils/api.js';
import { toSafeExternalUrl } from '../src/utils/url.js';

test('Intelligent institutional routing selects PubMed for health, World Bank for economy, and BD Gov for SREDA/BD', () => {
  const healthProfile = buildQueryProfile(
    'Do microplastics cause cardiovascular inflammation in humans?',
    'en'
  );
  const healthPlan = planInstitutionalRouting(
    healthProfile,
    'microplastics cardiovascular inflammation humans'
  );
  assert.equal(healthPlan.usePubMed, true);
  assert.equal(healthPlan.useDoaj, true);
  assert.equal(healthPlan.useWorldBankWds, false);
  assert.equal(healthPlan.useBdGovRss, false);

  const econProfile = buildQueryProfile(
    'Bangladesh inflation and GDP growth trends 2024 2025',
    'en'
  );
  const econPlan = planInstitutionalRouting(
    econProfile,
    'Bangladesh inflation GDP growth trends 2024 2025'
  );
  assert.equal(econPlan.useWorldBankWds, true);
  assert.equal(econPlan.useWorldBankIndicators, true);
  assert.equal(econPlan.targetCountryIso3, 'BGD');
  assert.equal(econPlan.matchedIndicatorCode, 'FP.CPI.TOTL.ZG');
  assert.equal(econPlan.usePubMed, false);
  assert.equal(econPlan.useBdGovRss, true);

  const sreProfile = buildQueryProfile(
    'Bangladesh government solar energy target 2030 SREDA',
    'en'
  );
  const srePlan = planInstitutionalRouting(
    sreProfile,
    'Bangladesh government solar energy target 2030 SREDA'
  );
  assert.equal(srePlan.useWorldBankWds, true);
  assert.equal(srePlan.useWorldBankIndicators, true);
  assert.equal(srePlan.matchedIndicatorCode, 'EG.FEC.RNEW.ZS');
  assert.equal(srePlan.useBdGovRss, true);
  assert.match(srePlan.bdGovQuery, /sreda\.gov\.bd/i);
  assert.equal(srePlan.usePubMed, false);
});

test('Category inference maps .gov.bd, international agencies, PubMed, and DOAJ accurately', () => {
  assert.equal(
    inferSourceCategoryHint('ndre.sreda.gov.bd', 'BD Government RSS'),
    'Government & Official'
  );
  assert.equal(
    inferSourceCategoryHint('data.worldbank.org', 'World Bank'),
    'International Organization'
  );
  assert.equal(
    inferSourceCategoryHint('pubmed.ncbi.nlm.nih.gov', 'PubMed'),
    'Academic & Scientific'
  );
});

test('Evidence integrity brief detects syndication clusters and prevents fabricated dates or single-source overclaims', () => {
  const bundle: GroundedSearchBundle = {
    searchQueriesExecuted: ['Bangladesh rooftop solar 2030'],
    retrievalChannelsUsed: ['Google News RSS'],
    sources: [
      {
        id: 'S1',
        originalTitle: 'Bangladesh banks on rooftop solar to meet 20% renewable electricity target by 2030 - bdnews24',
        url: 'https://news.google.com/rss/articles/A1',
        domain: 'bdnews24.com',
        categoryHint: 'Reputable Journalism',
        publicationDate: null,
        extractedText: 'Reported by bdnews24. Short summary without year.',
      },
      {
        id: 'S2',
        originalTitle: 'Bangladesh bets on rooftop solar to reach 20pc renewable power by 2030 - The Climate Watch',
        url: 'https://news.google.com/rss/articles/B2',
        domain: 'theclimatewatch.com',
        categoryHint: 'Reputable Journalism',
        publicationDate: '2026-07-08',
        extractedText: 'Reported on 2026-07-08.',
      },
    ],
    institutionalStatus: [
      { channel: 'World Bank', status: 'unavailable', retrievedCount: 0 },
    ],
  };

  const clusters = detectLikelySyndicationClusters(bundle.sources);
  assert.equal(clusters.length, 1);
  assert.deepEqual(clusters[0].sourceIds, ['S1', 'S2']);

  const brief = buildEvidenceIntegrityBrief(bundle);
  assert.match(brief, /Shared-Story Clusters/i);
  assert.match(brief, /Missing Publication Dates.*S1/i);
  assert.match(brief, /World Bank \(unavailable\)/i);

  // Date anti-fabrication: S1 text does NOT contain "2024", so LLM hallucinated "2024-05-01" is rejected
  assert.equal(verifyPublicationDateAgainstSource('2024-05-01', bundle.sources[0]), null);
  // S1 text contains "2030" in title/body only as target, wait — only accept if year literally appears
  assert.equal(verifyPublicationDateAgainstSource('2026-07-08', bundle.sources[1]), '2026-07-08');

  // Calibrate assessment: 2 syndicated news snippets with 0 primary sources must NOT stay Strongly Supported
  const verifiedStubs: VerifiedSource[] = bundle.sources.map((s) => ({
    ...s,
    category: s.categoryHint,
    relevantFinding: s.extractedText,
    authorityAssessment: 'News outlet',
    methodologyNote: 'Snippet only',
    evidenceRole: 'supporting',
  }));

  assert.equal(
    calibrateAssessmentLabel('Strongly Supported', verifiedStubs, bundle),
    'Partially Supported'
  );
  assert.equal(
    calibrateAssessmentLabel('Strongly Supported', [], { ...bundle, sources: [] }),
    'Not Sufficiently Supported'
  );
});

test('Security: CORS policy blocks wildcard and unauthorized origins, allows AI Studio dev/pre siblings & forwarded hosts, and rate limiter enforces 429', () => {
  const allowed = resolveAllowedOrigins({
    ALLOWED_ORIGIN: 'https://veriq-app.github.io, *',
    APP_URL: 'https://ais-dev-example.run.app',
  });
  assert.equal(allowed.has('*'), false);
  assert.equal(allowed.has('https://veriq-app.github.io'), true);
  assert.equal(allowed.has('https://ais-dev-example.run.app'), true);
  assert.equal(allowed.has('https://ais-pre-example.run.app'), true);

  assert.equal(isOriginAllowed('https://veriq-app.github.io', 'api.example.com', allowed), true);
  assert.equal(isOriginAllowed('https://ais-pre-example.run.app', '127.0.0.1:3000', allowed), true);
  assert.equal(
    isOriginAllowed('https://ais-pre-other.run.app', 'ais-pre-other.run.app, proxy.internal', allowed),
    true
  );
  assert.equal(
    isOriginAllowed('http://localhost:3000', '127.0.0.1:3000', allowed, { allowLoopback: true }),
    true
  );
  assert.equal(isOriginAllowed('https://evil-attacker.example', 'api.example.com', allowed), false);
  assert.equal(
    isOriginAllowed('https://evil-attacker.example', '127.0.0.1:3000', allowed, { allowLoopback: true }),
    false
  );
  assert.equal(isOriginAllowed('https://api.example.com', 'api.example.com', allowed), true);

  const limiter = createRateLimiter({ windowMs: 60_000, maxRequests: 2 });
  assert.equal(limiter.check('1.2.3.4', 1000).allowed, true);
  assert.equal(limiter.check('1.2.3.4', 2000).allowed, true);
  const blocked = limiter.check('1.2.3.4', 3000);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec >= 1);
});

test('Security & Railway Deployment: CORS middleware supports cors package, Railway environment variables, wildcard domains, and preflight headers', async () => {
  // 1. Verify Railway env var resolution & normalization
  const railwayOrigins = resolveAllowedOrigins({
    CORS_ORIGIN: 'https://veriq-web.up.railway.app',
    FRONTEND_URL: 'https://veriq.vercel.app/',
    CLIENT_URL: 'http://localhost:5173',
    RAILWAY_PUBLIC_DOMAIN: 'veriq-api-production.up.railway.app',
    RAILWAY_STATIC_URL: 'veriq-static.up.railway.app',
  });
  assert.equal(railwayOrigins.has('https://veriq-web.up.railway.app'), true);
  assert.equal(railwayOrigins.has('https://veriq.vercel.app'), true);
  assert.equal(railwayOrigins.has('http://localhost:5173'), true);
  assert.equal(railwayOrigins.has('https://veriq-api-production.up.railway.app'), true);
  assert.equal(railwayOrigins.has('https://veriq-static.up.railway.app'), true);

  // 2. Wildcard domain pattern matching
  const wildcardOrigins = new Set(['https://*.vercel.app', 'https://*.up.railway.app']);
  assert.equal(isOriginAllowed('https://veriq-frontend.vercel.app', 'api.railway.app', wildcardOrigins), true);
  assert.equal(isOriginAllowed('https://veriq-demo.up.railway.app', 'api.railway.app', wildcardOrigins), true);
  assert.equal(isOriginAllowed('https://evil.attacker.org', 'api.railway.app', wildcardOrigins), false);

  // 3. Full wildcard mode (when ALLOWED_ORIGIN="*" or CORS_ALLOW_ALL="true")
  assert.equal(
    isOriginAllowed('https://any-external-domain.example.com', 'api.railway.app', railwayOrigins, {
      allowAnyOrigin: true,
    }),
    true
  );

  // 4. Live Express middleware preflight and header exposure check
  const express = (await import('express')).default;
  const http = await import('node:http');

  const app = express();
  app.use(
    '/api',
    createCorsAndSecurityMiddleware(() => ({
      CORS_ORIGIN: 'https://veriq.vercel.app, https://*.up.railway.app',
    }))
  );
  app.get('/api/test', (_req, res) => {
    res.setHeader('X-VERIQ-Cache', 'HIT');
    res.json({ ok: true });
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const addr = server.address() as import('net').AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // OPTIONS preflight with allowed origin
    const preflight = await fetch(`${baseUrl}/api/test`, {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://veriq.vercel.app',
        'Access-Control-Request-Method': 'GET',
        'Access-Control-Request-Headers': 'Content-Type, Authorization, X-VERIQ-Client',
      },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get('access-control-allow-origin'), 'https://veriq.vercel.app');
    assert.match(preflight.headers.get('access-control-allow-methods') ?? '', /GET/);
    assert.match(preflight.headers.get('access-control-allow-methods') ?? '', /POST/);
    assert.match(preflight.headers.get('access-control-allow-headers') ?? '', /Authorization/i);
    assert.equal(preflight.headers.get('access-control-allow-credentials'), 'true');
    assert.equal(preflight.headers.get('access-control-max-age'), '86400');

    // OPTIONS preflight with wildcard subdomain matching
    const preflightWildcard = await fetch(`${baseUrl}/api/test`, {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://frontend-preview.up.railway.app',
      },
    });
    assert.equal(preflightWildcard.status, 204);
    assert.equal(
      preflightWildcard.headers.get('access-control-allow-origin'),
      'https://frontend-preview.up.railway.app'
    );

    // Actual GET request exposes custom VERIQ headers
    const getRes = await fetch(`${baseUrl}/api/test`, {
      headers: { Origin: 'https://veriq.vercel.app' },
    });
    assert.equal(getRes.status, 200);
    assert.equal(getRes.headers.get('access-control-allow-origin'), 'https://veriq.vercel.app');
    assert.match(getRes.headers.get('access-control-expose-headers') ?? '', /X-VERIQ-Cache/i);

    // Forbidden origin is blocked with 403
    const blockedRes = await fetch(`${baseUrl}/api/test`, {
      headers: { Origin: 'https://malicious-site.example' },
    });
    assert.equal(blockedRes.status, 403);
    const blockedJson = (await blockedRes.json()) as { code: string };
    assert.equal(blockedJson.code, 'CORS_FORBIDDEN');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Security & Error Handling: missing env vars, auth failures, quota flags, secret redaction, and TTL cache expiry', () => {
  const originalKey = process.env.GEMINI_API_KEY;
  try {
    process.env.GEMINI_API_KEY = '';
    assert.equal(isGeminiConfigured(), false);
    process.env.GEMINI_API_KEY = 'MY_GEMINI_API_KEY';
    assert.equal(isGeminiConfigured(), false);
  } finally {
    process.env.GEMINI_API_KEY = originalKey;
  }

  const missingKeyErr = classifyGeminiError(new Error('MISSING_GEMINI_API_KEY'), 'en');
  assert.equal(missingKeyErr.status, 503);
  assert.equal(missingKeyErr.code, 'SEARCH_NOT_CONFIGURED');

  const authErr = classifyGeminiError(new Error('403 PERMISSION_DENIED: API_KEY_INVALID'), 'en');
  assert.equal(authErr.status, 403);
  assert.equal(authErr.code, 'API_KEY_INVALID');

  const syntheticKeyPrefix = ['AIza', 'Sy'].join('');
  const syntheticDummyKey = `${syntheticKeyPrefix}DummySecretValue1234567890abcd`;
  const leakedErr = classifyGeminiError(
    new Error(`Fetch failed at /app/applet/server/gemini.ts with key=${syntheticDummyKey}`),
    'en'
  );
  assert.equal(leakedErr.status, 500);
  assert.doesNotMatch(leakedErr.message, new RegExp(syntheticKeyPrefix));
  assert.doesNotMatch(leakedErr.message, /\/app\/applet\//);

  assert.equal(isNonRetryableQuotaError(new Error('429 RESOURCE_EXHAUSTED limit: 0')), true);
  assert.equal(isNonRetryableQuotaError(new Error('429 GenerateRequestsPerDayPerProjectPerModel-FreeTier')), true);
  assert.equal(isNonRetryableQuotaError(new Error('429 RPM retry in 4s')), false);

  const cache = new SmartTtlCache<string>(2, 20);
  cache.set('k1', 'v1');
  cache.set('k2', 'v2');
  cache.set('k3', 'v3'); // Evicts k1 via LRU
  assert.equal(cache.get('k1'), null);
  assert.equal(cache.get('k3'), 'v3');

  // Redacts NCBI query parameters if ever present in an unexpected exception message
  const ncbiErr = classifyGeminiError(
    new Error('Request failed: https://eutils.ncbi.nlm.nih.gov/esearch.fcgi?api_key=dummy_ncbi_123&email=maintainer@example.org'),
    'en'
  );
  assert.doesNotMatch(ncbiErr.message, /dummy_ncbi_123/);
  assert.doesNotMatch(ncbiErr.message, /maintainer@example\.org/);
});

test('Frontend API parser handles Vercel 404 text and HTML 502 responses cleanly without JSON SyntaxError', async () => {
  const vercelNotFoundRes = new Response('The page could not be found\n\nNOT_FOUND', {
    status: 404,
    headers: { 'content-type': 'text/plain; charset=utf-8' },
  });
  await assert.rejects(
    () => parseJsonResponse(vercelNotFoundRes, 'en'),
    (err: unknown) =>
      err instanceof ApiClientError &&
      err.code === 'BACKEND_UNREACHABLE' &&
      /VITE_API_BASE_URL/i.test(err.message)
  );

  const htmlGatewayRes = new Response('<!doctype html><html><body>502 Bad Gateway</body></html>', {
    status: 502,
    headers: { 'content-type': 'text/html' },
  });
  await assert.rejects(
    () => parseJsonResponse(htmlGatewayRes, 'bn'),
    (err: unknown) =>
      err instanceof ApiClientError &&
      err.code === 'INVALID_API_RESPONSE' &&
      /JSON-এর বদলে/.test(err.message)
  );

  const validJsonRes = new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
  const parsed = await parseJsonResponse<{ ok: boolean }>(validJsonRes, 'en');
  assert.equal(parsed.ok, true);
});

test('Frontend API base resolution ignores placeholder/malformed VITE_API_BASE_URL and forces same-origin in AI Studio Preview', () => {
  assert.equal(sanitizeApiBase('https://your-backend.onrender.com।'), '');
  assert.equal(sanitizeApiBase('https://your-backend.onrender.com/'), '');
  assert.equal(sanitizeApiBase('MY_API_BASE_URL'), '');
  assert.equal(sanitizeApiBase('https://example.com'), '');
  assert.equal(sanitizeApiBase('https://veriq-api.example-host.io/'), 'https://veriq-api.example-host.io');

  assert.equal(
    resolveApiBase('https://veriq-api.onrender.com', 'ais-dev-2lxnx7bq65r6cwcopkalv3-1246975096.asia-northeast1.run.app'),
    ''
  );
  assert.equal(
    resolveApiBase('https://veriq-api.onrender.com', 'ais-pre-2lxnx7bq65r6cwcopkalv3-1246975096.asia-northeast1.run.app'),
    ''
  );
  assert.equal(
    resolveApiBase('https://veriq-api.onrender.com/', 'veriq-demo.github.io'),
    'https://veriq-api.onrender.com'
  );
});

test('RequestThrottleQueue spaces launches without blocking fast tasks behind slow ones, and timeouts map to 503', async () => {
  const queue = new RequestThrottleQueue(30);
  let resolveSlow!: () => void;
  const slowDone = new Promise<void>((r) => {
    resolveSlow = r;
  });

  const slowPromise = queue.enqueue(async () => {
    await slowDone;
    return 'slow';
  });

  const fastStart = Date.now();
  const fastResult = await queue.enqueue(async () => 'fast');
  const fastElapsed = Date.now() - fastStart;

  assert.equal(fastResult, 'fast');
  assert.ok(fastElapsed < 500, `Expected fast task not to wait for slow task, took ${fastElapsed}ms`);

  resolveSlow();
  assert.equal(await slowPromise, 'slow');

  const timeoutErr = new Error('MODEL_REQUEST_TIMEOUT:gemini-4-hydrogen:18000ms');
  assert.equal(isTimeoutError(timeoutErr), true);
  const classified = classifyGeminiError(timeoutErr, 'en');
  assert.equal(classified.status, 503);
  assert.equal(classified.code, 'MODEL_UNAVAILABLE');
});

test('Step 4.2: classifyGeminiError preserves raw status classification while redacting fallback causes, AggregateError, throwing getters, and stack traces', () => {
  const synOpenAi = ['sk-', 'proj-GeminiFallbackSecret987654'].join('');
  const synKey = ['AIza', 'SyGeminiCauseLeak987654321'].join('');

  // 1. Raw classification works even with complex error messages
  assert.equal(classifyGeminiError(new Error('429 GenerateRequestsPerDayPerProjectPerModel-FreeTier'), 'en').status, 429);
  assert.equal(classifyGeminiError(new Error('MALFORMED_MODEL_RESPONSE: invalid JSON'), 'bn').status, 502);

  // 2. Nested Error.cause, x-api-key, Authorization header, JSON secrets, and stack traces are sanitized in 500 fallback
  const rootCause = new Error(`x-api-key: ${synKey}\nAuthorization: RawGeminiSecret99`);
  const topErr = new Error(
    `Upstream failure payload={"auth":{"secret":"${synOpenAi}"}}\n    at callModel (/app/applet/server/gemini.ts:157:9)`,
    { cause: rootCause }
  );
  const fallbackEn = classifyGeminiError(topErr, 'en');
  assert.equal(fallbackEn.status, 500);
  assert.equal(fallbackEn.code, 'INVESTIGATION_ERROR');
  assert.ok(fallbackEn.message.length <= 180);
  for (const forbidden of [synOpenAi, synKey, 'RawGeminiSecret99', 'gemini.ts']) {
    assert.equal(fallbackEn.message.includes(forbidden), false, `Leaked ${forbidden} in EN fallback`);
  }

  // 3. Bengali branch enforces sanitized <= 140-char suffix and strips secrets
  const fallbackBn = classifyGeminiError(topErr, 'bn');
  assert.equal(fallbackBn.status, 500);
  assert.equal(fallbackBn.code, 'INVESTIGATION_ERROR');
  assert.match(fallbackBn.message, /^অনুসন্ধান প্রক্রিয়ায় একটি সার্ভার ত্রুটি ঘটেছে:/);
  for (const forbidden of [synOpenAi, synKey, 'RawGeminiSecret99', 'gemini.ts']) {
    assert.equal(fallbackBn.message.includes(forbidden), false, `Leaked ${forbidden} in BN fallback`);
  }

  // 4. AggregateError + throwing property getter do not crash or leak
  const throwingErr = new Error(`inner fail token=${synOpenAi}`);
  Object.defineProperty(throwingErr, 'details', {
    get() {
      throw new Error('throwing getter');
    },
    enumerable: true,
  });
  const agg = new AggregateError([throwingErr], 'Gemini upstream batch failed');
  const aggFallback = classifyGeminiError(agg, 'en');
  assert.equal(aggFallback.status, 500);
  assert.match(aggFallback.message, /AggregateError/);
  assert.equal(aggFallback.message.includes(synOpenAi), false);
});

test('Step 4.2: NodeRobotsComplianceGuard decision logs use redactUrlForLog while preserving harmless queries and static reasons', async () => {
  const guard = new NodeRobotsComplianceGuard();
  const mockFetch = async (input: string | URL) => {
    const u = String(input);
    if (u.startsWith('https://who.int/robots.txt')) {
      return new Response('User-agent: *\nAllow: /\n', { status: 200 });
    }
    if (u.startsWith('https://fail503.example.org/robots.txt')) {
      return new Response('Service Unavailable', { status: 503 });
    }
    return new Response('', { status: 404 });
  };

  // 1. Safe public URL preserves harmless query params & static reason
  const safeRes = await guard.checkUrlPermission('https://who.int/search?q=climate+health', {
    fetchImpl: mockFetch,
    skipDnsCheck: true,
  });
  assert.equal(safeRes.allowed, true);
  assert.equal(safeRes.reason, 'robots_allowed');

  // 2. Authorized API URL with double-encoded nested secret redacts URL/origin while preserving q=malaria
  const apiRes = await guard.checkUrlPermission(
    'https://eutils.ncbi.nlm.nih.gov/entrez?next=https%253A%252F%252Fu%253Ap%2540internal.host%252Fcb&token=tok999&q=malaria',
    {
      fetchImpl: mockFetch,
      skipDnsCheck: true,
    }
  );
  assert.equal(apiRes.allowed, true);
  assert.equal(apiRes.reason, 'authorized_public_api_or_feed');

  // 3. Blocked SSRF URL with credentials & sensitive query redacts credentials cleanly while preserving static reason
  const ssrfRes = await guard.checkUrlPermission(
    'https://rob_user:rob_pass@127.0.0.1/admin?api_key=secretRobKey',
    {
      fetchImpl: mockFetch,
      skipDnsCheck: true,
    }
  );
  assert.equal(ssrfRes.allowed, false);
  assert.equal(ssrfRes.reason, 'invalid_or_private_url');

  // 4. Fail-closed robots status preserves exact static status reason
  const failRes = await guard.checkUrlPermission('https://fail503.example.org/page', {
    fetchImpl: mockFetch,
    skipDnsCheck: true,
  });
  assert.equal(failRes.allowed, false);
  assert.equal(failRes.reason, 'robots_fail_closed_http_503');

  const log = guard.getComplianceDecisionLog();
  assert.equal(log.length, 4);
  assert.equal(log[0].url, 'https://who.int/search?q=climate+health');
  assert.equal(log[0].reason, 'robots_allowed');

  assert.equal(log[1].reason, 'authorized_public_api_or_feed');
  assert.doesNotMatch(log[1].url, /u:p@internal\.host|tok999/);
  assert.match(log[1].url, /q=malaria/);

  assert.equal(log[2].reason, 'invalid_or_private_url');
  assert.doesNotMatch(log[2].url, /rob_user|rob_pass|secretRobKey/);

  assert.equal(log[3].reason, 'robots_fail_closed_http_503');
});

test('R-05 Finding B (Tests B1-B7): getErrorText and classifyGeminiError safely handle throwing toString, proxies, null/undefined, non-string messages, and secrets', () => {
  const synKey = ['AIza', 'SyGeminiEdgeSecret1234567890abcd'].join('');
  const synOpenAi = ['sk-', 'proj-GeminiEdgeOpenAi99999999'].join('');

  // Test B1: Custom throwing toString / toJSON / Symbol.toPrimitive does not throw
  const throwingToStringObj = {
    toString() {
      throw new Error(`toString boom secret=${synKey}`);
    },
    toJSON() {
      throw new Error('toJSON boom');
    },
    [Symbol.toPrimitive]() {
      throw new Error('toPrimitive boom');
    },
  };
  assert.equal(getErrorText(throwingToStringObj), 'Unknown error');
  const classifiedThrowingObj = classifyGeminiError(throwingToStringObj, 'en');
  assert.equal(classifiedThrowingObj.status, 500);
  assert.equal(classifiedThrowingObj.code, 'INVESTIGATION_ERROR');
  assert.equal(classifiedThrowingObj.message.includes(synKey), false);

  const errorWithThrowingToString = new Error('Safe inner Error message');
  errorWithThrowingToString.toString = () => {
    throw new Error('Error.toString boom');
  };
  assert.equal(getErrorText(errorWithThrowingToString), 'Safe inner Error message');

  // Test B2: Normal Error compatibility
  assert.equal(getErrorText(new Error('429 RESOURCE_EXHAUSTED')), '429 RESOURCE_EXHAUSTED');
  assert.equal(classifyGeminiError(new Error('429 RESOURCE_EXHAUSTED'), 'en').status, 429);

  // Test B3: Plain string errors
  assert.equal(getErrorText('429 RESOURCE_EXHAUSTED'), '429 RESOURCE_EXHAUSTED');
  assert.equal(classifyGeminiError('429 RESOURCE_EXHAUSTED', 'en').status, 429);
  const redactedString = getErrorText(`Upstream string failure key=${synKey}`);
  assert.equal(redactedString.includes(synKey), false);

  // Test B4: Null and undefined deterministic fallback (previously crashed on undefined)
  assert.equal(getErrorText(null), 'Unknown error');
  assert.equal(getErrorText(undefined), 'Unknown error');
  assert.equal(classifyGeminiError(null, 'en').status, 500);
  assert.equal(classifyGeminiError(undefined, 'en').status, 500);
  assert.equal(classifyGeminiError(undefined, 'bn').status, 500);

  // Test B5: Missing, non-string, null-prototype, or throwing-getter message properties
  assert.equal(getErrorText({}), 'Unknown error');
  assert.equal(getErrorText(Object.create(null)), 'Unknown error');
  assert.equal(getErrorText({ message: 12345 }), 'Unknown error');
  assert.equal(getErrorText({ message: { nested: 'object' }, status: 503 }), '503');
  assert.equal(classifyGeminiError({ message: { nested: 'object' }, status: 503 }, 'en').status, 503);

  const throwingMsgObj = {};
  Object.defineProperty(throwingMsgObj, 'message', {
    get() {
      throw new Error('message getter boom');
    },
  });
  assert.equal(getErrorText(throwingMsgObj), 'Unknown error');

  // Test B6: Sensitive values across Error, nested error object, headers/DSN, and stacks are redacted
  const sensitiveObj = {
    status: 500,
    message: `Call failed postgresql://gem_u:gem_p@db.example.invalid/veriq Authorization: Bearer tok9876543210 key=${synKey} token=${synOpenAi}\n    at run (/app/applet/server/gemini.ts:157:5)`,
  };
  const extractedSensitive = getErrorText(sensitiveObj);
  for (const forbidden of ['gem_u', 'gem_p', 'db.example.invalid', 'tok9876543210', synKey, synOpenAi, 'gemini.ts']) {
    assert.equal(extractedSensitive.includes(forbidden), false, `Leaked ${forbidden} in getErrorText`);
  }
  const classifiedSensitive = classifyGeminiError(sensitiveObj, 'en');
  assert.equal(classifiedSensitive.status, 500);
  for (const forbidden of ['gem_u', 'gem_p', 'tok9876543210', synKey, synOpenAi, 'gemini.ts']) {
    assert.equal(classifiedSensitive.message.includes(forbidden), false);
  }

  // Test B7: Hostile Proxy trapping all property reads fails safely to deterministic fallback
  const hostileProxy = new Proxy(
    {},
    {
      get() {
        throw new Error(`proxy trap leak ${synKey}`);
      },
      has() {
        throw new Error('proxy has boom');
      },
      ownKeys() {
        throw new Error('proxy ownKeys boom');
      },
    }
  );
  assert.equal(getErrorText(hostileProxy), 'Unknown error');
  const classifiedProxy = classifyGeminiError(hostileProxy, 'en');
  assert.equal(classifiedProxy.status, 500);
  assert.equal(classifiedProxy.code, 'INVESTIGATION_ERROR');
  assert.equal(classifiedProxy.message.includes(synKey), false);
});

test('Step 1 (AUD-APP-001): apiUrl() passes VITE_API_BASE_URL through resolveApiBase() and sanitizeApiBase()', () => {
  const prevEnv = process.env.VITE_API_BASE_URL;
  const g = globalThis as unknown as { window?: { location: { hostname: string } } };
  const prevWindow = g.window;

  try {
    // 1. Valid HTTPS backend URL on external host resolves properly
    g.window = { location: { hostname: 'veriq-frontend.example.org' } };
    process.env.VITE_API_BASE_URL = 'https://veriq-api.onrender.com/';
    assert.equal(apiUrl('/api/health'), 'https://veriq-api.onrender.com/api/health');
    assert.equal(apiUrl('api/search'), 'https://veriq-api.onrender.com/api/search');

    // 2. Same-origin preview hosts (ais-dev-* and ais-pre-*) force relative paths even with valid VITE_API_BASE_URL
    g.window = { location: { hostname: 'ais-dev-2lxnx7bq65r6cwcopkalv3-1246975096.asia-northeast1.run.app' } };
    assert.equal(apiUrl('/api/investigate'), '/api/investigate');
    g.window = { location: { hostname: 'ais-pre-2lxnx7bq65r6cwcopkalv3-1246975096.asia-northeast1.run.app' } };
    assert.equal(apiUrl('/api/investigate'), '/api/investigate');

    // 3. Placeholders, credentials, invalid schemes, and non-ASCII inputs fall back to same-origin
    g.window = { location: { hostname: 'veriq-frontend.example.org' } };
    for (const badBase of [
      'MY_API_BASE_URL',
      'https://your-backend.onrender.com',
      'https://example.com',
      'https://user:pass@veriq-api.onrender.com',
      'not-a-valid-url',
      'ftp://veriq-api.onrender.com',
      'javascript:alert(1)',
      'https://veriq-api.onrender.com।',
      'https://veriq-api.onrender.com/বাংলা',
    ]) {
      process.env.VITE_API_BASE_URL = badBase;
      assert.equal(apiUrl('/api/health'), '/api/health', `Expected ${badBase} to be sanitized away`);
    }

    // 4. Unset VITE_API_BASE_URL keeps relative API paths
    delete process.env.VITE_API_BASE_URL;
    assert.equal(apiUrl('/api/search'), '/api/search');
  } finally {
    if (prevEnv === undefined) {
      delete process.env.VITE_API_BASE_URL;
    } else {
      process.env.VITE_API_BASE_URL = prevEnv;
    }
    if (prevWindow === undefined) {
      delete g.window;
    } else {
      g.window = prevWindow;
    }
  }
});

test('Step 1 (AUD-SEC-002): toSafeExternalUrl enforces http/https only and rejects unsafe or malformed schemes', () => {
  assert.equal(
    toSafeExternalUrl('https://who.int/news/item?id=1#top'),
    'https://who.int/news/item?id=1#top'
  );
  assert.equal(toSafeExternalUrl('  http://data.gov.bd/dataset  '), 'http://data.gov.bd/dataset');

  for (const unsafe of [
    'javascript:alert(1)',
    '  JAVASCRIPT:alert(1)',
    'java\tscript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox(1)',
    'file:///etc/passwd',
    '//evil.example.org/redirect',
    '/relative/path',
    'https://',
    'https://user:pass@example.org/secret',
    'not a url',
    '',
    null,
    undefined,
  ]) {
    assert.equal(toSafeExternalUrl(unsafe), null, `Expected unsafe URL ${String(unsafe)} to be rejected`);
  }
});

test('Step 1 (AUD-SEC-001 & AUD-SEC-003): CORS blocks wildcard+credentials and spoofed forwarded hosts; Helmet enforces production CSP/XFO while keeping AI Studio preview functional', async () => {
  // 1. validateSecurityEnvironment rejects wildcard CORS in production
  assert.throws(
    () =>
      validateSecurityEnvironment({
        NODE_ENV: 'production',
        STRICT_ENV_VALIDATION: 'true',
        ADMIN_USERNAME: 'veriq_admin',
        ADMIN_PASSWORD_HASH: `scrypt$${'a'.repeat(32)}$${'b'.repeat(64)}`,
        JWT_SECRET: 'c'.repeat(40),
        ALLOWED_ORIGIN: '*',
      }),
    /STRICT_ENV_VALIDATION_FAILED.*Wildcard CORS/
  );

  const express = (await import('express')).default;
  const http = await import('node:http');

  // Helper to run single-app HTTP checks
  const withServer = async (
    setup: (app: import('express').Express) => void,
    fn: (baseUrl: string) => Promise<void>
  ) => {
    const app = express();
    setup(app);
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, resolve));
    const addr = server.address() as import('net').AddressInfo;
    try {
      await fn(`http://127.0.0.1:${addr.port}`);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  };

  // 2. Non-prod wildcard CORS must NEVER emit Access-Control-Allow-Credentials: true
  await withServer(
    (app) => {
      app.use(
        '/api',
        createCorsAndSecurityMiddleware(() => ({
          NODE_ENV: 'development',
          ALLOWED_ORIGIN: '*',
        }))
      );
      app.get('/api/ping', (_req, res) => res.json({ ok: true }));
    },
    async (baseUrl) => {
      const res = await fetch(`${baseUrl}/api/ping`, {
        headers: { Origin: 'https://third-party.example.org' },
      });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('access-control-allow-origin'), '*');
      assert.equal(res.headers.get('access-control-allow-credentials'), null);
    }
  );

  // 3. Production wildcard CORS rejects arbitrary third-party origins while preserving explicit trusted origins
  await withServer(
    (app) => {
      app.use(
        '/api',
        createCorsAndSecurityMiddleware(() => ({
          NODE_ENV: 'production',
          ALLOWED_ORIGIN: 'https://trusted.veriq.org, *',
          CORS_ALLOW_ALL: 'true',
        }))
      );
      app.get('/api/ping', (_req, res) => res.json({ ok: true }));
    },
    async (baseUrl) => {
      const denied = await fetch(`${baseUrl}/api/ping`, {
        headers: { Origin: 'https://evil-attacker.example' },
      });
      assert.equal(denied.status, 403);

      const allowed = await fetch(`${baseUrl}/api/ping`, {
        headers: { Origin: 'https://trusted.veriq.org' },
      });
      assert.equal(allowed.status, 200);
      assert.equal(allowed.headers.get('access-control-allow-origin'), 'https://trusted.veriq.org');
      assert.equal(allowed.headers.get('access-control-allow-credentials'), 'true');
    }
  );

  // 4. Spoofed x-forwarded-host ignored when trust proxy is disabled, and malformed/multi-value rejected even when trusted
  await withServer(
    (app) => {
      app.set('trust proxy', false);
      app.use(
        '/api',
        createCorsAndSecurityMiddleware(() => ({
          NODE_ENV: 'production',
        }))
      );
      app.get('/api/ping', (_req, res) => res.json({ ok: true }));
    },
    async (baseUrl) => {
      const spoofed = await fetch(`${baseUrl}/api/ping`, {
        headers: {
          Origin: 'https://evil-spoof.example',
          'X-Forwarded-Host': 'evil-spoof.example',
        },
      });
      assert.equal(spoofed.status, 403);
    }
  );

  await withServer(
    (app) => {
      app.set('trust proxy', 'loopback');
      app.use(
        '/api',
        createCorsAndSecurityMiddleware(() => ({
          NODE_ENV: 'production',
        }))
      );
      app.get('/api/ping', (_req, res) => res.json({ ok: true }));
    },
    async (baseUrl) => {
      const multiHostSpoof = await fetch(`${baseUrl}/api/ping`, {
        headers: {
          Origin: 'https://evil-spoof.example',
          'X-Forwarded-Host': 'evil-spoof.example, veriq.onrender.com',
        },
      });
      assert.equal(multiHostSpoof.status, 403);

      const validProxied = await fetch(`${baseUrl}/api/ping`, {
        headers: {
          Origin: 'https://veriq.onrender.com',
          'X-Forwarded-Host': 'veriq.onrender.com',
        },
      });
      assert.equal(validProxied.status, 200);
    }
  );

  // 5. Environment-aware Helmet: standalone production vs scoped AI Studio preview
  await withServer(
    (app) => {
      app.use(
        createHelmetMiddleware(() => ({
          NODE_ENV: 'production',
          APP_URL: 'https://veriq.onrender.com',
        }))
      );
      app.get('/health', (_req, res) => res.json({ ok: true }));
    },
    async (baseUrl) => {
      const res = await fetch(`${baseUrl}/health`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('x-frame-options'), 'SAMEORIGIN');
      const csp = res.headers.get('content-security-policy') ?? '';
      assert.match(csp, /frame-ancestors 'self'/);
      assert.match(csp, /script-src 'self'/);
      assert.match(csp, /object-src 'none'/);
    }
  );

  await withServer(
    (app) => {
      app.use(
        createHelmetMiddleware(() => ({
          NODE_ENV: 'production',
          APP_URL: 'https://ais-pre-example.run.app',
        }))
      );
      app.get('/health', (_req, res) => res.json({ ok: true }));
    },
    async (baseUrl) => {
      const res = await fetch(`${baseUrl}/health`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('x-frame-options'), null);
      const csp = res.headers.get('content-security-policy') ?? '';
      assert.match(csp, /frame-ancestors 'self' https:\/\/aistudio\.google\.com/);
      assert.match(csp, /script-src 'self'/);
    }
  );
});


