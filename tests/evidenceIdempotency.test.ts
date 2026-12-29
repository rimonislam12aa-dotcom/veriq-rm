import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';
import express from 'express';
import { createVeriqApp } from '../server.js';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import type { EvidenceIntelligenceReport } from '../server/services/evidence/types.js';
import { ApiError } from '../server/services/api/apiError.js';
import {
  computeHttpIdempotencyHash,
  extractAndValidateIdempotencyKey,
  IDEMPOTENCY_REPLAY_HEADER,
  MAX_STORED_RESPONSE_BYTES,
  PostgresApiIdempotencyStore,
  sanitizeResponseBodyForLedger,
  sanitizeResponseHeadersForLedger,
  SqliteApiIdempotencyStore,
} from '../server/services/api/apiIdempotency.js';
import {
  ApiOrchestrator,
  createOrchestratedApiRouter,
} from '../server/services/api/apiOrchestrator.js';
import { generateUuidV7 } from '../server/services/idGenerator.js';
import { HISTORY_SESSION_COOKIE_NAME } from '../server/services/sessionLifecycle.js';
import { generateSecureSessionToken } from '../server/services/sessionToken.js';

function makeEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    VERIQ_SQLITE_PATH: ':memory:',
    HISTORY_SESSION_TTL_HOURS: '24',
    HISTORY_SESSION_MAX_LIFETIME_DAYS: '30',
    GEMINI_API_KEY: 'test-placeholder-gemini-key',
    ADMIN_USERNAME: 'admin_test',
    ADMIN_PASSWORD_HASH: 'hash_test',
    JWT_SECRET: 'test-jwt-secret-placeholder-32bytes!',
    ...overrides,
  };
}

function makeEvidenceReport(
  claim: string,
  overrides?: Partial<EvidenceIntelligenceReport>
): EvidenceIntelligenceReport {
  const id = generateUuidV7();
  const claimId = generateUuidV7();
  const evidenceId = generateUuidV7();
  const clusterId = generateUuidV7();
  const isBn = /[\u0980-\u09FF]/.test(claim);

  return {
    id,
    createdAt: '2026-12-28T12:00:00.000Z',
    reportLanguage: isBn ? 'bn' : 'en',
    detectedLanguage: isBn ? 'bn' : 'en',
    claim: {
      id: claimId,
      originalText: claim,
      normalizedText: claim.trim(),
      language: isBn ? 'bn' : 'en',
      category: 'empirical' as any,
      subject: null,
      predicate: null,
      object: null,
      numericMentions: [],
      temporalContext: {
        years: [2024],
        rawExpressions: [],
        isRelativeCurrent: false,
        rangeStartYear: 2024,
        rangeEndYear: 2024,
      },
      geographicContext: {
        countries: ['Bangladesh'],
        regions: [],
        isGlobalScope: false,
      },
      provenance: {
        method: 'deterministic_rule_based',
        extractorVersion: '1.0.0',
        extractedAt: '2026-12-28T12:00:00.000Z',
        sourceInputHashSha256: 'a'.repeat(64),
        preservedVerbatim: true,
      },
    },
    verificationStatus: 'Supported',
    verificationRationale: 'Mocked deterministic verification fixture.',
    supportingEvidence: [],
    contradictingEvidence: [],
    contextualEvidence: [],
    sourceAssessments: [],
    matches: [],
    independenceClusters: [
      {
        clusterId,
        leadEvidenceId: evidenceId,
        memberEvidenceIds: [evidenceId],
        memberSourceRefIds: ['S1'],
        reason: 'Independent primary journal source.',
      },
    ],
    contradictions: [],
    confidence: {
      sourceCredibility: { level: 'high', heuristicIndicator: 85, summary: 'High quality fixture' },
      evidenceRelevance: { level: 'high', heuristicIndicator: 88, summary: 'Direct overlap' },
      evidenceIndependence: {
        level: 'high',
        heuristicIndicator: 90,
        summary: 'Independent cluster',
        independentClusterCount: 1,
        totalEvidenceCount: 1,
      },
      claimSupport: {
        level: 'high',
        heuristicIndicator: 86,
        summary: 'Supported by fixture',
        supportingIndependentCount: 1,
        contradictingIndependentCount: 0,
        partialIndependentCount: 0,
      },
      overallUncertainty: {
        level: 'low',
        factors: [],
        summary: 'Low uncertainty fixture',
      },
      isStatisticallyCalibratedProbability: false,
      methodologyNote: 'Heuristic weighted evidence score only.',
    },
    provenance: {
      originalClaim: claim,
      extractedClaimId: claimId,
      extractedClaimNormalized: claim.trim(),
      links: [],
      finalOutcome: 'Supported',
    },
    citations: [],
    providerStatuses: [],
    methodology: 'Mocked evidence engine fixture.',
    limitations: [],
    legacyReport: {
      id,
      query: claim,
      detectedLanguage: isBn ? 'bn' : 'en',
      reportLanguage: isBn ? 'bn' : 'en',
      createdAt: '2026-12-28T12:00:00.000Z',
      searchQueriesExecuted: [claim],
      questionAnalysis: {
        mainClaim: claim,
        context: 'Mock context',
        subtopics: [],
      },
      assessment: 'Strongly Supported',
      evidenceClassification: 'Strong Evidence',
      assessmentRationale: 'Mock rationale',
      sections: {
        directAnswer: 'Supported.',
        supportingEvidence: [],
        contradictingEvidence: [],
        sourceAnalysis: [],
        evidenceAssessment: {
          strength: 'strong',
          limitations: 'Fixture only.',
          sourceIndependence: 'Single fixture cluster.',
          agreementAndDisagreement: 'Agrees.',
          unresolvedQuestions: [],
        },
        finalAssessment: 'Supported.',
      },
      evidenceMap: { nodes: [], edges: [] },
      processTrace: [],
    },
    ...overrides,
  };
}

async function startServer(app: express.Express): Promise<{
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind ephemeral HTTP test server.');
  }
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.closeAllConnections?.();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

async function issueSessionCookie(
  veriq: Awaited<ReturnType<typeof createVeriqApp>>
): Promise<{ cookieHeader: string; sessionId: string }> {
  const headers: string[] = [];
  const req = { headers: {}, socket: { remoteAddress: '127.0.0.1' } } as any;
  const res = {
    setHeader: (name: string, val: string | string[]) => {
      if (name.toLowerCase() === 'set-cookie') {
        if (Array.isArray(val)) headers.push(...val);
        else headers.push(val);
      }
    },
    append: (name: string, val: string | string[]) => {
      if (name.toLowerCase() === 'set-cookie') {
        if (Array.isArray(val)) headers.push(...val);
        else headers.push(val);
      }
    },
  } as any;

  const created = await veriq.sessionLifecycle.createNewSession(req, res);
  assert.equal(created.ok, true);
  if (!created.ok) throw new Error('Failed to issue session');
  const cookieLine = headers.find((h) => h.startsWith(`${HISTORY_SESSION_COOKIE_NAME}=`));
  assert.ok(cookieLine, 'Expected session cookie');
  return {
    cookieHeader: cookieLine.split(';')[0],
    sessionId: created.session.id,
  };
}

describe('VERIQ Phase 2 Batch 3 — Durable HTTP Idempotency & Replay Protection', () => {
  it('validates Idempotency-Key header syntax cleanly without echoing rejected values', () => {
    assert.deepEqual(extractAndValidateIdempotencyKey({}), { present: false, key: null });

    const valid = extractAndValidateIdempotencyKey({ 'idempotency-key': 'idem-key_01.A:B' });
    assert.deepEqual(valid, { present: true, key: 'idem-key_01.A:B' });

    const tokenLike = generateSecureSessionToken();
    const malformedSamples = [
      '',
      '   ',
      'key with spaces',
      'key/with/slash',
      'bad$char!key',
      'x'.repeat(129),
      tokenLike,
    ];

    for (const sample of malformedSamples) {
      assert.throws(
        () => extractAndValidateIdempotencyKey({ 'idempotency-key': sample }),
        (err: unknown) => {
          assert.ok(err instanceof ApiError);
          assert.equal(err.statusCode, 400);
          assert.equal(err.code, 'INVALID_IDEMPOTENCY_KEY');
          if (sample.trim().length > 0) {
            assert.equal(err.safeMessage.includes(sample), false);
          }
          return true;
        }
      );
    }

    assert.throws(
      () => extractAndValidateIdempotencyKey({ 'idempotency-key': ['key-1', 'key-2'] }),
      (err: unknown) => err instanceof ApiError && err.statusCode === 400 && err.code === 'INVALID_IDEMPOTENCY_KEY'
    );
  });

  it('computes key-order invariant canonical hashes preserving Bengali UTF-8 claims', () => {
    const h1 = computeHttpIdempotencyHash({
      method: 'POST',
      endpoint: '/api/v1/evidence/verify',
      body: {
        claim: 'বাংলাদেশে নবায়নযোগ্য জ্বালানি বৃদ্ধি পাচ্ছে।',
        language: 'bn',
        providers: ['pubmed', 'openalex'],
      },
    });
    const h2 = computeHttpIdempotencyHash({
      method: 'post',
      endpoint: '/api/v1/evidence/verify',
      body: {
        providers: ['pubmed', 'openalex'],
        language: 'bn',
        claim: 'বাংলাদেশে নবায়নযোগ্য জ্বালানি বৃদ্ধি পাচ্ছে।',
      },
    });
    const hDifferentClaim = computeHttpIdempotencyHash({
      method: 'POST',
      endpoint: '/api/v1/evidence/verify',
      body: {
        claim: 'ভিন্ন দাবি এখানে।',
        language: 'bn',
        providers: ['pubmed', 'openalex'],
      },
    });

    assert.equal(h1.length, 64);
    assert.equal(h1, h2);
    assert.notEqual(h1, hDifferentClaim);
  });

  it('strips secret headers/fields and bounds stored response payloads to 512 KB', () => {
    const cleanHeaders = sanitizeResponseHeadersForLedger({
      'Set-Cookie': 'veriq_history_sid=secret',
      Authorization: 'Bearer topsecret',
      'X-VERIQ-Evidence-Status': 'supported',
      'x-veriq-independent-clusters': '2',
      'X-Api-Key': ['sk', 'live', '123456789012345678901234'].join('-'),
    });
    assert.deepEqual(cleanHeaders, {
      'X-VERIQ-Evidence-Status': 'supported',
      'X-VERIQ-Independent-Clusters': '2',
    });

    const syntheticSecret = ['sk', 'live', 'abcdefghijklmnopqrstuvwxyz'].join('-');
    const sanitized = sanitizeResponseBodyForLedger({
      format: 'evidence_report',
      cookie: 'must-strip',
      authorization: 'Bearer abc',
      data: {
        nested: 'Value with secret ' + syntheticSecret,
        apiKey: 'should-strip',
        claim: 'বাংলাদেশে সৌর শক্তি',
      },
    });
    assert.equal(sanitized.responseTooLarge, false);
    assert.ok(sanitized.bodyJson);
    assert.equal(sanitized.bodyJson!.includes('must-strip'), false);
    assert.equal(sanitized.bodyJson!.includes(syntheticSecret), false);
    assert.equal(sanitized.bodyJson!.includes('বাংলাদেশে সৌর শক্তি'), true);

    const oversized = sanitizeResponseBodyForLedger(
      {
        format: 'evidence_report',
        data: { huge: 'A'.repeat(MAX_STORED_RESPONSE_BYTES + 2048) },
      },
      MAX_STORED_RESPONSE_BYTES
    );
    assert.equal(oversized.responseTooLarge, true);
    assert.equal(oversized.bodyJson, null);
  });

  it('enforces authentication, session-owner isolation, replay, 409 conflict, and GET bypass on POST /api/v1/evidence/verify', async () => {
    let engineCalls = 0;
    const seenClaims: string[] = [];

    const mockEngine = {
      extractClaim: (text: string) => ({
        claimId: generateUuidV7(),
        originalText: text,
        normalizedText: text.trim(),
        language: 'en' as const,
        entities: [],
        keywords: [],
        temporalMarkers: [],
        claimType: 'empirical' as const,
      }),
      verifyClaim: async (claim: string) => {
        engineCalls += 1;
        seenClaims.push(claim);
        return makeEvidenceReport(claim);
      },
    } as any;

    const veriq = await createVeriqApp({
      skipFrontendMiddleware: true,
      evidenceEngine: mockEngine,
      getEnv: () => makeEnv(),
    });
    const srv = await startServer(veriq.app);

    try {
      const ownerA = await issueSessionCookie(veriq);
      const ownerB = await issueSessionCookie(veriq);

      // 1. Unauthenticated request with Idempotency-Key MUST fail 401 even with forged identity headers
      const unauthRes = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'idempotency-key': 'idem-unauth-1',
          'x-veriq-user-id': ownerA.sessionId,
          'x-verified-identity': ownerA.sessionId,
          'x-actor-kind': 'registered_user',
        },
        body: JSON.stringify({
          claim: 'Solar energy increased.',
        }),
      });
      assert.equal(unauthRes.status, 401);
      const unauthBody = (await unauthRes.json()) as any;
      assert.equal(unauthBody.ok, false);
      assert.equal(unauthBody.code, 'UNAUTHENTICATED');
      assert.equal(engineCalls, 0);

      // Forged body ownerSessionId is also rejected strictly before execution
      const forgedBodyRes = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: ownerA.cookieHeader,
          'idempotency-key': 'idem-unauth-2',
        },
        body: JSON.stringify({
          claim: 'Solar energy increased.',
          ownerSessionId: ownerA.sessionId,
        }),
      });
      assert.equal(forgedBodyRes.status, 400);
      assert.equal(engineCalls, 0);

      // 2. Malformed Idempotency-Key fails 400 cleanly
      const badKeyRes = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: ownerA.cookieHeader,
          'idempotency-key': 'invalid/key with space',
        },
        body: JSON.stringify({ claim: 'Solar energy increased.' }),
      });
      assert.equal(badKeyRes.status, 400);
      const badKeyBody = (await badKeyRes.json()) as any;
      assert.equal(badKeyBody.code, 'INVALID_IDEMPOTENCY_KEY');
      assert.equal(engineCalls, 0);

      // 3. Owner A first request executes engine once & marks X-VERIQ-Idempotency-Replayed: false
      const firstRes = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: ownerA.cookieHeader,
          'idempotency-key': 'idem-bn-claim-1',
        },
        body: JSON.stringify({
          claim: 'বাংলাদেশে নবায়নযোগ্য জ্বালানি বৃদ্ধি পাচ্ছে।',
          language: 'bn',
          providers: ['pubmed'],
        }),
      });
      assert.equal(firstRes.status, 200);
      assert.equal(firstRes.headers.get(IDEMPOTENCY_REPLAY_HEADER.toLowerCase()), 'false');
      assert.equal(firstRes.headers.get('x-veriq-evidence-status'), 'Supported');
      assert.equal(firstRes.headers.get('x-veriq-independent-clusters'), '1');
      const firstBody = (await firstRes.json()) as any;
      assert.equal(firstBody.ok, true);
      assert.equal(engineCalls, 1);

      // 4. Owner A replay with reordered JSON keys -> exact replay without re-running engine
      const replayRes = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: ownerA.cookieHeader,
          'idempotency-key': 'idem-bn-claim-1',
        },
        body: JSON.stringify({
          providers: ['pubmed'],
          language: 'bn',
          claim: 'বাংলাদেশে নবায়নযোগ্য জ্বালানি বৃদ্ধি পাচ্ছে।',
        }),
      });
      assert.equal(replayRes.status, 200);
      assert.equal(replayRes.headers.get(IDEMPOTENCY_REPLAY_HEADER.toLowerCase()), 'true');
      assert.equal(replayRes.headers.get('x-veriq-evidence-status'), 'Supported');
      assert.equal(replayRes.headers.get('x-veriq-independent-clusters'), '1');
      const replayBody = (await replayRes.json()) as any;
      assert.equal(replayBody.ok, true);
      assert.deepEqual(replayBody.data, firstBody.data);
      assert.equal(engineCalls, 1);

      // 5. Same key + same owner + different claim -> 409 IDEMPOTENCY_KEY_CONFLICT
      const conflictRes = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: ownerA.cookieHeader,
          'idempotency-key': 'idem-bn-claim-1',
        },
        body: JSON.stringify({
          claim: 'Different conflicting claim payload.',
          language: 'en',
        }),
      });
      assert.equal(conflictRes.status, 409);
      const conflictBody = (await conflictRes.json()) as any;
      assert.equal(conflictBody.ok, false);
      assert.equal(conflictBody.code, 'IDEMPOTENCY_KEY_CONFLICT');
      assert.equal(engineCalls, 1);

      // 6. Owner B using IDENTICAL Idempotency-Key gets independent namespace & never sees Owner A's response
      const ownerBRes = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: ownerB.cookieHeader,
          'idempotency-key': 'idem-bn-claim-1',
        },
        body: JSON.stringify({
          claim: 'Owner B independent claim verification.',
          language: 'en',
        }),
      });
      assert.equal(ownerBRes.status, 200);
      assert.equal(ownerBRes.headers.get(IDEMPOTENCY_REPLAY_HEADER.toLowerCase()), 'false');
      const ownerBBody = (await ownerBRes.json()) as any;
      assert.equal(ownerBBody.data.claim.originalText, 'Owner B independent claim verification.');
      assert.equal(engineCalls, 2);

      // 7. Backward compatibility: unkeyed POST without cookie continues working without idempotency ledger
      const unkeyedRes = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ claim: 'Unkeyed backward-compatible claim.' }),
      });
      assert.equal(unkeyedRes.status, 200);
      assert.equal(unkeyedRes.headers.get(IDEMPOTENCY_REPLAY_HEADER.toLowerCase()), null);
      assert.equal(engineCalls, 3);

      // 8. GET /api/v1/evidence/health remains unaffected & returns 200 even if Idempotency-Key header is sent
      const healthRes = await fetch(`${srv.baseUrl}/api/v1/evidence/health`, {
        headers: { 'idempotency-key': 'should-ignore-on-get' },
      });
      assert.equal(healthRes.status, 200);
      assert.equal(engineCalls, 3);
      assert.equal(seenClaims.length, 3);
    } finally {
      await srv.close();
    }
  });

  it('blocks concurrent duplicate in-flight requests with 409 IDEMPOTENCY_REQUEST_IN_PROGRESS and Retry-After', async () => {
    let releaseEngine!: () => void;
    let engineStarted!: () => void;
    const engineGate = new Promise<void>((resolve) => {
      releaseEngine = resolve;
    });
    const startedPromise = new Promise<void>((resolve) => {
      engineStarted = resolve;
    });
    let calls = 0;

    const veriq = await createVeriqApp({
      skipFrontendMiddleware: true,
      evidenceEngine: {
        verifyClaim: async (claim: string) => {
          calls += 1;
          engineStarted();
          await engineGate;
          return makeEvidenceReport(claim);
        },
      } as any,
      getEnv: () => makeEnv(),
    });
    const srv = await startServer(veriq.app);

    try {
      const owner = await issueSessionCookie(veriq);
      const payload = JSON.stringify({ claim: 'Concurrent claim test.', language: 'en' });

      const firstPromise = fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: owner.cookieHeader,
          'idempotency-key': 'idem-concurrent-1',
        },
        body: payload,
      });

      await startedPromise;

      const concurrentRes = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: owner.cookieHeader,
          'idempotency-key': 'idem-concurrent-1',
        },
        body: payload,
      });
      assert.equal(concurrentRes.status, 409);
      assert.equal(concurrentRes.headers.get('retry-after'), '2');
      const concurrentBody = (await concurrentRes.json()) as any;
      assert.equal(concurrentBody.code, 'IDEMPOTENCY_REQUEST_IN_PROGRESS');

      releaseEngine();
      const firstRes = await firstPromise;
      assert.equal(firstRes.status, 200);
      assert.equal(calls, 1);

      // Replay after first completes succeeds without re-running engine
      const postCompleteReplay = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: owner.cookieHeader,
          'idempotency-key': 'idem-concurrent-1',
        },
        body: payload,
      });
      assert.equal(postCompleteReplay.status, 200);
      assert.equal(postCompleteReplay.headers.get(IDEMPOTENCY_REPLAY_HEADER.toLowerCase()), 'true');
      assert.equal(calls, 1);
    } finally {
      releaseEngine();
      await srv.close();
    }
  });

  it('allows safe retry after transient 503 failure and deterministically replays non-retryable 422 failure', async () => {
    let transientCalls = 0;
    let deterministicCalls = 0;

    const veriq = await createVeriqApp({
      skipFrontendMiddleware: true,
      evidenceEngine: {
        verifyClaim: async (claim: string) => {
          if (claim.includes('transient')) {
            transientCalls += 1;
            if (transientCalls === 1) {
              throw new ApiError('Upstream provider rate limited', {
                code: 'UPSTREAM_TIMEOUT',
                statusCode: 503,
              });
            }
            return makeEvidenceReport(claim);
          }
          deterministicCalls += 1;
          throw new ApiError('Claim could not be processed semantically.', {
            code: 'CLAIM_REJECTED',
            statusCode: 422,
          });
        },
      } as any,
      getEnv: () => makeEnv(),
    });
    const srv = await startServer(veriq.app);

    try {
      const owner = await issueSessionCookie(veriq);

      // Transient failure -> first call 503, retry re-claims and succeeds 200
      const transient1 = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: owner.cookieHeader,
          'idempotency-key': 'idem-retryable-1',
        },
        body: JSON.stringify({ claim: 'transient network glitch claim' }),
      });
      assert.equal(transient1.status, 503);
      assert.equal(transientCalls, 1);

      const transient2 = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: owner.cookieHeader,
          'idempotency-key': 'idem-retryable-1',
        },
        body: JSON.stringify({ claim: 'transient network glitch claim' }),
      });
      assert.equal(transient2.status, 200);
      assert.equal(transient2.headers.get(IDEMPOTENCY_REPLAY_HEADER.toLowerCase()), 'false');
      assert.equal(transientCalls, 2);

      // Deterministic 422 failure -> cached as non-retryable and replayed cleanly
      const det1 = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: owner.cookieHeader,
          'idempotency-key': 'idem-deterministic-1',
        },
        body: JSON.stringify({ claim: 'unacceptable deterministic claim' }),
      });
      assert.equal(det1.status, 422);
      assert.equal(deterministicCalls, 1);

      const det2 = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: owner.cookieHeader,
          'idempotency-key': 'idem-deterministic-1',
        },
        body: JSON.stringify({ claim: 'unacceptable deterministic claim' }),
      });
      assert.equal(det2.status, 422);
      assert.equal(det2.headers.get(IDEMPOTENCY_REPLAY_HEADER.toLowerCase()), 'true');
      const det2Body = (await det2.json()) as any;
      assert.equal(det2Body.code, 'CLAIM_REJECTED');
      assert.equal(deterministicCalls, 1);
    } finally {
      await srv.close();
    }
  });

  it('fails closed (503 IDEMPOTENCY_STORE_UNAVAILABLE) when durable store is unavailable or errors', async () => {
    const ownerSessionId = generateUuidV7();
    let engineCalls = 0;

    const brokenStore = {
      backend: 'postgres' as const,
      isConfigured: () => true,
      healthCheck: async () => false,
      beginOrReplay: async () => {
        throw new Error('pg connection refused postgres://admin:SecretPass@internal/db');
      },
      complete: async () => ({ stored: false, responseTooLarge: false }),
      fail: async () => false,
      cleanupExpired: async () => 0,
    };

    const orchestrator = new ApiOrchestrator({
      identityService: {
        getHistoryOwnerSessionId: () => ownerSessionId,
      } as any,
      sessionLifecycle: {
        validateRequestSession: async () => ({
          valid: true,
          status: 'active',
          session: { id: ownerSessionId } as any,
          identity: {
            identityId: ownerSessionId,
            kind: 'anonymous_session',
            verified: true,
            verificationLevel: 'session_token_verified',
            status: 'active',
            activeSessionId: ownerSessionId,
            anonymousSessionId: ownerSessionId,
            registeredUserId: null,
            capabilities: {
              canPersistHistory: true,
              canRotateSession: true,
              multiDeviceAccountBacked: false,
            },
          },
          rawToken: null,
          shouldClearCookie: false,
        }),
      } as any,
      historyService: {} as any,
      jobService: {} as any,
      eventService: { emitSafe: async () => ({ ok: true }) } as any,
      auditService: { recordAuditEvent: async () => {} } as any,
      evidenceEngine: {
        verifyClaim: async (claim: string) => {
          engineCalls += 1;
          return makeEvidenceReport(claim);
        },
      } as any,
      idempotencyStore: brokenStore,
      getEnv: () => makeEnv(),
    });

    const app = express();
    app.use(express.json());
    app.use('/api/v1', createOrchestratedApiRouter(orchestrator, { version: 'v1', getEnv: () => makeEnv() }));
    const srv = await startServer(app);

    try {
      const res = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'idempotency-key': 'idem-fail-closed-1',
        },
        body: JSON.stringify({ claim: 'Should not run when ledger fails.' }),
      });
      assert.equal(res.status, 503);
      const body = (await res.json()) as any;
      assert.equal(body.code, 'IDEMPOTENCY_STORE_UNAVAILABLE');
      assert.equal(JSON.stringify(body).includes('SecretPass'), false);
      assert.equal(engineCalls, 0);
    } finally {
      await srv.close();
    }
  });

  it('reclaims expired idempotency keys and supports bounded cleanupExpired() in SQLite & PostgreSQL stores', async () => {
    const sqliteStore = new SqliteApiIdempotencyStore(':memory:');
    const ownerId = generateUuidV7();
    const endpoint = '/api/v1/evidence/verify';
    const hashA = computeHttpIdempotencyHash({
      method: 'POST',
      endpoint,
      body: { claim: 'Claim A' },
    });

    const first = await sqliteStore.beginOrReplay({
      ownerSessionId: ownerId,
      httpMethod: 'POST',
      endpoint,
      idempotencyKey: 'ttl-key-1',
      requestHash: hashA,
      ttlMs: 1_000,
    });
    assert.equal(first.outcome, 'acquired');
    await sqliteStore.complete({
      recordId: first.record.id,
      ownerSessionId: ownerId,
      requestHash: hashA,
      statusCode: 200,
      body: { format: 'evidence_report', data: { ok: true } },
    });

    // Force record expiry
    const pastIso = new Date(Date.now() - 10_000).toISOString();
    (sqliteStore as any).db
      .prepare('UPDATE api_idempotency_keys SET expires_at = ? WHERE id = ?;')
      .run(pastIso, first.record.id);

    // Reclaim expired key even with a NEW request hash -> acquired cleanly
    const hashB = computeHttpIdempotencyHash({
      method: 'POST',
      endpoint,
      body: { claim: 'Claim B after expiry' },
    });
    const reclaimed = await sqliteStore.beginOrReplay({
      ownerSessionId: ownerId,
      httpMethod: 'POST',
      endpoint,
      idempotencyKey: 'ttl-key-1',
      requestHash: hashB,
      ttlMs: 60_000,
    });
    assert.equal(reclaimed.outcome, 'acquired');
    assert.notEqual(reclaimed.record.id, first.record.id);

    // Create 3 expired records & clean in bounded batch of 2
    for (let i = 0; i < 3; i += 1) {
      const k = `cleanup-key-${i}`;
      const r = await sqliteStore.beginOrReplay({
        ownerSessionId: ownerId,
        httpMethod: 'POST',
        endpoint,
        idempotencyKey: k,
        requestHash: hashA,
      });
      assert.equal(r.outcome, 'acquired');
      (sqliteStore as any).db
        .prepare('UPDATE api_idempotency_keys SET expires_at = ? WHERE id = ?;')
        .run(pastIso, r.record.id);
    }
    const deletedBatch1 = await sqliteStore.cleanupExpired(2);
    assert.equal(deletedBatch1, 2);
    const deletedBatch2 = await sqliteStore.cleanupExpired(5);
    assert.equal(deletedBatch2, 1);

    // Verify mocked PostgresApiIdempotencyStore ON CONFLICT, replay, conflict, and complete SQL shapes
    const pgRows = new Map<string, Record<string, unknown>>();
    const pgSqlSeen: string[] = [];
    const mockPgAdapter = {
      query: async (sql: string, params: unknown[] = []) => {
        const clean = sql.replace(/\s+/g, ' ').trim();
        pgSqlSeen.push(clean);

        if (/INSERT INTO public\.api_idempotency_keys/i.test(clean)) {
          const [id, owner, method, ep, key, hash, expiresIso, nowIso] = params as string[];
          const scopeKey = `${owner}:${method}:${ep}:${key}`;
          const existing = pgRows.get(scopeKey);
          if (!existing) {
            const row = {
              id,
              owner_session_id: owner,
              http_method: method,
              endpoint: ep,
              idempotency_key: key,
              request_hash: hash,
              status: 'in_progress',
              response_status_code: null,
              response_body_json: null,
              response_headers_json: null,
              failure_code: null,
              retryable: false,
              response_too_large: false,
              expires_at: expiresIso,
              created_at: nowIso,
              updated_at: nowIso,
              completed_at: null,
            };
            pgRows.set(scopeKey, row);
            return { rows: [{ ...row }], rowCount: 1 };
          }
          const isExpired = Date.parse(String(existing.expires_at)) <= Date.parse(nowIso);
          const isRetryableSameHash =
            existing.status === 'failed' &&
            Boolean(existing.retryable) &&
            existing.request_hash === hash;
          if (isExpired || isRetryableSameHash) {
            const updated = {
              ...existing,
              id,
              request_hash: hash,
              status: 'in_progress',
              response_status_code: null,
              response_body_json: null,
              response_headers_json: null,
              failure_code: null,
              retryable: false,
              response_too_large: false,
              expires_at: expiresIso,
              created_at: nowIso,
              updated_at: nowIso,
              completed_at: null,
            };
            pgRows.set(scopeKey, updated);
            return { rows: [{ ...updated }], rowCount: 1 };
          }
          return { rows: [], rowCount: 0 };
        }

        if (/SELECT \* FROM public\.api_idempotency_keys/i.test(clean)) {
          const [owner, method, ep, key] = params as string[];
          const found = pgRows.get(`${owner}:${method}:${ep}:${key}`);
          return { rows: found ? [{ ...found }] : [], rowCount: found ? 1 : 0 };
        }

        if (/UPDATE public\.api_idempotency_keys SET status = 'completed'/i.test(clean)) {
          const [id, owner, hash, statusCode, bodyJson, headersJson, tooLarge, nowIso] = params as [
            string,
            string,
            string,
            number,
            string | null,
            string | null,
            boolean,
            string,
          ];
          for (const [k, row] of pgRows.entries()) {
            if (
              row.id === id &&
              row.owner_session_id === owner &&
              row.request_hash === hash &&
              row.status === 'in_progress'
            ) {
              pgRows.set(k, {
                ...row,
                status: 'completed',
                response_status_code: statusCode,
                response_body_json: bodyJson ? JSON.parse(bodyJson) : null,
                response_headers_json: headersJson ? JSON.parse(headersJson) : null,
                response_too_large: tooLarge,
                completed_at: nowIso,
                updated_at: nowIso,
              });
              return { rows: [], rowCount: 1 };
            }
          }
          return { rows: [], rowCount: 0 };
        }

        return { rows: [], rowCount: 0 };
      },
      transaction: async (fn: any) => fn({ query: mockPgAdapter.query }),
      close: async () => undefined,
    } as unknown as PostgresNodeAdapter;

    const pgStore = new PostgresApiIdempotencyStore({ adapter: mockPgAdapter });
    const pgClaim1 = await pgStore.beginOrReplay({
      ownerSessionId: ownerId,
      httpMethod: 'POST',
      endpoint,
      idempotencyKey: 'pg-idem-key-1',
      requestHash: hashA,
    });
    assert.equal(pgClaim1.outcome, 'acquired');
    assert.ok(pgSqlSeen.some((s) => /ON CONFLICT \(owner_session_id, http_method, endpoint, idempotency_key\)/i.test(s)));

    const pgComplete = await pgStore.complete({
      recordId: pgClaim1.record.id,
      ownerSessionId: ownerId,
      requestHash: hashA,
      statusCode: 200,
      body: { format: 'evidence_report', data: { claim: 'Claim A' } },
      headers: { 'X-VERIQ-Evidence-Status': 'Supported' },
    });
    assert.equal(pgComplete.stored, true);

    const pgReplay = await pgStore.beginOrReplay({
      ownerSessionId: ownerId,
      httpMethod: 'POST',
      endpoint,
      idempotencyKey: 'pg-idem-key-1',
      requestHash: hashA,
    });
    assert.equal(pgReplay.outcome, 'replay');

    const pgConflict = await pgStore.beginOrReplay({
      ownerSessionId: ownerId,
      httpMethod: 'POST',
      endpoint,
      idempotencyKey: 'pg-idem-key-1',
      requestHash: hashB,
    });
    assert.equal(pgConflict.outcome, 'conflict');
  });

  it('handles responses larger than 512 KB without crashing and returns 409 IDEMPOTENCY_RESPONSE_UNAVAILABLE on replay', async () => {
    let calls = 0;
    const veriq = await createVeriqApp({
      skipFrontendMiddleware: true,
      evidenceEngine: {
        verifyClaim: async (claim: string) => {
          calls += 1;
          return makeEvidenceReport(claim, {
            methodology: 'X'.repeat(MAX_STORED_RESPONSE_BYTES + 4096),
          });
        },
      } as any,
      getEnv: () => makeEnv(),
    });
    const srv = await startServer(veriq.app);

    try {
      const owner = await issueSessionCookie(veriq);
      const res1 = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: owner.cookieHeader,
          'idempotency-key': 'idem-oversized-1',
        },
        body: JSON.stringify({ claim: 'Oversized evidence payload test.' }),
      });
      assert.equal(res1.status, 200);
      assert.equal(res1.headers.get(IDEMPOTENCY_REPLAY_HEADER.toLowerCase()), 'false');
      assert.equal(calls, 1);

      const res2 = await fetch(`${srv.baseUrl}/api/v1/evidence/verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: owner.cookieHeader,
          'idempotency-key': 'idem-oversized-1',
        },
        body: JSON.stringify({ claim: 'Oversized evidence payload test.' }),
      });
      assert.equal(res2.status, 409);
      const body2 = (await res2.json()) as any;
      assert.equal(body2.code, 'IDEMPOTENCY_RESPONSE_UNAVAILABLE');
      assert.equal(calls, 1);
    } finally {
      await srv.close();
    }
  });

  it('scrubs VERIQ B2B API credentials and HMAC secret keys from stored idempotency ledger bodies', () => {
    const synLiveKey = ['veriq_live_', 'LedgerLeakToken12345678'].join('');
    const synTestKey = ['veriq_test_', 'LedgerLeakToken87654321'].join('');
    const longTextWithKey = `${'Narrative context without special delimiters '.repeat(110)} ${synTestKey}`;
    assert.ok(longTextWithKey.length > 4096);

    const sanitized = sanitizeResponseBodyForLedger({
      format: 'evidence_report',
      data: {
        secret_hmac_sha256: 'a'.repeat(64),
        consumer_secret: synLiveKey,
        note: `Authorization: Bearer ${synLiveKey}`,
        longNote: longTextWithKey,
      },
    });

    assert.equal(sanitized.responseTooLarge, false);
    assert.ok(sanitized.bodyJson);
    assert.equal(sanitized.bodyJson.includes('secret_hmac_sha256'), false);
    assert.equal(sanitized.bodyJson.includes('consumer_secret'), false);
    assert.equal(sanitized.bodyJson.includes(synLiveKey), false);
    assert.equal(sanitized.bodyJson.includes(synTestKey), false);
  });
});

