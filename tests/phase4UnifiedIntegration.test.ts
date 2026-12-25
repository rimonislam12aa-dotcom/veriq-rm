import assert from 'node:assert/strict';
import http from 'node:http';
import { test } from 'node:test';
import { createVeriqApp } from '../server.js';
import { validateAndNormalizeHistoryEntry } from '../server/historyStore.js';
import type { GroundedSearchBundle } from '../server/search.js';
import type { RawRetrievedCandidate } from '../server/searchQuality.js';
import {
  createEvidenceIntelligenceService,
  type EntailmentProviderAdapter,
  type EvidenceProviderAdapters,
} from '../server/services/evidence/index.js';
import { buildInvestigationHistoryEntry } from '../server/services/historyPersistence.js';
import { isUuidV7 } from '../server/services/idGenerator.js';
import { createUnifiedVerificationWorkflow } from '../server/services/unifiedWorkflow.js';
import type { InvestigationReport, WebSearchResponse } from '../src/types/veriq.js';

function makeSource(
  id: string,
  overrides: Partial<RawRetrievedCandidate> = {}
): RawRetrievedCandidate {
  return {
    id,
    channel: 'OpenAlex',
    categoryHint: 'Academic & Scientific',
    originalTitle: 'Peer-reviewed solar analysis',
    url: `https://journal-${id}.example.org/bd-solar-2024`,
    domain: `journal-${id}.example.org`,
    publicationDate: '2024-06-10',
    extractedText:
      'Peer-reviewed analysis confirms solar electricity capacity increased by 25% in Bangladesh in 2024.',
    publisher: 'Energy Research Press',
    authors: ['Dr. A. Rahman', 'Dr. S. Karim'],
    doi: `10.1000/p4-${id}`,
    hasAbstract: true,
    verificationStatus: 'verified_metadata',
    contentAccessLevel: 'Abstract Reviewed',
    evidenceNature: 'primary_evidence',
    studyType: 'observational_study',
    ...overrides,
  };
}

function makeBundle(
  sources: RawRetrievedCandidate[],
  overrides: Partial<GroundedSearchBundle> = {}
): GroundedSearchBundle {
  return {
    searchQueriesExecuted: ['solar electricity capacity Bangladesh 2024'],
    retrievalChannelsUsed: ['OpenAlex', 'World Bank'],
    sources,
    institutionalStatus: [
      {
        channel: 'World Bank',
        status: 'ok',
        retrievedCount: sources.filter((s) => s.channel === 'World Bank').length,
      },
      {
        channel: 'PubMed',
        status: 'unavailable',
        retrievedCount: 0,
        note: 'Simulated temporary timeout',
      },
    ],
    qualitySummary: {
      primaryIntent: 'environment_energy',
      rawCandidatesCount: sources.length,
      duplicatesRemovedCount: 0,
      rejectedCount: 0,
    },
    ...overrides,
  };
}

function makeEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    VERIQ_SQLITE_PATH: ':memory:',
    HISTORY_SESSION_TTL_HOURS: '24',
    HISTORY_SESSION_MAX_LIFETIME_DAYS: '30',
    GEMINI_API_KEY: 'test-phase4-placeholder-key',
    ADMIN_USERNAME: 'admin_test',
    ADMIN_PASSWORD_HASH: 'hash_test',
    JWT_SECRET: 'super-secret-phase4-jwt-key-32bytes-min!',
    ...overrides,
  };
}

function makeEmptyAdapters(): EvidenceProviderAdapters {
  return {
    openalex: async () => [],
    crossref: async () => [],
    worldBankDocuments: async () => ({
      candidates: [],
      status: { channel: 'World Bank', status: 'empty', retrievedCount: 0 },
    }),
    worldBankIndicator: async () => ({
      candidates: [],
      status: { channel: 'World Bank', status: 'empty', retrievedCount: 0 },
    }),
    pubmed: async () => ({
      candidates: [],
      status: { channel: 'PubMed', status: 'empty', retrievedCount: 0 },
    }),
    doaj: async () => ({
      candidates: [],
      status: { channel: 'DOAJ', status: 'empty', retrievedCount: 0 },
    }),
    governmentRss: async () => ({
      candidates: [],
      status: { channel: 'BD Government RSS', status: 'empty', retrievedCount: 0 },
    }),
    googleNews: async () => [],
    wikipedia: async () => [],
    corpus: async () => ({ candidates: [] }),
    verifyDoiBatch: async (items) => items,
  };
}

function extractSessionCookie(headers: Headers): string {
  const setCookie =
    typeof (headers as { getSetCookie?: () => string[] }).getSetCookie === 'function'
      ? (headers as { getSetCookie: () => string[] }).getSetCookie()
      : [];
  const raw = setCookie.length > 0 ? setCookie[0] : headers.get('set-cookie') ?? '';
  return raw.split(';')[0] ?? '';
}

async function startTestServer(options: Parameters<typeof createVeriqApp>[0]) {
  const veriq = await createVeriqApp({
    skipFrontendMiddleware: true,
    getEnv: () => makeEnv(),
    ...options,
  });
  const server = http.createServer(veriq.app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as { port: number };
  return {
    veriq,
    baseUrl: `http://127.0.0.1:${addr.port}`,
    async close() {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (typeof (veriq.store as { close?: () => Promise<void> }).close === 'function') {
        await (veriq.store as { close: () => Promise<void> }).close();
      }
    },
  };
}

test('1. Search query -> evidence retrieval deduplicates candidates and preserves exact provenance', async () => {
  const s1 = makeSource('s1');
  const s1Dup = makeSource('s1-dup', {
    url: s1.url,
    domain: s1.domain,
    doi: s1.doi,
  });
  const s2 = makeSource('s2', {
    channel: 'World Bank',
    categoryHint: 'International Organization',
    evidenceNature: 'official_dataset',
    domain: 'data.worldbank.org',
    url: 'https://data.worldbank.org/indicator/p4-solar-bgd-2024',
    publisher: 'World Bank',
    doi: null,
    contentAccessLevel: 'Full Text Reviewed',
    originalTitle: 'World Bank Bangladesh Energy Dataset 2024',
    extractedText:
      'Official dataset confirms solar electricity capacity increased by 25% in Bangladesh in 2024.',
  });

  const engine = createEvidenceIntelligenceService({ providerAdapters: makeEmptyAdapters() });
  const workflow = createUnifiedVerificationWorkflow({
    evidenceEngine: engine,
    runSearchBundle: async () => makeBundle([s1, s1Dup, s2]),
  });

  const outcome = await workflow.runUnifiedInvestigation({
    query: 'Solar electricity capacity increased by 25% in Bangladesh in 2024',
    uiLanguage: 'en',
    mode: 'unified',
    persistHistory: false,
  });

  assert.equal(outcome.duplicatesRemovedCount, 1);
  assert.equal(outcome.report.sections.sourceAnalysis.length, 2);
  assert.equal(outcome.report.sections.sourceAnalysis[0].url, s1.url);
  assert.equal(outcome.report.sections.sourceAnalysis[1].url, s2.url);
  assert.equal(outcome.report.evidenceIntelligence?.verificationStatus, 'Supported');
  assert.equal(outcome.report.evidenceIntelligence?.independentClusterCount, 2);
  assert.equal(outcome.report.evidenceIntelligence?.isStatisticallyCalibratedProbability, false);
  assert.ok(outcome.report.evidenceIntelligence?.unavailableProviders?.includes('pubmed:unavailable'));
});

test('2. Evidence retrieval -> semantic analysis -> verification covers all 5 outcomes and bilingual reports', async () => {
  const engine = createEvidenceIntelligenceService({ providerAdapters: makeEmptyAdapters() });

  const scenarios: Array<{
    name: string;
    claim: string;
    lang: 'en' | 'bn';
    sources: RawRetrievedCandidate[];
    expected: 'Supported' | 'Refuted' | 'Mixed Evidence' | 'Insufficient Evidence' | 'Unverifiable';
  }> = [
    {
      name: 'Supported (EN)',
      claim: 'Solar electricity capacity increased by 25% in Bangladesh in 2024',
      lang: 'en',
      sources: [
        makeSource('sup-1'),
        makeSource('sup-2', {
          channel: 'World Bank',
          domain: 'data.worldbank.org',
          url: 'https://data.worldbank.org/indicator/sup-2',
          doi: null,
          evidenceNature: 'official_dataset',
          contentAccessLevel: 'Full Text Reviewed',
        }),
      ],
      expected: 'Supported',
    },
    {
      name: 'Refuted (BN)',
      claim: 'বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ সক্ষমতা বৃদ্ধি পেয়েছে',
      lang: 'bn',
      sources: [
        makeSource('ref-bn-1', {
          domain: 'bn-audit-a.example.org',
          url: 'https://bn-audit-a.example.org/2024',
          originalTitle: 'বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ সক্ষমতা হ্রাস',
          extractedText:
            'নিরীক্ষা প্রতিবেদনে দেখা যায় ২০২৪ সালে বাংলাদেশে সৌর বিদ্যুৎ সক্ষমতা কমেছে এবং হ্রাস পেয়েছে।',
        }),
        makeSource('ref-bn-2', {
          domain: 'bn-audit-b.example.org',
          url: 'https://bn-audit-b.example.org/2024',
          originalTitle: 'জ্বালানি পর্যালোচনা ২০২৪',
          extractedText:
            'স্বাধীন পর্যালোচনায় ২০২৪ সালে বাংলাদেশে সৌর বিদ্যুৎ সক্ষমতা বৃদ্ধির কোনো প্রমাণ নেই; বরং তা কমেছে।',
        }),
      ],
      expected: 'Refuted',
    },
    {
      name: 'Mixed Evidence',
      claim: 'Solar electricity capacity increased in Bangladesh in 2024',
      lang: 'en',
      sources: [
        makeSource('mix-1', {
          originalTitle: 'Study confirms solar capacity grew in Bangladesh 2024',
          extractedText:
            'Empirical study confirms solar electricity capacity increased in Bangladesh in 2024.',
        }),
        makeSource('mix-2', {
          domain: 'mix-ref.example.org',
          url: 'https://mix-ref.example.org/2024',
          originalTitle: 'Alternative audit finds Bangladesh solar capacity fell in 2024',
          extractedText:
            'Audit contradicts expansion claims; solar electricity capacity declined and decreased in Bangladesh in 2024.',
        }),
      ],
      expected: 'Mixed Evidence',
    },
    {
      name: 'Insufficient Evidence (contextual scope mismatch)',
      claim: 'Solar electricity increased in Bangladesh in 2024',
      lang: 'en',
      sources: [
        makeSource('ctx-1', {
          domain: 'india-energy.example.org',
          url: 'https://india-energy.example.org/2024',
          extractedText: 'Solar electricity fell in India during 2024 due to regional delays.',
        }),
      ],
      expected: 'Insufficient Evidence',
    },
    {
      name: 'Unverifiable (zero evidence)',
      claim: 'Undocumented claim with no evidence records available',
      lang: 'en',
      sources: [],
      expected: 'Unverifiable',
    },
  ];

  for (const sc of scenarios) {
    const workflow = createUnifiedVerificationWorkflow({
      evidenceEngine: engine,
      runSearchBundle: async () => makeBundle(sc.sources),
    });
    const out = await workflow.runUnifiedInvestigation({
      query: sc.claim,
      uiLanguage: sc.lang,
      mode: 'evidence_intelligence',
      enableSemanticReasoning: false,
      persistHistory: false,
    });
    assert.equal(out.report.evidenceIntelligence?.verificationStatus, sc.expected, sc.name);
    assert.equal(out.report.reportLanguage, sc.lang, sc.name);
    assert.equal(out.report.evidenceIntelligence?.isStatisticallyCalibratedProbability, false);
    assert.ok(out.report.processTrace.length >= 6, sc.name);
    if (sc.lang === 'bn') {
      assert.match(out.report.assessmentRationale, /[\u0980-\u09FF]/);
    }
  }
});

test('3. Duplicate / syndicated wire copies remain collapsed to 1 independent cluster end-to-end', async () => {
  const wire1 = makeSource('w1', {
    channel: 'Google News RSS',
    categoryHint: 'Reputable Journalism',
    domain: 'paper-a.example.com',
    url: 'https://paper-a.example.com/bd-solar',
    doi: null,
    verificationStatus: 'unverified',
    originalTitle: 'Bangladesh solar electricity generation rises in 2024',
    extractedText:
      'Reuters - Bangladesh solar electricity generation increased sharply during 2024 according to grid reports.',
  });
  const wire2 = makeSource('w2', {
    channel: 'Google News RSS',
    categoryHint: 'Reputable Journalism',
    domain: 'paper-b.example.com',
    url: 'https://paper-b.example.com/bd-solar',
    doi: null,
    verificationStatus: 'unverified',
    originalTitle: 'BD energy briefing: solar electricity output rises in 2024',
    extractedText:
      'Reuters - Bangladesh solar electricity generation increased sharply during 2024 according to grid reports.',
  });

  const engine = createEvidenceIntelligenceService({ providerAdapters: makeEmptyAdapters() });
  const workflow = createUnifiedVerificationWorkflow({
    evidenceEngine: engine,
    runSearchBundle: async () => makeBundle([wire1, wire2]),
  });

  const out = await workflow.runUnifiedInvestigation({
    query: 'Bangladesh solar electricity generation increased in 2024',
    uiLanguage: 'en',
    persistHistory: false,
  });

  assert.equal(out.report.evidenceIntelligence?.independentClusterCount, 1);
  assert.ok((out.report.evidenceIntelligence?.totalEvidenceCount ?? 0) >= 1);
  assert.equal(out.report.evidenceIntelligence?.verificationStatus, 'Insufficient Evidence');
});

test('4. Gemini outage / timeout falls back cleanly to deterministic Evidence Intelligence without leaking secrets', async () => {
  const syntheticApiKey = ['AIza', 'SyPhase4LeakTestKey9876543210'].join('');
  const failingEntailment: EntailmentProviderAdapter = {
    id: 'mock_failing_nli',
    isAvailable: () => true,
    inferBatch: async () => {
      throw new Error(`503 UNAVAILABLE GEMINI_API_KEY=${syntheticApiKey}`);
    },
  };

  const engine = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters(),
    entailmentAdapter: failingEntailment,
  });

  const workflow = createUnifiedVerificationWorkflow({
    evidenceEngine: engine,
    runSearchBundle: async () => makeBundle([makeSource('fb-1'), makeSource('fb-2')]),
    runInvestigate: async () => {
      throw new Error(`429 RESOURCE_EXHAUSTED key=${syntheticApiKey}`);
    },
  });

  const out = await workflow.runUnifiedInvestigation({
    query: 'Solar electricity capacity increased by 25% in Bangladesh in 2024',
    uiLanguage: 'en',
    mode: 'gemini_preferred',
    persistHistory: false,
  });

  assert.equal(out.pipelineMode, 'deterministic_fallback');
  assert.equal(out.usedFallback, true);
  assert.equal(out.modelUsed, 'evidence_intelligence_fallback');
  assert.ok(out.fallbackReason);
  assert.ok(!out.fallbackReason.includes(syntheticApiKey));
  assert.ok(!JSON.stringify(out.report).includes(syntheticApiKey));
  assert.equal(out.report.evidenceIntelligence?.fallbackUsed, true);
  assert.equal(out.report.evidenceIntelligence?.verificationStatus, 'Supported');
});

test('5. HTTP E2E: /api/v1/workflow/investigate persists to existing history, enforces session isolation on GET /api/v1/investigations/:id, and preserves legacy APIs', async () => {
  const s1 = makeSource('http-1', {
    originalTitle: 'Peer-reviewed solar analysis for Bangladesh 2024',
  });
  const s2 = makeSource('http-2', {
    channel: 'World Bank',
    domain: 'data.worldbank.org',
    url: 'https://data.worldbank.org/indicator/http-2',
    doi: null,
    evidenceNature: 'official_dataset',
    contentAccessLevel: 'Full Text Reviewed',
    originalTitle: 'World Bank Bangladesh Energy Dataset 2024',
    extractedText:
      'Official World Bank dataset confirms solar electricity capacity increased by 25% in Bangladesh during 2024.',
  });

  const evidenceEngine = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters(),
  });

  const srv = await startTestServer({
    evidenceEngine,
    runSearch: async (query, lang): Promise<{
      data: WebSearchResponse;
      cacheHit: boolean;
      ageSeconds: number;
      ttlRemainingSeconds: number;
      modelUsed: string;
      usedFallback: boolean;
    }> => ({
      data: {
        id: '018f3a5b-9d4e-7a01-8b2c-3d4e5f6a7b8c',
        query,
        detectedLanguage: lang ?? 'en',
        responseLanguage: lang ?? 'en',
        createdAt: new Date().toISOString(),
        searchQueriesExecuted: [query],
        overview: 'Mock search overview.',
        keyTakeaways: ['Solar grew in 2024.'],
        sources: [
          {
            id: 'S1',
            originalTitle: s1.originalTitle,
            url: s1.url,
            domain: s1.domain,
            category: 'Academic & Scientific',
            publicationDate: s1.publicationDate,
            snippet: s1.extractedText,
            relevanceNote: 'Direct',
          },
        ],
      },
      cacheHit: false,
      ageSeconds: 0,
      ttlRemainingSeconds: 1200,
      modelUsed: 'mock-search',
      usedFallback: false,
    }),
    runInvestigate: async () => {
      throw new Error('503 UNAVAILABLE upstream outage');
    },
  });

  // Override workflow search bundle with offline deterministic fixture
  const customWorkflow = createUnifiedVerificationWorkflow({
    evidenceEngine,
    historyService: srv.veriq.historyService,
    eventService: srv.veriq.eventService,
    runSearchBundle: async () => makeBundle([s1, s2]),
    runInvestigate: async () => {
      throw new Error('503 UNAVAILABLE upstream outage');
    },
  });
  Object.assign(srv.veriq.apiOrchestrator, { unifiedWorkflow: customWorkflow });

  try {
    // 5a. Run unified workflow (gemini_preferred -> falls back cleanly on 503)
    const wfRes = await fetch(`${srv.baseUrl}/api/v1/workflow/investigate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'VERIQ-Client',
      },
      body: JSON.stringify({
        query: 'Solar electricity capacity increased by 25% in Bangladesh in 2024',
        uiLanguage: 'en',
        mode: 'gemini_preferred',
      }),
    });

    assert.equal(wfRes.status, 200);
    assert.equal(wfRes.headers.get('x-veriq-pipeline-mode'), 'deterministic_fallback');
    assert.equal(wfRes.headers.get('x-veriq-fallback-used'), 'true');
    assert.equal(wfRes.headers.get('x-veriq-evidence-status'), 'Supported');
    assert.equal(wfRes.headers.get('x-veriq-independent-clusters'), '2');
    assert.equal(wfRes.headers.get('x-veriq-history-persisted'), 'true');
    assert.ok(isUuidV7(wfRes.headers.get('x-veriq-correlation-id') ?? ''));

    const cookieA = extractSessionCookie(wfRes.headers);
    assert.ok(cookieA.length > 0);

    const wfJson = (await wfRes.json()) as { ok: true; data: InvestigationReport };
    assert.equal(wfJson.ok, true);
    const report = wfJson.data;
    assert.equal(report.assessment, 'Strongly Supported');
    assert.equal(report.evidenceIntelligence?.verificationStatus, 'Supported');
    assert.equal(report.evidenceIntelligence?.isStatisticallyCalibratedProbability, false);

    // 5b. Validate frontend history entry builder & 250 KB storage schema compatibility
    const entry = buildInvestigationHistoryEntry(report);
    const normalized = validateAndNormalizeHistoryEntry(entry);
    assert.equal(normalized.entry.id, report.id);
    assert.equal(
      normalized.entry.report?.evidenceIntelligence?.verificationStatus,
      'Supported'
    );

    // 5c. Retrieve saved investigation via caller session A
    const getResA = await fetch(
      `${srv.baseUrl}/api/v1/investigations/${encodeURIComponent(report.id)}`,
      { headers: { Cookie: cookieA } }
    );
    assert.equal(getResA.status, 200);
    const getJsonA = (await getResA.json()) as { ok: true; data: { id: string; report: InvestigationReport } };
    assert.equal(getJsonA.data.id, report.id);
    assert.equal(getJsonA.data.report.evidenceIntelligence?.independentClusterCount, 2);

    // 5d. Different caller (no cookie / different session) must NOT access session A's investigation
    const getResB = await fetch(
      `${srv.baseUrl}/api/v1/investigations/${encodeURIComponent(report.id)}`
    );
    assert.equal(getResB.status, 404);

    // 5e. Existing /api/history returns the same investigation without duplicate store
    const histRes = await fetch(`${srv.baseUrl}/api/history`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(histRes.status, 200);
    const histJson = (await histRes.json()) as { entries: Array<{ id: string }> };
    assert.ok(histJson.entries.some((e) => e.id === report.id));

    // 5f. Legacy /api/search contract remains unwrapped and preserved
    const legacySearch = await fetch(`${srv.baseUrl}/api/search`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'Solar electricity Bangladesh' }),
    });
    assert.equal(legacySearch.status, 200);
    const legacyJson = (await legacySearch.json()) as WebSearchResponse & { ok?: boolean };
    assert.equal(legacyJson.ok, undefined);
    assert.equal(legacyJson.query, 'Solar electricity Bangladesh');
  } finally {
    await srv.close();
  }
});

test('6. Missing evidence & step timeout degrade safely without hanging timers', async () => {
  const engine = createEvidenceIntelligenceService({ providerAdapters: makeEmptyAdapters() });
  const workflow = createUnifiedVerificationWorkflow({
    evidenceEngine: engine,
    runSearchBundle: async () =>
      new Promise<GroundedSearchBundle>(() => {
        // Intentionally never resolves to verify timeout guard
      }),
  });

  const out = await workflow.runUnifiedInvestigation({
    query: 'Claim triggering search timeout fallback',
    uiLanguage: 'en',
    timeoutMs: 120,
    persistHistory: false,
  });

  assert.equal(out.report.evidenceIntelligence?.verificationStatus, 'Unverifiable');
  assert.equal(out.report.evidenceIntelligence?.fallbackUsed, true);
  assert.match(out.report.evidenceIntelligence?.fallbackReason ?? '', /WORKFLOW_TIMEOUT/);
});
