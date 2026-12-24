import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { createVeriqApp } from '../server.js';
import type { RawRetrievedCandidate } from '../server/searchQuality.js';
import {
  assessSourceCredibility,
  buildIndependenceClusters,
  createEvidenceCollectorService,
  createEvidenceIntelligenceService,
  detectContradictions,
  extractStructuredClaim,
  matchEvidenceToClaim,
  normalizeEvidenceBatch,
  normalizeEvidenceCandidate,
  type EvidenceProviderAdapters,
} from '../server/services/evidence/index.js';
import { isUuidV7 } from '../server/services/idGenerator.js';

function makeCandidate(overrides: Partial<RawRetrievedCandidate> = {}): RawRetrievedCandidate {
  return {
    id: overrides.id ?? 'cand-default',
    channel: 'OpenAlex',
    categoryHint: 'Academic & Scientific',
    originalTitle: 'Renewable solar capacity growth in Bangladesh 2024',
    url: 'https://example-journal.org/articles/solar-2024',
    domain: 'example-journal.org',
    publicationDate: '2024-05-10',
    extractedText:
      'Peer-reviewed analysis confirms that solar electricity capacity increased by 25% in Bangladesh during 2024.',
    publisher: 'Journal of Energy Policy',
    authors: ['Dr. A. Rahman', 'Dr. S. Karim'],
    doi: '10.1000/solar-bd-2024',
    hasAbstract: true,
    verificationStatus: 'verified_metadata',
    contentAccessLevel: 'Abstract Reviewed',
    evidenceNature: 'primary_evidence',
    studyType: 'observational_study',
    ...overrides,
  };
}

function makeEmptyAdapters(overrides?: Partial<EvidenceProviderAdapters>): EvidenceProviderAdapters {
  const emptyInst = {
    candidates: [],
    status: {
      channel: 'World Bank' as const,
      status: 'empty' as const,
      retrievedCount: 0,
      keptCount: 0,
    },
  };
  return {
    openalex: async () => [],
    crossref: async () => [],
    worldBankDocuments: async () => ({
      ...emptyInst,
      status: { ...emptyInst.status, channel: 'World Bank' },
    }),
    worldBankIndicator: async () => ({
      ...emptyInst,
      status: { ...emptyInst.status, channel: 'World Bank' },
    }),
    pubmed: async () => ({
      ...emptyInst,
      status: { ...emptyInst.status, channel: 'PubMed' },
    }),
    doaj: async () => ({
      ...emptyInst,
      status: { ...emptyInst.status, channel: 'DOAJ' },
    }),
    governmentRss: async (_q, channel) => ({
      ...emptyInst,
      status: { ...emptyInst.status, channel },
    }),
    googleNews: async () => [],
    wikipedia: async () => [],
    corpus: async () => ({ candidates: [] }),
    verifyDoiBatch: async (cands) => cands,
    ...overrides,
  };
}

test('1. Claim extraction & normalization preserves verbatim text, normalizes Bangla digits/punctuation, and uses UUIDv7', () => {
  const rawBn = 'বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ উৎপাদন ২৫% বৃদ্ধি পেয়েছে।\u200B';
  const claimBn = extractStructuredClaim(rawBn);

  assert.equal(isUuidV7(claimBn.id), true);
  assert.equal(claimBn.originalText, rawBn);
  assert.equal(claimBn.language, 'bn');
  assert.ok(claimBn.normalizedText.includes('2024'));
  assert.ok(claimBn.normalizedText.includes('25%'));
  assert.ok(!claimBn.normalizedText.includes('\u200B'));
  assert.ok(!claimBn.normalizedText.includes('।'));
  assert.equal(claimBn.provenance.preservedVerbatim, true);
  assert.match(claimBn.provenance.sourceInputHashSha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(claimBn.temporalContext.years, [2024]);
  assert.ok(claimBn.geographicContext.countries.includes('bangladesh'));
  assert.ok(claimBn.numericMentions.some((n) => n.includes('25%')));
  assert.equal(claimBn.category, 'environmental_energy');
  assert.ok(claimBn.predicate);

  const rawEn = '  Solar electricity increased by 25% in Bangladesh in 2024.  ';
  const claimEn = extractStructuredClaim(rawEn);
  assert.equal(isUuidV7(claimEn.id), true);
  assert.equal(claimEn.originalText, rawEn);
  assert.equal(claimEn.language, 'en');
  assert.ok(claimEn.subject?.toLowerCase().includes('solar'));
  assert.equal(claimEn.predicate?.toLowerCase(), 'increased');
  assert.ok(claimEn.object?.includes('25%'));
});

test('2. Evidence normalization rejects invalid URLs and never fabricates missing dates, DOIs, or authors', () => {
  const invalidLocal = normalizeEvidenceCandidate(
    makeCandidate({ url: 'http://127.0.0.1/secret' }),
    0
  );
  assert.equal(invalidLocal, null);

  const invalidProto = normalizeEvidenceCandidate(
    makeCandidate({ url: 'javascript:alert(1)' }),
    0
  );
  assert.equal(invalidProto, null);

  const crawlerItem = normalizeEvidenceCandidate(
    makeCandidate({
      channel: 'Crawler Corpus',
      url: 'https://bbs.gov.bd/site/page/report',
      domain: 'bbs.gov.bd',
      publicationDate: null,
      doi: null,
      authors: [],
      publisher: undefined,
      corpusMetadata: {
        isInternalCorpus: true,
        documentId: 'doc-123',
        fetchedAt: '2026-01-15T00:00:00Z',
        contentDepth: 'snippet',
        contentFormat: 'html_article',
        publicationDateSource: 'none',
        retrievalScore: 0.8,
      },
    }),
    0
  );
  assert.ok(crawlerItem);
  assert.equal(isUuidV7(crawlerItem.id), true);
  assert.equal(crawlerItem.publicationDate, null, 'crawler fetchedAt must never become publicationDate');
  assert.equal(crawlerItem.doi, null);
  assert.deepEqual(crawlerItem.authors, []);
  assert.equal(crawlerItem.publisher, null);
  assert.equal(crawlerItem.provenance.isInternalCorpus, true);
  assert.equal(crawlerItem.provenance.corpusFetchedAt, '2026-01-15T00:00:00Z');
});

test('3. Credibility assessment evaluates 7 dimensions, ignores popularity, does not auto-trust academic/gov, and caps retracted/failed', () => {
  const claim = extractStructuredClaim('Solar capacity rose in Bangladesh in 2024');

  const highCitationUnverifiedAcad = normalizeEvidenceCandidate(
    makeCandidate({
      verificationStatus: 'unverified',
      doi: null,
      citationCount: 999999, // Must NOT guarantee high credibility
      contentAccessLevel: 'Snippet Only',
    }),
    0
  )!;
  const unverifiedAssess = assessSourceCredibility(highCitationUnverifiedAcad, claim, 2025);
  assert.ok(unverifiedAssess.structuralIndicator <= 74);
  assert.equal(unverifiedAssess.doesNotRelyOnPopularityOrRank, true);
  assert.equal(unverifiedAssess.doesNotAutoTrustInstitutionalLabel, true);
  assert.equal(Object.keys(unverifiedAssess.dimensions).length, 7);

  const lowCitationUnverified = normalizeEvidenceCandidate(
    makeCandidate({
      verificationStatus: 'unverified',
      doi: null,
      citationCount: 0,
      contentAccessLevel: 'Snippet Only',
    }),
    1
  )!;
  const lowCiteAssess = assessSourceCredibility(lowCitationUnverified, claim, 2025);
  assert.equal(unverifiedAssess.structuralIndicator, lowCiteAssess.structuralIndicator);

  const retracted = normalizeEvidenceCandidate(
    makeCandidate({ isRetracted: true, verificationNote: 'Retracted by publisher' }),
    2
  )!;
  const retractedAssess = assessSourceCredibility(retracted, claim, 2025);
  assert.ok(retractedAssess.structuralIndicator <= 10);
  assert.equal(retractedAssess.dimensions.correctionsAndRetractions.rating, 'retracted');

  const failed = normalizeEvidenceCandidate(
    makeCandidate({ verificationStatus: 'verification_failed' }),
    3
  )!;
  const failedAssess = assessSourceCredibility(failed, claim, 2025);
  assert.ok(failedAssess.structuralIndicator <= 28);

  const blog = normalizeEvidenceCandidate(
    makeCandidate({
      url: 'https://random-author.blogspot.com/2024/post',
      domain: 'random-author.blogspot.com',
      categoryHint: 'Other Web Source',
      channel: 'Google News RSS',
      verificationStatus: 'unverified',
    }),
    4
  )!;
  const blogAssess = assessSourceCredibility(blog, claim, 2025);
  assert.ok(blogAssess.structuralIndicator <= 24);
});

test('4. Cross-source analyzer detects duplicate/syndicated wire copies and supports bilingual BN-EN matching', () => {
  const claimBn = extractStructuredClaim('বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ উৎপাদন বৃদ্ধি পেয়েছে');
  const evidence = normalizeEvidenceBatch([
    makeCandidate({
      channel: 'Google News RSS',
      categoryHint: 'Reputable Journalism',
      originalTitle: 'Bangladesh solar electricity generation increased in 2024',
      url: 'https://news-one.example.com/solar-bd-1',
      domain: 'news-one.example.com',
      doi: null,
      verificationStatus: 'unverified',
      extractedText:
        'Reuters - Solar electricity generation in Bangladesh increased sharply during 2024 according to grid statistics and power officials.',
    }),
    makeCandidate({
      channel: 'Google News RSS',
      categoryHint: 'Reputable Journalism',
      originalTitle: 'Solar power rises across Bangladesh in 2024 report',
      url: 'https://news-two.example.com/solar-bd-2',
      domain: 'news-two.example.com',
      doi: null,
      verificationStatus: 'unverified',
      extractedText:
        'Reuters - Solar electricity generation in Bangladesh increased sharply during 2024 according to grid statistics and power officials.',
    }),
    makeCandidate({
      channel: 'OpenAlex',
      categoryHint: 'Academic & Scientific',
      originalTitle: 'Independent study of solar growth in Bangladesh 2024',
      url: 'https://journal-alpha.org/bd-solar-2024',
      domain: 'journal-alpha.org',
      doi: '10.1000/alpha-2024',
      extractedText:
        'Our independent empirical study demonstrates that Bangladesh renewable solar electricity capacity increased significantly in 2024.',
    }),
    makeCandidate({
      channel: 'CrossRef',
      categoryHint: 'Academic & Scientific',
      originalTitle: 'Mirror record of independent study of solar growth',
      url: 'https://mirror-db.org/record/alpha',
      domain: 'mirror-db.org',
      doi: '10.1000/alpha-2024',
      extractedText: 'Same study mirrored with identical DOI.',
    }),
  ]);

  const clusters = buildIndependenceClusters(evidence);
  assert.equal(clusters.length, 2, 'Should collapse Reuters syndicated copy and identical DOI mirror');

  const { matches } = matchEvidenceToClaim(claimBn, evidence);
  assert.ok(matches.some((m) => m.claimAlignment === 'supports' || m.claimAlignment === 'partial_support'));
  assert.equal(matches.filter((m) => m.isIndependentLead).length, 2);
});

test('5. Contradiction detector distinguishes direct conflicts from temporal and geographic scope differences', () => {
  const claim = extractStructuredClaim('Solar electricity increased in Bangladesh in 2024');
  const evidence = normalizeEvidenceBatch([
    makeCandidate({
      originalTitle: 'Bangladesh solar electricity increased in 2024',
      url: 'https://pub-a.org/solar-2024',
      domain: 'pub-a.org',
      doi: '10.1000/a',
      extractedText: 'Study confirms solar electricity generation increased in Bangladesh in 2024.',
    }),
    makeCandidate({
      originalTitle: 'Bangladesh solar electricity declined in 2024',
      url: 'https://pub-b.org/solar-2024',
      domain: 'pub-b.org',
      doi: '10.1000/b',
      extractedText: 'Report finds solar electricity generation declined and decreased in Bangladesh in 2024.',
    }),
    makeCandidate({
      originalTitle: 'Solar electricity trends in India 2024',
      url: 'https://pub-c.org/india-solar-2024',
      domain: 'pub-c.org',
      doi: '10.1000/c',
      publicationDate: '2024-03-01',
      extractedText: 'In India, solar electricity fell during early 2024 due to regional monsoon variations.',
    }),
    makeCandidate({
      originalTitle: 'Bangladesh solar electricity overview 2018',
      url: 'https://pub-d.org/bd-solar-2018',
      domain: 'pub-d.org',
      doi: '10.1000/d',
      publicationDate: '2018-06-01',
      extractedText: 'In 2018, solar electricity growth slowed down in Bangladesh.',
    }),
  ]);

  const { matches } = matchEvidenceToClaim(claim, evidence);
  const contradictions = detectContradictions(claim, evidence, matches);

  assert.ok(contradictions.some((c) => c.kind === 'direct_contradiction' && !c.isScopeDifference));
  assert.ok(contradictions.some((c) => c.kind === 'geographic_disagreement' && c.isScopeDifference));
  assert.ok(contradictions.some((c) => c.kind === 'temporal_disagreement' && c.isScopeDifference));
});

test('6. Verification engine produces all 5 outcomes with separated confidence/uncertainty and intact provenance', () => {
  const service = createEvidenceIntelligenceService({ providerAdapters: makeEmptyAdapters() });

  // A. Supported (2 independent verified sources)
  const supported = service.verifyFromCandidates(
    'Solar electricity capacity increased by 25% in Bangladesh in 2024',
    [
      makeCandidate({
        url: 'https://journal-1.org/a',
        domain: 'journal-1.org',
        doi: '10.1000/sup-1',
        originalTitle: 'Solar electricity capacity rose 25% in Bangladesh 2024',
        extractedText: 'Study confirms solar electricity capacity increased by 25% in Bangladesh in 2024.',
      }),
      makeCandidate({
        channel: 'World Bank',
        categoryHint: 'International Organization',
        evidenceNature: 'official_dataset',
        url: 'https://data.worldbank.org/indicator/solar-bgd',
        domain: 'data.worldbank.org',
        publisher: 'World Bank',
        doi: null,
        originalTitle: 'World Bank Bangladesh Energy Dataset 2024',
        extractedText: 'Official dataset confirms solar electricity capacity increased by 25% in Bangladesh in 2024.',
        verificationStatus: 'verified_metadata',
        contentAccessLevel: 'Full Text Reviewed',
      }),
    ],
    { uiLanguage: 'en', referenceYear: 2025 }
  );
  assert.equal(supported.verificationStatus, 'Supported');
  assert.equal(supported.confidence.isStatisticallyCalibratedProbability, false);
  assert.equal(supported.confidence.claimSupport.supportingIndependentCount, 2);
  assert.equal(supported.provenance.originalClaim, supported.claim.originalText);
  assert.equal(supported.provenance.finalOutcome, 'Supported');
  assert.equal(supported.legacyReport.assessment, 'Strongly Supported');

  // B. Refuted (2 independent verified refuting sources)
  const refuted = service.verifyFromCandidates(
    'Solar electricity capacity increased in Bangladesh in 2024',
    [
      makeCandidate({
        url: 'https://journal-r1.org/a',
        domain: 'journal-r1.org',
        doi: '10.1000/ref-1',
        originalTitle: 'Bangladesh solar capacity declined in 2024',
        extractedText: 'Audit found no evidence of growth; solar electricity capacity declined and decreased in Bangladesh in 2024.',
      }),
      makeCandidate({
        url: 'https://journal-r2.org/b',
        domain: 'journal-r2.org',
        doi: '10.1000/ref-2',
        originalTitle: 'Independent energy review shows solar drop in Bangladesh 2024',
        extractedText: 'Evidence contradicts growth claims: solar electricity capacity dropped and fell in Bangladesh in 2024.',
      }),
    ],
    { uiLanguage: 'en', referenceYear: 2025 }
  );
  assert.equal(refuted.verificationStatus, 'Refuted');
  assert.equal(refuted.legacyReport.assessment, 'Contradicted by Available Evidence');

  // C. Mixed Evidence
  const mixed = service.verifyFromCandidates(
    'Solar electricity capacity increased in Bangladesh in 2024',
    [
      makeCandidate({
        url: 'https://journal-m1.org/a',
        domain: 'journal-m1.org',
        doi: '10.1000/mix-1',
        originalTitle: 'Study confirms solar increase in Bangladesh 2024',
        extractedText: 'Study confirms solar electricity capacity increased in Bangladesh in 2024.',
      }),
      makeCandidate({
        url: 'https://journal-m2.org/b',
        domain: 'journal-m2.org',
        doi: '10.1000/mix-2',
        originalTitle: 'Alternative review finds solar decreased in Bangladesh 2024',
        extractedText: 'Findings show solar electricity capacity decreased and declined in Bangladesh in 2024.',
      }),
    ],
    { uiLanguage: 'bn', referenceYear: 2025 }
  );
  assert.equal(mixed.verificationStatus, 'Mixed Evidence');
  assert.equal(mixed.reportLanguage, 'bn');
  assert.match(mixed.verificationRationale, /স্বাধীন/);
  assert.match(mixed.methodology, /VERIQ/);

  // D. Insufficient Evidence (internal corpus only must NOT yield Supported)
  const corpusOnly = service.verifyFromCandidates(
    'Solar electricity capacity increased in Bangladesh in 2024',
    [
      makeCandidate({
        channel: 'Crawler Corpus',
        url: 'https://archive.example.org/solar-2024',
        domain: 'archive.example.org',
        doi: null,
        verificationStatus: 'unverified',
        corpusMetadata: {
          isInternalCorpus: true,
          documentId: 'c-1',
          fetchedAt: '2025-01-01T00:00:00Z',
          contentDepth: 'snippet',
          contentFormat: 'html_article',
          publicationDateSource: 'none',
          retrievalScore: 0.75,
        },
        extractedText: 'Solar electricity capacity increased in Bangladesh in 2024.',
      }),
    ],
    { uiLanguage: 'en', referenceYear: 2025 }
  );
  assert.equal(corpusOnly.verificationStatus, 'Insufficient Evidence');

  // E. Unverifiable (no evidence OR all retracted)
  const emptyUnverifiable = service.verifyFromCandidates(
    'Unknown claim with zero evidence sources available',
    [],
    { uiLanguage: 'en' }
  );
  assert.equal(emptyUnverifiable.verificationStatus, 'Unverifiable');
  assert.equal(emptyUnverifiable.confidence.overallUncertainty.level, 'very_high');

  const allRetracted = service.verifyFromCandidates(
    'Solar electricity capacity increased in Bangladesh in 2024',
    [makeCandidate({ isRetracted: true, verificationNote: 'Retracted' })],
    { uiLanguage: 'en' }
  );
  assert.equal(allRetracted.verificationStatus, 'Unverifiable');
});

test('7. EvidenceCollectorService isolates provider failures and aggregates across configured providers', async () => {
  const collector = createEvidenceCollectorService(
    makeEmptyAdapters({
      openalex: async () => {
        throw new Error('OpenAlex HTTP 503 outage');
      },
      pubmed: async () => ({
        candidates: [
          makeCandidate({
            channel: 'PubMed',
            url: 'https://pubmed.ncbi.nlm.nih.gov/12345678/',
            domain: 'pubmed.ncbi.nlm.nih.gov',
            doi: '10.1000/pm-1',
            originalTitle: 'Public health impact of clean solar energy 2024',
          }),
        ],
        status: {
          channel: 'PubMed',
          status: 'ok',
          retrievedCount: 1,
          keptCount: 1,
        },
      }),
      wikipedia: async () => [
        makeCandidate({
          channel: 'Wikipedia',
          categoryHint: 'Other Web Source',
          evidenceNature: 'encyclopedic_reference',
          url: 'https://en.wikipedia.org/wiki/Solar_power_in_Bangladesh',
          domain: 'en.wikipedia.org',
          doi: null,
          verificationStatus: 'unverified',
          originalTitle: 'Solar power in Bangladesh',
        }),
      ],
    })
  );

  const claim = extractStructuredClaim('Clean solar energy in Bangladesh 2024');
  const res = await collector.collect(claim, { verifyDois: false });

  const oaStatus = res.providerStatuses.find((s) => s.provider === 'openalex');
  const pmStatus = res.providerStatuses.find((s) => s.provider === 'pubmed');
  const wikiStatus = res.providerStatuses.find((s) => s.provider === 'wikipedia');

  assert.equal(oaStatus?.status, 'error');
  assert.equal(pmStatus?.status, 'ok');
  assert.equal(wikiStatus?.status, 'ok');
  assert.equal(res.candidates.length, 2);
});

test('8. Additive /api/v1/evidence endpoints work end-to-end with mocked EvidenceIntelligenceService', async () => {
  const mockEngine = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters({
      openalex: async () => [
        makeCandidate({
          url: 'https://journal-api-1.org/solar',
          domain: 'journal-api-1.org',
          doi: '10.1000/api-1',
        }),
      ],
      worldBankDocuments: async () => ({
        candidates: [
          makeCandidate({
            id: 'cand-wb-api',
            channel: 'World Bank',
            categoryHint: 'International Organization',
            evidenceNature: 'official_dataset',
            originalTitle: 'World Bank Bangladesh Energy Indicator Dataset 2024',
            url: 'https://data.worldbank.org/indicator/solar-api',
            domain: 'data.worldbank.org',
            publisher: 'World Bank',
            doi: null,
            contentAccessLevel: 'Full Text Reviewed',
            extractedText: 'Official dataset confirms solar electricity capacity increased by 25% in Bangladesh in 2024.',
          }),
        ],
        status: {
          channel: 'World Bank',
          status: 'ok',
          retrievedCount: 1,
          keptCount: 1,
        },
      }),
    }),
  });

  const { app } = await createVeriqApp({
    skipFrontendMiddleware: true,
    evidenceEngine: mockEngine,
    sqlitePath: ':memory:',
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Extract claim endpoint
    const extractRes = await fetch(`${baseUrl}/api/v1/evidence/claims/extract`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        claim: 'বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ ২৫% বেড়েছে।',
      }),
    });
    assert.equal(extractRes.status, 200);
    const extractBody = (await extractRes.json()) as { ok: boolean; data: { id: string; language: string } };
    assert.equal(extractBody.ok, true);
    assert.equal(isUuidV7(extractBody.data.id), true);
    assert.equal(extractBody.data.language, 'bn');

    // 2. Verify claim endpoint
    const verifyRes = await fetch(`${baseUrl}/api/v1/evidence/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        claim: 'Solar electricity capacity increased by 25% in Bangladesh in 2024',
        uiLanguage: 'en',
        verifyDois: false,
        persistHistory: false,
      }),
    });
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.headers.get('x-veriq-evidence-status'), 'Supported');
    const verifyBody = (await verifyRes.json()) as {
      ok: boolean;
      data: {
        verificationStatus: string;
        citations: Array<{ url: string; doi: string | null }>;
        confidence: { isStatisticallyCalibratedProbability: boolean };
      };
    };
    assert.equal(verifyBody.ok, true);
    assert.equal(verifyBody.data.verificationStatus, 'Supported');
    assert.equal(verifyBody.data.citations.length, 2);
    assert.equal(verifyBody.data.confidence.isStatisticallyCalibratedProbability, false);

    // 3. Validation error check (empty claim rejected)
    const badRes = await fetch(`${baseUrl}/api/v1/evidence/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ claim: '   ' }),
    });
    assert.equal(badRes.status, 400);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
