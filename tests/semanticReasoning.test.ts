import assert from 'node:assert/strict';
import test from 'node:test';
import type { RawRetrievedCandidate } from '../server/searchQuality.js';
import {
  analyzeClaimEvidenceContext,
  analyzeSemanticMatch,
  createEntailmentEngine,
  createEvidenceIntelligenceService,
  createReasoningOrchestrator,
  extractStructuredClaim,
  matchEvidenceToClaim,
  normalizeEvidenceBatch,
  type EntailmentProviderAdapter,
  type EvidenceProviderAdapters,
} from '../server/services/evidence/index.js';

function makeCandidate(overrides: Partial<RawRetrievedCandidate> = {}): RawRetrievedCandidate {
  return {
    id: overrides.id ?? 'cand-sem',
    channel: 'OpenAlex',
    categoryHint: 'Academic & Scientific',
    originalTitle: 'Renewable solar capacity growth in Bangladesh 2024',
    url: 'https://example-journal.org/solar-2024',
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

function makeMockAdapter(
  fn: EntailmentProviderAdapter['inferBatch'],
  available = true
): EntailmentProviderAdapter {
  return {
    id: 'mock_nli',
    isAvailable: () => available,
    inferBatch: fn,
  };
}

test('1. Semantic analyzer distinguishes direct support, partial support, direct contradiction, neutral topical-only, and irrelevant', () => {
  const claim = extractStructuredClaim('Solar electricity capacity increased by 25% in Bangladesh in 2024');
  const evidence = normalizeEvidenceBatch([
    makeCandidate({
      id: 'c1',
      url: 'https://pub-1.org/direct-support',
      domain: 'pub-1.org',
      doi: '10.1000/s1',
      originalTitle: 'Solar electricity capacity rose 25% in Bangladesh 2024',
      extractedText: 'Official study confirms solar electricity capacity increased by 25% in Bangladesh in 2024.',
    }),
    makeCandidate({
      id: 'c2',
      url: 'https://pub-2.org/partial-support',
      domain: 'pub-2.org',
      doi: '10.1000/s2',
      originalTitle: 'Bangladesh solar electricity expansion 2024',
      extractedText: 'Preliminary review suggests solar electricity capacity increased in Bangladesh in 2024.',
    }),
    makeCandidate({
      id: 'c3',
      url: 'https://pub-3.org/direct-contradiction',
      domain: 'pub-3.org',
      doi: '10.1000/s3',
      originalTitle: 'Solar electricity capacity declined in Bangladesh 2024',
      extractedText: 'Grid audit contradicts growth claims; solar electricity capacity declined sharply in Bangladesh in 2024.',
    }),
    makeCandidate({
      id: 'c4',
      url: 'https://pub-4.org/topical-neutral',
      domain: 'pub-4.org',
      doi: '10.1000/s4',
      originalTitle: 'History of solar electricity workshops in Bangladesh 2024',
      extractedText: 'Engineers met in Dhaka in 2024 to discuss solar electricity capacity training programs and policy seminars.',
    }),
    makeCandidate({
      id: 'c5',
      url: 'https://pub-5.org/irrelevant',
      domain: 'pub-5.org',
      doi: '10.1000/s5',
      originalTitle: 'Deep sea coral reef migration patterns',
      extractedText: 'Oceanic currents altered plankton distribution across the South Pacific.',
    }),
  ]);

  const { matches } = matchEvidenceToClaim(claim, evidence);
  const byUrl = (frag: string) => {
    const ev = evidence.find((e) => e.url.includes(frag))!;
    const m = matches.find((x) => x.evidenceId === ev.id)!;
    return analyzeSemanticMatch(claim, ev, m);
  };

  assert.equal(byUrl('direct-support').semanticRelationship, 'direct_support');
  assert.equal(byUrl('partial-support').semanticRelationship, 'partial_support');
  assert.equal(byUrl('direct-contradiction').semanticRelationship, 'direct_contradiction');

  const neutral = byUrl('topical-neutral');
  assert.equal(neutral.semanticRelationship, 'contextual_relevance');
  assert.equal(neutral.isTopicalOnlyWithoutSupport, true, 'Topical similarity must NOT count as factual support');

  assert.equal(byUrl('irrelevant').semanticRelationship, 'irrelevant');
});

test('2. Cross-lingual Bengali and English matching covers all 4 pairs and preserves original excerpts verbatim', () => {
  const claimBn = extractStructuredClaim('বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ উৎপাদন বৃদ্ধি পেয়েছে');
  const claimEn = extractStructuredClaim('Solar electricity generation increased in Bangladesh in 2024');

  const bnExcerpt = '২০২৪ সালে বাংলাদেশে সৌর বিদ্যুৎ উৎপাদন উল্লেখযোগ্যভাবে বৃদ্ধি পেয়েছে বলে নিশ্চিত করা হয়েছে।';
  const enExcerpt = 'Official grid data confirms solar electricity generation increased sharply in Bangladesh in 2024.';

  const evBn = normalizeEvidenceBatch([
    makeCandidate({
      url: 'https://bn.example.org/solar',
      domain: 'bn.example.org',
      originalTitle: 'বাংলাদেশে সৌর বিদ্যুৎ উৎপাদন ২০২৪',
      extractedText: bnExcerpt,
    }),
  ])[0];
  const evEn = normalizeEvidenceBatch([
    makeCandidate({
      url: 'https://en.example.org/solar',
      domain: 'en.example.org',
      originalTitle: 'Bangladesh solar electricity 2024',
      extractedText: enExcerpt,
    }),
  ])[0];

  const bnBn = analyzeSemanticMatch(claimBn, evBn, { clusterId: 'c1', isIndependentLead: true });
  const bnEn = analyzeSemanticMatch(claimBn, evEn, { clusterId: 'c2', isIndependentLead: true });
  const enBn = analyzeSemanticMatch(claimEn, evBn, { clusterId: 'c3', isIndependentLead: true });
  const enEn = analyzeSemanticMatch(claimEn, evEn, { clusterId: 'c4', isIndependentLead: true });

  assert.equal(bnBn.languagePair, 'bn-bn');
  assert.equal(bnEn.languagePair, 'bn-en');
  assert.equal(enBn.languagePair, 'en-bn');
  assert.equal(enEn.languagePair, 'en-en');

  assert.equal(bnBn.originalEvidenceExcerpt, bnExcerpt);
  assert.equal(bnEn.originalEvidenceExcerpt, enExcerpt);
  assert.equal(enBn.originalEvidenceExcerpt, bnExcerpt);
  assert.ok(['direct_support', 'partial_support'].includes(bnEn.semanticRelationship));
  assert.ok(['direct_support', 'partial_support'].includes(enBn.semanticRelationship));
});

test('3. Context analyzer detects negation, temporal differences, geographic differences, numeric discrepancies, and unit mismatches', () => {
  const claim = extractStructuredClaim('Solar electricity increased by 25% in Bangladesh in 2024');

  const negEv = normalizeEvidenceBatch([
    makeCandidate({
      url: 'https://ctx.org/neg',
      domain: 'ctx.org',
      extractedText: 'Researchers found no evidence that solar electricity increased in Bangladesh in 2024.',
    }),
  ])[0];
  const negCtx = analyzeClaimEvidenceContext(claim, negEv);
  assert.equal(negCtx.negation.hasPolarityInversion, true);

  const tempEv = normalizeEvidenceBatch([
    makeCandidate({
      originalTitle: 'Bangladesh solar electricity overview 2018',
      url: 'https://ctx.org/temp',
      domain: 'ctx.org',
      publicationDate: '2018-01-01',
      extractedText: 'In 2018, solar electricity decreased in Bangladesh.',
    }),
  ])[0];
  const tempCtx = analyzeClaimEvidenceContext(claim, tempEv);
  assert.equal(tempCtx.temporal.status, 'different_timeframe');
  assert.ok(tempCtx.scopeDifferences.some((s) => s.dimension === 'time'));
  assert.equal(tempCtx.isGenuineConflictLikely, false);

  const geoEv = normalizeEvidenceBatch([
    makeCandidate({
      originalTitle: 'Solar electricity trends in India 2024',
      url: 'https://ctx.org/geo',
      domain: 'ctx.org',
      extractedText: 'Solar electricity fell in India during 2024.',
    }),
  ])[0];
  const geoCtx = analyzeClaimEvidenceContext(claim, geoEv);
  assert.equal(geoCtx.geographic.status, 'different_location');
  assert.ok(geoCtx.scopeDifferences.some((s) => s.dimension === 'location'));

  const numConflictEv = normalizeEvidenceBatch([
    makeCandidate({
      originalTitle: 'Bangladesh solar electricity growth 2024 report',
      url: 'https://ctx.org/num',
      domain: 'ctx.org',
      extractedText: 'Solar electricity increased by 65% in Bangladesh in 2024.',
    }),
  ])[0];
  const numCtx = analyzeClaimEvidenceContext(claim, numConflictEv);
  assert.ok(numCtx.numbers.discrepancies.some((d) => !d.isUnitMismatch));
  assert.equal(numCtx.isGenuineConflictLikely, true);

  const unitDiffEv = normalizeEvidenceBatch([
    makeCandidate({
      originalTitle: 'Bangladesh solar electricity MW capacity 2024',
      url: 'https://ctx.org/unit',
      domain: 'ctx.org',
      extractedText: 'Solar electricity reached 1200 MW in Bangladesh in 2024.',
    }),
  ])[0];
  const unitCtx = analyzeClaimEvidenceContext(claim, unitDiffEv);
  assert.equal(unitCtx.units.hasUnitMismatch, true);
  assert.ok(unitCtx.scopeDifferences.some((s) => s.dimension === 'unit'));
});

test('4. EntailmentEngine rejects hallucinated evidence IDs, invented URLs/DOIs, and non-verbatim quotes', async () => {
  const claim = extractStructuredClaim('Solar electricity increased in Bangladesh in 2024');
  const evidence = normalizeEvidenceBatch([
    makeCandidate({
      url: 'https://real-source.org/solar-2024',
      domain: 'real-source.org',
      doi: '10.1000/real-2024',
      extractedText: 'Official dataset confirms solar electricity increased in Bangladesh in 2024.',
    }),
  ]);
  const { matches } = matchEvidenceToClaim(claim, evidence);
  const sem = [analyzeSemanticMatch(claim, evidence[0], matches[0])];

  const engine = createEntailmentEngine(
    makeMockAdapter(async () => ({
      modelUsed: 'mock-nli-v1',
      results: [
        {
          evidenceId: evidence[0].id,
          sourceRefId: evidence[0].sourceRefId,
          label: 'entailment',
          confidence: 0.91,
          rationale:
            'Confirmed by https://fake-hallucinated.example/xyz and DOI 10.9999/invented-doi.',
          citedEvidenceIds: [evidence[0].id, 'fake-id-999'],
          citedSpanQuote: 'This fabricated quote never existed in the excerpt.',
        },
        {
          evidenceId: 'hallucinated-ghost-id',
          sourceRefId: 'S999',
          label: 'entailment',
          confidence: 0.99,
          rationale: 'Ghost source claim',
        },
      ],
    }))
  );

  const res = await engine.infer(claim, evidence, sem);
  assert.equal(res.providerStatus, 'ok');
  assert.equal(res.judgments.length, 1);
  assert.equal(res.judgments[0].label, 'entailment');
  assert.deepEqual(res.judgments[0].citedEvidenceIds, [evidence[0].id]);
  assert.equal(res.judgments[0].citedSpanQuote, null);
  assert.ok(!res.judgments[0].rationale.includes('fake-hallucinated.example'));
  assert.ok(!res.judgments[0].rationale.includes('10.9999/invented-doi'));
  assert.ok(res.rejectedHallucinatedCitations.length >= 4);
  assert.equal(res.judgments[0].isStatisticallyCalibratedProbability, false);
});

test('5. Provider failure and unavailability fall back cleanly without fabricating AI analysis', async () => {
  const claim = extractStructuredClaim('Solar electricity increased in Bangladesh in 2024');
  const evidence = normalizeEvidenceBatch([makeCandidate()]);
  const { matches } = matchEvidenceToClaim(claim, evidence);

  const syntheticApiKey = ['AIza', 'SySecretTestValueShouldRedact'].join('');
  const throwingOrch = createReasoningOrchestrator({
    entailmentAdapter: makeMockAdapter(async () => {
      throw new Error(`503 UNAVAILABLE key=${syntheticApiKey}`);
    }),
  });
  const failedSummary = await throwingOrch.run(claim, evidence, matches, { reportLanguage: 'en' });
  assert.equal(failedSummary.providerStatus, 'failed');
  assert.ok(failedSummary.sanitizedErrorNote);
  assert.ok(!failedSummary.sanitizedErrorNote.includes(syntheticApiKey));
  assert.equal(failedSummary.entailments[0].source, 'deterministic_fallback');

  const unavailOrch = createReasoningOrchestrator({
    entailmentAdapter: makeMockAdapter(async () => {
      throw new Error('should not be called');
    }, false),
  });
  const unavailSummary = await unavailOrch.run(claim, evidence, matches, { reportLanguage: 'bn' });
  assert.equal(unavailSummary.providerStatus, 'unavailable');
  assert.equal(unavailSummary.entailments[0].source, 'deterministic_fallback');
  assert.match(unavailSummary.summaryText, /সেমান্টিক/);
});

test('6. End-to-end EvidenceIntelligenceService preserves duplicate clusters, missing-evidence handling, verdict consistency, and legacyReport compatibility', async () => {
  // Missing evidence -> skipped_no_evidence + Unverifiable
  const emptySvc = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters(),
    entailmentAdapter: makeMockAdapter(async () => ({ modelUsed: 'mock-nli', results: [] })),
  });
  const emptyReport = await emptySvc.verifyClaim(
    'Claim with completely missing evidence',
    { uiLanguage: 'en', persistHistory: false, verifyDois: false }
  );
  assert.equal(emptyReport.verificationStatus, 'Unverifiable');
  assert.equal(emptyReport.semanticReasoning?.providerStatus, 'skipped_no_evidence');
  assert.ok(emptyReport.confidence.entailmentAssessment);

  // Two syndicated Reuters copies + zero independent second source -> must remain Insufficient Evidence!
  const dupSvc = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters({
      googleNews: async () => [
        makeCandidate({
          id: 'dup-1',
          channel: 'Google News RSS',
          categoryHint: 'Reputable Journalism',
          originalTitle: 'Bangladesh solar power rose in 2024',
          url: 'https://news-a.example.com/1',
          domain: 'news-a.example.com',
          doi: null,
          verificationStatus: 'unverified',
          extractedText:
            'Reuters - Bangladesh solar electricity generation increased sharply during 2024 according to grid reports.',
        }),
        makeCandidate({
          id: 'dup-2',
          channel: 'Google News RSS',
          categoryHint: 'Reputable Journalism',
          originalTitle: 'Bangladesh solar power rose in 2024',
          url: 'https://news-b.example.com/2',
          domain: 'news-b.example.com',
          doi: null,
          verificationStatus: 'unverified',
          extractedText:
            'Reuters - Bangladesh solar electricity generation increased sharply during 2024 according to grid reports.',
        }),
      ],
    }),
    entailmentAdapter: makeMockAdapter(async (req) => ({
      modelUsed: 'mock-nli-v2',
      results: req.items.map((item) => ({
        evidenceId: item.evidenceId,
        sourceRefId: item.sourceRefId,
        label: 'entailment',
        confidence: 0.95,
        rationale: 'Excerpt explicitly reports solar electricity generation increased in 2024.',
        citedEvidenceIds: [item.evidenceId],
      })),
    })),
  });

  const dupReport = await dupSvc.verifyClaim(
    'Bangladesh solar electricity generation increased in 2024',
    { uiLanguage: 'en', persistHistory: false, verifyDois: false }
  );
  assert.equal(dupReport.independenceClusters.length, 1, 'Syndicated wire copies must stay clustered as 1');
  assert.equal(
    dupReport.verificationStatus,
    'Insufficient Evidence',
    'High model confidence on syndicated duplicate copies must NOT force Supported verdict'
  );
  assert.equal(dupReport.confidence.isStatisticallyCalibratedProbability, false);
  assert.ok(dupReport.confidence.semanticRelevance);
  assert.ok(dupReport.confidence.entailmentAssessment);
  assert.equal(dupReport.semanticReasoning?.providerStatus, 'ok');
  assert.ok(dupReport.legacyReport.processTrace.length >= 7);
});
