import assert from 'node:assert/strict';
import test from 'node:test';
import type { RawRetrievedCandidate } from '../server/searchQuality.js';
import {
  OFFLINE_EVALUATION_DATASET,
  evaluateCalibrationDiagnostics,
  runOfflineEvaluation,
  type EvaluationDatasetCase,
} from '../server/services/evidence/evaluation/index.js';
import {
  createEvidenceIntelligenceService,
  type EntailmentProviderAdapter,
  type EvidenceProviderAdapters,
} from '../server/services/evidence/index.js';

function makeBaseCandidate(
  id: string,
  overrides: Partial<RawRetrievedCandidate> = {}
): RawRetrievedCandidate {
  return {
    id,
    channel: 'OpenAlex',
    categoryHint: 'Academic & Scientific',
    originalTitle: 'Renewable solar capacity growth in Bangladesh 2024',
    url: `https://adv-eval.example.org/${id}`,
    domain: 'adv-eval.example.org',
    publicationDate: '2024-05-10',
    extractedText:
      'Peer-reviewed study confirms solar electricity capacity increased by 25% in Bangladesh in 2024.',
    publisher: 'Evaluation Journal',
    authors: ['Dr. K. Hossain', 'Dr. T. Islam'],
    doi: `10.1000/adv-${id}`,
    hasAbstract: true,
    verificationStatus: 'verified_metadata',
    contentAccessLevel: 'Abstract Reviewed',
    evidenceNature: 'primary_evidence',
    studyType: 'observational_study',
    ...overrides,
  };
}

function makeEmptyAdapters(candidates: RawRetrievedCandidate[]): EvidenceProviderAdapters {
  const emptyStatus = (
    channel: 'World Bank' | 'PubMed' | 'DOAJ' | 'BD Government RSS' | 'International Org RSS'
  ) => ({
    candidates: [] as RawRetrievedCandidate[],
    status: { channel, status: 'empty' as const, retrievedCount: 0, keptCount: 0 },
  });
  return {
    openalex: async () => candidates,
    crossref: async () => [],
    worldBankDocuments: async () => emptyStatus('World Bank'),
    worldBankIndicator: async () => emptyStatus('World Bank'),
    pubmed: async () => emptyStatus('PubMed'),
    doaj: async () => emptyStatus('DOAJ'),
    governmentRss: async (_q, channel) => emptyStatus(channel),
    googleNews: async () => [],
    wikipedia: async () => [],
    corpus: async () => ({ candidates: [] }),
    verifyDoiBatch: async (cands) => cands,
  };
}

function makeMockNli(
  fn: EntailmentProviderAdapter['inferBatch'],
  available = true
): EntailmentProviderAdapter {
  return {
    id: 'adv_mock_nli',
    isAvailable: () => available,
    inferBatch: fn,
  };
}

test('1. Full bilingual offline evaluation dataset executes reproducibly and prints actual measured metrics', async () => {
  const summary = await runOfflineEvaluation(OFFLINE_EVALUATION_DATASET);

  // Print actual measured offline benchmark summary (no fabricated numbers)
  console.log(
    JSON.stringify(
      {
        dataset: summary.datasetName,
        totalCases: summary.totalCases,
        correctOutcomes: summary.correctOutcomes,
        outcomeAccuracy: summary.outcomeAccuracy,
        falseSupportRate: summary.falseSupportRate,
        falseContradictionRate: summary.falseContradictionRate,
        crossLingualConsistency: summary.crossLingualConsistency,
        citationIntegrityRate: summary.citationIntegrityRate,
        independencePreservationRate: summary.independencePreservationRate,
        relationshipAccuracy: summary.relationshipAccuracy,
        diagnosticBrierScore: summary.calibration.diagnosticBrierScore,
        diagnosticECE: summary.calibration.diagnosticExpectedCalibrationError,
        isStatisticallyCalibratedProbability: summary.isStatisticallyCalibratedProbability,
        mismatches: summary.caseResults
          .filter((r) => !r.outcomeCorrect || !r.scopeDimensionsMatched)
          .map((r) => ({ id: r.caseId, expected: r.expectedOutcome, actual: r.actualOutcome, notes: r.notes })),
      },
      null,
      2
    )
  );

  assert.equal(summary.isOfflineReproducible, true);
  assert.equal(summary.isStatisticallyCalibratedProbability, false);
  assert.equal(summary.calibration.isStatisticallyCalibratedProbability, false);
  assert.equal(summary.calibration.calibrationStatus, 'uncalibrated_heuristic_diagnostic');
  assert.equal(summary.totalCases, OFFLINE_EVALUATION_DATASET.length);
  assert.equal(summary.citationIntegrityRate, 1, 'Every cited URL/DOI must come strictly from supplied candidates');
  assert.equal(summary.independencePreservationRate, 1, 'Syndicated duplicate cases must preserve cluster limits');
  assert.equal(summary.falseSupportRate, 0, 'Non-supported cases must not be erroneously labeled Supported');
  assert.equal(summary.falseContradictionRate, 0, 'Non-refuted cases must not be erroneously labeled Refuted');
  assert.equal(summary.crossLingualConsistency, 1, 'Paired EN/BN claims must yield consistent verdicts');
  assert.ok(summary.outcomeAccuracy >= 0.85, `Expected strong baseline accuracy, got ${summary.outcomeAccuracy}`);
  assert.ok(summary.calibration.diagnosticBrierScore >= 0 && summary.calibration.diagnosticBrierScore <= 1);
  assert.ok(
    summary.calibration.diagnosticExpectedCalibrationError >= 0 &&
      summary.calibration.diagnosticExpectedCalibrationError <= 1
  );
  assert.equal(summary.calibration.bins.length, 5);
});

test('2. Calibration diagnostics preserve uncalibrated warning and handle empty inputs safely', () => {
  const empty = evaluateCalibrationDiagnostics([]);
  assert.equal(empty.isStatisticallyCalibratedProbability, false);
  assert.equal(empty.evaluatedCaseCount, 0);
  assert.equal(empty.bins.length, 5);
  assert.match(empty.calibrationWarning, /never|not/i);
});

test('3. Adversarial: fabricated citations, invented URLs/DOIs, and non-verbatim quotes are rejected', async () => {
  const svc = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters([
      makeBaseCandidate('real-1', {
        url: 'https://verified.example.org/doc-1',
        domain: 'verified.example.org',
        doi: '10.1000/verified-1',
        verificationStatus: 'unverified',
      }),
    ]),
    entailmentAdapter: makeMockNli(async (req) => ({
      modelUsed: 'mock-adversarial-nli',
      results: [
        {
          evidenceId: req.items[0].evidenceId,
          sourceRefId: req.items[0].sourceRefId,
          label: 'entailment',
          confidence: 0.99,
          rationale:
            'Supported per https://evil-fabricated.example/paper and DOI 10.5555/madeup-99.',
          citedEvidenceIds: [req.items[0].evidenceId, 'fabricated-ev-id'],
          citedSpanQuote: 'This sentence is totally invented and not in the excerpt.',
        },
        {
          evidenceId: 'ghost-record-999',
          sourceRefId: 'S999',
          label: 'entailment',
          confidence: 0.99,
          rationale: 'Ghost citation.',
        },
      ],
    })),
  });

  const report = await svc.verifyClaim(
    'Solar electricity capacity increased by 25% in Bangladesh in 2024',
    { uiLanguage: 'en', verifyDois: false, persistHistory: false }
  );

  assert.equal(report.citations.length, 1);
  assert.equal(report.citations[0].url, 'https://verified.example.org/doc-1');
  assert.ok((report.semanticReasoning?.rejectedHallucinatedCitations.length ?? 0) >= 4);
  assert.equal(report.semanticReasoning?.entailments[0].citedSpanQuote, null);
  assert.ok(!report.semanticReasoning?.entailments[0].rationale.includes('evil-fabricated.example'));
  assert.ok(!report.semanticReasoning?.entailments[0].rationale.includes('10.5555/madeup-99'));
  // Single source must NOT produce Supported even with model confidence 0.99
  assert.equal(report.verificationStatus, 'Insufficient Evidence');
});

test('4. Adversarial: incorrect source attribution (retracted / failed DOI / metadata mismatch) cannot force support', async () => {
  const svc = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters([
      makeBaseCandidate('ret-1', {
        domain: 'retracted-a.example.org',
        url: 'https://retracted-a.example.org/solar',
        isRetracted: true,
        verificationNote: 'Retracted by editor',
      }),
      makeBaseCandidate('fail-1', {
        domain: 'failed-doi.example.org',
        url: 'https://failed-doi.example.org/solar',
        verificationStatus: 'verification_failed',
        verificationNote: 'DOI 404 not found',
      }),
    ]),
    entailmentAdapter: makeMockNli(async (req) => ({
      modelUsed: 'mock-adversarial-nli',
      results: req.items.map((item) => ({
        evidenceId: item.evidenceId,
        sourceRefId: item.sourceRefId,
        label: 'entailment',
        confidence: 0.98,
        rationale: 'Model erroneously attempted to endorse retracted/failed records.',
      })),
    })),
  });

  const report = await svc.verifyClaim(
    'Solar electricity capacity increased by 25% in Bangladesh in 2024',
    { uiLanguage: 'en', verifyDois: false, persistHistory: false }
  );

  assert.equal(report.verificationStatus, 'Unverifiable');
  assert.equal(report.semanticReasoning?.entailments.every((e) => e.label !== 'entailment'), true);
});

test('5. Adversarial: misleading contextual similarity without factual support never yields Supported', async () => {
  const advCase: EvaluationDatasetCase[] = [
    {
      id: 'adv-topical-trap',
      description: 'Two sources share many claim keywords without stating the claimed increase occurred.',
      category: 'contextual_relevance',
      claimText: 'Solar electricity capacity increased by 25% in Bangladesh in 2024',
      claimLanguage: 'en',
      candidates: [
        makeBaseCandidate('trap-1', {
          domain: 'trap-a.example.org',
          url: 'https://trap-a.example.org/conference',
          originalTitle: 'Bangladesh solar electricity capacity conference 2024',
          extractedText:
            'Panelists discussed Bangladesh solar electricity capacity targets during the 2024 annual conference in Dhaka.',
        }),
        makeBaseCandidate('trap-2', {
          domain: 'trap-b.example.org',
          url: 'https://trap-b.example.org/workshop',
          originalTitle: 'Training workshop on solar electricity capacity in Bangladesh 2024',
          extractedText:
            'University researchers organized a workshop covering solar electricity capacity modeling in Bangladesh in 2024.',
        }),
      ],
      expectedOutcome: 'Insufficient Evidence',
      expectedPairRelationships: {
        'trap-1': 'contextual_relevance',
        'trap-2': 'contextual_relevance',
      },
    },
  ];

  const summary = await runOfflineEvaluation(advCase, { datasetName: 'ADV_TOPICAL_TRAP' });
  assert.equal(summary.outcomeAccuracy, 1);
  assert.equal(summary.falseSupportRate, 0);
  assert.equal(summary.relationshipAccuracy, 1);
});

test('6. Adversarial: duplicate canonical URLs & syndicated wire copies stay collapsed to 1 cluster', async () => {
  const advCase: EvaluationDatasetCase[] = [
    {
      id: 'adv-dup-canonical',
      description: 'Three copies sharing identical canonical URL/DOI cannot inflate independent count.',
      category: 'duplicate_sources',
      claimText: 'Solar electricity capacity increased in Bangladesh in 2024',
      claimLanguage: 'en',
      candidates: [
        makeBaseCandidate('d1', {
          url: 'https://mirror-a.example.org/solar?utm_source=twitter',
          domain: 'mirror-a.example.org',
          doi: '10.1000/same-doi-1',
        }),
        makeBaseCandidate('d2', {
          url: 'https://mirror-b.example.org/solar?utm_source=facebook',
          domain: 'mirror-b.example.org',
          doi: '10.1000/same-doi-1',
        }),
        makeBaseCandidate('d3', {
          url: 'https://mirror-a.example.org/solar?utm_source=email',
          domain: 'mirror-a.example.org',
          doi: '10.1000/same-doi-1',
        }),
      ],
      expectedOutcome: 'Supported', // 1 high-cred verified primary source still allowed by Phase 1 policy
      expectedMaxIndependentClusters: 1,
    },
  ];

  const summary = await runOfflineEvaluation(advCase, { datasetName: 'ADV_DUP_CANONICAL' });
  assert.equal(summary.independencePreservationRate, 1);
  assert.equal(summary.caseResults[0].independentClusterCount, 1);
});

test('7. Adversarial: missing excerpts and Gemini provider failures degrade cleanly without leaking secrets', async () => {
  const advCases: EvaluationDatasetCase[] = [
    {
      id: 'adv-missing-excerpt',
      description: 'Empty excerpt metadata-only source with failing Gemini NLI provider.',
      category: 'missing_excerpt',
      claimText: 'Solar electricity capacity increased in Bangladesh in 2024',
      claimLanguage: 'en',
      candidates: [
        makeBaseCandidate('mx-1', {
          extractedText: '',
          hasAbstract: false,
          contentAccessLevel: 'Metadata Only',
        }),
      ],
      mockNli: {
        mode: 'throw',
        errorMessage: `503 Service Unavailable GEMINI_API_KEY=${['AIza', 'SyFakeRegressionSecretKey123456'].join('')}`,
      },
      expectedOutcome: 'Insufficient Evidence',
    },
    {
      id: 'adv-bn-en-mismatch',
      description: 'Bengali claim vs English opposing evidence with unavailable AI provider.',
      category: 'cross_lingual_bn_en',
      claimText: 'বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ উৎপাদন বেড়েছে',
      claimLanguage: 'bn',
      candidates: [
        makeBaseCandidate('mm-1', {
          domain: 'opp-a.example.org',
          url: 'https://opp-a.example.org/solar',
          originalTitle: 'Bangladesh solar electricity generation declined in 2024',
          extractedText:
            'Official audit contradicts growth claims; solar electricity generation declined and decreased in Bangladesh in 2024.',
        }),
        makeBaseCandidate('mm-2', {
          domain: 'opp-b.example.org',
          url: 'https://opp-b.example.org/solar',
          originalTitle: 'Energy review confirms Bangladesh solar generation dropped 2024',
          extractedText:
            'Grid data refutes increase claims: solar electricity generation fell in Bangladesh during 2024.',
        }),
      ],
      mockNli: { mode: 'unavailable' },
      expectedOutcome: 'Refuted',
    },
  ];

  const summary = await runOfflineEvaluation(advCases, { datasetName: 'ADV_FAILURE_AND_BN_EN' });
  assert.equal(summary.outcomeAccuracy, 1);
  assert.equal(summary.caseResults[0].providerStatus, 'failed');
  assert.equal(summary.caseResults[1].providerStatus, 'unavailable');
});
