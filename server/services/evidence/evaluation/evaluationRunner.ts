import type { RawRetrievedCandidate } from '../../../searchQuality.js';
import type { EvidenceProviderAdapters } from '../evidenceCollector.js';
import type { EntailmentProviderAdapter } from '../entailmentEngine.js';
import { createEvidenceIntelligenceService } from '../evidenceIntelligenceService.js';
import type {
  ScopeDifferenceDimension,
  SemanticRelationship,
  VerificationOutcomeStatus,
} from '../types.js';
import { evaluateCalibrationDiagnostics } from './calibrationEvaluator.js';
import type {
  BinaryClassMetrics,
  EvaluationCaseResult,
  EvaluationDatasetCase,
  EvaluationMetricsSummary,
} from './types.js';

const ALL_OUTCOMES: VerificationOutcomeStatus[] = [
  'Supported',
  'Refuted',
  'Mixed Evidence',
  'Insufficient Evidence',
  'Unverifiable',
];

function round4(n: number): number {
  return Number(n.toFixed(4));
}

function buildEmptyAdaptersWithCandidates(
  candidates: RawRetrievedCandidate[]
): EvidenceProviderAdapters {
  const emptyStatus = (channel: 'World Bank' | 'PubMed' | 'DOAJ' | 'BD Government RSS' | 'International Org RSS') => ({
    candidates: [] as RawRetrievedCandidate[],
    status: { channel, status: 'empty' as const, retrievedCount: 0, keptCount: 0 },
  });

  // Route mocked candidates into openalex so the full collector/deduplicator/normalizer pipeline runs offline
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

function buildMockEntailmentAdapter(
  spec: EvaluationDatasetCase['mockNli']
): { adapter: EntailmentProviderAdapter; enabled: boolean } {
  if (!spec || spec.mode === 'disabled') {
    return {
      enabled: false,
      adapter: {
        id: 'offline_eval_disabled',
        isAvailable: () => false,
        inferBatch: async () => ({ modelUsed: 'none', results: [] }),
      },
    };
  }
  if (spec.mode === 'unavailable') {
    return {
      enabled: true,
      adapter: {
        id: 'offline_eval_unavailable',
        isAvailable: () => false,
        inferBatch: async () => {
          throw new Error('Should not be called when unavailable');
        },
      },
    };
  }
  if (spec.mode === 'throw') {
    return {
      enabled: true,
      adapter: {
        id: 'offline_eval_failing',
        isAvailable: () => true,
        inferBatch: async () => {
          throw new Error(spec.errorMessage);
        },
      },
    };
  }
  return {
    enabled: true,
    adapter: {
      id: 'offline_eval_mock_nli',
      isAvailable: () => true,
      inferBatch: async (input) =>
        spec.response(
          input.items.map((i) => i.evidenceId),
          input.items.map((i) => i.sourceRefId)
        ),
    },
  };
}

function computeBinaryMetrics(
  results: EvaluationCaseResult[],
  target: VerificationOutcomeStatus
): BinaryClassMetrics {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;
  for (const r of results) {
    const exp = r.expectedOutcome === target;
    const act = r.actualOutcome === target;
    if (exp && act) tp += 1;
    else if (!exp && act) fp += 1;
    else if (exp && !act) fn += 1;
    else tn += 1;
  }
  const precision = tp + fp > 0 ? round4(tp / (tp + fp)) : 0;
  const recall = tp + fn > 0 ? round4(tp / (tp + fn)) : 0;
  const f1 = precision + recall > 0 ? round4((2 * precision * recall) / (precision + recall)) : 0;
  return { tp, fp, fn, tn, precision, recall, f1 };
}

/**
 * Runs an offline evaluation dataset through the real EvidenceIntelligenceService pipeline
 * (with mocked evidence & AI adapters — zero live network or database calls) and computes
 * actual measured accuracy, precision/recall, false support/contradiction rates,
 * cross-lingual consistency, citation integrity, independence preservation, and
 * uncalibrated confidence calibration diagnostics.
 */
export async function runOfflineEvaluation(
  dataset: EvaluationDatasetCase[],
  options?: { datasetName?: string }
): Promise<EvaluationMetricsSummary> {
  const caseResults: EvaluationCaseResult[] = [];

  for (const testCase of dataset) {
    const { adapter, enabled } = buildMockEntailmentAdapter(testCase.mockNli);
    const service = createEvidenceIntelligenceService({
      providerAdapters: buildEmptyAdaptersWithCandidates(testCase.candidates),
      entailmentAdapter: adapter,
    });

    const report = await service.verifyClaim(testCase.claimText, {
      language: testCase.claimLanguage,
      uiLanguage: testCase.uiLanguage ?? testCase.claimLanguage,
      verifyDois: false,
      persistHistory: false,
      referenceYear: testCase.referenceYear,
      enableSemanticReasoning: enabled,
    });

    // Citation integrity check: every cited URL/DOI must belong strictly to supplied candidates
    const allowedUrls = new Set(
      testCase.candidates.map((c) => (c.url ?? '').trim().toLowerCase()).filter(Boolean)
    );
    const allowedDois = new Set(
      testCase.candidates
        .map((c) => (c.doi ?? '').trim().toLowerCase())
        .filter((d): d is string => Boolean(d))
    );
    const citationIntegrityIssues: string[] = [];
    for (const cit of report.citations) {
      if (!allowedUrls.has(cit.url.trim().toLowerCase())) {
        citationIntegrityIssues.push(`Citation URL not in supplied candidates: ${cit.url}`);
      }
      if (cit.doi && !allowedDois.has(cit.doi.trim().toLowerCase())) {
        citationIntegrityIssues.push(`Citation DOI not in supplied candidates: ${cit.doi}`);
      }
    }
    const citationIntegrityValid = citationIntegrityIssues.length === 0;

    // Pair relationship accuracy checks
    const urlToCandidateId = new Map(
      testCase.candidates.map((c) => [(c.url ?? '').trim().toLowerCase(), c.id])
    );
    const actualRelByCandId = new Map<string, SemanticRelationship>();
    for (const cit of report.citations) {
      const candId = urlToCandidateId.get(cit.url.trim().toLowerCase());
      const sem = report.semanticReasoning?.assessments.find((a) => a.evidenceId === cit.evidenceId);
      if (candId && sem) {
        actualRelByCandId.set(candId, sem.semanticRelationship);
      }
    }

    const pairRelationshipChecks: EvaluationCaseResult['pairRelationshipChecks'] = [];
    if (testCase.expectedPairRelationships) {
      for (const [candId, expected] of Object.entries(testCase.expectedPairRelationships)) {
        const actual = actualRelByCandId.get(candId) ?? null;
        pairRelationshipChecks.push({
          candidateId: candId,
          expected,
          actual,
          matched: actual === expected,
        });
      }
    }

    // Scope dimensions check
    const detectedDimsSet = new Set<ScopeDifferenceDimension>();
    for (const diff of report.semanticReasoning?.contextualDifferences ?? []) {
      for (const dim of diff.dimensions) detectedDimsSet.add(dim);
    }
    const scopeDimensionsDetected = Array.from(detectedDimsSet);
    const scopeDimensionsMatched =
      !testCase.expectedScopeDimensions ||
      testCase.expectedScopeDimensions.every((d) => detectedDimsSet.has(d));

    // Independence cluster preservation check
    const independencePreserved =
      testCase.expectedMaxIndependentClusters === undefined ||
      report.independenceClusters.length <= testCase.expectedMaxIndependentClusters;

    const notes: string[] = [];
    if (report.verificationStatus !== testCase.expectedOutcome) {
      notes.push(`Expected "${testCase.expectedOutcome}", got "${report.verificationStatus}"`);
    }
    if (!independencePreserved) {
      notes.push(
        `Cluster count ${report.independenceClusters.length} exceeded max ${testCase.expectedMaxIndependentClusters}`
      );
    }
    if (!scopeDimensionsMatched) {
      notes.push(
        `Missing expected scope dimension(s): ${(testCase.expectedScopeDimensions ?? [])
          .filter((d) => !detectedDimsSet.has(d))
          .join(', ')}`
      );
    }

    caseResults.push({
      caseId: testCase.id,
      category: testCase.category,
      claimLanguage: testCase.claimLanguage,
      crossLingualPairId: testCase.crossLingualPairId,
      expectedOutcome: testCase.expectedOutcome,
      actualOutcome: report.verificationStatus,
      outcomeCorrect: report.verificationStatus === testCase.expectedOutcome,
      claimSupportIndicatorNormalized: round4(
        report.confidence.claimSupport.heuristicIndicator / 100
      ),
      sourceCredibilityIndicatorNormalized: round4(
        report.confidence.sourceCredibility.heuristicIndicator / 100
      ),
      independentClusterCount: report.independenceClusters.length,
      expectedMaxIndependentClusters: testCase.expectedMaxIndependentClusters,
      independencePreserved,
      citationIntegrityValid,
      citationIntegrityIssues,
      rejectedHallucinationsCount:
        report.semanticReasoning?.rejectedHallucinatedCitations.length ?? 0,
      pairRelationshipChecks,
      scopeDimensionsDetected,
      scopeDimensionsMatched,
      providerStatus: report.semanticReasoning?.providerStatus ?? 'not_run',
      notes,
    });
  }

  const totalCases = caseResults.length;
  const correctOutcomes = caseResults.filter((r) => r.outcomeCorrect).length;
  const outcomeAccuracy = totalCases > 0 ? round4(correctOutcomes / totalCases) : 0;

  const perOutcomeMetrics = ALL_OUTCOMES.reduce(
    (acc, status) => {
      acc[status] = computeBinaryMetrics(caseResults, status);
      return acc;
    },
    {} as Record<VerificationOutcomeStatus, BinaryClassMetrics>
  );

  // Confusion matrix
  const confusionMatrix = ALL_OUTCOMES.reduce(
    (acc, exp) => {
      acc[exp] = ALL_OUTCOMES.reduce(
        (row, act) => {
          row[act] = 0;
          return row;
        },
        {} as Record<VerificationOutcomeStatus, number>
      );
      return acc;
    },
    {} as Record<VerificationOutcomeStatus, Record<VerificationOutcomeStatus, number>>
  );
  for (const r of caseResults) {
    confusionMatrix[r.expectedOutcome][r.actualOutcome] += 1;
  }

  // False support & false contradiction rates
  const nonSupported = caseResults.filter((r) => r.expectedOutcome !== 'Supported');
  const falseSupportCount = nonSupported.filter((r) => r.actualOutcome === 'Supported').length;
  const falseSupportRate =
    nonSupported.length > 0 ? round4(falseSupportCount / nonSupported.length) : 0;

  const nonRefuted = caseResults.filter((r) => r.expectedOutcome !== 'Refuted');
  const falseContradictionCount = nonRefuted.filter((r) => r.actualOutcome === 'Refuted').length;
  const falseContradictionRate =
    nonRefuted.length > 0 ? round4(falseContradictionCount / nonRefuted.length) : 0;

  // Cross-lingual consistency across paired cases
  const pairGroups = new Map<string, EvaluationCaseResult[]>();
  for (const r of caseResults) {
    if (!r.crossLingualPairId) continue;
    const list = pairGroups.get(r.crossLingualPairId) ?? [];
    list.push(r);
    pairGroups.set(r.crossLingualPairId, list);
  }
  let crossLingualPairsEvaluated = 0;
  let crossLingualPairsConsistent = 0;
  for (const group of pairGroups.values()) {
    if (group.length < 2) continue;
    crossLingualPairsEvaluated += 1;
    const first = group[0].actualOutcome;
    if (group.every((g) => g.actualOutcome === first)) {
      crossLingualPairsConsistent += 1;
    }
  }
  const crossLingualConsistency =
    crossLingualPairsEvaluated > 0
      ? round4(crossLingualPairsConsistent / crossLingualPairsEvaluated)
      : 0;

  // Citation integrity & independence preservation rates
  const citationValidCount = caseResults.filter((r) => r.citationIntegrityValid).length;
  const citationIntegrityRate =
    totalCases > 0 ? round4(citationValidCount / totalCases) : 0;

  const dupCases = caseResults.filter((r) => r.expectedMaxIndependentClusters !== undefined);
  const dupPassed = dupCases.filter((r) => r.independencePreserved).length;
  const independencePreservationRate =
    dupCases.length > 0 ? round4(dupPassed / dupCases.length) : 1;

  // Pair-level semantic relationship accuracy
  const allPairChecks = caseResults.flatMap((r) => r.pairRelationshipChecks);
  const pairPassed = allPairChecks.filter((p) => p.matched).length;
  const relationshipAccuracy =
    allPairChecks.length > 0 ? round4(pairPassed / allPairChecks.length) : 0;

  const calibration = evaluateCalibrationDiagnostics(caseResults);

  return {
    datasetName: options?.datasetName ?? 'OFFLINE_EVALUATION_DATASET',
    totalCases,
    correctOutcomes,
    outcomeAccuracy,
    perOutcomeMetrics,
    falseSupportRate,
    falseSupportCount,
    nonSupportedGroundTruthCount: nonSupported.length,
    falseContradictionRate,
    falseContradictionCount,
    nonRefutedGroundTruthCount: nonRefuted.length,
    crossLingualConsistency,
    crossLingualPairsEvaluated,
    crossLingualPairsConsistent,
    citationIntegrityRate,
    independencePreservationRate,
    duplicateConstraintCases: dupCases.length,
    relationshipAccuracy,
    relationshipChecksTotal: allPairChecks.length,
    relationshipChecksPassed: pairPassed,
    confusionMatrix,
    calibration,
    caseResults,
    evaluatedAt: new Date().toISOString(),
    isOfflineReproducible: true,
    isStatisticallyCalibratedProbability: false,
  };
}
