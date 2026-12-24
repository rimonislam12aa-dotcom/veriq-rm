import type { Language } from '../../../../src/types/veriq.js';
import type { RawRetrievedCandidate } from '../../../searchQuality.js';
import type { RawEntailmentBatchResponse } from '../entailmentEngine.js';
import type {
  ScopeDifferenceDimension,
  SemanticRelationship,
  VerificationOutcomeStatus,
} from '../types.js';

export type EvaluationCaseCategory =
  | 'direct_support'
  | 'partial_support'
  | 'direct_contradiction'
  | 'partial_contradiction'
  | 'contextual_relevance'
  | 'irrelevant'
  | 'temporal_difference'
  | 'geographic_difference'
  | 'numerical_mismatch'
  | 'unit_mismatch'
  | 'negation'
  | 'attribution'
  | 'conflicting_sources'
  | 'duplicate_sources'
  | 'insufficient_evidence'
  | 'cross_lingual_bn_en'
  | 'cross_lingual_en_bn'
  | 'missing_excerpt';

export interface EvaluationDatasetCase {
  id: string;
  description: string;
  category: EvaluationCaseCategory;
  claimText: string;
  claimLanguage: Language;
  uiLanguage?: Language;
  /** Links EN/BN equivalent cases to measure cross-lingual verdict consistency */
  crossLingualPairId?: string;
  candidates: RawRetrievedCandidate[];
  /** Optional mocked NLI provider response or simulated failure */
  mockNli?:
    | { mode: 'disabled' }
    | { mode: 'unavailable' }
    | { mode: 'throw'; errorMessage: string }
    | {
        mode: 'respond';
        response: (evidenceIds: string[], sourceRefIds: string[]) => RawEntailmentBatchResponse;
      };
  expectedOutcome: VerificationOutcomeStatus;
  /** Optional expected semantic relationships keyed by candidate.id */
  expectedPairRelationships?: Record<string, SemanticRelationship>;
  /** Optional maximum allowed independence clusters (for duplicate/syndication tests) */
  expectedMaxIndependentClusters?: number;
  /** Optional expected scope difference dimensions detected on at least one evidence item */
  expectedScopeDimensions?: ScopeDifferenceDimension[];
  /** Optional minimum rejected hallucinated citations expected */
  expectedMinRejectedHallucinations?: number;
  referenceYear?: number;
  tags?: string[];
}

export interface BinaryClassMetrics {
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  precision: number;
  recall: number;
  f1: number;
}

export interface CalibrationBin {
  label: string;
  minInclusive: number;
  maxExclusive: number;
  count: number;
  meanIndicator: number;
  empiricalAccuracy: number;
  absoluteGap: number;
}

export interface CalibrationEvaluationReport {
  /** Always false: heuristic scores are NOT statistically calibrated probabilities */
  isStatisticallyCalibratedProbability: false;
  calibrationStatus: 'uncalibrated_heuristic_diagnostic';
  evaluatedCaseCount: number;
  /** Diagnostic Brier-style score on claimSupport.heuristicIndicator/100 (0 = perfect, 1 = worst) */
  diagnosticBrierScore: number;
  /** Diagnostic Expected Calibration Error across fixed bins (uncalibrated) */
  diagnosticExpectedCalibrationError: number;
  meanIndicatorWhenCorrect: number;
  meanIndicatorWhenIncorrect: number;
  /** Higher mean when correct than incorrect indicates useful rank separation */
  discriminatesCorrectFromIncorrect: boolean;
  overconfidentFailureCount: number;
  bins: CalibrationBin[];
  calibrationWarning: string;
  methodologyNote: string;
}

export interface EvaluationCaseResult {
  caseId: string;
  category: EvaluationCaseCategory;
  claimLanguage: Language;
  crossLingualPairId?: string;
  expectedOutcome: VerificationOutcomeStatus;
  actualOutcome: VerificationOutcomeStatus;
  outcomeCorrect: boolean;
  /** Normalized 0–1 uncalibrated heuristic claim-support indicator */
  claimSupportIndicatorNormalized: number;
  sourceCredibilityIndicatorNormalized: number;
  independentClusterCount: number;
  expectedMaxIndependentClusters?: number;
  independencePreserved: boolean;
  citationIntegrityValid: boolean;
  citationIntegrityIssues: string[];
  rejectedHallucinationsCount: number;
  pairRelationshipChecks: Array<{
    candidateId: string;
    expected: SemanticRelationship;
    actual: SemanticRelationship | null;
    matched: boolean;
  }>;
  scopeDimensionsDetected: ScopeDifferenceDimension[];
  scopeDimensionsMatched: boolean;
  providerStatus: string;
  notes: string[];
}

export interface EvaluationMetricsSummary {
  datasetName: string;
  totalCases: number;
  correctOutcomes: number;
  outcomeAccuracy: number;
  perOutcomeMetrics: Record<VerificationOutcomeStatus, BinaryClassMetrics>;
  /** Fraction of non-Supported ground-truth cases erroneously predicted as Supported */
  falseSupportRate: number;
  falseSupportCount: number;
  nonSupportedGroundTruthCount: number;
  /** Fraction of non-Refuted ground-truth cases erroneously predicted as Refuted */
  falseContradictionRate: number;
  falseContradictionCount: number;
  nonRefutedGroundTruthCount: number;
  /** Fraction of cross-lingual pair groups producing identical verdicts */
  crossLingualConsistency: number;
  crossLingualPairsEvaluated: number;
  crossLingualPairsConsistent: number;
  /** Fraction of cases where all citations map strictly to supplied valid URLs/DOIs */
  citationIntegrityRate: number;
  /** Fraction of duplicate-constraint cases respecting expectedMaxIndependentClusters */
  independencePreservationRate: number;
  duplicateConstraintCases: number;
  /** Pair-level semantic relationship accuracy across annotated pairs */
  relationshipAccuracy: number;
  relationshipChecksTotal: number;
  relationshipChecksPassed: number;
  /** Uncalibrated diagnostic confusion matrix: confusionMatrix[expected][actual] */
  confusionMatrix: Record<VerificationOutcomeStatus, Record<VerificationOutcomeStatus, number>>;
  calibration: CalibrationEvaluationReport;
  caseResults: EvaluationCaseResult[];
  evaluatedAt: string;
  isOfflineReproducible: true;
  isStatisticallyCalibratedProbability: false;
}
