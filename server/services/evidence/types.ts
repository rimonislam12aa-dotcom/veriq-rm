import type {
  ContentAccessLevel,
  EvidenceNature,
  InvestigationReport,
  Language,
  ReliabilityTier,
  SourceCategory,
  StudyType,
  VerificationStatus,
} from '../../../src/types/veriq.js';
import type { RetrievalChannel } from '../../searchQuality.js';

export type EvidenceProviderId =
  | 'openalex'
  | 'crossref'
  | 'world_bank'
  | 'pubmed'
  | 'doaj'
  | 'government_rss'
  | 'google_news'
  | 'wikipedia'
  | 'crawler_corpus';

export type ClaimCategory =
  | 'statistical_numeric'
  | 'policy_governance'
  | 'scientific_health'
  | 'economic_financial'
  | 'environmental_energy'
  | 'historical_event'
  | 'causal_assertion'
  | 'general_factual';

export interface ClaimExtractionProvenance {
  method: 'deterministic_rule_based';
  extractorVersion: string;
  extractedAt: string;
  sourceInputHashSha256: string;
  preservedVerbatim: boolean;
}

export interface TemporalContext {
  years: number[];
  rawExpressions: string[];
  isRelativeCurrent: boolean;
  rangeStartYear: number | null;
  rangeEndYear: number | null;
}

export interface GeographicContext {
  countries: string[];
  regions: string[];
  isGlobalScope: boolean;
}

export interface ExtractedClaim {
  /** Stable UUIDv7 identifier */
  id: string;
  /** Exact verbatim original claim text */
  originalText: string;
  /** Normalized form preserving meaning (NFC, digit/whitespace/punctuation normalized) */
  normalizedText: string;
  language: Language;
  category: ClaimCategory;
  subject: string | null;
  predicate: string | null;
  object: string | null;
  numericMentions: string[];
  temporalContext: TemporalContext;
  geographicContext: GeographicContext;
  provenance: ClaimExtractionProvenance;
}

export interface EvidenceSourceProvenance {
  provider: EvidenceProviderId;
  retrievalChannel: RetrievalChannel;
  retrievedAt: string;
  queryExecuted: string | null;
  originalUrl: string;
  isInternalCorpus: boolean;
  corpusDocumentId?: string | null;
  corpusFetchedAt?: string | null;
  doiVerificationNote?: string | null;
}

export interface NormalizedEvidence {
  /** Stable UUIDv7 identifier */
  id: string;
  /** Human-readable citation ref within report, e.g. "S1" */
  sourceRefId: string;
  provider: EvidenceProviderId;
  channel: RetrievalChannel;
  title: string;
  publisher: string | null;
  authors: string[];
  publicationDate: string | null;
  url: string;
  domain: string;
  doi: string | null;
  documentType: string;
  categoryHint: SourceCategory;
  language: Language | 'mixed' | 'unknown';
  retrievedAt: string;
  excerpt: string;
  contentAccessLevel: ContentAccessLevel;
  evidenceNature: EvidenceNature;
  studyType: StudyType;
  verificationStatus: VerificationStatus;
  verificationNote: string | null;
  isRetracted: boolean;
  hasCorrectionNotice: boolean;
  supportingReferencesCount: number | null;
  citationCount: number | null;
  provenance: EvidenceSourceProvenance;
  rawReliabilityTier: ReliabilityTier;
  rawLimitations: string[];
}

export type CredibilityBand = 'high' | 'moderate' | 'limited' | 'low' | 'very_low';

export interface SourceCredibilityDimension {
  factor: string;
  rating: CredibilityBand | 'retracted' | 'unverified' | 'not_applicable';
  detail: string;
}

export interface SourceCredibilityAssessment {
  evidenceId: string;
  sourceRefId: string;
  overallTier: CredibilityBand;
  /** Heuristic structural indicator (0–100), NOT a calibrated statistical probability */
  structuralIndicator: number;
  dimensions: {
    publisherIdentity: SourceCredibilityDimension;
    sourceTypePrimaryVsSecondary: SourceCredibilityDimension;
    editorialAndPeerReview: SourceCredibilityDimension;
    publicationRecency: SourceCredibilityDimension;
    authorAttribution: SourceCredibilityDimension;
    supportingReferences: SourceCredibilityDimension;
    correctionsAndRetractions: SourceCredibilityDimension;
  };
  warnings: string[];
  rationale: string;
  limitations: string[];
  doesNotRelyOnPopularityOrRank: true;
  doesNotAutoTrustInstitutionalLabel: true;
}

export type ClaimAlignment =
  | 'supports'
  | 'refutes'
  | 'partial_support'
  | 'neutral_context'
  | 'insufficient_overlap';

export interface EvidenceRelevanceMatch {
  evidenceId: string;
  sourceRefId: string;
  semanticSimilarity: number;
  entityOverlap: number;
  sharedEntities: string[];
  sharedNumbers: string[];
  dateConsistency: 'consistent' | 'partial_overlap' | 'divergent' | 'undated';
  geographicConsistency: 'consistent' | 'different_region' | 'global_vs_local' | 'unspecified';
  claimAlignment: ClaimAlignment;
  alignmentReason: string;
  clusterId: string;
  isIndependentLead: boolean;
  duplicateOfEvidenceId: string | null;
}

export interface IndependenceCluster {
  clusterId: string;
  leadEvidenceId: string;
  memberEvidenceIds: string[];
  memberSourceRefIds: string[];
  reason: string;
}

export type ContradictionKind =
  | 'direct_contradiction'
  | 'partial_contradiction'
  | 'temporal_disagreement'
  | 'geographic_disagreement'
  | 'unsupported_assertion'
  | 'missing_evidence';

export interface ContradictionFinding {
  id: string;
  kind: ContradictionKind;
  severity: 'high' | 'moderate' | 'low';
  /** True when difference stems from timeframe/region/scope rather than direct factual conflict */
  isScopeDifference: boolean;
  evidenceIds: string[];
  sourceRefIds: string[];
  explanation: string;
}

export type VerificationOutcomeStatus =
  | 'Supported'
  | 'Refuted'
  | 'Mixed Evidence'
  | 'Insufficient Evidence'
  | 'Unverifiable';

export type UncertaintyLevel = 'low' | 'moderate' | 'high' | 'very_high';

export interface SeparateConfidenceDimension {
  level: 'high' | 'moderate' | 'low' | 'very_low';
  /** Transparent heuristic indicator (0–100), explicitly NOT a calibrated probability */
  heuristicIndicator: number;
  summary: string;
}

export interface ConfidenceAndUncertainty {
  /** Separate Phase 2 semantic relevance indicator (heuristic, NOT calibrated probability) */
  semanticRelevance?: SeparateConfidenceDimension;
  /** Separate Phase 2 NLI entailment summary (heuristic/model-grounded, NOT calibrated probability) */
  entailmentAssessment?: SeparateConfidenceDimension & {
    entailmentCount: number;
    contradictionCount: number;
    neutralCount: number;
    insufficientContextCount: number;
    providerUsed: string | null;
    providerStatus: ReasoningProviderStatus;
  };
  sourceCredibility: SeparateConfidenceDimension;
  evidenceRelevance: SeparateConfidenceDimension;
  evidenceIndependence: SeparateConfidenceDimension & {
    independentClusterCount: number;
    totalEvidenceCount: number;
  };
  claimSupport: SeparateConfidenceDimension & {
    supportingIndependentCount: number;
    contradictingIndependentCount: number;
    partialIndependentCount: number;
  };
  overallUncertainty: {
    level: UncertaintyLevel;
    factors: string[];
    summary: string;
  };
  isStatisticallyCalibratedProbability: false;
  methodologyNote: string;
}

export interface ProvenanceChainRecord {
  originalClaim: string;
  extractedClaimId: string;
  extractedClaimNormalized: string;
  links: Array<{
    evidenceId: string;
    sourceRefId: string;
    provider: EvidenceProviderId;
    url: string;
    title: string;
    excerpt: string;
    alignment: ClaimAlignment;
    credibilityTier: CredibilityBand;
    isIndependentLead: boolean;
    reasoning: string;
  }>;
  finalOutcome: VerificationOutcomeStatus;
}

export interface VerifiedCitationRecord {
  sourceRefId: string;
  evidenceId: string;
  title: string;
  authors: string[];
  publisher: string | null;
  publicationDate: string | null;
  url: string;
  doi: string | null;
  provider: EvidenceProviderId;
  retrievedAt: string;
  verificationStatus: VerificationStatus;
}

export interface ProviderCollectionStatus {
  provider: EvidenceProviderId;
  channel: RetrievalChannel;
  status: 'ok' | 'empty' | 'rate_limited' | 'unavailable' | 'auth_error' | 'skipped' | 'error';
  retrievedCount: number;
  durationMs: number;
  note?: string;
}

// ── Phase 2: Semantic Evidence Reasoning Types ────────────────────────────────

export type SemanticRelationship =
  | 'direct_support'
  | 'partial_support'
  | 'direct_contradiction'
  | 'partial_contradiction'
  | 'contextual_relevance'
  | 'irrelevant';

export type EntailmentLabel =
  | 'entailment'
  | 'contradiction'
  | 'neutral'
  | 'insufficient_context';

export type LanguagePairTag =
  | 'bn-bn'
  | 'en-en'
  | 'bn-en'
  | 'en-bn'
  | 'mixed';

export type ReasoningProviderStatus =
  | 'ok'
  | 'unavailable'
  | 'disabled'
  | 'failed'
  | 'skipped_no_evidence';

export type ScopeDifferenceDimension =
  | 'time'
  | 'location'
  | 'population'
  | 'definition'
  | 'unit'
  | 'scope';

export interface NumericValueWithUnit {
  raw: string;
  value: number;
  unit: string | null;
}

export interface ClaimEvidenceContextAnalysis {
  evidenceId: string;
  sourceRefId: string;
  temporal: {
    claimYears: number[];
    evidenceYears: number[];
    claimRelativeCurrent: boolean;
    evidenceRelativeCurrent: boolean;
    status: 'aligned' | 'partial_overlap' | 'different_timeframe' | 'unspecified';
    detail: string;
  };
  geographic: {
    claimCountries: string[];
    evidenceCountries: string[];
    claimRegions: string[];
    evidenceRegions: string[];
    status: 'aligned' | 'global_vs_local' | 'different_location' | 'unspecified';
    detail: string;
  };
  entities: {
    claimEntities: string[];
    evidenceEntities: string[];
    sharedEntities: string[];
    overlapRatio: number;
  };
  numbers: {
    claimNumbers: NumericValueWithUnit[];
    evidenceNumbers: NumericValueWithUnit[];
    matched: Array<{ claimRaw: string; evidenceRaw: string; unit: string | null }>;
    discrepancies: Array<{
      claimRaw: string;
      evidenceRaw: string;
      reason: string;
      isUnitMismatch: boolean;
    }>;
  };
  units: {
    claimUnits: string[];
    evidenceUnits: string[];
    hasUnitMismatch: boolean;
  };
  comparisons: {
    claimMarkers: string[];
    evidenceMarkers: string[];
    hasComparativeDifference: boolean;
  };
  qualifications: {
    claimQualifiers: string[];
    evidenceQualifiers: string[];
    evidenceIsHedged: boolean;
  };
  negation: {
    claimNegated: boolean;
    evidenceNegated: boolean;
    claimNegationMarkers: string[];
    evidenceNegationMarkers: string[];
    hasPolarityInversion: boolean;
  };
  attribution: {
    evidenceHasAttribution: boolean;
    markers: string[];
    isSecondaryAttributedClaim: boolean;
  };
  population: {
    claimMarkers: string[];
    evidenceMarkers: string[];
    hasPopulationMismatch: boolean;
  };
  definitions: {
    claimMarkers: string[];
    evidenceMarkers: string[];
    hasDefinitionDifference: boolean;
  };
  scopeDifferences: Array<{
    dimension: ScopeDifferenceDimension;
    explanation: string;
  }>;
  isGenuineConflictLikely: boolean;
}

export interface SemanticEvidenceAssessment {
  evidenceId: string;
  sourceRefId: string;
  languagePair: LanguagePairTag;
  originalClaimText: string;
  originalEvidenceExcerpt: string;
  topicalSimilarity: number;
  factualSupportIndicator: number;
  semanticRelationship: SemanticRelationship;
  reason: string;
  /** True when topical similarity is high enough to look related, yet lacks factual support */
  isTopicalOnlyWithoutSupport: boolean;
  context: ClaimEvidenceContextAnalysis;
  clusterId: string;
  isIndependentLead: boolean;
}

export interface EntailmentJudgment {
  evidenceId: string;
  sourceRefId: string;
  label: EntailmentLabel;
  /** Optional provider confidence indicator (0–1), strictly uncalibrated */
  modelConfidenceIndicator: number | null;
  rationale: string;
  citedEvidenceIds: string[];
  citedSpanQuote: string | null;
  scopeNote: string | null;
  source: 'provider_nli' | 'deterministic_fallback';
  isStatisticallyCalibratedProbability: false;
}

export interface ReasoningConclusionItem {
  evidenceId: string;
  sourceRefId: string;
  relationship: SemanticRelationship;
  entailmentLabel: EntailmentLabel;
  reasoning: string;
  originalExcerpt: string;
  isIndependentLead: boolean;
  clusterId: string;
}

export interface SemanticReasoningSummary {
  enabled: boolean;
  providerStatus: ReasoningProviderStatus;
  providerId: string | null;
  modelUsed: string | null;
  sanitizedErrorNote: string | null;
  languagePairsAnalyzed: LanguagePairTag[];
  assessments: SemanticEvidenceAssessment[];
  entailments: EntailmentJudgment[];
  supportingReasoning: ReasoningConclusionItem[];
  contradictingReasoning: ReasoningConclusionItem[];
  contextualDifferences: Array<{
    evidenceId: string;
    sourceRefId: string;
    dimensions: ScopeDifferenceDimension[];
    explanation: string;
  }>;
  rejectedHallucinatedCitations: Array<{
    rawId: string;
    reason: string;
  }>;
  summaryText: string;
  limitations: string[];
  isStatisticallyCalibratedProbability: false;
}

export interface EvidenceIntelligenceReport {
  id: string;
  createdAt: string;
  reportLanguage: Language;
  detectedLanguage: Language;
  claim: ExtractedClaim;
  verificationStatus: VerificationOutcomeStatus;
  verificationRationale: string;
  supportingEvidence: Array<{
    evidence: NormalizedEvidence;
    match: EvidenceRelevanceMatch;
    credibility: SourceCredibilityAssessment;
  }>;
  contradictingEvidence: Array<{
    evidence: NormalizedEvidence;
    match: EvidenceRelevanceMatch;
    credibility: SourceCredibilityAssessment;
  }>;
  contextualEvidence: Array<{
    evidence: NormalizedEvidence;
    match: EvidenceRelevanceMatch;
    credibility: SourceCredibilityAssessment;
  }>;
  sourceAssessments: SourceCredibilityAssessment[];
  matches: EvidenceRelevanceMatch[];
  independenceClusters: IndependenceCluster[];
  contradictions: ContradictionFinding[];
  confidence: ConfidenceAndUncertainty;
  provenance: ProvenanceChainRecord;
  citations: VerifiedCitationRecord[];
  providerStatuses: ProviderCollectionStatus[];
  methodology: string;
  limitations: string[];
  /** Phase 2 semantic evidence reasoning analysis (additive) */
  semanticReasoning?: SemanticReasoningSummary;
  /** Compatible representation for existing history/report consumers */
  legacyReport: InvestigationReport;
}
