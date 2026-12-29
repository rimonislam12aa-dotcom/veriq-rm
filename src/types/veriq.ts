export type Language = 'bn' | 'en';

export type AssessmentLabel =
  | 'Strongly Supported'
  | 'Partially Supported'
  | 'Mixed Evidence'
  | 'Not Sufficiently Supported'
  | 'Contradicted by Available Evidence';

export type SourceCategory =
  | 'Government & Official'
  | 'Academic & Scientific'
  | 'International Organization'
  | 'Reputable Journalism'
  | 'Policy & Think Tank'
  | 'Other Web Source';

export type ReliabilityTier =
  | 'priority_1_primary'
  | 'priority_2_research'
  | 'priority_3_journalism'
  | 'priority_4_other';

export type VerificationStatus =
  | 'verified_metadata'
  | 'metadata_mismatch'
  | 'unverified'
  | 'verification_failed';

export type ContentAccessLevel =
  | 'Full Text Reviewed'
  | 'Abstract Reviewed'
  | 'Metadata Only'
  | 'Snippet Only'
  | 'Source Unavailable'
  | 'Verification Failed';

export type EvidenceNature =
  | 'primary_evidence'
  | 'secondary_reporting'
  | 'official_dataset'
  | 'encyclopedic_reference'
  | 'indexed_archive';

export type StudyType =
  | 'systematic_review'
  | 'meta_analysis'
  | 'experimental_study'
  | 'observational_study'
  | 'theoretical_model'
  | 'official_statement'
  | 'dataset_indicator'
  | 'news_report'
  | 'general_reference';

export type EvidenceClassification =
  | 'Strong Evidence'
  | 'Moderate Evidence'
  | 'Limited Evidence'
  | 'Insufficient Evidence'
  | 'Conflicting Evidence';

export interface VerifiedSource {
  id: string; // e.g., "S1"
  originalTitle: string;
  url: string;
  domain: string;
  category: SourceCategory;
  publicationDate: string | null;
  relevantFinding: string;
  authorityAssessment: string;
  methodologyNote: string;
  evidenceRole: 'supporting' | 'contradicting' | 'mixed' | 'context';
  publisher?: string;
  doi?: string | null;
  authors?: string[];
  reliabilityTier?: ReliabilityTier;
  verificationStatus?: VerificationStatus;
  verificationNote?: string;
  contentAccessLevel?: ContentAccessLevel;
  evidenceNature?: EvidenceNature;
  studyType?: StudyType;
  limitations?: string[];
}

export interface EvidenceItem {
  id: string;
  claim: string;
  sourceFinding: string;
  interpretation: string;
  sourceIds: string[];
  directness?: 'direct' | 'indirect';
}

export interface EvidenceMapNode {
  id: string;
  type: 'main_claim' | 'supporting' | 'contradicting' | 'research' | 'unresolved';
  label: string;
  summary: string;
  sourceIds: string[];
}

export interface EvidenceMapEdge {
  from: string;
  to: string;
  relation: 'supports' | 'contradicts' | 'qualifies' | 'investigates' | 'gap';
  label: string;
}

export interface InvestigationStepTrace {
  step: number;
  title: string;
  summary: string;
}

export type EvidenceOutcomeStatus =
  | 'Supported'
  | 'Refuted'
  | 'Mixed Evidence'
  | 'Insufficient Evidence'
  | 'Unverifiable';

export type EvidencePipelineMode =
  | 'evidence_intelligence_v1'
  | 'gemini_with_evidence_intelligence'
  | 'deterministic_fallback';

/**
 * Compact, backward-compatible Evidence Intelligence summary attached optionally to
 * InvestigationReport so Phase 1–3 verification outcomes, independence clusters, and
 * fallback diagnostics survive existing history persistence under the 250 KB cap.
 * All indicators are heuristic structural metadata, NOT calibrated probabilities.
 */
export interface EvidenceIntelligenceSummary {
  verificationStatus: EvidenceOutcomeStatus;
  independentClusterCount: number;
  totalEvidenceCount: number;
  supportingIndependentCount: number;
  contradictingIndependentCount: number;
  partialIndependentCount: number;
  contradictionCount: number;
  scopeDifferenceCount: number;
  rejectedCitationCount: number;
  credibilityLevel: 'high' | 'moderate' | 'low' | 'very_low';
  uncertaintyLevel: 'low' | 'moderate' | 'high' | 'very_high';
  semanticProviderStatus?: 'ok' | 'unavailable' | 'disabled' | 'failed' | 'skipped_no_evidence';
  semanticProviderUsed?: string | null;
  semanticSummary?: string;
  pipelineMode: EvidencePipelineMode;
  fallbackUsed: boolean;
  fallbackReason?: string;
  unavailableProviders?: string[];
  correlationId?: string;
  isStatisticallyCalibratedProbability: false;
}

export interface InvestigationReport {
  id: string;
  query: string;
  detectedLanguage: Language;
  reportLanguage: Language;
  createdAt: string;
  searchQueriesExecuted: string[];
  questionAnalysis: {
    mainClaim: string;
    context: string;
    subtopics: string[];
  };
  assessment: AssessmentLabel;
  evidenceClassification?: EvidenceClassification;
  assessmentRationale: string;
  sections: {
    directAnswer: string;
    supportingEvidence: EvidenceItem[];
    contradictingEvidence: EvidenceItem[];
    sourceAnalysis: VerifiedSource[];
    evidenceAssessment: {
      strength: string;
      limitations: string;
      sourceIndependence: string;
      agreementAndDisagreement: string;
      unresolvedQuestions: string[];
    };
    finalAssessment: string;
  };
  evidenceMap: {
    nodes: EvidenceMapNode[];
    edges: EvidenceMapEdge[];
  };
  processTrace: InvestigationStepTrace[];
  /** Optional compact Phase 1–3 Evidence Intelligence & fallback summary (additive) */
  evidenceIntelligence?: EvidenceIntelligenceSummary;
}

export interface SearchSourceItem {
  id: string;
  originalTitle: string;
  url: string;
  domain: string;
  category: SourceCategory;
  publicationDate: string | null;
  snippet: string;
  relevanceNote: string;
  publisher?: string;
  doi?: string | null;
  reliabilityTier?: ReliabilityTier;
  verificationStatus?: VerificationStatus;
  contentAccessLevel?: ContentAccessLevel;
}

export interface WebSearchResponse {
  id: string;
  query: string;
  detectedLanguage: Language;
  responseLanguage: Language;
  createdAt: string;
  searchQueriesExecuted: string[];
  overview: string;
  keyTakeaways: string[];
  sources: SearchSourceItem[];
}

export interface AssistantMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  sourceIdsCited?: string[];
  additionalSources?: VerifiedSource[];
  timestamp: string;
}

export interface HistoryEntry {
  id: string;
  type: 'investigation' | 'search';
  query: string;
  language: Language;
  createdAt: string;
  assessment?: AssessmentLabel;
  sourceCount: number;
  report?: InvestigationReport;
  searchResult?: WebSearchResponse;
}

export interface HealthStatus {
  ok: boolean;
  status?: 'ok' | 'degraded';
  backend?: 'sqlite' | 'postgres';
  corpusBackend?: 'sqlite' | 'postgres';
  corpusHealthy?: boolean;
  adminStoreBackend?: 'sqlite' | 'postgres';
  adminStoreHealthy?: boolean;
  postgresConfigured?: boolean;
  postgresHealthy?: boolean | null;
  message?: string;
  timestamp?: string;
  searchConfigured: boolean;
  adminAuthConfigured?: boolean;
  crawlerWorkerRemoteConfigured?: boolean;
  provider: string;
  model: string;
  searchModel?: string;
  geminiGroundingEnabled?: boolean;
}

export type ChatThreadStatus = 'active' | 'archived';

export type ChatMessageRole = 'user' | 'assistant';

export type ChatMessageType = 'search' | 'investigation' | 'followup';

export interface ConversationTurnContext {
  role: ChatMessageRole;
  content: string;
  messageType: ChatMessageType;
  createdAt: string;
}

export interface ChatThread {
  id: string;
  sessionId?: string;
  title: string;
  createdAt: string;
  updatedAt: string;
  lastMessageAt: string;
  status: ChatThreadStatus;
  messageCount?: number;
  isLegacy?: boolean;
}

export interface ChatMessageResponseReference {
  kind: 'search' | 'investigation';
  id: string;
  assessment?: AssessmentLabel;
  sourceCount?: number;
  report?: InvestigationReport;
  searchResult?: WebSearchResponse;
}

export interface ChatMessage {
  id: string;
  threadId: string;
  seq: number;
  role: ChatMessageRole;
  content: string;
  messageType: ChatMessageType;
  createdAt: string;
  clientRequestId?: string | null;
  metadata?: Record<string, unknown>;
  responseReference?: ChatMessageResponseReference | null;
}

export interface ChatThreadWithMessages {
  thread: ChatThread;
  messages: ChatMessage[];
}

