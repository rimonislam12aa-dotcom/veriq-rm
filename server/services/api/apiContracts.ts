import type { InvestigationReport, Language } from '../../../src/types/veriq.js';
import {
  EVIDENCE_VERIFICATION_ENGINE_VERSION,
  type VerificationCoreInput,
} from '../evidence/evidenceVerificationCore.js';
import type {
  EvidenceIntelligenceReport,
  EvidenceProviderId,
} from '../evidence/types.js';

export { EVIDENCE_VERIFICATION_ENGINE_VERSION };

export const EVIDENCE_API_SCHEMA_VERSION = '1.0' as const;

export type EvidenceExecutionMode = 'sync' | 'async' | 'auto';

export type EvidenceVerificationEngineVersion = typeof EVIDENCE_VERIFICATION_ENGINE_VERSION;

/**
 * Reusable input contract for the Dedicated Evidence Verification API.
 * Compatible with `EvidenceVerificationCore` (`VerificationCoreInput`) while keeping
 * transport/lifecycle options (such as `executionMode` and `persistHistory`) explicit.
 */
export interface EvidenceVerificationRequest {
  claim: string;
  language?: Language;
  uiLanguage?: Language;
  executionMode?: EvidenceExecutionMode;
  providers?: EvidenceProviderId[];
  includeCorpus?: boolean;
  verifyDois?: boolean;
  enableSemanticReasoning?: boolean;
  maxResultsPerProvider?: number;
  maxTotalCandidates?: number;
  persistHistory?: boolean;
}

/**
 * Normalized request contract produced after strict validation and safe defaults.
 */
export interface NormalizedEvidenceVerificationRequest
  extends Omit<
    EvidenceVerificationRequest,
    | 'executionMode'
    | 'includeCorpus'
    | 'verifyDois'
    | 'enableSemanticReasoning'
    | 'maxResultsPerProvider'
    | 'maxTotalCandidates'
    | 'persistHistory'
  > {
  executionMode: EvidenceExecutionMode;
  includeCorpus: boolean;
  verifyDois: boolean;
  enableSemanticReasoning: boolean;
  maxResultsPerProvider: number;
  maxTotalCandidates: number;
  persistHistory: boolean;
}

/**
 * Standardized metadata attached to Dedicated Evidence Verification API responses.
 * Explicitly declares `isStatisticallyCalibratedProbability: false` to match the
 * underlying heuristic/evidence engine contract.
 */
export interface EvidenceVerificationMeta {
  requestId: string;
  correlationId: string;
  apiVersion: typeof EVIDENCE_API_SCHEMA_VERSION;
  engineVersion: EvidenceVerificationEngineVersion;
  executionMode: EvidenceExecutionMode;
  timestamp: string;
  durationMs: number;
  sourceCount?: number;
  independentClusterCount?: number;
  isStatisticallyCalibratedProbability: false;
}

/**
 * Synchronous verification completion response contract.
 */
export interface EvidenceVerificationSyncResponse {
  ok: true;
  mode: 'sync';
  status: 'completed';
  data: EvidenceIntelligenceReport;
  meta: EvidenceVerificationMeta;
}

/**
 * Asynchronous verification accepted/queued response contract.
 */
export interface EvidenceVerificationAsyncResponse {
  ok: true;
  mode: 'async';
  status: 'queued' | 'running';
  jobId: string;
  statusUrl: string;
  pollAfterMs: number;
  meta: EvidenceVerificationMeta;
}

export type EvidenceVerificationResponse =
  | EvidenceVerificationSyncResponse
  | EvidenceVerificationAsyncResponse;

export interface EvidenceVerificationErrorIssue {
  field: string;
  message: string;
  code: string;
}

/**
 * Standardized, redacted error response contract for Dedicated Evidence Verification API.
 */
export interface EvidenceVerificationErrorResponse {
  ok: false;
  code: string;
  message: string;
  correlationId: string;
  requestId?: string;
  timestamp: string;
  details?: EvidenceVerificationErrorIssue[];
}

/**
 * Converts a validated API request DTO into the transport-independent
 * `VerificationCoreInput` expected by `EvidenceVerificationCore`.
 */
export function toVerificationCoreInput(
  request: NormalizedEvidenceVerificationRequest
): VerificationCoreInput {
  return {
    claim: request.claim,
    ...(request.language ? { language: request.language } : {}),
    ...(request.uiLanguage ? { uiLanguage: request.uiLanguage } : {}),
    options: {
      ...(request.providers ? { providers: request.providers } : {}),
      includeCorpus: request.includeCorpus,
      verifyDois: request.verifyDois,
      enableSemanticReasoning: request.enableSemanticReasoning,
      maxResultsPerProvider: request.maxResultsPerProvider,
      maxTotalCandidates: request.maxTotalCandidates,
    },
  };
}

/**
 * Sanitized persisted verification record returned by `GET /api/v1/evidence/verify/:id`.
 * Reuses VERIQ's existing `investigation_history` storage model without exposing internal
 * database identifiers, session tokens, or ownership keys.
 */
export interface EvidenceVerificationRecord {
  id: string;
  query: string;
  language: Language;
  createdAt: string;
  assessment?: InvestigationReport['assessment'];
  sourceCount: number;
  report: InvestigationReport;
  engineVersion: EvidenceVerificationEngineVersion;
  isStatisticallyCalibratedProbability: false;
}

/**
 * Standardized envelope response for `GET /api/v1/evidence/verify/:id`.
 */
export interface EvidenceVerificationRetrievalResponse {
  ok: true;
  data: EvidenceVerificationRecord;
  meta: {
    correlationId: string;
    timestamp: string;
    apiVersion: typeof EVIDENCE_API_SCHEMA_VERSION;
    durationMs: number;
    engineVersion: EvidenceVerificationEngineVersion;
    isStatisticallyCalibratedProbability: false;
  };
}

export type EvidenceHealthStatus = 'ok' | 'degraded';

export interface EvidenceHealthDependencyStatus {
  status: 'ok' | 'degraded' | 'unconfigured' | 'unavailable';
  required: boolean;
}

/**
 * Non-secret, predictable health payload returned by `GET /api/v1/evidence/health`.
 * Never exposes DSNs, credentials, hostnames, secrets, or stack traces.
 */
export interface EvidenceHealthResponse {
  status: EvidenceHealthStatus;
  apiVersion: typeof EVIDENCE_API_SCHEMA_VERSION;
  engineVersion: EvidenceVerificationEngineVersion;
  timestamp: string;
  dependencies: {
    evidenceEngine: EvidenceHealthDependencyStatus;
    evidenceStore: EvidenceHealthDependencyStatus;
    sessionLifecycle: EvidenceHealthDependencyStatus;
    auditService: EvidenceHealthDependencyStatus;
    eventService: EvidenceHealthDependencyStatus;
  };
}

