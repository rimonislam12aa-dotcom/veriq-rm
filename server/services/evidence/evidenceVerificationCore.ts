import crypto from 'node:crypto';
import type { Language } from '../../../src/types/veriq.js';
import type { RawRetrievedCandidate } from '../../searchQuality.js';
import { generateUuidV7 } from '../idGenerator.js';
import { extractStructuredClaim } from './claimExtractor.js';
import { assessSourceCredibility } from './credibilityAssessor.js';
import { detectContradictions, matchEvidenceToClaim } from './crossSourceAnalyzer.js';
import type { EntailmentProviderAdapter } from './entailmentEngine.js';
import {
  createEvidenceCollectorService,
  type CollectEvidenceOptions,
  type EvidenceCollectorService,
  type EvidenceProviderAdapters,
} from './evidenceCollector.js';
import { normalizeEvidenceBatch } from './evidenceNormalizer.js';
import {
  createReasoningOrchestrator,
  type ReasoningOrchestrator,
} from './reasoningOrchestrator.js';
import { buildEvidenceIntelligenceReport } from './reportGenerator.js';
import type {
  EvidenceIntelligenceReport,
  ExtractedClaim,
  ProviderCollectionStatus,
  ReasoningProviderStatus,
} from './types.js';
import { evaluateVerificationOutcome } from './verificationEngine.js';

export const EVIDENCE_VERIFICATION_ENGINE_VERSION = 'evidence_intelligence_v1';

export type VerificationCallerKind = 'web_session' | 'api_key' | 'service' | 'system';

/**
 * Transport-independent execution context passed into EvidenceVerificationCore.
 * Contains no Express Request/Response objects, cookies, or browser storage state.
 */
export interface VerificationRequestContext {
  requestId: string;
  correlationId: string;
  callerKind: VerificationCallerKind;
  callerId: string;
  tenantId?: string;
  idempotencyKey?: string;
  abortSignal?: AbortSignal;
}

export interface VerificationExecutionOptions extends CollectEvidenceOptions {
  referenceYear?: number;
  enableSemanticReasoning?: boolean;
}

export interface VerificationCoreInput {
  claim: string;
  language?: Language;
  uiLanguage?: Language;
  options?: VerificationExecutionOptions;
}

export interface VerificationCoreMetadata {
  requestId: string;
  correlationId: string;
  callerKind: VerificationCallerKind;
  callerId: string;
  tenantId?: string;
  idempotencyKey?: string;
  engineVersion: string;
  durationMs: number;
  claimSha256: string;
  queryExecuted: string;
  sourceCount: number;
  independentClusterCount: number;
  providerStatuses: ProviderCollectionStatus[];
  semanticProviderStatus: ReasoningProviderStatus | null;
  semanticModelUsed: string | null;
}

export interface VerificationCoreResult {
  report: EvidenceIntelligenceReport;
  metadata: VerificationCoreMetadata;
}

export interface VerifyFromCandidatesOptions {
  language?: Language;
  uiLanguage?: Language;
  queryExecuted?: string;
  providerStatuses?: ProviderCollectionStatus[];
  referenceYear?: number;
  retrievedAt?: string;
  reportId?: string;
  createdAt?: string;
}

export interface VerifyFromCandidatesAsyncOptions extends VerifyFromCandidatesOptions {
  enableSemanticReasoning?: boolean;
}

export interface EvidenceVerificationCoreDependencies {
  collector?: EvidenceCollectorService;
  providerAdapters?: EvidenceProviderAdapters;
  reasoningOrchestrator?: ReasoningOrchestrator;
  entailmentAdapter?: EntailmentProviderAdapter;
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function createAbortError(message = 'VERIFICATION_ABORTED'): Error {
  const err = new Error(message);
  err.name = 'AbortError';
  return err;
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    const reason = signal.reason;
    if (reason instanceof Error) {
      throw reason;
    }
    throw createAbortError(
      typeof reason === 'string' && reason.trim() ? reason.trim() : 'VERIFICATION_ABORTED'
    );
  }
}

export function normalizeVerificationContext(
  context?: Partial<VerificationRequestContext>
): VerificationRequestContext {
  const requestId = context?.requestId?.trim() || generateUuidV7();
  const correlationId = context?.correlationId?.trim() || generateUuidV7();
  const callerKind: VerificationCallerKind = context?.callerKind ?? 'system';
  const callerId = context?.callerId?.trim() || 'system';
  return {
    requestId,
    correlationId,
    callerKind,
    callerId,
    ...(context?.tenantId ? { tenantId: context.tenantId } : {}),
    ...(context?.idempotencyKey ? { idempotencyKey: context.idempotencyKey } : {}),
    ...(context?.abortSignal ? { abortSignal: context.abortSignal } : {}),
  };
}

/**
 * Transport-independent Evidence Verification Core.
 *
 * Accepts plain DTO input and returns plain data results without importing Express,
 * mutating HTTP headers, reading cookies/localStorage, or requiring an HTTP lifecycle.
 * Designed for direct reuse by web adapters, dedicated REST APIs, mobile clients,
 * developer APIs, and background workers.
 */
export class EvidenceVerificationCore {
  public readonly collector: EvidenceCollectorService;
  public readonly reasoningOrchestrator: ReasoningOrchestrator;

  constructor(deps?: EvidenceVerificationCoreDependencies) {
    this.collector =
      deps?.collector ?? createEvidenceCollectorService(deps?.providerAdapters);
    this.reasoningOrchestrator =
      deps?.reasoningOrchestrator ??
      createReasoningOrchestrator({ entailmentAdapter: deps?.entailmentAdapter });
  }

  public extractClaim(
    claimText: string,
    options?: { language?: Language; id?: string; nowIso?: string }
  ): ExtractedClaim {
    return extractStructuredClaim(claimText, options);
  }

  /**
   * Pure deterministic verification pipeline operating on already-retrieved raw candidates.
   * Useful for offline verification, replay audits, and unit testing without live network calls.
   */
  public verifyFromCandidates(
    claimText: string,
    rawCandidates: RawRetrievedCandidate[],
    options?: VerifyFromCandidatesOptions
  ): EvidenceIntelligenceReport {
    const claim = extractStructuredClaim(claimText, {
      language: options?.language,
    });
    const reportLanguage: Language = options?.uiLanguage ?? claim.language;
    const queryExecuted = options?.queryExecuted ?? claim.normalizedText;
    const retrievedAt = options?.retrievedAt ?? new Date().toISOString();

    const evidenceList = normalizeEvidenceBatch(rawCandidates, {
      queryExecuted,
      retrievedAt,
    });

    const credibilityAssessments = evidenceList.map((ev) =>
      assessSourceCredibility(ev, claim, options?.referenceYear)
    );

    const { matches, clusters } = matchEvidenceToClaim(claim, evidenceList);
    const contradictions = detectContradictions(claim, evidenceList, matches);
    const evaluation = evaluateVerificationOutcome(
      claim,
      evidenceList,
      credibilityAssessments,
      matches,
      clusters,
      contradictions
    );

    return buildEvidenceIntelligenceReport({
      id: options?.reportId ?? generateUuidV7(),
      createdAt: options?.createdAt ?? new Date().toISOString(),
      reportLanguage,
      claim,
      evidenceList,
      credibilityAssessments,
      matches,
      clusters,
      contradictions,
      evaluation,
      providerStatuses: options?.providerStatuses ?? [],
      queryExecuted,
    });
  }

  /**
   * End-to-end verification pipeline over already-retrieved raw candidates with
   * context analysis, bilingual semantic matching, and optional NLI entailment.
   */
  public async verifyFromCandidatesAsync(
    claimText: string,
    rawCandidates: RawRetrievedCandidate[],
    options?: VerifyFromCandidatesAsyncOptions
  ): Promise<EvidenceIntelligenceReport> {
    const claim = extractStructuredClaim(claimText, {
      language: options?.language,
    });
    const reportLanguage: Language = options?.uiLanguage ?? claim.language;
    const queryExecuted = options?.queryExecuted ?? claim.normalizedText;
    const retrievedAt = options?.retrievedAt ?? new Date().toISOString();

    const evidenceList = normalizeEvidenceBatch(rawCandidates, {
      queryExecuted,
      retrievedAt,
    });

    const credibilityAssessments = evidenceList.map((ev) =>
      assessSourceCredibility(ev, claim, options?.referenceYear)
    );

    const { matches, clusters } = matchEvidenceToClaim(claim, evidenceList);
    const contradictions = detectContradictions(claim, evidenceList, matches);
    const semanticReasoning = await this.reasoningOrchestrator.run(
      claim,
      evidenceList,
      matches,
      {
        reportLanguage,
        enableNliProvider: options?.enableSemanticReasoning,
      }
    );
    const evaluation = evaluateVerificationOutcome(
      claim,
      evidenceList,
      credibilityAssessments,
      matches,
      clusters,
      contradictions,
      semanticReasoning
    );

    return buildEvidenceIntelligenceReport({
      id: options?.reportId ?? generateUuidV7(),
      createdAt: options?.createdAt ?? new Date().toISOString(),
      reportLanguage,
      claim,
      evidenceList,
      credibilityAssessments,
      matches,
      clusters,
      contradictions,
      evaluation,
      providerStatuses: options?.providerStatuses ?? [],
      queryExecuted,
      semanticReasoning,
    });
  }

  /**
   * Executes the complete transport-independent verification pipeline:
   *   Claim Extraction -> Evidence Collection -> Normalization -> Credibility Assessment
   *   -> Cross-Source Matching & Independence Clustering -> Contradiction Detection
   *   -> Semantic/Context/NLI Reasoning -> Verification Outcome -> Bilingual Report
   */
  public async verify(
    input: VerificationCoreInput,
    context?: Partial<VerificationRequestContext>
  ): Promise<VerificationCoreResult> {
    const startedMs = Date.now();
    const ctx = normalizeVerificationContext(context);
    throwIfAborted(ctx.abortSignal);

    const claim = extractStructuredClaim(input.claim, {
      language: input.language,
    });
    const reportLanguage: Language = input.uiLanguage ?? claim.language;
    const execOpts = input.options;

    const collected = await this.collector.collect(claim, execOpts);
    throwIfAborted(ctx.abortSignal);

    const evidenceList = normalizeEvidenceBatch(collected.candidates, {
      queryExecuted: collected.queryExecuted,
      retrievedAt: collected.retrievedAt,
    });

    const credibilityAssessments = evidenceList.map((ev) =>
      assessSourceCredibility(ev, claim, execOpts?.referenceYear)
    );

    const { matches, clusters } = matchEvidenceToClaim(claim, evidenceList);
    const contradictions = detectContradictions(claim, evidenceList, matches);
    const semanticReasoning = await this.reasoningOrchestrator.run(
      claim,
      evidenceList,
      matches,
      {
        reportLanguage,
        enableNliProvider: execOpts?.enableSemanticReasoning,
      }
    );
    throwIfAborted(ctx.abortSignal);

    const evaluation = evaluateVerificationOutcome(
      claim,
      evidenceList,
      credibilityAssessments,
      matches,
      clusters,
      contradictions,
      semanticReasoning
    );

    const report = buildEvidenceIntelligenceReport({
      id: generateUuidV7(),
      createdAt: new Date().toISOString(),
      reportLanguage,
      claim,
      evidenceList,
      credibilityAssessments,
      matches,
      clusters,
      contradictions,
      evaluation,
      providerStatuses: collected.providerStatuses,
      queryExecuted: collected.queryExecuted,
      semanticReasoning,
    });

    const metadata: VerificationCoreMetadata = {
      requestId: ctx.requestId,
      correlationId: ctx.correlationId,
      callerKind: ctx.callerKind,
      callerId: ctx.callerId,
      ...(ctx.tenantId ? { tenantId: ctx.tenantId } : {}),
      ...(ctx.idempotencyKey ? { idempotencyKey: ctx.idempotencyKey } : {}),
      engineVersion: EVIDENCE_VERIFICATION_ENGINE_VERSION,
      durationMs: Date.now() - startedMs,
      claimSha256: sha256Hex(claim.originalText),
      queryExecuted: collected.queryExecuted,
      sourceCount: report.citations.length,
      independentClusterCount: report.independenceClusters.length,
      providerStatuses: collected.providerStatuses,
      semanticProviderStatus: semanticReasoning.providerStatus,
      semanticModelUsed: semanticReasoning.modelUsed,
    };

    return { report, metadata };
  }
}

export function createEvidenceVerificationCore(
  deps?: EvidenceVerificationCoreDependencies
): EvidenceVerificationCore {
  return new EvidenceVerificationCore(deps);
}
