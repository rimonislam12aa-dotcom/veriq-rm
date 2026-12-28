import type { Request, Response } from 'express';
import type { Language } from '../../../src/types/veriq.js';
import type { RawRetrievedCandidate } from '../../searchQuality.js';
import type { AuditService } from '../auditService.js';
import { hashForTelemetry, type EventActorContext } from '../eventRegistry.js';
import type { EventService } from '../eventService.js';
import {
  applyHistoryResponseHeaders,
  logSafeHistoryPersistenceFailure,
  type HistoryPersistenceService,
} from '../historyPersistence.js';
import { generateUuidV7 } from '../idGenerator.js';
import type { BackgroundJobService } from '../jobService.js';
import type { CollectEvidenceOptions, EvidenceCollectorService } from './evidenceCollector.js';
import {
  createEvidenceVerificationCore,
  EVIDENCE_VERIFICATION_ENGINE_VERSION,
  EvidenceVerificationCore,
  type EvidenceVerificationCoreDependencies,
  type VerificationCallerKind,
  type VerificationCoreInput,
  type VerificationCoreMetadata,
  type VerificationCoreResult,
  type VerificationExecutionOptions,
  type VerificationRequestContext,
  type VerifyFromCandidatesAsyncOptions,
  type VerifyFromCandidatesOptions,
} from './evidenceVerificationCore.js';
import type { ReasoningOrchestrator } from './reasoningOrchestrator.js';
import type { EvidenceIntelligenceReport, ExtractedClaim } from './types.js';

export {
  createEvidenceVerificationCore,
  EVIDENCE_VERIFICATION_ENGINE_VERSION,
  EvidenceVerificationCore,
  type EvidenceVerificationCoreDependencies,
  type VerificationCallerKind,
  type VerificationCoreInput,
  type VerificationCoreMetadata,
  type VerificationCoreResult,
  type VerificationExecutionOptions,
  type VerificationRequestContext,
  type VerifyFromCandidatesAsyncOptions,
  type VerifyFromCandidatesOptions,
};

export interface EvidenceIntelligenceServiceDependencies
  extends EvidenceVerificationCoreDependencies {
  core?: EvidenceVerificationCore;
  eventService?: EventService;
  auditService?: AuditService;
  historyService?: HistoryPersistenceService;
  jobService?: BackgroundJobService;
}

export interface VerifyClaimOptions extends CollectEvidenceOptions {
  uiLanguage?: Language;
  correlationId?: string;
  requestId?: string;
  abortSignal?: AbortSignal;
  idempotencyKey?: string;
  actor?: Partial<EventActorContext>;
  req?: Request;
  res?: Response;
  persistHistory?: boolean;
  referenceYear?: number;
  enableSemanticReasoning?: boolean;
}

function mapActorToCallerKind(actorKind?: EventActorContext['actorKind']): VerificationCallerKind {
  if (actorKind === 'anonymous_session' || actorKind === 'registered_user') {
    return 'web_session';
  }
  return 'system';
}

/**
 * Backward-compatible Evidence Intelligence Service adapter.
 *
 * Delegates the transport-independent verification pipeline to `EvidenceVerificationCore`
 * while handling HTTP-adjacent integrations (Express Request/Response header mutation,
 * fault-isolated EventService telemetry, HistoryPersistenceService, and optional
 * BackgroundJobService dispatch) outside the core.
 */
export class EvidenceIntelligenceService {
  public readonly core: EvidenceVerificationCore;
  public readonly collector: EvidenceCollectorService;
  public readonly reasoningOrchestrator: ReasoningOrchestrator;
  private readonly eventService?: EventService;
  private readonly auditService?: AuditService;
  private readonly historyService?: HistoryPersistenceService;
  private readonly jobService?: BackgroundJobService;

  constructor(deps?: EvidenceIntelligenceServiceDependencies) {
    this.core =
      deps?.core ??
      createEvidenceVerificationCore({
        collector: deps?.collector,
        providerAdapters: deps?.providerAdapters,
        reasoningOrchestrator: deps?.reasoningOrchestrator,
        entailmentAdapter: deps?.entailmentAdapter,
      });
    this.collector = this.core.collector;
    this.reasoningOrchestrator = this.core.reasoningOrchestrator;
    this.eventService = deps?.eventService;
    this.auditService = deps?.auditService;
    this.historyService = deps?.historyService;
    this.jobService = deps?.jobService;
  }

  public extractClaim(
    claimText: string,
    options?: { language?: Language; id?: string; nowIso?: string }
  ): ExtractedClaim {
    return this.core.extractClaim(claimText, options);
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
    return this.core.verifyFromCandidates(claimText, rawCandidates, options);
  }

  /**
   * End-to-end Phase 1–3 verification pipeline over already-retrieved raw candidates
   * (e.g. from `runDualGroundedSearch`).
   */
  public async verifyFromCandidatesAsync(
    claimText: string,
    rawCandidates: RawRetrievedCandidate[],
    options?: VerifyFromCandidatesAsyncOptions
  ): Promise<EvidenceIntelligenceReport> {
    return this.core.verifyFromCandidatesAsync(claimText, rawCandidates, options);
  }

  /**
   * End-to-end Evidence Intelligence Verification with fault-isolated event,
   * and session history integration for HTTP callers.
   */
  public async verifyClaim(
    claimText: string,
    options?: VerifyClaimOptions
  ): Promise<EvidenceIntelligenceReport> {
    const startedMs = Date.now();
    const correlationId = options?.correlationId ?? generateUuidV7();
    const claim = this.core.extractClaim(claimText, {
      language: options?.language,
    });
    const reportLanguage: Language = options?.uiLanguage ?? claim.language;
    const actor = options?.actor ?? {
      actorKind: 'system' as const,
      verified: false,
    };

    if (this.eventService) {
      await this.eventService.emitSafe({
        eventType: 'investigation.requested',
        correlationId,
        actor,
        resource: { type: 'investigation', id: claim.id },
        metadata: {
          queryLength: claim.originalText.length,
          querySha256: hashForTelemetry(claim.originalText),
          language: claim.language,
          uiLanguage: reportLanguage,
          modelUsed: EVIDENCE_VERIFICATION_ENGINE_VERSION,
        },
      });
    }

    try {
      const { report } = await this.core.verify(
        {
          claim: claimText,
          language: options?.language,
          uiLanguage: options?.uiLanguage,
          options: {
            providers: options?.providers,
            englishKeywords: options?.englishKeywords,
            banglaKeywords: options?.banglaKeywords,
            includeCorpus: options?.includeCorpus,
            corpusOptions: options?.corpusOptions,
            verifyDois: options?.verifyDois,
            maxResultsPerProvider: options?.maxResultsPerProvider,
            maxTotalCandidates: options?.maxTotalCandidates,
            referenceYear: options?.referenceYear,
            enableSemanticReasoning: options?.enableSemanticReasoning,
          },
        },
        {
          requestId: options?.requestId,
          correlationId,
          callerKind: mapActorToCallerKind(actor.actorKind),
          callerId: actor.identityId ?? actor.sessionId ?? 'system',
          idempotencyKey: options?.idempotencyKey,
          abortSignal: options?.abortSignal,
        }
      );

      // Fault-isolated persistence into existing investigation_history (migrations 001–009 unchanged)
      if (
        options?.persistHistory !== false &&
        this.historyService &&
        options?.req &&
        options?.res
      ) {
        try {
          await this.historyService.persistInvestigationOutcome(
            options.req,
            options.res,
            report.legacyReport
          );
        } catch (persistErr) {
          // Persistence degradation must never discard verification report
          logSafeHistoryPersistenceFailure(
            'evidence_intelligence.verify',
            persistErr,
            this.historyService.backend
          );
          if (!options.res.headersSent) {
            applyHistoryResponseHeaders(options.res, {
              persisted: false,
              status: 'database_error',
              backend: this.historyService.backend,
            });
          }
        }
      }

      if (this.eventService) {
        await this.eventService.emitSafe({
          eventType: 'investigation.completed',
          correlationId,
          actor,
          resource: { type: 'investigation', id: report.id },
          metadata: {
            queryLength: claim.originalText.length,
            querySha256: hashForTelemetry(claim.originalText),
            language: report.reportLanguage,
            modelUsed: EVIDENCE_VERIFICATION_ENGINE_VERSION,
            sourceCount: report.citations.length,
            assessment: report.legacyReport.assessment,
            durationMs: Date.now() - startedMs,
          },
        });
      }

      void this.auditService;
      return report;
    } catch (err) {
      if (this.eventService) {
        await this.eventService.emitSafe({
          eventType: 'investigation.failed',
          correlationId,
          actor,
          resource: { type: 'investigation', id: claim.id },
          metadata: {
            queryLength: claim.originalText.length,
            querySha256: hashForTelemetry(claim.originalText),
            uiLanguage: reportLanguage,
            modelUsed: EVIDENCE_VERIFICATION_ENGINE_VERSION,
            durationMs: Date.now() - startedMs,
            errorCode: 'EVIDENCE_VERIFICATION_FAILED',
          },
        });
      }
      throw err;
    }
  }

  /**
   * Optional helper to enqueue an evidence verification workflow using the existing
   * BackgroundJobService ('investigation' job type — no new DB tables required).
   */
  public async enqueueVerificationJob(
    req: Request,
    res: Response,
    input: {
      claim: string;
      language?: Language;
      uiLanguage?: Language;
      idempotencyKey?: string;
    }
  ) {
    if (!this.jobService) {
      throw new Error('BackgroundJobService is not configured on EvidenceIntelligenceService.');
    }
    return this.jobService.submitJobForRequest(req, res, {
      type: 'investigation',
      idempotencyKey: input.idempotencyKey,
      payload: {
        query: input.claim,
        ...(input.language ? { language: input.language } : {}),
        ...(input.uiLanguage ? { uiLanguage: input.uiLanguage } : {}),
        mode: EVIDENCE_VERIFICATION_ENGINE_VERSION,
      },
    });
  }
}

export function createEvidenceIntelligenceService(
  deps?: EvidenceIntelligenceServiceDependencies
): EvidenceIntelligenceService {
  return new EvidenceIntelligenceService(deps);
}
