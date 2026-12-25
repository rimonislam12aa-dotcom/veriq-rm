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
import { extractStructuredClaim } from './claimExtractor.js';
import { assessSourceCredibility } from './credibilityAssessor.js';
import { detectContradictions, matchEvidenceToClaim } from './crossSourceAnalyzer.js';
import {
  createEvidenceCollectorService,
  type CollectEvidenceOptions,
  type EvidenceCollectorService,
  type EvidenceProviderAdapters,
} from './evidenceCollector.js';
import { normalizeEvidenceBatch } from './evidenceNormalizer.js';
import type { EntailmentProviderAdapter } from './entailmentEngine.js';
import {
  createReasoningOrchestrator,
  type ReasoningOrchestrator,
} from './reasoningOrchestrator.js';
import { buildEvidenceIntelligenceReport } from './reportGenerator.js';
import type {
  EvidenceIntelligenceReport,
  ExtractedClaim,
  ProviderCollectionStatus,
} from './types.js';
import { evaluateVerificationOutcome } from './verificationEngine.js';

export interface EvidenceIntelligenceServiceDependencies {
  collector?: EvidenceCollectorService;
  providerAdapters?: EvidenceProviderAdapters;
  reasoningOrchestrator?: ReasoningOrchestrator;
  entailmentAdapter?: EntailmentProviderAdapter;
  eventService?: EventService;
  auditService?: AuditService;
  historyService?: HistoryPersistenceService;
  jobService?: BackgroundJobService;
}

export interface VerifyClaimOptions extends CollectEvidenceOptions {
  uiLanguage?: Language;
  correlationId?: string;
  actor?: Partial<EventActorContext>;
  req?: Request;
  res?: Response;
  persistHistory?: boolean;
  referenceYear?: number;
  enableSemanticReasoning?: boolean;
}

/**
 * Centralized Evidence Intelligence Service.
 *
 * Orchestrates the complete traceable verification pipeline while keeping provider-specific
 * collection logic strictly separated from credibility, matching, contradiction, and verdict logic:
 *   Claim Extraction -> Evidence Collection -> Normalization -> Credibility Assessment
 *   -> Cross-Source Matching & Independence Clustering -> Contradiction Detection
 *   -> Verification Outcome & Confidence -> Report Generation (bn/en)
 *
 * Integrates safely with existing VERIQ EventService, AuditService, HistoryPersistenceService,
 * and BackgroundJobService without modifying database migrations 001–008.
 */
export class EvidenceIntelligenceService {
  public readonly collector: EvidenceCollectorService;
  public readonly reasoningOrchestrator: ReasoningOrchestrator;
  private readonly eventService?: EventService;
  private readonly auditService?: AuditService;
  private readonly historyService?: HistoryPersistenceService;
  private readonly jobService?: BackgroundJobService;

  constructor(deps?: EvidenceIntelligenceServiceDependencies) {
    this.collector =
      deps?.collector ?? createEvidenceCollectorService(deps?.providerAdapters);
    this.reasoningOrchestrator =
      deps?.reasoningOrchestrator ??
      createReasoningOrchestrator({ entailmentAdapter: deps?.entailmentAdapter });
    this.eventService = deps?.eventService;
    this.auditService = deps?.auditService;
    this.historyService = deps?.historyService;
    this.jobService = deps?.jobService;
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
    options?: {
      language?: Language;
      uiLanguage?: Language;
      queryExecuted?: string;
      providerStatuses?: ProviderCollectionStatus[];
      referenceYear?: number;
      retrievedAt?: string;
      reportId?: string;
      createdAt?: string;
    }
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
   * End-to-end Phase 1–3 verification pipeline over already-retrieved raw candidates
   * (e.g. from `runDualGroundedSearch`). Avoids redundant live provider calls while
   * connecting normalization, credibility, independence clustering, contradiction analysis,
   * semantic/context/NLI reasoning, verdict synthesis, and bilingual report generation.
   */
  public async verifyFromCandidatesAsync(
    claimText: string,
    rawCandidates: RawRetrievedCandidate[],
    options?: {
      language?: Language;
      uiLanguage?: Language;
      queryExecuted?: string;
      providerStatuses?: ProviderCollectionStatus[];
      referenceYear?: number;
      retrievedAt?: string;
      reportId?: string;
      createdAt?: string;
      enableSemanticReasoning?: boolean;
    }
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
   * End-to-end Evidence Intelligence Verification with fault-isolated event, audit,
   * and session history integration.
   */
  public async verifyClaim(
    claimText: string,
    options?: VerifyClaimOptions
  ): Promise<EvidenceIntelligenceReport> {
    const startedMs = Date.now();
    const correlationId = options?.correlationId ?? generateUuidV7();
    const claim = extractStructuredClaim(claimText, {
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
          modelUsed: 'evidence_intelligence_v1',
        },
      });
    }

    try {
      const collected = await this.collector.collect(claim, options);

      const evidenceList = normalizeEvidenceBatch(collected.candidates, {
        queryExecuted: collected.queryExecuted,
        retrievedAt: collected.retrievedAt,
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

      // Fault-isolated persistence into existing investigation_history (migrations 001–008 unchanged)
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
            modelUsed: 'evidence_intelligence_v1',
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
            modelUsed: 'evidence_intelligence_v1',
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
        mode: 'evidence_intelligence_v1',
      },
    });
  }
}

export function createEvidenceIntelligenceService(
  deps?: EvidenceIntelligenceServiceDependencies
): EvidenceIntelligenceService {
  return new EvidenceIntelligenceService(deps);
}
