import type { Request, Response } from 'express';
import type { Language } from '../../../src/types/veriq.js';
import { sanitizeAuditActor } from '../../phase2Db.js';
import { redactSensitiveText } from '../../redaction.js';
import type { RawRetrievedCandidate } from '../../searchQuality.js';
import {
  sanitizeAuditDetail,
  toAuditLogEventType,
  type AuditService,
  type AuditStatus,
} from '../auditService.js';
import {
  hashForTelemetry,
  sanitizeCorrelationId,
  type EmitEventInput,
  type EventActorContext,
  type VeriqEventType,
} from '../eventRegistry.js';
import type { EventService } from '../eventService.js';
import {
  applyHistoryResponseHeaders,
  logSafeHistoryPersistenceFailure,
  type HistoryPersistenceService,
} from '../historyPersistence.js';
import { generateUuidV7 } from '../idGenerator.js';
import { isValidSessionTokenFormat } from '../sessionToken.js';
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

type VerificationAuditEventType =
  | 'investigation.requested'
  | 'investigation.completed'
  | 'investigation.failed';

type VerificationFailureCategory =
  | 'aborted'
  | 'timeout'
  | 'validation_error'
  | 'provider_error'
  | 'rate_limited'
  | 'auth_error'
  | 'network_error'
  | 'internal_error';

const MAX_AUDITED_IDEMPOTENCY_KEYS = 512;
const SAFE_REQUEST_ID_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const HEX_64_DIGEST_RE = /^[0-9a-f]{64}$/i;
const NETWORK_FAILURE_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'ENOTFOUND',
  'EAI_AGAIN',
  'EHOSTUNREACH',
]);

function mapActorToCallerKind(actorKind?: EventActorContext['actorKind']): VerificationCallerKind {
  if (actorKind === 'anonymous_session' || actorKind === 'registered_user') {
    return 'web_session';
  }
  return 'system';
}

function sanitizeAuditRequestId(raw: string | undefined): string {
  if (typeof raw !== 'string') return generateUuidV7();
  const trimmed = raw.trim();
  if (
    !trimmed ||
    !SAFE_REQUEST_ID_RE.test(trimmed) ||
    isValidSessionTokenFormat(trimmed) ||
    HEX_64_DIGEST_RE.test(trimmed)
  ) {
    return generateUuidV7();
  }
  const redacted = redactSensitiveText(trimmed, { maxLength: 64 });
  if (redacted !== trimmed) {
    return generateUuidV7();
  }
  return trimmed;
}

function sanitizeAuditCallerId(raw: string | undefined, callerKind: VerificationCallerKind): string {
  const fallback = callerKind === 'system' ? 'system' : 'anonymous';
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  if (
    !trimmed ||
    isValidSessionTokenFormat(trimmed) ||
    HEX_64_DIGEST_RE.test(trimmed)
  ) {
    return fallback;
  }
  const safe = sanitizeAuditActor(trimmed);
  if (!safe || safe.startsWith('[REDACTED') || safe.includes('[INTERNAL_PATH]')) {
    return fallback;
  }
  return safe;
}

function sanitizeAuditIdempotencyKey(raw: string | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (
    !trimmed ||
    trimmed.length > 128 ||
    isValidSessionTokenFormat(trimmed) ||
    HEX_64_DIGEST_RE.test(trimmed)
  ) {
    return null;
  }
  return /^[A-Za-z0-9._:-]+$/.test(trimmed) ? trimmed : null;
}

function classifyVerificationFailure(
  err: unknown,
  signalAborted = false
): VerificationFailureCategory {
  if (signalAborted) {
    return 'aborted';
  }
  if (!err || typeof err !== 'object') {
    return 'internal_error';
  }
  const record = err as { name?: unknown; code?: unknown; status?: unknown; statusCode?: unknown };
  const name = typeof record.name === 'string' ? record.name : '';
  const code = typeof record.code === 'string' ? record.code.trim().toUpperCase() : '';
  const status =
    typeof record.status === 'number'
      ? record.status
      : typeof record.statusCode === 'number'
        ? record.statusCode
        : null;

  if (name === 'AbortError' || code === 'VERIFICATION_ABORTED' || code === 'ABORT_ERR') {
    return 'aborted';
  }
  if (name === 'TimeoutError' || code === 'ETIMEDOUT' || status === 408 || status === 504) {
    return 'timeout';
  }
  if (status === 429 || code.includes('RATE_LIMIT')) {
    return 'rate_limited';
  }
  if (status === 401 || status === 403 || code.includes('UNAUTH') || code.includes('FORBIDDEN')) {
    return 'auth_error';
  }
  if (
    name === 'ValidationError' ||
    name === 'EventValidationError' ||
    status === 400 ||
    status === 422 ||
    code.includes('INVALID_') ||
    code.includes('VALIDATION')
  ) {
    return 'validation_error';
  }
  if (NETWORK_FAILURE_CODES.has(code)) {
    return 'network_error';
  }
  if (status === 502 || status === 503 || code.includes('PROVIDER') || code.includes('UPSTREAM')) {
    return 'provider_error';
  }
  return 'internal_error';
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
  private readonly completedAuditIdempotencyKeys = new Set<string>();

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
   * audit, and session history integration for HTTP callers.
   */
  public async verifyClaim(
    claimText: string,
    options?: VerifyClaimOptions
  ): Promise<EvidenceIntelligenceReport> {
    const startedMs = Date.now();
    const requestId = sanitizeAuditRequestId(options?.requestId);
    const correlationId = sanitizeCorrelationId(options?.correlationId) ?? generateUuidV7();
    const idempotencyAuditKey = sanitizeAuditIdempotencyKey(options?.idempotencyKey);
    const claim = this.core.extractClaim(claimText, {
      language: options?.language,
    });
    const reportLanguage: Language = options?.uiLanguage ?? claim.language;
    const actor = options?.actor ?? {
      actorKind: 'system' as const,
      verified: false,
    };
    const callerKind = mapActorToCallerKind(actor.actorKind);
    const callerId = sanitizeAuditCallerId(
      actor.identityId ?? actor.sessionId ?? actor.actorId,
      callerKind
    );
    const recordedAuditStages = new Set<VerificationAuditEventType>();
    const isDuplicateCompletedReplay =
      idempotencyAuditKey !== null &&
      this.completedAuditIdempotencyKeys.has(idempotencyAuditKey);

    const emitEventSafe = async <T extends VeriqEventType>(
      input: EmitEventInput<T>
    ): Promise<void> => {
      if (!this.eventService) return;
      if (this.auditService) {
        // Suppress eventService auto-audit when dedicated auditService writes sanitized lifecycle records.
        await this.eventService.emitSafe(input, { audit: false });
      } else {
        await this.eventService.emitSafe(input);
      }
    };

    const recordAuditOnce = async (params: {
      eventType: VerificationAuditEventType;
      status: AuditStatus;
      verificationId: string;
      durationMs?: number;
      sourceCount?: number;
      failureCategory?: VerificationFailureCategory;
    }): Promise<void> => {
      if (!this.auditService || isDuplicateCompletedReplay) return;
      if (recordedAuditStages.has(params.eventType)) return;
      if (
        params.eventType === 'investigation.failed' &&
        recordedAuditStages.has('investigation.completed')
      ) {
        return;
      }
      if (
        params.eventType === 'investigation.completed' &&
        recordedAuditStages.has('investigation.failed')
      ) {
        return;
      }
      recordedAuditStages.add(params.eventType);

      const persisted = await this.recordVerificationAudit({
        ...params,
        requestId,
        correlationId,
        callerKind,
        callerId,
      });

      if (
        persisted &&
        params.eventType === 'investigation.completed' &&
        idempotencyAuditKey !== null
      ) {
        if (this.completedAuditIdempotencyKeys.size >= MAX_AUDITED_IDEMPOTENCY_KEYS) {
          const oldest = this.completedAuditIdempotencyKeys.values().next().value;
          if (oldest !== undefined) {
            this.completedAuditIdempotencyKeys.delete(oldest);
          }
        }
        this.completedAuditIdempotencyKeys.add(idempotencyAuditKey);
      }
    };

    await emitEventSafe({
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
    await recordAuditOnce({
      eventType: 'investigation.requested',
      status: 'success',
      verificationId: claim.id,
    });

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
          requestId,
          correlationId,
          callerKind,
          callerId,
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

      const durationMs = Math.max(0, Date.now() - startedMs);
      await emitEventSafe({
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
          durationMs,
        },
      });
      await recordAuditOnce({
        eventType: 'investigation.completed',
        status: 'success',
        verificationId: report.id,
        durationMs,
        sourceCount: report.citations.length,
      });

      return report;
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      await emitEventSafe({
        eventType: 'investigation.failed',
        correlationId,
        actor,
        resource: { type: 'investigation', id: claim.id },
        metadata: {
          queryLength: claim.originalText.length,
          querySha256: hashForTelemetry(claim.originalText),
          uiLanguage: reportLanguage,
          modelUsed: EVIDENCE_VERIFICATION_ENGINE_VERSION,
          durationMs,
          errorCode: 'EVIDENCE_VERIFICATION_FAILED',
        },
      });
      await recordAuditOnce({
        eventType: 'investigation.failed',
        status: 'failure',
        verificationId: claim.id,
        durationMs,
        failureCategory: classifyVerificationFailure(err, options?.abortSignal?.aborted),
      });
      throw err;
    }
  }

  private async recordVerificationAudit(params: {
    eventType: VerificationAuditEventType;
    status: AuditStatus;
    requestId: string;
    correlationId: string;
    callerKind: VerificationCallerKind;
    callerId: string;
    verificationId: string;
    durationMs?: number;
    sourceCount?: number;
    failureCategory?: VerificationFailureCategory;
  }): Promise<boolean> {
    if (!this.auditService) return false;
    try {
      const outcomeLabel =
        params.eventType === 'investigation.requested'
          ? 'requested'
          : params.eventType === 'investigation.completed'
            ? 'completed'
            : 'failed';
      const detailParts = [
        `status=${outcomeLabel}`,
        `eng=${EVIDENCE_VERIFICATION_ENGINE_VERSION}`,
      ];
      if (params.durationMs !== undefined) {
        detailParts.push(`dur=${Math.max(0, Math.round(params.durationMs))}ms`);
      }
      if (params.failureCategory) {
        detailParts.push(`err=${params.failureCategory}`);
      }
      if (params.sourceCount !== undefined) {
        detailParts.push(`srcs=${params.sourceCount}`);
      }
      detailParts.push(`req=${params.requestId}`);
      detailParts.push(`caller=${params.callerKind}`);
      detailParts.push(`vid=${params.verificationId}`);

      const safeDetail = sanitizeAuditDetail(detailParts.join(' '), 250);
      await this.auditService.recordAuditEvent({
        eventType: toAuditLogEventType(params.eventType),
        actor: params.callerId,
        role: params.callerKind,
        targetType: 'investigation',
        targetId: params.verificationId,
        status: params.status,
        detail: safeDetail,
        correlationId: params.correlationId,
      });
      return true;
    } catch {
      // Audit failures must never replace or discard verification results or original errors
      return false;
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
