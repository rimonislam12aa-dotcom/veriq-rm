import type { IncomingMessage, ServerResponse } from 'node:http';
import express, { type NextFunction, type Request, type Response, type Router } from 'express';
import type {
  AssistantMessage,
  InvestigationReport,
  Language,
  WebSearchResponse,
} from '../../../src/types/veriq.js';
import {
  answerAssistantFollowUp,
  runEvidenceInvestigationWithMeta,
  translateInvestigationReport,
} from '../../investigator.js';
import { createRateLimiter } from '../../security.js';
import {
  runIntelligentWebSearchWithMeta,
  type SearchExecutionResult,
} from '../../search.js';
import type { AuditService } from '../auditService.js';
import {
  resolvePublicDomainWithEvents,
  type ResolvedDomainInfo,
} from '../domainResolver.js';
import type { EventDispatcher } from '../eventDispatcher.js';
import { hashForTelemetry } from '../eventRegistry.js';
import type { EventService } from '../eventService.js';
import {
  createEvidenceIntelligenceService,
  type EvidenceIntelligenceService,
} from '../evidence/index.js';
import {
  applyHistoryResponseHeaders,
  logSafeHistoryPersistenceFailure,
  type HistoryPersistenceService,
} from '../historyPersistence.js';
import type { IdentityService } from '../identityService.js';
import type { BackgroundJobService } from '../jobService.js';
import type { SessionLifecycleService } from '../sessionLifecycle.js';
import {
  createUnifiedVerificationWorkflow,
  type UnifiedVerificationWorkflow,
} from '../unifiedWorkflow.js';
import { HistoryValidationError } from '../../historyStore.js';
import { DatabaseNotConfiguredError } from '../../phase2Db.js';
import { IdentityResolutionError } from '../identityService.js';
import {
  EVIDENCE_API_SCHEMA_VERSION,
  EVIDENCE_VERIFICATION_ENGINE_VERSION,
  type EvidenceHealthDependencyStatus,
  type EvidenceHealthResponse,
  type EvidenceVerificationRecord,
} from './apiContracts.js';
import {
  ApiError,
  AuthenticationError,
  BadRequestError,
  ForbiddenError,
  InternalServerError,
  NotFoundError,
  RateLimitError,
  ServiceUnavailableError,
  ValidationError,
  classifyError,
} from './apiError.js';
import {
  centralApiErrorHandler,
  sendError,
  sendSuccess,
} from './apiResponse.js';
import {
  AssistantRequestSchema,
  BackgroundJobSubmitSchema,
  buildUuidParamSchema,
  DomainResolveInputSchema,
  EvidenceExtractClaimRequestSchema,
  EvidenceIdParamSchema,
  EvidenceVerifyRequestSchema,
  InvestigationIdParamSchema,
  InvestigationRequestSchema,
  PaginationQuerySchema,
  SearchRequestSchema,
  TranslateRequestSchema,
  UnifiedWorkflowRequestSchema,
  validateRequest,
  type ValidatedAssistantRequest,
  type ValidatedEvidenceExtractClaimRequest,
  type ValidatedEvidenceVerifyRequest,
  type ValidatedInvestigationRequest,
  type ValidatedJobSubmitRequest,
  type ValidatedSearchRequest,
  type ValidatedTranslateRequest,
  type ValidatedUnifiedWorkflowRequest,
} from './apiValidation.js';
import {
  API_DURATION_HEADER,
  API_VERSION_HEADER,
  buildSafeCorrelationId,
  getRequestContext,
  requestContextMiddleware,
  type ApiVersion,
  type RequestContext,
} from './requestContext.js';

export interface ApiOrchestratorDependencies {
  identityService: IdentityService;
  sessionLifecycle: SessionLifecycleService;
  historyService: HistoryPersistenceService;
  jobService: BackgroundJobService;
  eventService: EventService;
  auditService: AuditService;
  eventDispatcher?: EventDispatcher;
  evidenceEngine?: EvidenceIntelligenceService;
  unifiedWorkflow?: UnifiedVerificationWorkflow;
  runSearch?: typeof runIntelligentWebSearchWithMeta;
  runInvestigate?: typeof runEvidenceInvestigationWithMeta;
  getEnv?: () => NodeJS.ProcessEnv;
}

export function isValidReportObject(val: unknown): val is InvestigationReport {
  if (!val || typeof val !== 'object') return false;
  const r = val as Partial<InvestigationReport>;
  return (
    typeof r.query === 'string' &&
    r.query.length > 0 &&
    r.query.length <= 1000 &&
    Boolean(r.sections) &&
    Array.isArray(r.sections?.sourceAnalysis)
  );
}

/**
 * Central API Orchestrator coordinating all VERIQ services:
 * Identity, Sessions, History, Jobs, Events, Audit, Search, and Investigation.
 *
 * Enforces:
 * - Isolation: Failure in persistence or events never crashes core Search/Investigation results.
 * - Privacy: Zero session token or credential leakage in logs or telemetry.
 * - Standardized metrics, headers, and bilingual error mapping.
 */
export class ApiOrchestrator {
  public readonly identityService: IdentityService;
  public readonly sessionLifecycle: SessionLifecycleService;
  public readonly historyService: HistoryPersistenceService;
  public readonly jobService: BackgroundJobService;
  public readonly eventService: EventService;
  public readonly auditService: AuditService;
  public readonly eventDispatcher?: EventDispatcher;
  public readonly evidenceEngine: EvidenceIntelligenceService;
  public readonly unifiedWorkflow: UnifiedVerificationWorkflow;
  private readonly runSearchFn: typeof runIntelligentWebSearchWithMeta;
  private readonly runInvestigateFn: typeof runEvidenceInvestigationWithMeta;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private inFlightRequests = 0;
  private isShuttingDown = false;

  constructor(deps: ApiOrchestratorDependencies) {
    this.identityService = deps.identityService;
    this.sessionLifecycle = deps.sessionLifecycle;
    this.historyService = deps.historyService;
    this.jobService = deps.jobService;
    this.eventService = deps.eventService;
    this.auditService = deps.auditService;
    this.eventDispatcher = deps.eventDispatcher ?? deps.eventService.dispatcher;
    this.evidenceEngine =
      deps.evidenceEngine ??
      createEvidenceIntelligenceService({
        eventService: deps.eventService,
        auditService: deps.auditService,
        historyService: deps.historyService,
        jobService: deps.jobService,
      });
    this.runSearchFn = deps.runSearch ?? runIntelligentWebSearchWithMeta;
    this.runInvestigateFn = deps.runInvestigate ?? runEvidenceInvestigationWithMeta;
    this.unifiedWorkflow =
      deps.unifiedWorkflow ??
      createUnifiedVerificationWorkflow({
        evidenceEngine: this.evidenceEngine,
        historyService: deps.historyService,
        eventService: deps.eventService,
        runInvestigate: this.runInvestigateFn,
      });
    this.getEnv = deps.getEnv ?? (() => process.env);
  }

  public getInFlightCount(): number {
    return this.inFlightRequests;
  }

  public isTerminating(): boolean {
    return this.isShuttingDown;
  }

  public getEnvProvider(): () => NodeJS.ProcessEnv {
    return this.getEnv;
  }

  private incrementInFlight(): void {
    this.inFlightRequests += 1;
  }

  private decrementInFlight(): void {
    this.inFlightRequests = Math.max(0, this.inFlightRequests - 1);
  }

  /**
   * Orchestrates an Intelligent Web Search:
   * 1. Resolves safe correlation ID & context.
   * 2. Emits `search.requested` event safely.
   * 3. Executes dual grounded search engine with caching.
   * 4. Persists search result into caller's isolated session history (isolated against storage errors).
   * 5. Emits `search.completed` event safely.
   * 6. Sends standardized success response with cache & telemetry headers.
   */
  public async search(
    req: Request,
    res: Response,
    input: ValidatedSearchRequest
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    const correlationId = ctx?.correlationId ?? buildSafeCorrelationId(req, res);
    const uiLanguage: Language = input.uiLanguage ?? input.language ?? 'bn';
    const startedMs = ctx ? ctx.startTimeMs : Date.now();

    try {
      const forceRefresh = input.forceRefresh === true;

      await this.eventService.emitSafe({
        eventType: 'search.requested',
        correlationId,
        actor: {
          actorKind: ctx?.actorKind ?? 'anonymous_session',
          identityId: ctx?.identity?.identityId ?? null,
          sessionId: ctx?.session?.id ?? null,
          verified: Boolean(ctx?.identity?.verified),
        },
        resource: { type: 'search', id: null },
        metadata: {
          queryLength: input.query.length,
          querySha256: hashForTelemetry(input.query),
          ...(input.language ? { language: input.language } : {}),
          uiLanguage,
          forceRefresh,
        },
      });

      const result: SearchExecutionResult = await this.runSearchFn(
        input.query,
        input.language,
        { forceRefresh }
      );

      // Fault-isolated history persistence
      try {
        await this.historyService.persistSearchOutcome(req, res, result.data);
      } catch (persistErr) {
        logSafeHistoryPersistenceFailure(
          'api_orchestrator.search',
          persistErr,
          this.historyService.backend
        );
        if (!res.headersSent) {
          applyHistoryResponseHeaders(res, {
            persisted: false,
            status: 'database_error',
            backend: this.historyService.backend,
          });
        }
      }

      await this.eventService.emitSafe({
        eventType: 'search.completed',
        correlationId,
        actor: {
          actorKind: ctx?.actorKind ?? 'anonymous_session',
          identityId: ctx?.identity?.identityId ?? null,
          sessionId: ctx?.session?.id ?? null,
          verified: Boolean(ctx?.identity?.verified),
        },
        resource: { type: 'search', id: result.data.id },
        metadata: {
          queryLength: input.query.length,
          querySha256: hashForTelemetry(input.query),
          language: result.data.responseLanguage,
          modelUsed: result.modelUsed,
          cacheHit: result.cacheHit,
          sourceCount: result.data.sources.length,
          durationMs: Date.now() - startedMs,
        },
      });

      return sendSuccess(res, result.data, {
        ctx,
        headers: {
          'X-VERIQ-Cache': result.cacheHit ? 'HIT' : 'MISS',
          'X-VERIQ-Cache-Age-Sec': String(result.ageSeconds),
          'X-VERIQ-Cache-TTL-Sec': String(result.ttlRemainingSeconds),
          'X-VERIQ-Model-Used': result.modelUsed,
          'X-VERIQ-Fallback-Used': String(result.usedFallback),
        },
      });
    } catch (err) {
      const classified = classifyError(err, uiLanguage);
      await this.eventService.emitSafe({
        eventType: 'search.failed',
        correlationId,
        actor: { actorKind: 'system', verified: false },
        resource: { type: 'search', id: null },
        metadata: {
          queryLength: input.query.length,
          querySha256: hashForTelemetry(input.query),
          uiLanguage,
          durationMs: Date.now() - startedMs,
          errorCode: classified.code,
        },
      });
      return sendError(res, err, { ctx, uiLanguage });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Orchestrates an 8-Step Evidence Investigation:
   * 1. Resolves safe correlation ID & context.
   * 2. Emits `investigation.requested` event safely.
   * 3. Executes deep factual investigation workflow with multi-model fallback.
   * 4. Persists investigation report to session history (isolated against storage errors).
   * 5. Emits `investigation.completed` event safely.
   * 6. Sends standardized report response with cache & telemetry headers.
   */
  public async investigate(
    req: Request,
    res: Response,
    input: ValidatedInvestigationRequest
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    const correlationId = ctx?.correlationId ?? buildSafeCorrelationId(req, res);
    const uiLanguage: Language = input.uiLanguage ?? input.language ?? 'bn';
    const startedMs = ctx ? ctx.startTimeMs : Date.now();

    try {
      const forceRefresh = input.forceRefresh === true;

      await this.eventService.emitSafe({
        eventType: 'investigation.requested',
        correlationId,
        actor: {
          actorKind: ctx?.actorKind ?? 'anonymous_session',
          identityId: ctx?.identity?.identityId ?? null,
          sessionId: ctx?.session?.id ?? null,
          verified: Boolean(ctx?.identity?.verified),
        },
        resource: { type: 'investigation', id: null },
        metadata: {
          queryLength: input.query.length,
          querySha256: hashForTelemetry(input.query),
          ...(input.language ? { language: input.language } : {}),
          uiLanguage,
          forceRefresh,
        },
      });

      const report = await this.runInvestigateFn(input.query, input.language, {
        forceRefresh,
      });

      // Fault-isolated history persistence
      try {
        await this.historyService.persistInvestigationOutcome(req, res, report.data);
      } catch (persistErr) {
        logSafeHistoryPersistenceFailure(
          'api_orchestrator.investigate',
          persistErr,
          this.historyService.backend
        );
        if (!res.headersSent) {
          applyHistoryResponseHeaders(res, {
            persisted: false,
            status: 'database_error',
            backend: this.historyService.backend,
          });
        }
      }

      await this.eventService.emitSafe({
        eventType: 'investigation.completed',
        correlationId,
        actor: {
          actorKind: ctx?.actorKind ?? 'anonymous_session',
          identityId: ctx?.identity?.identityId ?? null,
          sessionId: ctx?.session?.id ?? null,
          verified: Boolean(ctx?.identity?.verified),
        },
        resource: { type: 'investigation', id: report.data.id },
        metadata: {
          queryLength: input.query.length,
          querySha256: hashForTelemetry(input.query),
          language: report.data.reportLanguage,
          modelUsed: report.modelUsed,
          cacheHit: report.cacheHit,
          sourceCount: report.data.sections.sourceAnalysis.length,
          assessment: report.data.assessment,
          durationMs: Date.now() - startedMs,
        },
      });

      return sendSuccess(res, report.data, {
        ctx,
        headers: {
          'X-VERIQ-Cache': report.cacheHit ? 'HIT' : 'MISS',
          'X-VERIQ-Cache-Age-Sec': String(report.ageSeconds),
          'X-VERIQ-Cache-TTL-Sec': String(report.ttlRemainingSeconds),
          'X-VERIQ-Model-Used': report.modelUsed,
          'X-VERIQ-Fallback-Used': String(report.usedFallback),
        },
      });
    } catch (err) {
      const classified = classifyError(err, uiLanguage);
      await this.eventService.emitSafe({
        eventType: 'investigation.failed',
        correlationId,
        actor: { actorKind: 'system', verified: false },
        resource: { type: 'investigation', id: null },
        metadata: {
          queryLength: input.query.length,
          querySha256: hashForTelemetry(input.query),
          uiLanguage,
          durationMs: Date.now() - startedMs,
          errorCode: classified.code,
        },
      });
      return sendError(res, err, { ctx, uiLanguage });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Orchestrates report translation while preserving original source titles & URLs.
   */
  public async translate(
    req: Request,
    res: Response,
    input: ValidatedTranslateRequest
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    const correlationId = ctx?.correlationId ?? buildSafeCorrelationId(req, res);
    const uiLanguage: Language = input.uiLanguage ?? input.targetLanguage ?? 'bn';

    try {
      if (!isValidReportObject(input.report)) {
        throw new BadRequestError(
          uiLanguage === 'bn'
            ? 'অনুবাদের জন্য সঠিক প্রতিবেদন এবং লক্ষ্য ভাষা ("bn" বা "en") প্রয়োজন।'
            : 'Valid report object and targetLanguage ("bn" or "en") are required.',
          { code: 'INVALID_REQUEST' }
        );
      }

      const translated = await translateInvestigationReport(
        input.report as InvestigationReport,
        input.targetLanguage
      );

      await this.eventService.emitSafe({
        eventType: 'investigation.translated',
        correlationId,
        actor: {
          actorKind: ctx?.actorKind ?? 'anonymous_session',
          verified: Boolean(ctx?.identity?.verified),
        },
        resource: { type: 'investigation', id: translated.id },
        metadata: { targetLanguage: input.targetLanguage },
      });

      return sendSuccess(res, translated, { ctx });
    } catch (err) {
      return sendError(res, err, { ctx, uiLanguage });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Orchestrates context-grounded AI assistant follow-up questions.
   */
  public async assistant(
    req: Request,
    res: Response,
    input: ValidatedAssistantRequest
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    const correlationId = ctx?.correlationId ?? buildSafeCorrelationId(req, res);
    const uiLanguage: Language = input.language ?? 'bn';

    try {
      if (!isValidReportObject(input.report)) {
        throw new BadRequestError(
          uiLanguage === 'bn'
            ? 'সক্রিয় প্রতিবেদন এবং ফলো-আপ প্রশ্ন (১-১০০০ অক্ষর) প্রয়োজন।'
            : 'Active report and follow-up question (1-1000 chars) are required.',
          { code: 'INVALID_REQUEST' }
        );
      }

      const history = (input.history ?? []).slice(-12) as Array<{
        role: 'user' | 'assistant';
        content: string;
      }>;

      const reply: AssistantMessage = await answerAssistantFollowUp(
        input.report as InvestigationReport,
        input.question,
        history,
        input.language
      );

      await this.eventService.emitSafe({
        eventType: 'investigation.assistant_replied',
        correlationId,
        actor: {
          actorKind: ctx?.actorKind ?? 'anonymous_session',
          verified: Boolean(ctx?.identity?.verified),
        },
        resource: {
          type: 'investigation',
          id: (input.report as { id?: string }).id ?? null,
        },
        metadata: {
          uiLanguage,
          messageLength: input.question.length,
          historyTurns: history.length,
        },
      });

      return sendSuccess(res, reply, { ctx });
    } catch (err) {
      return sendError(res, err, { ctx, uiLanguage });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Submits an asynchronous background job with correlation propagation.
   */
  public async submitJob(
    req: Request,
    res: Response,
    input: ValidatedJobSubmitRequest
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    try {
      const result = await this.jobService.submitJobForRequest(
        req,
        res,
        input
      );
      if (!result.ok) {
        throw new RateLimitError('Session creation rate limit exceeded for job submission.', {
          code: 'SESSION_CREATE_RATE_LIMIT',
          retryAfterSec: result.retryAfterSec,
        });
      }
      return sendSuccess(res, result, {
        ctx,
        statusCode: result.created ? 201 : 200,
      });
    } catch (err) {
      return sendError(res, err, { ctx });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Retrieves status for a verified user's owned background job.
   */
  public async getJob(req: Request, res: Response, jobId: string): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    try {
      const job = await this.jobService.getJobForRequest(req, res, jobId);
      return sendSuccess(res, { job }, { ctx });
    } catch (err) {
      return sendError(res, err, { ctx });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Cancels a running or queued background job with ownership validation.
   */
  public async cancelJob(
    req: Request,
    res: Response,
    jobId: string,
    reason?: string
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    try {
      const result = await this.jobService.cancelJobForRequest(
        req,
        res,
        jobId,
        reason
      );
      return sendSuccess(res, result, { ctx });
    } catch (err) {
      return sendError(res, err, { ctx });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Lists caller's background jobs with pagination.
   */
  public async listJobs(req: Request, res: Response, limit?: number): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    try {
      const result = await this.jobService.listJobsForRequest(req, res, { limit });
      return sendSuccess(res, result, { ctx });
    } catch (err) {
      return sendError(res, err, { ctx });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Resolves a public domain with telemetry and SSRF validation.
   */
  public async resolveDomain(
    req: Request,
    res: Response,
    input: { input: string; stripWww?: boolean; allowIpLiteral?: boolean }
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    try {
      const result: ResolvedDomainInfo = await resolvePublicDomainWithEvents(
        input.input,
        {
          stripWww: input.stripWww,
          allowIpLiteral: input.allowIpLiteral,
          correlationId: ctx?.correlationId,
          eventService: this.eventService,
        }
      );
      return sendSuccess(res, result, { ctx });
    } catch (err) {
      return sendError(res, err, { ctx });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Extracts a structured, UUIDv7-identified claim while preserving verbatim original text.
   */
  public async extractClaim(
    req: Request,
    res: Response,
    input: ValidatedEvidenceExtractClaimRequest
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    try {
      const claim = this.evidenceEngine.extractClaim(input.claim, {
        language: input.language,
      });
      return sendSuccess(res, claim, { ctx });
    } catch (err) {
      return sendError(res, err, { ctx, uiLanguage: input.language ?? 'bn' });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Executes the full Evidence Intelligence Engine pipeline across configured providers
   * with credibility assessment, independence clustering, contradiction detection,
   * explainable outcome synthesis, and provenance tracking.
   */
  public async verifyEvidence(
    req: Request,
    res: Response,
    input: ValidatedEvidenceVerifyRequest
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    const correlationId = ctx?.correlationId ?? buildSafeCorrelationId(req, res);
    const uiLanguage: Language = input.uiLanguage ?? input.language ?? 'bn';
    try {
      const report = await this.evidenceEngine.verifyClaim(input.claim, {
        language: input.language,
        uiLanguage,
        providers: input.providers,
        includeCorpus: input.includeCorpus,
        verifyDois: input.verifyDois,
        maxResultsPerProvider: input.maxResultsPerProvider,
        maxTotalCandidates: input.maxTotalCandidates,
        persistHistory: input.persistHistory,
        enableSemanticReasoning: input.enableSemanticReasoning,
        correlationId,
        actor: {
          actorKind: ctx?.actorKind ?? 'anonymous_session',
          identityId: ctx?.identity?.identityId ?? null,
          sessionId: ctx?.session?.id ?? null,
          verified: Boolean(ctx?.identity?.verified),
        },
        req,
        res,
      });
      return sendSuccess(res, report, {
        ctx,
        headers: {
          'X-VERIQ-Evidence-Status': report.verificationStatus,
          'X-VERIQ-Independent-Clusters': String(report.independenceClusters.length),
        },
      });
    } catch (err) {
      return sendError(res, err, { ctx, uiLanguage });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Retrieves a persisted, caller-owned evidence verification record in read-only mode.
   * Enforces verified session authentication, ownership/tenant isolation, strict ID
   * validation, allowlisted response shaping, and sanitized error responses.
   */
  public async getEvidenceVerification(
    req: Request,
    res: Response,
    evidenceId: string
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    try {
      if (
        !this.historyService ||
        typeof this.historyService.getInvestigationEntryForRequest !== 'function'
      ) {
        throw new ServiceUnavailableError(
          'Evidence verification store is currently unavailable.',
          { code: 'EVIDENCE_STORE_UNAVAILABLE' }
        );
      }

      const lookup = await this.historyService.getInvestigationEntryForRequest(
        req,
        res,
        evidenceId
      );

      if (lookup.status === 'unauthenticated') {
        throw new AuthenticationError(
          'Authentication required to retrieve evidence verification records.',
          { code: 'UNAUTHENTICATED' }
        );
      }

      if (lookup.status === 'forbidden') {
        throw new ForbiddenError(
          'You do not have permission to access this evidence verification record.',
          { code: 'EVIDENCE_ACCESS_DENIED' }
        );
      }

      if (lookup.status === 'not_found' || !lookup.entry) {
        throw new NotFoundError(
          'Evidence verification record was not found.',
          { code: 'EVIDENCE_NOT_FOUND' }
        );
      }

      if (!lookup.entry.report) {
        throw new InternalServerError(
          'Evidence verification record could not be loaded.',
          { code: 'EVIDENCE_RECORD_INVALID' }
        );
      }

      const record: EvidenceVerificationRecord = {
        id: lookup.entry.id,
        query: lookup.entry.query,
        language: lookup.entry.language,
        createdAt: lookup.entry.createdAt,
        ...(lookup.entry.assessment ? { assessment: lookup.entry.assessment } : {}),
        sourceCount: lookup.entry.sourceCount,
        report: lookup.entry.report,
        engineVersion: EVIDENCE_VERIFICATION_ENGINE_VERSION,
        isStatisticallyCalibratedProbability: false,
      };

      return sendSuccess(res, record, {
        ctx,
        meta: {
          engineVersion: EVIDENCE_VERIFICATION_ENGINE_VERSION,
          isStatisticallyCalibratedProbability: false,
        },
      });
    } catch (err) {
      if (err instanceof ApiError) {
        return sendError(res, err, { ctx });
      }
      if (err instanceof HistoryValidationError) {
        return sendError(
          res,
          new ValidationError('Invalid evidence ID format.', {
            code: 'INVALID_EVIDENCE_ID',
          }),
          { ctx }
        );
      }
      if (err instanceof IdentityResolutionError) {
        const mapped =
          err.status === 403
            ? new ForbiddenError(
                'You do not have permission to access this evidence verification record.',
                { code: 'EVIDENCE_ACCESS_DENIED' }
              )
            : new AuthenticationError(
                'Authentication required to retrieve evidence verification records.',
                { code: 'UNAUTHENTICATED' }
              );
        return sendError(res, mapped, { ctx });
      }
      if (err instanceof DatabaseNotConfiguredError) {
        return sendError(
          res,
          new ServiceUnavailableError(
            'Evidence verification store is not configured or currently unavailable.',
            { code: 'EVIDENCE_STORE_UNAVAILABLE' }
          ),
          { ctx }
        );
      }
      // Never leak raw database error details, DSNs, hostnames, or stack traces
      return sendError(
        res,
        new InternalServerError(
          'Evidence verification record could not be retrieved.',
          { code: 'EVIDENCE_RETRIEVAL_FAILED' }
        ),
        { ctx }
      );
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Reports lightweight, non-secret operational health for the Dedicated Evidence Verification API.
   * Performs zero database writes and never exposes DSNs, credentials, or internal hostnames.
   */
  public async getEvidenceHealth(
    req: Request,
    res: Response
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    const correlationId = ctx?.correlationId ?? buildSafeCorrelationId(req, res);
    const apiVersion = ctx?.apiVersion ?? (res.locals?.veriqApiVersion as string | undefined) ?? 'v1';
    const timestamp = new Date().toISOString();

    try {
      const evidenceEngineStatus: EvidenceHealthDependencyStatus = {
        status:
          this.evidenceEngine && typeof this.evidenceEngine.verifyClaim === 'function'
            ? 'ok'
            : 'unavailable',
        required: true,
      };

      const sessionLifecycleStatus: EvidenceHealthDependencyStatus = {
        status:
          this.sessionLifecycle &&
          typeof this.sessionLifecycle.validateRequestSession === 'function'
            ? 'ok'
            : 'unavailable',
        required: true,
      };

      let storeStatus: EvidenceHealthDependencyStatus['status'] = 'unavailable';
      if (this.historyService && typeof this.historyService.isConfigured === 'function') {
        let configured = false;
        try {
          configured = this.historyService.isConfigured();
        } catch {
          configured = false;
        }
        if (!configured) {
          storeStatus = 'unconfigured';
        } else if (typeof this.historyService.healthCheck === 'function') {
          let timer: ReturnType<typeof setTimeout> | undefined;
          try {
            const healthy = await Promise.race<boolean>([
              this.historyService.healthCheck(),
              new Promise<boolean>((resolve) => {
                timer = setTimeout(() => resolve(false), 2500);
              }),
            ]);
            storeStatus = healthy ? 'ok' : 'degraded';
          } catch {
            storeStatus = 'degraded';
          } finally {
            if (timer) clearTimeout(timer);
          }
        } else {
          storeStatus = 'ok';
        }
      }

      const evidenceStoreStatus: EvidenceHealthDependencyStatus = {
        status: storeStatus,
        required: true,
      };

      const auditServiceStatus: EvidenceHealthDependencyStatus = {
        status:
          this.auditService && typeof this.auditService.recordAuditEvent === 'function'
            ? 'ok'
            : 'unavailable',
        required: false,
      };

      const eventServiceStatus: EvidenceHealthDependencyStatus = {
        status:
          this.eventService && typeof this.eventService.emitSafe === 'function'
            ? 'ok'
            : 'unavailable',
        required: false,
      };

      const criticalHealthy =
        evidenceEngineStatus.status === 'ok' &&
        evidenceStoreStatus.status === 'ok' &&
        sessionLifecycleStatus.status === 'ok';

      const health: EvidenceHealthResponse = {
        status: criticalHealthy ? 'ok' : 'degraded',
        apiVersion: EVIDENCE_API_SCHEMA_VERSION,
        engineVersion: EVIDENCE_VERIFICATION_ENGINE_VERSION,
        timestamp,
        dependencies: {
          evidenceEngine: evidenceEngineStatus,
          evidenceStore: evidenceStoreStatus,
          sessionLifecycle: sessionLifecycleStatus,
          auditService: auditServiceStatus,
          eventService: eventServiceStatus,
        },
      };

      const durationMs = ctx ? ctx.getDurationMs() : 0;
      if (criticalHealthy) {
        return sendSuccess(res, health, {
          req,
          ctx,
          statusCode: 200,
          envelope: true,
          meta: {
            engineVersion: EVIDENCE_VERIFICATION_ENGINE_VERSION,
            isStatisticallyCalibratedProbability: false,
          },
        });
      }

      if (!res.headersSent) {
        res.setHeader('X-VERIQ-Correlation-Id', correlationId);
        res.setHeader(API_VERSION_HEADER, apiVersion === 'v1' ? EVIDENCE_API_SCHEMA_VERSION : 'legacy');
        res.setHeader(API_DURATION_HEADER, String(durationMs));
      }
      return res.status(503).json({
        ok: false,
        data: health,
        meta: {
          correlationId,
          timestamp,
          apiVersion: EVIDENCE_API_SCHEMA_VERSION,
          durationMs,
          engineVersion: EVIDENCE_VERIFICATION_ENGINE_VERSION,
          isStatisticallyCalibratedProbability: false,
        },
      });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Executes the Phase 4 Unified End-to-End Workflow:
   * Search / Evidence Collection -> Deduplication & Provenance -> Credibility &
   * Independence Clustering -> Semantic/Context/NLI Reasoning -> Verification
   * (all 5 outcomes) -> Bilingual Report -> History Persistence.
   */
  public async investigateUnified(
    req: Request,
    res: Response,
    input: ValidatedUnifiedWorkflowRequest
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    const correlationId = ctx?.correlationId ?? buildSafeCorrelationId(req, res);
    const uiLanguage: Language = input.uiLanguage ?? input.language ?? 'bn';
    try {
      const outcome = await this.unifiedWorkflow.runUnifiedInvestigation({
        query: input.query,
        language: input.language,
        uiLanguage,
        mode: input.mode ?? 'unified',
        forceRefresh: input.forceRefresh,
        providers: input.providers,
        includeCorpus: input.includeCorpus,
        verifyDois: input.verifyDois,
        maxResultsPerProvider: input.maxResultsPerProvider,
        maxTotalCandidates: input.maxTotalCandidates,
        enableSemanticReasoning: input.enableSemanticReasoning,
        persistHistory: input.persistHistory,
        timeoutMs: input.timeoutMs,
        correlationId,
        actor: {
          actorKind: ctx?.actorKind ?? 'anonymous_session',
          identityId: ctx?.identity?.identityId ?? null,
          sessionId: ctx?.session?.id ?? null,
          verified: Boolean(ctx?.identity?.verified),
        },
        req,
        res,
      });

      if (outcome.historyPersistence) {
        applyHistoryResponseHeaders(res, outcome.historyPersistence);
      }

      const headers: Record<string, string> = {
        'X-VERIQ-Pipeline-Mode': outcome.pipelineMode,
        'X-VERIQ-Model-Used': outcome.modelUsed,
        'X-VERIQ-Fallback-Used': String(outcome.usedFallback),
        'X-VERIQ-Cache': outcome.cacheHit ? 'HIT' : 'MISS',
      };
      if (outcome.report.evidenceIntelligence) {
        headers['X-VERIQ-Evidence-Status'] =
          outcome.report.evidenceIntelligence.verificationStatus;
        headers['X-VERIQ-Independent-Clusters'] = String(
          outcome.report.evidenceIntelligence.independentClusterCount
        );
      }

      return sendSuccess(res, outcome.report, { ctx, headers });
    } catch (err) {
      return sendError(res, err, { ctx, uiLanguage });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Retrieves a caller-owned investigation report from existing HistoryPersistenceService.
   */
  public async getInvestigation(
    req: Request,
    res: Response,
    investigationId: string
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    try {
      const entry = await this.unifiedWorkflow.getInvestigationForRequest(
        req,
        res,
        investigationId
      );
      if (!entry) {
        throw new NotFoundError('Investigation report was not found in this session.', {
          code: 'INVESTIGATION_NOT_FOUND',
        });
      }
      return sendSuccess(res, entry, { ctx });
    } catch (err) {
      return sendError(res, err, { ctx });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Registers a graceful shutdown hook that halts job queues, drains active requests,
   * flushes events, and closes listeners safely.
   */
  public registerGracefulShutdown(
    server: { close: (cb?: (err?: Error) => void) => void },
    options?: {
      timeoutMs?: number;
      onShutdown?: () => Promise<void>;
    }
  ): () => Promise<void> {
    const timeoutMs = options?.timeoutMs ?? 10_000;

    return async (): Promise<void> => {
      if (this.isShuttingDown) return;
      this.isShuttingDown = true;

      try {
        await this.jobService.stopWorker();
      } catch {
        // Ignore job worker stop failures
      }

      // Allow in-flight requests to complete up to timeoutMs
      const deadline = Date.now() + timeoutMs;
      while (this.inFlightRequests > 0 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 50));
      }

      if (options?.onShutdown) {
        try {
          await options.onShutdown();
        } catch {
          // Suppress onShutdown errors
        }
      }

      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    };
  }
}

export function registerGracefulShutdown(
  server: { close: (cb?: (err?: Error) => void) => void },
  options: {
    orchestrator: ApiOrchestrator;
    timeoutMs?: number;
    onShutdown?: () => Promise<void>;
  }
): () => Promise<void> {
  return options.orchestrator.registerGracefulShutdown(server, options);
}

export interface CreateOrchestratedApiRouterOptions {
  version?: ApiVersion;
  heavyLimiter?: ReturnType<typeof createRateLimiter>;
  getEnv?: () => NodeJS.ProcessEnv;
}

/**
 * Creates an Express router backed by ApiOrchestrator.
 * Can be mounted at `/api` (for legacy unversioned parity) and `/api/v1` (for explicit v1 contracts).
 */
export function createOrchestratedApiRouter(
  orchestrator: ApiOrchestrator,
  options?: CreateOrchestratedApiRouterOptions
): Router {
  const router = express.Router();
  const getEnv = options?.getEnv ?? orchestrator.getEnvProvider();
  const heavyLimiter =
    options?.heavyLimiter ?? createRateLimiter({ windowMs: 60_000, maxRequests: 20 });

  // 1. Mount RequestContext middleware
  router.use(
    requestContextMiddleware({
      getEnv,
      sessionLifecycle: orchestrator.sessionLifecycle,
      resolveSession: true,
    })
  );

  // 2. Search
  router.post(
    '/search',
    (req, res, next) => heavyLimiter.middleware(req, res, next),
    validateRequest({ body: SearchRequestSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.search(req, res, req.body as ValidatedSearchRequest);
    }
  );

  // 3. Investigation
  router.post(
    '/investigate',
    (req, res, next) => heavyLimiter.middleware(req, res, next),
    validateRequest({ body: InvestigationRequestSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.investigate(req, res, req.body as ValidatedInvestigationRequest);
    }
  );

  // 4. Translate Report
  router.post(
    '/investigate/translate',
    (req, res, next) => heavyLimiter.middleware(req, res, next),
    validateRequest({ body: TranslateRequestSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.translate(req, res, req.body as ValidatedTranslateRequest);
    }
  );
  router.post(
    '/translate',
    (req, res, next) => heavyLimiter.middleware(req, res, next),
    validateRequest({ body: TranslateRequestSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.translate(req, res, req.body as ValidatedTranslateRequest);
    }
  );

  // 5. Context-grounded Assistant
  router.post(
    '/assistant',
    (req, res, next) => heavyLimiter.middleware(req, res, next),
    validateRequest({ body: AssistantRequestSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.assistant(req, res, req.body as ValidatedAssistantRequest);
    }
  );

  // 6. Background Jobs
  router.post(
    '/jobs',
    validateRequest({ body: BackgroundJobSubmitSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.submitJob(req, res, req.body as ValidatedJobSubmitRequest);
    }
  );
  router.get(
    '/jobs',
    validateRequest({ query: PaginationQuerySchema }),
    async (req: Request, res: Response) => {
      const limit = Number(req.query.limit ?? 50);
      await orchestrator.listJobs(req, res, limit);
    }
  );
  router.get(
    '/jobs/:jobId',
    validateRequest({ params: buildUuidParamSchema('jobId') }),
    async (req: Request, res: Response) => {
      await orchestrator.getJob(req, res, req.params.jobId);
    }
  );
  router.post(
    '/jobs/:jobId/cancel',
    validateRequest({ params: buildUuidParamSchema('jobId') }),
    async (req: Request, res: Response) => {
      const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
      await orchestrator.cancelJob(req, res, req.params.jobId, reason);
    }
  );

  // 7. Domain Resolution
  router.post(
    '/domain/resolve',
    validateRequest({ body: DomainResolveInputSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.resolveDomain(req, res, req.body as { input: string; stripWww?: boolean });
    }
  );

  // 7b. Evidence Intelligence Engine (additive endpoints)
  router.post(
    '/evidence/claims/extract',
    validateRequest({ body: EvidenceExtractClaimRequestSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.extractClaim(
        req,
        res,
        req.body as ValidatedEvidenceExtractClaimRequest
      );
    }
  );
  router.post(
    '/evidence/verify',
    (req, res, next) => heavyLimiter.middleware(req, res, next),
    validateRequest({ body: EvidenceVerifyRequestSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.verifyEvidence(
        req,
        res,
        req.body as ValidatedEvidenceVerifyRequest
      );
    }
  );
  router.get(
    '/evidence/health',
    async (req: Request, res: Response) => {
      await orchestrator.getEvidenceHealth(req, res);
    }
  );
  router.get(
    '/evidence/verify/:id',
    validateRequest({ params: EvidenceIdParamSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.getEvidenceVerification(
        req,
        res,
        String(req.params.id ?? '')
      );
    }
  );

  // 7c. Phase 4 Unified End-to-End Investigation Workflow (additive endpoints)
  router.post(
    '/workflow/investigate',
    (req, res, next) => heavyLimiter.middleware(req, res, next),
    validateRequest({ body: UnifiedWorkflowRequestSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.investigateUnified(
        req,
        res,
        req.body as ValidatedUnifiedWorkflowRequest
      );
    }
  );
  router.get(
    '/investigations/:investigationId',
    validateRequest({ params: InvestigationIdParamSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.getInvestigation(
        req,
        res,
        String(req.params.investigationId ?? '')
      );
    }
  );

  // 8. 404 handler for unmatched routes inside this router
  router.use((_req: Request, res: Response) => {
    res.status(404).json({
      code: 'API_NOT_FOUND',
      message: 'The requested API endpoint does not exist.',
    });
  });

  // 9. Centralized Error Handling
  router.use(centralApiErrorHandler());

  return router;
}

export function createApiOrchestrator(
  deps: ApiOrchestratorDependencies
): ApiOrchestrator {
  return new ApiOrchestrator(deps);
}
