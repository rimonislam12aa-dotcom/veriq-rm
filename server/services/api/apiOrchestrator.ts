import type { IncomingMessage, ServerResponse } from 'node:http';
import express, { type NextFunction, type Request, type Response, type Router } from 'express';
import type {
  AssessmentLabel,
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
  ConflictError,
  ForbiddenError,
  InternalServerError,
  NotFoundError,
  RateLimitError,
  ServiceUnavailableError,
  ValidationError,
  classifyError,
} from './apiError.js';
import {
  computeHttpIdempotencyHash,
  extractAndValidateIdempotencyKey,
  IDEMPOTENCY_REPLAY_HEADER,
  normalizeIdempotencyEndpoint,
  type ApiIdempotencyStore,
  type IdempotencyBeginResult,
} from './apiIdempotency.js';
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
  assertApiScope,
  type ApiKeyAuthService,
  type ApiScope,
} from './apiAuth.js';
import {
  ALLOWED_TENANT_EVIDENCE_ASSESSMENTS,
  type TenantEvidenceStore,
} from './apiTenantStore.js';
import {
  normalizeUsageEventIdempotencyKey,
  type ApiUsageMeter,
  type TenantRateLimiter,
} from './apiRateLimit.js';
import {
  API_DURATION_HEADER,
  API_VERSION_HEADER,
  buildSafeCorrelationId,
  getRequestContext,
  requestContextMiddleware,
  type ApiVersion,
  type RequestContext,
} from './requestContext.js';
import {
  createUnifiedAuthService,
  type UnifiedAuthService,
} from './unifiedAuth.js';

export interface ShutdownStatus {
  state:
    | 'idle'
    | 'draining'
    | 'completed'
    | 'completed_after_timeout'
    | 'blocked_drain_timeout'
    | 'failed';
  shuttingDown: boolean;
  timedOut: boolean;
  poolsClosed: boolean;
  remainingInFlightAtTimeout: number;
  activeRequests: number;
  activeHttpResponses: number;
  pendingBackgroundWork: number;
  cleanupError: string | null;
}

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
  idempotencyStore?: ApiIdempotencyStore | null;
  apiAuthService?: ApiKeyAuthService | null;
  tenantEvidenceStore?: TenantEvidenceStore | null;
  tenantRateLimiter?: TenantRateLimiter | null;
  usageMeter?: ApiUsageMeter | null;
  runSearch?: typeof runIntelligentWebSearchWithMeta;
  runInvestigate?: typeof runEvidenceInvestigationWithMeta;
  onBeforeDrain?: () => void | Promise<void>;
  onShutdownCleanup?: () => void | Promise<void>;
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
  public readonly idempotencyStore: ApiIdempotencyStore | null;
  public readonly apiAuthService: ApiKeyAuthService | null;
  public readonly tenantEvidenceStore: TenantEvidenceStore | null;
  public readonly tenantRateLimiter: TenantRateLimiter | null;
  public readonly usageMeter: ApiUsageMeter | null;
  private readonly runSearchFn: typeof runIntelligentWebSearchWithMeta;
  private readonly runInvestigateFn: typeof runEvidenceInvestigationWithMeta;
  private readonly onBeforeDrain?: () => void | Promise<void>;
  private readonly onShutdownCleanup?: () => void | Promise<void>;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private inFlightRequests = 0;
  private pendingBackgroundWork = 0;
  private readonly activeHttpResponses = new Set<Response>();
  private isShuttingDown = false;
  private shutdownPromise: Promise<ShutdownStatus> | null = null;
  private drainCompletionPromise: Promise<ShutdownStatus> | null = null;
  private drainWaiters: Array<() => void> = [];
  private triggerDeferredCleanup: (() => void) | null = null;
  private shutdownStatus: ShutdownStatus = {
    state: 'idle',
    shuttingDown: false,
    timedOut: false,
    poolsClosed: false,
    remainingInFlightAtTimeout: 0,
    activeRequests: 0,
    activeHttpResponses: 0,
    pendingBackgroundWork: 0,
    cleanupError: null,
  };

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
    this.idempotencyStore = deps.idempotencyStore ?? null;
    this.apiAuthService = deps.apiAuthService ?? null;
    this.tenantEvidenceStore = deps.tenantEvidenceStore ?? null;
    this.tenantRateLimiter = deps.tenantRateLimiter ?? null;
    this.usageMeter = deps.usageMeter ?? null;
    this.onBeforeDrain = deps.onBeforeDrain;
    this.onShutdownCleanup = deps.onShutdownCleanup;
    this.getEnv = deps.getEnv ?? (() => process.env);
  }

  public getInFlightCount(): number {
    return this.inFlightRequests + this.activeHttpResponses.size;
  }

  private getTotalActiveWorkCount(): number {
    return (
      this.inFlightRequests +
      this.activeHttpResponses.size +
      this.pendingBackgroundWork +
      (this.tenantRateLimiter?.getPendingWorkCount() ?? 0) +
      (this.usageMeter?.getPendingWriteCount() ?? 0)
    );
  }

  private refreshStatusCounts(): ShutdownStatus {
    this.shutdownStatus = {
      ...this.shutdownStatus,
      activeRequests: this.inFlightRequests,
      activeHttpResponses: this.activeHttpResponses.size,
      pendingBackgroundWork:
        this.pendingBackgroundWork +
        (this.tenantRateLimiter?.getPendingWorkCount() ?? 0) +
        (this.usageMeter?.getPendingWriteCount() ?? 0),
    };
    return { ...this.shutdownStatus };
  }

  public notifyDrainProgress(): void {
    const waiters = this.drainWaiters.splice(0, this.drainWaiters.length);
    for (const wake of waiters) {
      wake();
    }
    if (this.getTotalActiveWorkCount() === 0 && this.triggerDeferredCleanup) {
      const trigger = this.triggerDeferredCleanup;
      this.triggerDeferredCleanup = null;
      trigger();
    }
  }

  public getShutdownStatus(): ShutdownStatus {
    return this.refreshStatusCounts();
  }

  public async waitForDrainCompletion(): Promise<ShutdownStatus> {
    if (this.drainCompletionPromise) {
      return this.drainCompletionPromise;
    }
    if (this.shutdownPromise) {
      const status = await this.shutdownPromise;
      if (this.drainCompletionPromise) {
        return this.drainCompletionPromise;
      }
      return status;
    }
    return this.getShutdownStatus();
  }

  public trackBackgroundWork<T>(promise: Promise<T>): Promise<T> {
    this.pendingBackgroundWork += 1;
    return promise.finally(() => {
      this.pendingBackgroundWork = Math.max(0, this.pendingBackgroundWork - 1);
      this.notifyDrainProgress();
    });
  }

  public isTerminating(): boolean {
    return this.isShuttingDown;
  }

  /**
   * Express middleware mounted before DB-backed routes/middleware.
   * When shutdown is active, immediately rejects new requests with HTTP 503 and
   * `Connection: close` without invoking downstream handlers or counting rejected
   * requests as in-flight.
   */
  public createShutdownGateMiddleware() {
    return (_req: Request, res: Response, next: NextFunction): void => {
      if (this.isShuttingDown) {
        res.setHeader('Connection', 'close');
        sendError(
          res,
          new ServiceUnavailableError(
            'Server is shutting down and cannot accept new requests.',
            {
              code: 'SERVER_SHUTTING_DOWN',
              retryAfterSec: 5,
            }
          )
        );
        return;
      }

      if (!this.activeHttpResponses.has(res)) {
        this.activeHttpResponses.add(res);
        let released = false;
        const release = () => {
          if (released) return;
          released = true;
          queueMicrotask(() => {
            this.activeHttpResponses.delete(res);
            this.notifyDrainProgress();
          });
        };
        res.once('finish', release);
        res.once('close', release);
      }

      next();
    };
  }

  public getEnvProvider(): () => NodeJS.ProcessEnv {
    return this.getEnv;
  }

  private incrementInFlight(): void {
    this.inFlightRequests += 1;
  }

  private decrementInFlight(): void {
    this.inFlightRequests = Math.max(0, this.inFlightRequests - 1);
    this.notifyDrainProgress();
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
      if (ctx?.apiPrincipal) {
        assertApiScope(ctx.apiPrincipal, 'jobs:write');
        const result = await this.jobService.submitJobForOrganization(
          req,
          res,
          ctx.apiPrincipal,
          input
        );
        return sendSuccess(res, result, {
          ctx,
          statusCode: result.created ? 201 : 200,
        });
      }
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
   * Retrieves status for a verified user's or organization's owned background job.
   */
  public async getJob(req: Request, res: Response, jobId: string): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    try {
      if (ctx?.apiPrincipal) {
        assertApiScope(ctx.apiPrincipal, 'jobs:read');
        const job = await this.jobService.getJobForOrganization(req, ctx.apiPrincipal, jobId);
        return sendSuccess(res, { job }, { ctx });
      }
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
      if (ctx?.apiPrincipal) {
        assertApiScope(ctx.apiPrincipal, 'jobs:write');
        const result = await this.jobService.cancelJobForOrganization(
          req,
          ctx.apiPrincipal,
          jobId,
          reason
        );
        return sendSuccess(res, result, { ctx });
      }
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
      if (ctx?.apiPrincipal) {
        assertApiScope(ctx.apiPrincipal, 'jobs:read');
        const result = await this.jobService.listJobsForOrganization(ctx.apiPrincipal, { limit });
        return sendSuccess(res, result, { ctx });
      }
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
      const apiPrincipal = ctx?.apiPrincipal ?? null;
      if (apiPrincipal) {
        assertApiScope(apiPrincipal, 'evidence:verify');
      }
      const persistTenantEvidence = async (report: Awaited<ReturnType<EvidenceIntelligenceService['verifyClaim']>>) => {
        if (
          !apiPrincipal ||
          input.persistHistory === false ||
          !this.tenantEvidenceStore ||
          !this.tenantEvidenceStore.isConfigured()
        ) {
          return;
        }
        const assessmentRaw =
          report.legacyReport?.assessment ?? report.verificationStatus ?? null;
        const safeAssessment =
          assessmentRaw && ALLOWED_TENANT_EVIDENCE_ASSESSMENTS.has(assessmentRaw)
            ? assessmentRaw
            : null;
        await this.tenantEvidenceStore.upsertRecord({
          organizationId: apiPrincipal.organizationId,
          entryId: report.id,
          consumerId: apiPrincipal.consumerId,
          credentialId: apiPrincipal.credentialId,
          query: report.claim.originalText,
          language: report.reportLanguage === 'en' ? 'en' : 'bn',
          assessment: safeAssessment,
          sourceCount:
            report.legacyReport?.sections?.sourceAnalysis?.length ??
            report.supportingEvidence.length +
              report.contradictingEvidence.length +
              report.contextualEvidence.length,
          payloadJson: (report.legacyReport ?? report) as unknown as Record<string, unknown>,
        });
      };

      const keyCheck = extractAndValidateIdempotencyKey(req.headers);

      if (!keyCheck.present || !keyCheck.key) {
        const report = await this.evidenceEngine.verifyClaim(input.claim, {
          language: input.language,
          uiLanguage,
          providers: input.providers,
          includeCorpus: input.includeCorpus,
          verifyDois: input.verifyDois,
          maxResultsPerProvider: input.maxResultsPerProvider,
          maxTotalCandidates: input.maxTotalCandidates,
          // External API consumers persist to tenant_evidence_records, never browser history.
          persistHistory: apiPrincipal ? false : input.persistHistory,
          enableSemanticReasoning: input.enableSemanticReasoning,
          correlationId,
          actor: apiPrincipal
            ? {
                actorKind: 'api_consumer',
                identityId: apiPrincipal.organizationId,
                sessionId: null,
                verified: true,
              }
            : {
                actorKind: ctx?.actorKind ?? 'anonymous_session',
                identityId: ctx?.identity?.identityId ?? null,
                sessionId: ctx?.session?.id ?? null,
                verified: Boolean(ctx?.identity?.verified),
              },
          req,
          res,
        });
        await persistTenantEvidence(report);
        return sendSuccess(res, report, {
          ctx,
          headers: {
            'X-VERIQ-Evidence-Status': report.verificationStatus,
            'X-VERIQ-Independent-Clusters': String(report.independenceClusters.length),
          },
        });
      }

      // Idempotent path: authenticate caller strictly from verified API credential OR session cookie
      let ownerSessionId: string | null = null;
      let ownerOrganizationId: string | null = null;
      let credentialId: string | null = null;
      let verifiedActor: {
        actorKind: 'anonymous_session' | 'registered_user' | 'api_consumer';
        identityId: string;
        sessionId: string | null;
        verified: boolean;
      };
      if (apiPrincipal) {
        ownerOrganizationId = apiPrincipal.organizationId;
        credentialId = apiPrincipal.credentialId;
        verifiedActor = {
          actorKind: 'api_consumer',
          identityId: apiPrincipal.organizationId,
          sessionId: null,
          verified: true,
        };
      } else {
        try {
          if (
            !this.sessionLifecycle ||
            typeof this.sessionLifecycle.validateRequestSession !== 'function' ||
            !this.identityService ||
            typeof this.identityService.getHistoryOwnerSessionId !== 'function'
          ) {
            throw new ServiceUnavailableError(
              'Session authentication service is unavailable for idempotent verification.',
              { code: 'IDEMPOTENCY_STORE_UNAVAILABLE' }
            );
          }

          const validated = await this.sessionLifecycle.validateRequestSession(req, res, {
            touch: false,
            clearInvalidCookie: true,
          });
          if (!validated.valid || !validated.session || !validated.identity) {
            throw new AuthenticationError(
              'Authentication required for idempotent evidence verification.',
              { code: 'UNAUTHENTICATED' }
            );
          }

          ownerSessionId = this.identityService.getHistoryOwnerSessionId(validated.identity);
          verifiedActor = {
            actorKind: validated.identity.kind,
            identityId: validated.identity.identityId,
            sessionId: validated.session.id,
            verified: true,
          };
        } catch (authErr) {
          if (authErr instanceof DatabaseNotConfiguredError) {
            throw new ServiceUnavailableError(
              'Session verification storage is unavailable for idempotent verification.',
              { code: 'IDEMPOTENCY_STORE_UNAVAILABLE' }
            );
          }
          if (authErr instanceof IdentityResolutionError) {
            throw new AuthenticationError(
              'Authentication required for idempotent evidence verification.',
              { code: 'UNAUTHENTICATED' }
            );
          }
          throw authErr;
        }
      }

      // Fail closed when durable idempotency ledger is unavailable
      if (!this.idempotencyStore || !this.idempotencyStore.isConfigured()) {
        throw new ServiceUnavailableError(
          'Durable idempotency ledger is temporarily unavailable.',
          { code: 'IDEMPOTENCY_STORE_UNAVAILABLE' }
        );
      }

      const endpoint = normalizeIdempotencyEndpoint(req);
      const requestHash = computeHttpIdempotencyHash({
        method: 'POST',
        endpoint,
        body: input,
      });

      const ownerArgs = ownerOrganizationId
        ? {
            ownerOrganizationId,
            credentialId,
            ...(ctx?.apiPrincipal?.environment
              ? { environment: ctx.apiPrincipal.environment }
              : {}),
          }
        : { ownerSessionId };

      let beginOutcome: IdempotencyBeginResult;
      try {
        beginOutcome = await this.idempotencyStore.beginOrReplay({
          ...ownerArgs,
          httpMethod: 'POST',
          endpoint,
          idempotencyKey: keyCheck.key,
          requestHash,
        });
      } catch (storeErr) {
        if (storeErr instanceof ApiError) {
          throw storeErr;
        }
        throw new ServiceUnavailableError(
          'Durable idempotency ledger is temporarily unavailable.',
          { code: 'IDEMPOTENCY_STORE_UNAVAILABLE' }
        );
      }

      if (beginOutcome.outcome === 'conflict') {
        throw new ConflictError(
          'Idempotency-Key was already used with a different request payload.',
          { code: 'IDEMPOTENCY_KEY_CONFLICT' }
        );
      }

      if (beginOutcome.outcome === 'in_progress') {
        throw new ConflictError(
          'An identical idempotent verification request is currently in progress.',
          {
            code: 'IDEMPOTENCY_REQUEST_IN_PROGRESS',
            retryAfterSec: 2,
          }
        );
      }

      if (beginOutcome.outcome === 'replay') {
        if (beginOutcome.record.responseTooLarge) {
          throw new ConflictError(
            'Stored idempotent response exceeded maximum size and cannot be replayed.',
            { code: 'IDEMPOTENCY_RESPONSE_UNAVAILABLE' }
          );
        }

        if (beginOutcome.record.status === 'failed') {
          const storedErr = beginOutcome.record.responseBodyJson;
          const statusCode = beginOutcome.record.responseStatusCode ?? 400;
          const code =
            storedErr?.code ??
            beginOutcome.record.failureCode ??
            'IDEMPOTENT_REQUEST_FAILED';
          const message = storedErr?.message ?? 'Evidence verification failed.';
          res.setHeader(IDEMPOTENCY_REPLAY_HEADER, 'true');
          return sendError(res, new ApiError(message, { code, statusCode }), {
            ctx,
            uiLanguage,
          });
        }

        const storedBody = beginOutcome.record.responseBodyJson;
        if (
          !storedBody ||
          storedBody.format !== 'evidence_report' ||
          storedBody.data === undefined
        ) {
          throw new ConflictError(
            'Stored idempotent response is unavailable for replay.',
            { code: 'IDEMPOTENCY_RESPONSE_UNAVAILABLE' }
          );
        }

        const replayHeaders: Record<string, string> = {
          ...(beginOutcome.record.responseHeadersJson ?? {}),
          [IDEMPOTENCY_REPLAY_HEADER]: 'true',
        };
        return sendSuccess(res, storedBody.data, {
          ctx,
          statusCode: beginOutcome.record.responseStatusCode ?? 200,
          headers: replayHeaders,
        });
      }

      // Fresh claim acquired: execute Evidence Intelligence Engine once
      try {
        const report = await this.evidenceEngine.verifyClaim(input.claim, {
          language: input.language,
          uiLanguage,
          providers: input.providers,
          includeCorpus: input.includeCorpus,
          verifyDois: input.verifyDois,
          maxResultsPerProvider: input.maxResultsPerProvider,
          maxTotalCandidates: input.maxTotalCandidates,
          persistHistory: apiPrincipal ? false : input.persistHistory,
          enableSemanticReasoning: input.enableSemanticReasoning,
          correlationId,
          actor: verifiedActor,
          req,
          res,
        });
        await persistTenantEvidence(report);

        const responseHeaders: Record<string, string> = {
          'X-VERIQ-Evidence-Status': report.verificationStatus,
          'X-VERIQ-Independent-Clusters': String(report.independenceClusters.length),
        };

        try {
          await this.idempotencyStore.complete({
            recordId: beginOutcome.record.id,
            ...(ownerOrganizationId ? { ownerOrganizationId } : { ownerSessionId }),
            requestHash,
            statusCode: 200,
            body: {
              format: 'evidence_report',
              data: report,
            },
            headers: responseHeaders,
          });
        } catch {
          throw new ServiceUnavailableError(
            'Durable idempotency ledger failed to persist the verification result.',
            { code: 'IDEMPOTENCY_STORE_UNAVAILABLE' }
          );
        }

        return sendSuccess(res, report, {
          ctx,
          headers: {
            ...responseHeaders,
            [IDEMPOTENCY_REPLAY_HEADER]: 'false',
          },
        });
      } catch (execErr) {
        if (
          execErr instanceof ApiError &&
          execErr.code === 'IDEMPOTENCY_STORE_UNAVAILABLE'
        ) {
          throw execErr;
        }
        const classified = classifyError(execErr, uiLanguage);
        const retryable =
          classified.statusCode >= 500 ||
          classified.statusCode === 429 ||
          classified.statusCode === 408;

        try {
          await this.idempotencyStore.fail({
            recordId: beginOutcome.record.id,
            ...(ownerOrganizationId ? { ownerOrganizationId } : { ownerSessionId }),
            requestHash,
            statusCode: classified.statusCode,
            failureCode: classified.code,
            retryable,
            body: retryable
              ? null
              : {
                  format: 'error',
                  code: classified.code,
                  message: classified.safeMessage,
                },
          });
        } catch {
          // Preserve original verification error if failure recording fails
        }
        throw classified;
      }
    } catch (err) {
      return sendError(res, err, { ctx, uiLanguage });
    } finally {
      this.decrementInFlight();
    }
  }

  /**
   * Retrieves a persisted, caller-owned evidence verification record in read-only mode.
   * Enforces verified API-tenant OR session authentication, ownership/tenant isolation,
   * strict ID validation, allowlisted response shaping, and sanitized error responses.
   */
  public async getEvidenceVerification(
    req: Request,
    res: Response,
    evidenceId: string
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    try {
      if (ctx?.apiPrincipal) {
        assertApiScope(ctx.apiPrincipal, 'evidence:read');
        if (!this.tenantEvidenceStore || !this.tenantEvidenceStore.isConfigured()) {
          throw new ServiceUnavailableError(
            'Tenant evidence store is currently unavailable.',
            { code: 'EVIDENCE_STORE_UNAVAILABLE' }
          );
        }
        const tenantRow = await this.tenantEvidenceStore.getRecord(
          ctx.apiPrincipal.organizationId,
          evidenceId
        );
        if (!tenantRow) {
          throw new NotFoundError(
            'Evidence verification record was not found.',
            { code: 'EVIDENCE_NOT_FOUND' }
          );
        }
        const record: EvidenceVerificationRecord = {
          id: tenantRow.entryId,
          query: tenantRow.query,
          language: tenantRow.language,
          createdAt: tenantRow.createdAt,
          ...(tenantRow.assessment
            ? { assessment: tenantRow.assessment as AssessmentLabel }
            : {}),
          sourceCount: tenantRow.sourceCount,
          report: tenantRow.payloadJson as unknown as InvestigationReport,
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
      }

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
      const apiPrincipal = ctx?.apiPrincipal ?? null;
      if (apiPrincipal) {
        assertApiScope(apiPrincipal, 'evidence:verify');
      }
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
        // External API consumers persist to tenant_evidence_records, never browser history.
        persistHistory: apiPrincipal ? false : input.persistHistory,
        timeoutMs: input.timeoutMs,
        correlationId,
        actor: apiPrincipal
          ? {
              actorKind: 'api_consumer',
              identityId: apiPrincipal.organizationId,
              sessionId: null,
              verified: true,
            }
          : {
              actorKind: ctx?.actorKind ?? 'anonymous_session',
              identityId: ctx?.identity?.identityId ?? null,
              sessionId: ctx?.session?.id ?? null,
              verified: Boolean(ctx?.identity?.verified),
            },
        req,
        res,
      });

      if (
        apiPrincipal &&
        input.persistHistory !== false &&
        this.tenantEvidenceStore &&
        this.tenantEvidenceStore.isConfigured()
      ) {
        const assessmentRaw = outcome.report.assessment ?? null;
        const safeAssessment =
          assessmentRaw && ALLOWED_TENANT_EVIDENCE_ASSESSMENTS.has(assessmentRaw)
            ? assessmentRaw
            : null;
        await this.tenantEvidenceStore.upsertRecord({
          organizationId: apiPrincipal.organizationId,
          entryId: outcome.report.id,
          consumerId: apiPrincipal.consumerId,
          credentialId: apiPrincipal.credentialId,
          query: outcome.report.query,
          language: outcome.report.reportLanguage === 'en' ? 'en' : 'bn',
          assessment: safeAssessment,
          sourceCount: outcome.report.sections?.sourceAnalysis?.length ?? 0,
          payloadJson: outcome.report as unknown as Record<string, unknown>,
        });
      }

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
   * Retrieves a caller-owned investigation report from tenant_evidence_records (API consumer)
   * or existing HistoryPersistenceService (browser session).
   */
  public async getInvestigation(
    req: Request,
    res: Response,
    investigationId: string
  ): Promise<Response> {
    this.incrementInFlight();
    const ctx = getRequestContext(req);
    try {
      if (ctx?.apiPrincipal) {
        assertApiScope(ctx.apiPrincipal, 'evidence:read');
        if (!this.tenantEvidenceStore || !this.tenantEvidenceStore.isConfigured()) {
          throw new ServiceUnavailableError(
            'Tenant evidence store is currently unavailable.',
            { code: 'EVIDENCE_STORE_UNAVAILABLE' }
          );
        }
        const tenantRow = await this.tenantEvidenceStore.getRecord(
          ctx.apiPrincipal.organizationId,
          investigationId
        );
        if (!tenantRow) {
          throw new NotFoundError('Investigation report was not found.', {
            code: 'INVESTIGATION_NOT_FOUND',
          });
        }
        return sendSuccess(
          res,
          {
            id: tenantRow.entryId,
            query: tenantRow.query,
            language: tenantRow.language,
            assessment: tenantRow.assessment,
            sourceCount: tenantRow.sourceCount,
            createdAt: tenantRow.createdAt,
            report: tenantRow.payloadJson,
          },
          { ctx }
        );
      }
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
   * Registers an idempotent graceful shutdown hook enforcing strict ordering:
   * 1. Atomically mark `isShuttingDown = true` (middleware immediately returns 503 + Connection: close).
   * 2. Immediately call `server.close()` to stop accepting new HTTP connections.
   * 3. Stop recurring bucket cleanup scheduling before draining begins.
   * 4. Stop background job workers & close only idle keep-alive sockets.
   * 5. Drain accepted in-flight requests and pending lease-release / usage-meter work up to `timeoutMs`.
   *    - NEVER closes owned PostgreSQL pools while active accepted requests or transactions remain.
   *    - If `timeoutMs` expires with active work still running, retains all owned pools open,
   *      reports `state: 'blocked_drain_timeout'` (`poolsClosed: false`), and closes owned pools
   *      automatically only once the remaining active work finishes (`waitForDrainCompletion()`).
   * 6. Await active cleanup & close only owned PostgreSQL adapters/pools (`onShutdownCleanup` / `onShutdown`).
   * 7. Close remaining idle keep-alive connections and await HTTP server closure.
   */
  public registerGracefulShutdown(
    server: {
      close: (cb?: (err?: Error) => void) => void;
      closeIdleConnections?: () => void;
    },
    options?: {
      timeoutMs?: number;
      onShutdown?: () => Promise<void>;
    }
  ): () => Promise<ShutdownStatus> {
    const timeoutMs = Math.max(0, options?.timeoutMs ?? 10_000);

    return (): Promise<ShutdownStatus> => {
      if (this.shutdownPromise) {
        return this.shutdownPromise;
      }

      // 1. Atomically mark shutting down before yielding to the event loop
      this.isShuttingDown = true;
      this.shutdownStatus = {
        ...this.shutdownStatus,
        state: 'draining',
        shuttingDown: true,
        timedOut: false,
        poolsClosed: false,
        remainingInFlightAtTimeout: 0,
        cleanupError: null,
      };

      // 2. Immediately stop accepting new HTTP connections (awaited after drain)
      const serverClosePromise = new Promise<void>((resolve) => {
        try {
          server.close(() => resolve());
        } catch {
          resolve();
        }
      });

      let finalizeCleanupPromise: Promise<ShutdownStatus> | null = null;
      const runFinalCleanupOnce = (timedOut: boolean): Promise<ShutdownStatus> => {
        if (finalizeCleanupPromise) {
          return finalizeCleanupPromise;
        }
        finalizeCleanupPromise = (async (): Promise<ShutdownStatus> => {
          let cleanupError: string | null = null;

          if (this.onShutdownCleanup) {
            try {
              await this.onShutdownCleanup();
            } catch (err) {
              cleanupError = err instanceof Error ? err.message : 'Shutdown cleanup failed.';
            }
          }

          if (options?.onShutdown) {
            try {
              await options.onShutdown();
            } catch (err) {
              cleanupError =
                cleanupError ??
                (err instanceof Error ? err.message : 'Shutdown hook failed.');
            }
          }

          // Close any now-idle keep-alive sockets safely after accepted requests complete
          try {
            server.closeIdleConnections?.();
          } catch {
            // Ignore if unsupported
          }

          if (this.getTotalActiveWorkCount() === 0) {
            await serverClosePromise;
          } else {
            let timer: NodeJS.Timeout | undefined;
            try {
              await Promise.race([
                serverClosePromise,
                new Promise<void>((r) => {
                  timer = setTimeout(r, 25);
                  timer.unref?.();
                }),
              ]);
            } finally {
              if (timer) clearTimeout(timer);
            }
          }

          this.shutdownStatus = {
            ...this.shutdownStatus,
            state: cleanupError
              ? 'failed'
              : timedOut
                ? 'completed_after_timeout'
                : 'completed',
            shuttingDown: true,
            timedOut,
            poolsClosed: cleanupError === null,
            cleanupError,
          };
          return this.refreshStatusCounts();
        })();
        return finalizeCleanupPromise;
      };

      let resolveCompletion!: (status: ShutdownStatus) => void;
      this.drainCompletionPromise = new Promise<ShutdownStatus>((resolve) => {
        resolveCompletion = resolve;
      });

      this.shutdownPromise = (async (): Promise<ShutdownStatus> => {
        // 3. Stop recurring bucket cleanup scheduling before draining begins
        try {
          this.tenantRateLimiter?.stopCleanupLoop();
        } catch {
          // Ignore cleanup loop stop errors
        }
        if (this.onBeforeDrain) {
          try {
            await this.onBeforeDrain();
          } catch {
            // Suppress pre-drain hook errors
          }
        }

        // 4. Stop background worker polling immediately and track active job drain under bounded deadline
        try {
          if (
            typeof this.jobService.stopWorkerPolling === 'function' &&
            typeof this.jobService.getActiveWorkerTaskCount === 'function' &&
            this.jobService.getActiveWorkerTaskCount() > 0 &&
            typeof this.jobService.drainWorker === 'function'
          ) {
            this.jobService.stopWorkerPolling();
            void this.trackBackgroundWork(this.jobService.drainWorker());
          } else {
            await this.jobService.stopWorker();
          }
        } catch {
          // Ignore job worker stop failures
        }
        try {
          server.closeIdleConnections?.();
        } catch {
          // Ignore if unsupported
        }

        // 5. Drain already accepted in-flight requests + tracked DB cleanup within bounded timeout
        const deadline = Date.now() + timeoutMs;
        while (this.getTotalActiveWorkCount() > 0) {
          const remaining = deadline - Date.now();
          if (remaining <= 0) {
            break;
          }
          await Promise.race([
            new Promise<void>((resolve) => {
              this.drainWaiters.push(resolve);
            }),
            new Promise<void>((resolve) => {
              setTimeout(resolve, Math.min(25, remaining));
            }),
          ]);
        }

        // If all active requests & tracked subsystem work finished cleanly, close owned pools now
        if (this.getTotalActiveWorkCount() === 0) {
          const finalStatus = await runFinalCleanupOnce(false);
          resolveCompletion(finalStatus);
          return finalStatus;
        }

        // Bounded drain timeout expired while active requests/DB work remain open.
        // CRITICAL: Retain all required owned pools open until active requests finish!
        const remainingCount = this.getTotalActiveWorkCount();
        this.shutdownStatus = {
          ...this.shutdownStatus,
          state: 'blocked_drain_timeout',
          shuttingDown: true,
          timedOut: true,
          poolsClosed: false,
          remainingInFlightAtTimeout: remainingCount,
          cleanupError: null,
        };

        this.triggerDeferredCleanup = () => {
          void runFinalCleanupOnce(true).then(resolveCompletion);
        };
        // Re-check immediately in case final work settled between check and hook installation
        if (this.getTotalActiveWorkCount() === 0 && this.triggerDeferredCleanup) {
          const trigger = this.triggerDeferredCleanup;
          this.triggerDeferredCleanup = null;
          trigger();
          return this.drainCompletionPromise!;
        }

        return this.refreshStatusCounts();
      })();

      return this.shutdownPromise;
    };
  }
}

export function registerGracefulShutdown(
  server: {
    close: (cb?: (err?: Error) => void) => void;
    closeIdleConnections?: () => void;
  },
  options: {
    orchestrator: ApiOrchestrator;
    timeoutMs?: number;
    onShutdown?: () => Promise<void>;
  }
): () => Promise<ShutdownStatus> {
  return options.orchestrator.registerGracefulShutdown(server, options);
}

export interface CreateOrchestratedApiRouterOptions {
  version?: ApiVersion;
  heavyLimiter?: ReturnType<typeof createRateLimiter>;
  unifiedAuth?: UnifiedAuthService;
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
  const unifiedAuth =
    options?.unifiedAuth ??
    createUnifiedAuthService({
      apiAuthService: orchestrator.apiAuthService,
      getEnv,
    });

  // 0. Shutdown gate MUST execute before session/auth/DB-backed middleware
  router.use(orchestrator.createShutdownGateMiddleware());

  // 1. Mount RequestContext middleware
  router.use(
    requestContextMiddleware({
      getEnv,
      sessionLifecycle: orchestrator.sessionLifecycle,
      resolveSession: true,
    })
  );

  // 1b. Unified authentication entry point (rejects internal alert tokens & conflicting headers;
  //     strictly authenticates presented external API credentials without session fallback)
  router.use(unifiedAuth.middleware({ policy: 'external_api_or_session' }));

  // 1c. Privacy-preserving usage metering for authenticated external API consumers
  if (orchestrator.usageMeter) {
    const meter = orchestrator.usageMeter;
    router.use((req: Request, res: Response, next: NextFunction) => {
      res.once('finish', () => {
        const ctx = getRequestContext(req);
        if (!ctx?.apiPrincipal) return;
        const normalizedPath = `${req.baseUrl || ''}${req.path || ''}` || req.originalUrl || '/';
        const rawIdemHeader = req.headers['idempotency-key'];
        const idemKey = Array.isArray(rawIdemHeader) ? rawIdemHeader[0] : rawIdemHeader;
        const rawEventIdempotencyKey =
          idemKey && typeof idemKey === 'string' && idemKey.trim()
            ? `${ctx.apiPrincipal.credentialId}:${req.method}:${normalizedPath}:${idemKey.trim()}`
            : ctx.correlationId
              ? `${ctx.apiPrincipal.credentialId}:${req.method}:${normalizedPath}:${ctx.correlationId}`
              : undefined;
        const eventIdempotencyKey = rawEventIdempotencyKey
          ? normalizeUsageEventIdempotencyKey(rawEventIdempotencyKey)
          : undefined;
        meter.record({
          principal: ctx.apiPrincipal,
          endpoint: normalizedPath,
          method: req.method,
          statusCode: res.statusCode,
          units: req.method === 'POST' ? 1 : 0,
          durationMs: ctx.getDurationMs(),
          ...(eventIdempotencyKey ? { eventIdempotencyKey } : {}),
        });
        if (meter.getPendingWriteCount() > 0) {
          void orchestrator.trackBackgroundWork(meter.waitForPendingWrites());
        }
      });
      next();
    });
  }

  const heavyOrTenantLimiter = (req: Request, res: Response, next: NextFunction): void => {
    const ctx = getRequestContext(req);
    if (ctx?.apiPrincipal && orchestrator.tenantRateLimiter) {
      const limiter = orchestrator.tenantRateLimiter;
      limiter.middleware(undefined, {
        onReleaseTriggered: () => {
          if (limiter.getPendingWorkCount() > 0) {
            void orchestrator.trackBackgroundWork(limiter.waitForPendingWork());
          } else {
            orchestrator.notifyDrainProgress();
          }
        },
      })(req, res, next);
      return;
    }
    heavyLimiter.middleware(req, res, next);
  };

  const scopeIfApi = (scope: ApiScope) => {
    return (req: Request, res: Response, next: NextFunction): void => {
      if (orchestrator.apiAuthService) {
        orchestrator.apiAuthService.requireScopeForApiConsumer(scope)(req, res, next);
        return;
      }
      next();
    };
  };

  // 2. Search
  router.post(
    '/search',
    scopeIfApi('search:run'),
    heavyOrTenantLimiter,
    validateRequest({ body: SearchRequestSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.search(req, res, req.body as ValidatedSearchRequest);
    }
  );

  // 3. Investigation
  router.post(
    '/investigate',
    scopeIfApi('investigate:run'),
    heavyOrTenantLimiter,
    validateRequest({ body: InvestigationRequestSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.investigate(req, res, req.body as ValidatedInvestigationRequest);
    }
  );

  // 4. Translate Report
  router.post(
    '/investigate/translate',
    scopeIfApi('translate:run'),
    heavyOrTenantLimiter,
    validateRequest({ body: TranslateRequestSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.translate(req, res, req.body as ValidatedTranslateRequest);
    }
  );
  router.post(
    '/translate',
    scopeIfApi('translate:run'),
    heavyOrTenantLimiter,
    validateRequest({ body: TranslateRequestSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.translate(req, res, req.body as ValidatedTranslateRequest);
    }
  );

  // 5. Context-grounded Assistant
  router.post(
    '/assistant',
    scopeIfApi('assistant:run'),
    heavyOrTenantLimiter,
    validateRequest({ body: AssistantRequestSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.assistant(req, res, req.body as ValidatedAssistantRequest);
    }
  );

  // 6. Background Jobs
  router.post(
    '/jobs',
    scopeIfApi('jobs:write'),
    validateRequest({ body: BackgroundJobSubmitSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.submitJob(req, res, req.body as ValidatedJobSubmitRequest);
    }
  );
  router.get(
    '/jobs',
    scopeIfApi('jobs:read'),
    validateRequest({ query: PaginationQuerySchema }),
    async (req: Request, res: Response) => {
      const limit = Number(req.query.limit ?? 50);
      await orchestrator.listJobs(req, res, limit);
    }
  );
  router.get(
    '/jobs/:jobId',
    scopeIfApi('jobs:read'),
    validateRequest({ params: buildUuidParamSchema('jobId') }),
    async (req: Request, res: Response) => {
      await orchestrator.getJob(req, res, req.params.jobId);
    }
  );
  router.post(
    '/jobs/:jobId/cancel',
    scopeIfApi('jobs:write'),
    validateRequest({ params: buildUuidParamSchema('jobId') }),
    async (req: Request, res: Response) => {
      const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
      await orchestrator.cancelJob(req, res, req.params.jobId, reason);
    }
  );

  // 7. Domain Resolution
  router.post(
    '/domain/resolve',
    scopeIfApi('domain:resolve'),
    validateRequest({ body: DomainResolveInputSchema }),
    async (req: Request, res: Response) => {
      await orchestrator.resolveDomain(req, res, req.body as { input: string; stripWww?: boolean });
    }
  );

  // 7b. Evidence Intelligence Engine (additive endpoints)
  router.post(
    '/evidence/claims/extract',
    scopeIfApi('evidence:extract'),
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
    scopeIfApi('evidence:verify'),
    heavyOrTenantLimiter,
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
    scopeIfApi('evidence:read'),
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
    scopeIfApi('evidence:verify'),
    heavyOrTenantLimiter,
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
    scopeIfApi('evidence:read'),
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
  router.use((req: Request, res: Response) => {
    sendError(
      res,
      new NotFoundError('The requested API endpoint does not exist.', {
        code: 'API_NOT_FOUND',
      }),
      { req }
    );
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
