import type { Request, Response } from 'express';
import type { Language } from '../../src/types/veriq.js';
import {
  resolveHistoryMaxEntries,
  validateAndNormalizeHistoryEntry,
  type HistoryBackend,
  type HistoryStore,
} from '../historyStore.js';
import {
  DatabaseNotConfiguredError,
  sanitizeAuditActor,
  sanitizeAuditIpAddress,
  sanitizeAuditTargetId,
  type Phase2Store,
} from '../phase2Db.js';
import { redactSensitiveText } from '../redaction.js';
import type { runEvidenceInvestigationWithMeta } from '../investigator.js';
import type { runIntelligentWebSearchWithMeta } from '../search.js';
import {
  AuditService,
  createAuditService,
} from './auditService.js';
import { sanitizeCorrelationId } from './eventRegistry.js';
import type { EventService } from './eventService.js';
import type { TenantEvidenceStore } from './api/apiTenantStore.js';
import type { ApiCredentialPrincipal } from './api/apiAuth.js';
import {
  buildInvestigationHistoryEntry,
  buildSearchHistoryEntry,
} from './historyPersistence.js';
import { isValidUuid } from './idGenerator.js';
import {
  createIdentityService,
  IdentityResolutionError,
  type IdentityService,
  type ResolvedIdentity,
} from './identityService.js';
import {
  isValidJobStatus,
  isValidJobType,
  JobLifecycleError,
  normalizeIdempotencyKey,
  normalizeMaxAttempts,
  sanitizeJobError,
  TERMINAL_JOB_STATUSES,
  toPublicJobSummary,
  validateJobPayload,
  type BackgroundJobRecord,
  type BackgroundJobType,
  type JobStatus,
  type PublicBackgroundJobSummary,
  type RetryBackoffPolicy,
} from './jobLifecycle.js';
import {
  InProcessBackgroundJobQueue,
  type AbandonedJobRecoveryOutcome,
  type BackgroundJobStore,
} from './jobQueue.js';
import {
  createSessionLifecycleService,
  type IdentitySessionIndex,
  type SessionLifecycleService,
} from './sessionLifecycle.js';

export type JobAuditEventType =
  | 'job_created'
  | 'job_deduplicated'
  | 'job_claimed'
  | 'job_completed'
  | 'job_retry_scheduled'
  | 'job_failed'
  | 'job_cancelled'
  | 'job_recovered'
  | 'job_ownership_denied'
  | 'jobs_cleaned_up';

export interface JobAuditEvent {
  eventType: JobAuditEventType;
  actor: string;
  jobId: string | null;
  identityId: string | null;
  ipAddress: string | null;
  status: 'success' | 'failure' | 'blocked';
  detail: string;
  timestamp: string;
}

export interface BackgroundJobServiceOptions {
  getEnv?: () => NodeJS.ProcessEnv;
  identityService?: IdentityService;
  sessionLifecycle?: SessionLifecycleService;
  historyStore?: HistoryStore;
  tenantEvidenceStore?: TenantEvidenceStore;
  auditStore?: Phase2Store;
  auditService?: AuditService;
  eventService?: EventService;
  sessionIndex?: IdentitySessionIndex;
  onAuditEvent?: (event: JobAuditEvent) => void | Promise<void>;
  workerId?: string;
  workerConcurrency?: number;
  pollIntervalMs?: number;
  leaseDurationMs?: number;
  retryPolicy?: Partial<RetryBackoffPolicy>;
}

/**
 * Central Background Job Management Service for VERIQ.
 *
 * Orchestrates authenticated job creation, idempotency deduplication,
 * strict session/identity ownership enforcement, state transitions,
 * atomic worker queue execution, crash recovery, expiration cleanup,
 * Search/Investigation handlers, and sanitized audit logging.
 */
export class BackgroundJobService {
  private readonly store: BackgroundJobStore;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly identityService: IdentityService;
  private readonly sessionLifecycle: SessionLifecycleService;
  private readonly historyStore: HistoryStore | null;
  private readonly tenantEvidenceStore: TenantEvidenceStore | null;
  private readonly auditStore: Phase2Store | null;
  private readonly auditService: AuditService;
  private readonly eventService: EventService | null;
  private readonly sessionIndex: IdentitySessionIndex | null;
  private readonly onAuditEvent?: (event: JobAuditEvent) => void | Promise<void>;
  private readonly queue: InProcessBackgroundJobQueue;

  constructor(store: BackgroundJobStore, options?: BackgroundJobServiceOptions) {
    this.store = store;
    this.getEnv = options?.getEnv ?? (() => process.env);
    this.identityService = options?.identityService ?? createIdentityService();
    this.historyStore = options?.historyStore ?? null;
    this.tenantEvidenceStore = options?.tenantEvidenceStore ?? null;
    this.auditStore = options?.auditStore ?? null;
    this.auditService =
      options?.auditService ?? createAuditService({ auditStore: this.auditStore });
    this.eventService = options?.eventService ?? null;
    this.sessionIndex = options?.sessionIndex ?? null;
    this.onAuditEvent = options?.onAuditEvent;

    if (options?.sessionLifecycle) {
      this.sessionLifecycle = options.sessionLifecycle;
    } else if (options?.historyStore) {
      this.sessionLifecycle = createSessionLifecycleService(options.historyStore, {
        getEnv: this.getEnv,
        identityService: this.identityService,
        auditStore: this.auditStore ?? undefined,
        auditService: this.auditService,
        eventService: this.eventService ?? undefined,
        sessionIndex: this.sessionIndex ?? undefined,
      });
    } else {
      throw new Error(
        'BackgroundJobService requires either sessionLifecycle or historyStore.'
      );
    }

    this.queue = new InProcessBackgroundJobQueue(this.store, {
      workerId: options?.workerId,
      concurrency: options?.workerConcurrency,
      pollIntervalMs: options?.pollIntervalMs,
      leaseDurationMs: options?.leaseDurationMs,
      retryPolicy: options?.retryPolicy,
      onLifecycleEvent: async (evt) => {
        const correlationId = sanitizeCorrelationId(evt.job.payload?.correlationId);
        await this.emitAudit(null, {
          eventType: evt.eventType,
          jobId: evt.job.id,
          job: evt.job,
          workerId: evt.workerId,
          identityId: evt.job.identityId,
          correlationId,
          status: evt.eventType === 'job_failed' ? 'failure' : 'success',
          detail: `Background ${evt.job.jobType} job ${evt.eventType} (attempt ${evt.job.attemptCount}/${evt.job.maxAttempts}${evt.workerId ? `, worker ${evt.workerId}` : ''}).`,
        });
      },
    });

    if (this.eventService) {
      this.eventService.registerWithBackgroundJobQueue(this.queue);
    }
  }

  public get backend(): HistoryBackend {
    return this.store.backend;
  }

  public isConfigured(): boolean {
    return this.store.isConfigured();
  }

  public getQueue(): InProcessBackgroundJobQueue {
    return this.queue;
  }

  public startWorker(): void {
    this.queue.start();
  }

  public stopWorkerPolling(): void {
    this.queue.stopPolling();
  }

  public getActiveWorkerTaskCount(): number {
    return this.queue.getActiveTaskCount();
  }

  public async stopWorker(): Promise<void> {
    await this.queue.stop();
  }

  public async runWorkerTick(): Promise<number> {
    return this.queue.tick();
  }

  public async drainWorker(): Promise<void> {
    await this.queue.drain();
  }

  public registerDefaultSearchAndInvestigationHandlers(deps: {
    runSearch: typeof runIntelligentWebSearchWithMeta;
    runInvestigate: typeof runEvidenceInvestigationWithMeta;
  }): void {
    this.queue.registerHandler('search', async (job) => {
      const query = String(job.payload.query ?? '').trim();
      const language =
        job.payload.language === 'bn' || job.payload.language === 'en'
          ? (job.payload.language as Language)
          : undefined;
      const forceRefresh = job.payload.forceRefresh === true;

      const searchOutcome = await deps.runSearch(query, language, { forceRefresh });
      let persistedToHistory = false;
      if (job.ownerSessionId && this.historyStore && this.historyStore.isConfigured()) {
        try {
          const entry = validateAndNormalizeHistoryEntry(
            buildSearchHistoryEntry(searchOutcome.data)
          );
          const maxEntries = resolveHistoryMaxEntries(this.getEnv());
          await this.historyStore.upsertEntry(job.ownerSessionId, entry, maxEntries);
          persistedToHistory = true;
        } catch {
          // Do not discard completed search output if caller session vanished asynchronously
          persistedToHistory = false;
        }
      }

      return {
        kind: 'search',
        entryId: searchOutcome.data.id,
        persistedToHistory,
        cacheHit: searchOutcome.cacheHit,
        modelUsed: searchOutcome.modelUsed,
        searchResult: searchOutcome.data,
      };
    });

    this.queue.registerHandler('investigation', async (job) => {
      const query = String(job.payload.query ?? '').trim();
      const language =
        job.payload.language === 'bn' || job.payload.language === 'en'
          ? (job.payload.language as Language)
          : undefined;
      const forceRefresh = job.payload.forceRefresh === true;

      const reportOutcome = await deps.runInvestigate(query, language, { forceRefresh });
      let persistedToHistory = false;
      if (job.ownerSessionId && this.historyStore && this.historyStore.isConfigured()) {
        try {
          const entry = validateAndNormalizeHistoryEntry(
            buildInvestigationHistoryEntry(reportOutcome.data)
          );
          const maxEntries = resolveHistoryMaxEntries(this.getEnv());
          await this.historyStore.upsertEntry(job.ownerSessionId, entry, maxEntries);
          persistedToHistory = true;
        } catch {
          persistedToHistory = false;
        }
      } else if (
        job.ownerOrganizationId &&
        this.tenantEvidenceStore &&
        this.tenantEvidenceStore.isConfigured()
      ) {
        try {
          await this.tenantEvidenceStore.upsertRecord({
            organizationId: job.ownerOrganizationId,
            entryId: reportOutcome.data.id,
            credentialId: job.credentialId,
            query: reportOutcome.data.query,
            language: reportOutcome.data.reportLanguage,
            assessment: reportOutcome.data.assessment ?? null,
            sourceCount: reportOutcome.data.sections.sourceAnalysis.length,
            payloadJson: reportOutcome.data as unknown as Record<string, unknown>,
          });
          persistedToHistory = true;
        } catch {
          persistedToHistory = false;
        }
      }

      return {
        kind: 'investigation',
        entryId: reportOutcome.data.id,
        persistedToHistory,
        cacheHit: reportOutcome.cacheHit,
        modelUsed: reportOutcome.modelUsed,
        report: reportOutcome.data,
      };
    });
  }

  private async emitAudit(
    req: Request | null,
    params: {
      eventType: JobAuditEventType;
      jobId?: string | null;
      job?: BackgroundJobRecord | null;
      workerId?: string;
      identityId?: string | null;
      correlationId?: string | null;
      status: 'success' | 'failure' | 'blocked';
      detail: string;
    }
  ): Promise<void> {
    const safeActor = sanitizeAuditActor(
      params.identityId ? `ident_${params.identityId.slice(0, 8)}` : 'anonymous_client'
    );
    const safeTargetId = sanitizeAuditTargetId(params.jobId ?? null, 'background_job');
    const safeIp = sanitizeAuditIpAddress(
      req ? req.ip || req.socket?.remoteAddress || null : null
    );
    const safeDetail = redactSensitiveText(params.detail, { maxLength: 300 });
    const correlationId =
      sanitizeCorrelationId(params.correlationId) ??
      this.eventService?.getCorrelationIdFromRequest(req) ??
      sanitizeCorrelationId(params.job?.payload?.correlationId);

    const event: JobAuditEvent = {
      eventType: params.eventType,
      actor: safeActor,
      jobId: params.jobId ?? null,
      identityId: params.identityId ?? null,
      ipAddress: safeIp,
      status: params.status,
      detail: safeDetail,
      timestamp: new Date().toISOString(),
    };

    if (this.onAuditEvent) {
      try {
        await this.onAuditEvent(event);
      } catch {
        // Audit hook failure must never break job lifecycle flows
      }
    }

    await this.auditService.recordAuditEvent({
      eventType: event.eventType,
      actor: event.actor,
      role: 'background_job_service',
      ipAddress: event.ipAddress,
      targetType: 'background_job',
      targetId: safeTargetId,
      status: event.status,
      detail: event.detail,
      correlationId,
    });

    if (this.eventService) {
      const actorCtx = {
        actorId: event.actor,
        actorKind: params.workerId
          ? ('worker' as const)
          : params.job?.identityKind === 'api_consumer'
            ? ('api_consumer' as const)
            : ('anonymous_session' as const),
        identityId: params.identityId ?? params.job?.identityId ?? null,
        sessionId: params.job?.ownerSessionId ?? null,
        role: params.job?.identityKind === 'api_consumer' ? 'api_consumer' : 'background_job_service',
        verified: params.status !== 'blocked',
        ipAddress: safeIp,
      };
      const resource = {
        type: 'background_job',
        id: safeTargetId,
      };
      const jobType = params.job?.jobType ?? 'search';

      if (params.eventType === 'job_created') {
        await this.eventService.emitSafe(
          {
            eventType: 'job.created',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: {
              jobType,
              maxAttempts: params.job?.maxAttempts ?? 3,
              deduplicated: false,
            },
          },
          { audit: false }
        );
      } else if (params.eventType === 'job_deduplicated') {
        await this.eventService.emitSafe(
          {
            eventType: 'job.deduplicated',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: {
              jobType,
              existingStatus: params.job?.status,
            },
          },
          { audit: false }
        );
      } else if (params.eventType === 'job_claimed') {
        await this.eventService.emitSafe(
          {
            eventType: 'job.claimed',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: {
              jobType,
              attemptCount: params.job?.attemptCount ?? 1,
              maxAttempts: params.job?.maxAttempts ?? 3,
              ...(params.workerId ? { workerId: params.workerId } : {}),
            },
          },
          { audit: false }
        );
      } else if (params.eventType === 'job_completed') {
        await this.eventService.emitSafe(
          {
            eventType: 'job.completed',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: {
              jobType,
              attemptCount: params.job?.attemptCount ?? 1,
              ...(params.workerId ? { workerId: params.workerId } : {}),
            },
          },
          { audit: false }
        );
      } else if (params.eventType === 'job_retry_scheduled') {
        await this.eventService.emitSafe(
          {
            eventType: 'job.retry_scheduled',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: {
              jobType,
              attemptCount: params.job?.attemptCount ?? 1,
              maxAttempts: params.job?.maxAttempts ?? 3,
              ...(params.job?.errorCode ? { errorCode: params.job.errorCode } : {}),
            },
          },
          { audit: false }
        );
      } else if (params.eventType === 'job_failed') {
        await this.eventService.emitSafe(
          {
            eventType: 'job.failed',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: {
              jobType,
              attemptCount: params.job?.attemptCount ?? 0,
              maxAttempts: params.job?.maxAttempts ?? 3,
              ...(params.job?.errorCode ? { errorCode: params.job.errorCode } : {}),
            },
          },
          { audit: false }
        );
      } else if (params.eventType === 'job_cancelled') {
        await this.eventService.emitSafe(
          {
            eventType: 'job.cancelled',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: {
              jobType,
              ...(params.job?.cancelReason ? { reason: params.job.cancelReason } : {}),
            },
          },
          { audit: false }
        );
      } else if (params.eventType === 'job_recovered') {
        await this.eventService.emitSafe(
          {
            eventType: 'job.recovered',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: {
              ...(params.job?.jobType ? { jobType: params.job.jobType } : {}),
              ...(params.job?.attemptCount !== undefined
                ? { attemptCount: params.job.attemptCount }
                : {}),
            },
          },
          { audit: false }
        );
      } else if (params.eventType === 'job_ownership_denied') {
        await this.eventService.emitSafe(
          {
            eventType: 'job.ownership_denied',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: {
              action: safeDetail.toLowerCase().includes('cancel') ? 'cancel' : 'read',
              reason: 'cross_identity_denied',
            },
          },
          { audit: false }
        );
      } else if (params.eventType === 'jobs_cleaned_up') {
        await this.eventService.emitSafe(
          {
            eventType: 'job.cleanup_completed',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: {
              deletedCount: Number(safeDetail.match(/\d+/)?.[0] ?? 0),
            },
          },
          { audit: false }
        );
      }
    }
  }

  private async getAuthorizedSessionIds(identity: ResolvedIdentity): Promise<string[]> {
    if (!this.sessionIndex) {
      return [identity.activeSessionId];
    }
    return this.sessionIndex.listSessionIdsForIdentity(identity);
  }

  private async requireVerifiedIdentity(
    req: Request,
    res: Response
  ): Promise<ResolvedIdentity> {
    const validated = await this.sessionLifecycle.validateRequestSession(req, res, {
      touch: false,
      clearInvalidCookie: true,
    });
    if (!validated.valid || !validated.identity) {
      throw new IdentityResolutionError(
        'UNVERIFIED_IDENTITY',
        'A verified active session is required to access background jobs.',
        401
      );
    }
    return this.identityService.assertVerifiedIdentity(validated.identity);
  }

  public async submitJobForRequest(
    req: Request,
    res: Response,
    rawInput: unknown
  ): Promise<
    | {
        ok: true;
        created: boolean;
        deduplicated: boolean;
        job: PublicBackgroundJobSummary;
        backend: HistoryBackend;
      }
    | { ok: false; rateLimited: true; retryAfterSec: number }
  > {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Background job storage is not configured.');
    }
    if (!rawInput || typeof rawInput !== 'object' || Array.isArray(rawInput)) {
      throw new JobLifecycleError('INVALID_JOB_REQUEST', 'Request body must be a JSON object.', 400);
    }

    const body = rawInput as Record<string, unknown>;
    const jobType = body.type ?? body.jobType;
    if (!isValidJobType(jobType)) {
      throw new JobLifecycleError(
        'INVALID_JOB_TYPE',
        'Job type must be one of: "search", "investigation", "maintenance".',
        400
      );
    }

    const requestCorrelationId = this.eventService?.getCorrelationIdFromRequest(req, res) ?? null;
    const rawPayloadInput =
      body.payload && typeof body.payload === 'object' && !Array.isArray(body.payload)
        ? { ...(body.payload as Record<string, unknown>) }
        : { ...body };
    if (requestCorrelationId && rawPayloadInput.correlationId === undefined) {
      rawPayloadInput.correlationId = requestCorrelationId;
    }

    const normalizedPayload = validateJobPayload(jobType, rawPayloadInput);
    const idempotencyKey = normalizeIdempotencyKey(
      body.idempotencyKey ?? req.headers['idempotency-key']
    );
    const maxAttempts = normalizeMaxAttempts(body.maxAttempts);

    // Strictly ensure server-verified identity; never trust client-claimed ownerSessionId or identityId
    const ensured = await this.sessionLifecycle.ensureActiveSession(req, res);
    if (!ensured.ok) {
      return {
        ok: false,
        rateLimited: true,
        retryAfterSec: ensured.retryAfterSec,
      };
    }

    const verifiedIdentity = this.identityService.assertVerifiedIdentity(ensured.identity);
    const ownerSessionId = this.identityService.getHistoryOwnerSessionId(verifiedIdentity);

    const { job, deduplicated } = await this.store.enqueueJob({
      jobType,
      ownerSessionId,
      identityId: verifiedIdentity.identityId,
      identityKind: verifiedIdentity.kind,
      payload: normalizedPayload,
      idempotencyKey,
      maxAttempts,
    });

    await this.emitAudit(req, {
      eventType: deduplicated ? 'job_deduplicated' : 'job_created',
      jobId: job.id,
      job,
      identityId: verifiedIdentity.identityId,
      correlationId: requestCorrelationId,
      status: 'success',
      detail: deduplicated
        ? `Deduplicated ${job.jobType} job submission against existing record.`
        : `Queued background ${job.jobType} job (maxAttempts=${job.maxAttempts}).`,
    });

    if (!deduplicated) {
      this.queue.nudge();
    }

    return {
      ok: true,
      created: !deduplicated,
      deduplicated,
      job: toPublicJobSummary(job),
      backend: this.store.backend,
    };
  }

  public async submitSearchJobForRequest(
    req: Request,
    res: Response,
    rawPayload: Record<string, unknown>
  ) {
    return this.submitJobForRequest(req, res, {
      ...rawPayload,
      type: 'search',
      payload: rawPayload,
    });
  }

  public async submitInvestigationJobForRequest(
    req: Request,
    res: Response,
    rawPayload: Record<string, unknown>
  ) {
    return this.submitJobForRequest(req, res, {
      ...rawPayload,
      type: 'investigation',
      payload: rawPayload,
    });
  }

  public async listJobsForRequest(
    req: Request,
    res: Response,
    options?: { limit?: number; status?: unknown }
  ): Promise<{
    jobs: PublicBackgroundJobSummary[];
    backend: HistoryBackend;
  }> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Background job storage is not configured.');
    }
    const validated = await this.sessionLifecycle.validateRequestSession(req, res, {
      touch: false,
      clearInvalidCookie: true,
    });
    if (!validated.valid || !validated.identity) {
      return {
        jobs: [],
        backend: this.store.backend,
      };
    }

    const identity = this.identityService.assertVerifiedIdentity(validated.identity);
    let statusFilter: JobStatus | undefined;
    if (options?.status !== undefined && options.status !== '') {
      if (!isValidJobStatus(options.status)) {
        throw new JobLifecycleError('INVALID_JOB_STATUS', 'Invalid job status filter.', 400);
      }
      statusFilter = options.status;
    }

    const ownerSessionId = this.identityService.getHistoryOwnerSessionId(identity);
    const records = await this.store.listJobsByOwner(ownerSessionId, {
      limit: options?.limit,
      status: statusFilter,
    });

    const authorizedIds = await this.getAuthorizedSessionIds(identity);
    const filtered = records.filter((job) =>
      this.identityService.verifySessionOwnership(identity, job.ownerSessionId, authorizedIds).allowed
    );

    return {
      jobs: filtered.map(toPublicJobSummary),
      backend: this.store.backend,
    };
  }

  public async getJobForRequest(
    req: Request,
    res: Response,
    rawJobId: string
  ): Promise<{
    job: PublicBackgroundJobSummary;
    backend: HistoryBackend;
  }> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Background job storage is not configured.');
    }
    const cleanJobId = String(rawJobId ?? '').trim().toLowerCase();
    if (!isValidUuid(cleanJobId)) {
      throw new JobLifecycleError('INVALID_JOB_ID', 'Job ID must be a valid UUID.', 400);
    }

    const identity = await this.requireVerifiedIdentity(req, res);
    const job = await this.store.getJobById(cleanJobId);
    if (!job) {
      throw new JobLifecycleError('JOB_NOT_FOUND', 'Background job was not found.', 404);
    }

    const authorizedIds = await this.getAuthorizedSessionIds(identity);
    const ownership = this.identityService.verifySessionOwnership(
      identity,
      job.ownerSessionId,
      authorizedIds
    );
    if (!ownership.allowed) {
      await this.emitAudit(req, {
        eventType: 'job_ownership_denied',
        jobId: cleanJobId,
        identityId: identity.identityId,
        status: 'blocked',
        detail: `Unauthorized job retrieval blocked (${ownership.reason}).`,
      });
      throw new JobLifecycleError(
        'JOB_OWNERSHIP_DENIED',
        'You do not have permission to access this job.',
        403
      );
    }

    return {
      job: toPublicJobSummary(job),
      backend: this.store.backend,
    };
  }

  public async cancelJobForRequest(
    req: Request,
    res: Response,
    rawJobId: string,
    rawReason?: unknown
  ): Promise<{
    cancelled: boolean;
    job: PublicBackgroundJobSummary;
    backend: HistoryBackend;
  }> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Background job storage is not configured.');
    }
    const cleanJobId = String(rawJobId ?? '').trim().toLowerCase();
    if (!isValidUuid(cleanJobId)) {
      throw new JobLifecycleError('INVALID_JOB_ID', 'Job ID must be a valid UUID.', 400);
    }

    const identity = await this.requireVerifiedIdentity(req, res);
    const existing = await this.store.getJobById(cleanJobId);
    if (!existing) {
      throw new JobLifecycleError('JOB_NOT_FOUND', 'Background job was not found.', 404);
    }

    const authorizedIds = await this.getAuthorizedSessionIds(identity);
    const ownership = this.identityService.verifySessionOwnership(
      identity,
      existing.ownerSessionId,
      authorizedIds
    );
    if (!ownership.allowed) {
      await this.emitAudit(req, {
        eventType: 'job_ownership_denied',
        jobId: cleanJobId,
        identityId: identity.identityId,
        status: 'blocked',
        detail: `Unauthorized job cancellation blocked (${ownership.reason}).`,
      });
      throw new JobLifecycleError(
        'JOB_OWNERSHIP_DENIED',
        'You do not have permission to cancel this job.',
        403
      );
    }

    if (TERMINAL_JOB_STATUSES.has(existing.status)) {
      throw new JobLifecycleError(
        'JOB_ALREADY_TERMINAL',
        `Cannot cancel job in terminal status "${existing.status}".`,
        409
      );
    }

    const reason =
      typeof rawReason === 'string' && rawReason.trim()
        ? redactSensitiveText(rawReason.trim(), { maxLength: 300 })
        : 'Cancelled by authenticated owner';

    const outcome = await this.store.cancelJob({
      jobId: cleanJobId,
      reason,
    });

    if (!outcome.applied || !outcome.job) {
      if (outcome.reason === 'already_terminal' && outcome.job) {
        throw new JobLifecycleError(
          'JOB_ALREADY_TERMINAL',
          `Cannot cancel job in terminal status "${outcome.job.status}".`,
          409
        );
      }
      throw new JobLifecycleError('JOB_NOT_FOUND', 'Background job was not found.', 404);
    }

    await this.emitAudit(req, {
      eventType: 'job_cancelled',
      jobId: outcome.job.id,
      identityId: identity.identityId,
      status: 'success',
      detail: `Cancelled ${outcome.job.jobType} job (${reason}).`,
    });

    return {
      cancelled: true,
      job: toPublicJobSummary(outcome.job),
      backend: this.store.backend,
    };
  }

  public async submitJobForOrganization(
    req: Request,
    res: Response,
    principal: ApiCredentialPrincipal,
    rawInput: unknown
  ): Promise<{
    ok: true;
    created: boolean;
    deduplicated: boolean;
    job: PublicBackgroundJobSummary;
    backend: HistoryBackend;
  }> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Background job storage is not configured.');
    }
    if (!rawInput || typeof rawInput !== 'object' || Array.isArray(rawInput)) {
      throw new JobLifecycleError('INVALID_JOB_REQUEST', 'Request body must be a JSON object.', 400);
    }

    const body = rawInput as Record<string, unknown>;
    const jobType = body.type ?? body.jobType;
    if (!isValidJobType(jobType)) {
      throw new JobLifecycleError(
        'INVALID_JOB_TYPE',
        'Job type must be one of: "search", "investigation", "maintenance".',
        400
      );
    }

    const requestCorrelationId = this.eventService?.getCorrelationIdFromRequest(req, res) ?? null;
    const rawPayloadInput =
      body.payload && typeof body.payload === 'object' && !Array.isArray(body.payload)
        ? { ...(body.payload as Record<string, unknown>) }
        : { ...body };
    if (requestCorrelationId && rawPayloadInput.correlationId === undefined) {
      rawPayloadInput.correlationId = requestCorrelationId;
    }

    const normalizedPayload = validateJobPayload(jobType, rawPayloadInput);
    const idempotencyKey = normalizeIdempotencyKey(
      body.idempotencyKey ?? req.headers['idempotency-key']
    );
    const maxAttempts = normalizeMaxAttempts(body.maxAttempts);

    const { job, deduplicated } = await this.store.enqueueJob({
      jobType,
      ownerOrganizationId: principal.organizationId,
      credentialId: principal.credentialId,
      identityId: principal.organizationId,
      identityKind: 'api_consumer',
      payload: normalizedPayload,
      idempotencyKey,
      maxAttempts,
    });

    await this.emitAudit(req, {
      eventType: deduplicated ? 'job_deduplicated' : 'job_created',
      jobId: job.id,
      job,
      identityId: principal.organizationId,
      correlationId: requestCorrelationId,
      status: 'success',
      detail: deduplicated
        ? `Deduplicated tenant ${job.jobType} job submission.`
        : `Queued tenant background ${job.jobType} job (org=${principal.organizationId.slice(0, 8)}).`,
    });

    if (!deduplicated) {
      this.queue.nudge();
    }

    return {
      ok: true,
      created: !deduplicated,
      deduplicated,
      job: toPublicJobSummary(job),
      backend: this.store.backend,
    };
  }

  public async listJobsForOrganization(
    principal: ApiCredentialPrincipal,
    options?: { limit?: number; status?: unknown }
  ): Promise<{
    jobs: PublicBackgroundJobSummary[];
    backend: HistoryBackend;
  }> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Background job storage is not configured.');
    }
    let statusFilter: JobStatus | undefined;
    if (options?.status !== undefined && options.status !== '') {
      if (!isValidJobStatus(options.status)) {
        throw new JobLifecycleError('INVALID_JOB_STATUS', 'Invalid job status filter.', 400);
      }
      statusFilter = options.status;
    }
    const records = await this.store.listJobsByOrganization(principal.organizationId, {
      limit: options?.limit,
      status: statusFilter,
    });
    return {
      jobs: records.map(toPublicJobSummary),
      backend: this.store.backend,
    };
  }

  public async getJobForOrganization(
    req: Request,
    principal: ApiCredentialPrincipal,
    rawJobId: string
  ): Promise<{
    job: PublicBackgroundJobSummary;
    backend: HistoryBackend;
  }> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Background job storage is not configured.');
    }
    const cleanJobId = String(rawJobId ?? '').trim().toLowerCase();
    if (!isValidUuid(cleanJobId)) {
      throw new JobLifecycleError('INVALID_JOB_ID', 'Job ID must be a valid UUID.', 400);
    }
    const job = await this.store.getJobById(cleanJobId);
    if (!job || !job.ownerOrganizationId) {
      throw new JobLifecycleError('JOB_NOT_FOUND', 'Background job was not found.', 404);
    }
    if (job.ownerOrganizationId.toLowerCase() !== principal.organizationId.toLowerCase()) {
      await this.emitAudit(req, {
        eventType: 'job_ownership_denied',
        jobId: cleanJobId,
        identityId: principal.organizationId,
        status: 'blocked',
        detail: 'Cross-organization job retrieval blocked.',
      });
      throw new JobLifecycleError('JOB_NOT_FOUND', 'Background job was not found.', 404);
    }
    return {
      job: toPublicJobSummary(job),
      backend: this.store.backend,
    };
  }

  public async cancelJobForOrganization(
    req: Request,
    principal: ApiCredentialPrincipal,
    rawJobId: string,
    rawReason?: unknown
  ): Promise<{
    cancelled: boolean;
    job: PublicBackgroundJobSummary;
    backend: HistoryBackend;
  }> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Background job storage is not configured.');
    }
    const cleanJobId = String(rawJobId ?? '').trim().toLowerCase();
    if (!isValidUuid(cleanJobId)) {
      throw new JobLifecycleError('INVALID_JOB_ID', 'Job ID must be a valid UUID.', 400);
    }
    const existing = await this.store.getJobById(cleanJobId);
    if (!existing || !existing.ownerOrganizationId) {
      throw new JobLifecycleError('JOB_NOT_FOUND', 'Background job was not found.', 404);
    }
    if (existing.ownerOrganizationId.toLowerCase() !== principal.organizationId.toLowerCase()) {
      await this.emitAudit(req, {
        eventType: 'job_ownership_denied',
        jobId: cleanJobId,
        identityId: principal.organizationId,
        status: 'blocked',
        detail: 'Cross-organization job cancellation blocked.',
      });
      throw new JobLifecycleError('JOB_NOT_FOUND', 'Background job was not found.', 404);
    }
    if (TERMINAL_JOB_STATUSES.has(existing.status)) {
      throw new JobLifecycleError(
        'JOB_ALREADY_TERMINAL',
        `Cannot cancel job in terminal status "${existing.status}".`,
        409
      );
    }
    const reason =
      typeof rawReason === 'string' && rawReason.trim()
        ? redactSensitiveText(rawReason.trim(), { maxLength: 300 })
        : 'Cancelled by authenticated organization';
    const outcome = await this.store.cancelJob({
      jobId: cleanJobId,
      reason,
    });
    if (!outcome.applied || !outcome.job) {
      if (outcome.reason === 'already_terminal' && outcome.job) {
        throw new JobLifecycleError(
          'JOB_ALREADY_TERMINAL',
          `Cannot cancel job in terminal status "${outcome.job.status}".`,
          409
        );
      }
      throw new JobLifecycleError('JOB_NOT_FOUND', 'Background job was not found.', 404);
    }
    await this.emitAudit(req, {
      eventType: 'job_cancelled',
      jobId: outcome.job.id,
      job: outcome.job,
      identityId: principal.organizationId,
      status: 'success',
      detail: `Cancelled tenant ${outcome.job.jobType} job (${reason}).`,
    });
    return {
      cancelled: true,
      job: toPublicJobSummary(outcome.job),
      backend: this.store.backend,
    };
  }

  public async recoverAbandonedJobs(
    retryPolicy?: Partial<RetryBackoffPolicy>
  ): Promise<AbandonedJobRecoveryOutcome> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Background job storage is not configured.');
    }
    const outcome = await this.store.recoverAbandonedJobs(retryPolicy);
    for (const jobId of outcome.requeuedIds) {
      await this.emitAudit(null, {
        eventType: 'job_recovered',
        jobId,
        status: 'success',
        detail: 'Recovered abandoned running job with expired worker lease back to queue.',
      });
    }
    for (const jobId of outcome.failedIds) {
      await this.emitAudit(null, {
        eventType: 'job_failed',
        jobId,
        status: 'failure',
        detail: 'Marked abandoned job failed after exhausting maximum retry attempts.',
      });
    }
    return outcome;
  }

  public async cleanupExpiredJobs(batchLimit = 200): Promise<number> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Background job storage is not configured.');
    }
    const deletedCount = await this.store.cleanupExpiredJobs(batchLimit);
    if (deletedCount > 0) {
      await this.emitAudit(null, {
        eventType: 'jobs_cleaned_up',
        status: 'success',
        detail: `Cleaned up ${deletedCount} expired background job(s).`,
      });
    }
    return deletedCount;
  }

  public async purgeJobsForSession(ownerSessionId: string): Promise<number> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Background job storage is not configured.');
    }
    return this.store.purgeJobsForSession(ownerSessionId);
  }

  public async recordExplicitFailure(input: {
    jobId: string;
    leaseTokenHash: string;
    error: unknown;
    retryDelayMs?: number;
  }) {
    const safe = sanitizeJobError(input.error);
    return this.store.failOrRetryJob({
      jobId: input.jobId,
      expectedLeaseTokenHash: input.leaseTokenHash,
      errorCode: safe.errorCode,
      errorMessage: safe.errorMessage,
      retryDelayMs: input.retryDelayMs,
      retryable: safe.retryable,
    });
  }
}

export function createBackgroundJobService(
  store: BackgroundJobStore,
  options?: BackgroundJobServiceOptions
): BackgroundJobService {
  return new BackgroundJobService(store, options);
}
