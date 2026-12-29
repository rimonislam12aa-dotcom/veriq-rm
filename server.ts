import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createServer as createViteServer } from 'vite';
import { createAdminAuthRouter } from './server/adminAuth.js';
import { resolveCorpusBackendConfiguration } from './server/corpusRetrieval.js';
import {
  createCrawlerAdminRouter,
  type CrawlerAdminRoutesOptions,
} from './server/crawlerAdminRoutes.js';
import {
  classifyGeminiError,
  GEMINI_INVESTIGATION_MODEL,
  GEMINI_SEARCH_MODEL,
  isGeminiConfigured,
} from './server/gemini.js';
import {
  answerAssistantFollowUp,
  runEvidenceInvestigationWithMeta,
  translateInvestigationReport,
} from './server/investigator.js';
import { createHistoryRouter } from './server/historyRoutes.js';
import {
  createHistoryStore,
  HistorySqliteStore,
  type HistoryStore,
} from './server/historyStore.js';
import { createJobRouter } from './server/jobRoutes.js';
import {
  createAuditService,
  type AuditService,
} from './server/services/auditService.js';
import { hashForTelemetry } from './server/services/eventRegistry.js';
import {
  createDurableEventStore,
  createEventService,
  type DurableEventStore,
  type EventService,
} from './server/services/eventService.js';
import {
  createHistoryPersistenceService,
  type HistoryPersistenceService,
} from './server/services/historyPersistence.js';
import {
  createIdentityService,
  type IdentityService,
} from './server/services/identityService.js';
import {
  createBackgroundJobStore,
  type BackgroundJobStore,
} from './server/services/jobQueue.js';
import {
  createBackgroundJobService,
  type BackgroundJobService,
} from './server/services/jobService.js';
import {
  createSessionLifecycleService,
  type SessionLifecycleService,
} from './server/services/sessionLifecycle.js';
import {
  createEvidenceIntelligenceService,
  type EvidenceIntelligenceService,
} from './server/services/evidence/index.js';
import {
  createApiCredentialAdminRouter,
  createApiCredentialStore,
  createApiIdempotencyStore,
  createApiKeyAuthService,
  createApiOrchestrator,
  createApiUsageMeter,
  createOrchestratedApiRouter,
  createPostgresApiUsageMeterBackend,
  createPostgresTenantRateLimitBackend,
  createTenantEvidenceStore,
  createTenantRateLimiter,
  requestContextMiddleware,
  centralApiErrorHandler,
  type ApiCredentialStore,
  type ApiEnvironment,
  type ApiIdempotencyStore,
  type ApiKeyAuthService,
  type ApiOrchestrator,
  type ApiUsageMeter,
  type TenantEvidenceStore,
  type TenantRateLimiter,
} from './server/services/api/index.js';
import { createEvaluationApiRouter } from './server/evaluationApiRoutes.js';
import {
  createUnifiedVerificationWorkflow,
  type UnifiedVerificationWorkflow,
} from './server/services/unifiedWorkflow.js';
import { createSessionRouter } from './server/sessionRoutes.js';
import { createThreadRouter } from './server/threadRoutes.js';
import { createThreadStore, type ThreadStore } from './server/threadStore.js';
import { isValidUuid } from './server/services/idGenerator.js';
import { createPhase2Store, type Phase2Store } from './server/phase2Db.js';
import {
  type PostgresNodeAdapter,
  resolvePostgresConnectionString,
} from './server/postgresAdapter.js';
import { runIntelligentWebSearchWithMeta } from './server/search.js';
import {
  createCorsAndSecurityMiddleware,
  createHelmetMiddleware,
  createRateLimiter,
  validateSecurityEnvironment,
} from './server/security.js';
import type { ConversationTurnContext, InvestigationReport, Language } from './src/types/veriq.js';

const PORT =
  process.env.NODE_ENV === 'production'
    ? Number(process.env.PORT) || 3000
    : Number(process.env.DEV_PORT) ||
      (process.env.PORT && process.env.PORT !== '8080' ? Number(process.env.PORT) : 3000) ||
      3000;

function parseLanguage(val: unknown): Language | undefined {
  return val === 'bn' || val === 'en' ? val : undefined;
}

function isValidReportPayload(val: unknown): val is InvestigationReport {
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

export interface CreateVeriqAppOptions {
  sqlitePath?: string;
  postgresAdapter?: PostgresNodeAdapter;
  historyStore?: HistoryStore;
  threadStore?: ThreadStore;
  historyService?: HistoryPersistenceService;
  identityService?: IdentityService;
  sessionLifecycle?: SessionLifecycleService;
  jobStore?: BackgroundJobStore;
  jobService?: BackgroundJobService;
  auditService?: AuditService;
  durableEventStore?: DurableEventStore;
  eventService?: EventService;
  evidenceEngine?: EvidenceIntelligenceService;
  unifiedWorkflow?: UnifiedVerificationWorkflow;
  idempotencyStore?: ApiIdempotencyStore;
  apiCredentialStore?: ApiCredentialStore;
  /** Dedicated least-privilege PostgreSQL adapter for veriq_api_gateway runtime reads & last_used_at updates. */
  apiGatewayPostgresAdapter?: PostgresNodeAdapter;
  /** Dedicated PostgreSQL adapter for API organization/consumer/credential control-plane lifecycle operations. */
  apiControlPlanePostgresAdapter?: PostgresNodeAdapter;
  /** Override whether gateway role identity verification runs before gateway queries (defaults to true for env-configured DSNs). */
  enforceApiGatewayRoleVerification?: boolean;
  apiAuthService?: ApiKeyAuthService;
  tenantEvidenceStore?: TenantEvidenceStore;
  tenantRateLimiter?: TenantRateLimiter;
  /** Optional per-credential RPM ceiling applied alongside org/environment buckets (falls back to VERIQ_API_CREDENTIAL_RPM_CAP). */
  credentialRpmCap?: number;
  usageMeter?: ApiUsageMeter;
  apiEnvironment?: ApiEnvironment | null;
  apiOrchestrator?: ApiOrchestrator;
  autoStartJobWorker?: boolean;
  skipFrontendMiddleware?: boolean;
  getEnv?: () => NodeJS.ProcessEnv;
  adminRouteOptions?: CrawlerAdminRoutesOptions;
  loginRateLimitMax?: number;
  lockoutMaxAttempts?: number;
  runSearch?: typeof runIntelligentWebSearchWithMeta;
  runInvestigate?: typeof runEvidenceInvestigationWithMeta;
}

function resolveTrustProxySetting(
  env: NodeJS.ProcessEnv
): boolean | number | string {
  const raw = (env.TRUST_PROXY ?? '').trim();
  if (raw) {
    const lower = raw.toLowerCase();
    if (lower === 'false' || lower === '0' || lower === 'off' || lower === 'no') {
      return false;
    }
    if (lower === 'true') {
      return 'loopback, linklocal, uniquelocal';
    }
    const parsedInt = Number(raw);
    if (Number.isInteger(parsedInt) && parsedInt >= 1 && parsedInt <= 10) {
      return parsedInt;
    }
    return raw;
  }
  if (env.RENDER === 'true' || Boolean(env.K_SERVICE)) {
    return 'loopback, linklocal, uniquelocal';
  }
  return false;
}

export async function createVeriqApp(options?: CreateVeriqAppOptions): Promise<{
  app: express.Express;
  store: Phase2Store;
  historyStore: HistoryStore;
  threadStore: ThreadStore;
  historyService: HistoryPersistenceService;
  identityService: IdentityService;
  sessionLifecycle: SessionLifecycleService;
  jobStore: BackgroundJobStore;
  jobService: BackgroundJobService;
  auditService: AuditService;
  durableEventStore: DurableEventStore;
  eventService: EventService;
  evidenceEngine: EvidenceIntelligenceService;
  unifiedWorkflow: UnifiedVerificationWorkflow;
  idempotencyStore: ApiIdempotencyStore;
  apiCredentialStore: ApiCredentialStore;
  apiAuthService: ApiKeyAuthService;
  tenantEvidenceStore: TenantEvidenceStore;
  tenantRateLimiter: TenantRateLimiter;
  usageMeter: ApiUsageMeter;
  apiOrchestrator: ApiOrchestrator;
  close: () => Promise<void>;
}> {
  const getEnv = options?.getEnv ?? (() => process.env);
  const env = getEnv();
  const secStatus = validateSecurityEnvironment(env);

  const store = createPhase2Store({
    sqlitePath: options?.sqlitePath,
    postgresAdapter: options?.postgresAdapter,
    getEnv,
  });

  const historyStore =
    options?.historyStore ??
    createHistoryStore({
      sqlitePath: options?.sqlitePath,
      postgresAdapter: options?.postgresAdapter,
      getEnv,
    });

  const auditService =
    options?.auditService ?? createAuditService({ auditStore: store });

  const durableEventStore =
    options?.durableEventStore ??
    createDurableEventStore({
      sqliteDb:
        historyStore instanceof HistorySqliteStore
          ? historyStore.getDatabase()
          : undefined,
      sqlitePath: options?.sqlitePath,
      postgresAdapter: options?.postgresAdapter,
      getEnv,
    });

  const eventService =
    options?.eventService ??
    createEventService({
      auditService,
      durableStore: durableEventStore,
    });

  const identityService =
    options?.identityService ?? createIdentityService({ eventService });

  const sessionLifecycle =
    options?.sessionLifecycle ??
    createSessionLifecycleService(historyStore, {
      getEnv,
      identityService,
      auditStore: store,
      auditService,
      eventService,
    });

  const historyService =
    options?.historyService ??
    createHistoryPersistenceService(historyStore, {
      getEnv,
      identityService,
      sessionLifecycle,
      auditStore: store,
      auditService,
      eventService,
    });

  const threadStore =
    options?.threadStore ??
    createThreadStore({
      historyStore,
      sqlitePath: options?.sqlitePath,
      postgresAdapter: options?.postgresAdapter,
      getEnv,
    });

  const runSearchFn = options?.runSearch ?? runIntelligentWebSearchWithMeta;
  const runInvestigateFn = options?.runInvestigate ?? runEvidenceInvestigationWithMeta;

  const jobStore =
    options?.jobStore ??
    createBackgroundJobStore({
      sqliteDb:
        historyStore instanceof HistorySqliteStore
          ? historyStore.getDatabase()
          : undefined,
      sqlitePath: options?.sqlitePath,
      postgresAdapter: options?.postgresAdapter,
      getEnv,
    });

  const apiCredentialStore =
    options?.apiCredentialStore ??
    createApiCredentialStore({
      sqliteDb:
        historyStore instanceof HistorySqliteStore
          ? historyStore.getDatabase()
          : undefined,
      sqlitePath: options?.sqlitePath,
      // Strict role separation: NEVER fall back to generic options.postgresAdapter (DATABASE_URL).
      gatewayAdapter: options?.apiGatewayPostgresAdapter,
      adminAdapter: options?.apiControlPlanePostgresAdapter,
      enforceGatewayRoleVerification: options?.enforceApiGatewayRoleVerification,
      getEnv,
    });

  const tenantEvidenceStore =
    options?.tenantEvidenceStore ??
    createTenantEvidenceStore({
      sqliteDb:
        historyStore instanceof HistorySqliteStore
          ? historyStore.getDatabase()
          : undefined,
      sqlitePath: options?.sqlitePath,
      // Strict role separation: NEVER fall back to generic options.postgresAdapter (DATABASE_URL).
      postgresAdapter: options?.apiGatewayPostgresAdapter,
      enforceGatewayRoleVerification: options?.enforceApiGatewayRoleVerification,
      getEnv,
    });

  const usePostgresApiRuntime = Boolean(
    options?.apiGatewayPostgresAdapter ||
      (env.VERIQ_API_GATEWAY_DATABASE_URL ?? '').trim()
  );

  const envCredentialRpmCapRaw = (env.VERIQ_API_CREDENTIAL_RPM_CAP ?? '').trim();
  const envCredentialRpmCap = envCredentialRpmCapRaw
    ? Number(envCredentialRpmCapRaw)
    : undefined;
  const resolvedCredentialRpmCap =
    options?.credentialRpmCap !== undefined &&
    Number.isFinite(options.credentialRpmCap) &&
    options.credentialRpmCap > 0
      ? Math.floor(options.credentialRpmCap)
      : envCredentialRpmCap !== undefined &&
          Number.isFinite(envCredentialRpmCap) &&
          envCredentialRpmCap > 0
        ? Math.floor(envCredentialRpmCap)
        : undefined;

  const pgRateLimitBackend =
    usePostgresApiRuntime && !options?.tenantRateLimiter
      ? createPostgresTenantRateLimitBackend({
          // Strict role separation: NEVER fall back to generic options.postgresAdapter (DATABASE_URL)
          // or options.apiControlPlanePostgresAdapter.
          adapter: options?.apiGatewayPostgresAdapter,
          enforceGatewayRoleVerification: options?.enforceApiGatewayRoleVerification,
          getEnv,
        })
      : null;

  if (options?.autoStartJobWorker === true && pgRateLimitBackend) {
    pgRateLimitBackend.startBucketCleanupLoop();
  }

  const tenantRateLimiter =
    options?.tenantRateLimiter ??
    createTenantRateLimiter({
      ...(pgRateLimitBackend ? { backend: pgRateLimitBackend } : {}),
      ...(resolvedCredentialRpmCap !== undefined
        ? { credentialRpmCap: resolvedCredentialRpmCap }
        : {}),
      getEnv,
    });

  const pgUsageMeterBackend =
    usePostgresApiRuntime && !options?.usageMeter
      ? createPostgresApiUsageMeterBackend({
          // Strict role separation: NEVER fall back to generic options.postgresAdapter (DATABASE_URL)
          // or options.apiControlPlanePostgresAdapter.
          adapter: options?.apiGatewayPostgresAdapter,
          enforceGatewayRoleVerification: options?.enforceApiGatewayRoleVerification,
          getEnv,
        })
      : null;

  const usageMeter =
    options?.usageMeter ??
    createApiUsageMeter(
      pgUsageMeterBackend
        ? {
            backend: pgUsageMeterBackend,
          }
        : undefined
    );

  let runtimeClosePromise: Promise<void> | null = null;
  const closeRuntimeResources = (): Promise<void> => {
    if (runtimeClosePromise) {
      return runtimeClosePromise;
    }
    runtimeClosePromise = (async () => {
      const closers: Array<Promise<unknown>> = [];
      if (!options?.tenantRateLimiter) {
        closers.push(Promise.resolve(tenantRateLimiter.close()).catch(() => {}));
      } else if (pgRateLimitBackend) {
        closers.push(Promise.resolve(pgRateLimitBackend.close()).catch(() => {}));
      }
      if (!options?.usageMeter) {
        closers.push(Promise.resolve(usageMeter.close()).catch(() => {}));
      } else if (pgUsageMeterBackend) {
        closers.push(Promise.resolve(pgUsageMeterBackend.close()).catch(() => {}));
      }
      await Promise.all(closers);
    })();
    return runtimeClosePromise;
  };

  const apiAuthService =
    options?.apiAuthService ??
    createApiKeyAuthService({
      credentialStore: apiCredentialStore,
      getEnv,
      auditService,
      eventService,
      expectedEnvironment: options?.apiEnvironment ?? null,
    });

  const jobService =
    options?.jobService ??
    createBackgroundJobService(jobStore, {
      getEnv,
      identityService,
      sessionLifecycle,
      historyStore,
      tenantEvidenceStore,
      auditStore: store,
      auditService,
      eventService,
    });

  jobService.registerDefaultSearchAndInvestigationHandlers({
    runSearch: runSearchFn,
    runInvestigate: runInvestigateFn,
  });

  if (options?.autoStartJobWorker === true) {
    jobService.startWorker();
  }

  const evidenceEngine =
    options?.evidenceEngine ??
    createEvidenceIntelligenceService({
      eventService,
      auditService,
      historyService,
      jobService,
    });

  const unifiedWorkflow =
    options?.unifiedWorkflow ??
    createUnifiedVerificationWorkflow({
      evidenceEngine,
      historyService,
      eventService,
      runInvestigate: runInvestigateFn,
    });

  const idempotencyStore =
    options?.idempotencyStore ??
    createApiIdempotencyStore({
      sqliteDb:
        historyStore instanceof HistorySqliteStore
          ? historyStore.getDatabase()
          : undefined,
      sqlitePath: options?.sqlitePath,
      postgresAdapter: options?.postgresAdapter,
      getEnv,
    });

  const apiOrchestrator =
    options?.apiOrchestrator ??
    createApiOrchestrator({
      identityService,
      sessionLifecycle,
      historyService,
      jobService,
      eventService,
      auditService,
      evidenceEngine,
      unifiedWorkflow,
      idempotencyStore,
      apiAuthService,
      tenantEvidenceStore,
      tenantRateLimiter,
      usageMeter,
      runSearch: runSearchFn,
      runInvestigate: runInvestigateFn,
      onShutdownCleanup: closeRuntimeResources,
      getEnv,
    });

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', resolveTrustProxySetting(env));

  app.use(createHelmetMiddleware(getEnv));

  const apiRateLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 60 });
  const heavyEndpointLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 20 });

  app.use('/api', createCorsAndSecurityMiddleware(getEnv));
  app.use('/api', eventService.correlationMiddleware());
  app.use(
    '/api',
    requestContextMiddleware({
      getEnv,
      sessionLifecycle,
      resolveSession: false,
    })
  );
  app.use('/api', (req, res, next) => apiRateLimiter.middleware(req, res, next));
  app.use('/api/admin', express.json({ limit: '64kb' }));
  app.use(express.json({ limit: '2mb' }));

  // Authoritative operational health & non-secret configuration status endpoint
  app.get('/api/health', async (_req, res) => {
    const liveEnv = getEnv();
    const liveStatus = validateSecurityEnvironment({ ...liveEnv, STRICT_ENV_VALIDATION: 'false' });
    const corpusConfig = resolveCorpusBackendConfiguration(liveEnv);
    let pgDsn = '';
    let pgParamError = false;
    try {
      pgDsn = (liveEnv.DATABASE_URL_READONLY ?? '').trim() || (resolvePostgresConnectionString(liveEnv) ?? '').trim();
    } catch {
      pgParamError = true;
    }
    const postgresConfigured = Boolean(options?.postgresAdapter) || (Boolean(pgDsn) && !pgDsn.includes('CHANGE_ME'));

    let adminStoreHealthy = false;
    try {
      adminStoreHealthy = await store.healthCheck();
    } catch {
      adminStoreHealthy = false;
    }

    let postgresHealthy: boolean | null = null;
    let corpusHealthy = corpusConfig.valid;
    let dbMessage = 'Operational';

    if (!corpusConfig.valid) {
      corpusHealthy = false;
      dbMessage = corpusConfig.reason ?? 'Invalid storage backend configuration';
    } else if (corpusConfig.backend === 'postgres') {
      if (pgParamError) {
        postgresHealthy = false;
        corpusHealthy = false;
        dbMessage = 'Invalid PostgreSQL connection parameters';
      } else if (!postgresConfigured) {
        postgresHealthy = false;
        corpusHealthy = false;
        dbMessage = 'PostgreSQL backend selected but DATABASE_URL (or PGHOST/PGDATABASE) is not configured';
      } else if (options?.postgresAdapter) {
        try {
          const healthy = await options.postgresAdapter.healthCheck();
          postgresHealthy = healthy;
          corpusHealthy = healthy;
          if (!healthy) {
            dbMessage = 'PostgreSQL health check query failed';
          }
        } catch {
          postgresHealthy = false;
          corpusHealthy = false;
          dbMessage = 'PostgreSQL configuration or connection error';
        }
      } else {
        try {
          const { PostgresNodeAdapter, getPostgresAdapter } = await import('./server/postgresAdapter.js');
          const usesDefaultPrimaryEnv =
            (liveEnv === process.env || pgDsn === process.env.DATABASE_URL) &&
            !(liveEnv.DATABASE_URL_READONLY ?? '').trim();
          const pgAdapter = usesDefaultPrimaryEnv
            ? getPostgresAdapter()
            : new PostgresNodeAdapter({ connectionString: pgDsn, env: liveEnv });
          try {
            const healthy = await pgAdapter.healthCheck();
            postgresHealthy = healthy;
            corpusHealthy = healthy;
            if (!healthy) {
              dbMessage = 'PostgreSQL health check query failed';
            }
          } finally {
            if (!usesDefaultPrimaryEnv) {
              await pgAdapter.close();
            }
          }
        } catch {
          postgresHealthy = false;
          corpusHealthy = false;
          dbMessage = 'PostgreSQL configuration or connection error';
        }
      }
    } else {
      corpusHealthy = adminStoreHealthy;
      if (!adminStoreHealthy) {
        dbMessage = 'SQLite health check query failed';
      }
    }

    if (!adminStoreHealthy && corpusConfig.backend === 'postgres') {
      if (store.backend === 'postgres') {
        dbMessage = postgresConfigured
          ? dbMessage === 'Operational'
            ? 'PostgreSQL health check query failed'
            : dbMessage
          : 'PostgreSQL backend selected but DATABASE_URL (or PGHOST/PGDATABASE) is not configured';
      } else {
        dbMessage = corpusHealthy
          ? 'SQLite administrative store health check failed'
          : `${dbMessage}; SQLite administrative store health check failed`;
      }
    }

    const overallHealthy = corpusConfig.valid && adminStoreHealthy && corpusHealthy;

    const searchConfigured =
      liveEnv === process.env
        ? isGeminiConfigured()
        : Boolean(
            liveEnv.GEMINI_API_KEY &&
              liveEnv.GEMINI_API_KEY.trim().length > 0 &&
              liveEnv.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
          );

    const historyBackend = historyStore.backend;
    let historyConfigured = false;
    try {
      historyConfigured = historyService.isConfigured();
    } catch {
      historyConfigured = false;
    }

    res.status(overallHealthy ? 200 : 503).json({
      ok: overallHealthy,
      status: overallHealthy ? 'ok' : 'degraded',
      backend: corpusConfig.backend,
      corpusBackend: corpusConfig.backend,
      corpusHealthy,
      adminStoreBackend: store.backend,
      adminStoreHealthy,
      postgresConfigured,
      postgresHealthy,
      historyConfigured,
      historyBackend,
      message: dbMessage,
      timestamp: new Date().toISOString(),
      searchConfigured,
      adminAuthConfigured: liveStatus.adminAuthConfigured,
      crawlerWorkerRemoteConfigured: liveStatus.workerRemoteConfigured,
      provider:
        'OpenAlex, CrossRef, World Bank, PubMed, DOAJ, Gov/Institutional RSS, Google News & Wikipedia + Gemini Analysis',
      model: GEMINI_INVESTIGATION_MODEL,
      searchModel: GEMINI_SEARCH_MODEL,
      geminiGroundingEnabled: liveEnv.ENABLE_GEMINI_GROUNDING === 'true',
    });
  });

  // Phase 2: Admin authentication (login, logout, session info) + RBAC crawler job endpoints
  app.use(
    '/api/admin/auth',
    createAdminAuthRouter(store, {
      getEnv,
      loginRateLimitMax: options?.loginRateLimitMax,
      lockoutMaxAttempts: options?.lockoutMaxAttempts,
      auditService,
      eventService,
    })
  );
  app.use(
    '/api/admin/api-tenants',
    createApiCredentialAdminRouter({
      adminStore: store,
      credentialStore: apiCredentialStore,
      usageMeter,
      auditService,
      eventService,
      getEnv,
    })
  );
  app.use(
    '/api/admin',
    createCrawlerAdminRouter(store, {
      getEnv,
      auditService,
      eventService,
      ...options?.adminRouteOptions,
    })
  );

  // Persistent anonymous Search & Investigation History (session-isolated)
  app.use(
    '/api/history',
    createHistoryRouter(historyStore, {
      getEnv,
      historyService,
    })
  );

  // Persistent single-thread conversational chat API (session-isolated, additive alongside /api/history)
  app.use(
    '/api/threads',
    createThreadRouter(threadStore, sessionLifecycle, {
      getEnv,
      heavyLimiter: heavyEndpointLimiter,
      runSearch: runSearchFn,
      runInvestigate: runInvestigateFn,
    })
  );

  // Central Identity & Session Lifecycle API (inspection, creation, renewal, rotation, revocation)
  app.use(
    '/api/sessions',
    createSessionRouter(sessionLifecycle, {
      getEnv,
    })
  );

  // Background Job Management API (async search, investigation, maintenance & status/cancellation)
  app.use(
    '/api/jobs',
    createJobRouter(jobService, {
      getEnv,
    })
  );

  // Version 1 Orchestrated API Routes (/api/v1/*)
  app.use(
    '/api/v1',
    createOrchestratedApiRouter(apiOrchestrator, {
      version: 'v1',
      heavyLimiter: heavyEndpointLimiter,
    })
  );

  // Live Evaluation Benchmark API (/api/v1/evaluation/*)
  app.use('/api/v1/evaluation', createEvaluationApiRouter());

  // Intelligent Web Search mode (uses lighter search model + smart cache)
  app.post('/api/search', (req, res, next) => heavyEndpointLimiter.middleware(req, res, next), async (req, res) => {
    const uiLanguage = parseLanguage(req.body?.uiLanguage) ?? 'bn';
    const correlationId = eventService.resolveOrCreateCorrelationId(req, res);
    const startedMs = Date.now();
    const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
    const language = parseLanguage(req.body?.language);
    try {
      if (!query || query.length > 1000) {
        res.status(400).json({
          code: 'INVALID_QUERY',
          message:
            uiLanguage === 'bn'
              ? 'অনুগ্রহ করে ১ থেকে ১০০০ অক্ষরের মধ্যে একটি প্রশ্ন বা সার্চ শব্দ লিখুন।'
              : 'Please provide a search query between 1 and 1000 characters.',
        });
        return;
      }
      const forceRefresh = req.body?.forceRefresh === true;
      const requestedThreadId =
        typeof req.body?.threadId === 'string' && isValidUuid(req.body.threadId.trim())
          ? req.body.threadId.trim().toLowerCase()
          : null;
      let conversationContext: ConversationTurnContext[] | undefined;
      if (requestedThreadId && threadStore.isConfigured()) {
        const validatedSession = await sessionLifecycle.validateRequestSession(req, res, {
          touch: false,
          clearInvalidCookie: false,
        });
        if (validatedSession.valid && validatedSession.session) {
          conversationContext = await threadStore.listRecentContextTurns(
            validatedSession.session.id,
            requestedThreadId,
            { limit: 20 }
          );
        }
      }
      await eventService.emitSafe({
        eventType: 'search.requested',
        correlationId,
        actor: { actorKind: 'anonymous_session', verified: false },
        resource: { type: 'search', id: null },
        metadata: {
          queryLength: query.length,
          querySha256: hashForTelemetry(query),
          ...(language ? { language } : {}),
          uiLanguage,
          forceRefresh,
        },
      });
      const result = await runSearchFn(query, language, {
        forceRefresh,
        ...(conversationContext?.length ? { conversationContext } : {}),
      });
      await historyService.persistSearchOutcome(req, res, result.data);
      await eventService.emitSafe({
        eventType: 'search.completed',
        correlationId,
        actor: { actorKind: 'anonymous_session', verified: false },
        resource: { type: 'search', id: result.data.id },
        metadata: {
          queryLength: query.length,
          querySha256: hashForTelemetry(query),
          language: result.data.responseLanguage,
          modelUsed: result.modelUsed,
          cacheHit: result.cacheHit,
          sourceCount: result.data.sources.length,
          durationMs: Date.now() - startedMs,
        },
      });
      res.setHeader('X-VERIQ-Cache', result.cacheHit ? 'HIT' : 'MISS');
      res.setHeader('X-VERIQ-Cache-Age-Sec', String(result.ageSeconds));
      res.setHeader('X-VERIQ-Cache-TTL-Sec', String(result.ttlRemainingSeconds));
      res.setHeader('X-VERIQ-Model-Used', result.modelUsed);
      res.setHeader('X-VERIQ-Fallback-Used', String(result.usedFallback));
      res.json(result.data);
    } catch (err) {
      const formatted = classifyGeminiError(err, uiLanguage);
      await eventService.emitSafe({
        eventType: 'search.failed',
        correlationId,
        actor: { actorKind: 'system', verified: false },
        resource: { type: 'search', id: null },
        metadata: {
          queryLength: query.length,
          querySha256: query ? hashForTelemetry(query) : undefined,
          uiLanguage,
          durationMs: Date.now() - startedMs,
          errorCode: formatted.code,
        },
      });
      res.status(formatted.status).json({ code: formatted.code, message: formatted.message });
    }
  });

  // 8-Step Evidence Investigation & Fact Verification Engine
  app.post('/api/investigate', (req, res, next) => heavyEndpointLimiter.middleware(req, res, next), async (req, res) => {
    const uiLanguage = parseLanguage(req.body?.uiLanguage) ?? 'bn';
    const correlationId = eventService.resolveOrCreateCorrelationId(req, res);
    const startedMs = Date.now();
    const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
    const language = parseLanguage(req.body?.language);
    try {
      if (!query || query.length > 1000) {
        res.status(400).json({
          code: 'INVALID_QUERY',
          message:
            uiLanguage === 'bn'
              ? 'অনুগ্রহ করে ১ থেকে ১০০০ অক্ষরের মধ্যে একটি প্রশ্ন বা দাবি লিখুন।'
              : 'Please provide a question or claim between 1 and 1000 characters.',
        });
        return;
      }
      const forceRefresh = req.body?.forceRefresh === true;
      const requestedThreadId =
        typeof req.body?.threadId === 'string' && isValidUuid(req.body.threadId.trim())
          ? req.body.threadId.trim().toLowerCase()
          : null;
      let conversationContext: ConversationTurnContext[] | undefined;
      if (requestedThreadId && threadStore.isConfigured()) {
        const validatedSession = await sessionLifecycle.validateRequestSession(req, res, {
          touch: false,
          clearInvalidCookie: false,
        });
        if (validatedSession.valid && validatedSession.session) {
          conversationContext = await threadStore.listRecentContextTurns(
            validatedSession.session.id,
            requestedThreadId,
            { limit: 20 }
          );
        }
      }
      await eventService.emitSafe({
        eventType: 'investigation.requested',
        correlationId,
        actor: { actorKind: 'anonymous_session', verified: false },
        resource: { type: 'investigation', id: null },
        metadata: {
          queryLength: query.length,
          querySha256: hashForTelemetry(query),
          ...(language ? { language } : {}),
          uiLanguage,
          forceRefresh,
        },
      });
      const report = await runInvestigateFn(query, language, {
        forceRefresh,
        ...(conversationContext?.length ? { conversationContext } : {}),
      });
      await historyService.persistInvestigationOutcome(req, res, report.data);
      await eventService.emitSafe({
        eventType: 'investigation.completed',
        correlationId,
        actor: { actorKind: 'anonymous_session', verified: false },
        resource: { type: 'investigation', id: report.data.id },
        metadata: {
          queryLength: query.length,
          querySha256: hashForTelemetry(query),
          language: report.data.reportLanguage,
          modelUsed: report.modelUsed,
          cacheHit: report.cacheHit,
          sourceCount: report.data.sections.sourceAnalysis.length,
          assessment: report.data.assessment,
          durationMs: Date.now() - startedMs,
        },
      });
      res.setHeader('X-VERIQ-Cache', report.cacheHit ? 'HIT' : 'MISS');
      res.setHeader('X-VERIQ-Cache-Age-Sec', String(report.ageSeconds));
      res.setHeader('X-VERIQ-Cache-TTL-Sec', String(report.ttlRemainingSeconds));
      res.setHeader('X-VERIQ-Model-Used', report.modelUsed);
      res.setHeader('X-VERIQ-Fallback-Used', String(report.usedFallback));
      res.json(report.data);
    } catch (err) {
      const formatted = classifyGeminiError(err, uiLanguage);
      await eventService.emitSafe({
        eventType: 'investigation.failed',
        correlationId,
        actor: { actorKind: 'system', verified: false },
        resource: { type: 'investigation', id: null },
        metadata: {
          queryLength: query.length,
          querySha256: query ? hashForTelemetry(query) : undefined,
          uiLanguage,
          durationMs: Date.now() - startedMs,
          errorCode: formatted.code,
        },
      });
      res.status(formatted.status).json({ code: formatted.code, message: formatted.message });
    }
  });

  // Translate existing report while preserving original source titles & URLs
  app.post('/api/investigate/translate', (req, res, next) => heavyEndpointLimiter.middleware(req, res, next), async (req, res) => {
    const uiLanguage = parseLanguage(req.body?.uiLanguage) ?? 'bn';
    const correlationId = eventService.resolveOrCreateCorrelationId(req, res);
    try {
      const report = req.body?.report;
      const targetLanguage = parseLanguage(req.body?.targetLanguage);
      if (!isValidReportPayload(report) || !targetLanguage) {
        res.status(400).json({
          code: 'INVALID_REQUEST',
          message:
            uiLanguage === 'bn'
              ? 'অনুবাদের জন্য সঠিক প্রতিবেদন এবং লক্ষ্য ভাষা ("bn" বা "en") প্রয়োজন।'
              : 'Valid report object and targetLanguage ("bn" or "en") are required.',
        });
        return;
      }
      const translated = await translateInvestigationReport(report, targetLanguage);
      await eventService.emitSafe({
        eventType: 'investigation.translated',
        correlationId,
        actor: { actorKind: 'anonymous_session', verified: false },
        resource: { type: 'investigation', id: translated.id },
        metadata: { targetLanguage },
      });
      res.json(translated);
    } catch (err) {
      const formatted = classifyGeminiError(err, uiLanguage);
      res.status(formatted.status).json({ code: formatted.code, message: formatted.message });
    }
  });

  // Context-grounded AI Investigation Assistant
  app.post('/api/assistant', (req, res, next) => heavyEndpointLimiter.middleware(req, res, next), async (req, res) => {
    const uiLanguage = parseLanguage(req.body?.language) ?? 'bn';
    const correlationId = eventService.resolveOrCreateCorrelationId(req, res);
    try {
      const report = req.body?.report;
      const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
      const history = Array.isArray(req.body?.history)
        ? (req.body.history as Array<{ role: 'user' | 'assistant'; content: string }>)
            .filter(
              (m) =>
                (m.role === 'user' || m.role === 'assistant') &&
                typeof m.content === 'string' &&
                m.content.length <= 4000
            )
            .slice(-12)
        : [];
      const language = parseLanguage(req.body?.language);

      if (!isValidReportPayload(report) || !question || question.length > 1000) {
        res.status(400).json({
          code: 'INVALID_REQUEST',
          message:
            uiLanguage === 'bn'
              ? 'সক্রিয় প্রতিবেদন এবং ফলো-আপ প্রশ্ন (১-১০০০ অক্ষর) প্রয়োজন।'
              : 'Active report and follow-up question (1-1000 chars) are required.',
        });
        return;
      }

      const reply = await answerAssistantFollowUp(report, question, history, language);
      await eventService.emitSafe({
        eventType: 'investigation.assistant_replied',
        correlationId,
        actor: { actorKind: 'anonymous_session', verified: false },
        resource: { type: 'investigation', id: report.id ?? null },
        metadata: {
          uiLanguage,
          messageLength: question.length,
          historyTurns: history.length,
        },
      });
      res.json(reply);
    } catch (err) {
      const formatted = classifyGeminiError(err, uiLanguage);
      res.status(formatted.status).json({ code: formatted.code, message: formatted.message });
    }
  });

  // Guarantee unknown /api/* routes always return JSON instead of falling through to SPA HTML
  app.use('/api', (_req, res) => {
    res.status(404).json({
      code: 'API_NOT_FOUND',
      message: 'The requested API endpoint does not exist.',
    });
  });

  // Guarantee body-parser or unexpected /api middleware errors always emit JSON (never secret leaks)
  app.use('/api', centralApiErrorHandler());

  if (!options?.skipFrontendMiddleware) {
    const isProd = env.NODE_ENV === 'production';
    if (!isProd) {
      const vite = await createViteServer({
        server: {
          middlewareMode: true,
          hmr: env.DISABLE_HMR !== 'true',
        },
        appType: 'spa',
      });
      app.use(vite.middlewares);
    } else {
      const distDir = path.resolve(process.cwd(), 'dist');
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        const indexFile = path.join(distDir, 'index.html');
        if (fs.existsSync(indexFile)) {
          res.sendFile(indexFile);
        } else {
          res.status(404).send('Build output not found. Run npm run build first.');
        }
      });
    }
  }

  void secStatus;
  return {
    app,
    store,
    historyStore,
    threadStore,
    historyService,
    identityService,
    sessionLifecycle,
    jobStore,
    jobService,
    auditService,
    durableEventStore,
    eventService,
    evidenceEngine,
    unifiedWorkflow,
    idempotencyStore,
    apiCredentialStore,
    apiAuthService,
    tenantEvidenceStore,
    tenantRateLimiter,
    usageMeter,
    apiOrchestrator,
    close: closeRuntimeResources,
  };
}

let signalShutdownRegistered = false;

async function startServer() {
  const { app, apiOrchestrator, close } = await createVeriqApp({ autoStartJobWorker: true });
  const httpServer = app.listen(PORT, '0.0.0.0', () => {
    console.log(`VERIQ server running on http://0.0.0.0:${PORT}`);
  });
  const shutdown = apiOrchestrator.registerGracefulShutdown(httpServer, {
    onShutdown: close,
  });
  if (!signalShutdownRegistered) {
    signalShutdownRegistered = true;
    const onSignal = () => {
      void shutdown().finally(() => {
        process.exit(0);
      });
    };
    process.once('SIGTERM', onSignal);
    process.once('SIGINT', onSignal);
  }
}

const isEntryPoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntryPoint) {
  startServer();
}
