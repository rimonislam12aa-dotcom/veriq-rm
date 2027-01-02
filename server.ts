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
import { logStructured } from './server/logger.js';
import {
  createSmtpDeliveryTestHandler,
  extractSafeHttpAlertContext,
  getErrorEmailAlertService,
  shouldAlertForHttpError,
  type ErrorAlertInput,
  type ErrorEmailAlertService,
} from './server/services/errorEmailAlert.js';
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
  createDeveloperApiRouter,
  createOrchestratedApiRouter,
  createPostgresApiUsageMeterBackend,
  createPostgresTenantRateLimitBackend,
  createTenantEvidenceStore,
  createTenantRateLimiter,
  createUnifiedAuthService,
  getRequestContext,
  requestContextMiddleware,
  centralApiErrorHandler,
  apiTrafficLoggingMiddleware,
  logApiRequestError,
  NotFoundError,
  sendError,
  type ApiCredentialStore,
  type ApiEnvironment,
  type ApiIdempotencyStore,
  type ApiKeyAuthService,
  type ApiOrchestrator,
  type ApiScope,
  type ApiUsageMeter,
  type TenantEvidenceStore,
  type TenantRateLimiter,
} from './server/services/api/index.js';
import { createEvaluationApiRouter } from './server/evaluationApiRoutes.js';
import {
  createUnifiedVerificationWorkflow,
  type UnifiedVerificationWorkflow,
} from './server/services/unifiedWorkflow.js';
import {
  createOrganizationMembershipService,
  type OrganizationMembershipService,
} from './server/services/organizationMembershipService.js';
import {
  createUserAuthService,
  type UserAuthService,
} from './server/services/userAuthService.js';
import {
  createUserIdentityStore,
  type UserIdentityStore,
} from './server/services/userIdentityStore.js';
import {
  createUserApiKeysRouter,
  createUserAuthRouter,
} from './server/services/api/userApiKeyRoutes.js';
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
  buildAuthenticatedUserRateLimitKey,
  createCorsAndSecurityMiddleware,
  createHelmetMiddleware,
  createRateLimiter,
  isGlobalApiLimiterExcludedPath,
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
  /** Override whether control-plane role identity verification runs before queries (defaults to true for env-configured DSNs). */
  enforceControlPlaneRoleVerification?: boolean;
  userIdentityStore?: UserIdentityStore;
  userAuthService?: UserAuthService;
  organizationMembershipService?: OrganizationMembershipService;
  allowAdminCredentialManagement?: boolean;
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
  /** Optional injected error email alert service (defaults to singleton Nodemailer service). */
  errorAlertService?: ErrorEmailAlertService;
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
  userIdentityStore: UserIdentityStore;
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
  const errorAlertService = options?.errorAlertService ?? getErrorEmailAlertService();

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

  const userIdentityStore =
    options?.userIdentityStore ??
    createUserIdentityStore({
      sqliteDb:
        historyStore instanceof HistorySqliteStore
          ? historyStore.getDatabase()
          : undefined,
      sqlitePath: options?.sqlitePath,
      // Strict role separation: NEVER fall back to generic options.postgresAdapter (DATABASE_URL)
      // or options.apiGatewayPostgresAdapter (VERIQ_API_GATEWAY_DATABASE_URL).
      controlPlaneAdapter: options?.apiControlPlanePostgresAdapter,
      enforceControlPlaneRoleVerification: options?.enforceControlPlaneRoleVerification,
      getEnv,
    });

  const userAuthService =
    options?.userAuthService ??
    createUserAuthService({
      store: userIdentityStore,
      getEnv,
      loginRateLimitMax: options?.loginRateLimitMax,
      lockoutMaxAttempts: options?.lockoutMaxAttempts,
    });

  // Enable account-linked history ownership enforcement automatically on SQLite,
  // and on Postgres once Migration 016 is applied and VERIQ_HISTORY_ACCOUNT_OWNERSHIP_ENABLED=true.
  const historyAccountOwnershipEnabled =
    userIdentityStore.backend === 'sqlite' ||
    env.VERIQ_HISTORY_ACCOUNT_OWNERSHIP_ENABLED === 'true';

  const historyService =
    options?.historyService ??
    createHistoryPersistenceService(historyStore, {
      getEnv,
      identityService,
      sessionLifecycle,
      auditStore: store,
      auditService,
      eventService,
      ...(historyAccountOwnershipEnabled
        ? {
            historyOwnershipCheck: {
              getOwnerUserId: (sessionId: string) =>
                userAuthService.getHistorySessionOwnerUserId(sessionId),
              resolveAuthenticatedUserId: async (req: express.Request) => {
                const validated = await userAuthService.validateRequestSession(req, {
                  touch: false,
                });
                return validated.valid && validated.user ? validated.user.id : null;
              },
            },
          }
        : {}),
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

  const organizationMembershipService =
    options?.organizationMembershipService ??
    createOrganizationMembershipService({
      store: userIdentityStore,
      allowAdminCredentialManagement: options?.allowAdminCredentialManagement ?? false,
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

  let usedGlobalPostgresAdapter = false;
  let runtimeClosePromise: Promise<void> | null = null;
  const closeRuntimeResources = (): Promise<void> => {
    if (runtimeClosePromise) {
      return runtimeClosePromise;
    }
    runtimeClosePromise = (async () => {
      const errors: unknown[] = [];
      const phase1Closers: Array<Promise<unknown>> = [];

      if (!options?.tenantRateLimiter) {
        phase1Closers.push(Promise.resolve().then(() => tenantRateLimiter.close()));
      }

      if (!options?.usageMeter) {
        phase1Closers.push(Promise.resolve().then(() => usageMeter.close()));
      }

      if (!options?.idempotencyStore && typeof idempotencyStore.close === 'function') {
        phase1Closers.push(Promise.resolve().then(() => idempotencyStore.close!()));
      }
      if (!options?.jobStore && typeof jobStore.close === 'function') {
        phase1Closers.push(Promise.resolve().then(() => jobStore.close!()));
      }
      if (!options?.durableEventStore && typeof durableEventStore.close === 'function') {
        phase1Closers.push(Promise.resolve().then(() => durableEventStore.close!()));
      }
      if (!options?.threadStore && typeof threadStore.close === 'function') {
        phase1Closers.push(Promise.resolve().then(() => threadStore.close!()));
      }
      if (!options?.apiCredentialStore && typeof apiCredentialStore.close === 'function') {
        phase1Closers.push(Promise.resolve().then(() => apiCredentialStore.close!()));
      }
      if (!options?.tenantEvidenceStore && typeof tenantEvidenceStore.close === 'function') {
        phase1Closers.push(Promise.resolve().then(() => tenantEvidenceStore.close!()));
      }
      if (!options?.userIdentityStore && typeof userIdentityStore.close === 'function') {
        phase1Closers.push(Promise.resolve().then(() => userIdentityStore.close!()));
      }

      const phase1Results = await Promise.allSettled(phase1Closers);
      for (const res of phase1Results) {
        if (res.status === 'rejected') {
          errors.push(res.reason);
        }
      }

      // Close primary backing stores after dependent stores sharing SQLite/pools finish draining
      const phase2Closers: Array<Promise<unknown>> = [
        Promise.resolve().then(() => store.close()),
      ];
      if (!options?.historyStore) {
        phase2Closers.push(Promise.resolve().then(() => historyStore.close()));
      }
      if (usedGlobalPostgresAdapter && !options?.postgresAdapter) {
        phase2Closers.push(
          import('./server/postgresAdapter.js').then((mod) =>
            mod.closeGlobalPostgresAdapter()
          )
        );
      }

      const phase2Results = await Promise.allSettled(phase2Closers);
      for (const res of phase2Results) {
        if (res.status === 'rejected') {
          errors.push(res.reason);
        }
      }

      if (errors.length > 0) {
        throw new Error(`One or more runtime resources failed to close cleanly (${errors.length}).`);
      }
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

  const unifiedAuth = createUnifiedAuthService({
    apiAuthService,
    getEnv,
    ...(options?.apiEnvironment !== undefined
      ? { overrideEnvironment: options.apiEnvironment }
      : {}),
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
      onBeforeDrain: () => {
        pgRateLimitBackend?.stopBucketCleanupLoop();
      },
      onShutdownCleanup: closeRuntimeResources,
      getEnv,
    });

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', resolveTrustProxySetting(env));

  app.use(createHelmetMiddleware(getEnv));
  if (typeof apiOrchestrator.createShutdownGateMiddleware === 'function') {
    app.use(apiOrchestrator.createShutdownGateMiddleware());
  }

  const apiRateLimiter = createRateLimiter({
    name: 'api_global',
    limiterScope: 'ip',
    windowMs: 60_000,
    maxRequests: 60,
    skip: (req) => isGlobalApiLimiterExcludedPath(req.path),
  });
  const heavyEndpointLimiter = createRateLimiter({
    name: 'heavy_endpoint',
    limiterScope: 'ip',
    windowMs: 60_000,
    maxRequests: 20,
  });
  const healthRateLimiter = createRateLimiter({
    name: 'health_probe',
    limiterScope: 'ip',
    windowMs: 60_000,
    maxRequests: 180,
  });
  const dashboardRateLimiter = createRateLimiter({
    name: 'dashboard_account',
    limiterScope: 'user_session_or_ip',
    windowMs: 60_000,
    maxRequests: 120,
    keyGenerator: (req) => buildAuthenticatedUserRateLimitKey(req),
  });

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
  app.use('/api', apiTrafficLoggingMiddleware());
  app.use('/api', unifiedAuth.rejectInternalAlertCredentials());
  app.use('/api', (req, res, next) => apiRateLimiter.middleware(req, res, next));
  app.use('/api/health', (req, res, next) => healthRateLimiter.middleware(req, res, next));
  app.use('/api/admin', express.json({ limit: '64kb' }));
  app.use('/api/auth', express.json({ limit: '64kb' }));
  app.use('/api/me', express.json({ limit: '64kb' }));
  app.use(express.json({ limit: '2mb' }));

  const runBoundedProbe = async (
    fn: () => boolean | Promise<boolean>,
    timeoutMs = 2500
  ): Promise<boolean> => {
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        Promise.resolve()
          .then(fn)
          .then(Boolean)
          .catch(() => false),
        new Promise<boolean>((resolve) => {
          timer = setTimeout(() => resolve(false), timeoutMs);
          timer.unref?.();
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  // Liveness endpoint: fast, never touches database dependencies
  app.get('/api/health/live', (_req, res) => {
    if (typeof apiOrchestrator.isTerminating === 'function' && apiOrchestrator.isTerminating()) {
      res.setHeader('Connection', 'close');
      res.status(503).json({
        ok: false,
        status: 'shutting_down',
        timestamp: new Date().toISOString(),
      });
      return;
    }
    res.status(200).json({
      ok: true,
      status: 'alive',
      timestamp: new Date().toISOString(),
    });
  });

  // Shared bounded readiness evaluator (zero secrets, DSNs, or stack traces)
  const evaluateHealthSnapshot = async () => {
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

    const adminStoreHealthy = await runBoundedProbe(() => store.healthCheck());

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
        const healthy = await runBoundedProbe(() => options.postgresAdapter!.healthCheck());
        postgresHealthy = healthy;
        corpusHealthy = healthy;
        if (!healthy) {
          dbMessage = 'PostgreSQL health check query failed';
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
          if (usesDefaultPrimaryEnv) {
            usedGlobalPostgresAdapter = true;
          }
          try {
            const healthy = await runBoundedProbe(() => pgAdapter.healthCheck());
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
    return { liveEnv, liveStatus, corpusConfig, postgresConfigured, postgresHealthy, corpusHealthy, adminStoreHealthy, overallHealthy, dbMessage };
  };

  // Readiness endpoint: bounded dependency probe with minimal redacted response
  app.get('/api/health/ready', async (_req, res) => {
    try {
      const snap = await apiOrchestrator.trackBackgroundWork(evaluateHealthSnapshot());
      res.status(snap.overallHealthy ? 200 : 503).json({
        ok: snap.overallHealthy,
        status: snap.overallHealthy ? 'ready' : 'not_ready',
        corpusHealthy: snap.corpusHealthy,
        adminStoreHealthy: snap.adminStoreHealthy,
        postgresHealthy: snap.postgresHealthy,
        timestamp: new Date().toISOString(),
      });
    } catch {
      res.status(503).json({
        ok: false,
        status: 'not_ready',
        timestamp: new Date().toISOString(),
      });
    }
  });

  // Authoritative operational health & non-secret configuration status endpoint
  app.get('/api/health', async (_req, res) => {
    let snap: Awaited<ReturnType<typeof evaluateHealthSnapshot>>;
    try {
      snap = await apiOrchestrator.trackBackgroundWork(evaluateHealthSnapshot());
    } catch {
      res.status(503).json({
        ok: false,
        status: 'degraded',
        message: 'Health check failed.',
        timestamp: new Date().toISOString(),
      });
      return;
    }
    const {
      liveEnv,
      liveStatus,
      corpusConfig,
      postgresConfigured,
      postgresHealthy,
      corpusHealthy,
      adminStoreHealthy,
      overallHealthy,
      dbMessage,
    } = snap;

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

  // Temporary gated SMTP delivery test endpoint (active ONLY when NODE_ENV=production
  // AND VERIQ_ERROR_ALERT_TEST_ENABLED=true, with timing-safe VERIQ_ALERT_TEST_TOKEN auth)
  app.post(
    '/api/internal/alerts/test',
    createSmtpDeliveryTestHandler({
      alertService: errorAlertService,
      getEnv,
    })
  );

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

  // Batch 4C.3.10: End-user authentication & self-service API key ownership routes
  // Strictly separate from /api/admin/* (crawler_admin JWT) and anonymous /api/sessions/*.
  app.use(
    '/api/auth',
    createUserAuthRouter({
      authService: userAuthService,
    })
  );
  app.use(
    '/api/me',
    (req, res, next) => dashboardRateLimiter.middleware(req, res, next),
    createUserApiKeysRouter({
      authService: userAuthService,
      membershipService: organizationMembershipService,
      store: userIdentityStore,
      usageMeter,
      getEnv,
      ...(historyAccountOwnershipEnabled
        ? {
            resolveVerifiedHistorySessionId: async (req: express.Request) => {
              const { session } = await historyService.resolveExistingSession(req);
              return session?.id ?? null;
            },
          }
        : {}),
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

  // Phase 5C: Self-service API Key Management & Developer Portal (/api/v1/keys*, /api/v1/developer*)
  // Mounted BEFORE orchestrated router so unmatched paths fall through cleanly.
  app.use(
    '/api/v1',
    createDeveloperApiRouter({
      authService: userAuthService,
      membershipService: organizationMembershipService,
      store: userIdentityStore,
      apiAuthService,
      unifiedAuth,
      tenantRateLimiter,
      usageMeter,
      dashboardLimiter: dashboardRateLimiter,
      getEnv,
    })
  );

  // Version 1 Orchestrated API Routes (/api/v1/*)
  app.use(
    '/api/v1',
    createOrchestratedApiRouter(apiOrchestrator, {
      version: 'v1',
      heavyLimiter: heavyEndpointLimiter,
      unifiedAuth,
    })
  );

  // Live Evaluation Benchmark API (/api/v1/evaluation/*)
  app.use('/api/v1/evaluation', createEvaluationApiRouter());

  const legacyAuthAndLimit = (scope: ApiScope, endpoint: string) => [
    unifiedAuth.middleware({ policy: 'external_api_or_session', scope }),
    (req: express.Request, res: express.Response, next: express.NextFunction) => {
      const ctx = getRequestContext(req);
      if (ctx?.apiPrincipal) {
        const startedMs = Date.now();
        res.once('finish', () => {
          usageMeter.record({
            principal: ctx.apiPrincipal!,
            endpoint,
            method: req.method,
            statusCode: res.statusCode,
            units: 1,
            durationMs: Math.max(0, Date.now() - startedMs),
          });
        });
        tenantRateLimiter.middleware()(req, res, next);
        return;
      }
      heavyEndpointLimiter.middleware(req, res, next);
    },
  ];

  // Intelligent Web Search mode (uses lighter search model + smart cache)
  app.post('/api/search', ...legacyAuthAndLimit('search:run', '/api/search'), async (req, res) => {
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
  app.post('/api/investigate', ...legacyAuthAndLimit('investigate:run', '/api/investigate'), async (req, res) => {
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
  app.post('/api/investigate/translate', ...legacyAuthAndLimit('translate:run', '/api/investigate/translate'), async (req, res) => {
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
  app.post('/api/assistant', ...legacyAuthAndLimit('assistant:run', '/api/assistant'), async (req, res) => {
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
  app.use('/api', (req, res) => {
    sendError(
      res,
      new NotFoundError('The requested API endpoint does not exist.', {
        code: 'API_NOT_FOUND',
      }),
      { req }
    );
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

  // Guard unexpected non-API errors so stack traces or internals never leak
  app.use((err: unknown, req: express.Request, res: express.Response, next: express.NextFunction) => {
    logStructured('error', 'http.unhandled_error', 'Unhandled HTTP middleware error.', { error: err });
    if (shouldAlertForHttpError(err)) {
      try {
        errorAlertService.notify({
          eventType: 'http.unhandled_error',
          error: err,
          http: extractSafeHttpAlertContext(req, 500),
        });
      } catch {
        // Alert delivery must never interfere with HTTP error responses
      }
    }
    if (res.headersSent) {
      next(err);
      return;
    }
    res.locals = res.locals || {};
    if (!res.locals._apiTrafficErrorLogged && (req.path?.startsWith('/api') || res.locals._apiTrafficStartHr)) {
      res.locals._apiTrafficErrorLogged = true;
      const reqId =
        (typeof res.locals.veriqRequestId === 'string' && res.locals.veriqRequestId) ||
        (typeof res.locals.veriqCorrelationId === 'string' && res.locals.veriqCorrelationId) ||
        'unknown_corr';
      logApiRequestError({
        requestId: reqId,
        route: req.originalUrl || req.path || '/',
        errorCode: 'INTERNAL_SERVER_ERROR',
        statusCode: 500,
        message: 'An unexpected error occurred.',
        stage: 'unhandled',
      });
    }
    res.status(500).json({
      code: 'INTERNAL_SERVER_ERROR',
      message: 'An unexpected error occurred.',
    });
  });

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
    userIdentityStore,
    apiAuthService,
    tenantEvidenceStore,
    tenantRateLimiter,
    usageMeter,
    apiOrchestrator,
    close: closeRuntimeResources,
  };
}

export interface BoundedShutdownParams {
  reason: string;
  forceFailureExit: boolean;
  fatalAlert?: ErrorAlertInput;
  shutdown: () => Promise<{ state: string; poolsClosed: boolean; timedOut: boolean }>;
  waitForDrainCompletion: () => Promise<{ state: string; poolsClosed: boolean; timedOut: boolean }>;
  getShutdownStatus: () => { state: string; poolsClosed: boolean; timedOut: boolean };
  forceExitCapMs: number;
  alertService: ErrorEmailAlertService;
  fatalAlertTimeoutMs?: number;
  exit?: (code: number) => void;
}

/**
 * Executes bounded graceful shutdown and attempts at most one bounded email alert
 * for fatal process crashes, shutdown errors, or incomplete non-crash shutdowns.
 * Email failures or timeouts never prevent final termination.
 */
export async function runBoundedShutdownWithAlerts(
  params: BoundedShutdownParams
): Promise<{ exitCode: number }> {
  const exitFn = params.exit ?? ((code: number) => process.exit(code));
  const alertTimeoutMs = params.fatalAlertTimeoutMs ?? 3_000;
  let fatalAlertPromise: Promise<unknown> | null = null;
  let capTimer: NodeJS.Timeout | undefined;

  const dispatchOneAlert = (input: ErrorAlertInput): Promise<unknown> => {
    if (fatalAlertPromise) return fatalAlertPromise;
    fatalAlertPromise = Promise.resolve()
      .then(() => params.alertService.notifyFatal(input, alertTimeoutMs))
      .catch(() => undefined);
    return fatalAlertPromise;
  };

  if (params.fatalAlert) {
    // Start fatal notification alongside shutdown so we never exceed bounded exit timing
    void dispatchOneAlert(params.fatalAlert);
  }

  let exitCode = 0;
  try {
    const initialStatus = await params.shutdown();
    const finalStatus =
      initialStatus.state === 'blocked_drain_timeout'
        ? await Promise.race([
            params.waitForDrainCompletion(),
            new Promise<typeof initialStatus>((resolve) => {
              capTimer = setTimeout(() => resolve(params.getShutdownStatus()), params.forceExitCapMs);
              capTimer.unref?.();
            }),
          ])
        : initialStatus;
    if (!finalStatus.poolsClosed || finalStatus.state === 'failed' || params.forceFailureExit) {
      logStructured('error', 'server.shutdown_incomplete', 'Graceful shutdown ended with incomplete or failed state.', {
        context: {
          state: finalStatus.state,
          poolsClosed: finalStatus.poolsClosed,
          timedOut: finalStatus.timedOut,
        },
      });
      if (!params.fatalAlert && (!finalStatus.poolsClosed || finalStatus.state === 'failed')) {
        await dispatchOneAlert({
          eventType: 'server.shutdown_incomplete',
          severity: 'HIGH',
          message: 'Graceful shutdown ended with incomplete or failed state.',
          context: {
            reason: params.reason,
            state: finalStatus.state,
            poolsClosed: finalStatus.poolsClosed,
            timedOut: finalStatus.timedOut,
          },
        });
      }
      exitCode = 1;
    } else {
      logStructured('info', 'server.shutdown_complete', 'Graceful shutdown completed cleanly.', {
        context: { state: finalStatus.state, timedOut: finalStatus.timedOut },
      });
      exitCode = 0;
    }
  } catch (err) {
    logStructured('error', 'server.shutdown_error', 'Graceful shutdown threw an error.', { error: err });
    if (!fatalAlertPromise) {
      await dispatchOneAlert({
        eventType: 'server.shutdown_error',
        severity: 'HIGH',
        error: err,
        context: { reason: params.reason },
      });
    }
    exitCode = 1;
  } finally {
    if (capTimer) clearTimeout(capTimer);
    if (fatalAlertPromise) {
      await fatalAlertPromise;
    }
    try {
      params.alertService.close();
    } catch {
      // Closing alert transport must never block process termination
    }
  }

  exitFn(exitCode);
  return { exitCode };
}

let signalShutdownRegistered = false;

async function startServer() {
  const errorAlertService = getErrorEmailAlertService();
  const { app, apiOrchestrator, close } = await createVeriqApp({
    autoStartJobWorker: true,
    errorAlertService,
  });
  const httpServer = app.listen(PORT, '0.0.0.0', () => {
    logStructured('info', 'server.started', `VERIQ server listening on port ${PORT}.`);
  });
  const shutdown = apiOrchestrator.registerGracefulShutdown(httpServer, {
    onShutdown: close,
  });
  if (!signalShutdownRegistered) {
    signalShutdownRegistered = true;
    const rawForceExitMs = Number(process.env.SHUTDOWN_FORCE_EXIT_MS ?? 15_000);
    const forceExitCapMs = Number.isFinite(rawForceExitMs)
      ? Math.max(1_000, Math.min(Math.floor(rawForceExitMs), 120_000))
      : 15_000;
    let shutdownInFlight: Promise<{ exitCode: number }> | null = null;

    const executeBoundedShutdown = (
      reason: string,
      forceFailureExit: boolean,
      fatalAlert?: ErrorAlertInput
    ): Promise<{ exitCode: number }> => {
      if (shutdownInFlight) {
        logStructured('warn', 'server.shutdown_repeat', `Ignoring duplicate shutdown trigger (${reason}).`);
        return shutdownInFlight;
      }
      logStructured('info', 'server.shutdown_start', `Starting graceful shutdown (${reason}).`, {
        context: { forceExitCapMs },
      });
      shutdownInFlight = runBoundedShutdownWithAlerts({
        reason,
        forceFailureExit,
        fatalAlert,
        shutdown,
        waitForDrainCompletion: () => apiOrchestrator.waitForDrainCompletion(),
        getShutdownStatus: () => apiOrchestrator.getShutdownStatus(),
        forceExitCapMs,
        alertService: errorAlertService,
      });
      return shutdownInFlight;
    };

    process.on('SIGTERM', () => {
      void executeBoundedShutdown('SIGTERM', false);
    });
    process.on('SIGINT', () => {
      void executeBoundedShutdown('SIGINT', false);
    });
    process.on('uncaughtException', (err) => {
      logStructured('error', 'process.uncaught_exception', 'Uncaught exception detected; terminating safely.', {
        error: err,
      });
      void executeBoundedShutdown('uncaughtException', true, {
        eventType: 'process.uncaught_exception',
        severity: 'CRITICAL',
        error: err,
        context: { reason: 'uncaughtException' },
      });
    });
    process.on('unhandledRejection', (reason) => {
      logStructured('error', 'process.unhandled_rejection', 'Unhandled promise rejection detected; terminating safely.', {
        error: reason,
      });
      void executeBoundedShutdown('unhandledRejection', true, {
        eventType: 'process.unhandled_rejection',
        severity: 'CRITICAL',
        error: reason,
        context: { reason: 'unhandledRejection' },
      });
    });
  }
}

const isEntryPoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntryPoint) {
  startServer();
}
