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
import { createHistoryStore, type HistoryStore } from './server/historyStore.js';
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
import type { InvestigationReport, Language } from './src/types/veriq.js';

const PORT = Number(process.env.PORT) || 3000;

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
  skipFrontendMiddleware?: boolean;
  getEnv?: () => NodeJS.ProcessEnv;
  adminRouteOptions?: CrawlerAdminRoutesOptions;
  loginRateLimitMax?: number;
  lockoutMaxAttempts?: number;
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

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', resolveTrustProxySetting(env));

  app.use(createHelmetMiddleware(getEnv));

  const apiRateLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 60 });
  const heavyEndpointLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 20 });

  app.use('/api', createCorsAndSecurityMiddleware(getEnv));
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
    })
  );
  app.use(
    '/api/admin',
    createCrawlerAdminRouter(store, {
      getEnv,
      ...options?.adminRouteOptions,
    })
  );

  // Persistent anonymous Search & Investigation History (session-isolated)
  app.use(
    '/api/history',
    createHistoryRouter(historyStore, {
      getEnv,
    })
  );

  // Intelligent Web Search mode (uses lighter search model + smart cache)
  app.post('/api/search', (req, res, next) => heavyEndpointLimiter.middleware(req, res, next), async (req, res) => {
    const uiLanguage = parseLanguage(req.body?.uiLanguage) ?? 'bn';
    try {
      const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
      const language = parseLanguage(req.body?.language);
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
      const result = await runIntelligentWebSearchWithMeta(query, language, { forceRefresh });
      res.setHeader('X-VERIQ-Cache', result.cacheHit ? 'HIT' : 'MISS');
      res.setHeader('X-VERIQ-Cache-Age-Sec', String(result.ageSeconds));
      res.setHeader('X-VERIQ-Cache-TTL-Sec', String(result.ttlRemainingSeconds));
      res.setHeader('X-VERIQ-Model-Used', result.modelUsed);
      res.setHeader('X-VERIQ-Fallback-Used', String(result.usedFallback));
      res.json(result.data);
    } catch (err) {
      const formatted = classifyGeminiError(err, uiLanguage);
      res.status(formatted.status).json({ code: formatted.code, message: formatted.message });
    }
  });

  // 8-Step Evidence Investigation & Fact Verification Engine
  app.post('/api/investigate', (req, res, next) => heavyEndpointLimiter.middleware(req, res, next), async (req, res) => {
    const uiLanguage = parseLanguage(req.body?.uiLanguage) ?? 'bn';
    try {
      const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
      const language = parseLanguage(req.body?.language);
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
      const report = await runEvidenceInvestigationWithMeta(query, language, { forceRefresh });
      res.setHeader('X-VERIQ-Cache', report.cacheHit ? 'HIT' : 'MISS');
      res.setHeader('X-VERIQ-Cache-Age-Sec', String(report.ageSeconds));
      res.setHeader('X-VERIQ-Cache-TTL-Sec', String(report.ttlRemainingSeconds));
      res.setHeader('X-VERIQ-Model-Used', report.modelUsed);
      res.setHeader('X-VERIQ-Fallback-Used', String(report.usedFallback));
      res.json(report.data);
    } catch (err) {
      const formatted = classifyGeminiError(err, uiLanguage);
      res.status(formatted.status).json({ code: formatted.code, message: formatted.message });
    }
  });

  // Translate existing report while preserving original source titles & URLs
  app.post('/api/investigate/translate', (req, res, next) => heavyEndpointLimiter.middleware(req, res, next), async (req, res) => {
    const uiLanguage = parseLanguage(req.body?.uiLanguage) ?? 'bn';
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
      res.json(translated);
    } catch (err) {
      const formatted = classifyGeminiError(err, uiLanguage);
      res.status(formatted.status).json({ code: formatted.code, message: formatted.message });
    }
  });

  // Context-grounded AI Investigation Assistant
  app.post('/api/assistant', (req, res, next) => heavyEndpointLimiter.middleware(req, res, next), async (req, res) => {
    const uiLanguage = parseLanguage(req.body?.language) ?? 'bn';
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
  app.use('/api', (err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    const rawStatus = (err as { status?: unknown })?.status;
    const status = typeof rawStatus === 'number' && rawStatus >= 400 && rawStatus < 600 ? rawStatus : 400;
    const formatted = classifyGeminiError(err, 'en');
    res.status(status).json({
      code:
        status === 413
          ? 'PAYLOAD_TOO_LARGE'
          : status === 400
            ? 'INVALID_JSON_BODY'
            : formatted.code,
      message:
        status === 413
          ? 'Request payload exceeds allowed size limit.'
          : status === 400
            ? 'Invalid JSON request payload.'
            : formatted.message,
    });
  });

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
  return { app, store, historyStore };
}

async function startServer() {
  const { app } = await createVeriqApp();
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`VERIQ server running on http://0.0.0.0:${PORT}`);
  });
}

const isEntryPoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntryPoint) {
  startServer();
}
