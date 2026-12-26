import express, { type NextFunction, type Request, type Response } from 'express';
import {
  HistoryValidationError,
  type HistoryBackend,
  type HistoryStore,
} from './historyStore.js';
import { DatabaseNotConfiguredError } from './phase2Db.js';
import { createRateLimiter } from './security.js';
import {
  createHistoryPersistenceService,
  HISTORY_SESSION_COOKIE_NAME,
  logSafeHistoryPersistenceFailure,
  type HistoryPersistenceService,
  verifyHistoryMutationRequest,
} from './services/historyPersistence.js';

export { HISTORY_SESSION_COOKIE_NAME };

function handleHistoryRouteError(
  res: Response,
  err: unknown,
  context: string,
  backend: HistoryBackend,
  env: NodeJS.ProcessEnv
): void {
  if (err instanceof HistoryValidationError) {
    res.status(err.status).json({
      code: err.code,
      message: err.message,
    });
    return;
  }
  if (err instanceof DatabaseNotConfiguredError) {
    res.status(503).json({
      code: 'DATABASE_NOT_CONFIGURED',
      message: 'Persistent history storage is not configured.',
    });
    return;
  }
  logSafeHistoryPersistenceFailure(context, err, backend, env);
  res.status(503).json({
    code: 'HISTORY_STORAGE_UNAVAILABLE',
    message: 'Persistent history storage is temporarily unavailable.',
  });
}

export interface HistoryRouterOptions {
  getEnv?: () => NodeJS.ProcessEnv;
  readRateLimitMax?: number;
  writeRateLimitMax?: number;
  sessionCreateRateLimitMax?: number;
  historyService?: HistoryPersistenceService;
}

export function createHistoryRouter(
  store: HistoryStore,
  options?: HistoryRouterOptions
): express.Router {
  const router = express.Router();
  const getEnv = options?.getEnv ?? (() => process.env);
  const service =
    options?.historyService ??
    createHistoryPersistenceService(store, {
      getEnv,
      sessionCreateRateLimitMax: options?.sessionCreateRateLimitMax,
    });

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: options?.readRateLimitMax ?? 120,
  });
  const writeLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: options?.writeRateLimitMax ?? 40,
  });

  // Never allow shared caches/CDNs to cache per-session history responses
  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, private');
    res.setHeader('Vary', 'Cookie, Origin');
    next();
  });

  const requireCsrfProtection = (req: Request, res: Response, next: NextFunction): void => {
    if (!verifyHistoryMutationRequest(req, getEnv())) {
      res.status(403).json({
        code: 'CSRF_CHECK_FAILED',
        message: 'History mutation rejected by origin/header verification.',
      });
      return;
    }
    next();
  };

  const requireJsonContentType = (req: Request, res: Response, next: NextFunction): void => {
    if (!req.is('application/json')) {
      res.status(415).json({
        code: 'UNSUPPORTED_MEDIA_TYPE',
        message: 'Content-Type must be application/json.',
      });
      return;
    }
    next();
  };

  // Read current session's persisted history (never creates empty sessions on GET)
  router.get(
    '/',
    (req, res, next) => readLimiter.middleware(req, res, next),
    async (req, res) => {
      try {
        const result = await service.listForRequest(req, res);
        res.json(result);
      } catch (err) {
        handleHistoryRouteError(res, err, 'history_list', store.backend, getEnv());
      }
    }
  );

  // Save or update a single search or investigation history entry
  router.post(
    '/',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    requireCsrfProtection,
    requireJsonContentType,
    async (req, res) => {
      try {
        const result = await service.saveEntryForRequest(req, res, req.body?.entry ?? req.body);
        if (!result.ok) {
          res.setHeader('Retry-After', String(result.retryAfterSec));
          res.status(429).json({
            code: 'SESSION_CREATE_RATE_LIMIT',
            message: 'Too many new history sessions created. Please wait and try again.',
          });
          return;
        }
        res.status(201).json({
          entry: result.entry,
          entries: result.entries,
          hasSession: true,
          persisted: true,
          backend: result.backend,
          maxEntries: result.maxEntries,
        });
      } catch (err) {
        handleHistoryRouteError(res, err, 'history_save', store.backend, getEnv());
      }
    }
  );

  // Idempotent import of localStorage history entries into the caller's isolated session
  router.post(
    '/import',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    requireCsrfProtection,
    requireJsonContentType,
    async (req, res) => {
      try {
        const result = await service.importEntriesForRequest(req, res, req.body?.entries);
        if (!result.ok) {
          res.setHeader('Retry-After', String(result.retryAfterSec));
          res.status(429).json({
            code: 'SESSION_CREATE_RATE_LIMIT',
            message: 'Too many new history sessions created. Please wait and try again.',
          });
          return;
        }
        res.json({
          importedCount: result.importedCount,
          skippedCount: result.skippedCount,
          entries: result.entries,
          hasSession: result.hasSession,
          persisted: true,
          backend: result.backend,
          maxEntries: result.maxEntries,
        });
      } catch (err) {
        handleHistoryRouteError(res, err, 'history_import', store.backend, getEnv());
      }
    }
  );

  // Delete a single entry owned strictly by the caller's session
  router.delete(
    '/:entryId',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    requireCsrfProtection,
    async (req, res) => {
      try {
        const result = await service.deleteEntryForRequest(
          req,
          res,
          String(req.params.entryId ?? '')
        );
        res.json(result);
      } catch (err) {
        handleHistoryRouteError(res, err, 'history_delete', store.backend, getEnv());
      }
    }
  );

  // Clear all history for the caller's session and revoke the session cookie
  router.delete(
    '/',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    requireCsrfProtection,
    async (req, res) => {
      try {
        const result = await service.clearForRequest(req, res);
        res.json(result);
      } catch (err) {
        handleHistoryRouteError(res, err, 'history_clear', store.backend, getEnv());
      }
    }
  );

  router.use((_req, res) => {
    res.status(404).json({
      code: 'HISTORY_ENDPOINT_NOT_FOUND',
      message: 'This history API endpoint does not exist.',
    });
  });

  return router;
}
