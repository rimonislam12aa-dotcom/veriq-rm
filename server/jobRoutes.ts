import express, { type NextFunction, type Request, type Response } from 'express';
import { DatabaseNotConfiguredError } from './phase2Db.js';
import { createRateLimiter } from './security.js';
import { IdentityResolutionError } from './services/identityService.js';
import { JobLifecycleError } from './services/jobLifecycle.js';
import type { BackgroundJobService } from './services/jobService.js';
import { verifyHistoryMutationRequest } from './services/sessionLifecycle.js';

function handleJobRouteError(res: Response, err: unknown): void {
  if (err instanceof JobLifecycleError) {
    res.status(err.status).json({
      code: err.code,
      message: err.message,
    });
    return;
  }
  if (err instanceof IdentityResolutionError) {
    res.status(err.status).json({
      code: err.code,
      message: err.message,
    });
    return;
  }
  if (err instanceof DatabaseNotConfiguredError) {
    res.status(503).json({
      code: 'DATABASE_NOT_CONFIGURED',
      message: 'Background job storage is not configured.',
    });
    return;
  }
  res.status(503).json({
    code: 'JOB_STORAGE_UNAVAILABLE',
    message: 'Background job service is temporarily unavailable.',
  });
}

export interface JobRouterOptions {
  getEnv?: () => NodeJS.ProcessEnv;
  readRateLimitMax?: number;
  writeRateLimitMax?: number;
}

export function createJobRouter(
  jobService: BackgroundJobService,
  options?: JobRouterOptions
): express.Router {
  const router = express.Router();
  const getEnv = options?.getEnv ?? (() => process.env);

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: options?.readRateLimitMax ?? 120,
  });
  const writeLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: options?.writeRateLimitMax ?? 40,
  });

  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, private');
    res.setHeader('Vary', 'Cookie, Origin');
    next();
  });

  const requireCsrfProtection = (req: Request, res: Response, next: NextFunction): void => {
    if (!verifyHistoryMutationRequest(req, getEnv())) {
      res.status(403).json({
        code: 'CSRF_CHECK_FAILED',
        message: 'Background job mutation rejected by origin/header verification.',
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

  // List jobs owned strictly by caller's verified identity
  router.get(
    '/',
    (req, res, next) => readLimiter.middleware(req, res, next),
    async (req, res) => {
      try {
        const limitRaw = req.query.limit ? Number(req.query.limit) : undefined;
        const limit = Number.isFinite(limitRaw) ? limitRaw : undefined;
        const status = typeof req.query.status === 'string' ? req.query.status : undefined;
        const list = await jobService.listJobsForRequest(req, res, { limit, status });
        res.json(list);
      } catch (err) {
        handleJobRouteError(res, err);
      }
    }
  );

  // Retrieve single job owned strictly by caller's verified identity
  router.get(
    '/:jobId',
    (req, res, next) => readLimiter.middleware(req, res, next),
    async (req, res) => {
      try {
        const result = await jobService.getJobForRequest(
          req,
          res,
          String(req.params.jobId ?? '')
        );
        res.json(result);
      } catch (err) {
        handleJobRouteError(res, err);
      }
    }
  );

  // Queue an async background job (with idempotency and duplicate-submission protection)
  router.post(
    '/',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    requireCsrfProtection,
    requireJsonContentType,
    async (req, res) => {
      try {
        const result = await jobService.submitJobForRequest(req, res, req.body);
        if (!result.ok) {
          res.setHeader('Retry-After', String(result.retryAfterSec));
          res.status(429).json({
            code: 'SESSION_CREATE_RATE_LIMIT',
            message: 'Too many new sessions created for background jobs. Please wait and try again.',
          });
          return;
        }
        res.status(result.created ? 201 : 200).json({
          created: result.created,
          deduplicated: result.deduplicated,
          job: result.job,
          backend: result.backend,
        });
      } catch (err) {
        handleJobRouteError(res, err);
      }
    }
  );

  // Ownership-verified job cancellation
  router.post(
    '/:jobId/cancel',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    requireCsrfProtection,
    async (req, res) => {
      try {
        const result = await jobService.cancelJobForRequest(
          req,
          res,
          String(req.params.jobId ?? ''),
          req.body?.reason
        );
        res.json(result);
      } catch (err) {
        handleJobRouteError(res, err);
      }
    }
  );

  router.use((_req, res) => {
    res.status(404).json({
      code: 'JOB_ENDPOINT_NOT_FOUND',
      message: 'This background job API endpoint does not exist.',
    });
  });

  return router;
}
