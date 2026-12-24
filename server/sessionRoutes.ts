import express, { type NextFunction, type Request, type Response } from 'express';
import { DatabaseNotConfiguredError } from './phase2Db.js';
import { createRateLimiter } from './security.js';
import { IdentityResolutionError } from './services/identityService.js';
import {
  SessionLifecycleError,
  type SessionLifecycleService,
  verifyHistoryMutationRequest,
} from './services/sessionLifecycle.js';

function handleSessionRouteError(res: Response, err: unknown): void {
  if (err instanceof SessionLifecycleError) {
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
      message: 'Persistent session storage is not configured.',
    });
    return;
  }
  res.status(503).json({
    code: 'SESSION_STORAGE_UNAVAILABLE',
    message: 'Session lifecycle service is temporarily unavailable.',
  });
}

export interface SessionRouterOptions {
  getEnv?: () => NodeJS.ProcessEnv;
  readRateLimitMax?: number;
  writeRateLimitMax?: number;
}

export function createSessionRouter(
  lifecycle: SessionLifecycleService,
  options?: SessionRouterOptions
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

  // Never allow shared caches/CDNs to cache session state responses
  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, private');
    res.setHeader('Vary', 'Cookie, Origin');
    next();
  });

  const requireCsrfProtection = (req: Request, res: Response, next: NextFunction): void => {
    if (!verifyHistoryMutationRequest(req, getEnv())) {
      res.status(403).json({
        code: 'CSRF_CHECK_FAILED',
        message: 'Session mutation rejected by origin/header verification.',
      });
      return;
    }
    next();
  };

  // Current verified session & resolved identity state (never mints empty sessions on GET)
  router.get(
    '/current',
    (req, res, next) => readLimiter.middleware(req, res, next),
    async (req, res) => {
      try {
        const info = await lifecycle.getCurrentSessionInfo(req, res);
        res.json(info);
      } catch (err) {
        handleSessionRouteError(res, err);
      }
    }
  );

  // Identity-scoped session listing (metadata only; never returns raw tokens or hashes)
  router.get(
    '/',
    (req, res, next) => readLimiter.middleware(req, res, next),
    async (req, res) => {
      try {
        const list = await lifecycle.listSessionsForRequest(req, res);
        res.json(list);
      } catch (err) {
        handleSessionRouteError(res, err);
      }
    }
  );

  // Explicitly create an isolated anonymous session & issue HttpOnly session cookie
  router.post(
    '/',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    requireCsrfProtection,
    async (req, res) => {
      try {
        const existing = await lifecycle.validateRequestSession(req, undefined, {
          touch: false,
          clearInvalidCookie: false,
        });
        const created = await lifecycle.createNewSession(req, res, {
          previousIdentity: existing.valid ? existing.identity : null,
          clearLegacy: existing.shouldClearCookie,
        });
        if (!created.ok) {
          res.setHeader('Retry-After', String(created.retryAfterSec));
          res.status(429).json({
            code: 'SESSION_CREATE_RATE_LIMIT',
            message: 'Too many new sessions created. Please wait and try again.',
          });
          return;
        }
        res.status(201).json({
          created: true,
          session: created.summary,
          identity: {
            identityId: created.identity.identityId,
            kind: created.identity.kind,
            verified: created.identity.verified,
            multiDeviceAccountBacked: created.identity.capabilities.multiDeviceAccountBacked,
          },
          backend: lifecycle.backend,
        });
      } catch (err) {
        handleSessionRouteError(res, err);
      }
    }
  );

  // Explicitly extend expiration of a valid active session without rotating token
  router.post(
    '/renew',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    requireCsrfProtection,
    async (req, res) => {
      try {
        const result = await lifecycle.renewCurrentSession(req, res);
        if (!result.renewed || !result.session) {
          res.status(401).json({
            code: 'SESSION_REQUIRED',
            message: 'An active verified session is required to renew.',
            backend: result.backend,
          });
          return;
        }
        res.json({
          renewed: true,
          session: result.session,
          backend: result.backend,
        });
      } catch (err) {
        handleSessionRouteError(res, err);
      }
    }
  );

  // Atomically rotate active session token (invalidates prior token, preserves session & history)
  router.post(
    '/rotate',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    requireCsrfProtection,
    async (req, res) => {
      try {
        const result = await lifecycle.rotateCurrentSession(req, res);
        if (!result.ok) {
          res.status(result.status).json({
            code: result.code,
            message: result.message,
            reason: result.reason,
            backend: lifecycle.backend,
          });
          return;
        }
        res.json({
          rotated: true,
          rotatedAt: result.rotatedAt,
          session: result.summary,
          identity: {
            identityId: result.identity.identityId,
            kind: result.identity.kind,
            verified: result.identity.verified,
            multiDeviceAccountBacked: result.identity.capabilities.multiDeviceAccountBacked,
          },
          backend: lifecycle.backend,
        });
      } catch (err) {
        handleSessionRouteError(res, err);
      }
    }
  );

  // Revoke the current session & clear its cookies
  router.delete(
    '/current',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    requireCsrfProtection,
    async (req, res) => {
      try {
        const result = await lifecycle.revokeCurrentSession(req, res);
        res.json(result);
      } catch (err) {
        handleSessionRouteError(res, err);
      }
    }
  );

  // Revoke an identity-owned session by ID (strict ownership enforcement)
  router.delete(
    '/:sessionId',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    requireCsrfProtection,
    async (req, res) => {
      try {
        const result = await lifecycle.revokeSessionById(
          req,
          res,
          String(req.params.sessionId ?? '')
        );
        res.json(result);
      } catch (err) {
        handleSessionRouteError(res, err);
      }
    }
  );

  router.use((_req, res) => {
    res.status(404).json({
      code: 'SESSION_ENDPOINT_NOT_FOUND',
      message: 'This session API endpoint does not exist.',
    });
  });

  return router;
}
