import express, { type NextFunction, type Request, type Response } from 'express';
import {
  HISTORY_MAX_IMPORT_BATCH,
  HistoryValidationError,
  isValidSessionTokenFormat,
  resolveHistoryMaxEntries,
  resolveHistorySessionTtlMs,
  validateAndNormalizeHistoryEntry,
  type ClientSessionRecord,
  type HistoryStore,
} from './historyStore.js';
import { DatabaseNotConfiguredError } from './phase2Db.js';
import {
  createRateLimiter,
  isAiStudioPreviewRequest,
  isOriginAllowed,
  resolveAllowedOrigins,
  validateHostHeaderValue,
} from './security.js';

export const HISTORY_SESSION_COOKIE_NAME = 'veriq_history_sid';
const HISTORY_COOKIE_PATH = '/api/history';
const EXPECTED_CSRF_HEADER = 'veriq-client';

interface ParsedHistoryCookie {
  token: string | null;
  present: boolean;
  ambiguous: boolean;
}

function extractHistorySessionCookie(cookieHeader: string | undefined): ParsedHistoryCookie {
  if (!cookieHeader || typeof cookieHeader !== 'string') {
    return { token: null, present: false, ambiguous: false };
  }
  const matches: string[] = [];
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    if (key !== HISTORY_SESSION_COOKIE_NAME) continue;
    const rawVal = part.slice(eqIdx + 1).trim();
    try {
      matches.push(decodeURIComponent(rawVal));
    } catch {
      matches.push(rawVal);
    }
  }
  if (matches.length === 0) {
    return { token: null, present: false, ambiguous: false };
  }
  if (matches.length > 1) {
    return { token: null, present: true, ambiguous: true };
  }
  return { token: matches[0], present: true, ambiguous: false };
}

function isRequestProxyTrusted(req: Request): boolean {
  const app = (req as { app?: { get?: (key: string) => unknown } }).app;
  if (!app || typeof app.get !== 'function') return false;
  if (!app.get('trust proxy')) return false;
  const trustProxyFn = app.get('trust proxy fn');
  if (typeof trustProxyFn === 'function') {
    const remoteAddr = req.socket?.remoteAddress || '';
    if (!remoteAddr) return false;
    return Boolean((trustProxyFn as (addr: string, i: number) => boolean)(remoteAddr, 0));
  }
  return false;
}

function getTrustedHostHeader(req: Request): string {
  const validForwardedHost = isRequestProxyTrusted(req)
    ? validateHostHeaderValue(
        typeof req.headers['x-forwarded-host'] === 'string'
          ? req.headers['x-forwarded-host']
          : undefined
      )
    : null;
  const validRawHost = validateHostHeaderValue(
    typeof req.headers.host === 'string' ? req.headers.host : undefined
  );
  return [validForwardedHost, validRawHost].filter(Boolean).join(',');
}

function isSecureTransport(req: Request, env: NodeJS.ProcessEnv): boolean {
  if (env.NODE_ENV === 'production') return true;
  if (req.secure) return true;
  if (isRequestProxyTrusted(req)) {
    const proto = typeof req.headers['x-forwarded-proto'] === 'string'
      ? req.headers['x-forwarded-proto'].split(',')[0].trim().toLowerCase()
      : '';
    if (proto === 'https') return true;
  }
  return isAiStudioPreviewRequest(env, req);
}

function isCrossSiteCookieRequired(req: Request, env: NodeJS.ProcessEnv): boolean {
  if (env.ALLOW_CROSS_SITE_HISTORY_COOKIE === 'true') return true;
  if (isAiStudioPreviewRequest(env, req)) return true;
  const origin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  if (origin && origin.toLowerCase() !== 'null') {
    const trustedHostHeader = getTrustedHostHeader(req);
    const allowedOrigins = resolveAllowedOrigins(env);
    if (
      isOriginAllowed(origin, trustedHostHeader || undefined, allowedOrigins, {
        allowLoopback: env.NODE_ENV !== 'production',
        allowAnyOrigin: false,
      })
    ) {
      try {
        const originHost = new URL(origin).host.toLowerCase();
        const hosts = trustedHostHeader
          .split(',')
          .map((h) => h.trim().toLowerCase())
          .filter(Boolean);
        if (hosts.length > 0 && !hosts.includes(originHost)) {
          return true;
        }
      } catch {
        return false;
      }
    }
  }
  return false;
}

function buildSessionCookieHeader(
  token: string,
  maxAgeSec: number,
  secure: boolean,
  crossSite: boolean
): string {
  const safeMaxAge = Math.max(0, Math.floor(maxAgeSec));
  const attrs = [
    `${HISTORY_SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    `Path=${HISTORY_COOKIE_PATH}`,
    `Max-Age=${safeMaxAge}`,
    'HttpOnly',
  ];
  if (secure && crossSite) {
    attrs.push('Secure', 'SameSite=None', 'Partitioned');
  } else if (secure) {
    attrs.push('Secure', 'SameSite=Lax');
  } else {
    attrs.push('SameSite=Lax');
  }
  return attrs.join('; ');
}

function buildClearSessionCookieHeader(req: Request, env: NodeJS.ProcessEnv): string {
  return buildSessionCookieHeader(
    '',
    0,
    isSecureTransport(req, env),
    isCrossSiteCookieRequired(req, env)
  );
}

function verifyStateChangingRequest(req: Request, env: NodeJS.ProcessEnv): boolean {
  const isProd = env.NODE_ENV === 'production';
  const rawOrigin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : undefined;
  const secFetchSite =
    typeof req.headers['sec-fetch-site'] === 'string'
      ? req.headers['sec-fetch-site'].trim().toLowerCase()
      : '';
  const hasFetchMetadata =
    Boolean(secFetchSite) || typeof req.headers['sec-fetch-mode'] === 'string';

  if (rawOrigin !== undefined && rawOrigin.toLowerCase() === 'null') {
    return false;
  }

  // Browser requests in production must supply a verifiable Origin header
  if (!rawOrigin && hasFetchMetadata && isProd) {
    return false;
  }

  const trustedHostHeader = getTrustedHostHeader(req);
  const allowedOrigins = resolveAllowedOrigins(env);

  if (rawOrigin) {
    const originOk = isOriginAllowed(rawOrigin, trustedHostHeader || undefined, allowedOrigins, {
      allowLoopback: !isProd,
      allowAnyOrigin: false,
    });
    if (!originOk) {
      return false;
    }
  } else if (secFetchSite === 'cross-site') {
    return false;
  }

  const requestedWith =
    typeof req.headers['x-requested-with'] === 'string'
      ? req.headers['x-requested-with'].trim().toLowerCase()
      : '';

  return requestedWith === EXPECTED_CSRF_HEADER;
}

function handleHistoryRouteError(res: Response, err: unknown): void {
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
}

export function createHistoryRouter(
  store: HistoryStore,
  options?: HistoryRouterOptions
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
  const sessionCreateLimiter = createRateLimiter({
    windowMs: 15 * 60_000,
    maxRequests: options?.sessionCreateRateLimitMax ?? 10,
  });

  // Never allow shared caches/CDNs to cache per-session history responses
  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, private');
    res.setHeader('Vary', 'Cookie, Origin');
    next();
  });

  const requireCsrfProtection = (req: Request, res: Response, next: NextFunction): void => {
    if (!verifyStateChangingRequest(req, getEnv())) {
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

  async function resolveExistingSession(
    req: Request
  ): Promise<{ session: ClientSessionRecord | null; shouldClearCookie: boolean }> {
    const cookie = extractHistorySessionCookie(req.headers.cookie);
    if (!cookie.present) {
      return { session: null, shouldClearCookie: false };
    }
    if (cookie.ambiguous || !isValidSessionTokenFormat(cookie.token)) {
      return { session: null, shouldClearCookie: true };
    }
    const session = await store.findActiveSessionByToken(cookie.token);
    return { session, shouldClearCookie: !session };
  }

  async function ensureSession(
    req: Request,
    res: Response,
    env: NodeJS.ProcessEnv
  ): Promise<ClientSessionRecord | null> {
    const ttlMs = resolveHistorySessionTtlMs(env);
    const { session: existing } = await resolveExistingSession(req);
    if (existing) {
      await store.touchSession(existing.id, ttlMs);
      return existing;
    }
    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    const limitCheck = sessionCreateLimiter.check(clientIp);
    if (!limitCheck.allowed) {
      res.setHeader('Retry-After', String(limitCheck.retryAfterSec));
      res.status(429).json({
        code: 'SESSION_CREATE_RATE_LIMIT',
        message: 'Too many new history sessions created. Please wait and try again.',
      });
      return null;
    }
    const { session, token } = await store.createSession(ttlMs);
    res.append(
      'Set-Cookie',
      buildSessionCookieHeader(
        token,
        Math.floor(ttlMs / 1000),
        isSecureTransport(req, env),
        isCrossSiteCookieRequired(req, env)
      )
    );
    return session;
  }

  // Read current session's persisted history (never creates empty sessions on GET)
  router.get(
    '/',
    (req, res, next) => readLimiter.middleware(req, res, next),
    async (req, res) => {
      try {
        const env = getEnv();
        const maxEntries = resolveHistoryMaxEntries(env);
        if (!store.isConfigured()) {
          res.status(503).json({
            code: 'DATABASE_NOT_CONFIGURED',
            message: 'Persistent history storage is not configured.',
          });
          return;
        }
        const { session, shouldClearCookie } = await resolveExistingSession(req);
        if (shouldClearCookie) {
          res.append('Set-Cookie', buildClearSessionCookieHeader(req, env));
        }
        if (!session) {
          res.json({
            entries: [],
            hasSession: false,
            persisted: true,
            backend: store.backend,
            maxEntries,
          });
          return;
        }
        const entries = await store.listEntries(session.id, maxEntries);
        res.json({
          entries,
          hasSession: true,
          persisted: true,
          backend: store.backend,
          maxEntries,
        });
      } catch (err) {
        handleHistoryRouteError(res, err);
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
        const env = getEnv();
        const maxEntries = resolveHistoryMaxEntries(env);
        const normalized = validateAndNormalizeHistoryEntry(req.body?.entry ?? req.body);
        const session = await ensureSession(req, res, env);
        if (!session) return;
        const entries = await store.upsertEntry(session.id, normalized, maxEntries);
        res.status(201).json({
          entry: normalized.entry,
          entries,
          hasSession: true,
          persisted: true,
          backend: store.backend,
          maxEntries,
        });
      } catch (err) {
        handleHistoryRouteError(res, err);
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
        const env = getEnv();
        const maxEntries = resolveHistoryMaxEntries(env);
        const rawEntries = req.body?.entries;
        if (!Array.isArray(rawEntries)) {
          throw new HistoryValidationError(
            'INVALID_IMPORT_PAYLOAD',
            'Request body must contain an entries array.',
            400
          );
        }
        if (rawEntries.length > HISTORY_MAX_IMPORT_BATCH) {
          throw new HistoryValidationError(
            'IMPORT_BATCH_TOO_LARGE',
            `Import batch exceeds maximum of ${HISTORY_MAX_IMPORT_BATCH} entries.`,
            400
          );
        }

        const normalizedItems = [];
        let skippedCount = 0;
        for (const candidate of rawEntries) {
          try {
            normalizedItems.push(validateAndNormalizeHistoryEntry(candidate));
          } catch {
            skippedCount += 1;
          }
        }

        if (normalizedItems.length === 0) {
          const { session: existing, shouldClearCookie } = await resolveExistingSession(req);
          if (shouldClearCookie) {
            res.append('Set-Cookie', buildClearSessionCookieHeader(req, env));
          }
          const entries = existing ? await store.listEntries(existing.id, maxEntries) : [];
          res.json({
            importedCount: 0,
            skippedCount,
            entries,
            hasSession: Boolean(existing),
            persisted: true,
            backend: store.backend,
            maxEntries,
          });
          return;
        }

        const session = await ensureSession(req, res, env);
        if (!session) return;
        const result = await store.importEntries(session.id, normalizedItems, maxEntries);
        res.json({
          importedCount: result.importedCount,
          skippedCount,
          entries: result.entries,
          hasSession: true,
          persisted: true,
          backend: store.backend,
          maxEntries,
        });
      } catch (err) {
        handleHistoryRouteError(res, err);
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
        const env = getEnv();
        const entryId = String(req.params.entryId ?? '').trim();
        if (!entryId || entryId.length > 128 || !/^[A-Za-z0-9._:-]+$/.test(entryId)) {
          throw new HistoryValidationError('INVALID_ENTRY_ID', 'Invalid history entry ID.', 400);
        }
        const { session, shouldClearCookie } = await resolveExistingSession(req);
        if (shouldClearCookie) {
          res.append('Set-Cookie', buildClearSessionCookieHeader(req, env));
        }
        if (!session) {
          res.json({
            deleted: false,
            entries: [],
            hasSession: false,
            backend: store.backend,
          });
          return;
        }
        const result = await store.deleteEntry(session.id, entryId);
        res.json({
          deleted: result.deleted,
          entries: result.entries,
          hasSession: true,
          backend: store.backend,
        });
      } catch (err) {
        handleHistoryRouteError(res, err);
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
        const env = getEnv();
        const { session } = await resolveExistingSession(req);
        if (session) {
          await store.clearSessionAndEntries(session.id);
        }
        res.append('Set-Cookie', buildClearSessionCookieHeader(req, env));
        res.json({
          cleared: true,
          entries: [],
          hasSession: false,
          backend: store.backend,
        });
      } catch (err) {
        handleHistoryRouteError(res, err);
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
