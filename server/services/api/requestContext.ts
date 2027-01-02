import type { NextFunction, Request, Response } from 'express';
import type { ClientSessionRecord } from '../../historyStore.js';
import { sanitizeAuditIpAddress } from '../../phase2Db.js';
import { redactSensitiveText } from '../../redaction.js';
import {
  CORRELATION_HEADER,
  generateCorrelationId,
  sanitizeCorrelationId,
} from '../eventRegistry.js';
import type { ResolvedIdentity } from '../identityService.js';
import type { ApiCredentialPrincipal } from './apiAuth.js';
import {
  verifyHistoryMutationRequest,
  type SessionLifecycleService,
} from '../sessionLifecycle.js';

export const API_VERSION_HEADER = 'x-veriq-api-version';
export const API_DURATION_HEADER = 'x-veriq-duration-ms';
export const API_ENVELOPE_HEADER = 'x-veriq-envelope';

export type ApiVersion = 'v1' | 'legacy';

export interface RequestOperationMeta {
  method: string;
  path: string;
  originalUrl: string;
}

export interface RequestContext {
  correlationId: string;
  timestamp: string;
  startTimeMs: number;
  apiVersion: ApiVersion;
  identity: ResolvedIdentity | null;
  session: ClientSessionRecord | null;
  sessionStatus: 'active' | 'expired' | 'invalid' | 'none';
  actorKind: 'anonymous_session' | 'registered_user' | 'api_consumer' | 'admin' | 'system' | 'worker';
  apiPrincipal: ApiCredentialPrincipal | null;
  clientIp: string | null;
  origin: string | null;
  isCsrfTrusted: boolean;
  operation: RequestOperationMeta;
  metadata: Record<string, unknown>;
  getDurationMs(): number;
}

export interface CreateRequestContextOptions {
  getEnv?: () => NodeJS.ProcessEnv;
  sessionLifecycle?: SessionLifecycleService | null;
  resolveSession?: boolean;
}

export function resolveApiVersion(req: Request): ApiVersion {
  const fullUrl = req.originalUrl || req.baseUrl || req.path || '';
  if (
    fullUrl.includes('/api/v1/') ||
    fullUrl.endsWith('/api/v1') ||
    fullUrl.startsWith('/v1/') ||
    fullUrl === '/v1'
  ) {
    return 'v1';
  }
  const rawHeader = req.headers?.[API_VERSION_HEADER];
  const headerVal = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
  if (typeof headerVal === 'string') {
    const trimmed = headerVal.trim().toLowerCase();
    if (trimmed === 'v1' || trimmed === '1' || trimmed === '1.0') {
      return 'v1';
    }
  }
  return 'legacy';
}

/**
 * Extracts, sanitizes, and binds a safe correlation identifier for the request.
 * Strictly rejects opaque session tokens, 64-hex token digests, and control characters.
 * Generates a fresh UUIDv7 correlation ID when absent or invalid.
 */
export function buildSafeCorrelationId(req: Request, res?: Response): string {
  const existingOnLocals =
    (typeof res?.locals?.veriqRequestId === 'string'
      ? sanitizeCorrelationId(res.locals.veriqRequestId)
      : null) ??
    (typeof res?.locals?.veriqCorrelationId === 'string'
      ? sanitizeCorrelationId(res.locals.veriqCorrelationId)
      : null);
  if (existingOnLocals) {
    if (res && !res.headersSent) {
      res.setHeader('X-VERIQ-Correlation-Id', existingOnLocals);
      res.setHeader('X-Request-Id', existingOnLocals);
    }
    return existingOnLocals;
  }

  const rawHeader =
    req.headers?.['x-request-id'] ??
    req.headers?.['x-correlation-id'] ??
    req.headers?.[CORRELATION_HEADER];
  const headerVal = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
  const correlationId = sanitizeCorrelationId(headerVal) ?? generateCorrelationId();

  if (res) {
    res.locals = res.locals || {};
    res.locals.veriqCorrelationId = correlationId;
    res.locals.veriqRequestId = correlationId;
    if (!res.headersSent) {
      res.setHeader('X-VERIQ-Correlation-Id', correlationId);
      res.setHeader('X-Request-Id', correlationId);
    }
  }
  return correlationId;
}

/**
 * Builds a unified, tamper-proof RequestContext for an incoming HTTP request.
 * Identity claims from client headers or parameters are NEVER trusted;
 * identity is resolved authoritatively from verified sessions.
 */
export async function createRequestContext(
  req: Request,
  res: Response,
  options?: CreateRequestContextOptions
): Promise<RequestContext> {
  const startTimeMs = Date.now();
  const timestamp = new Date(startTimeMs).toISOString();
  const correlationId = buildSafeCorrelationId(req, res);
  const apiVersion = resolveApiVersion(req);
  const getEnv = options?.getEnv ?? (() => process.env);
  const env = getEnv();

  const rawIp = req.ip || req.socket?.remoteAddress || null;
  const clientIp = sanitizeAuditIpAddress(rawIp);
  const rawOrigin = typeof req.headers?.origin === 'string' ? req.headers.origin.trim() : null;
  const origin = rawOrigin ? redactSensitiveText(rawOrigin, { maxLength: 256 }) : null;
  const isCsrfTrusted = verifyHistoryMutationRequest(req, env);

  const operation: RequestOperationMeta = {
    method: String(req.method || 'GET').toUpperCase(),
    path: req.path || '/',
    originalUrl: req.originalUrl || req.url || '/',
  };

  let session: ClientSessionRecord | null = null;
  let identity: ResolvedIdentity | null = null;
  let sessionStatus: RequestContext['sessionStatus'] = 'none';

  if (options?.resolveSession && options.sessionLifecycle) {
    try {
      const validation = await options.sessionLifecycle.validateRequestSession(req, res, {
        touch: false,
        clearInvalidCookie: false,
      });
      if (validation.valid && validation.session && validation.identity) {
        session = validation.session;
        identity = validation.identity;
        sessionStatus = 'active';
      } else if (validation.status === 'expired') {
        sessionStatus = 'expired';
      } else if (validation.status === 'invalid') {
        sessionStatus = 'invalid';
      }
    } catch {
      sessionStatus = 'none';
    }
  }

  const actorKind: RequestContext['actorKind'] = identity
    ? identity.kind
    : operation.path.startsWith('/api/admin')
      ? 'admin'
      : 'anonymous_session';

  const context: RequestContext = {
    correlationId,
    timestamp,
    startTimeMs,
    apiVersion,
    identity,
    session,
    sessionStatus,
    actorKind,
    apiPrincipal: null,
    clientIp,
    origin,
    isCsrfTrusted,
    operation,
    metadata: {},
    getDurationMs(): number {
      return Math.max(0, Date.now() - startTimeMs);
    },
  };

  res.locals = res.locals || {};
  res.locals.veriqRequestContext = context;
  res.locals.veriqApiVersion = apiVersion;
  res.setHeader(API_VERSION_HEADER, apiVersion === 'v1' ? '1.0' : 'legacy');

  return context;
}

export function getRequestContext(req: Request): RequestContext | null {
  const res = (req as unknown as { res?: Response }).res;
  if (res?.locals?.veriqRequestContext) {
    return res.locals.veriqRequestContext as RequestContext;
  }
  const fromReq = (req as unknown as { requestContext?: RequestContext }).requestContext;
  return fromReq ?? null;
}

export function requestContextMiddleware(options?: CreateRequestContextOptions) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const ctx = await createRequestContext(req, res, options);
      (req as unknown as { requestContext: RequestContext }).requestContext = ctx;
      next();
    } catch (err) {
      next(err);
    }
  };
}
