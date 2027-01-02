import type { NextFunction, Request, Response } from 'express';
import { redactSensitiveText } from '../../redaction.js';
import {
  generateCorrelationId,
  sanitizeCorrelationId,
} from '../eventRegistry.js';

export type ApiTrafficEventType =
  | 'api.request.received'
  | 'api.response.sent'
  | 'api.auth.success'
  | 'api.auth.failed'
  | 'api.request.error';

export type ApiTrafficLogLevel = 'info' | 'warn' | 'error';

export type RequestAuthState = 'api_key' | 'bearer' | 'session' | 'none' | 'invalid';
export type ApiLogEnvironment = 'test' | 'live' | 'none';
export type ApiErrorStage = 'auth' | 'rate_limit' | 'validation' | 'handler' | 'unhandled';

export interface ApiRequestReceivedLog {
  timestamp: string;
  event: 'api.request.received';
  level: 'info';
  requestId: string;
  method: string;
  httpMethod: string;
  route: string;
  path: string;
  contentLength: number | null;
  userAgent: string | null;
  authState: RequestAuthState;
  environment: ApiLogEnvironment;
}

export interface ApiResponseSentLog {
  timestamp: string;
  event: 'api.response.sent';
  level: 'info' | 'warn' | 'error';
  requestId: string;
  method: string;
  route: string;
  statusCode: number;
  durationMs: number;
  status: 'success' | 'failure';
  contentLength: number | null;
}

export interface ApiAuthSuccessLog {
  timestamp: string;
  event: 'api.auth.success';
  level: 'info';
  requestId: string;
  result: 'success';
  organizationId: string;
  environment: 'test' | 'live';
  consumerId: string;
  scopes: readonly string[];
}

export interface ApiAuthFailedLog {
  timestamp: string;
  event: 'api.auth.failed';
  level: 'warn';
  requestId: string;
  result: 'failed' | 'blocked';
  reason: string;
  organizationId: string | null;
}

export interface ApiRequestErrorLog {
  timestamp: string;
  event: 'api.request.error';
  level: 'warn' | 'error';
  requestId: string;
  route: string;
  errorCode: string;
  statusCode: number;
  message: string;
  stage: ApiErrorStage;
}

export type ApiTrafficLogEntry =
  | ApiRequestReceivedLog
  | ApiResponseSentLog
  | ApiAuthSuccessLog
  | ApiAuthFailedLog
  | ApiRequestErrorLog;

export type TrafficLogSink = (entry: ApiTrafficLogEntry) => void;

let activeTrafficLogSink: TrafficLogSink | null = null;

export function setTrafficLogSink(sink: TrafficLogSink | null): void {
  activeTrafficLogSink = sink;
}

export function resetTrafficLogSink(): void {
  activeTrafficLogSink = null;
}

export function getTrafficLogSink(): TrafficLogSink | null {
  return activeTrafficLogSink;
}

const ANSI_ESCAPE_RE = /\x1b\[[0-?]*[ -/]*[@-~]/g;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/g;
const VERIQ_API_KEY_ANY_RE = /veriq_(?:live|test)_[A-Za-z0-9._-]+/gi;
const HEX_64_GLOBAL_RE = /\b[0-9a-f]{64}\b/gi;
const SESSION_TOKEN_EMBEDDED_RE =
  /\b(?=[A-Za-z0-9_-]{43,64}\b)(?=.*[A-Z])(?=.*[a-z])(?=.*\d)[A-Za-z0-9_-]{43,64}\b/g;

function stripControlAndAnsi(value: string): string {
  return value.replace(ANSI_ESCAPE_RE, '').replace(CONTROL_CHARS_RE, ' ');
}

function sanitizeLogText(value: string, maxLength: number): string {
  let out = stripControlAndAnsi(value).trim();
  out = redactSensitiveText(out, { stripStacks: true });
  out = out
    .replace(VERIQ_API_KEY_ANY_RE, '[REDACTED_KEY]')
    .replace(HEX_64_GLOBAL_RE, '[REDACTED_DIGEST]')
    .replace(SESSION_TOKEN_EMBEDDED_RE, '[REDACTED_TOKEN]');
  out = stripControlAndAnsi(out).replace(/\s+/g, ' ').trim();
  return out.length > maxLength ? out.slice(0, maxLength) : out;
}

function sanitizeHttpMethod(rawMethod: unknown): string {
  const cleaned = String(rawMethod || 'GET')
    .toUpperCase()
    .replace(/[^A-Z0-9-]/g, '')
    .slice(0, 16);
  return cleaned || 'GET';
}

function sanitizeSafeIdentifier(raw: unknown, maxLength = 80): string {
  if (typeof raw !== 'string') return 'unknown';
  const stripped = stripControlAndAnsi(raw).trim();
  if (
    !stripped ||
    /^veriq_(?:live|test)_/i.test(stripped) ||
    /^[0-9a-f]{64}$/i.test(stripped)
  ) {
    return '[REDACTED]';
  }
  const safe = stripped.replace(/[^A-Za-z0-9._:-]/g, '_').slice(0, maxLength);
  return safe || 'unknown';
}

function sanitizeScopes(rawScopes: readonly string[]): readonly string[] {
  const safe: string[] = [];
  for (const scope of rawScopes.slice(0, 32)) {
    if (typeof scope !== 'string') continue;
    const cleaned = stripControlAndAnsi(scope)
      .trim()
      .replace(/[^A-Za-z0-9:_-]/g, '')
      .slice(0, 48);
    if (cleaned) {
      safe.push(cleaned);
    }
  }
  return Object.freeze(safe);
}

/**
 * Normalizes an API route for structured monitoring:
 * - Strips query parameters, fragments, and control/ANSI characters
 * - Masks VERIQ API keys/prefixes with ':key'
 * - Masks UUID path parameters with ':id'
 * - Masks 64-char hex digests with ':digest'
 * - Masks long opaque tokens with ':token'
 * - Collapses consecutive slashes, strips trailing slashes, and caps length
 */
export function normalizeApiRoute(rawUrlOrPath: string | null | undefined): string {
  if (typeof rawUrlOrPath !== 'string' || !rawUrlOrPath.trim()) {
    return '/';
  }

  try {
    const cleanedInput = stripControlAndAnsi(rawUrlOrPath)
      .replace(/%0[ad]/gi, '')
      .replace(/%1b/gi, '');
    const withoutQuery = cleanedInput.split(/[?#]/)[0] ?? '/';
    let normalized = withoutQuery.trim();

    if (!normalized.startsWith('/')) {
      const slashIdx = normalized.indexOf('/');
      normalized = slashIdx >= 0 ? normalized.slice(slashIdx) : `/${normalized}`;
    }

    normalized = normalized.replace(/\/{2,}/g, '/');

    // Replace full or partial VERIQ API keys (including dotted key.secret forms)
    normalized = normalized.replace(VERIQ_API_KEY_ANY_RE, ':key');

    // Replace UUIDs (v4/v7/generic 8-4-4-4-12)
    normalized = normalized.replace(
      /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
      ':id'
    );

    // Replace 64-character SHA-256 hex digests
    normalized = normalized.replace(HEX_64_GLOBAL_RE, ':digest');

    // Replace base64url or hex tokens longer than 24 chars in path segments
    normalized = normalized.replace(/\b(?=[A-Za-z0-9_-]{24,}\b)[A-Za-z0-9_-]+\b/g, ':token');

    if (normalized.length > 1 && normalized.endsWith('/')) {
      normalized = normalized.slice(0, -1);
    }

    return (normalized || '/').slice(0, 256);
  } catch {
    return '/';
  }
}

/**
 * Resolves request authentication state and target environment without exposing keys.
 * Accurately detects presented API keys, Bearer tokens, browser sessions, or invalid formats.
 */
export function resolveRequestAuthState(req: Request): {
  authState: RequestAuthState;
  environment: ApiLogEnvironment;
} {
  try {
    const rawXApiKey = req.headers['x-api-key'];
    const rawAuth = req.headers.authorization;

    let hasXApiKey = false;
    let xApiKeyEnv: ApiLogEnvironment = 'none';
    let xApiKeyInvalid = false;

    if (rawXApiKey !== undefined) {
      if (Array.isArray(rawXApiKey) || typeof rawXApiKey !== 'string' || !rawXApiKey.trim()) {
        xApiKeyInvalid = true;
      } else {
        hasXApiKey = true;
        const val = rawXApiKey.trim();
        if (/^veriq_test_/i.test(val)) {
          xApiKeyEnv = 'test';
        } else if (/^veriq_live_/i.test(val)) {
          xApiKeyEnv = 'live';
        } else {
          xApiKeyInvalid = true;
        }
      }
    }

    let hasBearerApiKey = false;
    let bearerApiKeyEnv: ApiLogEnvironment = 'none';
    let isOtherBearer = false;
    let authHeaderInvalid = false;

    if (rawAuth !== undefined) {
      if (Array.isArray(rawAuth) || typeof rawAuth !== 'string' || !rawAuth.trim()) {
        authHeaderInvalid = true;
      } else {
        const trimmedAuth = rawAuth.trim();
        const bearerMatch = /^Bearer\s+(.+)$/i.exec(trimmedAuth);
        const apiKeySchemeMatch = /^ApiKey\s+(.+)$/i.exec(trimmedAuth);

        if (apiKeySchemeMatch) {
          const val = apiKeySchemeMatch[1].trim();
          hasBearerApiKey = true;
          if (/^veriq_test_/i.test(val)) {
            bearerApiKeyEnv = 'test';
          } else if (/^veriq_live_/i.test(val)) {
            bearerApiKeyEnv = 'live';
          } else {
            authHeaderInvalid = true;
          }
        } else if (bearerMatch) {
          const candidate = bearerMatch[1].trim();
          if (/^veriq_/i.test(candidate)) {
            hasBearerApiKey = true;
            if (/^veriq_test_/i.test(candidate)) {
              bearerApiKeyEnv = 'test';
            } else if (/^veriq_live_/i.test(candidate)) {
              bearerApiKeyEnv = 'live';
            } else {
              authHeaderInvalid = true;
            }
          } else {
            isOtherBearer = true;
          }
        }
      }
    }

    if (xApiKeyInvalid || authHeaderInvalid || (hasXApiKey && hasBearerApiKey)) {
      return { authState: 'invalid', environment: 'none' };
    }

    if (hasXApiKey) {
      return { authState: 'api_key', environment: xApiKeyEnv };
    }

    if (hasBearerApiKey) {
      return { authState: 'api_key', environment: bearerApiKeyEnv };
    }

    if (isOtherBearer) {
      return { authState: 'bearer', environment: 'none' };
    }

    const cookieHeader = req.headers.cookie;
    if (typeof cookieHeader === 'string' && /(?:veriq_session|veriq_auth_token)=/i.test(cookieHeader)) {
      return { authState: 'session', environment: 'none' };
    }

    return { authState: 'none', environment: 'none' };
  } catch {
    return { authState: 'none', environment: 'none' };
  }
}

/**
 * Extracts and sanitizes request correlation ID with fallback generation.
 */
export function resolveRequestId(req: Request, res?: Response): string {
  if (res?.locals?.veriqRequestId && typeof res.locals.veriqRequestId === 'string') {
    return res.locals.veriqRequestId;
  }
  if (res?.locals?.veriqCorrelationId && typeof res.locals.veriqCorrelationId === 'string') {
    return res.locals.veriqCorrelationId;
  }

  const rawReqId =
    req.headers['x-request-id'] ??
    req.headers['x-correlation-id'] ??
    req.headers['x-veriq-correlation-id'];
  const headerVal = Array.isArray(rawReqId) ? rawReqId[0] : rawReqId;
  const sanitized = sanitizeCorrelationId(headerVal);
  const id = sanitized ?? generateCorrelationId();

  if (res) {
    res.locals = res.locals || {};
    res.locals.veriqRequestId = id;
    res.locals.veriqCorrelationId = id;
    if (!res.headersSent) {
      res.setHeader('X-Request-Id', id);
      res.setHeader('X-VERIQ-Correlation-Id', id);
    }
  }

  return id;
}

/**
 * Emits a structured log entry to the active sink and stdout/stderr as a single JSON line.
 * Guaranteed never to throw or interrupt request processing.
 */
export function emitTrafficLog(entry: ApiTrafficLogEntry, localSink?: TrafficLogSink): void {
  try {
    if (localSink) {
      try {
        localSink(entry);
      } catch {
        // Sink failure must never propagate
      }
    }

    if (activeTrafficLogSink) {
      try {
        activeTrafficLogSink(entry);
      } catch {
        // Sink failure must never propagate
      }
    }

    const line = JSON.stringify(entry);
    const isServerError =
      ('statusCode' in entry && typeof entry.statusCode === 'number' && entry.statusCode >= 500) ||
      entry.level === 'error';

    if (isServerError) {
      console.error(line);
    } else {
      console.log(line);
    }
  } catch {
    // Complete failure isolation
  }
}

/**
 * Emits the `api.request.received` structured log event.
 */
export function logApiRequestReceived(req: Request, res?: Response, localSink?: TrafficLogSink): void {
  try {
    const requestId = resolveRequestId(req, res);
    const method = sanitizeHttpMethod(req.method);
    const rawPath = req.originalUrl || req.path || req.url || '/';
    const route = normalizeApiRoute(rawPath);

    const rawCl = req.headers['content-length'];
    const parsedCl = typeof rawCl === 'string' ? parseInt(rawCl, 10) : null;
    const contentLength = Number.isFinite(parsedCl) && parsedCl !== null && parsedCl >= 0 ? parsedCl : null;

    const rawUa = req.headers['user-agent'];
    const userAgent = typeof rawUa === 'string'
      ? sanitizeLogText(rawUa, 200) || null
      : null;

    const { authState, environment } = resolveRequestAuthState(req);

    const entry: ApiRequestReceivedLog = {
      timestamp: new Date().toISOString(),
      event: 'api.request.received',
      level: 'info',
      requestId,
      method,
      httpMethod: method,
      route,
      path: route,
      contentLength,
      userAgent,
      authState,
      environment,
    };

    emitTrafficLog(entry, localSink);
  } catch {
    // Failure isolation
  }
}

/**
 * Emits the `api.response.sent` structured log event.
 */
export function logApiResponseSent(
  req: Request,
  res: Response,
  durationMs: number,
  localSink?: TrafficLogSink
): void {
  try {
    const requestId = resolveRequestId(req, res);
    const method = sanitizeHttpMethod(req.method);
    const rawPath = req.originalUrl || req.path || req.url || '/';
    const route = normalizeApiRoute(rawPath);
    const statusCode = res.statusCode || 200;
    const status: 'success' | 'failure' = statusCode < 400 ? 'success' : 'failure';

    let contentLength: number | null = null;
    const headerCl = res.getHeader('content-length');
    if (headerCl !== undefined && headerCl !== null) {
      const parsed = typeof headerCl === 'number' ? headerCl : parseInt(String(headerCl), 10);
      if (Number.isFinite(parsed) && parsed >= 0) {
        contentLength = parsed;
      }
    }

    const level: 'info' | 'warn' | 'error' =
      statusCode >= 500 ? 'error' : statusCode >= 400 ? 'warn' : 'info';

    const entry: ApiResponseSentLog = {
      timestamp: new Date().toISOString(),
      event: 'api.response.sent',
      level,
      requestId,
      method,
      route,
      statusCode,
      durationMs: Math.max(0, Math.round(durationMs * 100) / 100),
      status,
      contentLength,
    };

    emitTrafficLog(entry, localSink);
  } catch {
    // Failure isolation
  }
}

/**
 * Emits the `api.auth.success` structured log event.
 * Never logs API keys, keyPrefix, raw secrets, or HMAC/hashes.
 */
export function logApiAuthSuccess(params: {
  requestId: string;
  organizationId: string;
  environment: 'test' | 'live';
  consumerId: string;
  scopes: readonly string[];
}): void {
  try {
    const safeRequestId = sanitizeCorrelationId(params.requestId) ?? generateCorrelationId();
    const entry: ApiAuthSuccessLog = {
      timestamp: new Date().toISOString(),
      event: 'api.auth.success',
      level: 'info',
      requestId: safeRequestId,
      result: 'success',
      organizationId: sanitizeSafeIdentifier(params.organizationId),
      environment: params.environment === 'live' ? 'live' : 'test',
      consumerId: sanitizeSafeIdentifier(params.consumerId),
      scopes: sanitizeScopes(params.scopes),
    };

    emitTrafficLog(entry);
  } catch {
    // Failure isolation
  }
}

/**
 * Emits the `api.auth.failed` structured log event.
 * Never logs raw secrets, plaintext keys, keyPrefix, or unnecessary tenant identifiers.
 */
export function logApiAuthFailed(params: {
  requestId: string;
  reason: string;
  organizationId?: string | null;
}): void {
  try {
    const safeRequestId = sanitizeCorrelationId(params.requestId) ?? generateCorrelationId();
    const safeReason = sanitizeLogText(params.reason, 80).replace(
      /[^a-zA-Z0-9._:-]/g,
      '_'
    );
    const entry: ApiAuthFailedLog = {
      timestamp: new Date().toISOString(),
      event: 'api.auth.failed',
      level: 'warn',
      requestId: safeRequestId,
      result: 'failed',
      reason: safeReason || 'auth_failed',
      organizationId: null,
    };

    emitTrafficLog(entry);
  } catch {
    // Failure isolation
  }
}

/**
 * Determines error stage from error code and status.
 */
export function classifyErrorStage(code: string, statusCode: number): ApiErrorStage {
  if (
    code.includes('AUTH') ||
    code.includes('KEY') ||
    code.includes('FORBIDDEN') ||
    code.includes('SCOPE') ||
    code.includes('CREDENTIAL') ||
    statusCode === 401 ||
    statusCode === 403
  ) {
    return 'auth';
  }
  if (code.includes('RATE_LIMIT') || statusCode === 429) {
    return 'rate_limit';
  }
  if (
    code.includes('VALIDATION') ||
    code.includes('INVALID') ||
    code.includes('MALFORMED') ||
    code.includes('SCHEMA') ||
    statusCode === 400 ||
    statusCode === 422
  ) {
    return 'validation';
  }
  if (code === 'API_NOT_FOUND' || statusCode === 404) {
    return 'handler';
  }
  if (statusCode >= 500) {
    return 'unhandled';
  }
  return 'handler';
}

/**
 * Emits the `api.request.error` structured log event.
 * Masks sensitive message contents, limits message length, never outputs stack traces.
 */
export function logApiRequestError(params: {
  requestId: string;
  route: string;
  errorCode: string;
  statusCode: number;
  message: string;
  stage?: ApiErrorStage;
}): void {
  try {
    const safeRequestId = sanitizeCorrelationId(params.requestId) ?? generateCorrelationId();
    const stage = params.stage ?? classifyErrorStage(params.errorCode, params.statusCode);
    const safeCode = sanitizeLogText(params.errorCode, 80).replace(
      /[^a-zA-Z0-9._:-]/g,
      '_'
    );
    const isProdServerError =
      process.env.NODE_ENV === 'production' && params.statusCode >= 500;
    const safeMessage = isProdServerError
      ? 'An unexpected error occurred.'
      : sanitizeLogText(params.message, 300) || 'An error occurred.';

    const entry: ApiRequestErrorLog = {
      timestamp: new Date().toISOString(),
      event: 'api.request.error',
      level: params.statusCode >= 500 ? 'error' : 'warn',
      requestId: safeRequestId,
      route: normalizeApiRoute(params.route),
      errorCode: safeCode || 'INTERNAL_SERVER_ERROR',
      statusCode: params.statusCode,
      message: safeMessage,
      stage,
    };

    emitTrafficLog(entry);
  } catch {
    // Failure isolation
  }
}

export interface ApiTrafficLoggingMiddlewareOptions {
  onLog?: (entry: ApiTrafficLogEntry) => void;
}

/**
 * Central API Gateway Traffic Logging Middleware.
 * Mounted on `/api` and `/api/v1` pipelines:
 * - Emits `api.request.received` on entry
 * - Records high-precision monotonic duration using process.hrtime.bigint()
 * - Emits `api.response.sent` once on response completion ('finish' / 'close')
 * - Propagates correlation & request ID across headers and response
 * - Completely isolated from failure (never throws or crashes requests)
 */
export function apiTrafficLoggingMiddleware(
  options?: ApiTrafficLoggingMiddlewareOptions
) {
  const localSink = options?.onLog;
  return (req: Request, res: Response, next: NextFunction): void => {
    try {
      // Establish request ID and sync response headers early
      const requestId = resolveRequestId(req, res);
      const startHr = process.hrtime.bigint();

      res.locals = res.locals || {};
      res.locals.veriqRequestId = requestId;
      res.locals._apiTrafficStartHr = startHr;

      // Log request arrival
      logApiRequestReceived(req, res, localSink);

      // Log response completion exactly once
      let responseLogged = false;
      const handleResponseDone = () => {
        if (responseLogged) return;
        responseLogged = true;

        try {
          const endHr = process.hrtime.bigint();
          const durationNs = endHr - startHr;
          const durationMs = Number(durationNs) / 1_000_000;
          logApiResponseSent(req, res, durationMs, localSink);
        } catch {
          // Failure isolation
        }
      };

      res.once('finish', handleResponseDone);
      res.once('close', handleResponseDone);
    } catch {
      // Failure isolation
    }

    next();
  };
}
