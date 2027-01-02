import type { NextFunction, Request, Response } from 'express';
import type { Language } from '../../../src/types/veriq.js';
import {
  ApiError,
  classifyError,
} from './apiError.js';
import {
  API_DURATION_HEADER,
  API_ENVELOPE_HEADER,
  API_VERSION_HEADER,
  buildSafeCorrelationId,
  getRequestContext,
  type RequestContext,
} from './requestContext.js';
import { logApiRequestError } from './apiTrafficLogger.js';

export interface ApiResponseMeta {
  correlationId: string;
  timestamp: string;
  apiVersion: string;
  durationMs: number;
  [key: string]: unknown;
}

export interface ApiSuccessEnvelope<T = unknown> {
  ok: true;
  data: T;
  meta: ApiResponseMeta;
}

export interface ApiErrorEnvelope {
  ok: false;
  code: string;
  message: string;
  correlationId: string;
  timestamp: string;
  details?: unknown;
}

export interface LegacyErrorResponse {
  code: string;
  message: string;
  details?: unknown;
}

export interface SendSuccessOptions {
  statusCode?: number;
  headers?: Record<string, string>;
  envelope?: boolean;
  meta?: Record<string, unknown>;
  ctx?: RequestContext | null;
  req?: Request;
  apiVersion?: string;
}

export interface SendErrorOptions {
  req?: Request;
  ctx?: RequestContext | null;
  uiLanguage?: Language;
  envelope?: boolean;
  apiVersion?: string;
}

function shouldEnvelope(
  res: Response,
  explicitEnvelope?: boolean,
  req?: Request
): boolean {
  if (explicitEnvelope !== undefined) {
    return explicitEnvelope;
  }
  if (res.locals?.veriqApiVersion === 'v1') {
    return true;
  }
  const rawHeader = req?.headers?.[API_ENVELOPE_HEADER];
  const headerVal = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
  return headerVal === 'true' || headerVal === '1';
}

function applyStandardHeaders(
  res: Response,
  correlationId: string,
  durationMs: number,
  apiVersion: string,
  extraHeaders?: Record<string, string>
): void {
  if (!res.headersSent) {
    res.setHeader('X-VERIQ-Correlation-Id', correlationId);
    res.setHeader('X-Request-Id', correlationId);
    res.setHeader(API_VERSION_HEADER, apiVersion === 'v1' ? '1.0' : 'legacy');
    res.setHeader(API_DURATION_HEADER, String(durationMs));
    if (extraHeaders) {
      for (const [k, v] of Object.entries(extraHeaders)) {
        if (typeof v === 'string') {
          res.setHeader(k, v);
        }
      }
    }
  }
}

/**
 * Sends a standardized API success response.
 * Preserves legacy unwrapped JSON contract by default for existing clients,
 * while seamlessly providing structured envelope payloads when requested via
 * `/api/v1/`, `X-VERIQ-Envelope: true`, or `options.envelope: true`.
 */
export function sendSuccess<T>(
  res: Response,
  data: T,
  options?: SendSuccessOptions
): Response {
  const req = options?.req ?? (res as unknown as { req?: Request }).req;
  const ctx = options?.ctx ?? (req ? getRequestContext(req) : null);
  const correlationId = ctx?.correlationId ?? (res.locals?.veriqCorrelationId as string | undefined) ?? (req ? buildSafeCorrelationId(req, res) : 'unknown_corr');
  const durationMs = ctx ? ctx.getDurationMs() : 0;
  const apiVersion = options?.apiVersion ?? ctx?.apiVersion ?? (res.locals?.veriqApiVersion as string | undefined) ?? 'legacy';
  const statusCode = options?.statusCode ?? 200;

  applyStandardHeaders(res, correlationId, durationMs, apiVersion, options?.headers);

  if (shouldEnvelope(res, options?.envelope, req)) {
    const meta: ApiResponseMeta = {
      correlationId,
      timestamp: new Date().toISOString(),
      apiVersion: apiVersion === 'v1' ? '1.0' : 'legacy',
      durationMs,
      ...(options?.meta ?? {}),
    };
    const body: ApiSuccessEnvelope<T> = {
      ok: true,
      data,
      meta,
    };
    return res.status(statusCode).json(body);
  }

  return res.status(statusCode).json(data);
}

/**
 * Sends a standardized API error response.
 * Translates domain/service errors into classified, redacted, safe JSON output
 * with appropriate HTTP status code and headers.
 */
export function sendError(
  res: Response,
  rawError: unknown,
  options?: SendErrorOptions
): Response {
  const req = options?.req ?? (res as unknown as { req?: Request }).req;
  const ctx = options?.ctx ?? (req ? getRequestContext(req) : null);
  const correlationId = ctx?.correlationId ?? (res.locals?.veriqCorrelationId as string | undefined) ?? (req ? buildSafeCorrelationId(req, res) : 'unknown_corr');
  const durationMs = ctx ? ctx.getDurationMs() : 0;
  const apiVersion = options?.apiVersion ?? ctx?.apiVersion ?? (res.locals?.veriqApiVersion as string | undefined) ?? 'legacy';

  const uiLanguage = options?.uiLanguage ?? 'en';
  const apiError: ApiError = classifyError(rawError, uiLanguage);

  if (apiError.retryAfterSec && !res.headersSent) {
    res.setHeader('Retry-After', String(apiError.retryAfterSec));
  }

  applyStandardHeaders(res, correlationId, durationMs, apiVersion);

  // Emit structured traffic error log exactly once per request
  res.locals = res.locals || {};
  if (!res.locals._apiTrafficErrorLogged) {
    res.locals._apiTrafficErrorLogged = true;
    const route = req?.originalUrl || req?.path || req?.url || '/';
    logApiRequestError({
      requestId: correlationId,
      route,
      errorCode: apiError.code,
      statusCode: apiError.statusCode,
      message: apiError.safeMessage,
    });
  }

  if (shouldEnvelope(res, options?.envelope, req)) {
    const body: ApiErrorEnvelope = {
      ok: false,
      code: apiError.code,
      message: apiError.safeMessage,
      correlationId,
      timestamp: new Date().toISOString(),
      ...(apiError.details !== undefined ? { details: apiError.details } : {}),
    };
    return res.status(apiError.statusCode).json(body);
  }

  const legacyBody: LegacyErrorResponse = {
    code: apiError.code,
    message: apiError.safeMessage,
    ...(apiError.details !== undefined ? { details: apiError.details } : {}),
  };
  return res.status(apiError.statusCode).json(legacyBody);
}

/**
 * Central Express error-handling middleware for `/api` and `/api/v1` routes.
 * Guarantees zero stack leaks, structured status codes, and correlation ID propagation.
 */
export function centralApiErrorHandler(options?: { defaultLanguage?: Language }) {
  return (err: unknown, req: Request, res: Response, _next: NextFunction): void => {
    const rawLang = req.body?.uiLanguage || req.query?.uiLanguage;
    const uiLanguage: Language = rawLang === 'bn' || rawLang === 'en' ? rawLang : (options?.defaultLanguage ?? 'en');
    sendError(res, err, { req, uiLanguage });
  };
}
