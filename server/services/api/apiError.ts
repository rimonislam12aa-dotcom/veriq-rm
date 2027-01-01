import { ZodError } from 'zod';
import type { Language } from '../../../src/types/veriq.js';
import { classifyGeminiError } from '../../gemini.js';
import { HistoryValidationError } from '../../historyStore.js';
import { DatabaseNotConfiguredError, JobConflictError } from '../../phase2Db.js';
import {
  PostgresAdapterClosedError,
  redactPostgresErrorText,
  SAFE_DOMAIN_TRANSACTION_ERROR,
} from '../../postgresAdapter.js';
import { redactSensitiveText, sanitizeError } from '../../redaction.js';
import { DomainResolutionError } from '../domainResolver.js';
import { EventDispatchRecursionError } from '../eventDispatcher.js';
import { EventValidationError } from '../eventRegistry.js';
import { JobLifecycleError } from '../jobLifecycle.js';

export interface ApiErrorOptions {
  code?: string;
  statusCode?: number;
  details?: unknown;
  retryAfterSec?: number;
  isOperational?: boolean;
}

export class ApiError extends Error {
  public readonly code: string;
  public readonly statusCode: number;
  public readonly safeMessage: string;
  public readonly details?: unknown;
  public readonly retryAfterSec?: number;
  public readonly isOperational: boolean;

  constructor(message: string, options?: ApiErrorOptions) {
    const safeMsg = redactPostgresErrorText(redactSensitiveText(message, { maxLength: 300 })).trim();
    super(safeMsg || 'An error occurred while processing the request.');
    this.name = this.constructor.name;
    this.safeMessage = this.message;
    this.code = options?.code?.trim() || 'INTERNAL_SERVER_ERROR';
    this.statusCode = options?.statusCode ?? 500;
    this.details = options?.details !== undefined ? sanitizeErrorDetails(options.details) : undefined;
    this.retryAfterSec = options?.retryAfterSec;
    this.isOperational = options?.isOperational ?? true;
    (this as unknown as Record<symbol, unknown>)[SAFE_DOMAIN_TRANSACTION_ERROR] = true;
  }
}

export class BadRequestError extends ApiError {
  constructor(message = 'Invalid request parameters.', options?: ApiErrorOptions) {
    super(message, { ...options, code: options?.code ?? 'BAD_REQUEST', statusCode: options?.statusCode ?? 400 });
  }
}

export class ValidationError extends ApiError {
  constructor(message = 'Request validation failed.', options?: ApiErrorOptions) {
    super(message, { ...options, code: options?.code ?? 'VALIDATION_ERROR', statusCode: options?.statusCode ?? 400 });
  }
}

export class AuthenticationError extends ApiError {
  constructor(message = 'Authentication required.', options?: Omit<ApiErrorOptions, 'statusCode'>) {
    super(message, { ...options, code: options?.code ?? 'UNAUTHENTICATED', statusCode: 401 });
  }
}
export { AuthenticationError as UnauthorizedError };

export class ForbiddenError extends ApiError {
  constructor(message = 'Access to this resource is denied.', options?: Omit<ApiErrorOptions, 'statusCode'>) {
    super(message, { ...options, code: options?.code ?? 'FORBIDDEN', statusCode: 403 });
  }
}

export class NotFoundError extends ApiError {
  constructor(message = 'The requested resource was not found.', options?: Omit<ApiErrorOptions, 'statusCode'>) {
    super(message, { ...options, code: options?.code ?? 'NOT_FOUND', statusCode: 404 });
  }
}

export class MethodNotAllowedError extends ApiError {
  constructor(message = 'HTTP method not allowed for this route.', options?: Omit<ApiErrorOptions, 'statusCode'>) {
    super(message, { ...options, code: options?.code ?? 'METHOD_NOT_ALLOWED', statusCode: 405 });
  }
}

export class ConflictError extends ApiError {
  constructor(message = 'Resource state conflict.', options?: Omit<ApiErrorOptions, 'statusCode'>) {
    super(message, { ...options, code: options?.code ?? 'CONFLICT', statusCode: 409 });
  }
}

export class PayloadTooLargeError extends ApiError {
  constructor(message = 'Request payload exceeds allowed limit.', options?: Omit<ApiErrorOptions, 'statusCode'>) {
    super(message, { ...options, code: options?.code ?? 'PAYLOAD_TOO_LARGE', statusCode: 413 });
  }
}

export class UnsupportedMediaTypeError extends ApiError {
  constructor(message = 'Content-Type must be application/json.', options?: Omit<ApiErrorOptions, 'statusCode'>) {
    super(message, { ...options, code: options?.code ?? 'UNSUPPORTED_MEDIA_TYPE', statusCode: 415 });
  }
}

export class RateLimitError extends ApiError {
  constructor(message = 'Too many requests.', options?: Omit<ApiErrorOptions, 'statusCode'>) {
    super(message, { ...options, code: options?.code ?? 'RATE_LIMITED', statusCode: 429 });
  }
}

export class InternalServerError extends ApiError {
  constructor(message = 'An unexpected internal server error occurred.', options?: Omit<ApiErrorOptions, 'statusCode'>) {
    super(message, { ...options, code: options?.code ?? 'INTERNAL_SERVER_ERROR', statusCode: 500 });
  }
}

export class BadGatewayError extends ApiError {
  constructor(message = 'Upstream gateway returned an invalid response.', options?: Omit<ApiErrorOptions, 'statusCode'>) {
    super(message, { ...options, code: options?.code ?? 'BAD_GATEWAY', statusCode: 502 });
  }
}

export class ServiceUnavailableError extends ApiError {
  constructor(message = 'Service temporarily unavailable.', options?: Omit<ApiErrorOptions, 'statusCode'>) {
    super(message, { ...options, code: options?.code ?? 'SERVICE_UNAVAILABLE', statusCode: 503 });
  }
}

export class GatewayTimeoutError extends ApiError {
  constructor(message = 'Upstream operation timed out.', options?: Omit<ApiErrorOptions, 'statusCode'>) {
    super(message, { ...options, code: options?.code ?? 'GATEWAY_TIMEOUT', statusCode: 504 });
  }
}

function sanitizeErrorDetails(details: unknown): unknown {
  if (details === null || details === undefined) return undefined;
  if (typeof details === 'string') {
    return redactSensitiveText(details, { maxLength: 200 });
  }
  if (Array.isArray(details)) {
    return details.slice(0, 20).map((d) => sanitizeErrorDetails(d));
  }
  if (typeof details === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(details as Record<string, unknown>).slice(0, 20)) {
      const cleanKey = k.replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 64);
      if (cleanKey) {
        out[cleanKey] = sanitizeErrorDetails(v);
      }
    }
    return out;
  }
  return details;
}

/**
 * Classifies any thrown error from any layer of the VERIQ application into a typed,
 * sanitized ApiError with consistent status code and safe client message.
 */
export function classifyError(err: unknown, uiLanguage: Language = 'en'): ApiError {
  if (err instanceof ApiError) {
    return err;
  }

  // Zod schema validation errors
  if (err instanceof ZodError) {
    const issues = err.issues.map((i) => ({
      field: i.path.join('.') || 'root',
      message: redactSensitiveText(i.message, { maxLength: 120 }),
      code: i.code,
    }));
    const message =
      uiLanguage === 'bn'
        ? 'অনুরোধের তথ্য সঠিক বিন্যাসে দেওয়া হয়নি।'
        : 'Request validation failed for one or more fields.';
    return new ValidationError(message, {
      code: 'VALIDATION_FAILED',
      details: issues,
    });
  }

  // History Store validation errors
  if (err instanceof HistoryValidationError) {
    return new ValidationError(err.message, {
      code: err.code || 'HISTORY_VALIDATION_ERROR',
      statusCode: err.status || 400,
    });
  }

  // Closed database adapter (shutdown / fail-closed lifecycle boundary)
  if (err instanceof PostgresAdapterClosedError) {
    const message =
      uiLanguage === 'bn'
        ? 'সার্ভার বন্ধ হচ্ছে বা ডেটাবেজ সংযোগ বন্ধ রয়েছে।'
        : 'Database connection is closed; request rejected to fail closed.';
    return new ServiceUnavailableError(message, {
      code: 'POSTGRES_ADAPTER_CLOSED',
    });
  }

  // Database unconfigured
  if (err instanceof DatabaseNotConfiguredError) {
    const message =
      uiLanguage === 'bn'
        ? 'ডেটাবেজ স্টোরেজ সাময়িকভাবে কনফিগার করা নেই বা অনুপলব্ধ।'
        : 'Database storage is not configured or currently unavailable.';
    return new ServiceUnavailableError(message, {
      code: 'DATABASE_NOT_CONFIGURED',
    });
  }

  // Control-plane PostgreSQL role identity mismatch (avoid circular import from userIdentityStore)
  if (
    err instanceof Error &&
    err.name === 'ControlPlaneRoleError' &&
    (err as { code?: unknown }).code === 'CONTROL_PLANE_ROLE_INVALID'
  ) {
    const message =
      uiLanguage === 'bn'
        ? 'কন্ট্রোল-প্লেন ডেটাবেজ রোল যাচাইকরণ ব্যর্থ হয়েছে।'
        : 'Control-plane database role verification failed.';
    return new ServiceUnavailableError(message, {
      code: 'CONTROL_PLANE_ROLE_INVALID',
    });
  }

  // API gateway PostgreSQL role identity mismatch (avoid circular import from apiTenantStore)
  if (
    err instanceof Error &&
    err.name === 'ApiGatewayRoleError' &&
    (err as { code?: unknown }).code === 'API_GATEWAY_ROLE_MISMATCH'
  ) {
    const message =
      uiLanguage === 'bn'
        ? 'এপিআই গেটওয়ে ডেটাবেজ রোল যাচাইকরণ ব্যর্থ হয়েছে।'
        : 'API gateway database role verification failed.';
    return new ServiceUnavailableError(message, {
      code: 'API_GATEWAY_ROLE_MISMATCH',
    });
  }

  // Job lifecycle & conflict errors
  if (err instanceof JobConflictError) {
    return new ConflictError(err.message, { code: err.code || 'JOB_CONFLICT' });
  }
  if (err instanceof JobLifecycleError) {
    if (err.status === 409) {
      return new ConflictError(err.message, {
        code: err.code || 'JOB_LIFECYCLE_CONFLICT',
      });
    }
    return new BadRequestError(err.message, {
      code: err.code || 'JOB_LIFECYCLE_ERROR',
      statusCode: err.status || 400,
    });
  }

  // Domain resolution errors
  if (err instanceof DomainResolutionError) {
    return new BadRequestError(err.message, { code: err.code || 'INVALID_OR_UNSAFE_DOMAIN' });
  }

  // Event validation and recursion errors
  if (err instanceof EventValidationError) {
    return new BadRequestError(err.message, { code: err.code || 'INVALID_EVENT' });
  }
  if (err instanceof EventDispatchRecursionError) {
    return new BadRequestError(err.message, { code: err.code });
  }

  // Express / Body-parser errors
  const rawStatus = (err as { status?: unknown; statusCode?: unknown })?.status ??
    (err as { status?: unknown; statusCode?: unknown })?.statusCode;
  if (rawStatus === 413) {
    return new PayloadTooLargeError('Request payload exceeds allowed size limit.', {
      code: 'PAYLOAD_TOO_LARGE',
    });
  }
  if (rawStatus === 415) {
    return new UnsupportedMediaTypeError('Unsupported request Content-Type; expected application/json.', {
      code: 'UNSUPPORTED_MEDIA_TYPE',
    });
  }
  if (rawStatus === 400 && (err instanceof SyntaxError || (err as { type?: unknown })?.type === 'entity.parse.failed')) {
    return new BadRequestError('Invalid JSON request payload.', {
      code: 'INVALID_JSON_BODY',
    });
  }

  // Gemini engine errors
  const geminiClassified = classifyGeminiError(err, uiLanguage);
  if (geminiClassified.code !== 'INVESTIGATION_ERROR' || geminiClassified.status !== 500) {
    return new ApiError(geminiClassified.message, {
      code: geminiClassified.code,
      statusCode: geminiClassified.status,
    });
  }

  // General fallback
  const safeDiagnostic = sanitizeError(err, { maxLength: 180 });
  const message =
    uiLanguage === 'bn'
      ? 'সার্ভারে একটি অপ্রত্যাশিত ত্রুটি ঘটেছে। অনুগ্রহ করে আবার চেষ্টা করুন।'
      : 'An unexpected server error occurred while processing the request.';

  return new InternalServerError(message, {
    code: 'INTERNAL_SERVER_ERROR',
    details: safeDiagnostic ? { diagnostic: safeDiagnostic } : undefined,
  });
}
