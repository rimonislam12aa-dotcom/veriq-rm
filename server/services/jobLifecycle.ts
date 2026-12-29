import crypto from 'node:crypto';
import { redactSensitiveText } from '../redaction.js';
import { sanitizeCorrelationId } from './eventRegistry.js';
import type { IdentityKind } from './identityService.js';

export type BackgroundJobType = 'search' | 'investigation' | 'maintenance';
export type JobStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
export type JobIdentityKind = IdentityKind | 'api_consumer';

export const BACKGROUND_JOB_TYPES: readonly BackgroundJobType[] = [
  'search',
  'investigation',
  'maintenance',
];

export const TERMINAL_JOB_STATUSES = new Set<JobStatus>([
  'completed',
  'failed',
  'cancelled',
]);

export const VALID_JOB_TRANSITIONS: Record<JobStatus, ReadonlySet<JobStatus>> = {
  queued: new Set<JobStatus>(['running', 'cancelled', 'failed']),
  running: new Set<JobStatus>(['completed', 'failed', 'queued', 'cancelled']),
  completed: new Set<JobStatus>(),
  failed: new Set<JobStatus>(),
  cancelled: new Set<JobStatus>(),
};

export const DEFAULT_JOB_MAX_ATTEMPTS = 3;
export const MAX_ALLOWED_JOB_ATTEMPTS = 20;
export const DEFAULT_JOB_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const DEFAULT_JOB_LEASE_MS = 120_000;

export class JobLifecycleError extends Error {
  public readonly code: string;
  public readonly status: number;

  constructor(code: string, message: string, status = 400) {
    super(message);
    this.name = 'JobLifecycleError';
    this.code = code;
    this.status = status;
  }
}

export interface RetryBackoffPolicy {
  baseDelayMs: number;
  maxDelayMs: number;
  jitterRatio: number;
}

export const DEFAULT_RETRY_POLICY: RetryBackoffPolicy = {
  baseDelayMs: 2_000,
  maxDelayMs: 120_000,
  jitterRatio: 0.2,
};

export interface BackgroundJobRecord {
  id: string;
  jobType: BackgroundJobType;
  status: JobStatus;
  ownerSessionId: string | null;
  ownerOrganizationId: string | null;
  credentialId: string | null;
  identityId: string;
  identityKind: JobIdentityKind;
  idempotencyKey: string | null;
  requestHash: string;
  payload: Record<string, unknown>;
  result: Record<string, unknown> | null;
  attemptCount: number;
  maxAttempts: number;
  nextRunAt: string;
  leaseOwner: string | null;
  leaseTokenHash: string | null;
  leaseExpiresAt: string | null;
  errorCode: string | null;
  errorMessage: string | null;
  cancelReason: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  cancelledAt: string | null;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
}

export interface PublicBackgroundJobSummary {
  jobId: string;
  jobType: BackgroundJobType;
  status: JobStatus;
  identityId: string;
  identityKind: JobIdentityKind;
  ownerOrganizationId?: string | null;
  idempotencyKey: string | null;
  attemptCount: number;
  maxAttempts: number;
  nextRunAt: string;
  result: Record<string, unknown> | null;
  errorCode: string | null;
  errorMessage: string | null;
  cancelReason: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  cancelledAt: string | null;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
}

export function isValidJobType(val: unknown): val is BackgroundJobType {
  return val === 'search' || val === 'investigation' || val === 'maintenance';
}

export function isValidJobStatus(val: unknown): val is JobStatus {
  return (
    val === 'queued' ||
    val === 'running' ||
    val === 'completed' ||
    val === 'failed' ||
    val === 'cancelled'
  );
}

export function isValidJobTransition(from: JobStatus, to: JobStatus): boolean {
  return VALID_JOB_TRANSITIONS[from].has(to);
}

export function assertValidJobTransition(from: JobStatus, to: JobStatus): void {
  if (!isValidJobTransition(from, to)) {
    throw new JobLifecycleError(
      'INVALID_JOB_TRANSITION',
      `Invalid job state transition from "${from}" to "${to}".`,
      409
    );
  }
}

export function computeRetryBackoffMs(
  attemptCount: number,
  policy: Partial<RetryBackoffPolicy> = {},
  randomUnit = Math.random()
): number {
  const baseDelayMs = Math.max(50, policy.baseDelayMs ?? DEFAULT_RETRY_POLICY.baseDelayMs);
  const maxDelayMs = Math.max(baseDelayMs, policy.maxDelayMs ?? DEFAULT_RETRY_POLICY.maxDelayMs);
  const jitterRatio = Math.min(0.5, Math.max(0, policy.jitterRatio ?? DEFAULT_RETRY_POLICY.jitterRatio));
  const exponent = Math.max(0, Math.min(16, Math.floor(attemptCount) - 1));
  const raw = Math.min(maxDelayMs, baseDelayMs * Math.pow(2, exponent));
  const safeRand = Number.isFinite(randomUnit) ? Math.min(1, Math.max(0, randomUnit)) : 0.5;
  const jitterOffset = (safeRand * 2 - 1) * jitterRatio * raw;
  return Math.max(10, Math.min(maxDelayMs, Math.round(raw + jitterOffset)));
}

export function computeNextRunAt(
  attemptCount: number,
  policy: Partial<RetryBackoffPolicy> = {},
  nowMs = Date.now(),
  randomUnit?: number
): string {
  const delayMs = computeRetryBackoffMs(attemptCount, policy, randomUnit);
  return new Date(nowMs + delayMs).toISOString();
}

export function sanitizeJobError(
  err: unknown,
  fallbackCode = 'JOB_EXECUTION_FAILED'
): { errorCode: string; errorMessage: string; retryable: boolean } {
  if (err instanceof JobLifecycleError) {
    return {
      errorCode: err.code.slice(0, 80),
      errorMessage: redactSensitiveText(err.message, { maxLength: 600 }),
      retryable: err.status >= 500 || err.status === 429,
    };
  }

  let rawCode = fallbackCode;
  let rawMessage = 'Background job execution failed.';
  let retryable = true;

  if (err && typeof err === 'object') {
    const obj = err as { code?: unknown; status?: unknown; retryable?: unknown; message?: unknown };
    if (typeof obj.code === 'string' && /^[A-Za-z0-9_.-]{1,80}$/.test(obj.code.trim())) {
      rawCode = obj.code.trim();
    }
    if (typeof obj.message === 'string' && obj.message.trim()) {
      rawMessage = obj.message.trim();
    }
    if (typeof obj.retryable === 'boolean') {
      retryable = obj.retryable;
    } else if (typeof obj.status === 'number') {
      retryable = obj.status >= 500 || obj.status === 429 || obj.status === 408;
    }
  } else if (typeof err === 'string' && err.trim()) {
    rawMessage = err.trim();
  }

  return {
    errorCode: rawCode.slice(0, 80),
    errorMessage: redactSensitiveText(rawMessage, { maxLength: 600 }),
    retryable,
  };
}

function stableSortValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => stableSortValue(item));
  }
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const entry = record[key];
      if (entry !== undefined) {
        sorted[key] = stableSortValue(entry);
      }
    }
    return sorted;
  }
  return value;
}

export function computeJobRequestHash(
  jobType: BackgroundJobType,
  payload: Record<string, unknown>
): string {
  const { correlationId: _ignoredCorr, ...hashablePayload } = payload;
  const canonical = JSON.stringify({
    jobType,
    payload: stableSortValue(hashablePayload),
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function normalizeIdempotencyKey(raw: unknown): string | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  if (typeof raw !== 'string') {
    throw new JobLifecycleError('INVALID_IDEMPOTENCY_KEY', 'idempotencyKey must be a string.', 400);
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  if (trimmed.length > 128 || !/^[A-Za-z0-9_.:-]+$/.test(trimmed)) {
    throw new JobLifecycleError(
      'INVALID_IDEMPOTENCY_KEY',
      'idempotencyKey must be 1-128 safe characters ([A-Za-z0-9_.:-]).',
      400
    );
  }
  return trimmed;
}

export function normalizeMaxAttempts(raw: unknown, fallback = DEFAULT_JOB_MAX_ATTEMPTS): number {
  if (raw === undefined || raw === null) {
    return fallback;
  }
  const parsed = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > MAX_ALLOWED_JOB_ATTEMPTS) {
    throw new JobLifecycleError(
      'INVALID_MAX_ATTEMPTS',
      `maxAttempts must be an integer between 1 and ${MAX_ALLOWED_JOB_ATTEMPTS}.`,
      400
    );
  }
  return parsed;
}

export function validateJobPayload(
  jobType: BackgroundJobType,
  rawPayload: unknown
): Record<string, unknown> {
  if (!rawPayload || typeof rawPayload !== 'object' || Array.isArray(rawPayload)) {
    throw new JobLifecycleError('INVALID_JOB_PAYLOAD', 'Job payload must be a JSON object.', 400);
  }

  const record = rawPayload as Record<string, unknown>;
  if (jobType === 'search' || jobType === 'investigation') {
    const query = typeof record.query === 'string' ? record.query.trim() : '';
    if (!query || query.length > 1000) {
      throw new JobLifecycleError(
        'INVALID_JOB_QUERY',
        'Search and investigation jobs require a query between 1 and 1000 characters.',
        400
      );
    }
    const language =
      record.language === 'bn' || record.language === 'en' ? record.language : undefined;
    const uiLanguage =
      record.uiLanguage === 'bn' || record.uiLanguage === 'en' ? record.uiLanguage : undefined;
    const forceRefresh = record.forceRefresh === true;

    const normalized: Record<string, unknown> = {
      query,
      forceRefresh,
    };
    if (language) normalized.language = language;
    if (uiLanguage) normalized.uiLanguage = uiLanguage;
    const safeCorr = sanitizeCorrelationId(record.correlationId);
    if (safeCorr) normalized.correlationId = safeCorr;
    return normalized;
  }

  const serialized = JSON.stringify(stableSortValue(record));
  if (Buffer.byteLength(serialized, 'utf8') > 64 * 1024) {
    throw new JobLifecycleError(
      'JOB_PAYLOAD_TOO_LARGE',
      'Maintenance job payload exceeds 64 KB limit.',
      413
    );
  }
  return stableSortValue(record) as Record<string, unknown>;
}

export function toPublicJobSummary(job: BackgroundJobRecord): PublicBackgroundJobSummary {
  return {
    jobId: job.id,
    jobType: job.jobType,
    status: job.status,
    identityId: job.identityId,
    identityKind: job.identityKind,
    ...(job.ownerOrganizationId ? { ownerOrganizationId: job.ownerOrganizationId } : {}),
    idempotencyKey: job.idempotencyKey,
    attemptCount: job.attemptCount,
    maxAttempts: job.maxAttempts,
    nextRunAt: job.nextRunAt,
    result: job.result,
    errorCode: job.errorCode,
    errorMessage: job.errorMessage,
    cancelReason: job.cancelReason,
    startedAt: job.startedAt,
    finishedAt: job.finishedAt,
    cancelledAt: job.cancelledAt,
    expiresAt: job.expiresAt,
    createdAt: job.createdAt,
    updatedAt: job.updatedAt,
  };
}
