import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type { ApiCredentialPrincipal, ApiEnvironment } from './apiAuth.js';
import { RateLimitError, ServiceUnavailableError } from './apiError.js';
import { sendError } from './apiResponse.js';
import { getRequestContext } from './requestContext.js';

export const MAX_USAGE_EVENT_IDEMPOTENCY_KEY_LENGTH = 160;

/**
 * Normalizes a usage-event idempotency key to <= 160 characters without truncation
 * collisions. Keys exceeding 160 characters are deterministically hashed with SHA-256.
 */
export function normalizeUsageEventIdempotencyKey(raw: string | undefined | null): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.length <= MAX_USAGE_EVENT_IDEMPOTENCY_KEY_LENGTH) {
    return trimmed;
  }
  const digest = crypto.createHash('sha256').update(trimmed, 'utf8').digest('hex');
  return `sha256:${digest}`;
}

export interface TenantRateLimitDecision {
  allowed: boolean;
  reason?: 'rpm_exceeded' | 'burst_exceeded' | 'concurrency_exceeded' | 'daily_quota_exceeded';
  limit: number;
  remaining: number;
  resetAtIso: string;
  retryAfterSec: number;
  release: () => void;
}

export interface TenantEnvironmentPolicyOverrides {
  /** Multiplier applied to org rateLimitRpm for this environment (default: 1.0 live, 0.5 test). */
  rpmMultiplier?: number;
  /** Optional hard cap on RPM for this environment. */
  maxRpm?: number;
  /** Optional hard cap on daily quota for this environment. */
  maxDailyQuota?: number;
}

export interface EffectiveTenantLimits {
  rpm: number;
  burst: number;
  concurrency: number;
  dailyQuota: number;
}

export interface TenantRateLimitBackendInfo {
  kind: 'memory' | 'external';
  distributed: boolean;
  distributedEnforcementStatus: 'ACTIVE_SHARED_BACKEND' | 'PENDING_SHARED_BACKEND';
}

export interface TenantRateLimitBackendHealth extends TenantRateLimitBackendInfo {
  healthy: boolean;
  reason?: string;
}

export interface TenantRateLimitAcquireContext {
  organizationId: string;
  environment: ApiEnvironment;
  credentialId: string;
  /** Optional per-credential RPM ceiling enforced in addition to the tenant/environment bucket. */
  credentialRpmLimit?: number;
  /** Optional cancellation signal fired if the caller times out before acquisition finishes. */
  signal?: AbortSignal;
}

/**
 * Contract for atomic tenant/environment rate-limit enforcement backends.
 *
 * A future shared backend (e.g., PostgreSQL migration 013 + veriq_api_gateway DML grants,
 * or an explicitly approved Redis/Lua implementation) MUST implement `checkAndAcquire`
 * atomically across all app instances keyed by `${organizationId}:${environment}` (and
 * optionally per-credential when `context.credentialRpmLimit` is configured).
 *
 * Until a shared backend is approved, configured, and integration-tested across multiple
 * instances, the default in-memory backend reports `distributed: false` and
 * `distributedEnforcementStatus: 'PENDING_SHARED_BACKEND'`, and production mode fails closed.
 */
export interface TenantRateLimitBackend {
  getBackendInfo(): TenantRateLimitBackendInfo;
  healthCheck?(): boolean | Promise<boolean>;
  getPendingWorkCount?(): number;
  checkAndAcquire(
    bucketKey: string,
    limits: EffectiveTenantLimits,
    nowMs: number,
    context?: TenantRateLimitAcquireContext
  ): TenantRateLimitDecision | Promise<TenantRateLimitDecision>;
  stopBucketCleanupLoop?(): void;
  close?(): void | Promise<void>;
}

export interface TenantRateLimiterOptions {
  clock?: () => number;
  maxTrackedBuckets?: number;
  liveOverrides?: TenantEnvironmentPolicyOverrides;
  testOverrides?: TenantEnvironmentPolicyOverrides;
  /** Optional custom shared backend implementing atomic quota enforcement. */
  backend?: TenantRateLimitBackend;
  /** Explicit timeout in ms for shared backend operations (default: 2000ms). */
  backendTimeoutMs?: number;
  /**
   * When true, refuse in-memory enforcement and fail closed with 503 if no shared
   * distributed backend is configured. Defaults to `env.NODE_ENV === 'production'`.
   */
  requireDistributedBackend?: boolean;
  /** Optional per-credential RPM cap applied alongside the org/environment bucket. */
  credentialRpmCap?: number;
  getEnv?: () => NodeJS.ProcessEnv;
}

const DEFAULT_RATE_LIMIT_BACKEND_TIMEOUT_MS = 2000;

async function withBackendTimeout<T>(
  operation: () => T | Promise<T>,
  timeoutMs: number
): Promise<T> {
  const safeTimeout = Math.max(25, Math.min(Math.floor(timeoutMs), 30_000));
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      Promise.resolve().then(operation),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(
            new ServiceUnavailableError(
              'Rate-limit backend timed out; request rejected to fail closed.',
              { code: 'API_RATE_LIMIT_BACKEND_TIMEOUT' }
            )
          );
        }, safeTimeout);
        timer.unref?.();
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function wrapSafeRelease(
  release: () => void | Promise<unknown>,
  onTrackedPromise?: (promise: Promise<void>) => void
): () => Promise<void> {
  let released = false;
  return () => {
    if (released) return Promise.resolve();
    released = true;
    try {
      const result = release();
      if (result && typeof (result as Promise<unknown>).then === 'function') {
        const tracked = Promise.resolve(result).then(
          () => undefined,
          () => undefined
        );
        onTrackedPromise?.(tracked);
        return tracked;
      }
      return Promise.resolve();
    } catch {
      // Never crash response cleanup if lease release fails
      return Promise.resolve();
    }
  };
}

interface TenantBucket {
  minuteWindowStartMs: number;
  minuteCount: number;
  burstWindowStartMs: number;
  burstCount: number;
  dayKey: string;
  dailyCount: number;
  inFlight: number;
  lastSeenMs: number;
}

function resolveEffectiveLimits(
  principal: ApiCredentialPrincipal,
  overrides?: TenantEnvironmentPolicyOverrides
): {
  rpm: number;
  burst: number;
  concurrency: number;
  dailyQuota: number;
} {
  const multiplier =
    overrides?.rpmMultiplier !== undefined && overrides.rpmMultiplier > 0
      ? overrides.rpmMultiplier
      : principal.environment === 'test'
        ? 0.5
        : 1;
  let rpm = Math.max(1, Math.floor(principal.rateLimitRpm * multiplier));
  if (overrides?.maxRpm !== undefined && overrides.maxRpm > 0) {
    rpm = Math.min(rpm, Math.floor(overrides.maxRpm));
  }
  const burst = Math.max(1, Math.min(principal.burstLimit, rpm));
  const concurrency = Math.max(1, principal.concurrencyLimit);
  let dailyQuota = Math.max(1, principal.dailyQuota);
  if (overrides?.maxDailyQuota !== undefined && overrides.maxDailyQuota > 0) {
    dailyQuota = Math.min(dailyQuota, Math.floor(overrides.maxDailyQuota));
  }
  return { rpm, burst, concurrency, dailyQuota };
}

function utcDayKey(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

function nextUtcMidnightMs(nowMs: number): number {
  const d = new Date(nowMs);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
}

/**
 * Tenant- and environment-isolated rate limiter for external API consumers.
 *
 * Buckets are strictly keyed by `${organizationId}:${environment}` so:
 * - Tenant A traffic can never exhaust Tenant B quotas.
 * - `test` environment traffic can never exhaust `live` environment quotas (and vice versa).
 * - Enforces RPM, burst (10s window), concurrency, and daily quota limits.
 */
export class TenantRateLimiter {
  private readonly buckets = new Map<string, TenantBucket>();
  private readonly credentialMinuteBuckets = new Map<
    string,
    { windowStartMs: number; count: number }
  >();
  private readonly backend: TenantRateLimitBackend | null;
  private readonly backendTimeoutMs: number;
  private readonly explicitRequireDistributed: boolean | undefined;
  private readonly credentialRpmCap: number | undefined;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly clock: () => number;
  private readonly maxTrackedBuckets: number;
  private readonly liveOverrides?: TenantEnvironmentPolicyOverrides;
  private readonly testOverrides?: TenantEnvironmentPolicyOverrides;
  private readonly pendingBackendOps = new Set<Promise<unknown>>();
  private closed = false;
  private closePromise: Promise<void> | null = null;

  constructor(options?: TenantRateLimiterOptions) {
    this.backend = options?.backend ?? null;
    this.backendTimeoutMs = options?.backendTimeoutMs ?? DEFAULT_RATE_LIMIT_BACKEND_TIMEOUT_MS;
    this.explicitRequireDistributed = options?.requireDistributedBackend;
    this.credentialRpmCap =
      options?.credentialRpmCap !== undefined && options.credentialRpmCap > 0
        ? Math.floor(options.credentialRpmCap)
        : undefined;
    this.getEnv = options?.getEnv ?? (() => process.env);
    this.clock = options?.clock ?? (() => Date.now());
    this.maxTrackedBuckets = Math.max(100, options?.maxTrackedBuckets ?? 10_000);
    this.liveOverrides = options?.liveOverrides;
    this.testOverrides = options?.testOverrides;
  }

  private trackPendingOp<T>(promise: Promise<T>): Promise<T> {
    const tracked = promise.then(
      () => undefined,
      () => undefined
    );
    this.pendingBackendOps.add(tracked);
    void tracked.finally(() => {
      this.pendingBackendOps.delete(tracked);
    });
    return promise;
  }

  public getPendingWorkCount(): number {
    const backendPending =
      this.backend && typeof this.backend.getPendingWorkCount === 'function'
        ? this.backend.getPendingWorkCount()
        : 0;
    return Math.max(this.pendingBackendOps.size, backendPending);
  }

  public async waitForPendingWork(): Promise<void> {
    while (this.pendingBackendOps.size > 0) {
      await Promise.allSettled(Array.from(this.pendingBackendOps));
    }
  }

  public async close(): Promise<void> {
    if (this.closePromise) {
      return this.closePromise;
    }
    this.closed = true;
    this.stopCleanupLoop();
    this.closePromise = Promise.resolve().then(async () => {
      await this.waitForPendingWork();
      if (this.backend && typeof this.backend.close === 'function') {
        await this.backend.close();
      }
    });
    return this.closePromise;
  }

  public stopCleanupLoop(): void {
    this.backend?.stopBucketCleanupLoop?.();
  }

  private requiresDistributedBackend(): boolean {
    if (this.explicitRequireDistributed !== undefined) {
      return this.explicitRequireDistributed;
    }
    return this.getEnv().NODE_ENV === 'production';
  }

  public getBackendInfo(): TenantRateLimitBackendInfo {
    if (this.backend) {
      return this.backend.getBackendInfo();
    }
    return {
      kind: 'memory',
      distributed: false,
      distributedEnforcementStatus: 'PENDING_SHARED_BACKEND',
    };
  }

  public getBackend(): TenantRateLimitBackend | null {
    return this.backend;
  }

  public async healthCheck(): Promise<TenantRateLimitBackendHealth> {
    const info = this.getBackendInfo();
    if (!this.backend) {
      if (this.requiresDistributedBackend()) {
        return {
          ...info,
          healthy: false,
          reason: 'Distributed rate-limit backend is required in production but not configured.',
        };
      }
      return { ...info, healthy: true };
    }
    if (!this.backend.healthCheck) {
      return { ...info, healthy: true };
    }
    try {
      const ok = await withBackendTimeout(
        () => this.backend!.healthCheck!(),
        this.backendTimeoutMs
      );
      return ok
        ? { ...info, healthy: true }
        : { ...info, healthy: false, reason: 'Shared rate-limit backend reported unhealthy.' };
    } catch (err) {
      return {
        ...info,
        healthy: false,
        reason:
          err instanceof ServiceUnavailableError && err.code === 'API_RATE_LIMIT_BACKEND_TIMEOUT'
            ? 'Shared rate-limit backend health check timed out.'
            : 'Shared rate-limit backend health check failed.',
      };
    }
  }

  private evictIfNeeded(): void {
    if (this.buckets.size < this.maxTrackedBuckets) return;
    let oldestKey: string | null = null;
    let oldestMs = Infinity;
    for (const [key, bucket] of this.buckets.entries()) {
      if (bucket.inFlight === 0 && bucket.lastSeenMs < oldestMs) {
        oldestMs = bucket.lastSeenMs;
        oldestKey = key;
      }
    }
    if (oldestKey) {
      this.buckets.delete(oldestKey);
    }
  }

  public async checkAndAcquireAsync(
    principal: ApiCredentialPrincipal
  ): Promise<TenantRateLimitDecision> {
    if (this.closed) {
      throw new ServiceUnavailableError(
        'Rate-limit backend has been shut down; request rejected to fail closed.',
        { code: 'API_RATE_LIMIT_BACKEND_UNAVAILABLE' }
      );
    }
    if (!this.backend) {
      if (this.requiresDistributedBackend()) {
        throw new ServiceUnavailableError(
          'Distributed rate-limit backend is required in production; request rejected to fail closed.',
          { code: 'API_RATE_LIMIT_BACKEND_UNAVAILABLE' }
        );
      }
      return this.checkAndAcquire(principal);
    }

    const nowMs = this.clock();
    const bucketKey = `${principal.organizationId}:${principal.environment}`;
    const overrides =
      principal.environment === 'test' ? this.testOverrides : this.liveOverrides;
    const limits = resolveEffectiveLimits(principal, overrides);
    const abortController = new AbortController();
    const context: TenantRateLimitAcquireContext = {
      organizationId: principal.organizationId,
      environment: principal.environment,
      credentialId: principal.credentialId,
      ...(this.credentialRpmCap !== undefined
        ? { credentialRpmLimit: Math.min(limits.rpm, this.credentialRpmCap) }
        : {}),
      signal: abortController.signal,
    };

    const safeTimeout = Math.max(25, Math.min(Math.floor(this.backendTimeoutMs), 30_000));
    let outerTimedOut = false;
    let timer: NodeJS.Timeout | undefined;
    const trackRelease = (p: Promise<void>) => {
      void this.trackPendingOp(p);
    };
    const backendPromise = this.trackPendingOp(
      Promise.resolve().then(() =>
        this.backend!.checkAndAcquire(bucketKey, limits, nowMs, context)
      )
    );

    // Guarantee any late-resolving decision after caller timeout immediately releases its lease.
    void backendPromise.then(
      (lateDecision) => {
        if (outerTimedOut && lateDecision?.allowed) {
          void wrapSafeRelease(lateDecision.release, trackRelease)();
        }
      },
      () => {
        // Swallow rejected backend promise here; main race handles caller error propagation.
      }
    );

    try {
      const decision = await Promise.race([
        backendPromise,
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => {
            outerTimedOut = true;
            const timeoutErr = new ServiceUnavailableError(
              'Rate-limit backend timed out; request rejected to fail closed.',
              { code: 'API_RATE_LIMIT_BACKEND_TIMEOUT' }
            );
            abortController.abort(timeoutErr);
            reject(timeoutErr);
          }, safeTimeout);
          timer.unref?.();
        }),
      ]);
      return {
        ...decision,
        release: wrapSafeRelease(decision.release, trackRelease),
      };
    } catch (err) {
      if (err instanceof ServiceUnavailableError) {
        throw err;
      }
      // Fail closed without exposing raw backend error text or secrets.
      throw new ServiceUnavailableError(
        'Rate-limit backend unavailable; request rejected to fail closed.',
        { code: 'API_RATE_LIMIT_BACKEND_UNAVAILABLE' }
      );
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  public checkAndAcquire(principal: ApiCredentialPrincipal): TenantRateLimitDecision {
    const nowMs = this.clock();
    const bucketKey = `${principal.organizationId}:${principal.environment}`;
    const overrides =
      principal.environment === 'test' ? this.testOverrides : this.liveOverrides;
    const limits = resolveEffectiveLimits(principal, overrides);
    const today = utcDayKey(nowMs);

    let bucket = this.buckets.get(bucketKey);
    if (!bucket) {
      this.evictIfNeeded();
      bucket = {
        minuteWindowStartMs: nowMs,
        minuteCount: 0,
        burstWindowStartMs: nowMs,
        burstCount: 0,
        dayKey: today,
        dailyCount: 0,
        inFlight: 0,
        lastSeenMs: nowMs,
      };
      this.buckets.set(bucketKey, bucket);
    }

    bucket.lastSeenMs = nowMs;

    if (nowMs - bucket.minuteWindowStartMs >= 60_000) {
      bucket.minuteWindowStartMs = nowMs;
      bucket.minuteCount = 0;
    }
    if (nowMs - bucket.burstWindowStartMs >= 10_000) {
      bucket.burstWindowStartMs = nowMs;
      bucket.burstCount = 0;
    }
    if (bucket.dayKey !== today) {
      bucket.dayKey = today;
      bucket.dailyCount = 0;
    }

    const noop = () => {};

    if (bucket.dailyCount >= limits.dailyQuota) {
      const resetMs = nextUtcMidnightMs(nowMs);
      return {
        allowed: false,
        reason: 'daily_quota_exceeded',
        limit: limits.dailyQuota,
        remaining: 0,
        resetAtIso: new Date(resetMs).toISOString(),
        retryAfterSec: Math.max(1, Math.ceil((resetMs - nowMs) / 1000)),
        release: noop,
      };
    }

    if (bucket.minuteCount >= limits.rpm) {
      const resetMs = bucket.minuteWindowStartMs + 60_000;
      return {
        allowed: false,
        reason: 'rpm_exceeded',
        limit: limits.rpm,
        remaining: 0,
        resetAtIso: new Date(resetMs).toISOString(),
        retryAfterSec: Math.max(1, Math.ceil((resetMs - nowMs) / 1000)),
        release: noop,
      };
    }

    if (bucket.burstCount >= limits.burst) {
      const resetMs = bucket.burstWindowStartMs + 10_000;
      return {
        allowed: false,
        reason: 'burst_exceeded',
        limit: limits.burst,
        remaining: 0,
        resetAtIso: new Date(resetMs).toISOString(),
        retryAfterSec: Math.max(1, Math.ceil((resetMs - nowMs) / 1000)),
        release: noop,
      };
    }

    if (bucket.inFlight >= limits.concurrency) {
      return {
        allowed: false,
        reason: 'concurrency_exceeded',
        limit: limits.concurrency,
        remaining: 0,
        resetAtIso: new Date(nowMs + 2_000).toISOString(),
        retryAfterSec: 2,
        release: noop,
      };
    }

    const credCap =
      this.credentialRpmCap !== undefined
        ? Math.min(limits.rpm, this.credentialRpmCap)
        : undefined;
    let credBucket: { windowStartMs: number; count: number } | undefined;
    if (credCap !== undefined) {
      const credKey = `${principal.credentialId}:${principal.environment}`;
      credBucket = this.credentialMinuteBuckets.get(credKey);
      if (!credBucket) {
        if (this.credentialMinuteBuckets.size >= this.maxTrackedBuckets) {
          for (const [k, v] of this.credentialMinuteBuckets.entries()) {
            if (nowMs - v.windowStartMs >= 60_000) {
              this.credentialMinuteBuckets.delete(k);
            }
          }
          if (this.credentialMinuteBuckets.size >= this.maxTrackedBuckets) {
            const oldestKey = this.credentialMinuteBuckets.keys().next().value;
            if (oldestKey !== undefined) this.credentialMinuteBuckets.delete(oldestKey);
          }
        }
        credBucket = { windowStartMs: nowMs, count: 0 };
        this.credentialMinuteBuckets.set(credKey, credBucket);
      } else if (nowMs - credBucket.windowStartMs >= 60_000) {
        credBucket.windowStartMs = nowMs;
        credBucket.count = 0;
      }
      if (credBucket.count >= credCap) {
        const resetMs = credBucket.windowStartMs + 60_000;
        return {
          allowed: false,
          reason: 'rpm_exceeded',
          limit: credCap,
          remaining: 0,
          resetAtIso: new Date(resetMs).toISOString(),
          retryAfterSec: Math.max(1, Math.ceil((resetMs - nowMs) / 1000)),
          release: noop,
        };
      }
    }

    bucket.minuteCount += 1;
    bucket.burstCount += 1;
    bucket.dailyCount += 1;
    bucket.inFlight += 1;
    if (credBucket) {
      credBucket.count += 1;
    }

    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      bucket!.inFlight = Math.max(0, bucket!.inFlight - 1);
    };

    const resetMs = bucket.minuteWindowStartMs + 60_000;
    return {
      allowed: true,
      limit: limits.rpm,
      remaining: Math.max(0, limits.rpm - bucket.minuteCount),
      resetAtIso: new Date(resetMs).toISOString(),
      retryAfterSec: 0,
      release,
    };
  }

  public middleware(
    fallbackMiddleware?: (req: Request, res: Response, next: NextFunction) => void,
    options?: { onReleaseTriggered?: () => void }
  ) {
    return (req: Request, res: Response, next: NextFunction): void => {
      const ctx = getRequestContext(req);
      const principal = ctx?.apiPrincipal;
      if (!principal) {
        if (fallbackMiddleware) {
          fallbackMiddleware(req, res, next);
          return;
        }
        next();
        return;
      }

      const handleDecision = (decision: TenantRateLimitDecision): void => {
        const isClosed = Boolean(res.writableEnded || res.destroyed || res.closed);
        if (isClosed) {
          if (decision.allowed) {
            decision.release();
            options?.onReleaseTriggered?.();
          }
          return;
        }

        if (!res.headersSent) {
          res.setHeader('X-VERIQ-RateLimit-Limit', String(decision.limit));
          res.setHeader('X-VERIQ-RateLimit-Remaining', String(decision.remaining));
          res.setHeader('X-VERIQ-RateLimit-Reset', decision.resetAtIso);
        }

        if (!decision.allowed) {
          const message =
            decision.reason === 'daily_quota_exceeded'
              ? 'Organization daily API quota exceeded.'
              : decision.reason === 'concurrency_exceeded'
                ? 'Organization concurrent request limit exceeded.'
                : decision.reason === 'burst_exceeded'
                  ? 'Organization burst rate limit exceeded.'
                  : 'Organization requests-per-minute rate limit exceeded.';
          sendError(
            res,
            new RateLimitError(message, {
              code:
                decision.reason === 'daily_quota_exceeded'
                  ? 'API_DAILY_QUOTA_EXCEEDED'
                  : decision.reason === 'concurrency_exceeded'
                    ? 'API_CONCURRENCY_LIMIT_EXCEEDED'
                    : 'API_RATE_LIMIT_EXCEEDED',
              retryAfterSec: decision.retryAfterSec,
            }),
            { ctx }
          );
          return;
        }

        let cleaned = false;
        const cleanup = () => {
          if (cleaned) return;
          cleaned = true;
          decision.release();
          options?.onReleaseTriggered?.();
        };
        res.once('finish', cleanup);
        res.once('close', cleanup);
        next();
      };

      if (this.backend || this.requiresDistributedBackend()) {
        void this.checkAndAcquireAsync(principal).then(handleDecision, (err) => {
          if (!res.writableEnded && !res.destroyed && !res.closed && !res.headersSent) {
            sendError(res, err, { ctx });
          }
        });
        return;
      }

      handleDecision(this.checkAndAcquire(principal));
    };
  }
}

export interface ApiUsageEvent {
  /** Optional caller/request idempotency identifier preventing duplicate usage accounting. */
  eventIdempotencyKey?: string;
  organizationId: string;
  consumerId: string;
  credentialId: string;
  environment: ApiEnvironment;
  endpoint: string;
  method: string;
  statusCode: number;
  units: number;
  durationMs: number;
  timestamp: string;
}

export interface ApiUsageSummary {
  organizationId: string;
  environment: ApiEnvironment | 'all';
  totalRequests: number;
  totalUnits: number;
  errorCount: number;
  byEndpoint: Record<string, { requests: number; units: number; errors: number }>;
  byCredential?: Record<string, { requests: number; units: number; errors: number }>;
  lastRequestAt: string | null;
  billingStatus: 'PENDING';
}

/**
 * Contract for future shared/persistent usage aggregation backends.
 * Implementers MUST store only sanitized operational counters (never secrets or raw claims)
 * and enforce idempotency on `event.eventIdempotencyKey` when present.
 */
export interface ApiUsageMeterBackend {
  getBackendInfo(): TenantRateLimitBackendInfo;
  healthCheck?(): boolean | Promise<boolean>;
  getPendingWorkCount?(): number;
  record(event: ApiUsageEvent): void | Promise<void>;
  getSummary(
    organizationId: string,
    environment?: ApiEnvironment
  ): ApiUsageSummary | Promise<ApiUsageSummary>;
  close?(): void | Promise<void>;
}

export interface ApiUsageMeterOptions {
  maxEventsPerTenant?: number;
  /** Maximum number of recent idempotency keys retained in memory for duplicate suppression. */
  maxDedupeKeys?: number;
  onUsageEvent?: (event: ApiUsageEvent) => void | Promise<void>;
  backend?: ApiUsageMeterBackend;
}

/**
 * Privacy-preserving usage meter for external API consumers.
 *
 * Explicitly stores only non-sensitive operational counters (org/consumer/credential IDs,
 * environment, normalized route path, status code, units, duration, timestamp).
 * NEVER stores API secrets, HMAC digests, request bodies, or raw claim text.
 *
 * Note: Subscription billing / invoice export is intentionally PENDING and not fabricated here.
 */
export class ApiUsageMeter {
  private readonly summaries = new Map<
    string,
    {
      organizationId: string;
      environment: ApiEnvironment;
      totalRequests: number;
      totalUnits: number;
      errorCount: number;
      byEndpoint: Map<string, { requests: number; units: number; errors: number }>;
      byCredential: Map<string, { requests: number; units: number; errors: number }>;
      lastRequestAt: string | null;
    }
  >();
  private readonly seenIdempotencyKeys = new Set<string>();
  private readonly inFlightIdempotencyKeys = new Set<string>();
  private readonly idempotencyRing: string[] = [];
  private readonly maxDedupeKeys: number;
  private readonly onUsageEvent?: (event: ApiUsageEvent) => void | Promise<void>;
  private readonly backend: ApiUsageMeterBackend | null;
  private readonly pendingWrites = new Set<Promise<void>>();
  private failedWriteCount = 0;
  private closed = false;
  private closePromise: Promise<void> | null = null;

  constructor(options?: ApiUsageMeterOptions) {
    this.maxDedupeKeys = Math.max(100, Math.min(options?.maxDedupeKeys ?? 10_000, 100_000));
    this.onUsageEvent = options?.onUsageEvent;
    this.backend = options?.backend ?? null;
  }

  public getPendingWriteCount(): number {
    const backendPending =
      this.backend && typeof this.backend.getPendingWorkCount === 'function'
        ? this.backend.getPendingWorkCount()
        : 0;
    return Math.max(this.pendingWrites.size, backendPending);
  }

  public getFailedWriteCount(): number {
    return this.failedWriteCount;
  }

  public async waitForPendingWrites(): Promise<void> {
    while (this.pendingWrites.size > 0) {
      await Promise.allSettled(Array.from(this.pendingWrites));
    }
  }

  public async close(): Promise<void> {
    if (this.closePromise) {
      return this.closePromise;
    }
    this.closed = true;
    this.closePromise = Promise.resolve().then(async () => {
      await this.waitForPendingWrites();
      if (this.backend && typeof this.backend.close === 'function') {
        await this.backend.close();
      }
    });
    return this.closePromise;
  }

  public getBackendInfo(): TenantRateLimitBackendInfo {
    if (this.backend) {
      return this.backend.getBackendInfo();
    }
    return {
      kind: 'memory',
      distributed: false,
      distributedEnforcementStatus: 'PENDING_SHARED_BACKEND',
    };
  }

  public async healthCheck(): Promise<TenantRateLimitBackendHealth> {
    const info = this.getBackendInfo();
    if (!this.backend || !this.backend.healthCheck) {
      return { ...info, healthy: true };
    }
    try {
      const ok = await withBackendTimeout(
        () => this.backend!.healthCheck!(),
        DEFAULT_RATE_LIMIT_BACKEND_TIMEOUT_MS
      );
      return ok
        ? { ...info, healthy: true }
        : { ...info, healthy: false, reason: 'Shared usage-meter backend reported unhealthy.' };
    } catch {
      return {
        ...info,
        healthy: false,
        reason: 'Shared usage-meter backend health check failed.',
      };
    }
  }

  private rememberIdempotencyKey(scopedKey: string): boolean {
    if (this.seenIdempotencyKeys.has(scopedKey)) {
      return false;
    }
    this.seenIdempotencyKeys.add(scopedKey);
    this.idempotencyRing.push(scopedKey);
    if (this.idempotencyRing.length > this.maxDedupeKeys) {
      const evicted = this.idempotencyRing.shift();
      if (evicted) this.seenIdempotencyKeys.delete(evicted);
    }
    return true;
  }

  public record(input: {
    principal: ApiCredentialPrincipal;
    endpoint: string;
    method: string;
    statusCode: number;
    units?: number;
    durationMs: number;
    timestamp?: string;
    eventIdempotencyKey?: string;
  }): boolean {
    if (this.closed) {
      return false;
    }
    const rawIdemKey = normalizeUsageEventIdempotencyKey(input.eventIdempotencyKey);
    const scopedIdem = rawIdemKey
      ? `${input.principal.organizationId}:${input.principal.environment}:${rawIdemKey}`
      : '';
    if (scopedIdem) {
      if (
        this.seenIdempotencyKeys.has(scopedIdem) ||
        this.inFlightIdempotencyKeys.has(scopedIdem)
      ) {
        return false;
      }
      if (this.backend) {
        // Reserve only while durable write is in flight; promote to seenIdempotencyKeys
        // strictly after backend.record() resolves so transient DB failures remain retryable.
        this.inFlightIdempotencyKeys.add(scopedIdem);
      } else {
        this.rememberIdempotencyKey(scopedIdem);
      }
    }

    const cleanEndpoint = String(input.endpoint || '/')
      .split('?')[0]
      .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '/:id')
      .slice(0, 128);
    const units = Math.max(0, Math.floor(input.units ?? 1));
    const timestamp = input.timestamp ?? new Date().toISOString();
    const key = `${input.principal.organizationId}:${input.principal.environment}`;

    let bucket = this.summaries.get(key);
    if (!bucket) {
      bucket = {
        organizationId: input.principal.organizationId,
        environment: input.principal.environment,
        totalRequests: 0,
        totalUnits: 0,
        errorCount: 0,
        byEndpoint: new Map(),
        byCredential: new Map(),
        lastRequestAt: null,
      };
      this.summaries.set(key, bucket);
    }

    if (!this.backend) {
      bucket.totalRequests += 1;
      bucket.totalUnits += units;
      if (input.statusCode >= 400) {
        bucket.errorCount += 1;
      }
      bucket.lastRequestAt = timestamp;

      const epEntry = bucket.byEndpoint.get(cleanEndpoint) ?? {
        requests: 0,
        units: 0,
        errors: 0,
      };
      epEntry.requests += 1;
      epEntry.units += units;
      if (input.statusCode >= 400) {
        epEntry.errors += 1;
      }
      bucket.byEndpoint.set(cleanEndpoint, epEntry);

      const credEntry = bucket.byCredential.get(input.principal.credentialId) ?? {
        requests: 0,
        units: 0,
        errors: 0,
      };
      credEntry.requests += 1;
      credEntry.units += units;
      if (input.statusCode >= 400) {
        credEntry.errors += 1;
      }
      bucket.byCredential.set(input.principal.credentialId, credEntry);
    }

    if (this.backend || this.onUsageEvent) {
      const event: ApiUsageEvent = {
        ...(rawIdemKey ? { eventIdempotencyKey: rawIdemKey } : {}),
        organizationId: input.principal.organizationId,
        consumerId: input.principal.consumerId,
        credentialId: input.principal.credentialId,
        environment: input.principal.environment,
        endpoint: cleanEndpoint,
        method: String(input.method || 'GET').toUpperCase(),
        statusCode: input.statusCode,
        units,
        durationMs: Math.max(0, Math.floor(input.durationMs)),
        timestamp,
      };
      if (this.backend) {
        const recordLocalSuccess = () => {
          if (scopedIdem) {
            this.inFlightIdempotencyKeys.delete(scopedIdem);
            this.rememberIdempotencyKey(scopedIdem);
          }
          bucket!.totalRequests += 1;
          bucket!.totalUnits += units;
          if (input.statusCode >= 400) {
            bucket!.errorCount += 1;
          }
          bucket!.lastRequestAt = timestamp;

          const epEntry = bucket!.byEndpoint.get(cleanEndpoint) ?? {
            requests: 0,
            units: 0,
            errors: 0,
          };
          epEntry.requests += 1;
          epEntry.units += units;
          if (input.statusCode >= 400) {
            epEntry.errors += 1;
          }
          bucket!.byEndpoint.set(cleanEndpoint, epEntry);

          const credEntry = bucket!.byCredential.get(input.principal.credentialId) ?? {
            requests: 0,
            units: 0,
            errors: 0,
          };
          credEntry.requests += 1;
          credEntry.units += units;
          if (input.statusCode >= 400) {
            credEntry.errors += 1;
          }
          bucket!.byCredential.set(input.principal.credentialId, credEntry);
        };

        try {
          const writeOp = Promise.resolve(this.backend.record(event)).then(
            () => {
              recordLocalSuccess();
            },
            () => {
              this.failedWriteCount += 1;
              if (scopedIdem) {
                this.inFlightIdempotencyKeys.delete(scopedIdem);
              }
              // Never break API responses on usage backend errors; key stays retryable.
            }
          );
          this.pendingWrites.add(writeOp);
          void writeOp.finally(() => {
            this.pendingWrites.delete(writeOp);
          });
        } catch {
          this.failedWriteCount += 1;
          if (scopedIdem) {
            this.inFlightIdempotencyKeys.delete(scopedIdem);
          }
          // Never break API responses on synchronous usage backend errors; key stays retryable.
        }
      }
      if (this.onUsageEvent) {
        try {
          const hookOp = Promise.resolve(this.onUsageEvent(event)).catch(() => {
            // Never break API responses on usage hook errors
          });
          this.pendingWrites.add(hookOp);
          void hookOp.finally(() => {
            this.pendingWrites.delete(hookOp);
          });
        } catch {
          // Never break API responses on synchronous usage hook errors
        }
      }
    }
    return true;
  }

  public async getSummaryAsync(
    organizationId: string,
    environment?: ApiEnvironment
  ): Promise<ApiUsageSummary> {
    if (this.backend) {
      return await this.backend.getSummary(organizationId, environment);
    }
    return this.getSummary(organizationId, environment);
  }

  public getSummary(
    organizationId: string,
    environment?: ApiEnvironment
  ): ApiUsageSummary {
    const cleanOrgId = organizationId.trim().toLowerCase();
    const envs: ApiEnvironment[] = environment ? [environment] : ['live', 'test'];
    let totalRequests = 0;
    let totalUnits = 0;
    let errorCount = 0;
    let lastRequestAt: string | null = null;
    const byEndpoint: Record<string, { requests: number; units: number; errors: number }> = {};
    const byCredential: Record<string, { requests: number; units: number; errors: number }> = {};

    for (const env of envs) {
      const bucket = this.summaries.get(`${cleanOrgId}:${env}`);
      if (!bucket) continue;
      totalRequests += bucket.totalRequests;
      totalUnits += bucket.totalUnits;
      errorCount += bucket.errorCount;
      if (bucket.lastRequestAt && (!lastRequestAt || bucket.lastRequestAt > lastRequestAt)) {
        lastRequestAt = bucket.lastRequestAt;
      }
      for (const [ep, stats] of bucket.byEndpoint.entries()) {
        const existing = byEndpoint[ep] ?? { requests: 0, units: 0, errors: 0 };
        existing.requests += stats.requests;
        existing.units += stats.units;
        existing.errors += stats.errors;
        byEndpoint[ep] = existing;
      }
      for (const [credId, stats] of bucket.byCredential.entries()) {
        const existing = byCredential[credId] ?? { requests: 0, units: 0, errors: 0 };
        existing.requests += stats.requests;
        existing.units += stats.units;
        existing.errors += stats.errors;
        byCredential[credId] = existing;
      }
    }

    return {
      organizationId: cleanOrgId,
      environment: environment ?? 'all',
      totalRequests,
      totalUnits,
      errorCount,
      byEndpoint,
      byCredential,
      lastRequestAt,
      billingStatus: 'PENDING',
    };
  }
}

export function createTenantRateLimiter(options?: TenantRateLimiterOptions): TenantRateLimiter {
  return new TenantRateLimiter(options);
}

export function createApiUsageMeter(options?: ApiUsageMeterOptions): ApiUsageMeter {
  return new ApiUsageMeter(options);
}
