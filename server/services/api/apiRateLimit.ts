import type { NextFunction, Request, Response } from 'express';
import type { ApiCredentialPrincipal, ApiEnvironment } from './apiAuth.js';
import { RateLimitError } from './apiError.js';
import { sendError } from './apiResponse.js';
import { getRequestContext } from './requestContext.js';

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

/**
 * Contract for atomic tenant/environment rate-limit enforcement backends.
 *
 * A future shared backend (e.g., PostgreSQL advisory/counter table or approved Redis/Lua
 * script) MUST implement `checkAndAcquire` atomically across all app instances keyed by
 * `${organizationId}:${environment}`. Until a shared backend is approved, configured, and
 * integration-tested across multiple instances, the default in-memory backend reports
 * `distributed: false` and `distributedEnforcementStatus: 'PENDING_SHARED_BACKEND'`.
 */
export interface TenantRateLimitBackend {
  getBackendInfo(): TenantRateLimitBackendInfo;
  checkAndAcquire(
    bucketKey: string,
    limits: EffectiveTenantLimits,
    nowMs: number
  ): TenantRateLimitDecision | Promise<TenantRateLimitDecision>;
}

export interface TenantRateLimiterOptions {
  clock?: () => number;
  maxTrackedBuckets?: number;
  liveOverrides?: TenantEnvironmentPolicyOverrides;
  testOverrides?: TenantEnvironmentPolicyOverrides;
  /** Optional custom shared backend implementing atomic quota enforcement. */
  backend?: TenantRateLimitBackend;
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
  private readonly backend: TenantRateLimitBackend | null;
  private readonly clock: () => number;
  private readonly maxTrackedBuckets: number;
  private readonly liveOverrides?: TenantEnvironmentPolicyOverrides;
  private readonly testOverrides?: TenantEnvironmentPolicyOverrides;

  constructor(options?: TenantRateLimiterOptions) {
    this.backend = options?.backend ?? null;
    this.clock = options?.clock ?? (() => Date.now());
    this.maxTrackedBuckets = Math.max(100, options?.maxTrackedBuckets ?? 10_000);
    this.liveOverrides = options?.liveOverrides;
    this.testOverrides = options?.testOverrides;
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
    if (this.backend) {
      const nowMs = this.clock();
      const bucketKey = `${principal.organizationId}:${principal.environment}`;
      const overrides =
        principal.environment === 'test' ? this.testOverrides : this.liveOverrides;
      const limits = resolveEffectiveLimits(principal, overrides);
      return await this.backend.checkAndAcquire(bucketKey, limits, nowMs);
    }
    return this.checkAndAcquire(principal);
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

    bucket.minuteCount += 1;
    bucket.burstCount += 1;
    bucket.dailyCount += 1;
    bucket.inFlight += 1;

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

  public middleware(fallbackMiddleware?: (req: Request, res: Response, next: NextFunction) => void) {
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
        res.setHeader('X-VERIQ-RateLimit-Limit', String(decision.limit));
        res.setHeader('X-VERIQ-RateLimit-Remaining', String(decision.remaining));
        res.setHeader('X-VERIQ-RateLimit-Reset', decision.resetAtIso);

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

        const cleanup = () => decision.release();
        res.once('finish', cleanup);
        res.once('close', cleanup);
        next();
      };

      if (this.backend) {
        void this.checkAndAcquireAsync(principal).then(handleDecision, (err) => {
          sendError(res, err, { ctx });
        });
        return;
      }

      handleDecision(this.checkAndAcquire(principal));
    };
  }
}

export interface ApiUsageEvent {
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
  lastRequestAt: string | null;
  billingStatus: 'PENDING';
}

/**
 * Contract for future shared/persistent usage aggregation backends.
 * Implementers MUST store only sanitized operational counters (never secrets or raw claims).
 */
export interface ApiUsageMeterBackend {
  getBackendInfo(): TenantRateLimitBackendInfo;
  record(event: ApiUsageEvent): void | Promise<void>;
  getSummary(
    organizationId: string,
    environment?: ApiEnvironment
  ): ApiUsageSummary | Promise<ApiUsageSummary>;
}

export interface ApiUsageMeterOptions {
  maxEventsPerTenant?: number;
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
      lastRequestAt: string | null;
    }
  >();
  private readonly onUsageEvent?: (event: ApiUsageEvent) => void | Promise<void>;
  private readonly backend: ApiUsageMeterBackend | null;

  constructor(options?: ApiUsageMeterOptions) {
    this.onUsageEvent = options?.onUsageEvent;
    this.backend = options?.backend ?? null;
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

  public record(input: {
    principal: ApiCredentialPrincipal;
    endpoint: string;
    method: string;
    statusCode: number;
    units?: number;
    durationMs: number;
    timestamp?: string;
  }): void {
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
        lastRequestAt: null,
      };
      this.summaries.set(key, bucket);
    }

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

    if (this.backend || this.onUsageEvent) {
      const event: ApiUsageEvent = {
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
        try {
          void Promise.resolve(this.backend.record(event)).catch(() => {
            // Never break API responses on usage backend errors
          });
        } catch {
          // Never break API responses on synchronous usage backend errors
        }
      }
      if (this.onUsageEvent) {
        try {
          void Promise.resolve(this.onUsageEvent(event)).catch(() => {
            // Never break API responses on usage hook errors
          });
        } catch {
          // Never break API responses on synchronous usage hook errors
        }
      }
    }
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
    }

    return {
      organizationId: cleanOrgId,
      environment: environment ?? 'all',
      totalRequests,
      totalUnits,
      errorCount,
      byEndpoint,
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
