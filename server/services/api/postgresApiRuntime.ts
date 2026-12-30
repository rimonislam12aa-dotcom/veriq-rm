import type { QueryResultRow } from 'pg';
import { DatabaseNotConfiguredError } from '../../phase2Db.js';
import { PostgresNodeAdapter, SAFE_DOMAIN_TRANSACTION_ERROR } from '../../postgresAdapter.js';
import { assertValidUuid, generateUuidV7, isValidUuid } from '../idGenerator.js';
import type { ApiEnvironment } from './apiAuth.js';
import { ServiceUnavailableError } from './apiError.js';
import {
  normalizeUsageEventIdempotencyKey,
  type ApiUsageEvent,
  type ApiUsageMeterBackend,
  type ApiUsageSummary,
  type EffectiveTenantLimits,
  type TenantRateLimitAcquireContext,
  type TenantRateLimitBackend,
  type TenantRateLimitBackendInfo,
  type TenantRateLimitDecision,
} from './apiRateLimit.js';
import {
  ApiGatewayRoleError,
  FORBIDDEN_API_GATEWAY_DB_ROLES,
  resolveApiGatewayDsn,
  resolveApiGatewayRequiredDbRole,
  verifyPostgresGatewayRoleIdentity,
} from './apiTenantStore.js';

export type PgRuntimeErrorCategory =
  | 'not_configured'
  | 'role_mismatch'
  | 'timeout'
  | 'connection_unavailable'
  | 'permission_denied'
  | 'schema_missing'
  | 'constraint_violation'
  | 'query_failed';

export type PgRuntimeDbStatus =
  | 'connected'
  | 'unconfigured'
  | 'unavailable'
  | 'timeout'
  | 'role_mismatch'
  | 'error';

export interface PgRuntimeHealthReport {
  configured: boolean;
  healthy: boolean;
  dbStatus: PgRuntimeDbStatus;
  distributedEnforcementStatus: 'ACTIVE_SHARED_BACKEND' | 'PENDING_SHARED_BACKEND';
  lastSuccessfulOperationAt: string | null;
  errorCategory: PgRuntimeErrorCategory | null;
  reason?: string;
}

export interface PostgresQueryExecutor {
  query<T extends QueryResultRow = Record<string, unknown>>(
    text: string,
    params?: unknown[]
  ): Promise<{ rows: T[]; rowCount?: number | null }>;
  transaction?<T>(
    callback: (client: {
      query<R extends QueryResultRow = Record<string, unknown>>(
        text: string,
        params?: unknown[]
      ): Promise<{ rows: R[]; rowCount?: number | null }>;
    }) => Promise<T>
  ): Promise<T>;
}

export interface PostgresApiRuntimeBackendOptions {
  /**
   * Optional pre-built least-privilege gateway adapter (for DI/offline tests).
   * MUST belong to `veriq_api_gateway` in production — never pass control-plane
   * or generic DATABASE_URL adapters here.
   */
  adapter?: PostgresQueryExecutor;
  /**
   * Verify `SELECT current_user, session_user` against the expected gateway role.
   * Defaults to `true` when constructed from VERIQ_API_GATEWAY_DATABASE_URL env config,
   * and `false` when a mock adapter is injected directly.
   */
  enforceGatewayRoleVerification?: boolean;
  expectedGatewayRole?: string;
  /** Bounded query execution timeout in milliseconds (default: 2000ms, range 25..15000ms). */
  queryTimeoutMs?: number;
  /** Lease TTL in milliseconds for api_concurrency_leases (default: 30000ms). */
  leaseTtlMs?: number;
  /** Max expired leases removed per tenant/env during acquire cleanup (default: 25). */
  expiredLeaseCleanupLimit?: number;
  /** Optional sanitized instance/owner identifier written to api_concurrency_leases.lease_owner. */
  leaseOwner?: string;
  getEnv?: () => NodeJS.ProcessEnv;
}

const DEFAULT_QUERY_TIMEOUT_MS = 2000;
const MIN_QUERY_TIMEOUT_MS = 25;
const MAX_QUERY_TIMEOUT_MS = 15_000;
const DEFAULT_LEASE_TTL_MS = 30_000;
const DEFAULT_EXPIRED_LEASE_CLEANUP_LIMIT = 25;
const SAFE_PG_ROLE_RE = /^[a-z_][a-z0-9_]{0,62}$/;
const SAFE_HTTP_METHOD_RE = /^[A-Z]{3,10}$/;
const PG_SQLSTATE_RE = /^[0-9A-Z]{5}$/;

class RateLimitBucketRejectedError extends Error {
  public readonly [SAFE_DOMAIN_TRANSACTION_ERROR] = true as const;
  public readonly decision: Omit<TenantRateLimitDecision, 'release'>;
  constructor(decision: Omit<TenantRateLimitDecision, 'release'>) {
    super('rate_limit_bucket_rejected');
    this.name = 'RateLimitBucketRejectedError';
    this.decision = decision;
  }
}

function clampInt(val: number | undefined, fallback: number, min: number, max: number): number {
  if (val === undefined || !Number.isFinite(val)) return fallback;
  return Math.max(min, Math.min(Math.floor(val), max));
}

function extractSqlState(err: unknown): string | null {
  if (!err || typeof err !== 'object') return null;
  try {
    const code = (err as { code?: unknown }).code;
    return typeof code === 'string' && PG_SQLSTATE_RE.test(code) ? code : null;
  } catch {
    return null;
  }
}

function isTimeoutError(err: unknown): boolean {
  if (err instanceof ServiceUnavailableError && err.code === 'API_RATE_LIMIT_BACKEND_TIMEOUT') {
    return true;
  }
  const code = extractSqlState(err);
  if (code === '57014') return true; // query_canceled / statement_timeout
  if (err && typeof err === 'object') {
    const rawCode = (err as { code?: unknown }).code;
    if (rawCode === 'ETIMEDOUT' || rawCode === 'API_PG_QUERY_TIMEOUT') return true;
  }
  return false;
}

export function classifyPgRuntimeError(err: unknown): {
  category: PgRuntimeErrorCategory;
  dbStatus: PgRuntimeDbStatus;
  safeReason: string;
} {
  if (err instanceof DatabaseNotConfiguredError) {
    return {
      category: 'not_configured',
      dbStatus: 'unconfigured',
      safeReason: 'Dedicated API gateway PostgreSQL connection is not configured.',
    };
  }
  if (err instanceof ApiGatewayRoleError) {
    return {
      category: 'role_mismatch',
      dbStatus: 'role_mismatch',
      safeReason: 'API gateway PostgreSQL role verification failed.',
    };
  }
  if (isTimeoutError(err)) {
    return {
      category: 'timeout',
      dbStatus: 'timeout',
      safeReason: 'API gateway PostgreSQL query timed out.',
    };
  }
  const sqlState = extractSqlState(err);
  if (sqlState === '42501') {
    return {
      category: 'permission_denied',
      dbStatus: 'error',
      safeReason: 'API gateway PostgreSQL role lacks required table privilege.',
    };
  }
  if (sqlState === '42P01' || sqlState === '42703') {
    return {
      category: 'schema_missing',
      dbStatus: 'error',
      safeReason: 'Required migration 013 schema objects are missing.',
    };
  }
  if (sqlState && sqlState.startsWith('23')) {
    return {
      category: 'constraint_violation',
      dbStatus: 'error',
      safeReason: 'Database constraint rejected the runtime operation.',
    };
  }
  if (sqlState && sqlState.startsWith('08')) {
    return {
      category: 'connection_unavailable',
      dbStatus: 'unavailable',
      safeReason: 'API gateway PostgreSQL database connection is unavailable.',
    };
  }
  const rawCode =
    err && typeof err === 'object' ? (err as { code?: unknown }).code : undefined;
  if (
    rawCode === 'ECONNREFUSED' ||
    rawCode === 'ENOTFOUND' ||
    rawCode === 'ECONNRESET' ||
    rawCode === 'EHOSTUNREACH'
  ) {
    return {
      category: 'connection_unavailable',
      dbStatus: 'unavailable',
      safeReason: 'API gateway PostgreSQL database connection is unavailable.',
    };
  }
  return {
    category: 'query_failed',
    dbStatus: 'unavailable',
    safeReason: 'API gateway PostgreSQL operation failed.',
  };
}

async function withQueryTimeout<T>(
  operation: () => Promise<T>,
  timeoutMs: number
): Promise<T> {
  const safeTimeout = clampInt(
    timeoutMs,
    DEFAULT_QUERY_TIMEOUT_MS,
    MIN_QUERY_TIMEOUT_MS,
    MAX_QUERY_TIMEOUT_MS
  );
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

function parseBucketKeyScope(
  bucketKey: string,
  context?: TenantRateLimitAcquireContext
): { organizationId: string; environment: ApiEnvironment; credentialId: string | null } {
  if (context) {
    const organizationId = assertValidUuid(context.organizationId, 'organizationId');
    const environment: ApiEnvironment = context.environment === 'test' ? 'test' : 'live';
    const credentialId = isValidUuid(context.credentialId)
      ? context.credentialId.trim().toLowerCase()
      : null;
    return { organizationId, environment, credentialId };
  }
  const [rawOrg, rawEnv] = String(bucketKey ?? '').split(':');
  const organizationId = assertValidUuid(rawOrg, 'organizationId');
  if (rawEnv !== 'live' && rawEnv !== 'test') {
    throw new ServiceUnavailableError(
      'Invalid rate-limit bucket environment; request rejected to fail closed.',
      { code: 'API_RATE_LIMIT_BACKEND_UNAVAILABLE' }
    );
  }
  return { organizationId, environment: rawEnv, credentialId: null };
}

function floorWindowStartMs(nowMs: number, kind: 'rpm' | 'burst' | 'daily' | 'credential_rpm'): {
  windowStartMs: number;
  windowEndMs: number;
} {
  if (kind === 'daily') {
    const d = new Date(nowMs);
    const start = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
    const end = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
    return { windowStartMs: start, windowEndMs: end };
  }
  const sizeMs = kind === 'burst' ? 10_000 : 60_000;
  const start = Math.floor(nowMs / sizeMs) * sizeMs;
  return { windowStartMs: start, windowEndMs: start + sizeMs };
}

function sanitizeLeaseOwner(raw: string | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const clean = raw.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 128);
  return clean || null;
}

function sanitizeEndpoint(raw: string): string {
  const cleaned = String(raw || '/')
    .split('?')[0]
    .split('#')[0]
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '/:id')
    .trim()
    .slice(0, 128);
  return cleaned || '/';
}

function sanitizeHttpMethod(raw: string): string {
  const upper = String(raw || 'GET').trim().toUpperCase();
  return SAFE_HTTP_METHOD_RE.test(upper) ? upper : 'GET';
}

function buildSafeUsageMetadata(event: ApiUsageEvent): Record<string, unknown> {
  // Strictly non-sensitive operational metadata only (never secrets, headers, bodies, or claims)
  return {
    endpoint: sanitizeEndpoint(event.endpoint),
    method: sanitizeHttpMethod(event.method),
    statusCode: Math.max(100, Math.min(599, Math.floor(event.statusCode))),
    durationMs: Math.max(0, Math.floor(event.durationMs)),
    billingStatus: 'PENDING',
  };
}

class GatewayAdapterResolver {
  private readonly injectedAdapter: PostgresQueryExecutor | null;
  private readonly enforceGatewayRoleVerification: boolean;
  private readonly explicitExpectedGatewayRole: string | null;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  protected readonly queryTimeoutMs: number;
  private ownedAdapter: PostgresNodeAdapter | null = null;
  private ownedDsn: string | null = null;
  private readonly retiredAdapters = new Set<Promise<void>>();
  private verifiedAdapterRef: PostgresQueryExecutor | null = null;
  protected isClosing = false;
  protected isClosed = false;
  private closePromise: Promise<void> | null = null;
  protected activeOperations = 0;
  private idleWaiters: Array<() => void> = [];
  protected lastSuccessfulOperationAt: string | null = null;
  protected lastErrorCategory: PgRuntimeErrorCategory | null = null;

  constructor(options?: PostgresApiRuntimeBackendOptions) {
    this.injectedAdapter = options?.adapter ?? null;
    this.enforceGatewayRoleVerification =
      options?.enforceGatewayRoleVerification ?? !options?.adapter;
    this.explicitExpectedGatewayRole = options?.expectedGatewayRole?.trim() || null;
    this.queryTimeoutMs = clampInt(
      options?.queryTimeoutMs,
      DEFAULT_QUERY_TIMEOUT_MS,
      MIN_QUERY_TIMEOUT_MS,
      MAX_QUERY_TIMEOUT_MS
    );
    this.getEnv = options?.getEnv ?? (() => process.env);
  }

  public getActiveOperationCount(): number {
    return this.activeOperations;
  }

  protected async waitForActiveOperations(): Promise<void> {
    if (this.activeOperations <= 0) {
      return;
    }
    await new Promise<void>((resolve) => {
      this.idleWaiters.push(resolve);
    });
  }

  protected async runTrackedOperation<T>(
    operation: () => Promise<T>,
    options?: { allowWhileClosing?: boolean }
  ): Promise<T> {
    if (this.isClosed || (this.isClosing && !options?.allowWhileClosing)) {
      throw new ServiceUnavailableError(
        'PostgreSQL API runtime backend has been shut down.',
        { code: 'API_RATE_LIMIT_BACKEND_UNAVAILABLE' }
      );
    }
    this.activeOperations += 1;
    try {
      return await operation();
    } finally {
      this.activeOperations = Math.max(0, this.activeOperations - 1);
      if (this.activeOperations === 0 && this.idleWaiters.length > 0) {
        const waiters = this.idleWaiters.splice(0, this.idleWaiters.length);
        for (const resolve of waiters) resolve();
      }
    }
  }

  private resolveDsn(): string | null {
    // STRICT ROLE SEPARATION: resolves VERIQ_API_GATEWAY_DATABASE_URL ONLY.
    // NEVER falls back to DATABASE_URL, PGHOST, or VERIQ_API_CONTROL_PLANE_DATABASE_URL.
    return resolveApiGatewayDsn(this.getEnv());
  }

  private resolveExpectedGatewayRole(): string {
    if (this.explicitExpectedGatewayRole) {
      if (
        !SAFE_PG_ROLE_RE.test(this.explicitExpectedGatewayRole) ||
        FORBIDDEN_API_GATEWAY_DB_ROLES.has(this.explicitExpectedGatewayRole)
      ) {
        throw new DatabaseNotConfiguredError(
          'Expected API gateway role is invalid or forbidden.'
        );
      }
      return this.explicitExpectedGatewayRole;
    }
    return resolveApiGatewayRequiredDbRole(this.getEnv());
  }

  public isConfigured(): boolean {
    if (this.isClosed || this.isClosing) return false;
    if (this.injectedAdapter) return true;
    try {
      return Boolean(this.resolveDsn());
    } catch {
      return false;
    }
  }

  protected async resolveAdapter(options?: {
    allowWhileClosing?: boolean;
  }): Promise<PostgresQueryExecutor> {
    if (this.isClosed || (this.isClosing && !options?.allowWhileClosing)) {
      throw new ServiceUnavailableError(
        'PostgreSQL API runtime backend has been shut down.',
        { code: 'API_RATE_LIMIT_BACKEND_UNAVAILABLE' }
      );
    }
    let adapter: PostgresQueryExecutor;
    if (this.injectedAdapter) {
      adapter = this.injectedAdapter;
    } else {
      const dsn = this.resolveDsn();
      if (!dsn) {
        throw new DatabaseNotConfiguredError(
          'VERIQ_API_GATEWAY_DATABASE_URL is required for PostgreSQL distributed API runtime storage (no fallback to DATABASE_URL or control-plane adapter).'
        );
      }
      if (this.ownedAdapter && this.ownedDsn === dsn) {
        adapter = this.ownedAdapter;
      } else {
        const previousAdapter = this.ownedAdapter;
        this.ownedAdapter = new PostgresNodeAdapter({
          connectionString: dsn,
          connectionTimeoutMillis: this.queryTimeoutMs,
          env: this.getEnv(),
        });
        this.ownedDsn = dsn;
        this.verifiedAdapterRef = null;
        adapter = this.ownedAdapter;
        if (previousAdapter) {
          const closePrev = previousAdapter.close().then(
            () => undefined,
            () => undefined
          );
          this.retiredAdapters.add(closePrev);
          void closePrev.finally(() => {
            this.retiredAdapters.delete(closePrev);
          });
        }
      }
    }

    if (this.enforceGatewayRoleVerification && this.verifiedAdapterRef !== adapter) {
      const expectedRole = this.resolveExpectedGatewayRole();
      await withQueryTimeout(
        () =>
          verifyPostgresGatewayRoleIdentity(
            adapter as Pick<PostgresNodeAdapter, 'query'>,
            expectedRole
          ),
        this.queryTimeoutMs
      );
      this.verifiedAdapterRef = adapter;
    }

    return adapter;
  }

  protected markSuccess(atIso?: string): void {
    this.lastSuccessfulOperationAt = atIso ?? new Date().toISOString();
    this.lastErrorCategory = null;
  }

  protected markFailure(err: unknown): PgRuntimeHealthReport {
    const classified = classifyPgRuntimeError(err);
    this.lastErrorCategory = classified.category;
    return {
      configured: this.isConfigured(),
      healthy: false,
      dbStatus: classified.dbStatus,
      distributedEnforcementStatus: this.isConfigured()
        ? 'ACTIVE_SHARED_BACKEND'
        : 'PENDING_SHARED_BACKEND',
      lastSuccessfulOperationAt: this.lastSuccessfulOperationAt,
      errorCategory: classified.category,
      reason: classified.safeReason,
    };
  }

  public async getDetailedHealth(): Promise<PgRuntimeHealthReport> {
    if (!this.isConfigured()) {
      this.lastErrorCategory = 'not_configured';
      return {
        configured: false,
        healthy: false,
        dbStatus: 'unconfigured',
        distributedEnforcementStatus: 'PENDING_SHARED_BACKEND',
        lastSuccessfulOperationAt: this.lastSuccessfulOperationAt,
        errorCategory: 'not_configured',
        reason: 'VERIQ_API_GATEWAY_DATABASE_URL is not configured.',
      };
    }
    try {
      return await this.runTrackedOperation(async () => {
        const adapter = await this.resolveAdapter();
        const res = await withQueryTimeout(
          () => adapter.query<{ ok: number }>('SELECT 1 AS ok;'),
          this.queryTimeoutMs
        );
        if (res.rows[0]?.ok !== 1) {
          this.lastErrorCategory = 'query_failed';
          return {
            configured: true,
            healthy: false,
            dbStatus: 'unavailable',
            distributedEnforcementStatus: 'ACTIVE_SHARED_BACKEND',
            lastSuccessfulOperationAt: this.lastSuccessfulOperationAt,
            errorCategory: 'query_failed',
            reason: 'API gateway PostgreSQL health probe returned unexpected result.',
          };
        }
        this.markSuccess();
        return {
          configured: true,
          healthy: true,
          dbStatus: 'connected',
          distributedEnforcementStatus: 'ACTIVE_SHARED_BACKEND',
          lastSuccessfulOperationAt: this.lastSuccessfulOperationAt,
          errorCategory: null,
        };
      });
    } catch (err) {
      return this.markFailure(err);
    }
  }

  public async healthCheck(): Promise<boolean> {
    const report = await this.getDetailedHealth();
    return report.healthy;
  }

  public async close(): Promise<void> {
    if (this.closePromise) {
      return this.closePromise;
    }
    this.isClosing = true;
    this.closePromise = (async () => {
      await this.waitForActiveOperations();
      this.isClosed = true;
      const adapterToClose = this.ownedAdapter;
      this.ownedAdapter = null;
      this.ownedDsn = null;
      this.verifiedAdapterRef = null;
      if (this.retiredAdapters.size > 0) {
        await Promise.allSettled(Array.from(this.retiredAdapters));
      }
      if (adapterToClose) {
        await adapterToClose.close();
      }
    })();
    return this.closePromise;
  }
}

export const SQL_ADVISORY_LOCK_RATE_LIMIT =
  'SELECT pg_advisory_xact_lock(hashtextextended($1, 0));';

export const SQL_CLEANUP_EXPIRED_LEASES = `
DELETE FROM public.api_concurrency_leases
WHERE id IN (
  SELECT id FROM public.api_concurrency_leases
  WHERE organization_id = $1::uuid
    AND environment = $2
    AND expires_at <= NOW()
  ORDER BY expires_at ASC
  LIMIT $3
);
`.trim();

export const SQL_COUNT_ACTIVE_LEASES = `
SELECT COUNT(*)::integer AS active_count
FROM public.api_concurrency_leases
WHERE organization_id = $1::uuid
  AND environment = $2
  AND expires_at > NOW();
`.trim();

export const SQL_UPSERT_RATE_LIMIT_BUCKET = `
INSERT INTO public.api_rate_limit_buckets (
  organization_id, environment, bucket_key, window_kind,
  window_start, window_end, request_count, created_at, updated_at
) VALUES (
  $1::uuid, $2, $3, $4,
  $5::timestamptz, $6::timestamptz, 1, $7::timestamptz, $7::timestamptz
)
ON CONFLICT (organization_id, environment, bucket_key, window_start)
DO UPDATE SET
  request_count = public.api_rate_limit_buckets.request_count + 1,
  updated_at = $7::timestamptz
WHERE public.api_rate_limit_buckets.request_count < $8
RETURNING request_count, window_start, window_end;
`.trim();

export const SQL_INSERT_CONCURRENCY_LEASE = `
INSERT INTO public.api_concurrency_leases (
  id, organization_id, environment, credential_id,
  lease_owner, expires_at, created_at
) VALUES (
  $1::uuid, $2::uuid, $3, $4::uuid,
  $5, NOW() + make_interval(secs => $6::double precision / 1000.0), NOW()
);
`.trim();

export const SQL_RELEASE_CONCURRENCY_LEASE = `
DELETE FROM public.api_concurrency_leases
WHERE id = $1::uuid
  AND organization_id = $2::uuid
  AND environment = $3;
`.trim();

export const SQL_CLEANUP_EXPIRED_BUCKETS = `
DELETE FROM public.api_rate_limit_buckets
WHERE id IN (
  SELECT id FROM public.api_rate_limit_buckets
  WHERE organization_id = $1::uuid
    AND environment = $2
    AND window_end <= NOW()
  ORDER BY window_end ASC
  LIMIT $3
);
`.trim();

export const SQL_CLEANUP_ALL_EXPIRED_BUCKETS = `
DELETE FROM public.api_rate_limit_buckets
WHERE id IN (
  SELECT id FROM public.api_rate_limit_buckets
  WHERE window_end <= NOW()
  ORDER BY window_end ASC
  LIMIT $1
);
`.trim();

export const SQL_INSERT_USAGE_EVENT = `
INSERT INTO public.api_usage_events (
  id, organization_id, environment, consumer_id, credential_id,
  event_idempotency_key, endpoint, http_method, status_code,
  duration_ms, units, request_metadata, created_at
) VALUES (
  $1::uuid, $2::uuid, $3, $4::uuid, $5::uuid,
  $6, $7, $8, $9,
  $10, $11, $12::jsonb, $13::timestamptz
)
ON CONFLICT (organization_id, environment, event_idempotency_key) DO NOTHING
RETURNING id;
`.trim();

/**
 * PostgreSQL-backed atomic distributed rate limiter and concurrency lease backend.
 * Targets ONLY migration 013 tables via the least-privilege `veriq_api_gateway` connection.
 */
export class PostgresTenantRateLimitBackend
  extends GatewayAdapterResolver
  implements TenantRateLimitBackend
{
  private readonly leaseTtlMs: number;
  private readonly expiredLeaseCleanupLimit: number;
  private readonly leaseOwner: string | null;
  private bucketCleanupTimer: NodeJS.Timeout | null = null;
  private bucketCleanupInFlight = false;
  private activeCleanupPromise: Promise<number> | null = null;
  private readonly inFlightTransactions = new Set<Promise<unknown>>();
  private readonly pendingLeaseReleases = new Set<Promise<void>>();
  private rlClosePromise: Promise<void> | null = null;

  constructor(options?: PostgresApiRuntimeBackendOptions) {
    super(options);
    this.leaseTtlMs = clampInt(options?.leaseTtlMs, DEFAULT_LEASE_TTL_MS, 1000, 300_000);
    this.expiredLeaseCleanupLimit = clampInt(
      options?.expiredLeaseCleanupLimit,
      DEFAULT_EXPIRED_LEASE_CLEANUP_LIMIT,
      1,
      200
    );
    this.leaseOwner = sanitizeLeaseOwner(options?.leaseOwner);
  }

  public getPendingWorkCount(): number {
    return (
      this.getActiveOperationCount() +
      this.inFlightTransactions.size +
      this.pendingLeaseReleases.size +
      (this.activeCleanupPromise ? 1 : 0)
    );
  }

  public getBackendInfo(): TenantRateLimitBackendInfo {
    const configured = this.isConfigured();
    return {
      kind: 'external',
      distributed: configured,
      distributedEnforcementStatus: configured
        ? 'ACTIVE_SHARED_BACKEND'
        : 'PENDING_SHARED_BACKEND',
    };
  }

  public async cleanupExpiredBuckets(
    organizationId: string,
    environment: ApiEnvironment,
    _nowMs = Date.now(),
    limit = 100
  ): Promise<number> {
    return this.runTrackedOperation(async () => {
      const cleanOrgId = assertValidUuid(organizationId, 'organizationId');
      const safeLimit = clampInt(limit, 100, 1, 500);
      const adapter = await this.resolveAdapter();
      const res = await withQueryTimeout(
        () => adapter.query(SQL_CLEANUP_EXPIRED_BUCKETS, [cleanOrgId, environment, safeLimit]),
        this.queryTimeoutMs
      );
      this.markSuccess();
      return Number(res.rowCount ?? 0);
    });
  }

  public async cleanupAllExpiredBuckets(limit = 200): Promise<number> {
    if (this.isClosed || this.isClosing || this.rlClosePromise || this.bucketCleanupInFlight) {
      return 0;
    }
    this.bucketCleanupInFlight = true;
    const run = this.runTrackedOperation(async (): Promise<number> => {
      try {
        const safeLimit = clampInt(limit, 200, 1, 1000);
        const adapter = await this.resolveAdapter();
        const res = await withQueryTimeout(
          () => adapter.query(SQL_CLEANUP_ALL_EXPIRED_BUCKETS, [safeLimit]),
          this.queryTimeoutMs
        );
        this.markSuccess();
        return Number(res.rowCount ?? 0);
      } finally {
        this.bucketCleanupInFlight = false;
        this.activeCleanupPromise = null;
      }
    });
    this.activeCleanupPromise = run;
    return run;
  }

  public startBucketCleanupLoop(intervalMs = 60_000, batchLimit = 200): void {
    if (this.bucketCleanupTimer || this.isClosing || this.isClosed) return;
    const safeInterval = clampInt(intervalMs, 60_000, 10_000, 3_600_000);
    this.bucketCleanupTimer = setInterval(() => {
      void this.cleanupAllExpiredBuckets(batchLimit).catch(() => {
        // Best-effort maintenance loop; never crash server on transient cleanup failure
      });
    }, safeInterval);
    this.bucketCleanupTimer.unref?.();
  }

  public isBucketCleanupLoopRunning(): boolean {
    return this.bucketCleanupTimer !== null;
  }

  public stopBucketCleanupLoop(): void {
    if (this.bucketCleanupTimer) {
      clearInterval(this.bucketCleanupTimer);
      this.bucketCleanupTimer = null;
    }
  }

  public override async close(): Promise<void> {
    if (this.rlClosePromise) {
      return this.rlClosePromise;
    }
    this.isClosing = true;
    this.stopBucketCleanupLoop();
    this.rlClosePromise = (async () => {
      while (
        this.activeCleanupPromise ||
        this.inFlightTransactions.size > 0 ||
        this.pendingLeaseReleases.size > 0 ||
        this.getActiveOperationCount() > 0
      ) {
        if (this.activeCleanupPromise) {
          await this.activeCleanupPromise.catch(() => 0);
        }
        if (this.inFlightTransactions.size > 0) {
          await Promise.allSettled(Array.from(this.inFlightTransactions));
        }
        if (this.pendingLeaseReleases.size > 0) {
          await Promise.allSettled(Array.from(this.pendingLeaseReleases));
        }
        if (this.getActiveOperationCount() > 0) {
          await this.waitForActiveOperations();
        }
      }
      await super.close();
    })();
    return this.rlClosePromise;
  }

  public async checkAndAcquire(
    bucketKey: string,
    limits: EffectiveTenantLimits,
    nowMs: number,
    context?: TenantRateLimitAcquireContext
  ): Promise<TenantRateLimitDecision> {
    if (this.isClosed || this.isClosing || this.rlClosePromise) {
      throw new ServiceUnavailableError(
        'Rate-limit backend has been shut down; request rejected to fail closed.',
        { code: 'API_RATE_LIMIT_BACKEND_UNAVAILABLE' }
      );
    }
    const scope = parseBucketKeyScope(bucketKey, context);
    if (!scope.credentialId) {
      this.lastErrorCategory = 'query_failed';
      throw new ServiceUnavailableError(
        'Rate-limit acquisition requires a valid credentialId for concurrency lease attribution.',
        { code: 'API_RATE_LIMIT_BACKEND_UNAVAILABLE' }
      );
    }

    const externalSignal = context?.signal;
    if (externalSignal?.aborted) {
      const abortErr = new ServiceUnavailableError(
        'Rate-limit backend timed out; request rejected to fail closed.',
        { code: 'API_RATE_LIMIT_BACKEND_TIMEOUT' }
      );
      this.markFailure(abortErr);
      throw abortErr;
    }

    const nowIso = new Date(nowMs).toISOString();
    const leaseId = generateUuidV7();
    const lockKey = `veriq_rl:${scope.organizationId}:${scope.environment}`;
    const noop = () => {};

    const adapter = await this.runTrackedOperation(() => this.resolveAdapter()).catch((err) => {
      this.markFailure(err);
      if (err instanceof ServiceUnavailableError) {
        throw err;
      }
      if (isTimeoutError(err)) {
        throw new ServiceUnavailableError(
          'Rate-limit backend timed out; request rejected to fail closed.',
          { code: 'API_RATE_LIMIT_BACKEND_TIMEOUT' }
        );
      }
      throw new ServiceUnavailableError(
        'Rate-limit backend unavailable; request rejected to fail closed.',
        { code: 'API_RATE_LIMIT_BACKEND_UNAVAILABLE' }
      );
    });

    if (typeof adapter.transaction !== 'function') {
      this.lastErrorCategory = 'query_failed';
      throw new ServiceUnavailableError(
        'Rate-limit backend adapter does not support transactions; request rejected to fail closed.',
        { code: 'API_RATE_LIMIT_BACKEND_UNAVAILABLE' }
      );
    }

    const safeStatementTimeoutMs = clampInt(
      this.queryTimeoutMs,
      DEFAULT_QUERY_TIMEOUT_MS,
      MIN_QUERY_TIMEOUT_MS,
      MAX_QUERY_TIMEOUT_MS
    );
    const safeLockTimeoutMs = clampInt(
      Math.min(this.queryTimeoutMs, 1500),
      1500,
      MIN_QUERY_TIMEOUT_MS,
      MAX_QUERY_TIMEOUT_MS
    );

    let timedOut = false;
    let externallyAborted = Boolean(externalSignal?.aborted);
    let leaseReleased = false;
    let timer: NodeJS.Timeout | undefined;
    let abortListener: (() => void) | undefined;

    const bestEffortRelease = (): Promise<void> => {
      if (leaseReleased || this.isClosed) {
        leaseReleased = true;
        return Promise.resolve();
      }
      leaseReleased = true;
      const releaseOp = this.runTrackedOperation(
        () =>
          withQueryTimeout(
            () =>
              adapter.query(SQL_RELEASE_CONCURRENCY_LEASE, [
                leaseId,
                scope.organizationId,
                scope.environment,
              ]),
            this.queryTimeoutMs
          ),
        { allowWhileClosing: true }
      )
        .then(() => undefined)
        .catch(() => {
          // Swallow release errors safely; lease TTL guarantees eventual expiry
        });
      this.pendingLeaseReleases.add(releaseOp);
      void releaseOp.finally(() => {
        this.pendingLeaseReleases.delete(releaseOp);
      });
      return releaseOp;
    };

    const executeInClient = async (client: {
      query<R extends QueryResultRow = Record<string, unknown>>(
        text: string,
        params?: unknown[]
      ): Promise<{ rows: R[]; rowCount?: number | null }>;
    }): Promise<{ rpmRemaining: number; rpmResetAtIso: string }> => {
      // 0. Bound transaction execution and lock wait strictly inside PostgreSQL
      await client.query(`SET LOCAL statement_timeout = ${safeStatementTimeoutMs};`);
      await client.query(`SET LOCAL lock_timeout = ${safeLockTimeoutMs};`);

      // 1. Serialize per-(org, env) concurrency + multi-bucket check inside transaction
      await client.query(SQL_ADVISORY_LOCK_RATE_LIMIT, [lockKey]);

      // 2. Bounded expired-lease cleanup using PostgreSQL DB time (NOW())
      await client.query(SQL_CLEANUP_EXPIRED_LEASES, [
        scope.organizationId,
        scope.environment,
        this.expiredLeaseCleanupLimit,
      ]);

      // 3. Enforce concurrency limit using PostgreSQL DB time BEFORE touching rate-limit counters
      const countRes = await client.query<{ active_count: number | string }>(
        SQL_COUNT_ACTIVE_LEASES,
        [scope.organizationId, scope.environment]
      );
      const activeCount = Number(countRes.rows[0]?.active_count ?? 0);
      if (activeCount >= limits.concurrency) {
        throw new RateLimitBucketRejectedError({
          allowed: false,
          reason: 'concurrency_exceeded',
          limit: limits.concurrency,
          remaining: 0,
          resetAtIso: new Date(nowMs + 2_000).toISOString(),
          retryAfterSec: 2,
        });
      }

      // 4. Atomic fixed-window bucket increments (transaction rolls back if ANY window rejects)
      const windows: Array<{
        kind: 'daily' | 'rpm' | 'burst' | 'credential_rpm';
        key: string;
        limit: number;
        rejectReason: TenantRateLimitDecision['reason'];
      }> = [
        {
          kind: 'daily',
          key: `org:${scope.organizationId}:${scope.environment}:daily`,
          limit: Math.max(1, Math.floor(limits.dailyQuota)),
          rejectReason: 'daily_quota_exceeded',
        },
        {
          kind: 'rpm',
          key: `org:${scope.organizationId}:${scope.environment}:rpm`,
          limit: Math.max(1, Math.floor(limits.rpm)),
          rejectReason: 'rpm_exceeded',
        },
        {
          kind: 'burst',
          key: `org:${scope.organizationId}:${scope.environment}:burst`,
          limit: Math.max(1, Math.floor(limits.burst)),
          rejectReason: 'burst_exceeded',
        },
      ];

      if (
        context?.credentialRpmLimit !== undefined &&
        Number.isFinite(context.credentialRpmLimit) &&
        context.credentialRpmLimit > 0
      ) {
        windows.push({
          kind: 'credential_rpm',
          key: `cred:${scope.credentialId}:${scope.environment}:rpm`,
          limit: Math.max(1, Math.floor(context.credentialRpmLimit)),
          rejectReason: 'rpm_exceeded',
        });
      }

      let rpmRemaining = limits.rpm;
      let rpmResetAtIso = new Date(floorWindowStartMs(nowMs, 'rpm').windowEndMs).toISOString();

      for (const win of windows) {
        const { windowStartMs, windowEndMs } = floorWindowStartMs(nowMs, win.kind);
        const startIso = new Date(windowStartMs).toISOString();
        const endIso = new Date(windowEndMs).toISOString();
        const bucketRes = await client.query<{ request_count: number | string }>(
          SQL_UPSERT_RATE_LIMIT_BUCKET,
          [
            scope.organizationId,
            scope.environment,
            win.key,
            win.kind,
            startIso,
            endIso,
            nowIso,
            win.limit,
          ]
        );
        if (!bucketRes.rows || bucketRes.rows.length === 0) {
          throw new RateLimitBucketRejectedError({
            allowed: false,
            reason: win.rejectReason,
            limit: win.limit,
            remaining: 0,
            resetAtIso: endIso,
            retryAfterSec: Math.max(1, Math.ceil((windowEndMs - nowMs) / 1000)),
          });
        }
        if (win.kind === 'rpm') {
          const updatedCount = Number(bucketRes.rows[0].request_count ?? 1);
          rpmRemaining = Math.max(0, win.limit - updatedCount);
          rpmResetAtIso = endIso;
        }
      }

      // Abort cleanly BEFORE recording concurrency lease if outer caller already aborted/timed out
      if (externallyAborted || externalSignal?.aborted) {
        externallyAborted = true;
        throw new ServiceUnavailableError(
          'Rate-limit backend timed out; request rejected to fail closed.',
          { code: 'API_RATE_LIMIT_BACKEND_TIMEOUT' }
        );
      }

      // 5. Record expiring concurrency lease row using PostgreSQL DB time (NOW())
      await client.query(SQL_INSERT_CONCURRENCY_LEASE, [
        leaseId,
        scope.organizationId,
        scope.environment,
        scope.credentialId,
        this.leaseOwner,
        this.leaseTtlMs,
      ]);

      return { rpmRemaining, rpmResetAtIso };
    };

    try {
      const txPromise = this.runTrackedOperation(() => adapter.transaction!(executeInClient), {
        allowWhileClosing: true,
      });
      this.inFlightTransactions.add(txPromise);
      txPromise.then(
        () => {
          this.inFlightTransactions.delete(txPromise);
          // If the transaction committed after internal timeout OR outer AbortSignal fired,
          // release THIS request's lease immediately so it can never become an orphan.
          if (timedOut || externallyAborted || externalSignal?.aborted) {
            void bestEffortRelease();
          }
        },
        () => {
          this.inFlightTransactions.delete(txPromise);
          // Errors are handled by Promise.race or ignored after timeout
        }
      );

      const abortPromise = externalSignal
        ? new Promise<never>((_resolve, reject) => {
            const failAbort = () => {
              externallyAborted = true;
              reject(
                new ServiceUnavailableError(
                  'Rate-limit backend timed out; request rejected to fail closed.',
                  { code: 'API_RATE_LIMIT_BACKEND_TIMEOUT' }
                )
              );
            };
            if (externalSignal.aborted) {
              failAbort();
              return;
            }
            abortListener = failAbort;
            externalSignal.addEventListener('abort', abortListener, { once: true });
          })
        : null;

      const racers: Array<Promise<{ rpmRemaining: number; rpmResetAtIso: string }>> = [
        txPromise,
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => {
            timedOut = true;
            reject(
              new ServiceUnavailableError(
                'Rate-limit backend timed out; request rejected to fail closed.',
                { code: 'API_RATE_LIMIT_BACKEND_TIMEOUT' }
              )
            );
          }, safeStatementTimeoutMs);
          timer.unref?.();
        }),
      ];
      if (abortPromise) {
        racers.push(abortPromise);
      }

      const outcome = await Promise.race(racers);

      if (timedOut || externallyAborted || externalSignal?.aborted) {
        void bestEffortRelease();
        throw new ServiceUnavailableError(
          'Rate-limit backend timed out; request rejected to fail closed.',
          { code: 'API_RATE_LIMIT_BACKEND_TIMEOUT' }
        );
      }

      this.markSuccess(nowIso);

      return {
        allowed: true,
        limit: limits.rpm,
        remaining: outcome.rpmRemaining,
        resetAtIso: outcome.rpmResetAtIso,
        retryAfterSec: 0,
        release: bestEffortRelease,
      };
    } catch (err) {
      if (err instanceof RateLimitBucketRejectedError) {
        this.markSuccess(nowIso);
        return {
          ...err.decision,
          release: noop,
        };
      }
      this.markFailure(err);
      if (err instanceof ServiceUnavailableError) {
        throw err;
      }
      if (isTimeoutError(err)) {
        throw new ServiceUnavailableError(
          'Rate-limit backend timed out; request rejected to fail closed.',
          { code: 'API_RATE_LIMIT_BACKEND_TIMEOUT' }
        );
      }
      throw new ServiceUnavailableError(
        'Rate-limit backend unavailable; request rejected to fail closed.',
        { code: 'API_RATE_LIMIT_BACKEND_UNAVAILABLE' }
      );
    } finally {
      if (timer) clearTimeout(timer);
      if (externalSignal && abortListener) {
        externalSignal.removeEventListener('abort', abortListener);
      }
    }
  }
}

/**
 * PostgreSQL-backed append-only, idempotent API usage metering backend.
 * Targets ONLY `public.api_usage_events` via the least-privilege `veriq_api_gateway` connection.
 */
export class PostgresApiUsageMeterBackend
  extends GatewayAdapterResolver
  implements ApiUsageMeterBackend
{
  constructor(options?: PostgresApiRuntimeBackendOptions) {
    super(options);
  }

  public getPendingWorkCount(): number {
    return this.getActiveOperationCount();
  }

  public getBackendInfo(): TenantRateLimitBackendInfo {
    const configured = this.isConfigured();
    return {
      kind: 'external',
      distributed: configured,
      distributedEnforcementStatus: configured
        ? 'ACTIVE_SHARED_BACKEND'
        : 'PENDING_SHARED_BACKEND',
    };
  }

  public async record(event: ApiUsageEvent): Promise<void> {
    if (this.isClosed || this.isClosing) {
      throw new ServiceUnavailableError('Usage-meter backend unavailable.', {
        code: 'API_USAGE_METER_BACKEND_UNAVAILABLE',
      });
    }
    const organizationId = assertValidUuid(event.organizationId, 'organizationId');
    const environment: ApiEnvironment = event.environment === 'test' ? 'test' : 'live';
    const consumerId = isValidUuid(event.consumerId)
      ? event.consumerId.trim().toLowerCase()
      : null;
    const credentialId = isValidUuid(event.credentialId)
      ? event.credentialId.trim().toLowerCase()
      : null;
    const eventId = generateUuidV7();
    const idempotencyKey =
      normalizeUsageEventIdempotencyKey(event.eventIdempotencyKey) || `auto:${eventId}`;
    const endpoint = sanitizeEndpoint(event.endpoint);
    const method = sanitizeHttpMethod(event.method);
    const statusCode = Math.max(100, Math.min(599, Math.floor(event.statusCode)));
    const durationMs = Math.max(0, Math.floor(event.durationMs));
    const units = Math.max(0, Math.floor(event.units));
    const metadataJson = JSON.stringify(buildSafeUsageMetadata(event));
    const createdAtIso =
      typeof event.timestamp === 'string' && Number.isFinite(Date.parse(event.timestamp))
        ? new Date(Date.parse(event.timestamp)).toISOString()
        : new Date().toISOString();

    try {
      await this.runTrackedOperation(async () => {
        const adapter = await this.resolveAdapter();
        await withQueryTimeout(
          () =>
            adapter.query(SQL_INSERT_USAGE_EVENT, [
              eventId,
              organizationId,
              environment,
              consumerId,
              credentialId,
              idempotencyKey,
              endpoint,
              method,
              statusCode,
              durationMs,
              units,
              metadataJson,
              createdAtIso,
            ]),
          this.queryTimeoutMs
        );
      });
      this.markSuccess(createdAtIso);
    } catch (err) {
      this.markFailure(err);
      throw new ServiceUnavailableError('Usage-meter backend unavailable.', {
        code: 'API_USAGE_METER_BACKEND_UNAVAILABLE',
      });
    }
  }

  public async getSummary(
    organizationId: string,
    environment?: ApiEnvironment
  ): Promise<ApiUsageSummary> {
    if (this.isClosed || this.isClosing) {
      throw new ServiceUnavailableError('Usage-meter backend unavailable.', {
        code: 'API_USAGE_METER_BACKEND_UNAVAILABLE',
      });
    }
    const cleanOrgId = assertValidUuid(organizationId, 'organizationId');
    const envFilter: ApiEnvironment | null =
      environment === 'live' || environment === 'test' ? environment : null;

    const epParams: unknown[] = envFilter ? [cleanOrgId, envFilter] : [cleanOrgId];
    const whereClause = envFilter
      ? 'WHERE organization_id = $1::uuid AND environment = $2'
      : 'WHERE organization_id = $1::uuid';

    const byEndpointSql = `
      SELECT
        endpoint,
        COUNT(*)::integer AS requests,
        COALESCE(SUM(units), 0)::integer AS units,
        COUNT(*) FILTER (WHERE status_code >= 400)::integer AS errors,
        MAX(created_at) AS last_request_at
      FROM public.api_usage_events
      ${whereClause}
      GROUP BY endpoint
      ORDER BY requests DESC;
    `.trim();

    const byCredentialSql = `
      SELECT
        credential_id,
        COUNT(*)::integer AS requests,
        COALESCE(SUM(units), 0)::integer AS units,
        COUNT(*) FILTER (WHERE status_code >= 400)::integer AS errors
      FROM public.api_usage_events
      ${whereClause}
        AND credential_id IS NOT NULL
      GROUP BY credential_id
      ORDER BY requests DESC;
    `.trim();

    try {
      const [epRes, credRes] = await this.runTrackedOperation(async () => {
        const adapter = await this.resolveAdapter();
        return await withQueryTimeout(
          () =>
            Promise.all([
              adapter.query<{
                endpoint: string;
                requests: number | string;
                units: number | string;
                errors: number | string;
                last_request_at: Date | string | null;
              }>(byEndpointSql, epParams),
              adapter.query<{
                credential_id: string;
                requests: number | string;
                units: number | string;
                errors: number | string;
              }>(byCredentialSql, epParams),
            ]),
          this.queryTimeoutMs
        );
      });

      let totalRequests = 0;
      let totalUnits = 0;
      let errorCount = 0;
      let lastRequestAt: string | null = null;
      const byEndpoint: Record<string, { requests: number; units: number; errors: number }> = {};
      const byCredential: Record<string, { requests: number; units: number; errors: number }> = {};

      for (const row of epRes.rows ?? []) {
        const requests = Number(row.requests ?? 0);
        const units = Number(row.units ?? 0);
        const errors = Number(row.errors ?? 0);
        totalRequests += requests;
        totalUnits += units;
        errorCount += errors;
        byEndpoint[String(row.endpoint)] = { requests, units, errors };
        if (row.last_request_at) {
          const iso =
            row.last_request_at instanceof Date
              ? row.last_request_at.toISOString()
              : new Date(row.last_request_at).toISOString();
          if (!lastRequestAt || iso > lastRequestAt) {
            lastRequestAt = iso;
          }
        }
      }

      for (const row of credRes.rows ?? []) {
        byCredential[String(row.credential_id)] = {
          requests: Number(row.requests ?? 0),
          units: Number(row.units ?? 0),
          errors: Number(row.errors ?? 0),
        };
      }

      this.markSuccess();
      return {
        organizationId: cleanOrgId,
        environment: envFilter ?? 'all',
        totalRequests,
        totalUnits,
        errorCount,
        byEndpoint,
        byCredential,
        lastRequestAt,
        billingStatus: 'PENDING',
      };
    } catch (err) {
      this.markFailure(err);
      throw new ServiceUnavailableError('Usage-meter backend unavailable.', {
        code: 'API_USAGE_METER_BACKEND_UNAVAILABLE',
      });
    }
  }
}

export function createPostgresTenantRateLimitBackend(
  options?: PostgresApiRuntimeBackendOptions
): PostgresTenantRateLimitBackend {
  return new PostgresTenantRateLimitBackend(options);
}

export function createPostgresApiUsageMeterBackend(
  options?: PostgresApiRuntimeBackendOptions
): PostgresApiUsageMeterBackend {
  return new PostgresApiUsageMeterBackend(options);
}
