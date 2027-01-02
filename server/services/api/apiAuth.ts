import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { redactSensitiveText } from '../../redaction.js';
import {
  API_KEY_PEPPER_MAX_VERSION,
  API_KEY_PEPPER_MIN_LENGTH,
  API_KEY_PEPPER_MIN_VERSION,
  isValidApiKeyPepperValue,
} from '../../security.js';
import type { AuditService } from '../auditService.js';
import type { EventService } from '../eventService.js';
import {
  AuthenticationError,
  classifyError,
  ForbiddenError,
  RateLimitError,
  ServiceUnavailableError,
} from './apiError.js';
import { sendError } from './apiResponse.js';
import { getRequestContext } from './requestContext.js';
import type { ApiCredentialStore } from './apiTenantStore.js';
import {
  logApiAuthFailed,
  logApiAuthSuccess,
  resolveRequestId,
} from './apiTrafficLogger.js';

export type ApiEnvironment = 'live' | 'test';
export type ApiCredentialStatus = 'active' | 'rotating' | 'revoked' | 'expired';

export const API_KEY_HEADER = 'x-api-key' as const;

export const API_SCOPES = [
  'evidence:verify',
  'evidence:read',
  'evidence:extract',
  'search:run',
  'investigate:run',
  'translate:run',
  'assistant:run',
  'domain:resolve',
  'jobs:write',
  'jobs:read',
  'credentials:manage',
] as const;

export type ApiScope = (typeof API_SCOPES)[number];

export const DEFAULT_API_SCOPES: readonly ApiScope[] = [
  'evidence:verify',
  'evidence:read',
];

const API_SCOPE_SET = new Set<string>(API_SCOPES);

export const PUBLIC_KEY_ID_RE = /^[A-Za-z0-9_-]{8,32}$/;
export const KEY_PREFIX_RE = /^veriq_(live|test)_([A-Za-z0-9_-]{8,32})$/;
export const FULL_API_KEY_RE = /^(veriq_(live|test)_([A-Za-z0-9_-]{8,32}))\.([A-Za-z0-9_-]{32,128})$/;
export const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

const MIN_PEPPER_LENGTH = API_KEY_PEPPER_MIN_LENGTH;

export interface ParsedApiKey {
  plaintextKey: string;
  environment: ApiEnvironment;
  publicKeyId: string;
  keyPrefix: string;
  secretPart: string;
}

export interface GeneratedApiKeyMaterial {
  /** Plaintext key returned ONCE to the caller at issuance/rotation time. NEVER store or log. */
  plaintextKey: string;
  environment: ApiEnvironment;
  publicKeyId: string;
  keyPrefix: string;
  secretHmacSha256: string;
  pepperVersion: number;
}

export interface ApiCredentialPrincipal {
  organizationId: string;
  organizationSlug: string;
  organizationName: string;
  planTier: string;
  consumerId: string;
  consumerName: string;
  credentialId: string;
  publicKeyId: string;
  keyPrefix: string;
  environment: ApiEnvironment;
  scopes: readonly string[];
  rateLimitRpm: number;
  burstLimit: number;
  concurrencyLimit: number;
  dailyQuota: number;
  monthlyUnitQuota: number;
}

export interface ApiKeyAuthResult {
  principal: ApiCredentialPrincipal;
  credentialStatus: 'active' | 'rotating';
}

export function isValidApiEnvironment(value: unknown): value is ApiEnvironment {
  return value === 'live' || value === 'test';
}

export function isValidApiScope(value: unknown): value is ApiScope {
  return typeof value === 'string' && API_SCOPE_SET.has(value);
}

export function normalizeApiScopes(raw: unknown): ApiScope[] {
  if (raw === undefined || raw === null) {
    return [...DEFAULT_API_SCOPES];
  }
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error('scopes must be a non-empty array of valid API scopes.');
  }
  const unique = new Set<ApiScope>();
  for (const item of raw) {
    if (typeof item !== 'string') {
      throw new Error('Each API scope must be a string.');
    }
    const clean = item.trim();
    if (!isValidApiScope(clean)) {
      throw new Error(`Invalid API scope: "${clean}".`);
    }
    unique.add(clean);
  }
  return [...unique];
}

/**
 * Resolves the active pepper version from environment variables.
 * Never falls back to a hardcoded secret.
 */
export function resolveActivePepperVersion(env: NodeJS.ProcessEnv = process.env): number {
  const raw =
    env.VERIQ_API_KEY_PEPPER_VERSION === undefined
      ? '1'
      : env.VERIQ_API_KEY_PEPPER_VERSION.trim();
  const parsed = /^\d+$/.test(raw) ? Number(raw) : NaN;
  if (
    !Number.isInteger(parsed) ||
    parsed < API_KEY_PEPPER_MIN_VERSION ||
    parsed > API_KEY_PEPPER_MAX_VERSION
  ) {
    throw new ServiceUnavailableError(
      'API credential pepper version configuration is invalid.',
      { code: 'API_AUTH_PEPPER_UNAVAILABLE' }
    );
  }
  return parsed;
}

/**
 * Resolves the environment-only HMAC pepper for the given version.
 * Supports:
 * - `VERIQ_API_KEY_PEPPER_V<version>` (version-specific override for rotation)
 * - `VERIQ_API_KEY_PEPPER` (default active pepper when version matches active version, or when no versioned key exists for v1)
 *
 * Strictly fails closed when missing, too short, or a placeholder value.
 */
export function resolveApiKeyPepper(
  env: NodeJS.ProcessEnv = process.env,
  version?: number
): { pepper: string; version: number } {
  const activeVersion = resolveActivePepperVersion(env);
  const requestedVersion = version ?? activeVersion;
  if (
    !Number.isInteger(requestedVersion) ||
    requestedVersion < API_KEY_PEPPER_MIN_VERSION ||
    requestedVersion > API_KEY_PEPPER_MAX_VERSION
  ) {
    throw new ServiceUnavailableError(
      'API credential pepper version is invalid.',
      { code: 'API_AUTH_PEPPER_UNAVAILABLE' }
    );
  }

  const versionedVarName = `VERIQ_API_KEY_PEPPER_V${requestedVersion}`;
  const versionedVal = (env[versionedVarName] ?? '').trim();
  const fallbackDefault =
    requestedVersion === activeVersion ? (env.VERIQ_API_KEY_PEPPER ?? '').trim() : '';

  const candidate = versionedVal || fallbackDefault;
  if (!isValidApiKeyPepperValue(candidate)) {
    throw new ServiceUnavailableError(
      'API credential verification secret is not configured.',
      { code: 'API_AUTH_PEPPER_UNAVAILABLE' }
    );
  }

  return { pepper: candidate, version: requestedVersion };
}

/**
 * Computes the canonical lowercase hex HMAC-SHA-256 digest of a full presented API key
 * using the environment-only server pepper.
 */
export function computeApiKeyHmac(plaintextKey: string, pepper: string): string {
  if (!pepper || pepper.length < MIN_PEPPER_LENGTH) {
    throw new ServiceUnavailableError(
      'API credential verification secret is not configured.',
      { code: 'API_AUTH_PEPPER_UNAVAILABLE' }
    );
  }
  return crypto.createHmac('sha256', pepper).update(plaintextKey, 'utf8').digest('hex');
}

/**
 * Constant-time comparison of two 64-character lowercase hexadecimal SHA-256 digests.
 */
export function constantTimeHexEqual(leftHex: string, rightHex: string): boolean {
  const a = leftHex.trim().toLowerCase();
  const b = rightHex.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(a) || !SHA256_HEX_RE.test(b)) {
    return false;
  }
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Generates a cryptographically strong VERIQ external API key aligned with migration 011
 * and existing redaction rules: `veriq_<env>_<publicKeyId>.<secret>`.
 */
export function generateApiKey(options: {
  environment: ApiEnvironment;
  env?: NodeJS.ProcessEnv;
  pepperVersion?: number;
}): GeneratedApiKeyMaterial {
  if (!isValidApiEnvironment(options.environment)) {
    throw new Error('API key environment must be "live" or "test".');
  }
  const { pepper, version } = resolveApiKeyPepper(options.env ?? process.env, options.pepperVersion);
  // 12 random bytes -> 16 base64url chars (fits migration 011 ^[A-Za-z0-9_-]{8,32}$)
  const publicKeyId = crypto.randomBytes(12).toString('base64url');
  // 32 random bytes -> 43 base64url chars (~256 bits entropy)
  const secretPart = crypto.randomBytes(32).toString('base64url');
  const keyPrefix = `veriq_${options.environment}_${publicKeyId}`;
  const plaintextKey = `${keyPrefix}.${secretPart}`;
  const secretHmacSha256 = computeApiKeyHmac(plaintextKey, pepper);

  return {
    plaintextKey,
    environment: options.environment,
    publicKeyId,
    keyPrefix,
    secretHmacSha256,
    pepperVersion: version,
  };
}

/**
 * Strictly parses a full presented API key string (`veriq_<env>_<publicKeyId>.<secret>`).
 * Returns null if the format is invalid.
 */
export function parseApiKeyString(raw: string): ParsedApiKey | null {
  const trimmed = raw.trim();
  const match = FULL_API_KEY_RE.exec(trimmed);
  if (!match) {
    return null;
  }
  const [, keyPrefix, envRaw, publicKeyId, secretPart] = match;
  if (!isValidApiEnvironment(envRaw)) {
    return null;
  }
  return {
    plaintextKey: trimmed,
    environment: envRaw,
    publicKeyId,
    keyPrefix,
    secretPart,
  };
}

export type PresentedApiKeyExtraction =
  | { kind: 'none' }
  | { kind: 'invalid'; reason: string }
  | { kind: 'present'; parsed: ParsedApiKey };

/**
 * Extracts an external API key from either `X-API-Key` or `Authorization: Bearer veriq_...`.
 *
 * Crucially preserves existing JWT admin authentication:
 * - An `Authorization: Bearer <jwt>` that does NOT start with `veriq_` is ignored (`kind: 'none'`).
 * - Any `X-API-Key` header (even malformed/empty) is treated as an attempted API key and fails closed.
 * - Any `Authorization: Bearer veriq_...` (even malformed) is treated as an attempted API key and fails closed.
 * - Duplicate/conflicting headers are rejected with `kind: 'invalid'`.
 */
export function extractPresentedApiKey(req: Request): PresentedApiKeyExtraction {
  const rawXApiKey = req.headers[API_KEY_HEADER];
  const rawAuth = req.headers.authorization;

  let xApiKeyVal: string | null = null;
  if (rawXApiKey !== undefined) {
    if (Array.isArray(rawXApiKey)) {
      return { kind: 'invalid', reason: 'duplicate_api_key_header' };
    }
    if (typeof rawXApiKey !== 'string' || !rawXApiKey.trim()) {
      return { kind: 'invalid', reason: 'empty_api_key_header' };
    }
    xApiKeyVal = rawXApiKey.trim();
  }

  let authApiKeyVal: string | null = null;
  if (rawAuth !== undefined) {
    if (Array.isArray(rawAuth)) {
      return { kind: 'invalid', reason: 'duplicate_auth_header' };
    }
    if (typeof rawAuth === 'string') {
      const trimmedAuth = rawAuth.trim();
      const bearerMatch = /^Bearer\s+(.+)$/i.exec(trimmedAuth);
      const apiKeySchemeMatch = /^ApiKey\s+(.+)$/i.exec(trimmedAuth);
      if (apiKeySchemeMatch) {
        authApiKeyVal = apiKeySchemeMatch[1].trim();
      } else if (bearerMatch) {
        const candidate = bearerMatch[1].trim();
        if (/^veriq_/i.test(candidate)) {
          authApiKeyVal = candidate;
        }
      }
    }
  }

  if (xApiKeyVal && authApiKeyVal) {
    return { kind: 'invalid', reason: 'conflicting_api_key_headers' };
  }

  const candidate = xApiKeyVal ?? authApiKeyVal;
  if (!candidate) {
    return { kind: 'none' };
  }

  const parsed = parseApiKeyString(candidate);
  if (!parsed) {
    return { kind: 'invalid', reason: 'malformed_api_key' };
  }

  return { kind: 'present', parsed };
}

export function hasApiScope(
  principal: ApiCredentialPrincipal | null | undefined,
  requiredScope: ApiScope
): boolean {
  if (!principal || !Array.isArray(principal.scopes)) {
    return false;
  }
  return principal.scopes.includes(requiredScope);
}

export function assertApiScope(
  principal: ApiCredentialPrincipal,
  requiredScope: ApiScope
): void {
  if (!hasApiScope(principal, requiredScope)) {
    throw new ForbiddenError(
      `API credential is missing required scope "${requiredScope}".`,
      { code: 'INSUFFICIENT_API_SCOPE' }
    );
  }
}

export interface ApiKeyAuthServiceOptions {
  credentialStore: ApiCredentialStore;
  getEnv?: () => NodeJS.ProcessEnv;
  auditService?: AuditService | null;
  eventService?: EventService | null;
  /** Optional deployment-level environment restriction ('live' or 'test'). */
  expectedEnvironment?: ApiEnvironment | null;
  clock?: () => number;
}

/**
 * Independent External API Credential Authentication Service.
 *
 * Enforces:
 * - Public key ID + prefix lookup (no full-table scan)
 * - HMAC-SHA-256 verification using environment-only versioned pepper
 * - Constant-time digest comparison via crypto.timingSafeEqual
 * - Strict status checks (active, rotating within grace window; never revoked/expired)
 * - Strict environment separation (live vs test)
 * - Organization and consumer active status enforcement
 * - Zero plaintext secret storage or logging
 * - Fail-closed error handling with safe client messages
 */
export class ApiKeyAuthService {
  private readonly store: ApiCredentialStore;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly auditService: AuditService | null;
  private readonly eventService: EventService | null;
  private readonly expectedEnvironment: ApiEnvironment | null;
  private readonly clock: () => number;

  constructor(options: ApiKeyAuthServiceOptions) {
    this.store = options.credentialStore;
    this.getEnv = options.getEnv ?? (() => process.env);
    this.auditService = options.auditService ?? null;
    this.eventService = options.eventService ?? null;
    this.expectedEnvironment = options.expectedEnvironment ?? null;
    this.clock = options.clock ?? (() => Date.now());
  }

  public getCredentialStore(): ApiCredentialStore {
    return this.store;
  }

  private async emitAuthAudit(params: {
    eventType: string;
    status: 'success' | 'blocked' | 'failure';
    actor: string;
    targetId: string | null;
    detail: string;
    ipAddress?: string | null;
    correlationId?: string | null;
  }): Promise<void> {
    if (!this.auditService) return;
    try {
      await this.auditService.recordAuditEvent({
        eventType: params.eventType,
        actor: params.actor,
        role: 'api_consumer',
        ipAddress: params.ipAddress ?? null,
        targetType: 'api_credential',
        targetId: params.targetId,
        status: params.status,
        detail: redactSensitiveText(params.detail, { maxLength: 300 }),
        correlationId: params.correlationId ?? null,
      });
    } catch {
      // Never allow audit logging issues to alter auth rejection/allow outcome
    }
  }

  public async authenticateParsedKey(
    parsed: ParsedApiKey,
    options?: {
      expectedEnvironment?: ApiEnvironment | null;
      ipAddress?: string | null;
      correlationId?: string | null;
      touchLastUsed?: boolean;
    }
  ): Promise<ApiKeyAuthResult> {
    if (!this.store.isConfigured()) {
      throw new ServiceUnavailableError(
        'External API credential store is unavailable.',
        { code: 'API_AUTH_STORE_UNAVAILABLE' }
      );
    }

    const requiredEnv = options?.expectedEnvironment ?? this.expectedEnvironment;
    if (requiredEnv && parsed.environment !== requiredEnv) {
      await this.emitAuthAudit({
        eventType: 'api_auth_env_mismatch',
        status: 'blocked',
        actor: `key_${parsed.publicKeyId.slice(0, 8)}`,
        targetId: parsed.publicKeyId,
        detail: `API key environment "${parsed.environment}" rejected for "${requiredEnv}" endpoint.`,
        ipAddress: options?.ipAddress,
        correlationId: options?.correlationId,
      });
      throw new ForbiddenError(
        'API credential environment does not match this endpoint.',
        { code: 'API_ENVIRONMENT_MISMATCH' }
      );
    }

    let authRecord: Awaited<ReturnType<ApiCredentialStore['findAuthRecordByPublicKeyId']>>;
    try {
      authRecord = await this.store.findAuthRecordByPublicKeyId(parsed.publicKeyId);
    } catch (lookupErr) {
      const classified = classifyError(lookupErr);
      if (classified instanceof ServiceUnavailableError) {
        throw classified;
      }
      throw new ServiceUnavailableError('External API credential store is unavailable.', {
        code: 'API_AUTH_STORE_UNAVAILABLE',
      });
    }
    if (!authRecord) {
      await this.emitAuthAudit({
        eventType: 'api_auth_failed',
        status: 'blocked',
        actor: 'unknown_api_key',
        targetId: parsed.publicKeyId,
        detail: 'API credential lookup failed.',
        ipAddress: options?.ipAddress,
        correlationId: options?.correlationId,
      });
      throw new AuthenticationError('Invalid API credential.', {
        code: 'INVALID_API_KEY',
      });
    }

    const { organization, consumer, credential } = authRecord;

    // Resolve server-side pepper for the credential's stored pepper_version (fail closed if missing)
    const { pepper } = resolveApiKeyPepper(this.getEnv(), credential.pepperVersion);

    // Always verify HMAC digest in constant time
    const computedDigest = computeApiKeyHmac(parsed.plaintextKey, pepper);
    const digestMatches = constantTimeHexEqual(computedDigest, credential.secretHmacSha256);
    const prefixMatches = parsed.keyPrefix === credential.keyPrefix;
    const envMatches =
      parsed.environment === credential.environment &&
      credential.environment === consumer.environment;

    if (!digestMatches || !prefixMatches || !envMatches) {
      await this.emitAuthAudit({
        eventType: 'api_auth_failed',
        status: 'blocked',
        actor: `org_${organization.id.slice(0, 8)}`,
        targetId: credential.id,
        detail: !envMatches
          ? 'API credential environment mismatch detected.'
          : 'API credential digest verification failed.',
        ipAddress: options?.ipAddress,
        correlationId: options?.correlationId,
      });
      throw new AuthenticationError('Invalid API credential.', {
        code: !envMatches ? 'API_ENVIRONMENT_MISMATCH' : 'INVALID_API_KEY',
      });
    }

    if (organization.status !== 'active') {
      await this.emitAuthAudit({
        eventType: 'api_auth_org_inactive',
        status: 'blocked',
        actor: `org_${organization.id.slice(0, 8)}`,
        targetId: organization.id,
        detail: `API request blocked for organization in status "${organization.status}".`,
        ipAddress: options?.ipAddress,
        correlationId: options?.correlationId,
      });
      throw new ForbiddenError('Organization account is not active.', {
        code: 'ORGANIZATION_INACTIVE',
      });
    }

    if (consumer.status !== 'active') {
      await this.emitAuthAudit({
        eventType: 'api_auth_consumer_disabled',
        status: 'blocked',
        actor: `org_${organization.id.slice(0, 8)}`,
        targetId: consumer.id,
        detail: `API request blocked for consumer in status "${consumer.status}".`,
        ipAddress: options?.ipAddress,
        correlationId: options?.correlationId,
      });
      throw new ForbiddenError('API consumer is disabled.', {
        code: 'API_CONSUMER_DISABLED',
      });
    }

    const nowMs = this.clock();
    const nowIso = new Date(nowMs).toISOString();

    if (credential.status === 'revoked' || credential.revokedAt !== null) {
      await this.emitAuthAudit({
        eventType: 'api_auth_revoked_key',
        status: 'blocked',
        actor: `org_${organization.id.slice(0, 8)}`,
        targetId: credential.id,
        detail: 'Attempted use of revoked API credential.',
        ipAddress: options?.ipAddress,
        correlationId: options?.correlationId,
      });
      throw new AuthenticationError('API credential has been revoked.', {
        code: 'API_KEY_REVOKED',
      });
    }

    if (credential.status === 'expired') {
      await this.emitAuthAudit({
        eventType: 'api_auth_expired_key',
        status: 'blocked',
        actor: `org_${organization.id.slice(0, 8)}`,
        targetId: credential.id,
        detail: 'Attempted use of expired API credential.',
        ipAddress: options?.ipAddress,
        correlationId: options?.correlationId,
      });
      throw new AuthenticationError('API credential has expired.', {
        code: 'API_KEY_EXPIRED',
      });
    }

    if (credential.expiresAt !== null) {
      const expiresMs = Date.parse(credential.expiresAt);
      if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) {
        await this.emitAuthAudit({
          eventType: 'api_auth_expired_key',
          status: 'blocked',
          actor: `org_${organization.id.slice(0, 8)}`,
          targetId: credential.id,
          detail: 'Attempted use of past-expiration API credential.',
          ipAddress: options?.ipAddress,
          correlationId: options?.correlationId,
        });
        throw new AuthenticationError('API credential has expired.', {
          code: 'API_KEY_EXPIRED',
        });
      }
    }

    if (credential.status === 'rotating') {
      const graceMs = credential.graceExpiresAt ? Date.parse(credential.graceExpiresAt) : NaN;
      if (!Number.isFinite(graceMs) || graceMs <= nowMs) {
        await this.emitAuthAudit({
          eventType: 'api_auth_rotation_grace_expired',
          status: 'blocked',
          actor: `org_${organization.id.slice(0, 8)}`,
          targetId: credential.id,
          detail: 'Attempted use of rotated API credential past its grace period.',
          ipAddress: options?.ipAddress,
          correlationId: options?.correlationId,
        });
        throw new AuthenticationError(
          'API credential rotation grace period has expired.',
          { code: 'API_KEY_ROTATION_EXPIRED' }
        );
      }
    }

    if (credential.status !== 'active' && credential.status !== 'rotating') {
      throw new AuthenticationError('API credential is not active.', {
        code: 'INVALID_API_KEY',
      });
    }

    if (options?.touchLastUsed !== false) {
      try {
        await this.store.touchCredentialLastUsedAt(credential.id, nowIso);
      } catch {
        // Non-fatal telemetry update failure must not block valid authenticated traffic
      }
    }

    const principal: ApiCredentialPrincipal = {
      organizationId: organization.id,
      organizationSlug: organization.slug,
      organizationName: organization.name,
      planTier: organization.planTier,
      consumerId: consumer.id,
      consumerName: consumer.name,
      credentialId: credential.id,
      publicKeyId: credential.publicKeyId,
      keyPrefix: credential.keyPrefix,
      environment: credential.environment,
      scopes: Object.freeze([...credential.scopes]),
      rateLimitRpm: organization.rateLimitRpm,
      burstLimit: organization.burstLimit,
      concurrencyLimit: organization.concurrencyLimit,
      dailyQuota: organization.dailyQuota,
      monthlyUnitQuota: organization.monthlyUnitQuota,
    };

    return {
      principal,
      credentialStatus: credential.status,
    };
  }

  /**
   * Optional-mode Express middleware mounted on `/api/v1`:
   * - If NO API key header is present, passes through untouched (browser sessions & public routes work unchanged).
   * - If an API key IS presented (valid or invalid), authenticates strictly and NEVER falls back to session/anonymous.
   * - Attaches verified `ApiCredentialPrincipal` onto `RequestContext` and sets `actorKind = 'api_consumer'`.
   */
  public createOptionalAuthMiddleware(options?: {
    expectedEnvironment?: ApiEnvironment | null;
  }) {
    return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      const extracted = extractPresentedApiKey(req);
      if (extracted.kind === 'none') {
        next();
        return;
      }

      const ctx = getRequestContext(req);
      const reqId = ctx?.correlationId ?? resolveRequestId(req, res);

      if (extracted.kind === 'invalid') {
        logApiAuthFailed({
          requestId: reqId,
          reason: extracted.reason,
          organizationId: null,
        });
        await this.emitAuthAudit({
          eventType: 'api_auth_malformed',
          status: 'blocked',
          actor: 'unknown_api_key',
          targetId: null,
          detail: `Malformed API key header rejected (${extracted.reason}).`,
          ipAddress: ctx?.clientIp ?? null,
          correlationId: ctx?.correlationId ?? null,
        });
        sendError(
          res,
          new AuthenticationError('Invalid API credential format.', {
            code: 'INVALID_API_KEY',
          }),
          { ctx }
        );
        return;
      }

      try {
        const result = await this.authenticateParsedKey(extracted.parsed, {
          expectedEnvironment: options?.expectedEnvironment,
          ipAddress: ctx?.clientIp ?? null,
          correlationId: ctx?.correlationId ?? null,
        });

        if (ctx) {
          ctx.apiPrincipal = result.principal;
          ctx.actorKind = 'api_consumer';
          ctx.metadata.apiEnvironment = result.principal.environment;
          ctx.metadata.apiCredentialStatus = result.credentialStatus;
        }
        res.locals = res.locals || {};
        res.locals.veriqApiPrincipal = result.principal;
        res.setHeader('X-VERIQ-API-Environment', result.principal.environment);

        logApiAuthSuccess({
          requestId: reqId,
          organizationId: result.principal.organizationId,
          environment: result.principal.environment,
          consumerId: result.principal.consumerId,
          scopes: result.principal.scopes,
        });

        next();
      } catch (err) {
        const errReason =
          err && typeof err === 'object' && 'code' in err && typeof (err as { code: unknown }).code === 'string'
            ? (err as { code: string }).code
            : 'INVALID_API_KEY';
        logApiAuthFailed({
          requestId: reqId,
          reason: errReason,
          organizationId: null,
        });

        if (err instanceof AuthenticationError || err instanceof ForbiddenError || err instanceof RateLimitError || err instanceof ServiceUnavailableError) {
          sendError(res, err, { ctx });
          return;
        }
        const classified = classifyError(err);
        if (classified instanceof ServiceUnavailableError) {
          sendError(res, classified, { ctx });
          return;
        }
        sendError(
          res,
          new AuthenticationError('API credential authentication failed.', {
            code: 'INVALID_API_KEY',
          }),
          { ctx }
        );
      }
    };
  }

  /**
   * Enforces a required API scope ONLY when the request is authenticated as an external API consumer.
   * Browser-session traffic is untouched.
   */
  public requireScopeForApiConsumer(scope: ApiScope) {
    return (req: Request, res: Response, next: NextFunction): void => {
      const ctx = getRequestContext(req);
      if (ctx?.actorKind === 'api_consumer' || ctx?.apiPrincipal) {
        if (!ctx?.apiPrincipal || !hasApiScope(ctx.apiPrincipal, scope)) {
          const reqId = ctx?.correlationId ?? resolveRequestId(req, res);
          logApiAuthFailed({
            requestId: reqId,
            reason: 'INSUFFICIENT_API_SCOPE',
            organizationId: null,
          });
          sendError(
            res,
            new ForbiddenError(
              `API credential is missing required scope "${scope}".`,
              { code: 'INSUFFICIENT_API_SCOPE' }
            ),
            { ctx }
          );
          return;
        }
      }
      next();
    };
  }

  /**
   * Strict middleware requiring a valid external API credential and optional scope.
   */
  public requireApiCredential(options?: {
    scope?: ApiScope;
    expectedEnvironment?: ApiEnvironment | null;
  }) {
    const optionalMw = this.createOptionalAuthMiddleware({
      expectedEnvironment: options?.expectedEnvironment,
    });
    return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      await optionalMw(req, res, () => {
        const ctx = getRequestContext(req);
        if (!ctx?.apiPrincipal) {
          const reqId = ctx?.correlationId ?? resolveRequestId(req, res);
          logApiAuthFailed({
            requestId: reqId,
            reason: 'API_KEY_REQUIRED',
            organizationId: null,
          });
          sendError(
            res,
            new AuthenticationError('A valid API credential is required.', {
              code: 'API_KEY_REQUIRED',
            }),
            { ctx }
          );
          return;
        }
        if (options?.scope && !hasApiScope(ctx.apiPrincipal, options.scope)) {
          const reqId = ctx?.correlationId ?? resolveRequestId(req, res);
          logApiAuthFailed({
            requestId: reqId,
            reason: 'INSUFFICIENT_API_SCOPE',
            organizationId: null,
          });
          sendError(
            res,
            new ForbiddenError(
              `API credential is missing required scope "${options.scope}".`,
              { code: 'INSUFFICIENT_API_SCOPE' }
            ),
            { ctx }
          );
          return;
        }
        next();
      });
    };
  }
}

export function createApiKeyAuthService(
  options: ApiKeyAuthServiceOptions
): ApiKeyAuthService {
  return new ApiKeyAuthService(options);
}
