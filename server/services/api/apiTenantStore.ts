import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  DatabaseNotConfiguredError,
  resolvePhase2SqlitePath,
} from '../../phase2Db.js';
import {
  ManagedPostgresStoreLifecycle,
  PostgresAdapterClosedError,
  PostgresNodeAdapter,
} from '../../postgresAdapter.js';
import { redactSensitiveText } from '../../redaction.js';
import { assertValidUuid, generateUuidV7, isValidUuid } from '../idGenerator.js';
import {
  generateApiKey,
  normalizeApiScopes,
  type ApiCredentialStatus,
  type ApiEnvironment,
  type ApiScope,
} from './apiAuth.js';
import {
  ConflictError,
  ForbiddenError,
  NotFoundError,
  ServiceUnavailableError,
  ValidationError,
} from './apiError.js';

export type OrganizationStatus = 'active' | 'suspended' | 'offboarded';
export type OrganizationPlanTier = 'pilot' | 'newsroom' | 'research' | 'enterprise';
export type ApiConsumerStatus = 'active' | 'disabled';

export const ALLOWED_TENANT_EVIDENCE_ASSESSMENTS = new Set<string>([
  'Supported',
  'Refuted',
  'Mixed Evidence',
  'Insufficient Evidence',
  'Unverifiable',
  'Strongly Supported',
  'Partially Supported',
  'Contradicted / Refuted',
  'Disputed / Conflicting',
]);

export interface ApiOrganizationRecord {
  id: string;
  slug: string;
  name: string;
  status: OrganizationStatus;
  planTier: OrganizationPlanTier;
  rateLimitRpm: number;
  burstLimit: number;
  concurrencyLimit: number;
  dailyQuota: number;
  monthlyUnitQuota: number;
  createdAt: string;
  updatedAt: string;
}

export interface ApiConsumerRecord {
  id: string;
  organizationId: string;
  name: string;
  environment: ApiEnvironment;
  status: ApiConsumerStatus;
  description: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ApiCredentialRecord {
  id: string;
  organizationId: string;
  consumerId: string;
  environment: ApiEnvironment;
  publicKeyId: string;
  keyPrefix: string;
  secretHmacSha256: string;
  pepperVersion: number;
  scopes: ApiScope[];
  status: ApiCredentialStatus;
  rotatedFromId: string | null;
  graceExpiresAt: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  revocationReason: string | null;
  lastUsedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

/**
 * Safe public summary returned by list/read/lifecycle APIs.
 * NEVER includes `secretHmacSha256` or plaintext keys.
 */
export interface PublicApiCredentialSummary {
  id: string;
  organizationId: string;
  consumerId: string;
  environment: ApiEnvironment;
  publicKeyId: string;
  keyPrefix: string;
  pepperVersion: number;
  scopes: ApiScope[];
  status: ApiCredentialStatus;
  rotatedFromId: string | null;
  graceExpiresAt: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  revocationReason: string | null;
  lastUsedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ApiAuthLookupResult {
  organization: ApiOrganizationRecord;
  consumer: ApiConsumerRecord;
  credential: ApiCredentialRecord;
}

export interface CreateOrganizationInput {
  slug: string;
  name: string;
  planTier?: OrganizationPlanTier;
  rateLimitRpm?: number;
  burstLimit?: number;
  concurrencyLimit?: number;
  dailyQuota?: number;
  monthlyUnitQuota?: number;
}

export interface CreateConsumerInput {
  organizationId: string;
  name: string;
  environment: ApiEnvironment;
  description?: string | null;
}

export interface CreateCredentialInput {
  organizationId: string;
  consumerId: string;
  scopes?: ApiScope[];
  expiresAt?: string | null;
  env?: NodeJS.ProcessEnv;
  pepperVersion?: number;
}

export interface IssuedCredentialResult {
  /** Plaintext key returned ONCE at creation/rotation. NEVER stored or logged. */
  apiKey: string;
  credential: PublicApiCredentialSummary;
}

export interface RotateCredentialInput {
  organizationId: string;
  credentialId: string;
  gracePeriodSec?: number;
  expiresAt?: string | null;
  scopes?: ApiScope[];
  env?: NodeJS.ProcessEnv;
  pepperVersion?: number;
}

export interface RevokeCredentialInput {
  organizationId: string;
  credentialId: string;
  reason?: string | null;
}

export interface ApiCredentialStore {
  readonly backend: 'sqlite' | 'postgres';
  isConfigured(): boolean;
  healthCheck(): Promise<boolean>;
  close?(): void | Promise<void>;
  // Gateway runtime reads + column-scoped last_used_at touch (matches veriq_api_gateway role)
  findAuthRecordByPublicKeyId(publicKeyId: string): Promise<ApiAuthLookupResult | null>;
  touchCredentialLastUsedAt(credentialId: string, usedAtIso: string): Promise<void>;
  // Control-plane / lifecycle methods (separate admin role in PostgreSQL)
  createOrganization(input: CreateOrganizationInput): Promise<ApiOrganizationRecord>;
  getOrganizationById(organizationId: string): Promise<ApiOrganizationRecord | null>;
  listOrganizations?(options?: { limit?: number }): Promise<ApiOrganizationRecord[]>;
  createConsumer(input: CreateConsumerInput): Promise<ApiConsumerRecord>;
  getConsumerById(
    organizationId: string,
    consumerId: string
  ): Promise<ApiConsumerRecord | null>;
  listConsumers?(
    organizationId: string,
    options?: { environment?: ApiEnvironment; limit?: number }
  ): Promise<ApiConsumerRecord[]>;
  issueCredential(input: CreateCredentialInput): Promise<IssuedCredentialResult>;
  rotateCredential(input: RotateCredentialInput): Promise<{
    previous: PublicApiCredentialSummary;
    issued: IssuedCredentialResult;
  }>;
  revokeCredential(input: RevokeCredentialInput): Promise<PublicApiCredentialSummary>;
  getCredentialById(
    organizationId: string,
    credentialId: string
  ): Promise<PublicApiCredentialSummary | null>;
  listCredentials(
    organizationId: string,
    options?: { consumerId?: string; environment?: ApiEnvironment; status?: ApiCredentialStatus }
  ): Promise<PublicApiCredentialSummary[]>;
}

export interface TenantEvidenceRecord {
  organizationId: string;
  entryId: string;
  consumerId: string | null;
  credentialId: string | null;
  query: string;
  language: 'bn' | 'en';
  assessment: string | null;
  sourceCount: number;
  payloadJson: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface UpsertTenantEvidenceInput {
  organizationId: string;
  entryId: string;
  consumerId?: string | null;
  credentialId?: string | null;
  query: string;
  language: 'bn' | 'en';
  assessment?: string | null;
  sourceCount: number;
  payloadJson: Record<string, unknown>;
}

export interface TenantEvidenceStore {
  readonly backend: 'sqlite' | 'postgres';
  isConfigured(): boolean;
  healthCheck(): Promise<boolean>;
  close?(): void | Promise<void>;
  upsertRecord(input: UpsertTenantEvidenceInput): Promise<TenantEvidenceRecord>;
  getRecord(organizationId: string, entryId: string): Promise<TenantEvidenceRecord | null>;
  listRecords(
    organizationId: string,
    options?: { limit?: number }
  ): Promise<TenantEvidenceRecord[]>;
}

export const DEFAULT_ROTATION_GRACE_SEC = 3600;
export const MAX_ROTATION_GRACE_SEC = 7 * 24 * 3600;
const ORG_SLUG_RE = /^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/;
const SAFE_ENTRY_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

export const API_GATEWAY_DEFAULT_REQUIRED_DB_ROLE = 'veriq_api_gateway';

export const FORBIDDEN_API_GATEWAY_DB_ROLES = new Set<string>([
  'postgres',
  'neondb_owner',
  'veriq_admin',
  'veriq_api_admin',
  'veriq_api_control_plane',
  'veriq_crawler_rw',
  'veriq_api_history',
  'veriq_api_ro',
  'veriq_backup_ro',
]);

const SAFE_PG_ROLE_RE = /^[a-z_][a-z0-9_]{0,62}$/;

export class ApiGatewayRoleError extends Error {
  public readonly code = 'API_GATEWAY_ROLE_MISMATCH';
  constructor(message: string) {
    super(message);
    this.name = 'ApiGatewayRoleError';
  }
}

export interface GatewayRoleVerificationResult {
  verified: true;
  currentUser: string;
  sessionUser: string;
  expectedRole: string;
}

function validatePostgresDsnFormat(dsn: string, envVarName: string): string {
  const trimmed = dsn.trim();
  if (!trimmed || trimmed.includes('CHANGE_ME')) {
    throw new DatabaseNotConfiguredError(
      `${envVarName} is missing or uses a placeholder value.`
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new DatabaseNotConfiguredError(
      `${envVarName} is not a valid PostgreSQL connection URL.`
    );
  }
  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new DatabaseNotConfiguredError(
      `${envVarName} must use the postgresql:// or postgres:// scheme.`
    );
  }
  return trimmed;
}

function extractDsnUsernameSafe(dsn: string): string | null {
  try {
    const parsed = new URL(dsn);
    const user = decodeURIComponent(parsed.username || '').trim();
    return user || null;
  } catch {
    return null;
  }
}

/**
 * Resolves the explicit least-privilege API gateway DSN.
 * NEVER falls back to DATABASE_URL, PGHOST, or VERIQ_API_CONTROL_PLANE_DATABASE_URL.
 */
export function resolveApiGatewayDsn(
  env: NodeJS.ProcessEnv = process.env
): string | null {
  const explicit = (env.VERIQ_API_GATEWAY_DATABASE_URL ?? '').trim();
  if (!explicit) return null;
  const validated = validatePostgresDsnFormat(explicit, 'VERIQ_API_GATEWAY_DATABASE_URL');
  const controlPlane = (env.VERIQ_API_CONTROL_PLANE_DATABASE_URL ?? '').trim();
  if (controlPlane && controlPlane === validated) {
    throw new DatabaseNotConfiguredError(
      'VERIQ_API_GATEWAY_DATABASE_URL must be distinct from VERIQ_API_CONTROL_PLANE_DATABASE_URL.'
    );
  }
  if (controlPlane) {
    const gwUser = extractDsnUsernameSafe(validated);
    const cpUser = extractDsnUsernameSafe(controlPlane);
    if (gwUser && cpUser && gwUser === cpUser) {
      throw new DatabaseNotConfiguredError(
        'VERIQ_API_GATEWAY_DATABASE_URL must use a separate database role from VERIQ_API_CONTROL_PLANE_DATABASE_URL.'
      );
    }
  }
  return validated;
}

/**
 * Resolves the explicit API control-plane (admin/lifecycle) DSN.
 * NEVER falls back to DATABASE_URL, PGHOST, or VERIQ_API_GATEWAY_DATABASE_URL.
 */
export function resolveApiControlPlaneDsn(
  env: NodeJS.ProcessEnv = process.env
): string | null {
  const explicit = (env.VERIQ_API_CONTROL_PLANE_DATABASE_URL ?? '').trim();
  if (!explicit) return null;
  const validated = validatePostgresDsnFormat(
    explicit,
    'VERIQ_API_CONTROL_PLANE_DATABASE_URL'
  );
  const gateway = (env.VERIQ_API_GATEWAY_DATABASE_URL ?? '').trim();
  if (gateway && gateway === validated) {
    throw new DatabaseNotConfiguredError(
      'VERIQ_API_CONTROL_PLANE_DATABASE_URL must be distinct from VERIQ_API_GATEWAY_DATABASE_URL.'
    );
  }
  if (gateway) {
    const gwUser = extractDsnUsernameSafe(gateway);
    const cpUser = extractDsnUsernameSafe(validated);
    if (gwUser && cpUser && gwUser === cpUser) {
      throw new DatabaseNotConfiguredError(
        'VERIQ_API_CONTROL_PLANE_DATABASE_URL must use a separate database role from VERIQ_API_GATEWAY_DATABASE_URL.'
      );
    }
  }
  return validated;
}

/**
 * Resolves and validates the required database role for the external API gateway adapter.
 * Defaults to `veriq_api_gateway` and forbids privileged or unrelated roles.
 */
export function resolveApiGatewayRequiredDbRole(
  env: NodeJS.ProcessEnv = process.env
): string {
  const raw = (env.VERIQ_API_GATEWAY_REQUIRED_DB_ROLE ?? '').trim();
  const role = raw || API_GATEWAY_DEFAULT_REQUIRED_DB_ROLE;
  if (!SAFE_PG_ROLE_RE.test(role)) {
    throw new DatabaseNotConfiguredError(
      'VERIQ_API_GATEWAY_REQUIRED_DB_ROLE contains an invalid PostgreSQL role identifier.'
    );
  }
  if (FORBIDDEN_API_GATEWAY_DB_ROLES.has(role)) {
    throw new DatabaseNotConfiguredError(
      'VERIQ_API_GATEWAY_REQUIRED_DB_ROLE must not be set to a privileged or unrelated database role.'
    );
  }
  return role;
}

/**
 * Verifies the active PostgreSQL role identity of a gateway adapter using a read-only
 * metadata query. Fails closed on role mismatch or forbidden roles without leaking DSNs.
 */
export async function verifyPostgresGatewayRoleIdentity(
  adapter: Pick<PostgresNodeAdapter, 'query'>,
  expectedRole: string = API_GATEWAY_DEFAULT_REQUIRED_DB_ROLE
): Promise<GatewayRoleVerificationResult> {
  if (!SAFE_PG_ROLE_RE.test(expectedRole) || FORBIDDEN_API_GATEWAY_DB_ROLES.has(expectedRole)) {
    throw new ApiGatewayRoleError(
      'Configured API gateway role is invalid or forbidden.'
    );
  }
  const res = await adapter.query(
    'SELECT current_user AS current_user, session_user AS session_user;'
  );
  const row = res.rows[0] as { current_user?: unknown; session_user?: unknown } | undefined;
  const currentUser = String(row?.current_user ?? '').trim();
  const sessionUser = String(row?.session_user ?? '').trim();
  if (!currentUser) {
    throw new ApiGatewayRoleError(
      'Unable to verify PostgreSQL role identity for API gateway adapter.'
    );
  }
  if (FORBIDDEN_API_GATEWAY_DB_ROLES.has(currentUser)) {
    throw new ApiGatewayRoleError(
      `API gateway connection rejected: role "${currentUser}" is forbidden for gateway operations (expected "${expectedRole}").`
    );
  }
  if (sessionUser && FORBIDDEN_API_GATEWAY_DB_ROLES.has(sessionUser)) {
    throw new ApiGatewayRoleError(
      `API gateway connection rejected: session role "${sessionUser}" is forbidden for gateway operations (expected "${expectedRole}").`
    );
  }
  if (currentUser !== expectedRole) {
    throw new ApiGatewayRoleError(
      `API gateway role mismatch: expected "${expectedRole}" but connected as "${currentUser}".`
    );
  }
  return {
    verified: true,
    currentUser,
    sessionUser: sessionUser || currentUser,
    expectedRole,
  };
}

function isPgUniqueViolation(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const code = (err as { code?: unknown }).code;
  return code === '23505';
}

function sanitizeControlPlaneError(err: unknown, fallbackMessage: string): Error {
  if (
    err instanceof PostgresAdapterClosedError ||
    err instanceof ServiceUnavailableError ||
    err instanceof DatabaseNotConfiguredError ||
    err instanceof ApiGatewayRoleError ||
    err instanceof ValidationError ||
    err instanceof ConflictError ||
    err instanceof ForbiddenError ||
    err instanceof NotFoundError
  ) {
    return err;
  }
  const rawCode =
    err && typeof err === 'object' ? (err as { code?: unknown }).code : undefined;
  const safeCode =
    typeof rawCode === 'string' && /^[A-Za-z0-9_.-]{1,64}$/.test(rawCode)
      ? rawCode
      : undefined;
  const sanitized = new Error(
    safeCode ? `${fallbackMessage} (code: ${safeCode})` : fallbackMessage
  );
  if (safeCode) {
    (sanitized as { code?: string }).code = safeCode;
  }
  return sanitized;
}

export function toPublicCredentialSummary(
  credential: ApiCredentialRecord
): PublicApiCredentialSummary {
  return {
    id: credential.id,
    organizationId: credential.organizationId,
    consumerId: credential.consumerId,
    environment: credential.environment,
    publicKeyId: credential.publicKeyId,
    keyPrefix: credential.keyPrefix,
    pepperVersion: credential.pepperVersion,
    scopes: [...credential.scopes],
    status: credential.status,
    rotatedFromId: credential.rotatedFromId,
    graceExpiresAt: credential.graceExpiresAt,
    expiresAt: credential.expiresAt,
    revokedAt: credential.revokedAt,
    revocationReason: credential.revocationReason,
    lastUsedAt: credential.lastUsedAt,
    createdAt: credential.createdAt,
    updatedAt: credential.updatedAt,
  };
}

function toIso(val: unknown): string {
  if (val instanceof Date) return val.toISOString();
  if (typeof val === 'string' && val.trim()) {
    const parsed = Date.parse(val);
    if (Number.isFinite(parsed)) return new Date(parsed).toISOString();
  }
  return new Date().toISOString();
}

function toOptionalIso(val: unknown): string | null {
  if (val === null || val === undefined || val === '') return null;
  if (val instanceof Date) return val.toISOString();
  if (typeof val === 'string' && val.trim()) {
    const parsed = Date.parse(val);
    if (Number.isFinite(parsed)) return new Date(parsed).toISOString();
  }
  return null;
}

function parseScopes(val: unknown): ApiScope[] {
  if (Array.isArray(val)) {
    return normalizeApiScopes(val);
  }
  if (typeof val === 'string' && val.trim()) {
    try {
      const parsed = JSON.parse(val) as unknown;
      if (Array.isArray(parsed)) {
        return normalizeApiScopes(parsed);
      }
    } catch {
      // fall through
    }
  }
  return ['evidence:verify', 'evidence:read'];
}

function parseJsonObject(val: unknown): Record<string, unknown> {
  if (val && typeof val === 'object' && !Array.isArray(val)) {
    return val as Record<string, unknown>;
  }
  if (typeof val === 'string' && val.trim()) {
    const parsed = JSON.parse(val) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  }
  return {};
}

function mapOrganizationRow(row: Record<string, unknown>): ApiOrganizationRecord {
  return {
    id: String(row.id),
    slug: String(row.slug),
    name: String(row.name),
    status: String(row.status) as OrganizationStatus,
    planTier: String(row.plan_tier) as OrganizationPlanTier,
    rateLimitRpm: Number(row.rate_limit_rpm ?? 60),
    burstLimit: Number(row.burst_limit ?? 15),
    concurrencyLimit: Number(row.concurrency_limit ?? 5),
    dailyQuota: Number(row.daily_quota ?? 1000),
    monthlyUnitQuota: Number(row.monthly_unit_quota ?? 30000),
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

function mapConsumerRow(row: Record<string, unknown>): ApiConsumerRecord {
  return {
    id: String(row.id),
    organizationId: String(row.organization_id),
    name: String(row.name),
    environment: String(row.environment) as ApiEnvironment,
    status: String(row.status) as ApiConsumerStatus,
    description: row.description ? String(row.description) : null,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

function mapCredentialRow(row: Record<string, unknown>): ApiCredentialRecord {
  return {
    id: String(row.id),
    organizationId: String(row.organization_id),
    consumerId: String(row.consumer_id),
    environment: String(row.environment) as ApiEnvironment,
    publicKeyId: String(row.public_key_id),
    keyPrefix: String(row.key_prefix),
    secretHmacSha256: String(row.secret_hmac_sha256),
    pepperVersion: Number(row.pepper_version ?? 1),
    scopes: parseScopes(row.scopes),
    status: String(row.status) as ApiCredentialStatus,
    rotatedFromId: row.rotated_from_id ? String(row.rotated_from_id) : null,
    graceExpiresAt: toOptionalIso(row.grace_expires_at),
    expiresAt: toOptionalIso(row.expires_at),
    revokedAt: toOptionalIso(row.revoked_at),
    revocationReason: row.revocation_reason ? String(row.revocation_reason) : null,
    lastUsedAt: toOptionalIso(row.last_used_at),
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

function mapTenantEvidenceRow(row: Record<string, unknown>): TenantEvidenceRecord {
  return {
    organizationId: String(row.organization_id),
    entryId: String(row.entry_id),
    consumerId: row.consumer_id ? String(row.consumer_id) : null,
    credentialId: row.credential_id ? String(row.credential_id) : null,
    query: String(row.query),
    language: row.language === 'en' ? 'en' : 'bn',
    assessment: row.assessment ? String(row.assessment) : null,
    sourceCount: Number(row.source_count ?? 0),
    payloadJson: parseJsonObject(row.payload_json),
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

function validateOrganizationInput(input: CreateOrganizationInput): {
  slug: string;
  name: string;
  planTier: OrganizationPlanTier;
  rateLimitRpm: number;
  burstLimit: number;
  concurrencyLimit: number;
  dailyQuota: number;
  monthlyUnitQuota: number;
} {
  const slug = String(input.slug ?? '').trim().toLowerCase();
  if (!ORG_SLUG_RE.test(slug)) {
    throw new ValidationError(
      'Organization slug must be 3-64 lowercase alphanumeric characters or hyphens.',
      { code: 'INVALID_ORGANIZATION_SLUG' }
    );
  }
  const name = String(input.name ?? '').trim();
  if (name.length < 2 || name.length > 160) {
    throw new ValidationError('Organization name must be between 2 and 160 characters.', {
      code: 'INVALID_ORGANIZATION_NAME',
    });
  }
  const planTier = input.planTier ?? 'pilot';
  if (
    planTier !== 'pilot' &&
    planTier !== 'newsroom' &&
    planTier !== 'research' &&
    planTier !== 'enterprise'
  ) {
    throw new ValidationError('Invalid organization planTier.', {
      code: 'INVALID_PLAN_TIER',
    });
  }
  const rateLimitRpm = Math.floor(input.rateLimitRpm ?? 60);
  const burstLimit = Math.floor(input.burstLimit ?? 15);
  const concurrencyLimit = Math.floor(input.concurrencyLimit ?? 5);
  const dailyQuota = Math.floor(input.dailyQuota ?? 1000);
  const monthlyUnitQuota = Math.floor(input.monthlyUnitQuota ?? 30000);

  if (
    rateLimitRpm < 1 ||
    burstLimit < 1 ||
    concurrencyLimit < 1 ||
    dailyQuota < 1 ||
    monthlyUnitQuota < 1
  ) {
    throw new ValidationError('Organization rate limits and quotas must be positive integers.', {
      code: 'INVALID_ORGANIZATION_LIMITS',
    });
  }

  return {
    slug,
    name,
    planTier,
    rateLimitRpm,
    burstLimit,
    concurrencyLimit,
    dailyQuota,
    monthlyUnitQuota,
  };
}

function validateEvidenceRecordInput(input: UpsertTenantEvidenceInput): {
  organizationId: string;
  entryId: string;
  consumerId: string | null;
  credentialId: string | null;
  query: string;
  language: 'bn' | 'en';
  assessment: string | null;
  sourceCount: number;
  payloadJson: string;
} {
  const organizationId = assertValidUuid(input.organizationId, 'organizationId');
  const entryId = String(input.entryId ?? '').trim();
  if (!SAFE_ENTRY_ID_RE.test(entryId)) {
    throw new ValidationError('Invalid evidence entryId format.', {
      code: 'INVALID_EVIDENCE_ID',
    });
  }
  const consumerId =
    input.consumerId && isValidUuid(input.consumerId)
      ? input.consumerId.trim().toLowerCase()
      : null;
  const credentialId =
    input.credentialId && isValidUuid(input.credentialId)
      ? input.credentialId.trim().toLowerCase()
      : null;
  const query = String(input.query ?? '').trim();
  if (!query || query.length > 1000) {
    throw new ValidationError('Evidence query must be between 1 and 1000 characters.', {
      code: 'INVALID_EVIDENCE_QUERY',
    });
  }
  const language: 'bn' | 'en' = input.language === 'en' ? 'en' : 'bn';
  const assessment =
    typeof input.assessment === 'string' && input.assessment.trim()
      ? input.assessment.trim()
      : null;
  if (assessment !== null && !ALLOWED_TENANT_EVIDENCE_ASSESSMENTS.has(assessment)) {
    throw new ValidationError('Unsupported evidence assessment label.', {
      code: 'INVALID_EVIDENCE_ASSESSMENT',
    });
  }
  const sourceCount = Math.max(0, Math.floor(Number(input.sourceCount ?? 0)));
  if (!input.payloadJson || typeof input.payloadJson !== 'object' || Array.isArray(input.payloadJson)) {
    throw new ValidationError('Evidence payloadJson must be an object.', {
      code: 'INVALID_EVIDENCE_PAYLOAD',
    });
  }
  return {
    organizationId,
    entryId,
    consumerId,
    credentialId,
    query,
    language,
    assessment,
    sourceCount,
    payloadJson: JSON.stringify(input.payloadJson),
  };
}

function normalizeOptionalFutureIso(raw: string | null | undefined, nowMs: number): string | null {
  if (raw === undefined || raw === null || raw === '') return null;
  const parsed = Date.parse(raw);
  if (!Number.isFinite(parsed) || parsed <= nowMs) {
    throw new ValidationError('expiresAt must be a valid ISO timestamp in the future.', {
      code: 'INVALID_EXPIRES_AT',
    });
  }
  return new Date(parsed).toISOString();
}

export class SqliteApiCredentialStore implements ApiCredentialStore {
  public readonly backend: 'sqlite' = 'sqlite';
  public readonly dbPath: string;
  private readonly db: DatabaseSync;
  private readonly ownsDb: boolean;
  private closed = false;

  constructor(sqlitePathOrDb?: string | DatabaseSync) {
    if (sqlitePathOrDb instanceof DatabaseSync) {
      this.dbPath = ':shared:';
      this.db = sqlitePathOrDb;
      this.ownsDb = false;
    } else {
      this.dbPath = resolvePhase2SqlitePath(sqlitePathOrDb);
      if (this.dbPath !== ':memory:') {
        fs.mkdirSync(path.dirname(path.resolve(this.dbPath)), { recursive: true });
      }
      this.db = new DatabaseSync(this.dbPath, {
        timeout: 5000,
        enableForeignKeyConstraints: true,
      });
      this.ownsDb = true;
      if (this.dbPath !== ':memory:') {
        this.db.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;');
      }
    }
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.initialize();
  }

  public getDatabase(): DatabaseSync {
    return this.db;
  }

  public isConfigured(): boolean {
    return !this.closed;
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this.ownsDb) {
      try {
        this.db.close();
      } catch {
        // Suppress repeated close errors
      }
    }
  }

  public initialize(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS organizations (
        id TEXT PRIMARY KEY,
        slug TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'offboarded')),
        plan_tier TEXT NOT NULL DEFAULT 'pilot' CHECK (plan_tier IN ('pilot', 'newsroom', 'research', 'enterprise')),
        rate_limit_rpm INTEGER NOT NULL DEFAULT 60 CHECK (rate_limit_rpm > 0),
        burst_limit INTEGER NOT NULL DEFAULT 15 CHECK (burst_limit > 0),
        concurrency_limit INTEGER NOT NULL DEFAULT 5 CHECK (concurrency_limit > 0),
        daily_quota INTEGER NOT NULL DEFAULT 1000 CHECK (daily_quota > 0),
        monthly_unit_quota INTEGER NOT NULL DEFAULT 30000 CHECK (monthly_unit_quota > 0),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS api_consumers (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        environment TEXT NOT NULL CHECK (environment IN ('live', 'test')),
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
        description TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (organization_id, id),
        UNIQUE (organization_id, id, environment),
        UNIQUE (organization_id, environment, name)
      );

      CREATE TABLE IF NOT EXISTS api_credentials (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        consumer_id TEXT NOT NULL,
        environment TEXT NOT NULL CHECK (environment IN ('live', 'test')),
        public_key_id TEXT NOT NULL UNIQUE,
        key_prefix TEXT NOT NULL UNIQUE,
        secret_hmac_sha256 TEXT NOT NULL UNIQUE,
        pepper_version INTEGER NOT NULL DEFAULT 1 CHECK (pepper_version >= 1),
        scopes TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotating', 'revoked', 'expired')),
        rotated_from_id TEXT REFERENCES api_credentials(id) ON DELETE SET NULL,
        grace_expires_at TEXT,
        expires_at TEXT,
        revoked_at TEXT,
        revocation_reason TEXT,
        last_used_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (organization_id, id),
        FOREIGN KEY (organization_id, consumer_id, environment)
          REFERENCES api_consumers(organization_id, id, environment) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_sqlite_api_credentials_org_status
        ON api_credentials (organization_id, status, created_at DESC);
    `);
  }

  public async healthCheck(): Promise<boolean> {
    if (this.closed) return false;
    try {
      const row = this.db.prepare('SELECT 1 AS ok').get() as { ok: number } | undefined;
      return row?.ok === 1;
    } catch {
      return false;
    }
  }

  public async findAuthRecordByPublicKeyId(
    publicKeyId: string
  ): Promise<ApiAuthLookupResult | null> {
    const row = this.db
      .prepare(
        `
        SELECT
          c.id AS cred_id,
          c.organization_id AS cred_organization_id,
          c.consumer_id AS cred_consumer_id,
          c.environment AS cred_environment,
          c.public_key_id AS cred_public_key_id,
          c.key_prefix AS cred_key_prefix,
          c.secret_hmac_sha256 AS cred_secret_hmac_sha256,
          c.pepper_version AS cred_pepper_version,
          c.scopes AS cred_scopes,
          c.status AS cred_status,
          c.rotated_from_id AS cred_rotated_from_id,
          c.grace_expires_at AS cred_grace_expires_at,
          c.expires_at AS cred_expires_at,
          c.revoked_at AS cred_revoked_at,
          c.revocation_reason AS cred_revocation_reason,
          c.last_used_at AS cred_last_used_at,
          c.created_at AS cred_created_at,
          c.updated_at AS cred_updated_at,
          o.id AS org_id,
          o.slug AS org_slug,
          o.name AS org_name,
          o.status AS org_status,
          o.plan_tier AS org_plan_tier,
          o.rate_limit_rpm AS org_rate_limit_rpm,
          o.burst_limit AS org_burst_limit,
          o.concurrency_limit AS org_concurrency_limit,
          o.daily_quota AS org_daily_quota,
          o.monthly_unit_quota AS org_monthly_unit_quota,
          o.created_at AS org_created_at,
          o.updated_at AS org_updated_at,
          con.id AS con_id,
          con.organization_id AS con_organization_id,
          con.name AS con_name,
          con.environment AS con_environment,
          con.status AS con_status,
          con.description AS con_description,
          con.created_at AS con_created_at,
          con.updated_at AS con_updated_at
        FROM api_credentials c
        JOIN organizations o ON o.id = c.organization_id
        JOIN api_consumers con ON con.id = c.consumer_id AND con.organization_id = c.organization_id
        WHERE c.public_key_id = ?
        LIMIT 1;
        `
      )
      .get(publicKeyId) as Record<string, unknown> | undefined;

    if (!row) return null;

    return {
      organization: mapOrganizationRow({
        id: row.org_id,
        slug: row.org_slug,
        name: row.org_name,
        status: row.org_status,
        plan_tier: row.org_plan_tier,
        rate_limit_rpm: row.org_rate_limit_rpm,
        burst_limit: row.org_burst_limit,
        concurrency_limit: row.org_concurrency_limit,
        daily_quota: row.org_daily_quota,
        monthly_unit_quota: row.org_monthly_unit_quota,
        created_at: row.org_created_at,
        updated_at: row.org_updated_at,
      }),
      consumer: mapConsumerRow({
        id: row.con_id,
        organization_id: row.con_organization_id,
        name: row.con_name,
        environment: row.con_environment,
        status: row.con_status,
        description: row.con_description,
        created_at: row.con_created_at,
        updated_at: row.con_updated_at,
      }),
      credential: mapCredentialRow({
        id: row.cred_id,
        organization_id: row.cred_organization_id,
        consumer_id: row.cred_consumer_id,
        environment: row.cred_environment,
        public_key_id: row.cred_public_key_id,
        key_prefix: row.cred_key_prefix,
        secret_hmac_sha256: row.cred_secret_hmac_sha256,
        pepper_version: row.cred_pepper_version,
        scopes: row.cred_scopes,
        status: row.cred_status,
        rotated_from_id: row.cred_rotated_from_id,
        grace_expires_at: row.cred_grace_expires_at,
        expires_at: row.cred_expires_at,
        revoked_at: row.cred_revoked_at,
        revocation_reason: row.cred_revocation_reason,
        last_used_at: row.cred_last_used_at,
        created_at: row.cred_created_at,
        updated_at: row.cred_updated_at,
      }),
    };
  }

  public async touchCredentialLastUsedAt(credentialId: string, usedAtIso: string): Promise<void> {
    if (!isValidUuid(credentialId)) return;
    this.db
      .prepare('UPDATE api_credentials SET last_used_at = ? WHERE id = ?;')
      .run(usedAtIso, credentialId.trim().toLowerCase());
  }

  public async createOrganization(input: CreateOrganizationInput): Promise<ApiOrganizationRecord> {
    const valid = validateOrganizationInput(input);
    const id = generateUuidV7();
    const nowIso = new Date().toISOString();
    try {
      this.db
        .prepare(
          `
          INSERT INTO organizations (
            id, slug, name, status, plan_tier,
            rate_limit_rpm, burst_limit, concurrency_limit, daily_quota, monthly_unit_quota,
            created_at, updated_at
          ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?);
          `
        )
        .run(
          id,
          valid.slug,
          valid.name,
          valid.planTier,
          valid.rateLimitRpm,
          valid.burstLimit,
          valid.concurrencyLimit,
          valid.dailyQuota,
          valid.monthlyUnitQuota,
          nowIso,
          nowIso
        );
    } catch (err) {
      if (String((err as { code?: unknown }).code ?? '').includes('CONSTRAINT')) {
        throw new ConflictError('An organization with this slug already exists.', {
          code: 'ORGANIZATION_SLUG_CONFLICT',
        });
      }
      throw err;
    }
    const row = this.db
      .prepare('SELECT * FROM organizations WHERE id = ? LIMIT 1;')
      .get(id) as Record<string, unknown>;
    return mapOrganizationRow(row);
  }

  public async getOrganizationById(organizationId: string): Promise<ApiOrganizationRecord | null> {
    if (!isValidUuid(organizationId)) return null;
    const row = this.db
      .prepare('SELECT * FROM organizations WHERE id = ? LIMIT 1;')
      .get(organizationId.trim().toLowerCase()) as Record<string, unknown> | undefined;
    return row ? mapOrganizationRow(row) : null;
  }

  public async listOrganizations(options?: { limit?: number }): Promise<ApiOrganizationRecord[]> {
    const limit = Math.max(1, Math.min(Math.floor(options?.limit ?? 100), 200));
    const rows = this.db
      .prepare('SELECT * FROM organizations ORDER BY created_at DESC LIMIT ?;')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map(mapOrganizationRow);
  }

  public async createConsumer(input: CreateConsumerInput): Promise<ApiConsumerRecord> {
    const organizationId = assertValidUuid(input.organizationId, 'organizationId');
    const name = String(input.name ?? '').trim();
    if (name.length < 2 || name.length > 120) {
      throw new ValidationError('Consumer name must be between 2 and 120 characters.', {
        code: 'INVALID_CONSUMER_NAME',
      });
    }
    if (input.environment !== 'live' && input.environment !== 'test') {
      throw new ValidationError('Consumer environment must be "live" or "test".', {
        code: 'INVALID_CONSUMER_ENVIRONMENT',
      });
    }
    const org = await this.getOrganizationById(organizationId);
    if (!org) {
      throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
    }
    const description =
      typeof input.description === 'string' && input.description.trim()
        ? redactSensitiveText(input.description.trim(), { maxLength: 300 })
        : null;
    const id = generateUuidV7();
    const nowIso = new Date().toISOString();
    try {
      this.db
        .prepare(
          `
          INSERT INTO api_consumers (
            id, organization_id, name, environment, status, description, created_at, updated_at
          ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?);
          `
        )
        .run(id, organizationId, name, input.environment, description, nowIso, nowIso);
    } catch (err) {
      if (String((err as { code?: unknown }).code ?? '').includes('CONSTRAINT')) {
        throw new ConflictError('A consumer with this name already exists in this environment.', {
          code: 'CONSUMER_NAME_CONFLICT',
        });
      }
      throw err;
    }
    const row = this.db
      .prepare('SELECT * FROM api_consumers WHERE id = ? LIMIT 1;')
      .get(id) as Record<string, unknown>;
    return mapConsumerRow(row);
  }

  public async getConsumerById(
    organizationId: string,
    consumerId: string
  ): Promise<ApiConsumerRecord | null> {
    if (!isValidUuid(organizationId) || !isValidUuid(consumerId)) return null;
    const row = this.db
      .prepare('SELECT * FROM api_consumers WHERE organization_id = ? AND id = ? LIMIT 1;')
      .get(organizationId.trim().toLowerCase(), consumerId.trim().toLowerCase()) as
      | Record<string, unknown>
      | undefined;
    return row ? mapConsumerRow(row) : null;
  }

  public async listConsumers(
    organizationId: string,
    options?: { environment?: ApiEnvironment; limit?: number }
  ): Promise<ApiConsumerRecord[]> {
    const cleanOrgId = assertValidUuid(organizationId, 'organizationId');
    const limit = Math.max(1, Math.min(Math.floor(options?.limit ?? 100), 200));
    if (options?.environment === 'live' || options?.environment === 'test') {
      const rows = this.db
        .prepare(
          'SELECT * FROM api_consumers WHERE organization_id = ? AND environment = ? ORDER BY created_at DESC LIMIT ?;'
        )
        .all(cleanOrgId, options.environment, limit) as Array<Record<string, unknown>>;
      return rows.map(mapConsumerRow);
    }
    const rows = this.db
      .prepare('SELECT * FROM api_consumers WHERE organization_id = ? ORDER BY created_at DESC LIMIT ?;')
      .all(cleanOrgId, limit) as Array<Record<string, unknown>>;
    return rows.map(mapConsumerRow);
  }

  public async issueCredential(input: CreateCredentialInput): Promise<IssuedCredentialResult> {
    const organizationId = assertValidUuid(input.organizationId, 'organizationId');
    const consumerId = assertValidUuid(input.consumerId, 'consumerId');
    const consumer = await this.getConsumerById(organizationId, consumerId);
    if (!consumer) {
      throw new NotFoundError('API consumer not found for this organization.', {
        code: 'CONSUMER_NOT_FOUND',
      });
    }
    if (consumer.status !== 'active') {
      throw new ForbiddenError('Cannot issue credentials for a disabled API consumer.', {
        code: 'API_CONSUMER_DISABLED',
      });
    }

    const scopes = normalizeApiScopes(input.scopes);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresAt = normalizeOptionalFutureIso(input.expiresAt, nowMs);
    const keyMaterial = generateApiKey({
      environment: consumer.environment,
      env: input.env,
      pepperVersion: input.pepperVersion,
    });
    const id = generateUuidV7();

    this.db
      .prepare(
        `
        INSERT INTO api_credentials (
          id, organization_id, consumer_id, environment,
          public_key_id, key_prefix, secret_hmac_sha256, pepper_version,
          scopes, status, rotated_from_id, grace_expires_at, expires_at,
          revoked_at, revocation_reason, last_used_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', NULL, NULL, ?, NULL, NULL, NULL, ?, ?);
        `
      )
      .run(
        id,
        organizationId,
        consumerId,
        consumer.environment,
        keyMaterial.publicKeyId,
        keyMaterial.keyPrefix,
        keyMaterial.secretHmacSha256,
        keyMaterial.pepperVersion,
        JSON.stringify(scopes),
        expiresAt,
        nowIso,
        nowIso
      );

    const row = this.db
      .prepare('SELECT * FROM api_credentials WHERE id = ? LIMIT 1;')
      .get(id) as Record<string, unknown>;

    return {
      apiKey: keyMaterial.plaintextKey,
      credential: toPublicCredentialSummary(mapCredentialRow(row)),
    };
  }

  public async rotateCredential(input: RotateCredentialInput): Promise<{
    previous: PublicApiCredentialSummary;
    issued: IssuedCredentialResult;
  }> {
    const organizationId = assertValidUuid(input.organizationId, 'organizationId');
    const credentialId = assertValidUuid(input.credentialId, 'credentialId');
    const gracePeriodSec = Math.floor(input.gracePeriodSec ?? DEFAULT_ROTATION_GRACE_SEC);
    if (gracePeriodSec < 0 || gracePeriodSec > MAX_ROTATION_GRACE_SEC) {
      throw new ValidationError(
        `gracePeriodSec must be between 0 and ${MAX_ROTATION_GRACE_SEC} seconds.`,
        { code: 'INVALID_GRACE_PERIOD' }
      );
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const existingRow = this.db
        .prepare('SELECT * FROM api_credentials WHERE organization_id = ? AND id = ? LIMIT 1;')
        .get(organizationId, credentialId) as Record<string, unknown> | undefined;

      if (!existingRow) {
        throw new NotFoundError('API credential not found for this organization.', {
          code: 'API_CREDENTIAL_NOT_FOUND',
        });
      }

      const existing = mapCredentialRow(existingRow);
      if (existing.status === 'revoked' || existing.revokedAt !== null) {
        throw new ConflictError('Revoked API credentials cannot be rotated.', {
          code: 'API_KEY_REVOKED',
        });
      }
      if (existing.status === 'expired') {
        throw new ConflictError('Expired API credentials cannot be rotated.', {
          code: 'API_KEY_EXPIRED',
        });
      }

      const scopes = input.scopes ? normalizeApiScopes(input.scopes) : existing.scopes;
      const expiresAt = normalizeOptionalFutureIso(input.expiresAt, nowMs);
      const keyMaterial = generateApiKey({
        environment: existing.environment,
        env: input.env,
        pepperVersion: input.pepperVersion,
      });
      const newId = generateUuidV7();
      const graceExpiresAt =
        gracePeriodSec > 0 ? new Date(nowMs + gracePeriodSec * 1000).toISOString() : null;

      if (gracePeriodSec === 0) {
        this.db
          .prepare(
            `
            UPDATE api_credentials
            SET status = 'revoked',
                revoked_at = ?,
                revocation_reason = 'rotated_immediate',
                grace_expires_at = NULL,
                updated_at = ?
            WHERE organization_id = ? AND id = ?;
            `
          )
          .run(nowIso, nowIso, organizationId, credentialId);
      } else {
        this.db
          .prepare(
            `
            UPDATE api_credentials
            SET status = 'rotating',
                grace_expires_at = ?,
                updated_at = ?
            WHERE organization_id = ? AND id = ?;
            `
          )
          .run(graceExpiresAt, nowIso, organizationId, credentialId);
      }

      this.db
        .prepare(
          `
          INSERT INTO api_credentials (
            id, organization_id, consumer_id, environment,
            public_key_id, key_prefix, secret_hmac_sha256, pepper_version,
            scopes, status, rotated_from_id, grace_expires_at, expires_at,
            revoked_at, revocation_reason, last_used_at, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, NULL, ?, NULL, NULL, NULL, ?, ?);
          `
        )
        .run(
          newId,
          organizationId,
          existing.consumerId,
          existing.environment,
          keyMaterial.publicKeyId,
          keyMaterial.keyPrefix,
          keyMaterial.secretHmacSha256,
          keyMaterial.pepperVersion,
          JSON.stringify(scopes),
          existing.id,
          expiresAt,
          nowIso,
          nowIso
        );

      const updatedOldRow = this.db
        .prepare('SELECT * FROM api_credentials WHERE id = ? LIMIT 1;')
        .get(credentialId) as Record<string, unknown>;
      const newRow = this.db
        .prepare('SELECT * FROM api_credentials WHERE id = ? LIMIT 1;')
        .get(newId) as Record<string, unknown>;

      this.db.exec('COMMIT;');
      return {
        previous: toPublicCredentialSummary(mapCredentialRow(updatedOldRow)),
        issued: {
          apiKey: keyMaterial.plaintextKey,
          credential: toPublicCredentialSummary(mapCredentialRow(newRow)),
        },
      };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  public async revokeCredential(
    input: RevokeCredentialInput
  ): Promise<PublicApiCredentialSummary> {
    const organizationId = assertValidUuid(input.organizationId, 'organizationId');
    const credentialId = assertValidUuid(input.credentialId, 'credentialId');
    const reason =
      typeof input.reason === 'string' && input.reason.trim()
        ? redactSensitiveText(input.reason.trim(), { maxLength: 240 })
        : 'revoked_by_admin';
    const nowIso = new Date().toISOString();

    const existingRow = this.db
      .prepare('SELECT * FROM api_credentials WHERE organization_id = ? AND id = ? LIMIT 1;')
      .get(organizationId, credentialId) as Record<string, unknown> | undefined;

    if (!existingRow) {
      throw new NotFoundError('API credential not found for this organization.', {
        code: 'API_CREDENTIAL_NOT_FOUND',
      });
    }

    const existing = mapCredentialRow(existingRow);
    if (existing.status === 'revoked' && existing.revokedAt !== null) {
      return toPublicCredentialSummary(existing);
    }

    this.db
      .prepare(
        `
        UPDATE api_credentials
        SET status = 'revoked',
            revoked_at = ?,
            revocation_reason = ?,
            grace_expires_at = NULL,
            updated_at = ?
        WHERE organization_id = ? AND id = ?;
        `
      )
      .run(nowIso, reason, nowIso, organizationId, credentialId);

    const updatedRow = this.db
      .prepare('SELECT * FROM api_credentials WHERE id = ? LIMIT 1;')
      .get(credentialId) as Record<string, unknown>;
    return toPublicCredentialSummary(mapCredentialRow(updatedRow));
  }

  public async getCredentialById(
    organizationId: string,
    credentialId: string
  ): Promise<PublicApiCredentialSummary | null> {
    if (!isValidUuid(organizationId) || !isValidUuid(credentialId)) return null;
    const row = this.db
      .prepare('SELECT * FROM api_credentials WHERE organization_id = ? AND id = ? LIMIT 1;')
      .get(organizationId.trim().toLowerCase(), credentialId.trim().toLowerCase()) as
      | Record<string, unknown>
      | undefined;
    return row ? toPublicCredentialSummary(mapCredentialRow(row)) : null;
  }

  public async listCredentials(
    organizationId: string,
    options?: { consumerId?: string; environment?: ApiEnvironment; status?: ApiCredentialStatus }
  ): Promise<PublicApiCredentialSummary[]> {
    const cleanOrgId = assertValidUuid(organizationId, 'organizationId');
    const clauses = ['organization_id = ?'];
    const params: (string | number)[] = [cleanOrgId];
    if (options?.consumerId && isValidUuid(options.consumerId)) {
      clauses.push('consumer_id = ?');
      params.push(options.consumerId.trim().toLowerCase());
    }
    if (options?.environment === 'live' || options?.environment === 'test') {
      clauses.push('environment = ?');
      params.push(options.environment);
    }
    if (
      options?.status === 'active' ||
      options?.status === 'rotating' ||
      options?.status === 'revoked' ||
      options?.status === 'expired'
    ) {
      clauses.push('status = ?');
      params.push(options.status);
    }
    const rows = this.db
      .prepare(
        `
        SELECT * FROM api_credentials
        WHERE ${clauses.join(' AND ')}
        ORDER BY created_at DESC;
        `
      )
      .all(...params) as Record<string, unknown>[];
    return rows.map((row) => toPublicCredentialSummary(mapCredentialRow(row)));
  }
}

export interface PostgresApiCredentialStoreOptions {
  /** Gateway-role adapter (SELECT on org/consumer/credential + UPDATE(last_used_at) only). */
  gatewayAdapter?: PostgresNodeAdapter;
  /** Admin/control-plane adapter used for organization/consumer/credential lifecycle operations. */
  adminAdapter?: PostgresNodeAdapter;
  /**
   * Explicitly enforce `SELECT current_user, session_user` role check before gateway queries.
   * Defaults to `true` when constructed from VERIQ_API_GATEWAY_DATABASE_URL env config,
   * and `false` when a pre-built mock gatewayAdapter is injected directly.
   */
  enforceGatewayRoleVerification?: boolean;
  /** Override expected gateway PostgreSQL role (defaults to VERIQ_API_GATEWAY_REQUIRED_DB_ROLE or 'veriq_api_gateway'). */
  expectedGatewayRole?: string;
  getEnv?: () => NodeJS.ProcessEnv;
}

export class PostgresApiCredentialStore implements ApiCredentialStore {
  public readonly backend: 'postgres' = 'postgres';
  private readonly injectedGatewayAdapter: PostgresNodeAdapter | null;
  private readonly injectedAdminAdapter: PostgresNodeAdapter | null;
  private readonly enforceGatewayRoleVerification: boolean;
  private readonly explicitExpectedGatewayRole: string | null;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly lifecycle = new ManagedPostgresStoreLifecycle();
  private ownedGatewayAdapter: PostgresNodeAdapter | null = null;
  private ownedGatewayDsn: string | null = null;
  private ownedAdminAdapter: PostgresNodeAdapter | null = null;
  private ownedAdminDsn: string | null = null;
  private verifiedGatewayAdapterRef: PostgresNodeAdapter | null = null;

  constructor(options?: PostgresApiCredentialStoreOptions) {
    this.injectedGatewayAdapter = options?.gatewayAdapter ?? null;
    this.injectedAdminAdapter = options?.adminAdapter ?? null;
    this.enforceGatewayRoleVerification =
      options?.enforceGatewayRoleVerification ?? !options?.gatewayAdapter;
    this.explicitExpectedGatewayRole = options?.expectedGatewayRole?.trim() || null;
    this.getEnv = options?.getEnv ?? (() => process.env);
  }

  private resolveGatewayDsn(): string | null {
    return resolveApiGatewayDsn(this.getEnv());
  }

  private resolveControlPlaneDsn(): string | null {
    return resolveApiControlPlaneDsn(this.getEnv());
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

  public isGatewayConfigured(): boolean {
    if (this.lifecycle.isClosed()) return false;
    if (this.injectedGatewayAdapter) return true;
    try {
      return Boolean(this.resolveGatewayDsn());
    } catch {
      return false;
    }
  }

  public isAdminConfigured(): boolean {
    if (this.lifecycle.isClosed()) return false;
    if (this.injectedAdminAdapter) return true;
    try {
      return Boolean(this.resolveControlPlaneDsn());
    } catch {
      return false;
    }
  }

  public isConfigured(): boolean {
    return this.isGatewayConfigured();
  }

  private getGatewayAdapter(): PostgresNodeAdapter {
    this.lifecycle.assertOpen('PostgreSQL API credential gateway store has been shut down.');
    if (this.injectedGatewayAdapter) {
      return this.lifecycle.wrapAdapter(this.injectedGatewayAdapter);
    }
    const dsn = this.resolveGatewayDsn();
    if (!dsn) {
      throw new DatabaseNotConfiguredError(
        'VERIQ_API_GATEWAY_DATABASE_URL is required for PostgreSQL external API authentication (no fallback to DATABASE_URL).'
      );
    }
    if (this.ownedGatewayAdapter && this.ownedGatewayDsn === dsn) {
      return this.lifecycle.wrapAdapter(this.ownedGatewayAdapter);
    }
    const adapter = new PostgresNodeAdapter({ connectionString: dsn, env: this.getEnv() });
    this.ownedGatewayAdapter = adapter;
    this.ownedGatewayDsn = dsn;
    this.verifiedGatewayAdapterRef = null;
    return this.lifecycle.wrapAdapter(adapter);
  }

  private getAdminAdapter(): PostgresNodeAdapter {
    this.lifecycle.assertOpen('PostgreSQL API credential admin store has been shut down.');
    if (this.injectedAdminAdapter) {
      return this.lifecycle.wrapAdapter(this.injectedAdminAdapter);
    }
    const dsn = this.resolveControlPlaneDsn();
    if (!dsn) {
      throw new DatabaseNotConfiguredError(
        'VERIQ_API_CONTROL_PLANE_DATABASE_URL is required for PostgreSQL API organization/consumer/credential lifecycle operations (no fallback to DATABASE_URL or gateway adapter).'
      );
    }
    if (this.ownedAdminAdapter && this.ownedAdminDsn === dsn) {
      return this.lifecycle.wrapAdapter(this.ownedAdminAdapter);
    }
    const adapter = new PostgresNodeAdapter({ connectionString: dsn, env: this.getEnv() });
    this.ownedAdminAdapter = adapter;
    this.ownedAdminDsn = dsn;
    return this.lifecycle.wrapAdapter(adapter);
  }

  /**
   * Explicitly verifies that the gateway connection operates under the least-privilege
   * `veriq_api_gateway` role (or VERIQ_API_GATEWAY_REQUIRED_DB_ROLE).
   */
  public async verifyGatewayRoleIdentity(options?: {
    force?: boolean;
  }): Promise<GatewayRoleVerificationResult> {
    const adapter = this.getGatewayAdapter();
    const rawTarget = this.injectedGatewayAdapter ?? this.ownedGatewayAdapter ?? adapter;
    const expectedRole = this.resolveExpectedGatewayRole();
    const result = await verifyPostgresGatewayRoleIdentity(adapter, expectedRole);
    if (options?.force || this.verifiedGatewayAdapterRef !== rawTarget) {
      this.verifiedGatewayAdapterRef = rawTarget;
    }
    return result;
  }

  private async ensureGatewayAdapterReady(): Promise<PostgresNodeAdapter> {
    const adapter = this.getGatewayAdapter();
    const rawTarget = this.injectedGatewayAdapter ?? this.ownedGatewayAdapter ?? adapter;
    if (this.enforceGatewayRoleVerification && this.verifiedGatewayAdapterRef !== rawTarget) {
      const expectedRole = this.resolveExpectedGatewayRole();
      await verifyPostgresGatewayRoleIdentity(adapter, expectedRole);
      this.verifiedGatewayAdapterRef = rawTarget;
    }
    return adapter;
  }

  public async close(): Promise<void> {
    return this.lifecycle.drainAndClose(async () => {
      const gateway = this.ownedGatewayAdapter;
      const admin = this.ownedAdminAdapter;
      this.ownedGatewayAdapter = null;
      this.ownedGatewayDsn = null;
      this.ownedAdminAdapter = null;
      this.ownedAdminDsn = null;
      this.verifiedGatewayAdapterRef = null;
      const results = await Promise.allSettled([
        gateway ? gateway.close() : Promise.resolve(),
        admin ? admin.close() : Promise.resolve(),
      ]);
      const failures = results.filter(
        (r): r is PromiseRejectedResult => r.status === 'rejected'
      );
      if (failures.length > 0) {
        const firstReason = failures[0].reason;
        throw firstReason instanceof Error
          ? firstReason
          : new Error(`Failed to close ${failures.length} PostgreSQL credential store adapter(s).`);
      }
    });
  }

  public async healthCheck(): Promise<boolean> {
    if (this.lifecycle.isClosed() || !this.isGatewayConfigured()) return false;
    try {
      const adapter = await this.ensureGatewayAdapterReady();
      const res = await adapter.query('SELECT 1 AS ok;');
      return res.rows[0]?.ok === 1;
    } catch {
      return false;
    }
  }

  public async findAuthRecordByPublicKeyId(
    publicKeyId: string
  ): Promise<ApiAuthLookupResult | null> {
    const adapter = await this.ensureGatewayAdapterReady();
    const res = await adapter.query(
      `
      SELECT
        c.id AS cred_id,
        c.organization_id AS cred_organization_id,
        c.consumer_id AS cred_consumer_id,
        c.environment AS cred_environment,
        c.public_key_id AS cred_public_key_id,
        c.key_prefix AS cred_key_prefix,
        c.secret_hmac_sha256 AS cred_secret_hmac_sha256,
        c.pepper_version AS cred_pepper_version,
        c.scopes AS cred_scopes,
        c.status AS cred_status,
        c.rotated_from_id AS cred_rotated_from_id,
        c.grace_expires_at AS cred_grace_expires_at,
        c.expires_at AS cred_expires_at,
        c.revoked_at AS cred_revoked_at,
        c.revocation_reason AS cred_revocation_reason,
        c.last_used_at AS cred_last_used_at,
        c.created_at AS cred_created_at,
        c.updated_at AS cred_updated_at,
        o.id AS org_id,
        o.slug AS org_slug,
        o.name AS org_name,
        o.status AS org_status,
        o.plan_tier AS org_plan_tier,
        o.rate_limit_rpm AS org_rate_limit_rpm,
        o.burst_limit AS org_burst_limit,
        o.concurrency_limit AS org_concurrency_limit,
        o.daily_quota AS org_daily_quota,
        o.monthly_unit_quota AS org_monthly_unit_quota,
        o.created_at AS org_created_at,
        o.updated_at AS org_updated_at,
        con.id AS con_id,
        con.organization_id AS con_organization_id,
        con.name AS con_name,
        con.environment AS con_environment,
        con.status AS con_status,
        con.description AS con_description,
        con.created_at AS con_created_at,
        con.updated_at AS con_updated_at
      FROM public.api_credentials c
      JOIN public.organizations o ON o.id = c.organization_id
      JOIN public.api_consumers con ON con.id = c.consumer_id AND con.organization_id = c.organization_id
      WHERE c.public_key_id = $1
      LIMIT 1;
      `,
      [publicKeyId]
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      organization: mapOrganizationRow({
        id: row.org_id,
        slug: row.org_slug,
        name: row.org_name,
        status: row.org_status,
        plan_tier: row.org_plan_tier,
        rate_limit_rpm: row.org_rate_limit_rpm,
        burst_limit: row.org_burst_limit,
        concurrency_limit: row.org_concurrency_limit,
        daily_quota: row.org_daily_quota,
        monthly_unit_quota: row.org_monthly_unit_quota,
        created_at: row.org_created_at,
        updated_at: row.org_updated_at,
      }),
      consumer: mapConsumerRow({
        id: row.con_id,
        organization_id: row.con_organization_id,
        name: row.con_name,
        environment: row.con_environment,
        status: row.con_status,
        description: row.con_description,
        created_at: row.con_created_at,
        updated_at: row.con_updated_at,
      }),
      credential: mapCredentialRow({
        id: row.cred_id,
        organization_id: row.cred_organization_id,
        consumer_id: row.cred_consumer_id,
        environment: row.cred_environment,
        public_key_id: row.cred_public_key_id,
        key_prefix: row.cred_key_prefix,
        secret_hmac_sha256: row.cred_secret_hmac_sha256,
        pepper_version: row.cred_pepper_version,
        scopes: row.cred_scopes,
        status: row.cred_status,
        rotated_from_id: row.cred_rotated_from_id,
        grace_expires_at: row.cred_grace_expires_at,
        expires_at: row.cred_expires_at,
        revoked_at: row.cred_revoked_at,
        revocation_reason: row.cred_revocation_reason,
        last_used_at: row.cred_last_used_at,
        created_at: row.cred_created_at,
        updated_at: row.cred_updated_at,
      }),
    };
  }

  public async touchCredentialLastUsedAt(credentialId: string, usedAtIso: string): Promise<void> {
    if (!isValidUuid(credentialId)) return;
    // Column-scoped UPDATE matches veriq_api_gateway least-privilege grant in role 006.
    const adapter = await this.ensureGatewayAdapterReady();
    await adapter.query(
      'UPDATE public.api_credentials SET last_used_at = $2::timestamptz WHERE id = $1::uuid;',
      [credentialId.trim().toLowerCase(), usedAtIso]
    );
  }

  public async createOrganization(input: CreateOrganizationInput): Promise<ApiOrganizationRecord> {
    const valid = validateOrganizationInput(input);
    const id = generateUuidV7();
    try {
      const res = await this.getAdminAdapter().query(
        `
        INSERT INTO public.organizations (
          id, slug, name, status, plan_tier,
          rate_limit_rpm, burst_limit, concurrency_limit, daily_quota, monthly_unit_quota
        ) VALUES ($1::uuid, $2, $3, 'active', $4, $5, $6, $7, $8, $9)
        RETURNING *;
        `,
        [
          id,
          valid.slug,
          valid.name,
          valid.planTier,
          valid.rateLimitRpm,
          valid.burstLimit,
          valid.concurrencyLimit,
          valid.dailyQuota,
          valid.monthlyUnitQuota,
        ]
      );
      return mapOrganizationRow(res.rows[0]);
    } catch (err) {
      if (isPgUniqueViolation(err)) {
        throw new ConflictError('An organization with this slug already exists.', {
          code: 'ORGANIZATION_SLUG_CONFLICT',
        });
      }
      throw sanitizeControlPlaneError(err, 'Failed to create API organization.');
    }
  }

  public async getOrganizationById(organizationId: string): Promise<ApiOrganizationRecord | null> {
    if (!isValidUuid(organizationId)) return null;
    try {
      const res = await this.getAdminAdapter().query(
        'SELECT * FROM public.organizations WHERE id = $1::uuid LIMIT 1;',
        [organizationId.trim().toLowerCase()]
      );
      return res.rows[0] ? mapOrganizationRow(res.rows[0]) : null;
    } catch (err) {
      throw sanitizeControlPlaneError(err, 'Failed to read API organization.');
    }
  }

  public async listOrganizations(options?: { limit?: number }): Promise<ApiOrganizationRecord[]> {
    const limit = Math.max(1, Math.min(Math.floor(options?.limit ?? 100), 200));
    try {
      const res = await this.getAdminAdapter().query(
        'SELECT * FROM public.organizations ORDER BY created_at DESC LIMIT $1;',
        [limit]
      );
      return res.rows.map(mapOrganizationRow);
    } catch (err) {
      throw sanitizeControlPlaneError(err, 'Failed to list API organizations.');
    }
  }

  public async createConsumer(input: CreateConsumerInput): Promise<ApiConsumerRecord> {
    const organizationId = assertValidUuid(input.organizationId, 'organizationId');
    const name = String(input.name ?? '').trim();
    if (name.length < 2 || name.length > 120) {
      throw new ValidationError('Consumer name must be between 2 and 120 characters.', {
        code: 'INVALID_CONSUMER_NAME',
      });
    }
    if (input.environment !== 'live' && input.environment !== 'test') {
      throw new ValidationError('Consumer environment must be "live" or "test".', {
        code: 'INVALID_CONSUMER_ENVIRONMENT',
      });
    }
    const id = generateUuidV7();
    const description =
      typeof input.description === 'string' && input.description.trim()
        ? redactSensitiveText(input.description.trim(), { maxLength: 300 })
        : null;
    try {
      const res = await this.getAdminAdapter().query(
        `
        INSERT INTO public.api_consumers (id, organization_id, name, environment, status, description)
        VALUES ($1::uuid, $2::uuid, $3, $4, 'active', $5)
        RETURNING *;
        `,
        [id, organizationId, name, input.environment, description]
      );
      return mapConsumerRow(res.rows[0]);
    } catch (err) {
      if (isPgUniqueViolation(err)) {
        throw new ConflictError('A consumer with this name already exists in this environment.', {
          code: 'CONSUMER_NAME_CONFLICT',
        });
      }
      throw sanitizeControlPlaneError(err, 'Failed to create API consumer.');
    }
  }

  public async getConsumerById(
    organizationId: string,
    consumerId: string
  ): Promise<ApiConsumerRecord | null> {
    if (!isValidUuid(organizationId) || !isValidUuid(consumerId)) return null;
    try {
      const res = await this.getAdminAdapter().query(
        'SELECT * FROM public.api_consumers WHERE organization_id = $1::uuid AND id = $2::uuid LIMIT 1;',
        [organizationId.trim().toLowerCase(), consumerId.trim().toLowerCase()]
      );
      return res.rows[0] ? mapConsumerRow(res.rows[0]) : null;
    } catch (err) {
      throw sanitizeControlPlaneError(err, 'Failed to read API consumer.');
    }
  }

  public async listConsumers(
    organizationId: string,
    options?: { environment?: ApiEnvironment; limit?: number }
  ): Promise<ApiConsumerRecord[]> {
    const cleanOrgId = assertValidUuid(organizationId, 'organizationId');
    const limit = Math.max(1, Math.min(Math.floor(options?.limit ?? 100), 200));
    try {
      if (options?.environment === 'live' || options?.environment === 'test') {
        const res = await this.getAdminAdapter().query(
          'SELECT * FROM public.api_consumers WHERE organization_id = $1::uuid AND environment = $2 ORDER BY created_at DESC LIMIT $3;',
          [cleanOrgId, options.environment, limit]
        );
        return res.rows.map(mapConsumerRow);
      }
      const res = await this.getAdminAdapter().query(
        'SELECT * FROM public.api_consumers WHERE organization_id = $1::uuid ORDER BY created_at DESC LIMIT $2;',
        [cleanOrgId, limit]
      );
      return res.rows.map(mapConsumerRow);
    } catch (err) {
      throw sanitizeControlPlaneError(err, 'Failed to list API consumers.');
    }
  }

  public async issueCredential(input: CreateCredentialInput): Promise<IssuedCredentialResult> {
    const organizationId = assertValidUuid(input.organizationId, 'organizationId');
    const consumerId = assertValidUuid(input.consumerId, 'consumerId');
    const admin = this.getAdminAdapter();
    try {
      const consumerRes = await admin.query(
        'SELECT * FROM public.api_consumers WHERE organization_id = $1::uuid AND id = $2::uuid LIMIT 1;',
        [organizationId, consumerId]
      );
      const consumerRow = consumerRes.rows[0];
      if (!consumerRow) {
        throw new NotFoundError('API consumer not found for this organization.', {
          code: 'CONSUMER_NOT_FOUND',
        });
      }
      const consumer = mapConsumerRow(consumerRow);
      if (consumer.status !== 'active') {
        throw new ForbiddenError('Cannot issue credentials for a disabled API consumer.', {
          code: 'API_CONSUMER_DISABLED',
        });
      }
      const scopes = normalizeApiScopes(input.scopes);
      const expiresAt = normalizeOptionalFutureIso(input.expiresAt, Date.now());
      const keyMaterial = generateApiKey({
        environment: consumer.environment,
        env: input.env,
        pepperVersion: input.pepperVersion,
      });
      const id = generateUuidV7();
      const res = await admin.query(
        `
        INSERT INTO public.api_credentials (
          id, organization_id, consumer_id, environment,
          public_key_id, key_prefix, secret_hmac_sha256, pepper_version,
          scopes, status, expires_at
        ) VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9::text[], 'active', $10::timestamptz)
        RETURNING *;
        `,
        [
          id,
          organizationId,
          consumerId,
          consumer.environment,
          keyMaterial.publicKeyId,
          keyMaterial.keyPrefix,
          keyMaterial.secretHmacSha256,
          keyMaterial.pepperVersion,
          scopes,
          expiresAt,
        ]
      );
      return {
        apiKey: keyMaterial.plaintextKey,
        credential: toPublicCredentialSummary(mapCredentialRow(res.rows[0])),
      };
    } catch (err) {
      if (isPgUniqueViolation(err)) {
        throw new ConflictError('Credential identifier collision; retry issuance.', {
          code: 'API_CREDENTIAL_CONFLICT',
        });
      }
      throw sanitizeControlPlaneError(err, 'Failed to issue API credential.');
    }
  }

  public async rotateCredential(input: RotateCredentialInput): Promise<{
    previous: PublicApiCredentialSummary;
    issued: IssuedCredentialResult;
  }> {
    const organizationId = assertValidUuid(input.organizationId, 'organizationId');
    const credentialId = assertValidUuid(input.credentialId, 'credentialId');
    const gracePeriodSec = Math.floor(input.gracePeriodSec ?? DEFAULT_ROTATION_GRACE_SEC);
    if (gracePeriodSec < 0 || gracePeriodSec > MAX_ROTATION_GRACE_SEC) {
      throw new ValidationError(
        `gracePeriodSec must be between 0 and ${MAX_ROTATION_GRACE_SEC} seconds.`,
        { code: 'INVALID_GRACE_PERIOD' }
      );
    }
    const admin = this.getAdminAdapter();

    const runRotation = async (
      client: Pick<PostgresNodeAdapter, 'query'>
    ): Promise<{
      previous: PublicApiCredentialSummary;
      issued: IssuedCredentialResult;
    }> => {
      const existingRes = await client.query(
        'SELECT * FROM public.api_credentials WHERE organization_id = $1::uuid AND id = $2::uuid LIMIT 1;',
        [organizationId, credentialId]
      );
      const existingRow = existingRes.rows[0];
      if (!existingRow) {
        throw new NotFoundError('API credential not found for this organization.', {
          code: 'API_CREDENTIAL_NOT_FOUND',
        });
      }
      const existing = mapCredentialRow(existingRow);
      if (existing.status === 'revoked' || existing.revokedAt !== null) {
        throw new ConflictError('Revoked API credentials cannot be rotated.', {
          code: 'API_KEY_REVOKED',
        });
      }
      if (existing.status === 'expired') {
        throw new ConflictError('Expired API credentials cannot be rotated.', {
          code: 'API_KEY_EXPIRED',
        });
      }
      const nowMs = Date.now();
      const nowIso = new Date(nowMs).toISOString();
      const scopes = input.scopes ? normalizeApiScopes(input.scopes) : existing.scopes;
      const expiresAt = normalizeOptionalFutureIso(input.expiresAt, nowMs);
      const graceExpiresAt =
        gracePeriodSec > 0 ? new Date(nowMs + gracePeriodSec * 1000).toISOString() : null;
      const keyMaterial = generateApiKey({
        environment: existing.environment,
        env: input.env,
        pepperVersion: input.pepperVersion,
      });
      const newId = generateUuidV7();

      const prevRes =
        gracePeriodSec === 0
          ? await client.query(
              `
              UPDATE public.api_credentials
              SET status = 'revoked', revoked_at = $3::timestamptz, revocation_reason = 'rotated_immediate',
                  grace_expires_at = NULL, updated_at = $3::timestamptz
              WHERE organization_id = $1::uuid AND id = $2::uuid
              RETURNING *;
              `,
              [organizationId, credentialId, nowIso]
            )
          : await client.query(
              `
              UPDATE public.api_credentials
              SET status = 'rotating', grace_expires_at = $3::timestamptz, updated_at = $4::timestamptz
              WHERE organization_id = $1::uuid AND id = $2::uuid
              RETURNING *;
              `,
              [organizationId, credentialId, graceExpiresAt, nowIso]
            );

      const newRes = await client.query(
        `
        INSERT INTO public.api_credentials (
          id, organization_id, consumer_id, environment,
          public_key_id, key_prefix, secret_hmac_sha256, pepper_version,
          scopes, status, rotated_from_id, expires_at
        ) VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9::text[], 'active', $10::uuid, $11::timestamptz)
        RETURNING *;
        `,
        [
          newId,
          organizationId,
          existing.consumerId,
          existing.environment,
          keyMaterial.publicKeyId,
          keyMaterial.keyPrefix,
          keyMaterial.secretHmacSha256,
          keyMaterial.pepperVersion,
          scopes,
          existing.id,
          expiresAt,
        ]
      );
      return {
        previous: toPublicCredentialSummary(mapCredentialRow(prevRes.rows[0])),
        issued: {
          apiKey: keyMaterial.plaintextKey,
          credential: toPublicCredentialSummary(mapCredentialRow(newRes.rows[0])),
        },
      };
    };

    try {
      if (typeof admin.transaction === 'function') {
        return await admin.transaction(async (client) => runRotation(client));
      }
      return await runRotation(admin);
    } catch (err) {
      if (isPgUniqueViolation(err)) {
        throw new ConflictError('Credential rotation conflict; retry operation.', {
          code: 'API_CREDENTIAL_CONFLICT',
        });
      }
      throw sanitizeControlPlaneError(err, 'Failed to rotate API credential.');
    }
  }

  public async revokeCredential(
    input: RevokeCredentialInput
  ): Promise<PublicApiCredentialSummary> {
    const organizationId = assertValidUuid(input.organizationId, 'organizationId');
    const credentialId = assertValidUuid(input.credentialId, 'credentialId');
    const reason =
      typeof input.reason === 'string' && input.reason.trim()
        ? redactSensitiveText(input.reason.trim(), { maxLength: 240 })
        : 'revoked_by_admin';
    const nowIso = new Date().toISOString();
    try {
      const res = await this.getAdminAdapter().query(
        `
        UPDATE public.api_credentials
        SET status = 'revoked',
            revoked_at = COALESCE(revoked_at, $3::timestamptz),
            revocation_reason = COALESCE(revocation_reason, $4),
            grace_expires_at = NULL,
            updated_at = $3::timestamptz
        WHERE organization_id = $1::uuid AND id = $2::uuid
        RETURNING *;
        `,
        [organizationId, credentialId, nowIso, reason]
      );
      if (!res.rows[0]) {
        throw new NotFoundError('API credential not found for this organization.', {
          code: 'API_CREDENTIAL_NOT_FOUND',
        });
      }
      return toPublicCredentialSummary(mapCredentialRow(res.rows[0]));
    } catch (err) {
      throw sanitizeControlPlaneError(err, 'Failed to revoke API credential.');
    }
  }

  public async getCredentialById(
    organizationId: string,
    credentialId: string
  ): Promise<PublicApiCredentialSummary | null> {
    if (!isValidUuid(organizationId) || !isValidUuid(credentialId)) return null;
    try {
      const res = await this.getAdminAdapter().query(
        'SELECT * FROM public.api_credentials WHERE organization_id = $1::uuid AND id = $2::uuid LIMIT 1;',
        [organizationId.trim().toLowerCase(), credentialId.trim().toLowerCase()]
      );
      return res.rows[0] ? toPublicCredentialSummary(mapCredentialRow(res.rows[0])) : null;
    } catch (err) {
      throw sanitizeControlPlaneError(err, 'Failed to read API credential.');
    }
  }

  public async listCredentials(
    organizationId: string,
    options?: { consumerId?: string; environment?: ApiEnvironment; status?: ApiCredentialStatus }
  ): Promise<PublicApiCredentialSummary[]> {
    const cleanOrgId = assertValidUuid(organizationId, 'organizationId');
    const clauses = ['organization_id = $1::uuid'];
    const params: unknown[] = [cleanOrgId];
    let idx = 2;
    if (options?.consumerId && isValidUuid(options.consumerId)) {
      clauses.push(`consumer_id = $${idx}::uuid`);
      params.push(options.consumerId.trim().toLowerCase());
      idx += 1;
    }
    if (options?.environment === 'live' || options?.environment === 'test') {
      clauses.push(`environment = $${idx}`);
      params.push(options.environment);
      idx += 1;
    }
    if (
      options?.status === 'active' ||
      options?.status === 'rotating' ||
      options?.status === 'revoked' ||
      options?.status === 'expired'
    ) {
      clauses.push(`status = $${idx}`);
      params.push(options.status);
    }
    try {
      const res = await this.getAdminAdapter().query(
        `SELECT * FROM public.api_credentials WHERE ${clauses.join(' AND ')} ORDER BY created_at DESC;`,
        params
      );
      return res.rows.map((row) => toPublicCredentialSummary(mapCredentialRow(row)));
    } catch (err) {
      throw sanitizeControlPlaneError(err, 'Failed to list API credentials.');
    }
  }
}

export class SqliteTenantEvidenceStore implements TenantEvidenceStore {
  public readonly backend: 'sqlite' = 'sqlite';
  public readonly dbPath: string;
  private readonly db: DatabaseSync;
  private readonly ownsDb: boolean;
  private closed = false;

  constructor(sqlitePathOrDb?: string | DatabaseSync) {
    if (sqlitePathOrDb instanceof DatabaseSync) {
      this.dbPath = ':shared:';
      this.db = sqlitePathOrDb;
      this.ownsDb = false;
    } else {
      this.dbPath = resolvePhase2SqlitePath(sqlitePathOrDb);
      if (this.dbPath !== ':memory:') {
        fs.mkdirSync(path.dirname(path.resolve(this.dbPath)), { recursive: true });
      }
      this.db = new DatabaseSync(this.dbPath, {
        timeout: 5000,
        enableForeignKeyConstraints: true,
      });
      this.ownsDb = true;
    }
    this.initialize();
  }

  public isConfigured(): boolean {
    return !this.closed;
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this.ownsDb) {
      try {
        this.db.close();
      } catch {
        // Suppress repeated close errors
      }
    }
  }

  public initialize(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS tenant_evidence_records (
        organization_id TEXT NOT NULL,
        entry_id TEXT NOT NULL,
        consumer_id TEXT,
        credential_id TEXT,
        query TEXT NOT NULL,
        language TEXT NOT NULL CHECK (language IN ('bn', 'en')),
        assessment TEXT,
        source_count INTEGER NOT NULL DEFAULT 0 CHECK (source_count >= 0),
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (organization_id, entry_id)
      );

      CREATE INDEX IF NOT EXISTS idx_sqlite_tenant_evidence_org_created
        ON tenant_evidence_records (organization_id, created_at DESC);
    `);
  }

  public async healthCheck(): Promise<boolean> {
    if (this.closed) return false;
    try {
      const row = this.db.prepare('SELECT 1 AS ok').get() as { ok: number } | undefined;
      return row?.ok === 1;
    } catch {
      return false;
    }
  }

  public async upsertRecord(input: UpsertTenantEvidenceInput): Promise<TenantEvidenceRecord> {
    const valid = validateEvidenceRecordInput(input);
    const nowIso = new Date().toISOString();
    this.db
      .prepare(
        `
        INSERT INTO tenant_evidence_records (
          organization_id, entry_id, consumer_id, credential_id,
          query, language, assessment, source_count, payload_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (organization_id, entry_id) DO UPDATE SET
          consumer_id = excluded.consumer_id,
          credential_id = excluded.credential_id,
          query = excluded.query,
          language = excluded.language,
          assessment = excluded.assessment,
          source_count = excluded.source_count,
          payload_json = excluded.payload_json,
          updated_at = excluded.updated_at;
        `
      )
      .run(
        valid.organizationId,
        valid.entryId,
        valid.consumerId,
        valid.credentialId,
        valid.query,
        valid.language,
        valid.assessment,
        valid.sourceCount,
        valid.payloadJson,
        nowIso,
        nowIso
      );
    const row = this.db
      .prepare(
        'SELECT * FROM tenant_evidence_records WHERE organization_id = ? AND entry_id = ? LIMIT 1;'
      )
      .get(valid.organizationId, valid.entryId) as Record<string, unknown>;
    return mapTenantEvidenceRow(row);
  }

  public async getRecord(
    organizationId: string,
    entryId: string
  ): Promise<TenantEvidenceRecord | null> {
    if (!isValidUuid(organizationId)) return null;
    const cleanEntryId = String(entryId ?? '').trim();
    if (!SAFE_ENTRY_ID_RE.test(cleanEntryId)) return null;
    const row = this.db
      .prepare(
        'SELECT * FROM tenant_evidence_records WHERE organization_id = ? AND entry_id = ? LIMIT 1;'
      )
      .get(organizationId.trim().toLowerCase(), cleanEntryId) as
      | Record<string, unknown>
      | undefined;
    return row ? mapTenantEvidenceRow(row) : null;
  }

  public async listRecords(
    organizationId: string,
    options?: { limit?: number }
  ): Promise<TenantEvidenceRecord[]> {
    const cleanOrgId = assertValidUuid(organizationId, 'organizationId');
    const limit = Math.min(Math.max(1, Math.floor(options?.limit ?? 50)), 200);
    const rows = this.db
      .prepare(
        `
        SELECT * FROM tenant_evidence_records
        WHERE organization_id = ?
        ORDER BY created_at DESC
        LIMIT ?;
        `
      )
      .all(cleanOrgId, limit) as Record<string, unknown>[];
    return rows.map(mapTenantEvidenceRow);
  }
}

export interface PostgresTenantEvidenceStoreOptions {
  adapter?: PostgresNodeAdapter;
  enforceGatewayRoleVerification?: boolean;
  expectedGatewayRole?: string;
  getEnv?: () => NodeJS.ProcessEnv;
}

export class PostgresTenantEvidenceStore implements TenantEvidenceStore {
  public readonly backend: 'postgres' = 'postgres';
  private readonly injectedAdapter: PostgresNodeAdapter | null;
  private readonly enforceGatewayRoleVerification: boolean;
  private readonly explicitExpectedGatewayRole: string | null;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly lifecycle = new ManagedPostgresStoreLifecycle();
  private ownedAdapter: PostgresNodeAdapter | null = null;
  private ownedDsn: string | null = null;
  private verifiedAdapterRef: PostgresNodeAdapter | null = null;

  constructor(options?: PostgresTenantEvidenceStoreOptions) {
    this.injectedAdapter = options?.adapter ?? null;
    this.enforceGatewayRoleVerification =
      options?.enforceGatewayRoleVerification ?? !options?.adapter;
    this.explicitExpectedGatewayRole = options?.expectedGatewayRole?.trim() || null;
    this.getEnv = options?.getEnv ?? (() => process.env);
  }

  private resolveDsn(): string | null {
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
    if (this.lifecycle.isClosed()) return false;
    if (this.injectedAdapter) return true;
    try {
      return Boolean(this.resolveDsn());
    } catch {
      return false;
    }
  }

  private async resolveAdapter(): Promise<PostgresNodeAdapter> {
    this.lifecycle.assertOpen('PostgreSQL tenant evidence store has been shut down.');
    let rawAdapter: PostgresNodeAdapter;
    if (this.injectedAdapter) {
      rawAdapter = this.injectedAdapter;
    } else {
      const dsn = this.resolveDsn();
      if (!dsn) {
        throw new DatabaseNotConfiguredError(
          'VERIQ_API_GATEWAY_DATABASE_URL is required for PostgreSQL tenant evidence storage (no fallback to DATABASE_URL).'
        );
      }
      if (this.ownedAdapter && this.ownedDsn === dsn) {
        rawAdapter = this.ownedAdapter;
      } else {
        rawAdapter = new PostgresNodeAdapter({ connectionString: dsn, env: this.getEnv() });
        this.ownedAdapter = rawAdapter;
        this.ownedDsn = dsn;
        this.verifiedAdapterRef = null;
      }
    }
    const wrapped = this.lifecycle.wrapAdapter(rawAdapter);
    if (this.enforceGatewayRoleVerification && this.verifiedAdapterRef !== rawAdapter) {
      const expectedRole = this.resolveExpectedGatewayRole();
      await verifyPostgresGatewayRoleIdentity(wrapped, expectedRole);
      this.verifiedAdapterRef = rawAdapter;
    }
    return wrapped;
  }

  public async close(): Promise<void> {
    return this.lifecycle.drainAndClose(async () => {
      const adapter = this.ownedAdapter;
      this.ownedAdapter = null;
      this.ownedDsn = null;
      this.verifiedAdapterRef = null;
      if (adapter) {
        await adapter.close();
      }
    });
  }

  public async verifyGatewayRoleIdentity(): Promise<GatewayRoleVerificationResult> {
    const adapter = await this.resolveAdapter();
    const rawTarget = this.injectedAdapter ?? this.ownedAdapter ?? adapter;
    const expectedRole = this.resolveExpectedGatewayRole();
    const result = await verifyPostgresGatewayRoleIdentity(adapter, expectedRole);
    this.verifiedAdapterRef = rawTarget;
    return result;
  }

  public async healthCheck(): Promise<boolean> {
    if (this.lifecycle.isClosed() || !this.isConfigured()) return false;
    try {
      const adapter = await this.resolveAdapter();
      const res = await adapter.query('SELECT 1 AS ok;');
      return res.rows[0]?.ok === 1;
    } catch {
      return false;
    }
  }

  public async upsertRecord(input: UpsertTenantEvidenceInput): Promise<TenantEvidenceRecord> {
    const valid = validateEvidenceRecordInput(input);
    const nowIso = new Date().toISOString();
    const adapter = await this.resolveAdapter();
    const res = await adapter.query(
      `
      INSERT INTO public.tenant_evidence_records (
        organization_id, entry_id, consumer_id, credential_id,
        query, language, assessment, source_count, payload_json, created_at, updated_at
      ) VALUES ($1::uuid, $2, $3::uuid, $4::uuid, $5, $6, $7, $8, $9::jsonb, $10::timestamptz, $10::timestamptz)
      ON CONFLICT (organization_id, entry_id) DO UPDATE SET
        consumer_id = EXCLUDED.consumer_id,
        credential_id = EXCLUDED.credential_id,
        query = EXCLUDED.query,
        language = EXCLUDED.language,
        assessment = EXCLUDED.assessment,
        source_count = EXCLUDED.source_count,
        payload_json = EXCLUDED.payload_json,
        updated_at = EXCLUDED.updated_at
      RETURNING *;
      `,
      [
        valid.organizationId,
        valid.entryId,
        valid.consumerId,
        valid.credentialId,
        valid.query,
        valid.language,
        valid.assessment,
        valid.sourceCount,
        valid.payloadJson,
        nowIso,
      ]
    );
    return mapTenantEvidenceRow(res.rows[0]);
  }

  public async getRecord(
    organizationId: string,
    entryId: string
  ): Promise<TenantEvidenceRecord | null> {
    if (!isValidUuid(organizationId)) return null;
    const cleanEntryId = String(entryId ?? '').trim();
    if (!SAFE_ENTRY_ID_RE.test(cleanEntryId)) return null;
    const adapter = await this.resolveAdapter();
    const res = await adapter.query(
      `
      SELECT * FROM public.tenant_evidence_records
      WHERE organization_id = $1::uuid AND entry_id = $2
      LIMIT 1;
      `,
      [organizationId.trim().toLowerCase(), cleanEntryId]
    );
    return res.rows[0] ? mapTenantEvidenceRow(res.rows[0]) : null;
  }

  public async listRecords(
    organizationId: string,
    options?: { limit?: number }
  ): Promise<TenantEvidenceRecord[]> {
    const cleanOrgId = assertValidUuid(organizationId, 'organizationId');
    const limit = Math.min(Math.max(1, Math.floor(options?.limit ?? 50)), 200);
    const adapter = await this.resolveAdapter();
    const res = await adapter.query(
      `
      SELECT * FROM public.tenant_evidence_records
      WHERE organization_id = $1::uuid
      ORDER BY created_at DESC
      LIMIT $2;
      `,
      [cleanOrgId, limit]
    );
    return res.rows.map(mapTenantEvidenceRow);
  }
}

export function createApiCredentialStore(options?: {
  sqlitePath?: string;
  sqliteDb?: DatabaseSync;
  gatewayAdapter?: PostgresNodeAdapter;
  adminAdapter?: PostgresNodeAdapter;
  enforceGatewayRoleVerification?: boolean;
  expectedGatewayRole?: string;
  getEnv?: () => NodeJS.ProcessEnv;
}): ApiCredentialStore {
  const getEnv = options?.getEnv ?? (() => process.env);
  const env = getEnv();
  if (options?.gatewayAdapter || options?.adminAdapter) {
    return new PostgresApiCredentialStore({
      gatewayAdapter: options.gatewayAdapter,
      adminAdapter: options.adminAdapter,
      enforceGatewayRoleVerification: options.enforceGatewayRoleVerification,
      expectedGatewayRole: options.expectedGatewayRole,
      getEnv,
    });
  }
  const explicit = (env.VERIQ_STORAGE_BACKEND ?? '').trim().toLowerCase();
  if (explicit === 'postgres') {
    return new PostgresApiCredentialStore({
      enforceGatewayRoleVerification: options?.enforceGatewayRoleVerification,
      expectedGatewayRole: options?.expectedGatewayRole,
      getEnv,
    });
  }
  if (options?.sqliteDb) {
    return new SqliteApiCredentialStore(options.sqliteDb);
  }
  if (options?.sqlitePath || explicit === 'sqlite') {
    return new SqliteApiCredentialStore(options?.sqlitePath);
  }
  const hasDedicatedPgEnv = Boolean(
    (env.VERIQ_API_GATEWAY_DATABASE_URL ?? '').trim() ||
      (env.VERIQ_API_CONTROL_PLANE_DATABASE_URL ?? '').trim()
  );
  if (env.NODE_ENV === 'production' || hasDedicatedPgEnv) {
    return new PostgresApiCredentialStore({
      enforceGatewayRoleVerification: options?.enforceGatewayRoleVerification,
      expectedGatewayRole: options?.expectedGatewayRole,
      getEnv,
    });
  }
  return new SqliteApiCredentialStore(options?.sqlitePath);
}

export function createTenantEvidenceStore(options?: {
  sqlitePath?: string;
  sqliteDb?: DatabaseSync;
  postgresAdapter?: PostgresNodeAdapter;
  enforceGatewayRoleVerification?: boolean;
  expectedGatewayRole?: string;
  getEnv?: () => NodeJS.ProcessEnv;
}): TenantEvidenceStore {
  const getEnv = options?.getEnv ?? (() => process.env);
  const env = getEnv();
  if (options?.postgresAdapter) {
    return new PostgresTenantEvidenceStore({
      adapter: options.postgresAdapter,
      enforceGatewayRoleVerification: options.enforceGatewayRoleVerification,
      expectedGatewayRole: options.expectedGatewayRole,
      getEnv,
    });
  }
  const explicit = (env.VERIQ_STORAGE_BACKEND ?? '').trim().toLowerCase();
  if (explicit === 'postgres') {
    return new PostgresTenantEvidenceStore({
      enforceGatewayRoleVerification: options?.enforceGatewayRoleVerification,
      expectedGatewayRole: options?.expectedGatewayRole,
      getEnv,
    });
  }
  if (options?.sqliteDb) {
    return new SqliteTenantEvidenceStore(options.sqliteDb);
  }
  if (options?.sqlitePath || explicit === 'sqlite') {
    return new SqliteTenantEvidenceStore(options?.sqlitePath);
  }
  const hasDedicatedGatewayEnv = Boolean(
    (env.VERIQ_API_GATEWAY_DATABASE_URL ?? '').trim()
  );
  if (env.NODE_ENV === 'production' || hasDedicatedGatewayEnv) {
    return new PostgresTenantEvidenceStore({
      enforceGatewayRoleVerification: options?.enforceGatewayRoleVerification,
      expectedGatewayRole: options?.expectedGatewayRole,
      getEnv,
    });
  }
  return new SqliteTenantEvidenceStore(options?.sqlitePath);
}
