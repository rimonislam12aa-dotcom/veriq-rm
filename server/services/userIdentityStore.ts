import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  DatabaseNotConfiguredError,
  resolvePhase2SqlitePath,
} from '../phase2Db.js';
import {
  getSanitizedPgDiagnostics,
  ManagedPostgresStoreLifecycle,
  PG_DIAGNOSTICS_SYMBOL,
  PostgresAdapterClosedError,
  PostgresNodeAdapter,
} from '../postgresAdapter.js';
import { redactSensitiveText } from '../redaction.js';
import { assertValidUuid, generateUuidV7, isValidUuid } from './idGenerator.js';
import {
  generateApiKey,
  normalizeApiScopes,
  type ApiCredentialStatus,
  type ApiEnvironment,
  type ApiScope,
} from './api/apiAuth.js';
import {
  ConflictError,
  ForbiddenError,
  NotFoundError,
  ServiceUnavailableError,
  ValidationError,
} from './api/apiError.js';
import {
  MAX_ROTATION_GRACE_SEC,
  resolveApiControlPlaneDsn,
  type ApiConsumerRecord,
  type ApiOrganizationRecord,
} from './api/apiTenantStore.js';
export type { ApiConsumerRecord, ApiOrganizationRecord };

export type UserAccountStatus = 'active' | 'suspended' | 'disabled';
export type OrganizationMemberRole =
  | 'owner'
  | 'admin'
  | 'developer'
  | 'analyst'
  | 'member'
  | 'viewer';
export type OrganizationMemberStatus = 'invited' | 'active' | 'suspended' | 'removed';
export type CredentialActorKind = 'crawler_admin' | 'registered_user';
export type UserAuthTokenPurpose = 'email_verification' | 'password_reset';
export type HistoryAccountLinkSource = 'session_claim' | 'new_authenticated_session';

export interface UserAuthTokenRecord {
  id: string;
  userId: string;
  purpose: UserAuthTokenPurpose;
  tokenSha256: string;
  createdAt: string;
  expiresAt: string;
  consumedAt: string | null;
  revokedAt: string | null;
}

export interface HistoryAccountLinkRecord {
  sessionId: string;
  userId: string;
  source: HistoryAccountLinkSource;
  linkedAt: string;
}

export const CONTROL_PLANE_DEFAULT_REQUIRED_DB_ROLE = 'veriq_api_control_plane';
const SAFE_PG_ROLE_RE = /^[a-z_][a-z0-9_]{0,62}$/;
const FORBIDDEN_CONTROL_PLANE_DB_ROLES = new Set([
  'postgres',
  'neondb_owner',
  'neon_superuser',
  'veriq_api_gateway',
  'veriq_api_ro',
  'veriq_crawler_rw',
  'veriq_api_admin',
  'veriq_api_history',
  'veriq_backup_ro',
]);

export interface UserRecord {
  id: string;
  emailNormalized: string;
  emailVerifiedAt: string | null;
  passwordHash: string;
  displayName: string;
  status: UserAccountStatus;
  lastLoginAt: string | null;
  createdAt: string;
  updatedAt: string;
}

/** Safe public user profile (never includes passwordHash). */
export interface PublicUserSummary {
  id: string;
  email: string;
  emailVerifiedAt: string | null;
  displayName: string;
  status: UserAccountStatus;
  lastLoginAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface UserSessionRecord {
  id: string;
  userId: string;
  tokenSha256: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  revokedAt: string | null;
}

export interface PublicUserSessionSummary {
  id: string;
  userId: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
}

export interface OrganizationMemberRecord {
  id: string;
  organizationId: string;
  userId: string | null;
  displayName: string;
  role: OrganizationMemberRole;
  status: OrganizationMemberStatus;
  createdAt: string;
  updatedAt: string;
}

export interface UserOrganizationMembershipSummary {
  organization: ApiOrganizationRecord;
  membership: OrganizationMemberRecord;
}

/** Safe credential summary returned to end users (never includes secretHmacSha256 or plaintext key). */
export interface PublicOwnedApiCredentialSummary {
  id: string;
  organizationId: string;
  consumerId: string;
  environment: ApiEnvironment;
  publicKeyId: string;
  keyPrefix: string;
  pepperVersion: number;
  scopes: ApiScope[];
  status: ApiCredentialStatus;
  ownerUserId: string | null;
  createdByUserId: string | null;
  createdByActorKind: CredentialActorKind;
  label: string | null;
  rotatedFromId: string | null;
  graceExpiresAt: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  revocationReason: string | null;
  lastUsedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface IssuedOwnedCredentialResult {
  apiKey: string;
  credential: PublicOwnedApiCredentialSummary;
}

export interface UserSessionLookupResult {
  user: UserRecord;
  session: UserSessionRecord;
}

export interface CreateUserInput {
  emailNormalized: string;
  passwordHash: string;
  displayName: string;
  status?: UserAccountStatus;
}

export interface CreateUserSessionInput {
  userId: string;
  tokenSha256: string;
  expiresAtIso: string;
  nowIso?: string;
}

export interface IssueOwnedCredentialInput {
  organizationId: string;
  consumerId: string;
  actorUserId: string;
  ownerUserId: string;
  scopes?: ApiScope[];
  label?: string | null;
  expiresAt?: string | null;
  env?: NodeJS.ProcessEnv;
  pepperVersion?: number;
}

export interface RotateOwnedCredentialInput {
  organizationId: string;
  credentialId: string;
  actorUserId: string;
  gracePeriodSec?: number;
  scopes?: ApiScope[];
  label?: string | null;
  expiresAt?: string | null;
  allowAdminCredentialManagement?: boolean;
  env?: NodeJS.ProcessEnv;
  pepperVersion?: number;
}

export interface RevokeOwnedCredentialInput {
  organizationId: string;
  credentialId: string;
  actorUserId: string;
  reason?: string | null;
  allowAdminCredentialManagement?: boolean;
}

export interface RenameOwnedCredentialInput {
  organizationId: string;
  credentialId: string;
  actorUserId?: string;
  label: string | null;
  allowAdminCredentialManagement?: boolean;
}

export interface ProvisionPersonalDeveloperWorkspaceInput {
  userId: string;
  displayName?: string;
  name?: string;
}

export interface ProvisionPersonalDeveloperWorkspaceResult {
  created: boolean;
  organization: ApiOrganizationRecord;
  membership: OrganizationMemberRecord;
  consumers: ApiConsumerRecord[];
}

export interface FoundCredentialWithMembership {
  credential: PublicOwnedApiCredentialSummary;
  organization: ApiOrganizationRecord;
  membership: OrganizationMemberRecord;
}

export interface UserIdentityStore {
  readonly backend: 'sqlite' | 'postgres';
  isConfigured(): boolean;
  healthCheck(): Promise<boolean>;
  close?(): void | Promise<void>;

  // Users (no hard delete by runtime — role 008 grants SELECT, INSERT, UPDATE only)
  createUser(input: CreateUserInput): Promise<UserRecord>;
  findUserByEmail(emailNormalized: string): Promise<UserRecord | null>;
  findUserById(userId: string): Promise<UserRecord | null>;
  updateUserLastLoginAt(userId: string, loggedInAtIso: string): Promise<void>;
  updateUserDisplayName(
    userId: string,
    displayName: string,
    nowIso?: string
  ): Promise<UserRecord>;
  updateUserPasswordHash(
    userId: string,
    passwordHash: string,
    options?: { revokeOtherThanSessionId?: string | null; nowIso?: string }
  ): Promise<void>;
  suspendUserAndRevokeAccess(
    userId: string,
    status: 'suspended' | 'disabled',
    reason: string,
    nowIso?: string
  ): Promise<{ revokedSessions: number; revokedCredentials: number }>;
  markUserEmailVerified(userId: string, verifiedAtIso?: string): Promise<UserRecord>;

  // Single-use expiring verification & password reset tokens (SHA-256 digests only)
  createAuthToken(input: {
    userId: string;
    purpose: UserAuthTokenPurpose;
    tokenSha256: string;
    expiresAtIso: string;
    revokeExisting?: boolean;
    nowIso?: string;
  }): Promise<UserAuthTokenRecord>;
  consumeAuthToken(input: {
    tokenSha256: string;
    purpose: UserAuthTokenPurpose;
    nowIso?: string;
  }): Promise<{ token: UserAuthTokenRecord; user: UserRecord } | null>;
  consumePasswordResetTokenAndUpdatePassword(input: {
    tokenSha256: string;
    newPasswordHash: string;
    nowIso?: string;
  }): Promise<UserRecord | null>;

  // Additive investigation history account ownership links (preserves anonymous history intact)
  linkHistorySessionToUser(input: {
    sessionId: string;
    userId: string;
    source: HistoryAccountLinkSource;
    linkedAtIso?: string;
  }): Promise<HistoryAccountLinkRecord>;
  getHistorySessionOwnerUserId(sessionId: string): Promise<string | null>;
  listHistorySessionsForUser(userId: string): Promise<HistoryAccountLinkRecord[]>;

  // User sessions (separate from anonymous client_sessions; soft-revocation only in runtime store)
  createUserSession(input: CreateUserSessionInput): Promise<UserSessionRecord>;
  findSessionWithUserByTokenHash(tokenSha256: string): Promise<UserSessionLookupResult | null>;
  listActiveUserSessions(userId: string, nowIso?: string): Promise<UserSessionRecord[]>;
  touchUserSessionLastSeenAt(sessionId: string, lastSeenAtIso: string): Promise<void>;
  revokeUserSessionById(sessionId: string, revokedAtIso?: string): Promise<boolean>;
  revokeUserSessionForUser(
    userId: string,
    sessionId: string,
    revokedAtIso?: string
  ): Promise<boolean>;
  revokeOtherUserSessions(
    userId: string,
    keepSessionId: string,
    revokedAtIso?: string
  ): Promise<number>;
  revokeUserSessionByTokenHash(tokenSha256: string, revokedAtIso?: string): Promise<boolean>;
  rotateUserSession(
    oldSessionId: string,
    newInput: CreateUserSessionInput
  ): Promise<UserSessionRecord>;

  // Organization & membership lookup / lifecycle (role 008 grants no DELETE on org/members)
  createOrganization(input: {
    slug: string;
    name: string;
    planTier?: 'pilot' | 'newsroom' | 'research' | 'enterprise';
  }): Promise<ApiOrganizationRecord>;
  upsertOrganizationMember(input: {
    organizationId: string;
    userId: string;
    displayName: string;
    role: OrganizationMemberRole;
    status?: OrganizationMemberStatus;
  }): Promise<OrganizationMemberRecord>;
  updateMemberStatusAndRevokeKeys(input: {
    organizationId: string;
    userId: string;
    status: OrganizationMemberStatus;
    reason?: string;
    nowIso?: string;
  }): Promise<{ membership: OrganizationMemberRecord; revokedCredentials: number }>;
  listOrganizationsForUser(userId: string): Promise<UserOrganizationMembershipSummary[]>;
  getMembershipForUser(
    organizationId: string,
    userId: string
  ): Promise<OrganizationMemberRecord | null>;
  getOrganizationById(organizationId: string): Promise<ApiOrganizationRecord | null>;

  // Consumers (role 008 grants SELECT, INSERT only)
  createConsumer(input: {
    organizationId: string;
    name: string;
    environment: ApiEnvironment;
    description?: string | null;
  }): Promise<ApiConsumerRecord>;
  getConsumerById(
    organizationId: string,
    consumerId: string
  ): Promise<ApiConsumerRecord | null>;
  listConsumersForOrganization(
    organizationId: string,
    options?: { environment?: ApiEnvironment; limit?: number }
  ): Promise<ApiConsumerRecord[]>;

  // Ownership-scoped credentials (role 008 grants SELECT, INSERT + column-scoped UPDATE only)
  issueOwnedCredential(input: IssueOwnedCredentialInput): Promise<IssuedOwnedCredentialResult>;
  listCredentialsForOrganization(
    organizationId: string,
    options?: {
      ownerUserId?: string;
      consumerId?: string;
      environment?: ApiEnvironment;
      status?: ApiCredentialStatus;
    }
  ): Promise<PublicOwnedApiCredentialSummary[]>;
  getCredentialById(
    organizationId: string,
    credentialId: string
  ): Promise<PublicOwnedApiCredentialSummary | null>;
  renameOwnedCredential(
    input: RenameOwnedCredentialInput
  ): Promise<PublicOwnedApiCredentialSummary>;
  rotateOwnedCredential(input: RotateOwnedCredentialInput): Promise<{
    previous: PublicOwnedApiCredentialSummary;
    issued: IssuedOwnedCredentialResult;
  }>;
  revokeOwnedCredential(
    input: RevokeOwnedCredentialInput
  ): Promise<PublicOwnedApiCredentialSummary>;

  // Phase 5C self-service developer workspace & cross-org lookup
  provisionPersonalDeveloperWorkspace(
    input: ProvisionPersonalDeveloperWorkspaceInput
  ): Promise<ProvisionPersonalDeveloperWorkspaceResult>;
  ensureDefaultConsumerForOrganization(input: {
    organizationId: string;
    environment: ApiEnvironment;
  }): Promise<ApiConsumerRecord>;
  findCredentialForUserAcrossOrganizations(input: {
    userId: string;
    credentialId: string;
  }): Promise<FoundCredentialWithMembership | null>;
}

export class ControlPlaneRoleError extends Error {
  public readonly code = 'CONTROL_PLANE_ROLE_INVALID';
  public readonly statusCode = 503;

  constructor(message: string) {
    super(redactSensitiveText(message));
    this.name = 'ControlPlaneRoleError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export function resolveControlPlaneRequiredDbRole(
  env: NodeJS.ProcessEnv = process.env
): string {
  const raw = (env.VERIQ_API_CONTROL_PLANE_REQUIRED_DB_ROLE ?? '').trim();
  const role = raw || CONTROL_PLANE_DEFAULT_REQUIRED_DB_ROLE;
  if (!SAFE_PG_ROLE_RE.test(role) || FORBIDDEN_CONTROL_PLANE_DB_ROLES.has(role)) {
    throw new DatabaseNotConfiguredError(
      'VERIQ_API_CONTROL_PLANE_REQUIRED_DB_ROLE must be set to a valid dedicated control-plane role.'
    );
  }
  return role;
}

export async function verifyPostgresControlPlaneRoleIdentity(
  adapter: Pick<PostgresNodeAdapter, 'query'>,
  expectedRole = CONTROL_PLANE_DEFAULT_REQUIRED_DB_ROLE
): Promise<{ verified: true; currentUser: string; sessionUser: string }> {
  if (!SAFE_PG_ROLE_RE.test(expectedRole) || FORBIDDEN_CONTROL_PLANE_DB_ROLES.has(expectedRole)) {
    throw new ControlPlaneRoleError('Configured control-plane database role is forbidden.');
  }
  const res = await adapter.query(
    'SELECT current_user AS current_user, session_user AS session_user;'
  );
  const row = res.rows[0] as { current_user?: unknown; session_user?: unknown } | undefined;
  const currentUser = String(row?.current_user ?? '').trim();
  const sessionUser = String(row?.session_user ?? '').trim();
  if (!currentUser) {
    throw new ControlPlaneRoleError('Unable to verify control-plane PostgreSQL role identity.');
  }
  if (
    FORBIDDEN_CONTROL_PLANE_DB_ROLES.has(currentUser) ||
    (sessionUser && FORBIDDEN_CONTROL_PLANE_DB_ROLES.has(sessionUser))
  ) {
    throw new ControlPlaneRoleError(
      `Control-plane connection rejected: role "${currentUser}" is forbidden (expected "${expectedRole}").`
    );
  }
  if (currentUser !== expectedRole) {
    throw new ControlPlaneRoleError(
      `Control-plane role mismatch: expected "${expectedRole}" but connected as "${currentUser}".`
    );
  }
  return { verified: true, currentUser, sessionUser: sessionUser || currentUser };
}

export function toPublicUserSummary(user: UserRecord): PublicUserSummary {
  return {
    id: user.id,
    email: user.emailNormalized,
    emailVerifiedAt: user.emailVerifiedAt,
    displayName: user.displayName,
    status: user.status,
    lastLoginAt: user.lastLoginAt,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
  };
}

export function toPublicUserSessionSummary(
  session: UserSessionRecord
): PublicUserSessionSummary {
  return {
    id: session.id,
    userId: session.userId,
    createdAt: session.createdAt,
    lastSeenAt: session.lastSeenAt,
    expiresAt: session.expiresAt,
  };
}

export function normalizeCredentialLabel(raw: string | null | undefined): string | null {
  if (raw === null || raw === undefined) return null;
  if (typeof raw !== 'string') {
    throw new ValidationError('Credential label must be a string or null.', {
      code: 'INVALID_CREDENTIAL_LABEL',
    });
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;
  if (trimmed.length > 80 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    throw new ValidationError('Credential label must be 1..80 characters without control characters.', {
      code: 'INVALID_CREDENTIAL_LABEL',
    });
  }
  return trimmed;
}

function normalizeIsoTimestamp(value: unknown): string {
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? new Date().toISOString() : value.toISOString();
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? new Date().toISOString() : parsed.toISOString();
  }
  if (typeof value === 'string') return value;
  return new Date().toISOString();
}

function normalizeNullableIsoTimestamp(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
  }
  if (typeof value === 'string') return value;
  return null;
}

function parseScopesField(raw: unknown): ApiScope[] {
  if (Array.isArray(raw)) {
    return normalizeApiScopes(raw.map(String));
  }
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return normalizeApiScopes(parsed.map(String));
      }
    } catch {
      // Fall through
    }
  }
  return [];
}

function mapUserRow(row: Record<string, unknown>): UserRecord {
  return {
    id: String(row.id),
    emailNormalized: String(row.email_normalized),
    emailVerifiedAt: normalizeNullableIsoTimestamp(row.email_verified_at),
    passwordHash: String(row.password_hash),
    displayName: String(row.display_name),
    status: String(row.status) as UserAccountStatus,
    lastLoginAt: normalizeNullableIsoTimestamp(row.last_login_at),
    createdAt: normalizeIsoTimestamp(row.created_at),
    updatedAt: normalizeIsoTimestamp(row.updated_at),
  };
}

function mapUserSessionRow(row: Record<string, unknown>): UserSessionRecord {
  return {
    id: String(row.id),
    userId: String(row.user_id),
    tokenSha256: String(row.token_sha256),
    createdAt: normalizeIsoTimestamp(row.created_at),
    lastSeenAt: normalizeIsoTimestamp(row.last_seen_at),
    expiresAt: normalizeIsoTimestamp(row.expires_at),
    revokedAt: normalizeNullableIsoTimestamp(row.revoked_at),
  };
}

function mapUserAuthTokenRow(row: Record<string, unknown>): UserAuthTokenRecord {
  return {
    id: String(row.id),
    userId: String(row.user_id),
    purpose: String(row.purpose) as UserAuthTokenPurpose,
    tokenSha256: String(row.token_sha256),
    createdAt: normalizeIsoTimestamp(row.created_at),
    expiresAt: normalizeIsoTimestamp(row.expires_at),
    consumedAt: normalizeNullableIsoTimestamp(row.consumed_at),
    revokedAt: normalizeNullableIsoTimestamp(row.revoked_at),
  };
}

function mapHistoryAccountLinkRow(row: Record<string, unknown>): HistoryAccountLinkRecord {
  return {
    sessionId: String(row.session_id),
    userId: String(row.user_id),
    source: String(row.source) as HistoryAccountLinkSource,
    linkedAt: normalizeIsoTimestamp(row.linked_at),
  };
}

function mapOrgRow(row: Record<string, unknown>): ApiOrganizationRecord {
  return {
    id: String(row.id),
    slug: String(row.slug),
    name: String(row.name),
    status: String(row.status) as ApiOrganizationRecord['status'],
    planTier: String(row.plan_tier) as ApiOrganizationRecord['planTier'],
    rateLimitRpm: Number(row.rate_limit_rpm),
    burstLimit: Number(row.burst_limit),
    concurrencyLimit: Number(row.concurrency_limit),
    dailyQuota: Number(row.daily_quota),
    monthlyUnitQuota: Number(row.monthly_unit_quota),
    createdAt: normalizeIsoTimestamp(row.created_at),
    updatedAt: normalizeIsoTimestamp(row.updated_at),
  };
}

function mapMemberRow(row: Record<string, unknown>): OrganizationMemberRecord {
  return {
    id: String(row.id),
    organizationId: String(row.organization_id),
    userId: row.user_id ? String(row.user_id) : null,
    displayName: String(row.display_name),
    role: String(row.role) as OrganizationMemberRole,
    status: String(row.status) as OrganizationMemberStatus,
    createdAt: normalizeIsoTimestamp(row.created_at),
    updatedAt: normalizeIsoTimestamp(row.updated_at),
  };
}

function mapConsumerRow(row: Record<string, unknown>): ApiConsumerRecord {
  return {
    id: String(row.id),
    organizationId: String(row.organization_id),
    name: String(row.name),
    environment: String(row.environment) as ApiEnvironment,
    status: String(row.status) as ApiConsumerRecord['status'],
    description: row.description ? String(row.description) : null,
    createdAt: normalizeIsoTimestamp(row.created_at),
    updatedAt: normalizeIsoTimestamp(row.updated_at),
  };
}

function mapPublicCredentialRow(row: Record<string, unknown>): PublicOwnedApiCredentialSummary {
  return {
    id: String(row.id),
    organizationId: String(row.organization_id),
    consumerId: String(row.consumer_id),
    environment: String(row.environment) as ApiEnvironment,
    publicKeyId: String(row.public_key_id),
    keyPrefix: String(row.key_prefix),
    pepperVersion: Number(row.pepper_version),
    scopes: parseScopesField(row.scopes),
    status: String(row.status) as ApiCredentialStatus,
    ownerUserId: row.owner_user_id ? String(row.owner_user_id) : null,
    createdByUserId: row.created_by_user_id ? String(row.created_by_user_id) : null,
    createdByActorKind: (row.created_by_actor_kind
      ? String(row.created_by_actor_kind)
      : 'crawler_admin') as CredentialActorKind,
    label: row.label !== null && row.label !== undefined ? String(row.label) : null,
    rotatedFromId: row.rotated_from_id ? String(row.rotated_from_id) : null,
    graceExpiresAt: normalizeNullableIsoTimestamp(row.grace_expires_at),
    expiresAt: normalizeNullableIsoTimestamp(row.expires_at),
    revokedAt: normalizeNullableIsoTimestamp(row.revoked_at),
    revocationReason: row.revocation_reason ? String(row.revocation_reason) : null,
    lastUsedAt: normalizeNullableIsoTimestamp(row.last_used_at),
    createdAt: normalizeIsoTimestamp(row.created_at),
    updatedAt: normalizeIsoTimestamp(row.updated_at),
  };
}

function isUniqueViolation(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const code = (err as { code?: unknown }).code;
  if (code === '23505') return true;
  const msg = err instanceof Error ? err.message : String(err);
  return /UNIQUE constraint failed/i.test(msg);
}

function validateExpiresAtFuture(raw: string | null | undefined, nowMs: number): string | null {
  if (raw === null || raw === undefined || raw === '') return null;
  const parsed = Date.parse(raw);
  if (!Number.isFinite(parsed) || parsed <= nowMs) {
    throw new ValidationError('expiresAt must be a valid future ISO-8601 timestamp.', {
      code: 'INVALID_EXPIRATION',
    });
  }
  return new Date(parsed).toISOString();
}

function sanitizeStoreError(err: unknown, fallback: string): Error {
  if (
    err instanceof PostgresAdapterClosedError ||
    err instanceof ServiceUnavailableError ||
    err instanceof DatabaseNotConfiguredError ||
    err instanceof ControlPlaneRoleError ||
    err instanceof ValidationError ||
    err instanceof ConflictError ||
    err instanceof ForbiddenError ||
    err instanceof NotFoundError
  ) {
    return err;
  }
  const safe = new Error(fallback) as Error & { code?: string };
  const diag = getSanitizedPgDiagnostics(err);
  if (diag.code) {
    safe.code = diag.code;
  }
  if (diag.code || diag.constraint || diag.table || diag.schema || diag.detail) {
    Object.defineProperty(safe, PG_DIAGNOSTICS_SYMBOL, {
      value: diag,
      enumerable: false,
      configurable: true,
    });
  }
  return safe;
}

const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$/;

const CREATE_KEY_ROLES = new Set<string>(['owner', 'admin', 'developer']);
const ORG_KEY_MANAGE_ROLES = new Set<string>(['owner', 'admin']);
const OWN_KEY_MANAGE_ROLES = new Set<string>(['developer']);

function assertActorCanCreateInTx(role: string): void {
  if (!CREATE_KEY_ROLES.has(role)) {
    throw new ForbiddenError('Insufficient role permissions to create API keys.', {
      code: 'INSUFFICIENT_ROLE',
    });
  }
}

function assertActorCanManageCredentialInTx(
  role: string,
  actorUserId: string,
  credential: PublicOwnedApiCredentialSummary,
  allowAdminCredentialManagement: boolean
): void {
  if (ORG_KEY_MANAGE_ROLES.has(role)) {
    if (credential.createdByActorKind === 'crawler_admin' && !allowAdminCredentialManagement) {
      throw new ForbiddenError(
        'Admin-managed credentials cannot be modified by ordinary user accounts.',
        { code: 'ADMIN_MANAGED_CREDENTIAL' }
      );
    }
    return;
  }
  if (OWN_KEY_MANAGE_ROLES.has(role)) {
    if (credential.ownerUserId !== actorUserId) {
      throw new NotFoundError('API credential not found.', {
        code: 'API_CREDENTIAL_NOT_FOUND',
      });
    }
    if (credential.createdByActorKind === 'crawler_admin') {
      throw new ForbiddenError(
        'Admin-managed credentials cannot be modified by ordinary user accounts.',
        { code: 'ADMIN_MANAGED_CREDENTIAL' }
      );
    }
    return;
  }
  throw new ForbiddenError('Insufficient role permissions to manage API keys.', {
    code: 'INSUFFICIENT_ROLE',
  });
}

function assertCredentialRotatable(
  existing: PublicOwnedApiCredentialSummary,
  nowMs: number
): void {
  if (existing.status === 'revoked' || existing.status === 'expired') {
    throw new ConflictError('Cannot rotate a revoked or expired API credential.', {
      code: 'API_CREDENTIAL_NOT_ROTATABLE',
    });
  }
  if (existing.expiresAt) {
    const expMs = Date.parse(existing.expiresAt);
    if (Number.isFinite(expMs) && expMs <= nowMs) {
      throw new ConflictError('Cannot rotate an expired API credential.', {
        code: 'API_CREDENTIAL_NOT_ROTATABLE',
      });
    }
  }
}

const PUBLIC_CREDENTIAL_SELECT_COLS = `
  id, organization_id, consumer_id, environment, public_key_id, key_prefix,
  pepper_version, scopes, status, owner_user_id, created_by_user_id,
  created_by_actor_kind, label, rotated_from_id, grace_expires_at, expires_at,
  revoked_at, revocation_reason, last_used_at, created_at, updated_at
`;

export class SqliteUserIdentityStore implements UserIdentityStore {
  public readonly backend = 'sqlite' as const;
  private readonly db: DatabaseSync;
  private readonly ownsDb: boolean;
  private closed = false;

  constructor(dbOrPath?: DatabaseSync | string) {
    if (dbOrPath && typeof dbOrPath === 'object') {
      this.db = dbOrPath;
      this.ownsDb = false;
    } else {
      const targetPath = dbOrPath ?? resolvePhase2SqlitePath();
      if (targetPath !== ':memory:') {
        fs.mkdirSync(path.dirname(path.resolve(targetPath)), { recursive: true });
      }
      this.db = new DatabaseSync(targetPath, { enableForeignKeyConstraints: true });
      this.ownsDb = true;
    }
    this.initialize();
  }

  public isConfigured(): boolean {
    return !this.closed;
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

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this.ownsDb) {
      try {
        this.db.close();
      } catch {
        // Ignore repeated close errors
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

      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email_normalized TEXT NOT NULL UNIQUE CHECK (
          email_normalized = lower(trim(email_normalized))
          AND length(email_normalized) BETWEEN 3 AND 254
        ),
        email_verified_at TEXT,
        password_hash TEXT NOT NULL CHECK (length(trim(password_hash)) BETWEEN 32 AND 512),
        display_name TEXT NOT NULL CHECK (length(trim(display_name)) BETWEEN 1 AND 120),
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'disabled')),
        last_login_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS user_sessions (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_sha256 TEXT NOT NULL UNIQUE CHECK (length(token_sha256) = 64),
        created_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        CHECK (expires_at > created_at)
      );

      CREATE INDEX IF NOT EXISTS idx_sqlite_user_sessions_user_active
        ON user_sessions (user_id, expires_at DESC)
        WHERE revoked_at IS NULL;

      CREATE TABLE IF NOT EXISTS organization_members (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
        auth_provider TEXT,
        external_subject TEXT,
        member_email_sha256 TEXT,
        display_name TEXT NOT NULL CHECK (length(trim(display_name)) BETWEEN 1 AND 120),
        role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'developer', 'analyst', 'member', 'viewer')),
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('invited', 'active', 'suspended', 'removed')),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE UNIQUE INDEX IF NOT EXISTS idx_sqlite_org_members_org_user
        ON organization_members (organization_id, user_id)
        WHERE user_id IS NOT NULL;

      CREATE INDEX IF NOT EXISTS idx_sqlite_org_members_user_status
        ON organization_members (user_id, status, organization_id)
        WHERE user_id IS NOT NULL;

      CREATE TABLE IF NOT EXISTS user_auth_tokens (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        purpose TEXT NOT NULL CHECK (purpose IN ('email_verification', 'password_reset')),
        token_sha256 TEXT NOT NULL UNIQUE CHECK (length(token_sha256) = 64),
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        consumed_at TEXT,
        revoked_at TEXT,
        CHECK (expires_at > created_at)
      );

      CREATE INDEX IF NOT EXISTS idx_sqlite_user_auth_tokens_user_purpose
        ON user_auth_tokens (user_id, purpose, expires_at DESC)
        WHERE consumed_at IS NULL AND revoked_at IS NULL;

      CREATE TABLE IF NOT EXISTS investigation_history_account_links (
        session_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        source TEXT NOT NULL CHECK (source IN ('session_claim', 'new_authenticated_session')),
        linked_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_sqlite_history_account_links_user
        ON investigation_history_account_links (user_id, linked_at DESC);
    `);

    // Add Migration 015 nullable ownership/label columns cleanly without altering existing rows
    const cols = new Set(
      (this.db.prepare('PRAGMA table_info(api_credentials)').all() as Array<{ name: string }>).map(
        (c) => c.name
      )
    );
    if (!cols.has('owner_user_id')) {
      this.db.exec('ALTER TABLE api_credentials ADD COLUMN owner_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT;');
    }
    if (!cols.has('created_by_user_id')) {
      this.db.exec('ALTER TABLE api_credentials ADD COLUMN created_by_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT;');
    }
    if (!cols.has('created_by_actor_kind')) {
      this.db.exec(
        "ALTER TABLE api_credentials ADD COLUMN created_by_actor_kind TEXT NOT NULL DEFAULT 'crawler_admin' CHECK (created_by_actor_kind IN ('crawler_admin', 'registered_user'));"
      );
    }
    if (!cols.has('label')) {
      this.db.exec(
        'ALTER TABLE api_credentials ADD COLUMN label TEXT CHECK (label IS NULL OR length(trim(label)) BETWEEN 1 AND 80);'
      );
    }

    this.db.exec(`
      CREATE INDEX IF NOT EXISTS idx_sqlite_api_credentials_owner_org_status
        ON api_credentials (owner_user_id, organization_id, status, created_at DESC)
        WHERE owner_user_id IS NOT NULL;

      CREATE UNIQUE INDEX IF NOT EXISTS idx_sqlite_api_credentials_org_owner_label_active_unique
        ON api_credentials (organization_id, owner_user_id, lower(trim(label)))
        WHERE owner_user_id IS NOT NULL
          AND label IS NOT NULL
          AND status IN ('active', 'rotating');
    `);
  }

  private runInTransaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const result = fn();
      this.db.exec('COMMIT;');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback errors
      }
      throw err;
    }
  }

  public async createUser(input: CreateUserInput): Promise<UserRecord> {
    const id = generateUuidV7();
    const nowIso = new Date().toISOString();
    const emailNormalized = input.emailNormalized.trim().toLowerCase();
    const displayName = input.displayName.trim();
    const status = input.status ?? 'active';
    try {
      this.db
        .prepare(
          `INSERT INTO users (id, email_normalized, password_hash, display_name, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        )
        .run(id, emailNormalized, input.passwordHash, displayName, status, nowIso, nowIso);
      const row = this.db.prepare('SELECT * FROM users WHERE id = ?').get(id) as Record<string, unknown>;
      return mapUserRow(row);
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('An account with this email already exists.', {
          code: 'EMAIL_ALREADY_REGISTERED',
        });
      }
      throw sanitizeStoreError(err, 'Failed to create user account.');
    }
  }

  public async findUserByEmail(emailNormalized: string): Promise<UserRecord | null> {
    const normalized = emailNormalized.trim().toLowerCase();
    const row = this.db
      .prepare('SELECT * FROM users WHERE email_normalized = ? LIMIT 1')
      .get(normalized) as Record<string, unknown> | undefined;
    return row ? mapUserRow(row) : null;
  }

  public async findUserById(userId: string): Promise<UserRecord | null> {
    if (!isValidUuid(userId)) return null;
    const row = this.db
      .prepare('SELECT * FROM users WHERE id = ? LIMIT 1')
      .get(userId.trim().toLowerCase()) as Record<string, unknown> | undefined;
    return row ? mapUserRow(row) : null;
  }

  public async updateUserLastLoginAt(userId: string, loggedInAtIso: string): Promise<void> {
    if (!isValidUuid(userId)) return;
    this.db
      .prepare('UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?')
      .run(loggedInAtIso, loggedInAtIso, userId.trim().toLowerCase());
  }

  public async updateUserDisplayName(
    userId: string,
    displayName: string,
    nowIso = new Date().toISOString()
  ): Promise<UserRecord> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const trimmed = typeof displayName === 'string' ? displayName.trim() : '';
    if (trimmed.length < 1 || trimmed.length > 120) {
      throw new ValidationError('Display name must be between 1 and 120 characters.', {
        code: 'INVALID_DISPLAY_NAME',
      });
    }
    const res = this.db
      .prepare('UPDATE users SET display_name = ?, updated_at = ? WHERE id = ?')
      .run(trimmed, nowIso, cleanUserId);
    if (!res.changes) {
      throw new NotFoundError('User account not found.', { code: 'USER_NOT_FOUND' });
    }
    const row = this.db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(cleanUserId) as
      | Record<string, unknown>
      | undefined;
    if (!row) {
      throw new NotFoundError('User account not found.', { code: 'USER_NOT_FOUND' });
    }
    return mapUserRow(row);
  }

  public async updateUserPasswordHash(
    userId: string,
    passwordHash: string,
    options?: { revokeOtherThanSessionId?: string | null; nowIso?: string }
  ): Promise<void> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const nowIso = options?.nowIso ?? new Date().toISOString();
    const keepSessionId =
      options?.revokeOtherThanSessionId && isValidUuid(options.revokeOtherThanSessionId)
        ? options.revokeOtherThanSessionId.trim().toLowerCase()
        : null;
    this.runInTransaction(() => {
      this.db
        .prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?')
        .run(passwordHash, nowIso, cleanUserId);
      if (keepSessionId) {
        this.db
          .prepare(
            'UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND id <> ? AND revoked_at IS NULL'
          )
          .run(nowIso, cleanUserId, keepSessionId);
      } else {
        this.db
          .prepare('UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
          .run(nowIso, cleanUserId);
      }
    });
  }

  public async suspendUserAndRevokeAccess(
    userId: string,
    status: 'suspended' | 'disabled',
    reason: string,
    nowIso = new Date().toISOString()
  ): Promise<{ revokedSessions: number; revokedCredentials: number }> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const safeReason = redactSensitiveText(reason.trim() || `user_${status}`, { maxLength: 240 });
    return this.runInTransaction(() => {
      const userRes = this.db
        .prepare('UPDATE users SET status = ?, updated_at = ? WHERE id = ?')
        .run(status, nowIso, cleanUserId);
      if (!userRes.changes) {
        throw new NotFoundError('User account not found.', { code: 'USER_NOT_FOUND' });
      }
      const sessRes = this.db
        .prepare('UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
        .run(nowIso, cleanUserId);
      const credRes = this.db
        .prepare(
          `UPDATE api_credentials
           SET status = 'revoked',
               revoked_at = COALESCE(revoked_at, ?),
               revocation_reason = COALESCE(revocation_reason, ?),
               grace_expires_at = NULL,
               updated_at = ?
           WHERE owner_user_id = ? AND status IN ('active', 'rotating')`
        )
        .run(nowIso, safeReason, nowIso, cleanUserId);
      return {
        revokedSessions: Number(sessRes.changes ?? 0),
        revokedCredentials: Number(credRes.changes ?? 0),
      };
    });
  }

  public async createUserSession(input: CreateUserSessionInput): Promise<UserSessionRecord> {
    const id = generateUuidV7();
    const userId = assertValidUuid(input.userId, 'userId');
    const nowIso = input.nowIso ?? new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO user_sessions (id, user_id, token_sha256, created_at, last_seen_at, expires_at, revoked_at)
         VALUES (?, ?, ?, ?, ?, ?, NULL)`
      )
      .run(id, userId, input.tokenSha256, nowIso, nowIso, input.expiresAtIso);
    const row = this.db.prepare('SELECT * FROM user_sessions WHERE id = ?').get(id) as Record<
      string,
      unknown
    >;
    return mapUserSessionRow(row);
  }

  public async findSessionWithUserByTokenHash(
    tokenSha256: string
  ): Promise<UserSessionLookupResult | null> {
    const row = this.db
      .prepare(
        `SELECT
           s.id AS sess_id, s.user_id AS sess_user_id, s.token_sha256 AS sess_token_sha256,
           s.created_at AS sess_created_at, s.last_seen_at AS sess_last_seen_at,
           s.expires_at AS sess_expires_at, s.revoked_at AS sess_revoked_at,
           u.id AS user_id, u.email_normalized AS user_email_normalized,
           u.email_verified_at AS user_email_verified_at, u.password_hash AS user_password_hash,
           u.display_name AS user_display_name, u.status AS user_status,
           u.last_login_at AS user_last_login_at, u.created_at AS user_created_at,
           u.updated_at AS user_updated_at
         FROM user_sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_sha256 = ?
         LIMIT 1`
      )
      .get(tokenSha256) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      session: mapUserSessionRow({
        id: row.sess_id,
        user_id: row.sess_user_id,
        token_sha256: row.sess_token_sha256,
        created_at: row.sess_created_at,
        last_seen_at: row.sess_last_seen_at,
        expires_at: row.sess_expires_at,
        revoked_at: row.sess_revoked_at,
      }),
      user: mapUserRow({
        id: row.user_id,
        email_normalized: row.user_email_normalized,
        email_verified_at: row.user_email_verified_at,
        password_hash: row.user_password_hash,
        display_name: row.user_display_name,
        status: row.user_status,
        last_login_at: row.user_last_login_at,
        created_at: row.user_created_at,
        updated_at: row.user_updated_at,
      }),
    };
  }

  public async listActiveUserSessions(
    userId: string,
    nowIso = new Date().toISOString()
  ): Promise<UserSessionRecord[]> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const rows = this.db
      .prepare(
        `SELECT * FROM user_sessions
         WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
         ORDER BY last_seen_at DESC, created_at DESC, id DESC
         LIMIT 100`
      )
      .all(cleanUserId, nowIso) as Record<string, unknown>[];
    return rows.map(mapUserSessionRow);
  }

  public async touchUserSessionLastSeenAt(sessionId: string, lastSeenAtIso: string): Promise<void> {
    if (!isValidUuid(sessionId)) return;
    this.db
      .prepare('UPDATE user_sessions SET last_seen_at = ? WHERE id = ? AND revoked_at IS NULL')
      .run(lastSeenAtIso, sessionId.trim().toLowerCase());
  }

  public async revokeUserSessionById(
    sessionId: string,
    revokedAtIso = new Date().toISOString()
  ): Promise<boolean> {
    if (!isValidUuid(sessionId)) return false;
    const res = this.db
      .prepare(
        'UPDATE user_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?'
      )
      .run(revokedAtIso, sessionId.trim().toLowerCase());
    return Number(res.changes ?? 0) > 0;
  }

  public async revokeUserSessionForUser(
    userId: string,
    sessionId: string,
    revokedAtIso = new Date().toISOString()
  ): Promise<boolean> {
    if (!isValidUuid(userId) || !isValidUuid(sessionId)) return false;
    const res = this.db
      .prepare(
        'UPDATE user_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ? AND user_id = ?'
      )
      .run(revokedAtIso, sessionId.trim().toLowerCase(), userId.trim().toLowerCase());
    return Number(res.changes ?? 0) > 0;
  }

  public async revokeOtherUserSessions(
    userId: string,
    keepSessionId: string,
    revokedAtIso = new Date().toISOString()
  ): Promise<number> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const cleanKeepSessionId = assertValidUuid(keepSessionId, 'keepSessionId');
    const res = this.db
      .prepare(
        'UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND id <> ? AND revoked_at IS NULL'
      )
      .run(revokedAtIso, cleanUserId, cleanKeepSessionId);
    return Number(res.changes ?? 0);
  }

  public async revokeUserSessionByTokenHash(
    tokenSha256: string,
    revokedAtIso = new Date().toISOString()
  ): Promise<boolean> {
    const res = this.db
      .prepare(
        'UPDATE user_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE token_sha256 = ?'
      )
      .run(revokedAtIso, tokenSha256);
    return Number(res.changes ?? 0) > 0;
  }

  public async rotateUserSession(
    oldSessionId: string,
    newInput: CreateUserSessionInput
  ): Promise<UserSessionRecord> {
    const cleanOld = assertValidUuid(oldSessionId, 'oldSessionId');
    const cleanUser = assertValidUuid(newInput.userId, 'userId');
    const newId = generateUuidV7();
    const nowIso = newInput.nowIso ?? new Date().toISOString();
    return this.runInTransaction(() => {
      const revoked = this.db
        .prepare(
          `UPDATE user_sessions
           SET revoked_at = ?
           WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?`
        )
        .run(nowIso, cleanOld, cleanUser, nowIso);
      if (Number(revoked.changes ?? 0) !== 1) {
        throw new ConflictError('Session is already revoked or expired.', {
          code: 'SESSION_NOT_ROTATABLE',
        });
      }
      this.db
        .prepare(
          `INSERT INTO user_sessions (id, user_id, token_sha256, created_at, last_seen_at, expires_at, revoked_at)
           VALUES (?, ?, ?, ?, ?, ?, NULL)`
        )
        .run(newId, cleanUser, newInput.tokenSha256, nowIso, nowIso, newInput.expiresAtIso);
      const row = this.db.prepare('SELECT * FROM user_sessions WHERE id = ?').get(newId) as Record<
        string,
        unknown
      >;
      return mapUserSessionRow(row);
    });
  }

  public async createOrganization(input: {
    slug: string;
    name: string;
    planTier?: 'pilot' | 'newsroom' | 'research' | 'enterprise';
  }): Promise<ApiOrganizationRecord> {
    const slug = input.slug.trim().toLowerCase();
    if (!SLUG_RE.test(slug)) {
      throw new ValidationError('Invalid organization slug format.', { code: 'INVALID_ORG_SLUG' });
    }
    const name = input.name.trim();
    if (name.length < 2 || name.length > 160) {
      throw new ValidationError('Organization name must be 2..160 characters.', {
        code: 'INVALID_ORG_NAME',
      });
    }
    const id = generateUuidV7();
    const nowIso = new Date().toISOString();
    try {
      this.db
        .prepare(
          `INSERT INTO organizations (id, slug, name, status, plan_tier, created_at, updated_at)
           VALUES (?, ?, ?, 'active', ?, ?, ?)`
        )
        .run(id, slug, name, input.planTier ?? 'pilot', nowIso, nowIso);
      const row = this.db.prepare('SELECT * FROM organizations WHERE id = ?').get(id) as Record<
        string,
        unknown
      >;
      return mapOrgRow(row);
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('An organization with this slug already exists.', {
          code: 'ORGANIZATION_SLUG_CONFLICT',
        });
      }
      throw sanitizeStoreError(err, 'Failed to create organization.');
    }
  }

  public async upsertOrganizationMember(input: {
    organizationId: string;
    userId: string;
    displayName: string;
    role: OrganizationMemberRole;
    status?: OrganizationMemberStatus;
  }): Promise<OrganizationMemberRecord> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const userId = assertValidUuid(input.userId, 'userId');
    const displayName = input.displayName.trim();
    const status = input.status ?? 'active';
    const nowIso = new Date().toISOString();
    return this.runInTransaction(() => {
      const existing = this.db
        .prepare(
          'SELECT id FROM organization_members WHERE organization_id = ? AND user_id = ? LIMIT 1'
        )
        .get(orgId, userId) as { id: string } | undefined;
      if (existing) {
        this.db
          .prepare(
            `UPDATE organization_members
             SET display_name = ?, role = ?, status = ?, updated_at = ?
             WHERE id = ?`
          )
          .run(displayName, input.role, status, nowIso, existing.id);
        const row = this.db
          .prepare('SELECT * FROM organization_members WHERE id = ?')
          .get(existing.id) as Record<string, unknown>;
        return mapMemberRow(row);
      }
      const id = generateUuidV7();
      this.db
        .prepare(
          `INSERT INTO organization_members (id, organization_id, user_id, display_name, role, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(id, orgId, userId, displayName, input.role, status, nowIso, nowIso);
      const row = this.db
        .prepare('SELECT * FROM organization_members WHERE id = ?')
        .get(id) as Record<string, unknown>;
      return mapMemberRow(row);
    });
  }

  public async updateMemberStatusAndRevokeKeys(input: {
    organizationId: string;
    userId: string;
    status: OrganizationMemberStatus;
    reason?: string;
    nowIso?: string;
  }): Promise<{ membership: OrganizationMemberRecord; revokedCredentials: number }> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const userId = assertValidUuid(input.userId, 'userId');
    const nowIso = input.nowIso ?? new Date().toISOString();
    const safeReason = redactSensitiveText(
      (input.reason ?? `member_${input.status}`).trim(),
      { maxLength: 240 }
    );
    return this.runInTransaction(() => {
      const res = this.db
        .prepare(
          `UPDATE organization_members
           SET status = ?, updated_at = ?
           WHERE organization_id = ? AND user_id = ?`
        )
        .run(input.status, nowIso, orgId, userId);
      if (!res.changes) {
        throw new NotFoundError('Organization membership not found.', {
          code: 'MEMBERSHIP_NOT_FOUND',
        });
      }
      let revokedCredentials = 0;
      if (input.status === 'suspended' || input.status === 'removed') {
        const credRes = this.db
          .prepare(
            `UPDATE api_credentials
             SET status = 'revoked',
                 revoked_at = COALESCE(revoked_at, ?),
                 revocation_reason = COALESCE(revocation_reason, ?),
                 grace_expires_at = NULL,
                 updated_at = ?
             WHERE organization_id = ? AND owner_user_id = ? AND status IN ('active', 'rotating')`
          )
          .run(nowIso, safeReason, nowIso, orgId, userId);
        revokedCredentials = Number(credRes.changes ?? 0);
      }
      const row = this.db
        .prepare(
          'SELECT * FROM organization_members WHERE organization_id = ? AND user_id = ? LIMIT 1'
        )
        .get(orgId, userId) as Record<string, unknown>;
      return { membership: mapMemberRow(row), revokedCredentials };
    });
  }

  public async listOrganizationsForUser(
    userId: string
  ): Promise<UserOrganizationMembershipSummary[]> {
    if (!isValidUuid(userId)) return [];
    const rows = this.db
      .prepare(
        `SELECT
           o.id AS org_id, o.slug AS org_slug, o.name AS org_name, o.status AS org_status,
           o.plan_tier AS org_plan_tier, o.rate_limit_rpm AS org_rate_limit_rpm,
           o.burst_limit AS org_burst_limit, o.concurrency_limit AS org_concurrency_limit,
           o.daily_quota AS org_daily_quota, o.monthly_unit_quota AS org_monthly_unit_quota,
           o.created_at AS org_created_at, o.updated_at AS org_updated_at,
           m.id AS mem_id, m.organization_id AS mem_organization_id, m.user_id AS mem_user_id,
           m.display_name AS mem_display_name, m.role AS mem_role, m.status AS mem_status,
           m.created_at AS mem_created_at, m.updated_at AS mem_updated_at
         FROM organization_members m
         JOIN organizations o ON o.id = m.organization_id
         WHERE m.user_id = ? AND m.status = 'active'
         ORDER BY o.created_at DESC`
      )
      .all(userId.trim().toLowerCase()) as Array<Record<string, unknown>>;
    return rows.map((row) => ({
      organization: mapOrgRow({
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
      membership: mapMemberRow({
        id: row.mem_id,
        organization_id: row.mem_organization_id,
        user_id: row.mem_user_id,
        display_name: row.mem_display_name,
        role: row.mem_role,
        status: row.mem_status,
        created_at: row.mem_created_at,
        updated_at: row.mem_updated_at,
      }),
    }));
  }

  public async getMembershipForUser(
    organizationId: string,
    userId: string
  ): Promise<OrganizationMemberRecord | null> {
    if (!isValidUuid(organizationId) || !isValidUuid(userId)) return null;
    const row = this.db
      .prepare(
        'SELECT * FROM organization_members WHERE organization_id = ? AND user_id = ? LIMIT 1'
      )
      .get(organizationId.trim().toLowerCase(), userId.trim().toLowerCase()) as
      | Record<string, unknown>
      | undefined;
    return row ? mapMemberRow(row) : null;
  }

  public async getOrganizationById(organizationId: string): Promise<ApiOrganizationRecord | null> {
    if (!isValidUuid(organizationId)) return null;
    const row = this.db
      .prepare('SELECT * FROM organizations WHERE id = ? LIMIT 1')
      .get(organizationId.trim().toLowerCase()) as Record<string, unknown> | undefined;
    return row ? mapOrgRow(row) : null;
  }

  public async createConsumer(input: {
    organizationId: string;
    name: string;
    environment: ApiEnvironment;
    description?: string | null;
  }): Promise<ApiConsumerRecord> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const name = input.name.trim();
    const id = generateUuidV7();
    const nowIso = new Date().toISOString();
    try {
      this.db
        .prepare(
          `INSERT INTO api_consumers (id, organization_id, name, environment, status, description, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'active', ?, ?, ?)`
        )
        .run(id, orgId, name, input.environment, input.description ?? null, nowIso, nowIso);
      const row = this.db.prepare('SELECT * FROM api_consumers WHERE id = ?').get(id) as Record<
        string,
        unknown
      >;
      return mapConsumerRow(row);
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('A consumer with this name already exists in this environment.', {
          code: 'API_CONSUMER_CONFLICT',
        });
      }
      throw sanitizeStoreError(err, 'Failed to create API consumer.');
    }
  }

  public async getConsumerById(
    organizationId: string,
    consumerId: string
  ): Promise<ApiConsumerRecord | null> {
    if (!isValidUuid(organizationId) || !isValidUuid(consumerId)) return null;
    const row = this.db
      .prepare('SELECT * FROM api_consumers WHERE organization_id = ? AND id = ? LIMIT 1')
      .get(organizationId.trim().toLowerCase(), consumerId.trim().toLowerCase()) as
      | Record<string, unknown>
      | undefined;
    return row ? mapConsumerRow(row) : null;
  }

  public async listConsumersForOrganization(
    organizationId: string,
    options?: { environment?: ApiEnvironment; limit?: number }
  ): Promise<ApiConsumerRecord[]> {
    if (!isValidUuid(organizationId)) return [];
    const cleanOrg = organizationId.trim().toLowerCase();
    const limit = Math.min(Math.max(Math.floor(options?.limit ?? 100), 1), 200);
    const rows = options?.environment
      ? (this.db
          .prepare(
            'SELECT * FROM api_consumers WHERE organization_id = ? AND environment = ? ORDER BY created_at DESC LIMIT ?'
          )
          .all(cleanOrg, options.environment, limit) as Array<Record<string, unknown>>)
      : (this.db
          .prepare(
            'SELECT * FROM api_consumers WHERE organization_id = ? ORDER BY created_at DESC LIMIT ?'
          )
          .all(cleanOrg, limit) as Array<Record<string, unknown>>);
    return rows.map(mapConsumerRow);
  }

  public async issueOwnedCredential(
    input: IssueOwnedCredentialInput
  ): Promise<IssuedOwnedCredentialResult> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const consumerId = assertValidUuid(input.consumerId, 'consumerId');
    const actorUserId = assertValidUuid(input.actorUserId, 'actorUserId');
    const ownerUserId = assertValidUuid(input.ownerUserId, 'ownerUserId');
    const label = normalizeCredentialLabel(input.label);
    const scopes = normalizeApiScopes(input.scopes ?? ['evidence:verify', 'evidence:read']);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresAt = validateExpiresAtFuture(input.expiresAt, nowMs);

    try {
      return this.runInTransaction(() => {
        const userRow = this.db
          .prepare('SELECT status FROM users WHERE id = ? LIMIT 1')
          .get(actorUserId) as { status: string } | undefined;
        if (!userRow || userRow.status !== 'active') {
          throw new ForbiddenError('Authenticated user account is not active.', {
            code: 'ACCOUNT_INACTIVE',
          });
        }
        if (ownerUserId !== actorUserId) {
          const ownerRow = this.db
            .prepare('SELECT status FROM users WHERE id = ? LIMIT 1')
            .get(ownerUserId) as { status: string } | undefined;
          if (!ownerRow || ownerRow.status !== 'active') {
            throw new ForbiddenError('Target credential owner account is not active.', {
              code: 'ACCOUNT_INACTIVE',
            });
          }
        }
        const memberRow = this.db
          .prepare(
            'SELECT status, role FROM organization_members WHERE organization_id = ? AND user_id = ? LIMIT 1'
          )
          .get(orgId, actorUserId) as { status: string; role: string } | undefined;
        if (!memberRow || memberRow.status !== 'active') {
          throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
        }
        const orgRow = this.db
          .prepare('SELECT status FROM organizations WHERE id = ? LIMIT 1')
          .get(orgId) as { status: string } | undefined;
        if (!orgRow) {
          throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
        }
        if (orgRow.status !== 'active') {
          throw new ForbiddenError('This organization is not currently active.', {
            code: 'ORGANIZATION_INACTIVE',
          });
        }
        assertActorCanCreateInTx(memberRow.role);
        const consumerRow = this.db
          .prepare(
            'SELECT id, environment, status FROM api_consumers WHERE organization_id = ? AND id = ? LIMIT 1'
          )
          .get(orgId, consumerId) as { id: string; environment: ApiEnvironment; status: string } | undefined;
        if (!consumerRow) {
          throw new NotFoundError('API consumer not found for this organization.', {
            code: 'API_CONSUMER_NOT_FOUND',
          });
        }
        if (consumerRow.status !== 'active') {
          throw new ForbiddenError('Cannot issue credentials for a disabled consumer.', {
            code: 'API_CONSUMER_DISABLED',
          });
        }

        const keyMaterial = generateApiKey({
          environment: consumerRow.environment,
          env: input.env,
          pepperVersion: input.pepperVersion,
        });
        const id = generateUuidV7();
        this.db
          .prepare(
            `INSERT INTO api_credentials (
               id, organization_id, consumer_id, environment,
               public_key_id, key_prefix, secret_hmac_sha256, pepper_version,
               scopes, status, owner_user_id, created_by_user_id, created_by_actor_kind,
               label, expires_at, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, 'registered_user', ?, ?, ?, ?)`
          )
          .run(
            id,
            orgId,
            consumerId,
            consumerRow.environment,
            keyMaterial.publicKeyId,
            keyMaterial.keyPrefix,
            keyMaterial.secretHmacSha256,
            keyMaterial.pepperVersion,
            JSON.stringify(scopes),
            ownerUserId,
            actorUserId,
            label,
            expiresAt,
            nowIso,
            nowIso
          );
        const created = this.db
          .prepare(`SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS} FROM api_credentials WHERE id = ?`)
          .get(id) as Record<string, unknown>;
        return {
          apiKey: keyMaterial.plaintextKey,
          credential: mapPublicCredentialRow(created),
        };
      });
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('An active API key with this label already exists.', {
          code: 'API_CREDENTIAL_LABEL_CONFLICT',
        });
      }
      throw sanitizeStoreError(err, 'Failed to issue API credential.');
    }
  }

  public async listCredentialsForOrganization(
    organizationId: string,
    options?: {
      ownerUserId?: string;
      consumerId?: string;
      environment?: ApiEnvironment;
      status?: ApiCredentialStatus;
    }
  ): Promise<PublicOwnedApiCredentialSummary[]> {
    if (!isValidUuid(organizationId)) return [];
    const clauses: string[] = ['organization_id = ?'];
    const params: Array<string> = [organizationId.trim().toLowerCase()];
    if (options?.ownerUserId) {
      clauses.push('owner_user_id = ?');
      params.push(assertValidUuid(options.ownerUserId, 'ownerUserId'));
    }
    if (options?.consumerId) {
      clauses.push('consumer_id = ?');
      params.push(assertValidUuid(options.consumerId, 'consumerId'));
    }
    if (options?.environment) {
      clauses.push('environment = ?');
      params.push(options.environment);
    }
    if (options?.status) {
      clauses.push('status = ?');
      params.push(options.status);
    }
    const rows = this.db
      .prepare(
        `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS}
         FROM api_credentials
         WHERE ${clauses.join(' AND ')}
         ORDER BY created_at DESC`
      )
      .all(...params) as Array<Record<string, unknown>>;
    return rows.map(mapPublicCredentialRow);
  }

  public async getCredentialById(
    organizationId: string,
    credentialId: string
  ): Promise<PublicOwnedApiCredentialSummary | null> {
    if (!isValidUuid(organizationId) || !isValidUuid(credentialId)) return null;
    const row = this.db
      .prepare(
        `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS}
         FROM api_credentials
         WHERE organization_id = ? AND id = ?
         LIMIT 1`
      )
      .get(organizationId.trim().toLowerCase(), credentialId.trim().toLowerCase()) as
      | Record<string, unknown>
      | undefined;
    return row ? mapPublicCredentialRow(row) : null;
  }

  public async renameOwnedCredential(
    input: RenameOwnedCredentialInput
  ): Promise<PublicOwnedApiCredentialSummary> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const credId = assertValidUuid(input.credentialId, 'credentialId');
    const label = normalizeCredentialLabel(input.label);
    const nowIso = new Date().toISOString();
    try {
      return this.runInTransaction(() => {
        let actorRole: string | null = null;
        if (input.actorUserId !== undefined) {
          const actorUserId = assertValidUuid(input.actorUserId, 'actorUserId');
          const userRow = this.db
            .prepare('SELECT status FROM users WHERE id = ? LIMIT 1')
            .get(actorUserId) as { status: string } | undefined;
          if (!userRow || userRow.status !== 'active') {
            throw new ForbiddenError('Authenticated user account is not active.', {
              code: 'ACCOUNT_INACTIVE',
            });
          }
          const memberRow = this.db
            .prepare(
              'SELECT status, role FROM organization_members WHERE organization_id = ? AND user_id = ? LIMIT 1'
            )
            .get(orgId, actorUserId) as { status: string; role: string } | undefined;
          if (!memberRow || memberRow.status !== 'active') {
            throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
          }
          const orgRow = this.db
            .prepare('SELECT status FROM organizations WHERE id = ? LIMIT 1')
            .get(orgId) as { status: string } | undefined;
          if (!orgRow) {
            throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
          }
          if (orgRow.status !== 'active') {
            throw new ForbiddenError('This organization is not currently active.', {
              code: 'ORGANIZATION_INACTIVE',
            });
          }
          actorRole = memberRow.role;
        }
        const existingRow = this.db
          .prepare(
            `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS}
             FROM api_credentials
             WHERE organization_id = ? AND id = ?
             LIMIT 1`
          )
          .get(orgId, credId) as Record<string, unknown> | undefined;
        if (!existingRow) {
          throw new NotFoundError('API credential not found.', {
            code: 'API_CREDENTIAL_NOT_FOUND',
          });
        }
        const existing = mapPublicCredentialRow(existingRow);
        if (actorRole !== null && input.actorUserId !== undefined) {
          assertActorCanManageCredentialInTx(
            actorRole,
            assertValidUuid(input.actorUserId, 'actorUserId'),
            existing,
            Boolean(input.allowAdminCredentialManagement)
          );
        } else if (
          existing.createdByActorKind === 'crawler_admin' &&
          !input.allowAdminCredentialManagement
        ) {
          throw new ForbiddenError(
            'Admin-managed credentials cannot be modified by ordinary user accounts.',
            { code: 'ADMIN_MANAGED_CREDENTIAL' }
          );
        }
        this.db
          .prepare(
            'UPDATE api_credentials SET label = ?, updated_at = ? WHERE organization_id = ? AND id = ?'
          )
          .run(label, nowIso, orgId, credId);
        const updated = this.db
          .prepare(
            `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS}
             FROM api_credentials
             WHERE organization_id = ? AND id = ?`
          )
          .get(orgId, credId) as Record<string, unknown>;
        return mapPublicCredentialRow(updated);
      });
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('An active API key with this label already exists.', {
          code: 'API_CREDENTIAL_LABEL_CONFLICT',
        });
      }
      throw sanitizeStoreError(err, 'Failed to rename API credential.');
    }
  }

  public async rotateOwnedCredential(input: RotateOwnedCredentialInput): Promise<{
    previous: PublicOwnedApiCredentialSummary;
    issued: IssuedOwnedCredentialResult;
  }> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const credId = assertValidUuid(input.credentialId, 'credentialId');
    const actorUserId = assertValidUuid(input.actorUserId, 'actorUserId');
    const gracePeriodSec = Math.min(
      Math.max(Math.floor(input.gracePeriodSec ?? 3600), 0),
      MAX_ROTATION_GRACE_SEC
    );
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const graceExpiresAt =
      gracePeriodSec > 0 ? new Date(nowMs + gracePeriodSec * 1000).toISOString() : null;
    const expiresAt = validateExpiresAtFuture(input.expiresAt, nowMs);

    try {
      return this.runInTransaction(() => {
        const userRow = this.db
          .prepare('SELECT status FROM users WHERE id = ? LIMIT 1')
          .get(actorUserId) as { status: string } | undefined;
        if (!userRow || userRow.status !== 'active') {
          throw new ForbiddenError('Authenticated user account is not active.', {
            code: 'ACCOUNT_INACTIVE',
          });
        }
        const memberRow = this.db
          .prepare(
            'SELECT status, role FROM organization_members WHERE organization_id = ? AND user_id = ? LIMIT 1'
          )
          .get(orgId, actorUserId) as { status: string; role: string } | undefined;
        if (!memberRow || memberRow.status !== 'active') {
          throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
        }
        const orgRow = this.db
          .prepare('SELECT status FROM organizations WHERE id = ? LIMIT 1')
          .get(orgId) as { status: string } | undefined;
        if (!orgRow) {
          throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
        }
        if (orgRow.status !== 'active') {
          throw new ForbiddenError('This organization is not currently active.', {
            code: 'ORGANIZATION_INACTIVE',
          });
        }
        const existingRow = this.db
          .prepare(
            `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS}
             FROM api_credentials
             WHERE organization_id = ? AND id = ?
             LIMIT 1`
          )
          .get(orgId, credId) as Record<string, unknown> | undefined;
        if (!existingRow) {
          throw new NotFoundError('API credential not found.', {
            code: 'API_CREDENTIAL_NOT_FOUND',
          });
        }
        const existing = mapPublicCredentialRow(existingRow);
        assertActorCanManageCredentialInTx(
          memberRow.role,
          actorUserId,
          existing,
          Boolean(input.allowAdminCredentialManagement)
        );
        assertCredentialRotatable(existing, nowMs);

        const ownerUserId = existing.ownerUserId ?? actorUserId;
        const scopes = input.scopes ? normalizeApiScopes(input.scopes) : existing.scopes;
        // Avoid active/rotating unique-label conflict when gracePeriodSec > 0
        const newLabel =
          input.label !== undefined
            ? normalizeCredentialLabel(input.label)
            : gracePeriodSec === 0
              ? existing.label
              : null;

        const keyMaterial = generateApiKey({
          environment: existing.environment,
          env: input.env,
          pepperVersion: input.pepperVersion,
        });
        const newId = generateUuidV7();

        const prevUpdate =
          gracePeriodSec === 0
            ? this.db
                .prepare(
                  `UPDATE api_credentials
                   SET status = 'revoked', revoked_at = ?, revocation_reason = 'rotated_immediate',
                       grace_expires_at = NULL, updated_at = ?
                   WHERE organization_id = ? AND id = ? AND status IN ('active', 'rotating')`
                )
                .run(nowIso, nowIso, orgId, credId)
            : this.db
                .prepare(
                  `UPDATE api_credentials
                   SET status = 'rotating', grace_expires_at = ?, updated_at = ?
                   WHERE organization_id = ? AND id = ? AND status IN ('active', 'rotating')`
                )
                .run(graceExpiresAt, nowIso, orgId, credId);
        if (Number(prevUpdate.changes ?? 0) !== 1) {
          throw new ConflictError('Cannot rotate a revoked or expired API credential.', {
            code: 'API_CREDENTIAL_NOT_ROTATABLE',
          });
        }

        this.db
          .prepare(
            `INSERT INTO api_credentials (
               id, organization_id, consumer_id, environment,
               public_key_id, key_prefix, secret_hmac_sha256, pepper_version,
               scopes, status, owner_user_id, created_by_user_id, created_by_actor_kind,
               label, rotated_from_id, expires_at, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, 'registered_user', ?, ?, ?, ?, ?)`
          )
          .run(
            newId,
            orgId,
            existing.consumerId,
            existing.environment,
            keyMaterial.publicKeyId,
            keyMaterial.keyPrefix,
            keyMaterial.secretHmacSha256,
            keyMaterial.pepperVersion,
            JSON.stringify(scopes),
            ownerUserId,
            actorUserId,
            newLabel,
            existing.id,
            expiresAt,
            nowIso,
            nowIso
          );

        const prevRow = this.db
          .prepare(
            `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS} FROM api_credentials WHERE organization_id = ? AND id = ?`
          )
          .get(orgId, credId) as Record<string, unknown>;
        const newRow = this.db
          .prepare(
            `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS} FROM api_credentials WHERE organization_id = ? AND id = ?`
          )
          .get(orgId, newId) as Record<string, unknown>;

        return {
          previous: mapPublicCredentialRow(prevRow),
          issued: {
            apiKey: keyMaterial.plaintextKey,
            credential: mapPublicCredentialRow(newRow),
          },
        };
      });
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('Credential rotation conflict; retry or choose a different label.', {
          code: 'API_CREDENTIAL_CONFLICT',
        });
      }
      throw sanitizeStoreError(err, 'Failed to rotate API credential.');
    }
  }

  public async revokeOwnedCredential(
    input: RevokeOwnedCredentialInput
  ): Promise<PublicOwnedApiCredentialSummary> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const credId = assertValidUuid(input.credentialId, 'credentialId');
    const safeReason = redactSensitiveText(
      (input.reason ?? 'revoked_by_user').trim() || 'revoked_by_user',
      { maxLength: 240 }
    );
    const nowIso = new Date().toISOString();

    const actorUserId = assertValidUuid(input.actorUserId, 'actorUserId');
    return this.runInTransaction(() => {
      const userRow = this.db
        .prepare('SELECT status FROM users WHERE id = ? LIMIT 1')
        .get(actorUserId) as { status: string } | undefined;
      if (!userRow || userRow.status !== 'active') {
        throw new ForbiddenError('Authenticated user account is not active.', {
          code: 'ACCOUNT_INACTIVE',
        });
      }
      const memberRow = this.db
        .prepare(
          'SELECT status, role FROM organization_members WHERE organization_id = ? AND user_id = ? LIMIT 1'
        )
        .get(orgId, actorUserId) as { status: string; role: string } | undefined;
      if (!memberRow || memberRow.status !== 'active') {
        throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
      }
      const orgRow = this.db
        .prepare('SELECT status FROM organizations WHERE id = ? LIMIT 1')
        .get(orgId) as { status: string } | undefined;
      if (!orgRow) {
        throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
      }
      if (orgRow.status !== 'active') {
        throw new ForbiddenError('This organization is not currently active.', {
          code: 'ORGANIZATION_INACTIVE',
        });
      }
      const existingRow = this.db
        .prepare(
          `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS}
           FROM api_credentials
           WHERE organization_id = ? AND id = ?
           LIMIT 1`
        )
        .get(orgId, credId) as Record<string, unknown> | undefined;
      if (!existingRow) {
        throw new NotFoundError('API credential not found.', {
          code: 'API_CREDENTIAL_NOT_FOUND',
        });
      }
      const existing = mapPublicCredentialRow(existingRow);
      assertActorCanManageCredentialInTx(
        memberRow.role,
        actorUserId,
        existing,
        Boolean(input.allowAdminCredentialManagement)
      );
      this.db
        .prepare(
          `UPDATE api_credentials
           SET status = 'revoked',
               revoked_at = COALESCE(revoked_at, ?),
               revocation_reason = COALESCE(revocation_reason, ?),
               grace_expires_at = NULL,
               updated_at = ?
           WHERE organization_id = ? AND id = ?`
        )
        .run(nowIso, safeReason, nowIso, orgId, credId);
      const updated = this.db
        .prepare(
          `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS}
           FROM api_credentials
           WHERE organization_id = ? AND id = ?`
        )
        .get(orgId, credId) as Record<string, unknown>;
      return mapPublicCredentialRow(updated);
    });
  }

  public async provisionPersonalDeveloperWorkspace(
    input: ProvisionPersonalDeveloperWorkspaceInput
  ): Promise<ProvisionPersonalDeveloperWorkspaceResult> {
    const cleanUserId = assertValidUuid(input.userId, 'userId');
    const nowIso = new Date().toISOString();
    const workspaceSlug = `dev-${cleanUserId.replace(/-/g, '').slice(0, 16)}`;

    return this.runInTransaction(() => {
      const userRow = this.db
        .prepare('SELECT id, display_name, status FROM users WHERE id = ? LIMIT 1')
        .get(cleanUserId) as { id: string; display_name: string; status: string } | undefined;
      if (!userRow || userRow.status !== 'active') {
        throw new ForbiddenError('Authenticated user account is not active.', {
          code: 'ACCOUNT_INACTIVE',
        });
      }

      const resolvedDisplayName = (
        input.displayName?.trim() ||
        userRow.display_name?.trim() ||
        'Developer'
      )
        .replace(/[\x00-\x1f\x7f]/g, '')
        .slice(0, 120) || 'Developer';

      const requestedName = (input.name?.trim() || `${resolvedDisplayName}'s Workspace`)
        .replace(/[\x00-\x1f\x7f]/g, '')
        .trim()
        .slice(0, 160);
      const workspaceName = requestedName.length >= 2 ? requestedName : 'VERIQ Developer Workspace';

      let created = false;
      let orgRow = this.db
        .prepare('SELECT * FROM organizations WHERE slug = ? LIMIT 1')
        .get(workspaceSlug) as Record<string, unknown> | undefined;

      if (!orgRow) {
        const orgId = generateUuidV7();
        this.db
          .prepare(
            `INSERT INTO organizations (id, slug, name, status, plan_tier, created_at, updated_at)
             VALUES (?, ?, ?, 'active', 'pilot', ?, ?)`
          )
          .run(orgId, workspaceSlug, workspaceName, nowIso, nowIso);
        orgRow = this.db
          .prepare('SELECT * FROM organizations WHERE id = ? LIMIT 1')
          .get(orgId) as Record<string, unknown>;
        created = true;
      }

      const orgId = String(orgRow.id);
      if (String(orgRow.status) !== 'active') {
        throw new ForbiddenError('Personal developer workspace is not active.', {
          code: 'ORGANIZATION_INACTIVE',
        });
      }

      let memRow = this.db
        .prepare(
          'SELECT * FROM organization_members WHERE organization_id = ? AND user_id = ? LIMIT 1'
        )
        .get(orgId, cleanUserId) as Record<string, unknown> | undefined;

      if (!memRow) {
        const memId = generateUuidV7();
        this.db
          .prepare(
            `INSERT INTO organization_members (id, organization_id, user_id, display_name, role, status, created_at, updated_at)
             VALUES (?, ?, ?, ?, 'owner', 'active', ?, ?)`
          )
          .run(memId, orgId, cleanUserId, resolvedDisplayName, nowIso, nowIso);
        memRow = this.db
          .prepare('SELECT * FROM organization_members WHERE id = ? LIMIT 1')
          .get(memId) as Record<string, unknown>;
      } else if (String(memRow.status) !== 'active' || String(memRow.role) !== 'owner') {
        this.db
          .prepare(
            `UPDATE organization_members
             SET display_name = ?, role = 'owner', status = 'active', updated_at = ?
             WHERE id = ?`
          )
          .run(resolvedDisplayName, nowIso, String(memRow.id));
        memRow = this.db
          .prepare('SELECT * FROM organization_members WHERE id = ? LIMIT 1')
          .get(String(memRow.id)) as Record<string, unknown>;
      }

      const existingConsumers = this.db
        .prepare('SELECT * FROM api_consumers WHERE organization_id = ? ORDER BY created_at ASC')
        .all(orgId) as Array<Record<string, unknown>>;

      const ensureConsumerForEnv = (env: ApiEnvironment): void => {
        const hasActive = existingConsumers.some(
          (c) => String(c.environment) === env && String(c.status) === 'active'
        );
        if (hasActive) return;
        const baseName = env === 'live' ? 'Default Live Consumer' : 'Default Test Consumer';
        const hasSameName = existingConsumers.some(
          (c) => String(c.environment) === env && String(c.name) === baseName
        );
        const consumerName = hasSameName ? `${baseName} (Auto)` : baseName;
        const description =
          env === 'live'
            ? 'Self-service production API consumer'
            : 'Self-service test API consumer';
        const consumerId = generateUuidV7();
        this.db
          .prepare(
            `INSERT INTO api_consumers (id, organization_id, name, environment, status, description, created_at, updated_at)
             VALUES (?, ?, ?, ?, 'active', ?, ?, ?)`
          )
          .run(consumerId, orgId, consumerName, env, description, nowIso, nowIso);
      };

      ensureConsumerForEnv('test');
      ensureConsumerForEnv('live');

      const consumers = (
        this.db
          .prepare('SELECT * FROM api_consumers WHERE organization_id = ? ORDER BY created_at DESC LIMIT 100')
          .all(orgId) as Array<Record<string, unknown>>
      ).map(mapConsumerRow);

      return {
        created,
        organization: mapOrgRow(orgRow),
        membership: mapMemberRow(memRow),
        consumers,
      };
    });
  }

  public async ensureDefaultConsumerForOrganization(input: {
    organizationId: string;
    environment: ApiEnvironment;
  }): Promise<ApiConsumerRecord> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    if (input.environment !== 'live' && input.environment !== 'test') {
      throw new ValidationError('Invalid environment. Expected "live" or "test".', {
        code: 'INVALID_ENVIRONMENT',
      });
    }
    const nowIso = new Date().toISOString();
    return this.runInTransaction(() => {
      const orgRow = this.db
        .prepare('SELECT status FROM organizations WHERE id = ? LIMIT 1')
        .get(orgId) as { status: string } | undefined;
      if (!orgRow) {
        throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
      }
      if (orgRow.status !== 'active') {
        throw new ForbiddenError('This organization is not currently active.', {
          code: 'ORGANIZATION_INACTIVE',
        });
      }

      const activeRow = this.db
        .prepare(
          `SELECT * FROM api_consumers
           WHERE organization_id = ? AND environment = ? AND status = 'active'
           ORDER BY created_at DESC LIMIT 1`
        )
        .get(orgId, input.environment) as Record<string, unknown> | undefined;
      if (activeRow) {
        return mapConsumerRow(activeRow);
      }

      const baseName =
        input.environment === 'live' ? 'Default Live Consumer' : 'Default Test Consumer';
      const existingSameName = this.db
        .prepare(
          'SELECT id FROM api_consumers WHERE organization_id = ? AND environment = ? AND name = ? LIMIT 1'
        )
        .get(orgId, input.environment, baseName) as { id: string } | undefined;
      const consumerName = existingSameName
        ? `${baseName} (${generateUuidV7().slice(-6)})`
        : baseName;
      const consumerId = generateUuidV7();
      const description =
        input.environment === 'live'
          ? 'Self-service production API consumer'
          : 'Self-service test API consumer';
      this.db
        .prepare(
          `INSERT INTO api_consumers (id, organization_id, name, environment, status, description, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'active', ?, ?, ?)`
        )
        .run(consumerId, orgId, consumerName, input.environment, description, nowIso, nowIso);
      const inserted = this.db
        .prepare('SELECT * FROM api_consumers WHERE id = ? LIMIT 1')
        .get(consumerId) as Record<string, unknown>;
      return mapConsumerRow(inserted);
    });
  }

  public async findCredentialForUserAcrossOrganizations(input: {
    userId: string;
    credentialId: string;
  }): Promise<FoundCredentialWithMembership | null> {
    if (!isValidUuid(input.userId) || !isValidUuid(input.credentialId)) {
      return null;
    }
    const cleanUserId = input.userId.trim().toLowerCase();
    const cleanCredId = input.credentialId.trim().toLowerCase();
    const row = this.db
      .prepare(
        `SELECT
           c.id AS cred_id, c.organization_id AS cred_organization_id, c.consumer_id AS cred_consumer_id,
           c.environment AS cred_environment, c.public_key_id AS cred_public_key_id,
           c.key_prefix AS cred_key_prefix, c.pepper_version AS cred_pepper_version,
           c.scopes AS cred_scopes, c.status AS cred_status,
           c.owner_user_id AS cred_owner_user_id, c.created_by_user_id AS cred_created_by_user_id,
           c.created_by_actor_kind AS cred_created_by_actor_kind, c.label AS cred_label,
           c.rotated_from_id AS cred_rotated_from_id, c.grace_expires_at AS cred_grace_expires_at,
           c.expires_at AS cred_expires_at, c.revoked_at AS cred_revoked_at,
           c.revocation_reason AS cred_revocation_reason, c.last_used_at AS cred_last_used_at,
           c.created_at AS cred_created_at, c.updated_at AS cred_updated_at,
           o.id AS org_id, o.slug AS org_slug, o.name AS org_name, o.status AS org_status,
           o.plan_tier AS org_plan_tier, o.rate_limit_rpm AS org_rate_limit_rpm,
           o.burst_limit AS org_burst_limit, o.concurrency_limit AS org_concurrency_limit,
           o.daily_quota AS org_daily_quota, o.monthly_unit_quota AS org_monthly_unit_quota,
           o.created_at AS org_created_at, o.updated_at AS org_updated_at,
           m.id AS mem_id, m.organization_id AS mem_organization_id, m.user_id AS mem_user_id,
           m.display_name AS mem_display_name, m.role AS mem_role, m.status AS mem_status,
           m.created_at AS mem_created_at, m.updated_at AS mem_updated_at
         FROM api_credentials c
         JOIN organization_members m
           ON m.organization_id = c.organization_id AND m.user_id = ? AND m.status = 'active'
         JOIN organizations o
           ON o.id = c.organization_id
         WHERE c.id = ?
         LIMIT 1`
      )
      .get(cleanUserId, cleanCredId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      credential: mapPublicCredentialRow({
        id: row.cred_id,
        organization_id: row.cred_organization_id,
        consumer_id: row.cred_consumer_id,
        environment: row.cred_environment,
        public_key_id: row.cred_public_key_id,
        key_prefix: row.cred_key_prefix,
        pepper_version: row.cred_pepper_version,
        scopes: row.cred_scopes,
        status: row.cred_status,
        owner_user_id: row.cred_owner_user_id,
        created_by_user_id: row.cred_created_by_user_id,
        created_by_actor_kind: row.cred_created_by_actor_kind,
        label: row.cred_label,
        rotated_from_id: row.cred_rotated_from_id,
        grace_expires_at: row.cred_grace_expires_at,
        expires_at: row.cred_expires_at,
        revoked_at: row.cred_revoked_at,
        revocation_reason: row.cred_revocation_reason,
        last_used_at: row.cred_last_used_at,
        created_at: row.cred_created_at,
        updated_at: row.cred_updated_at,
      }),
      organization: mapOrgRow({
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
      membership: mapMemberRow({
        id: row.mem_id,
        organization_id: row.mem_organization_id,
        user_id: row.mem_user_id,
        display_name: row.mem_display_name,
        role: row.mem_role,
        status: row.mem_status,
        created_at: row.mem_created_at,
        updated_at: row.mem_updated_at,
      }),
    };
  }

  public async markUserEmailVerified(
    userId: string,
    verifiedAtIso = new Date().toISOString()
  ): Promise<UserRecord> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const res = this.db
      .prepare(
        'UPDATE users SET email_verified_at = COALESCE(email_verified_at, ?), updated_at = ? WHERE id = ?'
      )
      .run(verifiedAtIso, verifiedAtIso, cleanUserId);
    if (!res.changes) {
      throw new NotFoundError('User account not found.', { code: 'USER_NOT_FOUND' });
    }
    const row = this.db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(cleanUserId) as Record<string, unknown>;
    return mapUserRow(row);
  }

  public async createAuthToken(input: {
    userId: string;
    purpose: UserAuthTokenPurpose;
    tokenSha256: string;
    expiresAtIso: string;
    revokeExisting?: boolean;
    nowIso?: string;
  }): Promise<UserAuthTokenRecord> {
    const id = generateUuidV7();
    const userId = assertValidUuid(input.userId, 'userId');
    const nowIso = input.nowIso ?? new Date().toISOString();
    return this.runInTransaction(() => {
      if (input.revokeExisting !== false) {
        this.db
          .prepare(
            `UPDATE user_auth_tokens
             SET revoked_at = ?
             WHERE user_id = ? AND purpose = ? AND consumed_at IS NULL AND revoked_at IS NULL`
          )
          .run(nowIso, userId, input.purpose);
      }
      this.db
        .prepare(
          `INSERT INTO user_auth_tokens (id, user_id, purpose, token_sha256, created_at, expires_at, consumed_at, revoked_at)
           VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)`
        )
        .run(id, userId, input.purpose, input.tokenSha256, nowIso, input.expiresAtIso);
      const row = this.db.prepare('SELECT * FROM user_auth_tokens WHERE id = ?').get(id) as Record<string, unknown>;
      return mapUserAuthTokenRow(row);
    });
  }

  public async consumeAuthToken(input: {
    tokenSha256: string;
    purpose: UserAuthTokenPurpose;
    nowIso?: string;
  }): Promise<{ token: UserAuthTokenRecord; user: UserRecord } | null> {
    const nowIso = input.nowIso ?? new Date().toISOString();
    return this.runInTransaction(() => {
      const tokenRow = this.db
        .prepare(
          `SELECT * FROM user_auth_tokens
           WHERE token_sha256 = ? AND purpose = ? LIMIT 1`
        )
        .get(input.tokenSha256, input.purpose) as Record<string, unknown> | undefined;
      if (!tokenRow) return null;
      const token = mapUserAuthTokenRow(tokenRow);
      if (token.consumedAt || token.revokedAt) return null;
      const expiresMs = Date.parse(token.expiresAt);
      const nowMs = Date.parse(nowIso);
      if (!Number.isFinite(expiresMs) || !Number.isFinite(nowMs) || expiresMs <= nowMs) {
        return null;
      }
      const updateRes = this.db
        .prepare(
          `UPDATE user_auth_tokens
           SET consumed_at = ?
           WHERE id = ? AND consumed_at IS NULL AND revoked_at IS NULL`
        )
        .run(nowIso, token.id);
      if (Number(updateRes.changes ?? 0) !== 1) return null;
      const userRow = this.db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(token.userId) as
        | Record<string, unknown>
        | undefined;
      if (!userRow) return null;
      return {
        token: { ...token, consumedAt: nowIso },
        user: mapUserRow(userRow),
      };
    });
  }

  public async consumePasswordResetTokenAndUpdatePassword(input: {
    tokenSha256: string;
    newPasswordHash: string;
    nowIso?: string;
  }): Promise<UserRecord | null> {
    const nowIso = input.nowIso ?? new Date().toISOString();
    return this.runInTransaction(() => {
      const tokenRow = this.db
        .prepare(
          `SELECT * FROM user_auth_tokens
           WHERE token_sha256 = ? AND purpose = 'password_reset' LIMIT 1`
        )
        .get(input.tokenSha256) as Record<string, unknown> | undefined;
      if (!tokenRow) return null;
      const token = mapUserAuthTokenRow(tokenRow);
      if (token.consumedAt || token.revokedAt) return null;
      const expiresMs = Date.parse(token.expiresAt);
      const nowMs = Date.parse(nowIso);
      if (!Number.isFinite(expiresMs) || !Number.isFinite(nowMs) || expiresMs <= nowMs) {
        return null;
      }
      const userRow = this.db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(token.userId) as
        | Record<string, unknown>
        | undefined;
      if (!userRow) return null;
      const user = mapUserRow(userRow);
      if (user.status !== 'active') return null;
      const consumeRes = this.db
        .prepare(
          `UPDATE user_auth_tokens
           SET consumed_at = ?
           WHERE id = ? AND consumed_at IS NULL AND revoked_at IS NULL`
        )
        .run(nowIso, token.id);
      if (Number(consumeRes.changes ?? 0) !== 1) return null;
      // Revoke any other pending reset tokens for this user
      this.db
        .prepare(
          `UPDATE user_auth_tokens
           SET revoked_at = ?
           WHERE user_id = ? AND purpose = 'password_reset' AND id <> ? AND consumed_at IS NULL AND revoked_at IS NULL`
        )
        .run(nowIso, user.id, token.id);
      this.db
        .prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?')
        .run(input.newPasswordHash, nowIso, user.id);
      // Revoke ALL active user sessions after password reset
      this.db
        .prepare('UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
        .run(nowIso, user.id);
      const updatedRow = this.db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(user.id) as Record<string, unknown>;
      return mapUserRow(updatedRow);
    });
  }

  public async linkHistorySessionToUser(input: {
    sessionId: string;
    userId: string;
    source: HistoryAccountLinkSource;
    linkedAtIso?: string;
  }): Promise<HistoryAccountLinkRecord> {
    const cleanSessionId = assertValidUuid(input.sessionId, 'sessionId');
    const cleanUserId = assertValidUuid(input.userId, 'userId');
    const linkedAtIso = input.linkedAtIso ?? new Date().toISOString();
    return this.runInTransaction(() => {
      const existing = this.db
        .prepare('SELECT * FROM investigation_history_account_links WHERE session_id = ? LIMIT 1')
        .get(cleanSessionId) as Record<string, unknown> | undefined;
      if (existing) {
        const mapped = mapHistoryAccountLinkRow(existing);
        if (mapped.userId !== cleanUserId) {
          throw new ConflictError('This history session is already linked to another account.', {
            code: 'HISTORY_SESSION_OWNED_BY_OTHER_USER',
          });
        }
        return mapped;
      }
      this.db
        .prepare(
          `INSERT INTO investigation_history_account_links (session_id, user_id, source, linked_at)
           VALUES (?, ?, ?, ?)`
        )
        .run(cleanSessionId, cleanUserId, input.source, linkedAtIso);
      const inserted = this.db
        .prepare('SELECT * FROM investigation_history_account_links WHERE session_id = ? LIMIT 1')
        .get(cleanSessionId) as Record<string, unknown>;
      return mapHistoryAccountLinkRow(inserted);
    });
  }

  public async getHistorySessionOwnerUserId(sessionId: string): Promise<string | null> {
    if (!isValidUuid(sessionId)) return null;
    const row = this.db
      .prepare('SELECT user_id FROM investigation_history_account_links WHERE session_id = ? LIMIT 1')
      .get(sessionId.trim().toLowerCase()) as { user_id?: unknown } | undefined;
    return row?.user_id ? String(row.user_id) : null;
  }

  public async listHistorySessionsForUser(userId: string): Promise<HistoryAccountLinkRecord[]> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const rows = this.db
      .prepare(
        `SELECT * FROM investigation_history_account_links
         WHERE user_id = ?
         ORDER BY linked_at DESC, session_id DESC
         LIMIT 200`
      )
      .all(cleanUserId) as Record<string, unknown>[];
    return rows.map(mapHistoryAccountLinkRow);
  }
}

export interface PostgresUserIdentityStoreOptions {
  adapter?: PostgresNodeAdapter;
  enforceControlPlaneRoleVerification?: boolean;
  expectedControlPlaneRole?: string;
  getEnv?: () => NodeJS.ProcessEnv;
}

/**
 * PostgreSQL User Identity & API Key Ownership store.
 * Uses VERIQ_API_CONTROL_PLANE_DATABASE_URL (veriq_api_control_plane) ONLY.
 * NEVER falls back to DATABASE_URL or VERIQ_API_GATEWAY_DATABASE_URL.
 * Every query strictly matches grants in db/roles/008_user_auth_and_control_plane_grants.sql.
 */
export class PostgresUserIdentityStore implements UserIdentityStore {
  public readonly backend = 'postgres' as const;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly injectedAdapter: PostgresNodeAdapter | null;
  private readonly enforceRoleVerification: boolean;
  private readonly expectedRoleOverride?: string;
  private readonly lifecycle = new ManagedPostgresStoreLifecycle();
  private ownedAdapter: PostgresNodeAdapter | null = null;
  private ownedDsn: string | null = null;
  private verifiedRoleForAdapter: WeakMap<PostgresNodeAdapter, string> = new WeakMap();

  constructor(options?: PostgresUserIdentityStoreOptions) {
    this.getEnv = options?.getEnv ?? (() => process.env);
    this.injectedAdapter = options?.adapter ?? null;
    this.enforceRoleVerification = options?.enforceControlPlaneRoleVerification ?? true;
    this.expectedRoleOverride = options?.expectedControlPlaneRole;
  }

  private getExpectedRole(): string {
    return this.expectedRoleOverride ?? resolveControlPlaneRequiredDbRole(this.getEnv());
  }

  public isConfigured(): boolean {
    if (this.lifecycle.isClosed()) return false;
    if (this.injectedAdapter) return !this.injectedAdapter.isAdapterClosed();
    try {
      return Boolean(resolveApiControlPlaneDsn(this.getEnv()));
    } catch {
      return false;
    }
  }

  private async ensureAdapterReady(): Promise<PostgresNodeAdapter> {
    this.lifecycle.assertOpen('PostgreSQL control-plane store is closed.');
    const env = this.getEnv();
    let adapter: PostgresNodeAdapter;
    if (this.injectedAdapter) {
      adapter = this.injectedAdapter;
    } else {
      const dsn = resolveApiControlPlaneDsn(env);
      if (!dsn) {
        throw new DatabaseNotConfiguredError(
          'VERIQ_API_CONTROL_PLANE_DATABASE_URL is required for registered-user authentication and key ownership (never falls back to DATABASE_URL).'
        );
      }
      if (!this.ownedAdapter || this.ownedDsn !== dsn) {
        const previous = this.ownedAdapter;
        this.ownedAdapter = new PostgresNodeAdapter({
          connectionString: dsn,
          env,
          max: 5,
        });
        this.ownedDsn = dsn;
        if (previous) {
          await previous.close().catch(() => {});
        }
      }
      adapter = this.ownedAdapter;
    }
    if (this.enforceRoleVerification) {
      const expectedRole = this.getExpectedRole();
      if (this.verifiedRoleForAdapter.get(adapter) !== expectedRole) {
        await verifyPostgresControlPlaneRoleIdentity(adapter, expectedRole);
        this.verifiedRoleForAdapter.set(adapter, expectedRole);
      }
    }
    return this.lifecycle.wrapAdapter(adapter);
  }

  public async healthCheck(): Promise<boolean> {
    if (this.lifecycle.isClosed() || !this.isConfigured()) return false;
    try {
      const adapter = await this.ensureAdapterReady();
      const res = await adapter.query('SELECT 1 AS ok;');
      return res.rows[0]?.ok === 1;
    } catch {
      return false;
    }
  }

  public async close(): Promise<void> {
    await this.lifecycle.drainAndClose(async () => {
      const adapter = this.ownedAdapter;
      this.ownedAdapter = null;
      this.ownedDsn = null;
      if (adapter) {
        await adapter.close();
      }
    });
  }

  public async createUser(input: CreateUserInput): Promise<UserRecord> {
    const adapter = await this.ensureAdapterReady();
    const id = generateUuidV7();
    const emailNormalized = input.emailNormalized.trim().toLowerCase();
    const displayName = input.displayName.trim();
    const status = input.status ?? 'active';
    try {
      const res = await adapter.query(
        `INSERT INTO public.users (id, email_normalized, password_hash, display_name, status)
         VALUES ($1::uuid, $2, $3, $4, $5)
         RETURNING *;`,
        [id, emailNormalized, input.passwordHash, displayName, status]
      );
      return mapUserRow(res.rows[0]);
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('An account with this email already exists.', {
          code: 'EMAIL_ALREADY_REGISTERED',
        });
      }
      throw sanitizeStoreError(err, 'Failed to create user account.');
    }
  }

  public async findUserByEmail(emailNormalized: string): Promise<UserRecord | null> {
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        'SELECT * FROM public.users WHERE email_normalized = $1 LIMIT 1;',
        [emailNormalized.trim().toLowerCase()]
      );
      return res.rows[0] ? mapUserRow(res.rows[0]) : null;
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to look up user account.');
    }
  }

  public async findUserById(userId: string): Promise<UserRecord | null> {
    if (!isValidUuid(userId)) return null;
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        'SELECT * FROM public.users WHERE id = $1::uuid LIMIT 1;',
        [userId.trim().toLowerCase()]
      );
      return res.rows[0] ? mapUserRow(res.rows[0]) : null;
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to look up user account.');
    }
  }

  public async updateUserLastLoginAt(userId: string, loggedInAtIso: string): Promise<void> {
    if (!isValidUuid(userId)) return;
    const adapter = await this.ensureAdapterReady();
    try {
      await adapter.query(
        'UPDATE public.users SET last_login_at = GREATEST(created_at, $2::timestamptz) WHERE id = $1::uuid;',
        [userId.trim().toLowerCase(), loggedInAtIso]
      );
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to update last login timestamp.');
    }
  }

  public async updateUserDisplayName(
    userId: string,
    displayName: string,
    _nowIso = new Date().toISOString()
  ): Promise<UserRecord> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const trimmed = typeof displayName === 'string' ? displayName.trim() : '';
    if (trimmed.length < 1 || trimmed.length > 120 || /[\x00-\x1f\x7f]/.test(trimmed)) {
      throw new ValidationError('Display name must be 1..120 characters without control characters.', {
        code: 'INVALID_DISPLAY_NAME',
      });
    }
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        'UPDATE public.users SET display_name = $2 WHERE id = $1::uuid RETURNING *;',
        [cleanUserId, trimmed]
      );
      if (!res.rows[0]) {
        throw new NotFoundError('User account not found.', { code: 'USER_NOT_FOUND' });
      }
      return mapUserRow(res.rows[0]);
    } catch (err) {
      if (err instanceof NotFoundError || err instanceof ValidationError) throw err;
      throw sanitizeStoreError(err, 'Failed to update user display name.');
    }
  }

  public async updateUserPasswordHash(
    userId: string,
    passwordHash: string,
    options?: { revokeOtherThanSessionId?: string | null; nowIso?: string }
  ): Promise<void> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const nowIso = options?.nowIso ?? new Date().toISOString();
    const keepSessionId =
      options?.revokeOtherThanSessionId && isValidUuid(options.revokeOtherThanSessionId)
        ? options.revokeOtherThanSessionId.trim().toLowerCase()
        : null;
    const adapter = await this.ensureAdapterReady();
    await adapter.transaction(async (client) => {
      await client.query(
        'UPDATE public.users SET password_hash = $2 WHERE id = $1::uuid;',
        [cleanUserId, passwordHash]
      );
      if (keepSessionId) {
        await client.query(
          'UPDATE public.user_sessions SET revoked_at = $3::timestamptz WHERE user_id = $1::uuid AND id <> $2::uuid AND revoked_at IS NULL;',
          [cleanUserId, keepSessionId, nowIso]
        );
      } else {
        await client.query(
          'UPDATE public.user_sessions SET revoked_at = $2::timestamptz WHERE user_id = $1::uuid AND revoked_at IS NULL;',
          [cleanUserId, nowIso]
        );
      }
    });
  }

  public async suspendUserAndRevokeAccess(
    userId: string,
    status: 'suspended' | 'disabled',
    reason: string,
    nowIso = new Date().toISOString()
  ): Promise<{ revokedSessions: number; revokedCredentials: number }> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const safeReason = redactSensitiveText(reason.trim() || `user_${status}`, { maxLength: 240 });
    const adapter = await this.ensureAdapterReady();
    return adapter.transaction(async (client) => {
      const userRes = await client.query(
        'UPDATE public.users SET status = $2 WHERE id = $1::uuid RETURNING id;',
        [cleanUserId, status]
      );
      if (!userRes.rows[0]) {
        throw new NotFoundError('User account not found.', { code: 'USER_NOT_FOUND' });
      }
      const sessRes = await client.query(
        'UPDATE public.user_sessions SET revoked_at = $2::timestamptz WHERE user_id = $1::uuid AND revoked_at IS NULL;',
        [cleanUserId, nowIso]
      );
      // Column-scoped UPDATE matches role 008 grants strictly
      const credRes = await client.query(
        `UPDATE public.api_credentials
         SET status = 'revoked',
             revoked_at = COALESCE(revoked_at, $2::timestamptz),
             revocation_reason = COALESCE(revocation_reason, $3),
             grace_expires_at = NULL,
             updated_at = $2::timestamptz
         WHERE owner_user_id = $1::uuid AND status IN ('active', 'rotating');`,
        [cleanUserId, nowIso, safeReason]
      );
      return {
        revokedSessions: Number(sessRes.rowCount ?? 0),
        revokedCredentials: Number(credRes.rowCount ?? 0),
      };
    });
  }

  public async createUserSession(input: CreateUserSessionInput): Promise<UserSessionRecord> {
    const adapter = await this.ensureAdapterReady();
    const id = generateUuidV7();
    const userId = assertValidUuid(input.userId, 'userId');
    const nowIso = input.nowIso ?? new Date().toISOString();
    try {
      const res = await adapter.query(
        `INSERT INTO public.user_sessions (id, user_id, token_sha256, created_at, last_seen_at, expires_at, revoked_at)
         VALUES ($1::uuid, $2::uuid, $3, $4::timestamptz, $4::timestamptz, $5::timestamptz, NULL)
         RETURNING *;`,
        [id, userId, input.tokenSha256, nowIso, input.expiresAtIso]
      );
      return mapUserSessionRow(res.rows[0]);
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('Session token conflict; please retry.', {
          code: 'SESSION_CONFLICT',
        });
      }
      throw sanitizeStoreError(err, 'Failed to create user session.');
    }
  }

  public async findSessionWithUserByTokenHash(
    tokenSha256: string
  ): Promise<UserSessionLookupResult | null> {
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        `SELECT
           s.id AS sess_id, s.user_id AS sess_user_id, s.token_sha256 AS sess_token_sha256,
           s.created_at AS sess_created_at, s.last_seen_at AS sess_last_seen_at,
           s.expires_at AS sess_expires_at, s.revoked_at AS sess_revoked_at,
           u.id AS user_id, u.email_normalized AS user_email_normalized,
           u.email_verified_at AS user_email_verified_at, u.password_hash AS user_password_hash,
           u.display_name AS user_display_name, u.status AS user_status,
           u.last_login_at AS user_last_login_at, u.created_at AS user_created_at,
           u.updated_at AS user_updated_at
         FROM public.user_sessions s
         JOIN public.users u ON u.id = s.user_id
         WHERE s.token_sha256 = $1
         LIMIT 1;`,
        [tokenSha256]
      );
      const row = res.rows[0];
      if (!row) return null;
      return {
        session: mapUserSessionRow({
          id: row.sess_id,
          user_id: row.sess_user_id,
          token_sha256: row.sess_token_sha256,
          created_at: row.sess_created_at,
          last_seen_at: row.sess_last_seen_at,
          expires_at: row.sess_expires_at,
          revoked_at: row.sess_revoked_at,
        }),
        user: mapUserRow({
          id: row.user_id,
          email_normalized: row.user_email_normalized,
          email_verified_at: row.user_email_verified_at,
          password_hash: row.user_password_hash,
          display_name: row.user_display_name,
          status: row.user_status,
          last_login_at: row.user_last_login_at,
          created_at: row.user_created_at,
          updated_at: row.user_updated_at,
        }),
      };
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to validate user session.');
    }
  }

  public async listActiveUserSessions(
    userId: string,
    nowIso = new Date().toISOString()
  ): Promise<UserSessionRecord[]> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        `SELECT * FROM public.user_sessions
         WHERE user_id = $1::uuid AND revoked_at IS NULL AND expires_at > $2::timestamptz
         ORDER BY last_seen_at DESC, created_at DESC, id DESC
         LIMIT 100;`,
        [cleanUserId, nowIso]
      );
      return res.rows.map(mapUserSessionRow);
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to list active user sessions.');
    }
  }

  public async touchUserSessionLastSeenAt(sessionId: string, lastSeenAtIso: string): Promise<void> {
    if (!isValidUuid(sessionId)) return;
    const adapter = await this.ensureAdapterReady();
    try {
      await adapter.query(
        'UPDATE public.user_sessions SET last_seen_at = GREATEST(created_at, $2::timestamptz) WHERE id = $1::uuid AND revoked_at IS NULL;',
        [sessionId.trim().toLowerCase(), lastSeenAtIso]
      );
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to update user session activity.');
    }
  }

  public async revokeUserSessionById(
    sessionId: string,
    revokedAtIso = new Date().toISOString()
  ): Promise<boolean> {
    if (!isValidUuid(sessionId)) return false;
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        'UPDATE public.user_sessions SET revoked_at = COALESCE(revoked_at, $2::timestamptz) WHERE id = $1::uuid;',
        [sessionId.trim().toLowerCase(), revokedAtIso]
      );
      return Number(res.rowCount ?? 0) > 0;
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to revoke user session.');
    }
  }

  public async revokeUserSessionForUser(
    userId: string,
    sessionId: string,
    revokedAtIso = new Date().toISOString()
  ): Promise<boolean> {
    if (!isValidUuid(userId) || !isValidUuid(sessionId)) return false;
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        'UPDATE public.user_sessions SET revoked_at = COALESCE(revoked_at, $3::timestamptz) WHERE id = $1::uuid AND user_id = $2::uuid;',
        [sessionId.trim().toLowerCase(), userId.trim().toLowerCase(), revokedAtIso]
      );
      return Number(res.rowCount ?? 0) > 0;
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to revoke user session.');
    }
  }

  public async revokeOtherUserSessions(
    userId: string,
    keepSessionId: string,
    revokedAtIso = new Date().toISOString()
  ): Promise<number> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const cleanKeepSessionId = assertValidUuid(keepSessionId, 'keepSessionId');
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        'UPDATE public.user_sessions SET revoked_at = $3::timestamptz WHERE user_id = $1::uuid AND id <> $2::uuid AND revoked_at IS NULL;',
        [cleanUserId, cleanKeepSessionId, revokedAtIso]
      );
      return Number(res.rowCount ?? 0);
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to revoke other user sessions.');
    }
  }

  public async revokeUserSessionByTokenHash(
    tokenSha256: string,
    revokedAtIso = new Date().toISOString()
  ): Promise<boolean> {
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        'UPDATE public.user_sessions SET revoked_at = COALESCE(revoked_at, $2::timestamptz) WHERE token_sha256 = $1;',
        [tokenSha256, revokedAtIso]
      );
      return Number(res.rowCount ?? 0) > 0;
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to revoke user session.');
    }
  }

  public async rotateUserSession(
    oldSessionId: string,
    newInput: CreateUserSessionInput
  ): Promise<UserSessionRecord> {
    const cleanOld = assertValidUuid(oldSessionId, 'oldSessionId');
    const cleanUser = assertValidUuid(newInput.userId, 'userId');
    const newId = generateUuidV7();
    const nowIso = newInput.nowIso ?? new Date().toISOString();
    const adapter = await this.ensureAdapterReady();
    try {
      return await adapter.transaction(async (client) => {
        const revRes = await client.query(
          `UPDATE public.user_sessions
           SET revoked_at = $3::timestamptz
           WHERE id = $1::uuid AND user_id = $2::uuid AND revoked_at IS NULL AND expires_at > $3::timestamptz;`,
          [cleanOld, cleanUser, nowIso]
        );
        if (Number(revRes.rowCount ?? 0) !== 1) {
          throw new ConflictError('Session is already revoked or expired.', {
            code: 'SESSION_NOT_ROTATABLE',
          });
        }
        const res = await client.query(
          `INSERT INTO public.user_sessions (id, user_id, token_sha256, created_at, last_seen_at, expires_at, revoked_at)
           VALUES ($1::uuid, $2::uuid, $3, $4::timestamptz, $4::timestamptz, $5::timestamptz, NULL)
           RETURNING *;`,
          [newId, cleanUser, newInput.tokenSha256, nowIso, newInput.expiresAtIso]
        );
        return mapUserSessionRow(res.rows[0]);
      });
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to rotate user session.');
    }
  }

  public async createOrganization(input: {
    slug: string;
    name: string;
    planTier?: 'pilot' | 'newsroom' | 'research' | 'enterprise';
  }): Promise<ApiOrganizationRecord> {
    const slug = input.slug.trim().toLowerCase();
    if (!SLUG_RE.test(slug)) {
      throw new ValidationError('Invalid organization slug format.', { code: 'INVALID_ORG_SLUG' });
    }
    const name = input.name.trim();
    if (name.length < 2 || name.length > 160) {
      throw new ValidationError('Organization name must be 2..160 characters.', {
        code: 'INVALID_ORG_NAME',
      });
    }
    const id = generateUuidV7();
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        `INSERT INTO public.organizations (id, slug, name, status, plan_tier)
         VALUES ($1::uuid, $2, $3, 'active', $4)
         RETURNING *;`,
        [id, slug, name, input.planTier ?? 'pilot']
      );
      return mapOrgRow(res.rows[0]);
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('An organization with this slug already exists.', {
          code: 'ORGANIZATION_SLUG_CONFLICT',
        });
      }
      throw sanitizeStoreError(err, 'Failed to create organization.');
    }
  }

  public async upsertOrganizationMember(input: {
    organizationId: string;
    userId: string;
    displayName: string;
    role: OrganizationMemberRole;
    status?: OrganizationMemberStatus;
  }): Promise<OrganizationMemberRecord> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const userId = assertValidUuid(input.userId, 'userId');
    const displayName = input.displayName.trim();
    const status = input.status ?? 'active';
    const adapter = await this.ensureAdapterReady();
    try {
      return await adapter.transaction(async (client) => {
        const existing = await client.query(
          'SELECT id FROM public.organization_members WHERE organization_id = $1::uuid AND user_id = $2::uuid LIMIT 1 FOR UPDATE;',
          [orgId, userId]
        );
        if (existing.rows[0]?.id) {
          const res = await client.query(
            `UPDATE public.organization_members
             SET display_name = $2, role = $3, status = $4
             WHERE id = $1::uuid
             RETURNING *;`,
            [existing.rows[0].id, displayName, input.role, status]
          );
          return mapMemberRow(res.rows[0]);
        }
        const id = generateUuidV7();
        const res = await client.query(
          `INSERT INTO public.organization_members (id, organization_id, user_id, display_name, role, status)
           VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6)
           RETURNING *;`,
          [id, orgId, userId, displayName, input.role, status]
        );
        return mapMemberRow(res.rows[0]);
      });
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('Organization membership conflict; please retry.', {
          code: 'MEMBERSHIP_CONFLICT',
        });
      }
      throw sanitizeStoreError(err, 'Failed to update organization membership.');
    }
  }

  public async updateMemberStatusAndRevokeKeys(input: {
    organizationId: string;
    userId: string;
    status: OrganizationMemberStatus;
    reason?: string;
    nowIso?: string;
  }): Promise<{ membership: OrganizationMemberRecord; revokedCredentials: number }> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const userId = assertValidUuid(input.userId, 'userId');
    const nowIso = input.nowIso ?? new Date().toISOString();
    const safeReason = redactSensitiveText(
      (input.reason ?? `member_${input.status}`).trim(),
      { maxLength: 240 }
    );
    const adapter = await this.ensureAdapterReady();
    try {
      return await adapter.transaction(async (client) => {
        const memRes = await client.query(
          `UPDATE public.organization_members
           SET status = $3
           WHERE organization_id = $1::uuid AND user_id = $2::uuid
           RETURNING *;`,
          [orgId, userId, input.status]
        );
        if (!memRes.rows[0]) {
          throw new NotFoundError('Organization membership not found.', {
            code: 'MEMBERSHIP_NOT_FOUND',
          });
        }
        let revokedCredentials = 0;
        if (input.status === 'suspended' || input.status === 'removed') {
          const credRes = await client.query(
            `UPDATE public.api_credentials
             SET status = 'revoked',
                 revoked_at = COALESCE(revoked_at, $3::timestamptz),
                 revocation_reason = COALESCE(revocation_reason, $4),
                 grace_expires_at = NULL,
                 updated_at = $3::timestamptz
             WHERE organization_id = $1::uuid AND owner_user_id = $2::uuid AND status IN ('active', 'rotating');`,
            [orgId, userId, nowIso, safeReason]
          );
          revokedCredentials = Number(credRes.rowCount ?? 0);
        }
        return { membership: mapMemberRow(memRes.rows[0]), revokedCredentials };
      });
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to update organization member status.');
    }
  }

  public async listOrganizationsForUser(
    userId: string
  ): Promise<UserOrganizationMembershipSummary[]> {
    if (!isValidUuid(userId)) return [];
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        `SELECT
           o.id AS org_id, o.slug AS org_slug, o.name AS org_name, o.status AS org_status,
           o.plan_tier AS org_plan_tier, o.rate_limit_rpm AS org_rate_limit_rpm,
           o.burst_limit AS org_burst_limit, o.concurrency_limit AS org_concurrency_limit,
           o.daily_quota AS org_daily_quota, o.monthly_unit_quota AS org_monthly_unit_quota,
           o.created_at AS org_created_at, o.updated_at AS org_updated_at,
           m.id AS mem_id, m.organization_id AS mem_organization_id, m.user_id AS mem_user_id,
           m.display_name AS mem_display_name, m.role AS mem_role, m.status AS mem_status,
           m.created_at AS mem_created_at, m.updated_at AS mem_updated_at
         FROM public.organization_members m
         JOIN public.organizations o ON o.id = m.organization_id
         WHERE m.user_id = $1::uuid AND m.status = 'active'
         ORDER BY o.created_at DESC;`,
        [userId.trim().toLowerCase()]
      );
      return res.rows.map((row) => ({
        organization: mapOrgRow({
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
        membership: mapMemberRow({
          id: row.mem_id,
          organization_id: row.mem_organization_id,
          user_id: row.mem_user_id,
          display_name: row.mem_display_name,
          role: row.mem_role,
          status: row.mem_status,
          created_at: row.mem_created_at,
          updated_at: row.mem_updated_at,
        }),
      }));
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to list organization memberships.');
    }
  }

  public async getMembershipForUser(
    organizationId: string,
    userId: string
  ): Promise<OrganizationMemberRecord | null> {
    if (!isValidUuid(organizationId) || !isValidUuid(userId)) return null;
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        'SELECT * FROM public.organization_members WHERE organization_id = $1::uuid AND user_id = $2::uuid LIMIT 1;',
        [organizationId.trim().toLowerCase(), userId.trim().toLowerCase()]
      );
      return res.rows[0] ? mapMemberRow(res.rows[0]) : null;
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to look up organization membership.');
    }
  }

  public async getOrganizationById(organizationId: string): Promise<ApiOrganizationRecord | null> {
    if (!isValidUuid(organizationId)) return null;
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        'SELECT * FROM public.organizations WHERE id = $1::uuid LIMIT 1;',
        [organizationId.trim().toLowerCase()]
      );
      return res.rows[0] ? mapOrgRow(res.rows[0]) : null;
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to look up organization.');
    }
  }

  public async createConsumer(input: {
    organizationId: string;
    name: string;
    environment: ApiEnvironment;
    description?: string | null;
  }): Promise<ApiConsumerRecord> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const id = generateUuidV7();
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        `INSERT INTO public.api_consumers (id, organization_id, name, environment, status, description)
         VALUES ($1::uuid, $2::uuid, $3, $4, 'active', $5)
         RETURNING *;`,
        [id, orgId, input.name.trim(), input.environment, input.description ?? null]
      );
      return mapConsumerRow(res.rows[0]);
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('A consumer with this name already exists in this environment.', {
          code: 'API_CONSUMER_CONFLICT',
        });
      }
      throw sanitizeStoreError(err, 'Failed to create API consumer.');
    }
  }

  public async getConsumerById(
    organizationId: string,
    consumerId: string
  ): Promise<ApiConsumerRecord | null> {
    if (!isValidUuid(organizationId) || !isValidUuid(consumerId)) return null;
    const adapter = await this.ensureAdapterReady();
    const res = await adapter.query(
      'SELECT * FROM public.api_consumers WHERE organization_id = $1::uuid AND id = $2::uuid LIMIT 1;',
      [organizationId.trim().toLowerCase(), consumerId.trim().toLowerCase()]
    );
    return res.rows[0] ? mapConsumerRow(res.rows[0]) : null;
  }

  public async listConsumersForOrganization(
    organizationId: string,
    options?: { environment?: ApiEnvironment; limit?: number }
  ): Promise<ApiConsumerRecord[]> {
    if (!isValidUuid(organizationId)) return [];
    const cleanOrg = organizationId.trim().toLowerCase();
    const limit = Math.min(Math.max(Math.floor(options?.limit ?? 100), 1), 200);
    const adapter = await this.ensureAdapterReady();
    try {
      const res = options?.environment
        ? await adapter.query(
            'SELECT * FROM public.api_consumers WHERE organization_id = $1::uuid AND environment = $2 ORDER BY created_at DESC LIMIT $3;',
            [cleanOrg, options.environment, limit]
          )
        : await adapter.query(
            'SELECT * FROM public.api_consumers WHERE organization_id = $1::uuid ORDER BY created_at DESC LIMIT $2;',
            [cleanOrg, limit]
          );
      return res.rows.map(mapConsumerRow);
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to list organization API consumers.');
    }
  }

  public async issueOwnedCredential(
    input: IssueOwnedCredentialInput
  ): Promise<IssuedOwnedCredentialResult> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const consumerId = assertValidUuid(input.consumerId, 'consumerId');
    const actorUserId = assertValidUuid(input.actorUserId, 'actorUserId');
    const ownerUserId = assertValidUuid(input.ownerUserId, 'ownerUserId');
    const label = normalizeCredentialLabel(input.label);
    const scopes = normalizeApiScopes(input.scopes ?? ['evidence:verify', 'evidence:read']);
    const nowMs = Date.now();
    const expiresAt = validateExpiresAtFuture(input.expiresAt, nowMs);
    const adapter = await this.ensureAdapterReady();

    try {
      return await adapter.transaction(async (client) => {
        // Row locks on users & organization_members (Role 008 grants UPDATE) prevent TOCTOU races.
        // public.organizations & public.api_consumers are SELECT-only under Role 008 (no FOR SHARE).
        const userRes = await client.query(
          'SELECT status FROM public.users WHERE id = $1::uuid LIMIT 1 FOR SHARE;',
          [actorUserId]
        );
        if (!userRes.rows[0] || userRes.rows[0].status !== 'active') {
          throw new ForbiddenError('Authenticated user account is not active.', {
            code: 'ACCOUNT_INACTIVE',
          });
        }
        if (ownerUserId !== actorUserId) {
          const ownerRes = await client.query(
            'SELECT status FROM public.users WHERE id = $1::uuid LIMIT 1 FOR SHARE;',
            [ownerUserId]
          );
          if (!ownerRes.rows[0] || ownerRes.rows[0].status !== 'active') {
            throw new ForbiddenError('Target credential owner account is not active.', {
              code: 'ACCOUNT_INACTIVE',
            });
          }
        }
        const memRes = await client.query(
          'SELECT status, role FROM public.organization_members WHERE organization_id = $1::uuid AND user_id = $2::uuid LIMIT 1 FOR SHARE;',
          [orgId, actorUserId]
        );
        if (!memRes.rows[0] || memRes.rows[0].status !== 'active') {
          throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
        }
        const orgRes = await client.query(
          'SELECT status FROM public.organizations WHERE id = $1::uuid LIMIT 1;',
          [orgId]
        );
        if (!orgRes.rows[0]) {
          throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
        }
        if (orgRes.rows[0].status !== 'active') {
          throw new ForbiddenError('This organization is not currently active.', {
            code: 'ORGANIZATION_INACTIVE',
          });
        }
        assertActorCanCreateInTx(String(memRes.rows[0].role));
        const conRes = await client.query(
          'SELECT id, environment, status FROM public.api_consumers WHERE organization_id = $1::uuid AND id = $2::uuid LIMIT 1;',
          [orgId, consumerId]
        );
        const consumer = conRes.rows[0];
        if (!consumer) {
          throw new NotFoundError('API consumer not found for this organization.', {
            code: 'API_CONSUMER_NOT_FOUND',
          });
        }
        if (consumer.status !== 'active') {
          throw new ForbiddenError('Cannot issue credentials for a disabled consumer.', {
            code: 'API_CONSUMER_DISABLED',
          });
        }

        const keyMaterial = generateApiKey({
          environment: String(consumer.environment) as ApiEnvironment,
          env: input.env,
          pepperVersion: input.pepperVersion,
        });
        const id = generateUuidV7();
        const insertRes = await client.query(
          `INSERT INTO public.api_credentials (
             id, organization_id, consumer_id, environment,
             public_key_id, key_prefix, secret_hmac_sha256, pepper_version,
             scopes, status, owner_user_id, created_by_user_id, created_by_actor_kind,
             label, expires_at
           ) VALUES (
             $1::uuid, $2::uuid, $3::uuid, $4,
             $5, $6, $7, $8,
             $9::text[], 'active', $10::uuid, $11::uuid, 'registered_user',
             $12, $13::timestamptz
           )
           RETURNING ${PUBLIC_CREDENTIAL_SELECT_COLS};`,
          [
            id,
            orgId,
            consumerId,
            consumer.environment,
            keyMaterial.publicKeyId,
            keyMaterial.keyPrefix,
            keyMaterial.secretHmacSha256,
            keyMaterial.pepperVersion,
            scopes,
            ownerUserId,
            actorUserId,
            label,
            expiresAt,
          ]
        );
        return {
          apiKey: keyMaterial.plaintextKey,
          credential: mapPublicCredentialRow(insertRes.rows[0]),
        };
      });
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('An active API key with this label already exists.', {
          code: 'API_CREDENTIAL_LABEL_CONFLICT',
        });
      }
      throw sanitizeStoreError(err, 'Failed to issue API credential.');
    }
  }

  public async listCredentialsForOrganization(
    organizationId: string,
    options?: {
      ownerUserId?: string;
      consumerId?: string;
      environment?: ApiEnvironment;
      status?: ApiCredentialStatus;
    }
  ): Promise<PublicOwnedApiCredentialSummary[]> {
    if (!isValidUuid(organizationId)) return [];
    const clauses: string[] = ['organization_id = $1::uuid'];
    const params: unknown[] = [organizationId.trim().toLowerCase()];
    if (options?.ownerUserId) {
      params.push(assertValidUuid(options.ownerUserId, 'ownerUserId'));
      clauses.push(`owner_user_id = $${params.length}::uuid`);
    }
    if (options?.consumerId) {
      params.push(assertValidUuid(options.consumerId, 'consumerId'));
      clauses.push(`consumer_id = $${params.length}::uuid`);
    }
    if (options?.environment) {
      params.push(options.environment);
      clauses.push(`environment = $${params.length}`);
    }
    if (options?.status) {
      params.push(options.status);
      clauses.push(`status = $${params.length}`);
    }
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS}
         FROM public.api_credentials
         WHERE ${clauses.join(' AND ')}
         ORDER BY created_at DESC;`,
        params
      );
      return res.rows.map(mapPublicCredentialRow);
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to list API credentials.');
    }
  }

  public async getCredentialById(
    organizationId: string,
    credentialId: string
  ): Promise<PublicOwnedApiCredentialSummary | null> {
    if (!isValidUuid(organizationId) || !isValidUuid(credentialId)) return null;
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS}
         FROM public.api_credentials
         WHERE organization_id = $1::uuid AND id = $2::uuid
         LIMIT 1;`,
        [organizationId.trim().toLowerCase(), credentialId.trim().toLowerCase()]
      );
      return res.rows[0] ? mapPublicCredentialRow(res.rows[0]) : null;
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to look up API credential.');
    }
  }

  public async renameOwnedCredential(
    input: RenameOwnedCredentialInput
  ): Promise<PublicOwnedApiCredentialSummary> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const credId = assertValidUuid(input.credentialId, 'credentialId');
    const label = normalizeCredentialLabel(input.label);
    const nowIso = new Date().toISOString();
    const adapter = await this.ensureAdapterReady();
    try {
      return await adapter.transaction(async (client) => {
        let actorRole: string | null = null;
        if (input.actorUserId !== undefined) {
          const actorUserId = assertValidUuid(input.actorUserId, 'actorUserId');
          const userRes = await client.query(
            'SELECT status FROM public.users WHERE id = $1::uuid LIMIT 1 FOR SHARE;',
            [actorUserId]
          );
          if (!userRes.rows[0] || userRes.rows[0].status !== 'active') {
            throw new ForbiddenError('Authenticated user account is not active.', {
              code: 'ACCOUNT_INACTIVE',
            });
          }
          const memRes = await client.query(
            'SELECT status, role FROM public.organization_members WHERE organization_id = $1::uuid AND user_id = $2::uuid LIMIT 1 FOR SHARE;',
            [orgId, actorUserId]
          );
          if (!memRes.rows[0] || memRes.rows[0].status !== 'active') {
            throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
          }
          const orgRes = await client.query(
            'SELECT status FROM public.organizations WHERE id = $1::uuid LIMIT 1;',
            [orgId]
          );
          if (!orgRes.rows[0]) {
            throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
          }
          if (orgRes.rows[0].status !== 'active') {
            throw new ForbiddenError('This organization is not currently active.', {
              code: 'ORGANIZATION_INACTIVE',
            });
          }
          actorRole = String(memRes.rows[0].role);
        }
        const existingRes = await client.query(
          `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS}
           FROM public.api_credentials
           WHERE organization_id = $1::uuid AND id = $2::uuid
           LIMIT 1 FOR UPDATE;`,
          [orgId, credId]
        );
        if (!existingRes.rows[0]) {
          throw new NotFoundError('API credential not found.', {
            code: 'API_CREDENTIAL_NOT_FOUND',
          });
        }
        const existing = mapPublicCredentialRow(existingRes.rows[0]);
        if (actorRole !== null && input.actorUserId !== undefined) {
          assertActorCanManageCredentialInTx(
            actorRole,
            assertValidUuid(input.actorUserId, 'actorUserId'),
            existing,
            Boolean(input.allowAdminCredentialManagement)
          );
        } else if (
          existing.createdByActorKind === 'crawler_admin' &&
          !input.allowAdminCredentialManagement
        ) {
          throw new ForbiddenError(
            'Admin-managed credentials cannot be modified by ordinary user accounts.',
            { code: 'ADMIN_MANAGED_CREDENTIAL' }
          );
        }
        // Column-scoped UPDATE matches role 008 grants strictly
        const res = await client.query(
          `UPDATE public.api_credentials
           SET label = $3, updated_at = $4::timestamptz
           WHERE organization_id = $1::uuid AND id = $2::uuid
           RETURNING ${PUBLIC_CREDENTIAL_SELECT_COLS};`,
          [orgId, credId, label, nowIso]
        );
        return mapPublicCredentialRow(res.rows[0]);
      });
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('An active API key with this label already exists.', {
          code: 'API_CREDENTIAL_LABEL_CONFLICT',
        });
      }
      throw sanitizeStoreError(err, 'Failed to rename API credential.');
    }
  }

  public async rotateOwnedCredential(input: RotateOwnedCredentialInput): Promise<{
    previous: PublicOwnedApiCredentialSummary;
    issued: IssuedOwnedCredentialResult;
  }> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const credId = assertValidUuid(input.credentialId, 'credentialId');
    const actorUserId = assertValidUuid(input.actorUserId, 'actorUserId');
    const gracePeriodSec = Math.min(
      Math.max(Math.floor(input.gracePeriodSec ?? 3600), 0),
      MAX_ROTATION_GRACE_SEC
    );
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const graceExpiresAt =
      gracePeriodSec > 0 ? new Date(nowMs + gracePeriodSec * 1000).toISOString() : null;
    const expiresAt = validateExpiresAtFuture(input.expiresAt, nowMs);
    const adapter = await this.ensureAdapterReady();

    try {
      return await adapter.transaction(async (client) => {
        const userRes = await client.query(
          'SELECT status FROM public.users WHERE id = $1::uuid LIMIT 1 FOR SHARE;',
          [actorUserId]
        );
        if (!userRes.rows[0] || userRes.rows[0].status !== 'active') {
          throw new ForbiddenError('Authenticated user account is not active.', {
            code: 'ACCOUNT_INACTIVE',
          });
        }
        const memRes = await client.query(
          'SELECT status, role FROM public.organization_members WHERE organization_id = $1::uuid AND user_id = $2::uuid LIMIT 1 FOR SHARE;',
          [orgId, actorUserId]
        );
        if (!memRes.rows[0] || memRes.rows[0].status !== 'active') {
          throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
        }
        const orgRes = await client.query(
          'SELECT status FROM public.organizations WHERE id = $1::uuid LIMIT 1;',
          [orgId]
        );
        if (!orgRes.rows[0]) {
          throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
        }
        if (orgRes.rows[0].status !== 'active') {
          throw new ForbiddenError('This organization is not currently active.', {
            code: 'ORGANIZATION_INACTIVE',
          });
        }
        const existingRes = await client.query(
          `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS}
           FROM public.api_credentials
           WHERE organization_id = $1::uuid AND id = $2::uuid
           LIMIT 1 FOR UPDATE;`,
          [orgId, credId]
        );
        if (!existingRes.rows[0]) {
          throw new NotFoundError('API credential not found.', {
            code: 'API_CREDENTIAL_NOT_FOUND',
          });
        }
        const existing = mapPublicCredentialRow(existingRes.rows[0]);
        assertActorCanManageCredentialInTx(
          String(memRes.rows[0].role),
          actorUserId,
          existing,
          Boolean(input.allowAdminCredentialManagement)
        );
        assertCredentialRotatable(existing, nowMs);

        const ownerUserId = existing.ownerUserId ?? actorUserId;
        const scopes = input.scopes ? normalizeApiScopes(input.scopes) : existing.scopes;
        const newLabel =
          input.label !== undefined
            ? normalizeCredentialLabel(input.label)
            : gracePeriodSec === 0
              ? existing.label
              : null;

        const keyMaterial = generateApiKey({
          environment: existing.environment,
          env: input.env,
          pepperVersion: input.pepperVersion,
        });
        const newId = generateUuidV7();

        const prevRes =
          gracePeriodSec === 0
            ? await client.query(
                `UPDATE public.api_credentials
                 SET status = 'revoked', revoked_at = $3::timestamptz, revocation_reason = 'rotated_immediate',
                     grace_expires_at = NULL, updated_at = $3::timestamptz
                 WHERE organization_id = $1::uuid AND id = $2::uuid AND status IN ('active', 'rotating')
                 RETURNING ${PUBLIC_CREDENTIAL_SELECT_COLS};`,
                [orgId, credId, nowIso]
              )
            : await client.query(
                `UPDATE public.api_credentials
                 SET status = 'rotating', grace_expires_at = $3::timestamptz, updated_at = $4::timestamptz
                 WHERE organization_id = $1::uuid AND id = $2::uuid AND status IN ('active', 'rotating')
                 RETURNING ${PUBLIC_CREDENTIAL_SELECT_COLS};`,
                [orgId, credId, graceExpiresAt, nowIso]
              );
        if (!prevRes.rows[0]) {
          throw new ConflictError('Cannot rotate a revoked or expired API credential.', {
            code: 'API_CREDENTIAL_NOT_ROTATABLE',
          });
        }

        const newRes = await client.query(
          `INSERT INTO public.api_credentials (
             id, organization_id, consumer_id, environment,
             public_key_id, key_prefix, secret_hmac_sha256, pepper_version,
             scopes, status, owner_user_id, created_by_user_id, created_by_actor_kind,
             label, rotated_from_id, expires_at
           ) VALUES (
             $1::uuid, $2::uuid, $3::uuid, $4,
             $5, $6, $7, $8,
             $9::text[], 'active', $10::uuid, $11::uuid, 'registered_user',
             $12, $13::uuid, $14::timestamptz
           )
           RETURNING ${PUBLIC_CREDENTIAL_SELECT_COLS};`,
          [
            newId,
            orgId,
            existing.consumerId,
            existing.environment,
            keyMaterial.publicKeyId,
            keyMaterial.keyPrefix,
            keyMaterial.secretHmacSha256,
            keyMaterial.pepperVersion,
            scopes,
            ownerUserId,
            actorUserId,
            newLabel,
            existing.id,
            expiresAt,
          ]
        );
        return {
          previous: mapPublicCredentialRow(prevRes.rows[0]),
          issued: {
            apiKey: keyMaterial.plaintextKey,
            credential: mapPublicCredentialRow(newRes.rows[0]),
          },
        };
      });
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new ConflictError('Credential rotation conflict; retry or choose a different label.', {
          code: 'API_CREDENTIAL_CONFLICT',
        });
      }
      throw sanitizeStoreError(err, 'Failed to rotate API credential.');
    }
  }

  public async revokeOwnedCredential(
    input: RevokeOwnedCredentialInput
  ): Promise<PublicOwnedApiCredentialSummary> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    const credId = assertValidUuid(input.credentialId, 'credentialId');
    const safeReason = redactSensitiveText(
      (input.reason ?? 'revoked_by_user').trim() || 'revoked_by_user',
      { maxLength: 240 }
    );
    const nowIso = new Date().toISOString();
    const adapter = await this.ensureAdapterReady();

    const actorUserId = assertValidUuid(input.actorUserId, 'actorUserId');
    try {
      return await adapter.transaction(async (client) => {
        const userRes = await client.query(
          'SELECT status FROM public.users WHERE id = $1::uuid LIMIT 1 FOR SHARE;',
          [actorUserId]
        );
        if (!userRes.rows[0] || userRes.rows[0].status !== 'active') {
          throw new ForbiddenError('Authenticated user account is not active.', {
            code: 'ACCOUNT_INACTIVE',
          });
        }
        const memRes = await client.query(
          'SELECT status, role FROM public.organization_members WHERE organization_id = $1::uuid AND user_id = $2::uuid LIMIT 1 FOR SHARE;',
          [orgId, actorUserId]
        );
        if (!memRes.rows[0] || memRes.rows[0].status !== 'active') {
          throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
        }
        const orgRes = await client.query(
          'SELECT status FROM public.organizations WHERE id = $1::uuid LIMIT 1;',
          [orgId]
        );
        if (!orgRes.rows[0]) {
          throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
        }
        if (orgRes.rows[0].status !== 'active') {
          throw new ForbiddenError('This organization is not currently active.', {
            code: 'ORGANIZATION_INACTIVE',
          });
        }
        const existingRes = await client.query(
          `SELECT ${PUBLIC_CREDENTIAL_SELECT_COLS}
           FROM public.api_credentials
           WHERE organization_id = $1::uuid AND id = $2::uuid
           LIMIT 1 FOR UPDATE;`,
          [orgId, credId]
        );
        if (!existingRes.rows[0]) {
          throw new NotFoundError('API credential not found.', {
            code: 'API_CREDENTIAL_NOT_FOUND',
          });
        }
        const existing = mapPublicCredentialRow(existingRes.rows[0]);
        assertActorCanManageCredentialInTx(
          String(memRes.rows[0].role),
          actorUserId,
          existing,
          Boolean(input.allowAdminCredentialManagement)
        );
        const res = await client.query(
          `UPDATE public.api_credentials
           SET status = 'revoked',
               revoked_at = COALESCE(revoked_at, $3::timestamptz),
               revocation_reason = COALESCE(revocation_reason, $4),
               grace_expires_at = NULL,
               updated_at = $3::timestamptz
           WHERE organization_id = $1::uuid AND id = $2::uuid
           RETURNING ${PUBLIC_CREDENTIAL_SELECT_COLS};`,
          [orgId, credId, nowIso, safeReason]
        );
        return mapPublicCredentialRow(res.rows[0]);
      });
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to revoke API credential.');
    }
  }

  public async provisionPersonalDeveloperWorkspace(
    input: ProvisionPersonalDeveloperWorkspaceInput
  ): Promise<ProvisionPersonalDeveloperWorkspaceResult> {
    const cleanUserId = assertValidUuid(input.userId, 'userId');
    const workspaceSlug = `dev-${cleanUserId.replace(/-/g, '').slice(0, 16)}`;
    const adapter = await this.ensureAdapterReady();

    try {
      return await adapter.transaction(async (client) => {
        const userRes = await client.query(
          'SELECT id, display_name, status FROM public.users WHERE id = $1::uuid LIMIT 1 FOR SHARE;',
          [cleanUserId]
        );
        const userRow = userRes.rows[0] as
          | { id: string; display_name?: string; status?: string }
          | undefined;
        if (!userRow || userRow.status !== 'active') {
          throw new ForbiddenError('Authenticated user account is not active.', {
            code: 'ACCOUNT_INACTIVE',
          });
        }

        const resolvedDisplayName = (
          input.displayName?.trim() ||
          String(userRow.display_name ?? '').trim() ||
          'Developer'
        )
          .replace(/[\x00-\x1f\x7f]/g, '')
          .slice(0, 120) || 'Developer';

        const requestedName = (input.name?.trim() || `${resolvedDisplayName}'s Workspace`)
          .replace(/[\x00-\x1f\x7f]/g, '')
          .trim()
          .slice(0, 160);
        const workspaceName =
          requestedName.length >= 2 ? requestedName : 'VERIQ Developer Workspace';

        let created = false;
        let orgRow: Record<string, unknown> | undefined;
        const existingOrgRes = await client.query(
          'SELECT * FROM public.organizations WHERE slug = $1 LIMIT 1;',
          [workspaceSlug]
        );
        orgRow = existingOrgRes.rows[0];

        if (!orgRow) {
          const newOrgId = generateUuidV7();
          const insertOrgRes = await client.query(
            `INSERT INTO public.organizations (id, slug, name, status, plan_tier)
             VALUES ($1::uuid, $2, $3, 'active', 'pilot')
             ON CONFLICT (slug) DO NOTHING
             RETURNING *;`,
            [newOrgId, workspaceSlug, workspaceName]
          );
          if (insertOrgRes.rows[0]) {
            orgRow = insertOrgRes.rows[0];
            created = true;
          } else {
            const recheckRes = await client.query(
              'SELECT * FROM public.organizations WHERE slug = $1 LIMIT 1;',
              [workspaceSlug]
            );
            orgRow = recheckRes.rows[0];
          }
        }

        if (!orgRow) {
          throw new Error('Unable to provision personal developer workspace.');
        }

        const orgId = String(orgRow.id);
        if (String(orgRow.status) !== 'active') {
          throw new ForbiddenError('Personal developer workspace is not active.', {
            code: 'ORGANIZATION_INACTIVE',
          });
        }

        const existingMemRes = await client.query(
          `SELECT * FROM public.organization_members
           WHERE organization_id = $1::uuid AND user_id = $2::uuid
           LIMIT 1 FOR UPDATE;`,
          [orgId, cleanUserId]
        );
        let memRow = existingMemRes.rows[0] as Record<string, unknown> | undefined;
        if (!memRow) {
          const memId = generateUuidV7();
          const insertMemRes = await client.query(
            `INSERT INTO public.organization_members (id, organization_id, user_id, display_name, role, status)
             VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'owner', 'active')
             RETURNING *;`,
            [memId, orgId, cleanUserId, resolvedDisplayName]
          );
          memRow = insertMemRes.rows[0];
        } else if (String(memRow.status) !== 'active' || String(memRow.role) !== 'owner') {
          const updateMemRes = await client.query(
            `UPDATE public.organization_members
             SET display_name = $2, role = 'owner', status = 'active'
             WHERE id = $1::uuid
             RETURNING *;`,
            [String(memRow.id), resolvedDisplayName]
          );
          memRow = updateMemRes.rows[0];
        }

        const existingConsumersRes = await client.query(
          'SELECT * FROM public.api_consumers WHERE organization_id = $1::uuid ORDER BY created_at ASC;',
          [orgId]
        );
        const existingConsumers = existingConsumersRes.rows as Array<Record<string, unknown>>;

        for (const env of ['test', 'live'] as const) {
          const hasActive = existingConsumers.some(
            (c) => String(c.environment) === env && String(c.status) === 'active'
          );
          if (hasActive) continue;
          const baseName = env === 'live' ? 'Default Live Consumer' : 'Default Test Consumer';
          const hasSameName = existingConsumers.some(
            (c) => String(c.environment) === env && String(c.name) === baseName
          );
          const consumerName = hasSameName ? `${baseName} (Auto)` : baseName;
          const description =
            env === 'live'
              ? 'Self-service production API consumer'
              : 'Self-service test API consumer';
          const consumerId = generateUuidV7();
          await client.query(
            `INSERT INTO public.api_consumers (id, organization_id, name, environment, status, description)
             VALUES ($1::uuid, $2::uuid, $3, $4, 'active', $5)
             ON CONFLICT (organization_id, environment, name) DO NOTHING;`,
            [consumerId, orgId, consumerName, env, description]
          );
        }

        const finalConsumersRes = await client.query(
          'SELECT * FROM public.api_consumers WHERE organization_id = $1::uuid ORDER BY created_at DESC LIMIT 100;',
          [orgId]
        );

        if (!memRow) {
          throw new Error('Unable to upsert workspace membership.');
        }

        return {
          created,
          organization: mapOrgRow(orgRow),
          membership: mapMemberRow(memRow),
          consumers: finalConsumersRes.rows.map(mapConsumerRow),
        };
      });
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to provision personal developer workspace.');
    }
  }

  public async ensureDefaultConsumerForOrganization(input: {
    organizationId: string;
    environment: ApiEnvironment;
  }): Promise<ApiConsumerRecord> {
    const orgId = assertValidUuid(input.organizationId, 'organizationId');
    if (input.environment !== 'live' && input.environment !== 'test') {
      throw new ValidationError('Invalid environment. Expected "live" or "test".', {
        code: 'INVALID_ENVIRONMENT',
      });
    }
    const adapter = await this.ensureAdapterReady();
    try {
      return await adapter.transaction(async (client) => {
        const orgRes = await client.query(
          'SELECT status FROM public.organizations WHERE id = $1::uuid LIMIT 1;',
          [orgId]
        );
        const orgRow = orgRes.rows[0] as { status?: string } | undefined;
        if (!orgRow) {
          throw new NotFoundError('Organization not found.', { code: 'ORGANIZATION_NOT_FOUND' });
        }
        if (orgRow.status !== 'active') {
          throw new ForbiddenError('This organization is not currently active.', {
            code: 'ORGANIZATION_INACTIVE',
          });
        }

        const activeRes = await client.query(
          `SELECT * FROM public.api_consumers
           WHERE organization_id = $1::uuid AND environment = $2 AND status = 'active'
           ORDER BY created_at DESC LIMIT 1;`,
          [orgId, input.environment]
        );
        if (activeRes.rows[0]) {
          return mapConsumerRow(activeRes.rows[0]);
        }

        const baseName =
          input.environment === 'live' ? 'Default Live Consumer' : 'Default Test Consumer';
        const sameNameRes = await client.query(
          'SELECT id FROM public.api_consumers WHERE organization_id = $1::uuid AND environment = $2 AND name = $3 LIMIT 1;',
          [orgId, input.environment, baseName]
        );
        const consumerName = sameNameRes.rows[0]
          ? `${baseName} (${generateUuidV7().slice(-6)})`
          : baseName;
        const consumerId = generateUuidV7();
        const description =
          input.environment === 'live'
            ? 'Self-service production API consumer'
            : 'Self-service test API consumer';

        const insertRes = await client.query(
          `INSERT INTO public.api_consumers (id, organization_id, name, environment, status, description)
           VALUES ($1::uuid, $2::uuid, $3, $4, 'active', $5)
           ON CONFLICT (organization_id, environment, name) DO NOTHING
           RETURNING *;`,
          [consumerId, orgId, consumerName, input.environment, description]
        );
        if (insertRes.rows[0]) {
          return mapConsumerRow(insertRes.rows[0]);
        }
        const retryRes = await client.query(
          `SELECT * FROM public.api_consumers
           WHERE organization_id = $1::uuid AND environment = $2 AND status = 'active'
           ORDER BY created_at DESC LIMIT 1;`,
          [orgId, input.environment]
        );
        if (!retryRes.rows[0]) {
          throw new Error('Failed to resolve default API consumer.');
        }
        return mapConsumerRow(retryRes.rows[0]);
      });
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to resolve default API consumer.');
    }
  }

  public async findCredentialForUserAcrossOrganizations(input: {
    userId: string;
    credentialId: string;
  }): Promise<FoundCredentialWithMembership | null> {
    if (!isValidUuid(input.userId) || !isValidUuid(input.credentialId)) {
      return null;
    }
    const cleanUserId = input.userId.trim().toLowerCase();
    const cleanCredId = input.credentialId.trim().toLowerCase();
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        `SELECT
           c.id AS cred_id, c.organization_id AS cred_organization_id, c.consumer_id AS cred_consumer_id,
           c.environment AS cred_environment, c.public_key_id AS cred_public_key_id,
           c.key_prefix AS cred_key_prefix, c.pepper_version AS cred_pepper_version,
           c.scopes AS cred_scopes, c.status AS cred_status,
           c.owner_user_id AS cred_owner_user_id, c.created_by_user_id AS cred_created_by_user_id,
           c.created_by_actor_kind AS cred_created_by_actor_kind, c.label AS cred_label,
           c.rotated_from_id AS cred_rotated_from_id, c.grace_expires_at AS cred_grace_expires_at,
           c.expires_at AS cred_expires_at, c.revoked_at AS cred_revoked_at,
           c.revocation_reason AS cred_revocation_reason, c.last_used_at AS cred_last_used_at,
           c.created_at AS cred_created_at, c.updated_at AS cred_updated_at,
           o.id AS org_id, o.slug AS org_slug, o.name AS org_name, o.status AS org_status,
           o.plan_tier AS org_plan_tier, o.rate_limit_rpm AS org_rate_limit_rpm,
           o.burst_limit AS org_burst_limit, o.concurrency_limit AS org_concurrency_limit,
           o.daily_quota AS org_daily_quota, o.monthly_unit_quota AS org_monthly_unit_quota,
           o.created_at AS org_created_at, o.updated_at AS org_updated_at,
           m.id AS mem_id, m.organization_id AS mem_organization_id, m.user_id AS mem_user_id,
           m.display_name AS mem_display_name, m.role AS mem_role, m.status AS mem_status,
           m.created_at AS mem_created_at, m.updated_at AS mem_updated_at
         FROM public.api_credentials c
         JOIN public.organization_members m
           ON m.organization_id = c.organization_id AND m.user_id = $1::uuid AND m.status = 'active'
         JOIN public.organizations o
           ON o.id = c.organization_id
         WHERE c.id = $2::uuid
         LIMIT 1;`,
        [cleanUserId, cleanCredId]
      );
      const row = res.rows[0];
      if (!row) return null;
      return {
        credential: mapPublicCredentialRow({
          id: row.cred_id,
          organization_id: row.cred_organization_id,
          consumer_id: row.cred_consumer_id,
          environment: row.cred_environment,
          public_key_id: row.cred_public_key_id,
          key_prefix: row.cred_key_prefix,
          pepper_version: row.cred_pepper_version,
          scopes: row.cred_scopes,
          status: row.cred_status,
          owner_user_id: row.cred_owner_user_id,
          created_by_user_id: row.cred_created_by_user_id,
          created_by_actor_kind: row.cred_created_by_actor_kind,
          label: row.cred_label,
          rotated_from_id: row.cred_rotated_from_id,
          grace_expires_at: row.cred_grace_expires_at,
          expires_at: row.cred_expires_at,
          revoked_at: row.cred_revoked_at,
          revocation_reason: row.cred_revocation_reason,
          last_used_at: row.cred_last_used_at,
          created_at: row.cred_created_at,
          updated_at: row.cred_updated_at,
        }),
        organization: mapOrgRow({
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
        membership: mapMemberRow({
          id: row.mem_id,
          organization_id: row.mem_organization_id,
          user_id: row.mem_user_id,
          display_name: row.mem_display_name,
          role: row.mem_role,
          status: row.mem_status,
          created_at: row.mem_created_at,
          updated_at: row.mem_updated_at,
        }),
      };
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to look up API credential.');
    }
  }

  public async markUserEmailVerified(
    userId: string,
    verifiedAtIso = new Date().toISOString()
  ): Promise<UserRecord> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        `UPDATE public.users
         SET email_verified_at = COALESCE(email_verified_at, $2::timestamptz),
             updated_at = $2::timestamptz
         WHERE id = $1::uuid
         RETURNING *;`,
        [cleanUserId, verifiedAtIso]
      );
      if (res.rows.length === 0) {
        throw new NotFoundError('User account not found.', { code: 'USER_NOT_FOUND' });
      }
      return mapUserRow(res.rows[0]);
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to mark user email verified.');
    }
  }

  public async createAuthToken(input: {
    userId: string;
    purpose: UserAuthTokenPurpose;
    tokenSha256: string;
    expiresAtIso: string;
    revokeExisting?: boolean;
    nowIso?: string;
  }): Promise<UserAuthTokenRecord> {
    const id = generateUuidV7();
    const cleanUserId = assertValidUuid(input.userId, 'userId');
    const nowIso = input.nowIso ?? new Date().toISOString();
    const adapter = await this.ensureAdapterReady();
    try {
      return await adapter.transaction(async (client) => {
        if (input.revokeExisting !== false) {
          await client.query(
            `UPDATE public.user_auth_tokens
             SET revoked_at = $3::timestamptz
             WHERE user_id = $1::uuid AND purpose = $2 AND consumed_at IS NULL AND revoked_at IS NULL;`,
            [cleanUserId, input.purpose, nowIso]
          );
        }
        const res = await client.query(
          `INSERT INTO public.user_auth_tokens (id, user_id, purpose, token_sha256, created_at, expires_at, consumed_at, revoked_at)
           VALUES ($1::uuid, $2::uuid, $3, $4, $5::timestamptz, $6::timestamptz, NULL, NULL)
           RETURNING *;`,
          [id, cleanUserId, input.purpose, input.tokenSha256, nowIso, input.expiresAtIso]
        );
        return mapUserAuthTokenRow(res.rows[0]);
      });
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to create auth verification token.');
    }
  }

  public async consumeAuthToken(input: {
    tokenSha256: string;
    purpose: UserAuthTokenPurpose;
    nowIso?: string;
  }): Promise<{ token: UserAuthTokenRecord; user: UserRecord } | null> {
    const nowIso = input.nowIso ?? new Date().toISOString();
    const adapter = await this.ensureAdapterReady();
    try {
      return await adapter.transaction(async (client) => {
        const consumedRes = await client.query(
          `UPDATE public.user_auth_tokens
           SET consumed_at = $3::timestamptz
           WHERE token_sha256 = $1
             AND purpose = $2
             AND consumed_at IS NULL
             AND revoked_at IS NULL
             AND expires_at > $3::timestamptz
           RETURNING *;`,
          [input.tokenSha256, input.purpose, nowIso]
        );
        if (consumedRes.rows.length !== 1) return null;
        const token = mapUserAuthTokenRow(consumedRes.rows[0]);
        const userRes = await client.query(
          'SELECT * FROM public.users WHERE id = $1::uuid LIMIT 1;',
          [token.userId]
        );
        if (userRes.rows.length === 0) return null;
        return { token, user: mapUserRow(userRes.rows[0]) };
      });
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to consume auth verification token.');
    }
  }

  public async consumePasswordResetTokenAndUpdatePassword(input: {
    tokenSha256: string;
    newPasswordHash: string;
    nowIso?: string;
  }): Promise<UserRecord | null> {
    const nowIso = input.nowIso ?? new Date().toISOString();
    const adapter = await this.ensureAdapterReady();
    try {
      return await adapter.transaction(async (client) => {
        const consumedRes = await client.query(
          `UPDATE public.user_auth_tokens
           SET consumed_at = $2::timestamptz
           WHERE token_sha256 = $1
             AND purpose = 'password_reset'
             AND consumed_at IS NULL
             AND revoked_at IS NULL
             AND expires_at > $2::timestamptz
           RETURNING *;`,
          [input.tokenSha256, nowIso]
        );
        if (consumedRes.rows.length !== 1) return null;
        const token = mapUserAuthTokenRow(consumedRes.rows[0]);
        const userRes = await client.query(
          'SELECT * FROM public.users WHERE id = $1::uuid LIMIT 1 FOR UPDATE;',
          [token.userId]
        );
        if (userRes.rows.length === 0) return null;
        const user = mapUserRow(userRes.rows[0]);
        if (user.status !== 'active') return null;
        await client.query(
          `UPDATE public.user_auth_tokens
           SET revoked_at = $3::timestamptz
           WHERE user_id = $1::uuid AND purpose = 'password_reset' AND id <> $2::uuid AND consumed_at IS NULL AND revoked_at IS NULL;`,
          [user.id, token.id, nowIso]
        );
        const updatedRes = await client.query(
          'UPDATE public.users SET password_hash = $2, updated_at = $3::timestamptz WHERE id = $1::uuid RETURNING *;',
          [user.id, input.newPasswordHash, nowIso]
        );
        await client.query(
          'UPDATE public.user_sessions SET revoked_at = $2::timestamptz WHERE user_id = $1::uuid AND revoked_at IS NULL;',
          [user.id, nowIso]
        );
        return mapUserRow(updatedRes.rows[0]);
      });
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to reset user password.');
    }
  }

  public async linkHistorySessionToUser(input: {
    sessionId: string;
    userId: string;
    source: HistoryAccountLinkSource;
    linkedAtIso?: string;
  }): Promise<HistoryAccountLinkRecord> {
    const cleanSessionId = assertValidUuid(input.sessionId, 'sessionId');
    const cleanUserId = assertValidUuid(input.userId, 'userId');
    const linkedAtIso = input.linkedAtIso ?? new Date().toISOString();
    const adapter = await this.ensureAdapterReady();
    try {
      return await adapter.transaction(async (client) => {
        const insertRes = await client.query(
          `INSERT INTO public.investigation_history_account_links (session_id, user_id, source, linked_at)
           VALUES ($1::uuid, $2::uuid, $3, $4::timestamptz)
           ON CONFLICT (session_id) DO NOTHING
           RETURNING *;`,
          [cleanSessionId, cleanUserId, input.source, linkedAtIso]
        );
        if (insertRes.rows.length === 1) {
          return mapHistoryAccountLinkRow(insertRes.rows[0]);
        }
        const existingRes = await client.query(
          'SELECT * FROM public.investigation_history_account_links WHERE session_id = $1::uuid LIMIT 1;',
          [cleanSessionId]
        );
        if (existingRes.rows.length === 0) {
          throw new ConflictError('Unable to verify history session ownership.', {
            code: 'HISTORY_SESSION_LINK_CONFLICT',
          });
        }
        const mapped = mapHistoryAccountLinkRow(existingRes.rows[0]);
        if (mapped.userId !== cleanUserId) {
          throw new ConflictError('This history session is already linked to another account.', {
            code: 'HISTORY_SESSION_OWNED_BY_OTHER_USER',
          });
        }
        return mapped;
      });
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to link history session to account.');
    }
  }

  public async getHistorySessionOwnerUserId(sessionId: string): Promise<string | null> {
    if (!isValidUuid(sessionId)) return null;
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        'SELECT user_id FROM public.investigation_history_account_links WHERE session_id = $1::uuid LIMIT 1;',
        [sessionId.trim().toLowerCase()]
      );
      const row = res.rows[0] as { user_id?: unknown } | undefined;
      return row?.user_id ? String(row.user_id) : null;
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to check history session ownership.');
    }
  }

  public async listHistorySessionsForUser(userId: string): Promise<HistoryAccountLinkRecord[]> {
    const cleanUserId = assertValidUuid(userId, 'userId');
    const adapter = await this.ensureAdapterReady();
    try {
      const res = await adapter.query(
        `SELECT * FROM public.investigation_history_account_links
         WHERE user_id = $1::uuid
         ORDER BY linked_at DESC, session_id DESC
         LIMIT 200;`,
        [cleanUserId]
      );
      return res.rows.map(mapHistoryAccountLinkRow);
    } catch (err) {
      throw sanitizeStoreError(err, 'Failed to list linked history sessions.');
    }
  }
}

export function createUserIdentityStore(options?: {
  sqlitePath?: string;
  sqliteDb?: DatabaseSync;
  controlPlaneAdapter?: PostgresNodeAdapter;
  enforceControlPlaneRoleVerification?: boolean;
  expectedControlPlaneRole?: string;
  getEnv?: () => NodeJS.ProcessEnv;
}): UserIdentityStore {
  const getEnv = options?.getEnv ?? (() => process.env);
  const env = getEnv();
  if (options?.controlPlaneAdapter) {
    return new PostgresUserIdentityStore({
      adapter: options.controlPlaneAdapter,
      enforceControlPlaneRoleVerification: options.enforceControlPlaneRoleVerification,
      expectedControlPlaneRole: options.expectedControlPlaneRole,
      getEnv,
    });
  }
  const explicit = (env.VERIQ_STORAGE_BACKEND ?? '').trim().toLowerCase();
  if (explicit === 'postgres') {
    return new PostgresUserIdentityStore({
      enforceControlPlaneRoleVerification: options?.enforceControlPlaneRoleVerification,
      expectedControlPlaneRole: options?.expectedControlPlaneRole,
      getEnv,
    });
  }
  if (options?.sqliteDb) {
    return new SqliteUserIdentityStore(options.sqliteDb);
  }
  if (options?.sqlitePath || explicit === 'sqlite') {
    return new SqliteUserIdentityStore(options?.sqlitePath);
  }
  if (
    env.NODE_ENV === 'production' ||
    Boolean((env.VERIQ_API_CONTROL_PLANE_DATABASE_URL ?? '').trim())
  ) {
    return new PostgresUserIdentityStore({
      enforceControlPlaneRoleVerification: options?.enforceControlPlaneRoleVerification,
      expectedControlPlaneRole: options?.expectedControlPlaneRole,
      getEnv,
    });
  }
  return new SqliteUserIdentityStore(options?.sqlitePath);
}
