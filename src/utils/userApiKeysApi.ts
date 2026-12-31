import { apiUrl } from './api';

/**
 * Typed frontend API client contract for end-user authentication (`/api/auth/*`)
 * and self-service API key management (`/api/me/*`).
 *
 * Security notes:
 * - Always sends `credentials: 'include'` for the HttpOnly `veriq_user_sid` cookie.
 * - Always sends `X-Requested-With: veriq-client` on state-changing requests.
 * - Never uses `localStorage`, `sessionStorage`, or `/api/admin/*`.
 */

export type UserAccountStatus = 'active' | 'suspended' | 'disabled';
export type UserApiEnvironment = 'live' | 'test';
export type UserApiCredentialStatus = 'active' | 'rotating' | 'revoked' | 'expired';
export type OrganizationMemberRole =
  | 'owner'
  | 'admin'
  | 'developer'
  | 'analyst'
  | 'member'
  | 'viewer';
export type OrganizationMemberStatus = 'invited' | 'active' | 'suspended' | 'removed';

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

export interface PublicUserSessionSummary {
  id: string;
  userId: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
}

export interface PublicUserSessionListItem extends PublicUserSessionSummary {
  isCurrent: boolean;
}

export interface UserOrganizationRecord {
  id: string;
  slug: string;
  name: string;
  status: 'active' | 'suspended' | 'offboarded';
  planTier: 'pilot' | 'newsroom' | 'research' | 'enterprise';
  rateLimitRpm: number;
  burstLimit: number;
  concurrencyLimit: number;
  dailyQuota: number;
  monthlyUnitQuota: number;
  createdAt: string;
  updatedAt: string;
}

export interface UserOrganizationMembershipRecord {
  id: string;
  organizationId: string;
  userId: string | null;
  displayName: string;
  role: OrganizationMemberRole;
  status: OrganizationMemberStatus;
  createdAt: string;
  updatedAt: string;
}

export interface UserRolePermissions {
  canReadOrg: boolean;
  canReadConsumers: boolean;
  listKeysScope: 'none' | 'own' | 'org_user_owned';
  canCreateKeys: boolean;
  manageKeysScope: 'none' | 'own' | 'org_user_owned';
}

export interface UserOrganizationMembershipItem {
  organization: UserOrganizationRecord;
  membership: UserOrganizationMembershipRecord;
  permissions: UserRolePermissions;
}

export interface UserApiConsumerRecord {
  id: string;
  organizationId: string;
  name: string;
  environment: UserApiEnvironment;
  status: 'active' | 'disabled';
  description: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface UserOwnedApiCredentialSummary {
  id: string;
  organizationId: string;
  consumerId: string;
  environment: UserApiEnvironment;
  publicKeyId: string;
  keyPrefix: string;
  pepperVersion: number;
  scopes: string[];
  status: UserApiCredentialStatus;
  ownerUserId: string | null;
  createdByUserId: string | null;
  createdByActorKind: 'crawler_admin' | 'registered_user';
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

export interface IssuedUserApiKeyResponse {
  apiKey: string;
  credential: UserOwnedApiCredentialSummary;
}

export interface RotatedUserApiKeyResponse {
  previous: UserOwnedApiCredentialSummary;
  apiKey: string;
  credential: UserOwnedApiCredentialSummary;
}

export class UserApiKeysClientError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly correlationId?: string;

  constructor(status: number, code: string, message: string, correlationId?: string) {
    super(message);
    this.name = 'UserApiKeysClientError';
    this.status = status;
    this.code = code;
    if (correlationId) {
      this.correlationId = correlationId;
    }
  }
}

const SAFE_CORRELATION_ID_RE = /^[A-Za-z0-9._:-]{6,128}$/;
const HEX_64_DIGEST_RE = /^[0-9a-f]{64}$/i;
const SAFE_ERROR_CODE_RE = /^[A-Za-z0-9_.-]{1,64}$/;

function sanitizeCorrelationToken(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed || HEX_64_DIGEST_RE.test(trimmed) || !SAFE_CORRELATION_ID_RE.test(trimmed)) {
    return undefined;
  }
  return trimmed;
}

function extractSafeCorrelationId(res: Response, payload: unknown): string | undefined {
  const headerCandidates = [
    res.headers?.get('x-veriq-correlation-id'),
    res.headers?.get('x-correlation-id'),
    res.headers?.get('x-request-id'),
  ];
  for (const candidate of headerCandidates) {
    const safe = sanitizeCorrelationToken(candidate);
    if (safe) return safe;
  }
  if (isRecord(payload)) {
    return (
      sanitizeCorrelationToken(payload.correlationId) ??
      sanitizeCorrelationToken(payload.requestId)
    );
  }
  return undefined;
}

export interface DashboardDiagnosticLogEntry {
  event: 'dashboard.api.failed';
  endpoint: string;
  status: number;
  errorCode: string;
  correlationId?: string;
}

export function buildDashboardDiagnosticLogEntry(
  endpoint: string,
  err: unknown
): DashboardDiagnosticLogEntry {
  const cleanEndpoint = endpoint.split(/[?#]/)[0] || '/api';
  const status = err instanceof UserApiKeysClientError ? err.status : 0;
  const rawCode =
    err instanceof UserApiKeysClientError ? err.code : 'REQUEST_FAILED';
  const errorCode = SAFE_ERROR_CODE_RE.test(rawCode) ? rawCode : 'REQUEST_FAILED';
  const correlationId =
    err instanceof UserApiKeysClientError
      ? sanitizeCorrelationToken(err.correlationId)
      : undefined;

  return {
    event: 'dashboard.api.failed',
    endpoint: cleanEndpoint,
    status,
    errorCode,
    ...(correlationId ? { correlationId } : {}),
  };
}

export function logDashboardDiagnosticFailure(endpoint: string, err: unknown): void {
  const entry = buildDashboardDiagnosticLogEntry(endpoint, err);
  console.warn(JSON.stringify(entry));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

async function requestJson<T>(
  path: string,
  init: { method: 'GET' | 'POST' | 'PATCH' | 'DELETE'; body?: unknown }
): Promise<T> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  if (init.method !== 'GET') {
    headers['X-Requested-With'] = 'veriq-client';
    headers['Content-Type'] = 'application/json';
  }
  let res: Response;
  try {
    res = await fetch(apiUrl(path), {
      method: init.method,
      credentials: 'include',
      headers,
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
    });
  } catch {
    throw new UserApiKeysClientError(
      0,
      'NETWORK_ERROR',
      'Unable to reach the server. Please check your connection and try again.'
    );
  }
  const rawText = await res.text();
  const trimmed = rawText.trim();
  const contentType = (res.headers.get('content-type') || '').toLowerCase();
  const looksLikeJson =
    contentType.includes('application/json') ||
    trimmed.startsWith('{') ||
    trimmed.startsWith('[');

  let payload: unknown = null;
  if (looksLikeJson && trimmed.length > 0) {
    try {
      payload = JSON.parse(trimmed) as unknown;
    } catch {
      payload = null;
    }
  }

  const correlationId = extractSafeCorrelationId(res, payload);

  if (!res.ok) {
    if (isRecord(payload)) {
      const code = typeof payload.code === 'string' ? payload.code : 'REQUEST_FAILED';
      const message =
        typeof payload.message === 'string'
          ? payload.message
          : `Request failed with status ${res.status}.`;
      throw new UserApiKeysClientError(res.status, code, message, correlationId);
    }
    const isMissingRoute =
      res.status === 404 ||
      /the page could not be found|not_found|cannot (get|post|patch|delete)\s+\/api/i.test(
        trimmed
      );
    throw new UserApiKeysClientError(
      res.status || 502,
      isMissingRoute ? 'BACKEND_UNREACHABLE' : 'INVALID_API_RESPONSE',
      isMissingRoute
        ? 'Authentication endpoint was not found on the server.'
        : `Received an unexpected non-JSON response (HTTP ${res.status || 502}).`,
      correlationId
    );
  }

  if (payload === null) {
    throw new UserApiKeysClientError(
      res.status || 502,
      'INVALID_API_RESPONSE',
      'Received an empty or invalid JSON response from the server.',
      correlationId
    );
  }
  return payload as T;
}

export async function registerEndUser(input: {
  email: string;
  password: string;
  displayName: string;
}): Promise<{ user: PublicUserSummary; session: PublicUserSessionSummary }> {
  return requestJson('/api/auth/register', { method: 'POST', body: input });
}

export async function loginEndUser(input: {
  email: string;
  password: string;
}): Promise<{ user: PublicUserSummary; session: PublicUserSessionSummary }> {
  return requestJson('/api/auth/login', { method: 'POST', body: input });
}

export async function logoutEndUser(): Promise<{ loggedOut: boolean; revoked: boolean }> {
  return requestJson('/api/auth/logout', { method: 'POST', body: {} });
}

export async function getEndUserSession(): Promise<{
  authenticated: boolean;
  user: PublicUserSummary;
  session: PublicUserSessionSummary;
}> {
  return requestJson('/api/auth/session', { method: 'GET' });
}

export async function getEndUserMe(): Promise<{
  authenticated: boolean;
  user: PublicUserSummary;
  session: PublicUserSessionSummary;
}> {
  return requestJson('/api/auth/me', { method: 'GET' });
}

export async function getMyAccount(): Promise<{
  user: PublicUserSummary;
  session: PublicUserSessionSummary;
}> {
  return requestJson('/api/me', { method: 'GET' });
}

export async function getMyProfile(): Promise<{
  user: PublicUserSummary;
  session: PublicUserSessionSummary;
}> {
  return requestJson('/api/me/profile', { method: 'GET' });
}

export async function updateMyProfile(input: {
  displayName: string;
}): Promise<{ user: PublicUserSummary }> {
  return requestJson('/api/me/profile', { method: 'PATCH', body: input });
}

export async function listMySessions(): Promise<{
  sessions: PublicUserSessionListItem[];
}> {
  return requestJson('/api/me/sessions', { method: 'GET' });
}

export async function rotateMySession(): Promise<{
  session: PublicUserSessionSummary;
}> {
  return requestJson('/api/me/sessions/rotate', { method: 'POST', body: {} });
}

export async function revokeMySession(
  sessionId: string
): Promise<{ revoked: boolean; sessionId: string; loggedOutCurrent: boolean }> {
  return requestJson(`/api/me/sessions/${encodeURIComponent(sessionId)}/revoke`, {
    method: 'POST',
    body: {},
  });
}

export async function revokeOtherMySessions(): Promise<{ revokedCount: number }> {
  return requestJson('/api/me/sessions/revoke-others', { method: 'POST', body: {} });
}

export async function listMyOrganizations(): Promise<{
  organizations: UserOrganizationMembershipItem[];
}> {
  return requestJson('/api/me/organizations', { method: 'GET' });
}

export async function listMyOrgConsumers(
  organizationId: string,
  environment?: UserApiEnvironment
): Promise<{ consumers: UserApiConsumerRecord[] }> {
  const qs = environment ? `?environment=${encodeURIComponent(environment)}` : '';
  return requestJson(`/api/me/organizations/${encodeURIComponent(organizationId)}/consumers${qs}`, {
    method: 'GET',
  });
}

export async function listMyOrgApiKeys(
  organizationId: string,
  filters?: { consumerId?: string; environment?: UserApiEnvironment }
): Promise<{ apiKeys: UserOwnedApiCredentialSummary[] }> {
  const params = new URLSearchParams();
  if (filters?.consumerId) params.set('consumerId', filters.consumerId);
  if (filters?.environment) params.set('environment', filters.environment);
  const qs = params.toString() ? `?${params.toString()}` : '';
  return requestJson(`/api/me/organizations/${encodeURIComponent(organizationId)}/api-keys${qs}`, {
    method: 'GET',
  });
}

export async function createMyOrgApiKey(
  organizationId: string,
  input: {
    consumerId: string;
    environment?: UserApiEnvironment;
    label?: string | null;
    scopes?: string[];
    expiresAt?: string;
  }
): Promise<IssuedUserApiKeyResponse> {
  return requestJson(`/api/me/organizations/${encodeURIComponent(organizationId)}/api-keys`, {
    method: 'POST',
    body: input,
  });
}

export async function renameMyOrgApiKey(
  organizationId: string,
  credentialId: string,
  label: string | null
): Promise<{ credential: UserOwnedApiCredentialSummary }> {
  return requestJson(
    `/api/me/organizations/${encodeURIComponent(organizationId)}/api-keys/${encodeURIComponent(credentialId)}`,
    {
      method: 'PATCH',
      body: { label },
    }
  );
}

export async function rotateMyOrgApiKey(
  organizationId: string,
  credentialId: string,
  input?: {
    gracePeriodSec?: number;
    label?: string | null;
    scopes?: string[];
    expiresAt?: string;
  }
): Promise<RotatedUserApiKeyResponse> {
  return requestJson(
    `/api/me/organizations/${encodeURIComponent(organizationId)}/api-keys/${encodeURIComponent(credentialId)}/rotate`,
    {
      method: 'POST',
      body: input ?? {},
    }
  );
}

export async function revokeMyOrgApiKey(
  organizationId: string,
  credentialId: string,
  reason?: string
): Promise<{ credential: UserOwnedApiCredentialSummary }> {
  return requestJson(
    `/api/me/organizations/${encodeURIComponent(organizationId)}/api-keys/${encodeURIComponent(credentialId)}/revoke`,
    {
      method: 'POST',
      body: reason ? { reason } : {},
    }
  );
}
