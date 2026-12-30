export const SUPPORTED_API_SCOPES = [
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

export type ApiScope = (typeof SUPPORTED_API_SCOPES)[number];
export type ApiEnvironment = 'live' | 'test';
export type ApiCredentialStatus = 'active' | 'rotating' | 'revoked' | 'expired';

export interface AdminSession {
  token: string;
  username: string;
  role: string;
  expiresAt: string;
}

export interface ApiOrganization {
  id: string;
  slug: string;
  name: string;
  status: string;
  planTier: string;
  rateLimitRpm: number;
  burstLimit: number;
  concurrencyLimit: number;
  dailyQuota: number;
  monthlyUnitQuota: number;
  createdAt: string;
}

export interface ApiConsumer {
  id: string;
  organizationId: string;
  name: string;
  environment: ApiEnvironment;
  status: string;
  description: string | null;
  createdAt: string;
}

export interface PublicApiCredential {
  id: string;
  organizationId: string;
  consumerId: string;
  environment: ApiEnvironment;
  publicKeyId: string;
  keyPrefix: string;
  scopes: ApiScope[];
  status: ApiCredentialStatus;
  rotatedFromId: string | null;
  graceExpiresAt: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  revocationReason: string | null;
  lastUsedAt: string | null;
  createdAt: string;
}

export interface IssuedCredentialResponse {
  apiKey: string;
  credential: PublicApiCredential;
  warning: string;
}

export interface RotatedCredentialResponse {
  previous: PublicApiCredential;
  apiKey: string;
  credential: PublicApiCredential;
  warning: string;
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

export class ApiKeysClientError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'ApiKeysClientError';
    this.status = status;
    this.code = code;
  }
}

async function parseApiJson<T>(res: Response): Promise<T> {
  let body: Record<string, unknown> | null = null;
  try {
    body = (await res.json()) as Record<string, unknown>;
  } catch {
    body = null;
  }

  if (!res.ok) {
    const errObj =
      body && typeof body.error === 'object' && body.error !== null
        ? (body.error as Record<string, unknown>)
        : body;
    const message =
      typeof errObj?.message === 'string' && errObj.message.trim()
        ? errObj.message
        : `Request failed (HTTP ${res.status}).`;
    const code =
      typeof errObj?.code === 'string' && errObj.code.trim()
        ? errObj.code
        : `HTTP_${res.status}`;
    throw new ApiKeysClientError(message, res.status, code);
  }

  if (body && body.ok === true && 'data' in body) {
    return body.data as T;
  }
  return body as T;
}

function authHeaders(token: string): Record<string, string> {
  return {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
  };
}

export async function loginAdminForApiKeys(
  username: string,
  password: string
): Promise<AdminSession> {
  const res = await fetch('/api/admin/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  const data = await parseApiJson<{
    token: string;
    expiresAt: string;
    admin: { username: string; role: string };
  }>(res);
  return {
    token: data.token,
    username: data.admin.username,
    role: data.admin.role,
    expiresAt: data.expiresAt,
  };
}

export async function logoutAdminForApiKeys(token: string): Promise<void> {
  const res = await fetch('/api/admin/auth/logout', {
    method: 'POST',
    headers: authHeaders(token),
  });
  if (!res.ok && res.status !== 401) {
    await parseApiJson<unknown>(res);
  }
}

export async function listApiOrganizations(token: string): Promise<ApiOrganization[]> {
  const res = await fetch('/api/admin/api-tenants/organizations', {
    method: 'GET',
    headers: authHeaders(token),
    cache: 'no-store',
  });
  const data = await parseApiJson<{ organizations: ApiOrganization[] }>(res);
  return data.organizations ?? [];
}

export async function createApiOrganization(
  token: string,
  input: { slug: string; name: string; planTier?: 'pilot' | 'newsroom' | 'research' | 'enterprise' }
): Promise<ApiOrganization> {
  const res = await fetch('/api/admin/api-tenants/organizations', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify(input),
  });
  return parseApiJson<ApiOrganization>(res);
}

export async function listApiConsumers(
  token: string,
  organizationId: string
): Promise<ApiConsumer[]> {
  const res = await fetch(
    `/api/admin/api-tenants/organizations/${encodeURIComponent(organizationId)}/consumers`,
    {
      method: 'GET',
      headers: authHeaders(token),
      cache: 'no-store',
    }
  );
  const data = await parseApiJson<{ consumers: ApiConsumer[] }>(res);
  return data.consumers ?? [];
}

export async function createApiConsumer(
  token: string,
  organizationId: string,
  input: { name: string; environment: ApiEnvironment; description?: string }
): Promise<ApiConsumer> {
  const res = await fetch(
    `/api/admin/api-tenants/organizations/${encodeURIComponent(organizationId)}/consumers`,
    {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify(input),
    }
  );
  return parseApiJson<ApiConsumer>(res);
}

export async function listApiCredentials(
  token: string,
  organizationId: string
): Promise<PublicApiCredential[]> {
  const res = await fetch(
    `/api/admin/api-tenants/organizations/${encodeURIComponent(organizationId)}/credentials`,
    {
      method: 'GET',
      headers: authHeaders(token),
      cache: 'no-store',
    }
  );
  const data = await parseApiJson<{ credentials: PublicApiCredential[] }>(res);
  return data.credentials ?? [];
}

export async function issueApiCredential(
  token: string,
  organizationId: string,
  input: { consumerId: string; scopes: ApiScope[]; expiresAt?: string }
): Promise<IssuedCredentialResponse> {
  const res = await fetch(
    `/api/admin/api-tenants/organizations/${encodeURIComponent(organizationId)}/credentials`,
    {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify(input),
      cache: 'no-store',
    }
  );
  return parseApiJson<IssuedCredentialResponse>(res);
}

export async function rotateApiCredential(
  token: string,
  organizationId: string,
  credentialId: string,
  input?: { gracePeriodSec?: number; expiresAt?: string }
): Promise<RotatedCredentialResponse> {
  const res = await fetch(
    `/api/admin/api-tenants/organizations/${encodeURIComponent(organizationId)}/credentials/${encodeURIComponent(credentialId)}/rotate`,
    {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify(input ?? {}),
      cache: 'no-store',
    }
  );
  return parseApiJson<RotatedCredentialResponse>(res);
}

export async function revokeApiCredential(
  token: string,
  organizationId: string,
  credentialId: string,
  reason?: string
): Promise<PublicApiCredential> {
  const res = await fetch(
    `/api/admin/api-tenants/organizations/${encodeURIComponent(organizationId)}/credentials/${encodeURIComponent(credentialId)}/revoke`,
    {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify(reason?.trim() ? { reason: reason.trim() } : {}),
    }
  );
  const data = await parseApiJson<{ credential: PublicApiCredential }>(res);
  return data.credential;
}

export async function fetchApiUsageSummary(
  token: string,
  organizationId: string
): Promise<ApiUsageSummary> {
  const res = await fetch(
    `/api/admin/api-tenants/organizations/${encodeURIComponent(organizationId)}/usage`,
    {
      method: 'GET',
      headers: authHeaders(token),
      cache: 'no-store',
    }
  );
  return parseApiJson<ApiUsageSummary>(res);
}
