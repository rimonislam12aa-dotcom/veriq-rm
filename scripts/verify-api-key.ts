/**
 * VERIQ — Safe API Key End-to-End Verification Script
 *
 * Verifies a user-provided API key against VERIQ's canonical, documented,
 * non-mutating external API endpoints without ever printing, logging, storing,
 * or exposing the raw secret or any stored HMAC digest.
 *
 * Usage (never pass keys on the CLI):
 *   export VERIQ_API_BASE_URL="https://your-veriq-host"
 *   export VERIQ_API_KEY="veriq_test_..."
 *   # Optional strict assertions:
 *   export VERIQ_EXPECTED_ENV="test"
 *   export VERIQ_EXPECTED_ORG_ID="<uuid>"
 *   export VERIQ_EXPECTED_CONSUMER_ID="<uuid>"
 *   export VERIQ_EXPECTED_SCOPES="evidence:read,evidence:extract"
 *   npx tsx scripts/verify-api-key.ts
 *   npx tsx scripts/verify-api-key.ts --developer-only
 *
 * Modes:
 *   - Default (full): GET /api/v1/developer (valid, invalid, missing),
 *     GET /api/v1/developer/usage (evidence:read), POST /api/v1/evidence/claims/extract (evidence:extract).
 *   - --developer-only: Executes EXACTLY ONE HTTP request (GET /api/v1/developer with X-API-Key).
 *     Does not execute invalid-key, missing-key, usage, or claim-extract probes.
 *
 * Disclosure:
 *   Even a read-only authenticated GET /api/v1/developer request may update
 *   server-side usage metering and the credential's last_used_at timestamp.
 */

import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

export type VerificationStatus = 'PASS' | 'FAIL' | 'BLOCKED';

export interface VerificationCheckResult {
  name: string;
  endpoint: string;
  method: 'GET' | 'POST';
  httpStatus: number | null;
  expectedStatus: string;
  status: VerificationStatus;
  errorCode?: string;
  correlationId?: string;
  evidence: string;
}

export interface SafePrincipalEvidence {
  organizationId: string;
  organizationSlug: string;
  planTier: string;
  consumerId: string;
  consumerName: string;
  credentialId: string;
  keyPrefix: string;
  environment: 'test' | 'live';
  scopes: string[];
}

export type VerificationMode = 'full' | 'developer_only';

export const DEVELOPER_ONLY_DISCLOSURE =
  'An authenticated GET /api/v1/developer request may update server-side usage metering and credential last_used_at.';

export interface ApiKeyVerificationReport {
  overall: VerificationStatus;
  mode: VerificationMode;
  baseUrl: string | null;
  keyPrefix: string | null;
  keyEnvironment: 'test' | 'live' | null;
  principal: SafePrincipalEvidence | null;
  requestsExecuted: number;
  disclosure: string;
  checks: VerificationCheckResult[];
  reason?: string;
}

export interface RunApiKeyVerificationOptions {
  env?: NodeJS.ProcessEnv;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  developerOnly?: boolean;
}

const FULL_API_KEY_RE = /^(veriq_(live|test)_([A-Za-z0-9_-]{8,32}))\.([A-Za-z0-9_-]{32,128})$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SAFE_SECRET_ECHO_RE = /veriq_(?:live|test)_[A-Za-z0-9_-]{8,32}\.[A-Za-z0-9_-]{8,160}/gi;
const HEX_64_RE = /\b[0-9a-f]{64}\b/gi;
const SAFE_CORRELATION_RE = /^[A-Za-z0-9._:-]{6,128}$/;

const BLOCKED_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.internal',
]);

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === '127.0.0.1' || lower === 'localhost' || lower === '::1' || lower === '[::1]';
}

export function validateTargetBaseUrl(rawUrl: string): { ok: true; url: string } | { ok: false; reason: string } {
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  if (!trimmed) {
    return { ok: false, reason: 'VERIQ_API_BASE_URL is not set.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: 'VERIQ_API_BASE_URL is not a valid URL.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'VERIQ_API_BASE_URL must not contain embedded credentials.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, reason: 'VERIQ_API_BASE_URL must use https: (or http: for loopback only).' };
  }
  if (parsed.protocol === 'http:' && !isLoopbackHost(parsed.hostname)) {
    return { ok: false, reason: 'Insecure http:// is allowed only for loopback targets (127.0.0.1 / localhost).' };
  }
  if (BLOCKED_HOSTS.has(parsed.hostname.toLowerCase())) {
    return { ok: false, reason: 'Target host is blocked by SSRF safety guard.' };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, reason: 'VERIQ_API_BASE_URL must not contain query strings or fragments.' };
  }
  return { ok: true, url: parsed.origin + (parsed.pathname === '/' ? '' : parsed.pathname) };
}

export function redactVerificationText(input: string, rawKey?: string): string {
  let out = input;
  if (rawKey && rawKey.length > 0) {
    out = out.split(rawKey).join('[REDACTED_API_KEY]');
  }
  out = out.replace(SAFE_SECRET_ECHO_RE, '[REDACTED_API_KEY]');
  out = out.replace(HEX_64_RE, '[REDACTED_HEX_DIGEST]');
  return out.slice(0, 300);
}

function sanitizeCorrelationId(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed || /^[0-9a-f]{64}$/i.test(trimmed) || !SAFE_CORRELATION_RE.test(trimmed)) {
    return undefined;
  }
  return trimmed;
}

function buildSyntheticInvalidKey(environment: 'test' | 'live'): string {
  const randomSecret = crypto.randomBytes(32).toString('base64url');
  return `veriq_${environment}_invalidprobe0000.${randomSecret}`;
}

function hasSecretOrHashLeak(rawBody: string, rawKey: string): string | null {
  if (rawKey && rawBody.includes(rawKey)) {
    return 'Response body echoed the raw API key.';
  }
  if (/secretHmacSha256|secret_hmac_sha256|apiKeyPepper|VERIQ_API_KEY_PEPPER/i.test(rawBody)) {
    return 'Response body exposed a sensitive credential digest or pepper field name.';
  }
  return null;
}

function classifyDeveloperAuthFailure(
  status: number,
  errorCode: string | undefined,
  rawMessage: unknown,
  rawKey: string
): string {
  const codeSuffix = errorCode ? ` (${errorCode})` : '';
  const safeDetail =
    typeof rawMessage === 'string' && rawMessage.trim()
      ? ` ${redactVerificationText(rawMessage.trim(), rawKey)}`
      : '';
  if (status === 401) {
    return `Authentication rejected with HTTP 401${codeSuffix}.${safeDetail}`;
  }
  if (status === 403) {
    return `Authorization denied with HTTP 403${codeSuffix}.${safeDetail}`;
  }
  if (status === 503) {
    return `Service unavailable with HTTP 503${codeSuffix}.${safeDetail}`;
  }
  return safeDetail
    ? `Unexpected response (HTTP ${status}${codeSuffix}).${safeDetail}`
    : `Unexpected response (HTTP ${status}${codeSuffix}).`;
}

export function parseCliArgs(
  argv: string[]
): { ok: true; developerOnly: boolean } | { ok: false; reason: string } {
  let developerOnly = false;
  for (const arg of argv) {
    if (arg === '--developer-only') {
      developerOnly = true;
    } else {
      return {
        ok: false,
        reason: `Unsupported CLI flag "${redactVerificationText(arg)}". Only --developer-only is supported.`,
      };
    }
  }
  return { ok: true, developerOnly };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

async function safeRequest(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number
): Promise<{
  status: number;
  rawText: string;
  json: Record<string, unknown> | null;
  correlationId?: string;
}> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      ...init,
      redirect: 'manual',
      signal: controller.signal,
    });
    const rawText = await res.text();
    let json: Record<string, unknown> | null = null;
    try {
      const parsed = JSON.parse(rawText) as unknown;
      if (isRecord(parsed)) json = parsed;
    } catch {
      json = null;
    }
    const meta = json && isRecord(json.meta) ? json.meta : null;
    const correlationId =
      sanitizeCorrelationId(res.headers?.get('x-veriq-correlation-id')) ??
      sanitizeCorrelationId(res.headers?.get('x-correlation-id')) ??
      sanitizeCorrelationId(meta?.correlationId);
    return { status: res.status, rawText, json, correlationId };
  } finally {
    clearTimeout(timer);
  }
}

export async function runApiKeyVerification(
  options: RunApiKeyVerificationOptions = {}
): Promise<ApiKeyVerificationReport> {
  const env = options.env ?? process.env;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 15_000;
  const developerOnly = options.developerOnly === true;
  const mode: VerificationMode = developerOnly ? 'developer_only' : 'full';
  let requestsExecuted = 0;

  const rawBaseUrl = (env.VERIQ_API_BASE_URL ?? '').trim();
  const rawKey = (env.VERIQ_API_KEY ?? '').trim();

  if (!rawKey) {
    return {
      overall: 'BLOCKED',
      mode,
      baseUrl: rawBaseUrl ? (validateTargetBaseUrl(rawBaseUrl).ok ? rawBaseUrl.replace(/\/+$/, '') : null) : null,
      keyPrefix: null,
      keyEnvironment: null,
      principal: null,
      requestsExecuted,
      disclosure: DEVELOPER_ONLY_DISCLOSURE,
      checks: [],
      reason: 'VERIQ_API_KEY environment variable is not set. Export it locally before running verification.',
    };
  }

  const baseCheck = validateTargetBaseUrl(rawBaseUrl);
  if (!baseCheck.ok) {
    return {
      overall: 'BLOCKED',
      mode,
      baseUrl: null,
      keyPrefix: null,
      keyEnvironment: null,
      principal: null,
      requestsExecuted,
      disclosure: DEVELOPER_ONLY_DISCLOSURE,
      checks: [],
      reason: baseCheck.reason,
    };
  }

  const keyMatch = FULL_API_KEY_RE.exec(rawKey);
  const expectedEnvRaw = (env.VERIQ_EXPECTED_ENV ?? '').trim().toLowerCase();
  if (expectedEnvRaw && expectedEnvRaw !== 'test' && expectedEnvRaw !== 'live') {
    return {
      overall: 'BLOCKED',
      mode,
      baseUrl: baseCheck.url,
      keyPrefix: keyMatch ? keyMatch[1] : null,
      keyEnvironment: keyMatch ? (keyMatch[2] as 'test' | 'live') : null,
      principal: null,
      requestsExecuted,
      disclosure: DEVELOPER_ONLY_DISCLOSURE,
      checks: [
        {
          name: 'expected_env_validation',
          endpoint: '(local validation)',
          method: 'GET',
          httpStatus: null,
          expectedStatus: 'VERIQ_EXPECTED_ENV in ["test", "live"]',
          status: 'BLOCKED',
          evidence: 'VERIQ_EXPECTED_ENV must be either "test" or "live" when provided.',
        },
      ],
      reason: 'Invalid VERIQ_EXPECTED_ENV value. Accepted values are "test" or "live".',
    };
  }

  if (!keyMatch) {
    return {
      overall: 'FAIL',
      mode,
      baseUrl: baseCheck.url,
      keyPrefix: null,
      keyEnvironment: null,
      principal: null,
      requestsExecuted,
      disclosure: DEVELOPER_ONLY_DISCLOSURE,
      checks: [
        {
          name: 'key_format_check',
          endpoint: '(local validation)',
          method: 'GET',
          httpStatus: null,
          expectedStatus: 'veriq_<live|test>_<publicKeyId>.<secret>',
          status: 'FAIL',
          evidence: 'VERIQ_API_KEY does not match the canonical VERIQ API key format.',
        },
      ],
      reason: 'Provided VERIQ_API_KEY format is invalid.',
    };
  }

  const keyPrefix = keyMatch[1];
  const keyEnv = keyMatch[2] as 'test' | 'live';
  const expectedEnv: 'test' | 'live' =
    expectedEnvRaw === 'test' || expectedEnvRaw === 'live' ? expectedEnvRaw : keyEnv;
  const expectedOrgId = (env.VERIQ_EXPECTED_ORG_ID ?? '').trim().toLowerCase() || null;
  const expectedConsumerId = (env.VERIQ_EXPECTED_CONSUMER_ID ?? '').trim().toLowerCase() || null;
  const expectedScopes = (env.VERIQ_EXPECTED_SCOPES ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  if (expectedOrgId && !UUID_RE.test(expectedOrgId)) {
    return {
      overall: 'BLOCKED',
      mode,
      baseUrl: baseCheck.url,
      keyPrefix,
      keyEnvironment: keyEnv,
      principal: null,
      requestsExecuted,
      disclosure: DEVELOPER_ONLY_DISCLOSURE,
      checks: [],
      reason: 'VERIQ_EXPECTED_ORG_ID must be a valid UUID.',
    };
  }
  if (expectedConsumerId && !UUID_RE.test(expectedConsumerId)) {
    return {
      overall: 'BLOCKED',
      mode,
      baseUrl: baseCheck.url,
      keyPrefix,
      keyEnvironment: keyEnv,
      principal: null,
      requestsExecuted,
      disclosure: DEVELOPER_ONLY_DISCLOSURE,
      checks: [],
      reason: 'VERIQ_EXPECTED_CONSUMER_ID must be a valid UUID.',
    };
  }

  const checks: VerificationCheckResult[] = [];
  let principal: SafePrincipalEvidence | null = null;
  const baseUrl = baseCheck.url;

  // 1. Valid key authentication against canonical read-only endpoint GET /api/v1/developer
  try {
    requestsExecuted += 1;
    const res = await safeRequest(
      fetchImpl,
      `${baseUrl}/api/v1/developer`,
      {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          'X-API-Key': rawKey,
        },
      },
      timeoutMs
    );
    const leak = hasSecretOrHashLeak(res.rawText, rawKey);
    const data = res.json && isRecord(res.json.data) ? res.json.data : null;
    const rawPrincipal = data && isRecord(data.principal) ? data.principal : null;
    const errorCode =
      res.json && typeof res.json.code === 'string'
        ? redactVerificationText(res.json.code, rawKey)
        : undefined;

    if (leak) {
      checks.push({
        name: 'valid_key_auth',
        endpoint: '/api/v1/developer',
        method: 'GET',
        httpStatus: res.status,
        expectedStatus: '200 (no secret/hash exposure)',
        status: 'FAIL',
        errorCode,
        correlationId: res.correlationId,
        evidence: leak,
      });
    } else if (
      res.status === 200 &&
      res.json?.ok === true &&
      data?.authMode === 'api_key' &&
      rawPrincipal
    ) {
      if (rawPrincipal.environment !== 'live' && rawPrincipal.environment !== 'test') {
        checks.push({
          name: 'valid_key_auth',
          endpoint: '/api/v1/developer',
          method: 'GET',
          httpStatus: res.status,
          expectedStatus: '200 (valid principal.environment)',
          status: 'FAIL',
          correlationId: res.correlationId,
          evidence: 'Authenticated principal did not include a valid environment ("test" or "live").',
        });
      } else {
        principal = {
          organizationId: String(rawPrincipal.organizationId ?? ''),
          organizationSlug: String(rawPrincipal.organizationSlug ?? ''),
          planTier: String(rawPrincipal.planTier ?? ''),
          consumerId: String(rawPrincipal.consumerId ?? ''),
          consumerName: String(rawPrincipal.consumerName ?? ''),
          credentialId: String(rawPrincipal.credentialId ?? ''),
          keyPrefix: String(rawPrincipal.keyPrefix ?? ''),
          environment: rawPrincipal.environment,
          scopes: Array.isArray(rawPrincipal.scopes)
            ? rawPrincipal.scopes.filter((s): s is string => typeof s === 'string')
            : [],
        };
        const prefixOk = principal.keyPrefix === keyPrefix;
        checks.push({
          name: 'valid_key_auth',
          endpoint: '/api/v1/developer',
          method: 'GET',
          httpStatus: res.status,
          expectedStatus: '200',
          status: prefixOk ? 'PASS' : 'FAIL',
          correlationId: res.correlationId,
          evidence: prefixOk
            ? `Authenticated keyPrefix=${principal.keyPrefix} env=${principal.environment} org=${principal.organizationId} consumer=${principal.consumerId}`
            : 'Authenticated key prefix did not match presented API key prefix.',
        });
      }
    } else if (res.status === 200 && data?.authMode !== 'api_key') {
      checks.push({
        name: 'valid_key_auth',
        endpoint: '/api/v1/developer',
        method: 'GET',
        httpStatus: res.status,
        expectedStatus: '200 (data.authMode === "api_key")',
        status: 'FAIL',
        errorCode,
        correlationId: res.correlationId,
        evidence: 'Response returned HTTP 200 without data.authMode === "api_key".',
      });
    } else {
      checks.push({
        name: 'valid_key_auth',
        endpoint: '/api/v1/developer',
        method: 'GET',
        httpStatus: res.status,
        expectedStatus: '200',
        status: 'FAIL',
        errorCode,
        correlationId: res.correlationId,
        evidence: classifyDeveloperAuthFailure(res.status, errorCode, res.json?.message, rawKey),
      });
    }
  } catch (err) {
    return {
      overall: 'BLOCKED',
      mode,
      baseUrl,
      keyPrefix,
      keyEnvironment: keyEnv,
      principal: null,
      requestsExecuted,
      disclosure: DEVELOPER_ONLY_DISCLOSURE,
      checks: [
        {
          name: 'valid_key_auth',
          endpoint: '/api/v1/developer',
          method: 'GET',
          httpStatus: null,
          expectedStatus: '200',
          status: 'BLOCKED',
          evidence: redactVerificationText(
            err instanceof Error ? `Network error: ${err.message}` : 'Network error reaching target.',
            rawKey
          ),
        },
      ],
      reason: 'Could not reach target VERIQ API endpoint.',
    };
  }

  // 2. Principal claim assertions (environment, organization, consumer, expected scopes)
  if (principal) {
    const envOk = principal.environment === expectedEnv && principal.environment === keyEnv;
    checks.push({
      name: 'environment_enforcement',
      endpoint: '/api/v1/developer',
      method: 'GET',
      httpStatus: 200,
      expectedStatus: `env=${expectedEnv}`,
      status: envOk ? 'PASS' : 'FAIL',
      evidence: `principal.environment=${principal.environment}, keyPrefixEnv=${keyEnv}, expected=${expectedEnv}`,
    });

    const orgOk =
      Boolean(principal.organizationId) &&
      UUID_RE.test(principal.organizationId) &&
      (!expectedOrgId || principal.organizationId.toLowerCase() === expectedOrgId);
    checks.push({
      name: 'organization_binding',
      endpoint: '/api/v1/developer',
      method: 'GET',
      httpStatus: 200,
      expectedStatus: expectedOrgId ? `org=${expectedOrgId}` : 'valid UUID',
      status: orgOk ? 'PASS' : 'FAIL',
      evidence: `organizationId=${principal.organizationId} slug=${principal.organizationSlug}`,
    });

    const consumerOk =
      Boolean(principal.consumerId) &&
      UUID_RE.test(principal.consumerId) &&
      (!expectedConsumerId || principal.consumerId.toLowerCase() === expectedConsumerId);
    checks.push({
      name: 'consumer_binding',
      endpoint: '/api/v1/developer',
      method: 'GET',
      httpStatus: 200,
      expectedStatus: expectedConsumerId ? `consumer=${expectedConsumerId}` : 'valid UUID',
      status: consumerOk ? 'PASS' : 'FAIL',
      evidence: `consumerId=${principal.consumerId} name=${principal.consumerName}`,
    });

    if (expectedScopes.length > 0) {
      const scopeSet = new Set(principal.scopes);
      const missing = expectedScopes.filter((s) => !scopeSet.has(s));
      checks.push({
        name: 'expected_scopes_present',
        endpoint: '/api/v1/developer',
        method: 'GET',
        httpStatus: 200,
        expectedStatus: `scopes include [${expectedScopes.join(', ')}]`,
        status: missing.length === 0 ? 'PASS' : 'FAIL',
        evidence:
          missing.length === 0
            ? `All expected scopes granted (${principal.scopes.length} total).`
            : `Missing expected scopes: ${missing.join(', ')}`,
      });
    }
  }

  if (!developerOnly) {
    // 3. Invalid key must be rejected with 401
    const invalidKey = buildSyntheticInvalidKey(keyEnv);
    try {
      requestsExecuted += 1;
      const res = await safeRequest(
        fetchImpl,
        `${baseUrl}/api/v1/developer`,
        {
          method: 'GET',
          headers: {
            Accept: 'application/json',
            'X-API-Key': invalidKey,
          },
        },
        timeoutMs
      );
      const errorCode = res.json && typeof res.json.code === 'string' ? res.json.code : undefined;
      const leak = hasSecretOrHashLeak(res.rawText, rawKey);
      const ok = !leak && res.status === 401;
      checks.push({
        name: 'invalid_key_rejected',
        endpoint: '/api/v1/developer',
        method: 'GET',
        httpStatus: res.status,
        expectedStatus: '401',
        status: ok ? 'PASS' : 'FAIL',
        errorCode,
        correlationId: res.correlationId,
        evidence: leak ?? `Rejected invalid key with HTTP ${res.status} (${errorCode ?? 'no code'}).`,
      });
    } catch (err) {
      checks.push({
        name: 'invalid_key_rejected',
        endpoint: '/api/v1/developer',
        method: 'GET',
        httpStatus: null,
        expectedStatus: '401',
        status: 'FAIL',
        evidence: redactVerificationText(
          err instanceof Error ? err.message : 'Failed invalid key check.',
          rawKey
        ),
      });
    }

    // 4. Missing credentials must be rejected with 401
    try {
      requestsExecuted += 1;
      const res = await safeRequest(
        fetchImpl,
        `${baseUrl}/api/v1/developer`,
        {
          method: 'GET',
          headers: { Accept: 'application/json' },
        },
        timeoutMs
      );
      const errorCode = res.json && typeof res.json.code === 'string' ? res.json.code : undefined;
      checks.push({
        name: 'missing_key_rejected',
        endpoint: '/api/v1/developer',
        method: 'GET',
        httpStatus: res.status,
        expectedStatus: '401',
        status: res.status === 401 ? 'PASS' : 'FAIL',
        errorCode,
        correlationId: res.correlationId,
        evidence: `Rejected unauthenticated request with HTTP ${res.status} (${errorCode ?? 'no code'}).`,
      });
    } catch (err) {
      checks.push({
        name: 'missing_key_rejected',
        endpoint: '/api/v1/developer',
        method: 'GET',
        httpStatus: null,
        expectedStatus: '401',
        status: 'FAIL',
        evidence: redactVerificationText(
          err instanceof Error ? err.message : 'Failed missing key check.',
          rawKey
        ),
      });
    }

    // 5. Scope enforcement against canonical non-mutating endpoints
    if (principal) {
      const grantedScopes = new Set(principal.scopes);

      // 5a. GET /api/v1/developer/usage (requires evidence:read)
      const expectsReadOk = grantedScopes.has('evidence:read');
      try {
        requestsExecuted += 1;
        const res = await safeRequest(
          fetchImpl,
          `${baseUrl}/api/v1/developer/usage`,
          {
            method: 'GET',
            headers: {
              Accept: 'application/json',
              'X-API-Key': rawKey,
            },
          },
          timeoutMs
        );
        const leak = hasSecretOrHashLeak(res.rawText, rawKey);
        const errorCode = res.json && typeof res.json.code === 'string' ? res.json.code : undefined;
        const data = res.json && isRecord(res.json.data) ? res.json.data : null;
        const usage = data && isRecord(data.usage) ? data.usage : null;
        const ok = !leak && (expectsReadOk
          ? res.status === 200 &&
            data?.authMode === 'api_key' &&
            usage?.organizationId === principal.organizationId
          : res.status === 403 && errorCode === 'INSUFFICIENT_API_SCOPE');
        checks.push({
          name: 'scope_evidence_read_usage',
          endpoint: '/api/v1/developer/usage',
          method: 'GET',
          httpStatus: res.status,
          expectedStatus: expectsReadOk ? '200 (tenant-scoped usage)' : '403 INSUFFICIENT_API_SCOPE',
          status: ok ? 'PASS' : 'FAIL',
          errorCode,
          correlationId: res.correlationId,
          evidence:
            leak ??
            (expectsReadOk
              ? `Usage returned for org=${String(usage?.organizationId ?? 'unknown')} billingStatus=${String(usage?.billingStatus ?? 'unknown')}.`
              : `Missing evidence:read scope enforced with HTTP ${res.status} (${errorCode ?? 'no code'}).`),
        });
      } catch (err) {
        checks.push({
          name: 'scope_evidence_read_usage',
          endpoint: '/api/v1/developer/usage',
          method: 'GET',
          httpStatus: null,
          expectedStatus: expectsReadOk ? '200' : '403',
          status: 'FAIL',
          evidence: redactVerificationText(
            err instanceof Error ? err.message : 'Failed usage scope check.',
            rawKey
          ),
        });
      }

      // 5b. POST /api/v1/evidence/claims/extract (requires evidence:extract; stateless deterministic)
      const expectsExtractOk = grantedScopes.has('evidence:extract');
      try {
        requestsExecuted += 1;
        const res = await safeRequest(
          fetchImpl,
          `${baseUrl}/api/v1/evidence/claims/extract`,
          {
            method: 'POST',
            headers: {
              Accept: 'application/json',
              'Content-Type': 'application/json',
              'X-API-Key': rawKey,
            },
            body: JSON.stringify({
              claim: 'WHO recommends oral rehydration therapy for acute dehydration.',
              language: 'en',
            }),
          },
          timeoutMs
        );
        const leak = hasSecretOrHashLeak(res.rawText, rawKey);
        const errorCode = res.json && typeof res.json.code === 'string' ? res.json.code : undefined;
        const data = res.json && isRecord(res.json.data) ? res.json.data : null;
        const ok = !leak && (expectsExtractOk
          ? res.status === 200 && res.json?.ok === true && typeof data?.normalizedText === 'string'
          : res.status === 403 && errorCode === 'INSUFFICIENT_API_SCOPE');
        checks.push({
          name: 'scope_evidence_extract',
          endpoint: '/api/v1/evidence/claims/extract',
          method: 'POST',
          httpStatus: res.status,
          expectedStatus: expectsExtractOk ? '200 (deterministic extract)' : '403 INSUFFICIENT_API_SCOPE',
          status: ok ? 'PASS' : 'FAIL',
          errorCode,
          correlationId: res.correlationId,
          evidence:
            leak ??
            (expectsExtractOk
              ? 'Deterministic claim extraction succeeded without exposing credentials.'
              : `Missing evidence:extract scope enforced with HTTP ${res.status} (${errorCode ?? 'no code'}).`),
        });
      } catch (err) {
        checks.push({
          name: 'scope_evidence_extract',
          endpoint: '/api/v1/evidence/claims/extract',
          method: 'POST',
          httpStatus: null,
          expectedStatus: expectsExtractOk ? '200' : '403',
          status: 'FAIL',
          evidence: redactVerificationText(
            err instanceof Error ? err.message : 'Failed extract scope check.',
            rawKey
          ),
        });
      }
    }
  }

  const overall: VerificationStatus = checks.some((c) => c.status === 'FAIL')
    ? 'FAIL'
    : checks.some((c) => c.status === 'BLOCKED')
      ? 'BLOCKED'
      : 'PASS';

  return {
    overall,
    mode,
    baseUrl,
    keyPrefix,
    keyEnvironment: keyEnv,
    principal,
    requestsExecuted,
    disclosure: DEVELOPER_ONLY_DISCLOSURE,
    checks,
  };
}

function isDirectCliRun(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return import.meta.url === pathToFileURL(entry).href;
}

if (isDirectCliRun()) {
  const cliArgs = parseCliArgs(process.argv.slice(2));
  if (!cliArgs.ok) {
    process.stdout.write(
      `${JSON.stringify(
        {
          overall: 'BLOCKED',
          mode: 'full',
          baseUrl: null,
          keyPrefix: null,
          keyEnvironment: null,
          principal: null,
          requestsExecuted: 0,
          disclosure: DEVELOPER_ONLY_DISCLOSURE,
          checks: [],
          reason: cliArgs.reason,
        } satisfies ApiKeyVerificationReport,
        null,
        2
      )}\n`
    );
    process.exitCode = 2;
  } else {
    runApiKeyVerification({ developerOnly: cliArgs.developerOnly })
      .then((report) => {
        process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
        if (report.overall === 'PASS') {
          process.exitCode = 0;
        } else if (report.overall === 'BLOCKED') {
          process.exitCode = 2;
        } else {
          process.exitCode = 1;
        }
      })
      .catch((err) => {
        const safeMsg = redactVerificationText(
          err instanceof Error ? err.message : 'Verification failed unexpectedly.',
          process.env.VERIQ_API_KEY
        );
        process.stderr.write(`${JSON.stringify({ overall: 'FAIL', reason: safeMsg })}\n`);
        process.exitCode = 1;
      });
  }
}
