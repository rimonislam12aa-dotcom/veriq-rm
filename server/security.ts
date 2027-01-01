import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { logStructured } from './logger.js';
import { redactSensitiveText } from './redaction.js';

const PLACEHOLDER_RE = /^(?:MY_|CHANGE_ME|REPLACE_|EXAMPLE_|dev-secret|secret123|password|admin123)/i;
const EXTRA_SECRET_PLACEHOLDER_RE = /(?:change_me|your_|example_secret|default_secret|todo)/i;
const SCRYPT_HASH_RE = /^scrypt\$[0-9a-f]{32,64}\$[0-9a-f]{64,128}$/i;

export const API_KEY_PEPPER_MIN_LENGTH = 32;
export const API_KEY_PEPPER_MIN_VERSION = 1;
export const API_KEY_PEPPER_MAX_VERSION = 1000;
export const API_KEY_PEPPER_PLACEHOLDER_RE =
  /(?:change_me|your_|my_|placeholder|example_pepper|default_pepper|todo|replace_|example_|dev-secret|secret123|password|admin123)/i;

export function isPlaceholderApiKeyPepper(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return true;
  return API_KEY_PEPPER_PLACEHOLDER_RE.test(trimmed);
}

export function isValidApiKeyPepperValue(raw: string): boolean {
  const trimmed = raw.trim();
  return (
    trimmed.length >= API_KEY_PEPPER_MIN_LENGTH &&
    !isPlaceholderApiKeyPepper(trimmed)
  );
}

export interface ApiKeyPepperValidationSummary {
  configured: boolean;
  activeVersion: number | null;
  issues: string[];
}

export function validateApiKeyPepperEnvironment(
  env: NodeJS.ProcessEnv = process.env
): ApiKeyPepperValidationSummary {
  const pepperIssues: string[] = [];

  const rawVersion =
    env.VERIQ_API_KEY_PEPPER_VERSION === undefined
      ? '1'
      : env.VERIQ_API_KEY_PEPPER_VERSION.trim();
  let activeVersion: number | null = null;
  if (/^\d+$/.test(rawVersion)) {
    const parsedVersion = Number(rawVersion);
    if (
      Number.isInteger(parsedVersion) &&
      parsedVersion >= API_KEY_PEPPER_MIN_VERSION &&
      parsedVersion <= API_KEY_PEPPER_MAX_VERSION
    ) {
      activeVersion = parsedVersion;
    }
  }
  if (activeVersion === null) {
    pepperIssues.push(
      `VERIQ_API_KEY_PEPPER_VERSION must be an integer between ${API_KEY_PEPPER_MIN_VERSION} and ${API_KEY_PEPPER_MAX_VERSION}`
    );
  }

  const rawDefaultPepper = (env.VERIQ_API_KEY_PEPPER ?? '').trim();
  if (rawDefaultPepper && !isValidApiKeyPepperValue(rawDefaultPepper)) {
    pepperIssues.push(
      `VERIQ_API_KEY_PEPPER is shorter than ${API_KEY_PEPPER_MIN_LENGTH} characters or uses a placeholder value`
    );
  }

  for (const [key, value] of Object.entries(env)) {
    if (key === 'VERIQ_API_KEY_PEPPER' || key === 'VERIQ_API_KEY_PEPPER_VERSION') {
      continue;
    }
    if (!/^VERIQ_API_KEY_PEPPER_V/i.test(key)) {
      continue;
    }
    const trimmedVal = typeof value === 'string' ? value.trim() : '';
    const versionMatch = /^VERIQ_API_KEY_PEPPER_V(\d+)$/.exec(key);
    if (!versionMatch) {
      if (trimmedVal) {
        pepperIssues.push(
          `${key} uses an invalid versioned pepper variable name (expected VERIQ_API_KEY_PEPPER_V<1..${API_KEY_PEPPER_MAX_VERSION}>)`
        );
      }
      continue;
    }
    const versionNum = Number(versionMatch[1]);
    if (
      !Number.isInteger(versionNum) ||
      versionNum < API_KEY_PEPPER_MIN_VERSION ||
      versionNum > API_KEY_PEPPER_MAX_VERSION
    ) {
      if (trimmedVal) {
        pepperIssues.push(
          `${key} specifies an out-of-range version (expected ${API_KEY_PEPPER_MIN_VERSION}..${API_KEY_PEPPER_MAX_VERSION})`
        );
      }
      continue;
    }
    if (trimmedVal && !isValidApiKeyPepperValue(trimmedVal)) {
      pepperIssues.push(
        `${key} is shorter than ${API_KEY_PEPPER_MIN_LENGTH} characters or uses a placeholder value`
      );
    }
  }

  const activeVersionedPepper =
    activeVersion !== null
      ? (env[`VERIQ_API_KEY_PEPPER_V${activeVersion}`] ?? '').trim()
      : '';
  const activeCandidate = activeVersionedPepper || rawDefaultPepper;
  const configured =
    pepperIssues.length === 0 &&
    activeVersion !== null &&
    isValidApiKeyPepperValue(activeCandidate);

  return {
    configured,
    activeVersion,
    issues: pepperIssues,
  };
}

export interface SecurityEnvStatus {
  adminAuthConfigured: boolean;
  jwtExpiresInSec: number;
  workerRemoteConfigured: boolean;
  apiKeyPepperConfigured?: boolean;
  issues: string[];
}

export { redactSensitiveText, type RedactionOptions } from './redaction.js';

export function hasWildcardCorsConfig(env: NodeJS.ProcessEnv = process.env): boolean {
  const rawTokens = [env.ALLOWED_ORIGIN, env.CORS_ORIGIN]
    .filter((v): v is string => typeof v === 'string')
    .flatMap((v) => v.split(','))
    .map((v) => v.trim());
  return rawTokens.includes('*') || env.CORS_ALLOW_ALL === 'true';
}

export function validateSecurityEnvironment(
  env: NodeJS.ProcessEnv = process.env
): SecurityEnvStatus {
  const issues: string[] = [];
  const isProd = env.NODE_ENV === 'production';

  const adminUser = (env.ADMIN_USERNAME ?? '').trim();
  const adminHash = (env.ADMIN_PASSWORD_HASH ?? '').trim();
  const jwtSecret = (env.JWT_SECRET ?? '').trim();
  const rawExpires = (env.JWT_EXPIRES_IN_SEC ?? '900').trim();
  const workerUrl = (env.CRAWLER_WORKER_URL ?? '').trim();
  const workerHmac = (env.CRAWLER_WORKER_HMAC_SECRET ?? '').trim();

  if (!adminUser || adminUser.length < 3 || PLACEHOLDER_RE.test(adminUser)) {
    issues.push('ADMIN_USERNAME is missing or uses a placeholder value');
  }
  if (!adminHash || !SCRYPT_HASH_RE.test(adminHash)) {
    issues.push('ADMIN_PASSWORD_HASH is missing or not in scrypt$<saltHex>$<hashHex> format');
  }
  if (
    !jwtSecret ||
    jwtSecret.length < 32 ||
    PLACEHOLDER_RE.test(jwtSecret) ||
    EXTRA_SECRET_PLACEHOLDER_RE.test(jwtSecret)
  ) {
    issues.push('JWT_SECRET is missing, uses a placeholder, or is shorter than 32 characters');
  }
  if (isProd && hasWildcardCorsConfig(env)) {
    issues.push('Wildcard CORS origin (* or CORS_ALLOW_ALL=true) is not permitted in production');
  }

  const parsedExpires = Number(rawExpires);
  const jwtExpiresInSec =
    Number.isInteger(parsedExpires) && parsedExpires >= 60 && parsedExpires <= 3600
      ? parsedExpires
      : 900;
  if (rawExpires && (!Number.isInteger(parsedExpires) || parsedExpires < 60 || parsedExpires > 3600)) {
    issues.push('JWT_EXPIRES_IN_SEC must be an integer between 60 and 3600');
  }

  let workerRemoteConfigured = false;
  if (workerUrl) {
    try {
      const parsed = new URL(workerUrl);
      const isLoopback =
        parsed.hostname === '127.0.0.1' ||
        parsed.hostname === 'localhost' ||
        parsed.hostname === '::1';
      if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && !isProd && isLoopback)) {
        issues.push('CRAWLER_WORKER_URL must use https:// (or http://localhost in non-production)');
      } else if (
        !workerHmac ||
        workerHmac.length < 32 ||
        PLACEHOLDER_RE.test(workerHmac) ||
        EXTRA_SECRET_PLACEHOLDER_RE.test(workerHmac)
      ) {
        issues.push('CRAWLER_WORKER_HMAC_SECRET (>= 32 chars) is required when CRAWLER_WORKER_URL is set');
      } else {
        workerRemoteConfigured = true;
      }
    } catch {
      issues.push('CRAWLER_WORKER_URL is not a valid URL');
    }
  }

  const adminAuthConfigured =
    Boolean(adminUser && adminUser.length >= 3 && !PLACEHOLDER_RE.test(adminUser)) &&
    Boolean(adminHash && SCRYPT_HASH_RE.test(adminHash)) &&
    Boolean(
      jwtSecret &&
        jwtSecret.length >= 32 &&
        !PLACEHOLDER_RE.test(jwtSecret) &&
        !EXTRA_SECRET_PLACEHOLDER_RE.test(jwtSecret)
    ) &&
    (!workerUrl || workerRemoteConfigured);

  const pepperValidation = validateApiKeyPepperEnvironment(env);
  issues.push(...pepperValidation.issues);
  const apiKeyPepperConfigured = pepperValidation.configured;

  if (env.STRICT_ENV_VALIDATION === 'true' && (!adminAuthConfigured || (isProd && hasWildcardCorsConfig(env)))) {
    throw new Error(`STRICT_ENV_VALIDATION_FAILED: ${issues.join('; ')}`);
  }

  return {
    adminAuthConfigured,
    jwtExpiresInSec,
    workerRemoteConfigured,
    apiKeyPepperConfigured,
    issues,
  };
}

const AI_STUDIO_HOST_RE = /^ais-(?:dev|pre)-[a-z0-9.-]+(?::\d+)?$/i;

export function validateHostHeaderValue(rawHost: string | undefined): string | null {
  if (typeof rawHost !== 'string') return null;
  const trimmed = rawHost.trim().toLowerCase();
  if (!trimmed || trimmed.length > 253) return null;
  if (trimmed.includes(',') || /[\s@/?#\\*\x00-\x1f\x7f]/.test(trimmed)) {
    return null;
  }
  try {
    const parsed = new URL(`http://${trimmed}`);
    if (
      !parsed.hostname ||
      parsed.username ||
      parsed.password ||
      parsed.pathname !== '/' ||
      parsed.search ||
      parsed.hash
    ) {
      return null;
    }
    return trimmed;
  } catch {
    return null;
  }
}

export function isAiStudioPreviewRequest(
  env: NodeJS.ProcessEnv = process.env,
  req?: Request
): boolean {
  if (env.ALLOW_IFRAME_PREVIEW === 'true') {
    return true;
  }
  const appUrl = (env.APP_URL ?? '').trim();
  if (appUrl && appUrl !== 'MY_APP_URL') {
    try {
      const parsed = new URL(appUrl);
      if (AI_STUDIO_HOST_RE.test(parsed.host)) {
        return true;
      }
    } catch {
      // Ignore invalid APP_URL
    }
  }
  const reqHost = validateHostHeaderValue(typeof req?.headers?.host === 'string' ? req.headers.host : undefined);
  if (reqHost && AI_STUDIO_HOST_RE.test(reqHost)) {
    return true;
  }
  return false;
}

const BASE_PROD_CSP_DIRECTIVES = {
  defaultSrc: ["'self'"],
  baseUri: ["'self'"],
  objectSrc: ["'none'"],
  scriptSrc: ["'self'"],
  styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
  fontSrc: ["'self'", 'data:', 'https://fonts.gstatic.com'],
  imgSrc: ["'self'", 'data:', 'https:'],
  connectSrc: ["'self'", 'https:'],
  formAction: ["'self'"],
  upgradeInsecureRequests: null,
};

export function createHelmetMiddleware(
  getEnv: () => NodeJS.ProcessEnv = () => process.env
) {
  const standaloneProdHelmet = helmet({
    xFrameOptions: { action: 'sameorigin' },
    contentSecurityPolicy: {
      directives: {
        ...BASE_PROD_CSP_DIRECTIVES,
        frameAncestors: ["'self'"],
      },
    },
    crossOriginEmbedderPolicy: false,
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  });

  const previewProdHelmet = helmet({
    xFrameOptions: false,
    contentSecurityPolicy: {
      directives: {
        ...BASE_PROD_CSP_DIRECTIVES,
        frameAncestors: [
          "'self'",
          'https://aistudio.google.com',
          'https://*.google.com',
          'https://*.googleusercontent.com',
          'https://*.scf.usercontent.goog',
          'https://*.run.app',
        ],
      },
    },
    crossOriginEmbedderPolicy: false,
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  });

  const devHelmet = helmet({
    xFrameOptions: false,
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false,
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  });

  return (req: Request, res: Response, next: NextFunction): void => {
    const env = getEnv();
    if (env.NODE_ENV !== 'production') {
      devHelmet(req, res, next);
      return;
    }
    if (isAiStudioPreviewRequest(env, req)) {
      previewProdHelmet(req, res, next);
      return;
    }
    standaloneProdHelmet(req, res, next);
  };
}

function normalizeOrigin(raw: string): string | null {
  try {
    const trimmed = raw.trim();
    if (!trimmed || trimmed === '*') return null;
    const candidate =
      trimmed.startsWith('http://') || trimmed.startsWith('https://')
        ? trimmed
        : `https://${trimmed}`;
    const u = new URL(candidate);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    return `${u.protocol}//${u.host}`.toLowerCase();
  } catch {
    return null;
  }
}

function matchesOriginPattern(origin: string, pattern: string): boolean {
  if (pattern === '*' || pattern === origin) return true;
  if (!pattern.includes('*')) return false;
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[a-z0-9.-]+');
  return new RegExp(`^${escaped}$`, 'i').test(origin);
}

function deriveAiStudioSiblingOrigin(origin: string): string | null {
  try {
    const u = new URL(origin);
    const match = u.hostname.match(/^ais-(dev|pre)-([a-z0-9.-]+)$/i);
    if (!match) return null;
    const siblingPrefix = match[1].toLowerCase() === 'dev' ? 'pre' : 'dev';
    const portSuffix = u.port ? `:${u.port}` : '';
    return `${u.protocol}//ais-${siblingPrefix}-${match[2].toLowerCase()}${portSuffix}`;
  } catch {
    return null;
  }
}

export function resolveAllowedOrigins(env: NodeJS.ProcessEnv = process.env): Set<string> {
  const allowed = new Set<string>();
  const rawList = [
    env.ALLOWED_ORIGIN,
    env.CORS_ORIGIN,
    env.FRONTEND_URL,
    env.CLIENT_URL,
    env.APP_URL,
    env.RENDER_EXTERNAL_URL,
    env.RAILWAY_PUBLIC_DOMAIN ? `https://${env.RAILWAY_PUBLIC_DOMAIN}` : undefined,
    env.RAILWAY_STATIC_URL ? `https://${env.RAILWAY_STATIC_URL}` : undefined,
  ]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .flatMap((v) => v.split(','));

  for (const item of rawList) {
    const trimmed = item.trim();
    if (!trimmed || trimmed === 'MY_APP_URL' || trimmed === '*') continue;
    const normalized = normalizeOrigin(trimmed);
    if (normalized) {
      allowed.add(normalized);
      const sibling = deriveAiStudioSiblingOrigin(normalized);
      if (sibling) {
        allowed.add(sibling);
      }
    }
  }
  return allowed;
}

function isLoopbackHost(hostnameWithOptionalPort: string): { isLoopback: boolean; port: string } {
  const clean = hostnameWithOptionalPort.trim().toLowerCase();
  const ipv6Match = clean.match(/^\[(::1)\](?::(\d+))?$/);
  if (ipv6Match) {
    return { isLoopback: true, port: ipv6Match[2] ?? '' };
  }
  const hostPortMatch = clean.match(/^(localhost|127\.0\.0\.1|0\.0\.0\.0)(?::(\d+))?$/);
  if (hostPortMatch) {
    return { isLoopback: true, port: hostPortMatch[2] ?? '' };
  }
  return { isLoopback: false, port: '' };
}

function parseCandidateHosts(rawHostHeader: string | undefined): string[] {
  if (!rawHostHeader) return [];
  return rawHostHeader
    .split(',')
    .map((h) => validateHostHeaderValue(h))
    .filter((h): h is string => h !== null);
}

export function isOriginAllowed(
  requestOrigin: string | undefined,
  requestHost: string | undefined,
  allowedOrigins: Set<string>,
  options?: { allowLoopback?: boolean; allowAnyOrigin?: boolean }
): boolean {
  if (!requestOrigin) return true; // Same-origin or non-browser client
  if (options?.allowAnyOrigin || allowedOrigins.has('*')) return true;
  const normOrigin = normalizeOrigin(requestOrigin);
  if (!normOrigin) return false;

  if (allowedOrigins.has(normOrigin)) {
    return true;
  }

  // Support wildcard pattern matching if allowedOrigins contains wildcard domains (e.g. https://*.vercel.app)
  for (const allowed of allowedOrigins) {
    if (allowed.includes('*') && matchesOriginPattern(normOrigin, allowed)) {
      return true;
    }
  }

  const candidateHosts = parseCandidateHosts(requestHost);

  // Allow exact same-host origin (Cloud Run / local preview reverse proxy)
  for (const cleanHost of candidateHosts) {
    if (normOrigin === `https://${cleanHost}` || normOrigin === `http://${cleanHost}`) {
      return true;
    }
  }

  // Allow loopback symmetry (e.g. browser on http://localhost:3000 -> server Host: 127.0.0.1:3000) in non-prod
  if (options?.allowLoopback) {
    try {
      const originUrl = new URL(normOrigin);
      const originLoopback = isLoopbackHost(originUrl.host);
      if (originLoopback.isLoopback) {
        const hasLoopbackRequestHost =
          candidateHosts.length === 0 ||
          candidateHosts.some((h) => {
            const hl = isLoopbackHost(h);
            return hl.isLoopback && (!hl.port || !originLoopback.port || hl.port === originLoopback.port);
          });
        if (hasLoopbackRequestHost) {
          return true;
        }
      }
    } catch {
      return false;
    }
  }

  return false;
}

function isRequestProxyTrusted(req: Request): boolean {
  const app = (req as { app?: { get?: (key: string) => unknown } }).app;
  if (!app || typeof app.get !== 'function') {
    return false;
  }
  const trustProxySetting = app.get('trust proxy');
  if (!trustProxySetting) {
    return false;
  }
  const trustProxyFn = app.get('trust proxy fn');
  if (typeof trustProxyFn === 'function') {
    const remoteAddr = req.socket?.remoteAddress || '';
    if (!remoteAddr) return false;
    return Boolean((trustProxyFn as (addr: string, i: number) => boolean)(remoteAddr, 0));
  }
  return false;
}

export function createCorsAndSecurityMiddleware(
  getEnv: () => NodeJS.ProcessEnv = () => process.env
) {
  const sharedCorsFields = {
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'],
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'X-API-Key',
      'Idempotency-Key',
      'X-Requested-With',
      'Accept',
      'Origin',
      'Cache-Control',
      'X-VERIQ-Client',
      'X-VERIQ-Correlation-Id',
    ],
    exposedHeaders: [
      'X-VERIQ-Cache',
      'X-VERIQ-Cache-Age-Sec',
      'X-VERIQ-Cache-TTL-Sec',
      'X-VERIQ-Model-Used',
      'X-VERIQ-Fallback-Used',
      'X-VERIQ-History-Persisted',
      'X-VERIQ-History-Backend',
      'X-VERIQ-History-Status',
      'X-VERIQ-Idempotency-Replayed',
      'X-VERIQ-API-Environment',
      'X-VERIQ-RateLimit-Limit',
      'X-VERIQ-RateLimit-Remaining',
      'X-VERIQ-RateLimit-Reset',
      'X-VERIQ-Correlation-Id',
      'Retry-After',
    ],
    maxAge: 86400,
    optionsSuccessStatus: 204,
  };

  const credentialedCorsHandler = cors({
    origin: true,
    credentials: true,
    ...sharedCorsFields,
  });

  const wildcardNoCredentialsCorsHandler = cors({
    origin: '*',
    credentials: false,
    ...sharedCorsFields,
  });

  return (req: Request, res: Response, next: NextFunction): void => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

    const env = getEnv();
    const isProd = env.NODE_ENV === 'production';
    const origin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;

    const validForwardedHost = isRequestProxyTrusted(req)
      ? validateHostHeaderValue(
          typeof req.headers['x-forwarded-host'] === 'string'
            ? req.headers['x-forwarded-host']
            : undefined
        )
      : null;
    const validRawHost = validateHostHeaderValue(
      typeof req.headers.host === 'string' ? req.headers.host : undefined
    );
    const trustedHostHeader = [validForwardedHost, validRawHost].filter(Boolean).join(',');

    const allowedOrigins = resolveAllowedOrigins(env);
    const allowLoopback = !isProd;
    // Wildcard global CORS is strictly forbidden in production and never allowed with credentials
    const allowAnyOrigin = !isProd && hasWildcardCorsConfig(env);

    let explicitlyAllowed = !origin;
    if (origin) {
      explicitlyAllowed = isOriginAllowed(
        origin,
        trustedHostHeader || undefined,
        allowedOrigins,
        {
          allowLoopback,
          allowAnyOrigin: false,
        }
      );

      if (!explicitlyAllowed && !allowAnyOrigin) {
        res.status(403).json({
          code: 'CORS_FORBIDDEN',
          message: 'Origin not permitted by server CORS policy.',
        });
        return;
      }
    }

    const activeCorsHandler = explicitlyAllowed
      ? credentialedCorsHandler
      : wildcardNoCredentialsCorsHandler;

    activeCorsHandler(req, res, (err) => {
      if (err) {
        res.status(403).json({
          code: 'CORS_FORBIDDEN',
          message: 'Origin not permitted by server CORS policy.',
        });
        return;
      }
      if (!explicitlyAllowed) {
        res.removeHeader('Access-Control-Allow-Credentials');
      }
      if (req.method === 'OPTIONS') {
        res.status(204).end();
        return;
      }
      next();
    });
  };
}

export interface RateLimiterOptions {
  windowMs: number;
  maxRequests: number;
  name?: string;
  limiterScope?: string;
  skip?: (req: Request) => boolean;
  keyGenerator?: (req: Request) => string;
  logOnRateLimit?: boolean;
  onRateLimited?: (info: {
    req: Request;
    res: Response;
    retryAfterSec: number;
    limit: number;
    limiterName: string;
    limiterScope: string;
  }) => void;
}

const UUID_SEGMENT_RE =
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const LONG_HEX_TOKEN_RE = /\b[0-9a-f]{24,}\b/gi;
const EMAIL_IN_PATH_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;

export function sanitizeRateLimitEndpoint(req: Request): string {
  const combined =
    req.originalUrl ||
    `${typeof req.baseUrl === 'string' ? req.baseUrl : ''}${typeof req.path === 'string' ? req.path : ''}` ||
    '/';
  const withoutQuery = combined.split(/[?#]/, 1)[0] || '/';
  const masked = withoutQuery
    .replace(UUID_SEGMENT_RE, ':id')
    .replace(LONG_HEX_TOKEN_RE, ':token')
    .replace(EMAIL_IN_PATH_RE, ':email');
  return redactSensitiveText(masked, { maxLength: 180 }) || '/';
}

export function buildAuthenticatedUserRateLimitKey(
  req: Request,
  cookieName = 'veriq_user_sid'
): string {
  const rawCookieHeader = req.headers?.cookie;
  const cookieHeader = Array.isArray(rawCookieHeader)
    ? rawCookieHeader.join('; ')
    : typeof rawCookieHeader === 'string'
      ? rawCookieHeader
      : '';

  if (cookieHeader) {
    const parts = cookieHeader.split(';');
    for (const part of parts) {
      const eqIdx = part.indexOf('=');
      if (eqIdx === -1) continue;
      const name = part.slice(0, eqIdx).trim();
      if (name !== cookieName) continue;
      const rawVal = part.slice(eqIdx + 1).trim();
      if (rawVal.length >= 16) {
        const digest = crypto.createHash('sha256').update(rawVal).digest('hex').slice(0, 16);
        return `user_sid:${digest}`;
      }
    }
  }

  const clientIp = req.ip || req.socket?.remoteAddress || 'unknown';
  return `ip:${clientIp}`;
}

export function isGlobalApiLimiterExcludedPath(reqPath: string): boolean {
  const normalized = (reqPath || '/').split(/[?#]/, 1)[0].replace(/\/+$/, '') || '/';
  return (
    normalized === '/me' ||
    normalized.startsWith('/me/') ||
    normalized === '/api/me' ||
    normalized.startsWith('/api/me/') ||
    normalized === '/v1/keys' ||
    normalized.startsWith('/v1/keys/') ||
    normalized === '/api/v1/keys' ||
    normalized.startsWith('/api/v1/keys/') ||
    normalized === '/v1/developer' ||
    normalized.startsWith('/v1/developer/') ||
    normalized === '/api/v1/developer' ||
    normalized.startsWith('/api/v1/developer/') ||
    normalized === '/health' ||
    normalized.startsWith('/health/') ||
    normalized === '/api/health' ||
    normalized.startsWith('/api/health/')
  );
}

export function logHttpRateLimit(params: {
  req: Request;
  res: Response;
  limiterName: string;
  limiterScope: string;
  retryAfterSec: number;
  limit: number;
}): void {
  const reqWithCtx = params.req as unknown as {
    requestContext?: { correlationId?: string };
  };
  const localsCorrelationId =
    typeof params.res.locals?.veriqCorrelationId === 'string'
      ? params.res.locals.veriqCorrelationId
      : undefined;
  const correlationId = reqWithCtx.requestContext?.correlationId ?? localsCorrelationId;

  logStructured('warn', 'http.rate_limit', 'HTTP rate limit exceeded.', {
    context: {
      code: 'HTTP_RATE_LIMIT',
      limiterName: params.limiterName,
      limiterScope: params.limiterScope,
      endpoint: sanitizeRateLimitEndpoint(params.req),
      method: String(params.req.method || 'GET').toUpperCase(),
      statusCode: 429,
      retryAfterSec: params.retryAfterSec,
      limit: params.limit,
      ...(correlationId ? { correlationId } : {}),
    },
  });
}

export function createRateLimiter(options: RateLimiterOptions) {
  const hits = new Map<string, number[]>();
  const limiterName = options.name ?? 'rate_limiter';
  const limiterScope = options.limiterScope ?? 'ip';

  return {
    check(clientKey: string, now = Date.now()): { allowed: boolean; retryAfterSec: number; remaining: number } {
      const cutoff = now - options.windowMs;
      const timestamps = (hits.get(clientKey) ?? []).filter((ts) => ts > cutoff);

      if (timestamps.length >= options.maxRequests) {
        hits.set(clientKey, timestamps);
        const oldest = timestamps[0] ?? now;
        const retryAfterSec = Math.max(1, Math.ceil((oldest + options.windowMs - now) / 1000));
        return { allowed: false, retryAfterSec, remaining: 0 };
      }

      timestamps.push(now);
      hits.set(clientKey, timestamps);

      // Bound map growth under adversarial random-IP load
      if (hits.size > 5000) {
        const firstKey = hits.keys().next().value;
        if (firstKey !== undefined) hits.delete(firstKey);
      }

      return {
        allowed: true,
        retryAfterSec: 0,
        remaining: Math.max(0, options.maxRequests - timestamps.length),
      };
    },
    middleware(req: Request, res: Response, next: NextFunction): void {
      if (options.skip?.(req)) {
        next();
        return;
      }

      const clientKey = options.keyGenerator
        ? options.keyGenerator(req)
        : req.ip || req.socket?.remoteAddress || 'unknown';
      const result = this.check(clientKey);
      res.setHeader('X-VERIQ-RateLimit-Limit', String(options.maxRequests));
      res.setHeader('X-VERIQ-RateLimit-Remaining', String(result.remaining));

      if (!result.allowed) {
        res.setHeader('Retry-After', String(result.retryAfterSec));
        try {
          if (options.onRateLimited) {
            options.onRateLimited({
              req,
              res,
              retryAfterSec: result.retryAfterSec,
              limit: options.maxRequests,
              limiterName,
              limiterScope,
            });
          } else if (options.logOnRateLimit !== false) {
            logHttpRateLimit({
              req,
              res,
              limiterName,
              limiterScope,
              retryAfterSec: result.retryAfterSec,
              limit: options.maxRequests,
            });
          }
        } catch {
          // Never fail a 429 response due to logging hook errors
        }
        res.status(429).json({
          code: 'HTTP_RATE_LIMIT',
          message: 'Too many requests from this client. Please wait briefly and try again.',
        });
        return;
      }
      next();
    },
  };
}

export const VERIQ_WS_DEFAULT_MAX_PAYLOAD_BYTES = 64 * 1024;
export const VERIQ_WS_MAX_ALLOWED_PAYLOAD_BYTES = 1024 * 1024;
export const VERIQ_WS_DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;

export interface HardenedWebSocketOptions {
  maxPayload: number;
  perMessageDeflate: false;
  skipUTF8Validation: false;
  handshakeTimeout: number;
  clientTracking: boolean;
}

/**
 * Produces fail-closed WebSocket configuration bounds for any server/client `ws`
 * initialization: enforces a finite payload ceiling, disables `perMessageDeflate`
 * compression to eliminate decompression amplification vectors, and keeps strict
 * UTF-8 and handshake timeout enforcement enabled.
 */
export function createHardenedWebSocketOptions(overrides?: {
  maxPayload?: number;
  handshakeTimeout?: number;
  clientTracking?: boolean;
}): HardenedWebSocketOptions {
  const maxPayload = overrides?.maxPayload ?? VERIQ_WS_DEFAULT_MAX_PAYLOAD_BYTES;
  if (
    typeof maxPayload !== 'number' ||
    !Number.isInteger(maxPayload) ||
    maxPayload <= 0 ||
    maxPayload > VERIQ_WS_MAX_ALLOWED_PAYLOAD_BYTES
  ) {
    throw new Error(
      `WebSocket maxPayload must be a finite integer between 1 and ${VERIQ_WS_MAX_ALLOWED_PAYLOAD_BYTES} bytes.`
    );
  }

  const handshakeTimeout =
    overrides?.handshakeTimeout ?? VERIQ_WS_DEFAULT_HANDSHAKE_TIMEOUT_MS;
  if (
    typeof handshakeTimeout !== 'number' ||
    !Number.isInteger(handshakeTimeout) ||
    handshakeTimeout < 100 ||
    handshakeTimeout > 60_000
  ) {
    throw new Error(
      'WebSocket handshakeTimeout must be a finite integer between 100 and 60000 ms.'
    );
  }

  return {
    maxPayload,
    perMessageDeflate: false,
    skipUTF8Validation: false,
    handshakeTimeout,
    clientTracking: overrides?.clientTracking ?? true,
  };
}

