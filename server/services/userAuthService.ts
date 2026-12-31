import crypto from 'node:crypto';
import { argon2id } from '@noble/hashes/argon2.js';
import type { NextFunction, Request, Response } from 'express';
import { createBruteForceTracker, type BruteForceTracker } from '../adminAuth.js';
import {
  isAiStudioPreviewRequest,
  isOriginAllowed,
  resolveAllowedOrigins,
  validateHostHeaderValue,
  createRateLimiter,
} from '../security.js';
import { logStructured } from '../logger.js';
import { getSanitizedPgDiagnostics } from '../postgresAdapter.js';
import {
  AuthenticationError,
  classifyError,
  ForbiddenError,
  RateLimitError,
  ValidationError,
} from './api/apiError.js';
import { sendError } from './api/apiResponse.js';
import { getRequestContext } from './api/requestContext.js';
import {
  generateSecureSessionToken,
  hashSessionToken,
  isValidSessionTokenFormat,
} from './sessionToken.js';
import {
  toPublicUserSessionSummary,
  toPublicUserSummary,
  type PublicUserSessionSummary,
  type PublicUserSummary,
  type UserAccountStatus,
  type UserIdentityStore,
  type UserRecord,
  type UserSessionRecord,
} from './userIdentityStore.js';

export const USER_AUTH_COOKIE_NAME = 'veriq_user_sid';
export const USER_AUTH_COOKIE_PATH = '/api';
export const EXPECTED_USER_AUTH_CSRF_HEADER = 'veriq-client';
export const AUTH_FAILURE_STAGE = Symbol.for('veriq.authFailureStage');

export function getAuthFailureStage(err: unknown): string | undefined {
  if (!err || typeof err !== 'object') return undefined;
  const stage = (err as Record<symbol, unknown>)[AUTH_FAILURE_STAGE];
  return typeof stage === 'string' && /^[a-z0-9_]{1,40}$/.test(stage) ? stage : undefined;
}

export const USER_PASSWORD_MIN_LENGTH = 10;
export const USER_PASSWORD_MAX_LENGTH = 256;
export const USER_SESSION_DEFAULT_TTL_MS = 24 * 60 * 60 * 1000; // 24h
export const USER_SESSION_TOUCH_INTERVAL_MS = 60 * 1000; // 1 min
export const EMAIL_VERIFY_DEFAULT_TTL_MS = 24 * 60 * 60 * 1000; // 24h
export const PASSWORD_RESET_DEFAULT_TTL_MS = 60 * 60 * 1000; // 1h

export const ARGON2ID_DEFAULT_MEMORY_KIB = 65_536; // 64 MiB (OWASP baseline)
export const ARGON2ID_DEFAULT_ITERATIONS = 3;
export const ARGON2ID_DEFAULT_PARALLELISM = 1;
export const ARGON2ID_HASH_BYTES = 32;
export const ARGON2ID_SALT_BYTES = 16;

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
const DUMMY_SALT = '00112233445566778899aabbccddeeff';
const DUMMY_ARGON2_SALT = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export interface AuthenticatedUserContext {
  user: UserRecord;
  session: UserSessionRecord;
  rawToken: string;
}

declare module 'express-serve-static-core' {
  interface Request {
    userAuth?: AuthenticatedUserContext;
  }
}

export interface ParsedUserAuthCookie {
  token: string | null;
  present: boolean;
  ambiguous: boolean;
}

export interface UserSessionValidationResult {
  valid: boolean;
  status: 'active' | 'missing' | 'ambiguous' | 'invalid' | 'expired' | 'revoked' | 'account_inactive';
  user: UserRecord | null;
  session: UserSessionRecord | null;
  rawToken: string | null;
}

export interface UserAuthResult {
  user: PublicUserSummary;
  session: PublicUserSessionSummary;
  rawToken: string;
  maxAgeSec: number;
}

export interface UserAuthNotificationPayload {
  userId: string;
  email: string;
  displayName: string;
  token: string;
  expiresAt: string;
}

export interface UserAuthNotificationSender {
  sendEmailVerification?: (payload: UserAuthNotificationPayload) => Promise<void> | void;
  sendPasswordReset?: (payload: UserAuthNotificationPayload) => Promise<void> | void;
}

export interface Argon2idOptions {
  memoryKiB?: number;
  iterations?: number;
  parallelism?: number;
}

export interface UserAuthServiceOptions {
  store: UserIdentityStore;
  getEnv?: () => NodeJS.ProcessEnv;
  sessionTtlMs?: number;
  emailVerifyTtlMs?: number;
  passwordResetTtlMs?: number;
  loginRateLimitMax?: number;
  registerRateLimitMax?: number;
  verifyRateLimitMax?: number;
  resetRateLimitMax?: number;
  lockoutMaxAttempts?: number;
  lockoutWindowMs?: number;
  lockoutDurationMs?: number;
  argon2Options?: Argon2idOptions;
  notificationSender?: UserAuthNotificationSender;
  now?: () => number;
}

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

export function normalizeUserEmail(raw: string): string {
  if (typeof raw !== 'string') {
    throw new ValidationError('A valid email address is required.', {
      code: 'INVALID_EMAIL',
    });
  }
  const normalized = raw.trim().toLowerCase();
  if (
    normalized.length < 3 ||
    normalized.length > 254 ||
    CONTROL_CHAR_RE.test(normalized) ||
    !EMAIL_RE.test(normalized)
  ) {
    throw new ValidationError('A valid email address is required.', {
      code: 'INVALID_EMAIL',
    });
  }
  return normalized;
}

export function normalizeDisplayName(raw: string): string {
  if (typeof raw !== 'string') {
    throw new ValidationError('Display name must be between 1 and 120 characters.', {
      code: 'INVALID_DISPLAY_NAME',
    });
  }
  const trimmed = raw.trim();
  if (trimmed.length < 1 || trimmed.length > 120 || CONTROL_CHAR_RE.test(trimmed)) {
    throw new ValidationError('Display name must be between 1 and 120 characters without control characters.', {
      code: 'INVALID_DISPLAY_NAME',
    });
  }
  return trimmed;
}

export function validateUserPassword(raw: string): void {
  if (typeof raw !== 'string') {
    throw new ValidationError(
      `Password must be between ${USER_PASSWORD_MIN_LENGTH} and ${USER_PASSWORD_MAX_LENGTH} characters.`,
      { code: 'INVALID_PASSWORD' }
    );
  }
  if (
    raw.length < USER_PASSWORD_MIN_LENGTH ||
    raw.length > USER_PASSWORD_MAX_LENGTH ||
    raw.includes('\x00')
  ) {
    throw new ValidationError(
      `Password must be between ${USER_PASSWORD_MIN_LENGTH} and ${USER_PASSWORD_MAX_LENGTH} characters.`,
      { code: 'INVALID_PASSWORD' }
    );
  }
}

/**
 * Hashes a registered user password with Node.js scrypt matching Migration 015 CHECK
 * constraints and `server/adminAuth.ts` format (`scrypt$<saltHex>$<derivedHex>`).
 */
export function hashUserPassword(password: string): string {
  validateUserPassword(password);
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
  return `scrypt$${salt}$${derived.toString('hex')}`;
}

function resolveArgon2idParams(
  env: NodeJS.ProcessEnv = process.env,
  overrides?: Argon2idOptions
): { m: number; t: number; p: number } {
  const rawM = overrides?.memoryKiB ?? Number(env.VERIQ_AUTH_ARGON2_MEMORY_KIB);
  const rawT = overrides?.iterations ?? Number(env.VERIQ_AUTH_ARGON2_ITERATIONS);
  const rawP = overrides?.parallelism ?? ARGON2ID_DEFAULT_PARALLELISM;
  const m =
    Number.isInteger(rawM) && rawM >= 8_192 && rawM <= 262_144
      ? rawM
      : ARGON2ID_DEFAULT_MEMORY_KIB;
  const t = Number.isInteger(rawT) && rawT >= 1 && rawT <= 10 ? rawT : ARGON2ID_DEFAULT_ITERATIONS;
  const p = Number.isInteger(rawP) && rawP >= 1 && rawP <= 4 ? rawP : ARGON2ID_DEFAULT_PARALLELISM;
  return { m, t, p };
}

function toBase64NoPad(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64').replace(/=+$/g, '');
}

function fromBase64NoPad(raw: string): Buffer | null {
  if (!raw || !/^[A-Za-z0-9+/]+$/.test(raw)) return null;
  const buf = Buffer.from(raw, 'base64');
  return buf.length > 0 ? buf : null;
}

/**
 * Hashes a password with RFC 9106 Argon2id (pure JS/TS via @noble/hashes, zero native deps)
 * and encodes the result in standard PHC string format accepted by Migration 015 CHECK:
 * `$argon2id$v=19$m=<KiB>,t=<iter>,p=<lanes>$<saltB64NoPad>$<hashB64NoPad>`
 */
export function hashUserPasswordArgon2id(password: string, options?: Argon2idOptions): string {
  validateUserPassword(password);
  const params = resolveArgon2idParams(process.env, options);
  const salt = crypto.randomBytes(ARGON2ID_SALT_BYTES);
  const derived = argon2id(Buffer.from(password, 'utf8'), salt, {
    m: params.m,
    t: params.t,
    p: params.p,
    dkLen: ARGON2ID_HASH_BYTES,
  });
  return `$argon2id$v=19$m=${params.m},t=${params.t},p=${params.p}$${toBase64NoPad(salt)}$${toBase64NoPad(derived)}`;
}

/**
 * Returns true when a stored password hash uses a legacy algorithm (scrypt) or
 * lower Argon2id parameters than recommended.
 */
export function needsPasswordRehash(storedHash: string | null | undefined): boolean {
  if (!storedHash || typeof storedHash !== 'string') return false;
  if (!storedHash.startsWith('$argon2id$')) return true;
  const parts = storedHash.split('$');
  if (parts.length !== 6) return true;
  const match = /^m=(\d+),t=(\d+),p=(\d+)$/.exec(parts[3]);
  if (!match) return true;
  return Number(match[1]) < ARGON2ID_DEFAULT_MEMORY_KIB || Number(match[2]) < ARGON2ID_DEFAULT_ITERATIONS;
}

/**
 * Verifies a password against either PHC Argon2id (`$argon2id$v=19$...`) or
 * legacy `scrypt$<saltHex>$<derivedHex>` digests in constant time.
 * Always executes a dummy derivation for missing users or malformed hashes to
 * reduce timing side-channels.
 */
export function verifyUserPassword(password: string, storedHash: string | null | undefined): boolean {
  const safePassword = typeof password === 'string' ? password : '';

  const runDummyArgon2 = (): boolean => {
    argon2id(Buffer.from(safePassword, 'utf8'), DUMMY_ARGON2_SALT, {
      m: 8_192,
      t: 1,
      p: 1,
      dkLen: ARGON2ID_HASH_BYTES,
    });
    return false;
  };

  if (!storedHash || typeof storedHash !== 'string') {
    return runDummyArgon2();
  }

  // PHC Argon2id format: $argon2id$v=19$m=65536,t=3,p=1$<saltB64>$<hashB64>
  if (storedHash.startsWith('$argon2id$')) {
    const parts = storedHash.split('$');
    if (parts.length !== 6 || parts[1] !== 'argon2id' || parts[2] !== 'v=19') {
      return runDummyArgon2();
    }
    const paramMatch = /^m=(\d+),t=(\d+),p=(\d+)$/.exec(parts[3]);
    if (!paramMatch) return runDummyArgon2();
    const m = Number(paramMatch[1]);
    const t = Number(paramMatch[2]);
    const p = Number(paramMatch[3]);
    // Strict parameter bounds prevent memory/CPU DoS from crafted hash strings
    if (
      !Number.isInteger(m) || m < 1_024 || m > 262_144 ||
      !Number.isInteger(t) || t < 1 || t > 10 ||
      !Number.isInteger(p) || p < 1 || p > 4
    ) {
      return runDummyArgon2();
    }
    const salt = fromBase64NoPad(parts[4]);
    const expected = fromBase64NoPad(parts[5]);
    if (!salt || !expected || salt.length < 16 || salt.length > 64 || expected.length < 16 || expected.length > 64) {
      return runDummyArgon2();
    }
    const actual = Buffer.from(
      argon2id(Buffer.from(safePassword, 'utf8'), salt, {
        m,
        t,
        p,
        dkLen: expected.length,
      })
    );
    if (actual.length !== expected.length) return false;
    return crypto.timingSafeEqual(actual, expected);
  }

  // Legacy VERIQ scrypt$<saltHex>$<derivedHex> format
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') {
    crypto.scryptSync(safePassword, DUMMY_SALT, SCRYPT_KEYLEN, {
      N: SCRYPT_N,
      r: SCRYPT_R,
      p: SCRYPT_P,
    });
    return false;
  }
  const [, saltHex, hashHex] = parts;
  if (
    !/^[0-9a-f]{32,64}$/i.test(saltHex) ||
    saltHex.length % 2 !== 0 ||
    !/^[0-9a-f]{64,128}$/i.test(hashHex) ||
    hashHex.length % 2 !== 0
  ) {
    crypto.scryptSync(safePassword, DUMMY_SALT, SCRYPT_KEYLEN, {
      N: SCRYPT_N,
      r: SCRYPT_R,
      p: SCRYPT_P,
    });
    return false;
  }
  const expectedBuf = Buffer.from(hashHex, 'hex');
  const actualBuf = crypto.scryptSync(safePassword, saltHex, expectedBuf.length, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
  if (actualBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

/**
 * Extracts strictly the `veriq_user_sid` cookie. Never reads `veriq_history_sid`
 * or `Authorization` headers so anonymous and crawler_admin credentials cannot
 * impersonate a registered end-user.
 */
export function extractUserAuthCookie(
  cookieHeader: string | undefined
): ParsedUserAuthCookie {
  if (!cookieHeader || typeof cookieHeader !== 'string') {
    return { token: null, present: false, ambiguous: false };
  }
  const matches: string[] = [];
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    if (key !== USER_AUTH_COOKIE_NAME) continue;
    const rawVal = part.slice(eqIdx + 1).trim();
    try {
      matches.push(decodeURIComponent(rawVal));
    } catch {
      matches.push(rawVal);
    }
  }
  if (matches.length === 0) {
    return { token: null, present: false, ambiguous: false };
  }
  if (matches.length > 1) {
    return { token: null, present: true, ambiguous: true };
  }
  return { token: matches[0], present: true, ambiguous: false };
}

function isRequestProxyTrusted(req: Request): boolean {
  const app = (req as { app?: { get?: (key: string) => unknown } }).app;
  if (!app || typeof app.get !== 'function') return false;
  if (!app.get('trust proxy')) return false;
  const trustProxyFn = app.get('trust proxy fn');
  if (typeof trustProxyFn === 'function') {
    const remoteAddr = req.socket?.remoteAddress || '';
    if (!remoteAddr) return false;
    return Boolean((trustProxyFn as (addr: string, i: number) => boolean)(remoteAddr, 0));
  }
  return false;
}

function getTrustedHostHeader(req: Request): string {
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
  return [validForwardedHost, validRawHost].filter(Boolean).join(',');
}

export function isSecureUserAuthTransport(req: Request, env: NodeJS.ProcessEnv): boolean {
  if (env.NODE_ENV === 'production') return true;
  if (req.secure) return true;
  if (isRequestProxyTrusted(req)) {
    const proto =
      typeof req.headers['x-forwarded-proto'] === 'string'
        ? req.headers['x-forwarded-proto'].split(',')[0].trim().toLowerCase()
        : '';
    if (proto === 'https') return true;
  }
  return isAiStudioPreviewRequest(env, req);
}

export function isCrossSiteUserAuthCookieRequired(
  req: Request,
  env: NodeJS.ProcessEnv
): boolean {
  if (env.ALLOW_CROSS_SITE_USER_COOKIE === 'true') return true;
  if (isAiStudioPreviewRequest(env, req)) return true;
  const origin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  if (origin && origin.toLowerCase() !== 'null') {
    const trustedHostHeader = getTrustedHostHeader(req);
    const allowedOrigins = resolveAllowedOrigins(env);
    if (
      isOriginAllowed(origin, trustedHostHeader || undefined, allowedOrigins, {
        allowLoopback: env.NODE_ENV !== 'production',
        allowAnyOrigin: false,
      })
    ) {
      try {
        const originHost = new URL(origin).host.toLowerCase();
        const hosts = trustedHostHeader
          .split(',')
          .map((h) => h.trim().toLowerCase())
          .filter(Boolean);
        if (hosts.length > 0 && !hosts.includes(originHost)) {
          return true;
        }
      } catch {
        return false;
      }
    }
  }
  return false;
}

export function buildUserAuthCookieHeader(
  token: string,
  maxAgeSec: number,
  secure: boolean,
  crossSite: boolean,
  cookiePath = USER_AUTH_COOKIE_PATH
): string {
  const safeMaxAge = Math.max(0, Math.floor(maxAgeSec));
  const attrs = [
    `${USER_AUTH_COOKIE_NAME}=${encodeURIComponent(token)}`,
    `Path=${cookiePath}`,
    `Max-Age=${safeMaxAge}`,
    'HttpOnly',
  ];
  if (secure && crossSite) {
    attrs.push('Secure', 'SameSite=None', 'Partitioned');
  } else if (secure) {
    attrs.push('Secure', 'SameSite=Lax');
  } else {
    attrs.push('SameSite=Lax');
  }
  return attrs.join('; ');
}

export function buildClearUserAuthCookieHeader(
  req: Request,
  env: NodeJS.ProcessEnv,
  cookiePath = USER_AUTH_COOKIE_PATH
): string {
  return buildUserAuthCookieHeader(
    '',
    0,
    isSecureUserAuthTransport(req, env),
    isCrossSiteUserAuthCookieRequired(req, env),
    cookiePath
  );
}

/**
 * Verifies CSRF defenses for state-changing user auth & self-service API key requests:
 * - Rejects `Origin: null`
 * - Validates `Origin` against allowed origins / trusted host (never wildcard)
 * - In production, requires verifiable `Origin` when Fetch Metadata headers are present
 * - Rejects `sec-fetch-site: cross-site` without a validated allowed `Origin`
 * - Requires `X-Requested-With: veriq-client`
 */
export function verifyUserAuthCsrfRequest(
  req: Request,
  env: NodeJS.ProcessEnv
): boolean {
  const isProd = env.NODE_ENV === 'production';
  const rawOrigin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : undefined;
  const secFetchSite =
    typeof req.headers['sec-fetch-site'] === 'string'
      ? req.headers['sec-fetch-site'].trim().toLowerCase()
      : '';
  const hasFetchMetadata =
    Boolean(secFetchSite) || typeof req.headers['sec-fetch-mode'] === 'string';

  if (rawOrigin !== undefined && (rawOrigin === '' || rawOrigin.toLowerCase() === 'null')) {
    return false;
  }

  if (!rawOrigin && hasFetchMetadata && isProd) {
    return false;
  }

  const trustedHostHeader = getTrustedHostHeader(req);
  const allowedOrigins = resolveAllowedOrigins(env);

  if (rawOrigin) {
    const originOk = isOriginAllowed(rawOrigin, trustedHostHeader || undefined, allowedOrigins, {
      allowLoopback: !isProd,
      allowAnyOrigin: false,
    });
    if (!originOk) {
      return false;
    }
  } else if (secFetchSite === 'cross-site') {
    return false;
  }

  const requestedWith =
    typeof req.headers['x-requested-with'] === 'string'
      ? req.headers['x-requested-with'].trim().toLowerCase()
      : '';

  return requestedWith === EXPECTED_USER_AUTH_CSRF_HEADER;
}

export function resolveClientIp(req: Request): string {
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

export function resolveUserSessionTtlMs(env: NodeJS.ProcessEnv): number {
  const raw = (env.VERIQ_USER_SESSION_TTL_SEC ?? '').trim();
  if (!raw) return USER_SESSION_DEFAULT_TTL_MS;
  const parsedSec = Number(raw);
  if (!Number.isInteger(parsedSec) || parsedSec < 300 || parsedSec > 30 * 24 * 3600) {
    return USER_SESSION_DEFAULT_TTL_MS;
  }
  return parsedSec * 1000;
}

export class UserAuthService {
  public readonly store: UserIdentityStore;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly configuredTtlMs?: number;
  private readonly configuredVerifyTtlMs?: number;
  private readonly configuredResetTtlMs?: number;
  private readonly argon2Options?: Argon2idOptions;
  private readonly notificationSender: UserAuthNotificationSender | null;
  private readonly now: () => number;
  private readonly loginLimiter: ReturnType<typeof createRateLimiter>;
  private readonly registerLimiter: ReturnType<typeof createRateLimiter>;
  private readonly verifyLimiter: ReturnType<typeof createRateLimiter>;
  private readonly resetLimiter: ReturnType<typeof createRateLimiter>;
  private readonly accountLockout: BruteForceTracker;
  private readonly ipLockout: BruteForceTracker;

  constructor(options: UserAuthServiceOptions) {
    this.store = options.store;
    this.getEnv = options.getEnv ?? (() => process.env);
    this.configuredTtlMs = options.sessionTtlMs;
    this.configuredVerifyTtlMs = options.emailVerifyTtlMs;
    this.configuredResetTtlMs = options.passwordResetTtlMs;
    this.argon2Options = options.argon2Options;
    this.notificationSender = options.notificationSender ?? null;
    this.now = options.now ?? (() => Date.now());
    this.loginLimiter = createRateLimiter({
      windowMs: 15 * 60_000,
      maxRequests: options.loginRateLimitMax ?? 20,
    });
    this.registerLimiter = createRateLimiter({
      windowMs: 60 * 60_000,
      maxRequests: options.registerRateLimitMax ?? 10,
    });
    this.verifyLimiter = createRateLimiter({
      windowMs: 60 * 60_000,
      maxRequests: options.verifyRateLimitMax ?? 10,
    });
    this.resetLimiter = createRateLimiter({
      windowMs: 60 * 60_000,
      maxRequests: options.resetRateLimitMax ?? 5,
    });
    const maxAttempts = options.lockoutMaxAttempts ?? 5;
    const windowMs = options.lockoutWindowMs ?? 15 * 60_000;
    const lockoutMs = options.lockoutDurationMs ?? 15 * 60_000;
    this.accountLockout = createBruteForceTracker(maxAttempts, windowMs, lockoutMs);
    this.ipLockout = createBruteForceTracker(maxAttempts * 3, windowMs, lockoutMs);
  }

  private getEmailVerifyTtlMs(): number {
    if (this.configuredVerifyTtlMs !== undefined) return this.configuredVerifyTtlMs;
    const raw = (this.getEnv().VERIQ_EMAIL_VERIFY_TTL_SEC ?? '').trim();
    const sec = Number(raw);
    if (Number.isInteger(sec) && sec >= 300 && sec <= 7 * 24 * 3600) {
      return sec * 1000;
    }
    return EMAIL_VERIFY_DEFAULT_TTL_MS;
  }

  private getPasswordResetTtlMs(): number {
    if (this.configuredResetTtlMs !== undefined) return this.configuredResetTtlMs;
    const raw = (this.getEnv().VERIQ_PASSWORD_RESET_TTL_SEC ?? '').trim();
    const sec = Number(raw);
    if (Number.isInteger(sec) && sec >= 300 && sec <= 24 * 3600) {
      return sec * 1000;
    }
    return PASSWORD_RESET_DEFAULT_TTL_MS;
  }

  private hashWithArgon2id(password: string): string {
    const params = resolveArgon2idParams(this.getEnv(), this.argon2Options);
    return hashUserPasswordArgon2id(password, {
      memoryKiB: params.m,
      iterations: params.t,
      parallelism: params.p,
    });
  }

  public getSessionTtlMs(): number {
    return this.configuredTtlMs ?? resolveUserSessionTtlMs(this.getEnv());
  }

  public verifyCsrfRequest(req: Request): boolean {
    return verifyUserAuthCsrfRequest(req, this.getEnv());
  }

  public setSessionCookie(req: Request, res: Response, rawToken: string, maxAgeSec: number): void {
    const env = this.getEnv();
    res.append(
      'Set-Cookie',
      buildUserAuthCookieHeader(
        rawToken,
        maxAgeSec,
        isSecureUserAuthTransport(req, env),
        isCrossSiteUserAuthCookieRequired(req, env)
      )
    );
  }

  public clearSessionCookie(req: Request, res: Response): void {
    res.append('Set-Cookie', buildClearUserAuthCookieHeader(req, this.getEnv()));
  }

  private tagFailureStage<T>(stage: string, err: T): T {
    if (err && typeof err === 'object' && !(AUTH_FAILURE_STAGE in err)) {
      try {
        Object.defineProperty(err, AUTH_FAILURE_STAGE, {
          value: stage,
          enumerable: false,
          configurable: true,
        });
      } catch {
        // Ignore frozen/non-extensible error objects
      }
    }
    return err;
  }

  public async registerUser(input: {
    email: string;
    password: string;
    displayName: string;
    clientIp?: string;
  }): Promise<UserAuthResult> {
    const clientIp = input.clientIp ?? 'unknown';
    const rateCheck = this.registerLimiter.check(`reg:${clientIp}`, this.now());
    if (!rateCheck.allowed) {
      throw this.tagFailureStage(
        'rate_limit',
        new RateLimitError('Too many registration attempts. Please try again later.', {
          code: 'AUTH_RATE_LIMITED',
          retryAfterSec: rateCheck.retryAfterSec,
        })
      );
    }

    let emailNormalized: string;
    let displayName: string;
    try {
      emailNormalized = normalizeUserEmail(input.email);
      displayName = normalizeDisplayName(input.displayName);
      validateUserPassword(input.password);
    } catch (err) {
      throw this.tagFailureStage('validation', err);
    }

    let passwordHash: string;
    try {
      passwordHash = this.hashWithArgon2id(input.password);
    } catch (err) {
      throw this.tagFailureStage('password_hash', err);
    }

    // Registration creates ONLY the user + session; no organization is auto-created.
    let user: UserRecord;
    try {
      user = await this.store.createUser({
        emailNormalized,
        passwordHash,
        displayName,
        status: 'active',
      });
    } catch (err) {
      throw this.tagFailureStage('user_insert', err);
    }

    const nowMs = this.now();
    const ttlMs = this.getSessionTtlMs();
    const nowIso = new Date(nowMs).toISOString();
    const expiresAtIso = new Date(nowMs + ttlMs).toISOString();
    const rawToken = generateSecureSessionToken();
    const tokenSha256 = hashSessionToken(rawToken);
    let session: UserSessionRecord;
    try {
      session = await this.store.createUserSession({
        userId: user.id,
        tokenSha256,
        nowIso,
        expiresAtIso,
      });
    } catch (err) {
      throw this.tagFailureStage('session_insert', err);
    }

    return {
      user: toPublicUserSummary(user),
      session: toPublicUserSessionSummary(session),
      rawToken,
      maxAgeSec: Math.floor(ttlMs / 1000),
    };
  }

  public async loginUser(input: {
    email: string;
    password: string;
    clientIp?: string;
  }): Promise<UserAuthResult> {
    const clientIp = input.clientIp ?? 'unknown';
    const nowMs = this.now();

    const rateCheck = this.loginLimiter.check(`login:${clientIp}`, nowMs);
    if (!rateCheck.allowed) {
      throw this.tagFailureStage(
        'rate_limit',
        new RateLimitError('Too many login attempts. Please try again later.', {
          code: 'AUTH_RATE_LIMITED',
          retryAfterSec: rateCheck.retryAfterSec,
        })
      );
    }

    const ipLock = this.ipLockout.isLocked(clientIp, nowMs);
    if (ipLock.locked) {
      throw this.tagFailureStage(
        'lockout',
        new RateLimitError('Too many failed login attempts. Please wait and try again.', {
          code: 'AUTH_LOCKED_OUT',
          retryAfterSec: ipLock.retryAfterSec,
        })
      );
    }

    let emailNormalized: string;
    try {
      emailNormalized = normalizeUserEmail(input.email);
    } catch (err) {
      throw this.tagFailureStage('validation', err);
    }

    const accountKey = `acct:${emailNormalized}`;
    const accountLock = this.accountLockout.isLocked(accountKey, nowMs);
    if (accountLock.locked) {
      throw this.tagFailureStage(
        'lockout',
        new RateLimitError('Account login temporarily locked due to repeated failures.', {
          code: 'AUTH_LOCKED_OUT',
          retryAfterSec: accountLock.retryAfterSec,
        })
      );
    }

    const rawPassword = typeof input.password === 'string' ? input.password : '';
    let user: UserRecord | null;
    try {
      user = await this.store.findUserByEmail(emailNormalized);
    } catch (err) {
      throw this.tagFailureStage('user_lookup', err);
    }

    let passwordMatches: boolean;
    try {
      passwordMatches = verifyUserPassword(rawPassword, user?.passwordHash ?? null);
    } catch (err) {
      throw this.tagFailureStage('password_verify', err);
    }

    if (!user || !passwordMatches) {
      this.accountLockout.recordFailure(accountKey, nowMs);
      this.ipLockout.recordFailure(clientIp, nowMs);
      throw this.tagFailureStage(
        'password_verify',
        new AuthenticationError('Invalid email or password.', {
          code: 'INVALID_CREDENTIALS',
        })
      );
    }

    // Only reveal inactive account status AFTER the password has been verified
    if (user.status !== 'active') {
      throw this.tagFailureStage(
        'account_status',
        new ForbiddenError('This user account is not active.', {
          code: 'ACCOUNT_INACTIVE',
        })
      );
    }

    this.accountLockout.clear(accountKey);
    this.ipLockout.clear(clientIp);

    const ttlMs = this.getSessionTtlMs();
    const nowIso = new Date(nowMs).toISOString();
    const expiresAtIso = new Date(nowMs + ttlMs).toISOString();
    // Always mint a fresh session token on login (prevents session fixation)
    const rawToken = generateSecureSessionToken();
    const tokenSha256 = hashSessionToken(rawToken);
    let session: UserSessionRecord;
    try {
      session = await this.store.createUserSession({
        userId: user.id,
        tokenSha256,
        nowIso,
        expiresAtIso,
      });
    } catch (err) {
      throw this.tagFailureStage('session_insert', err);
    }

    try {
      await this.store.updateUserLastLoginAt(user.id, nowIso);
    } catch (err) {
      throw this.tagFailureStage('last_login_update', err);
    }

    return {
      user: toPublicUserSummary({ ...user, lastLoginAt: nowIso, updatedAt: nowIso }),
      session: toPublicUserSessionSummary(session),
      rawToken,
      maxAgeSec: Math.floor(ttlMs / 1000),
    };
  }

  public async logoutUser(req: Request): Promise<{ revoked: boolean }> {
    const parsed = extractUserAuthCookie(req.headers.cookie);
    if (!parsed.present || parsed.ambiguous || !parsed.token) {
      return { revoked: false };
    }
    if (!isValidSessionTokenFormat(parsed.token)) {
      return { revoked: false };
    }
    const tokenSha256 = hashSessionToken(parsed.token);
    const revoked = await this.store.revokeUserSessionByTokenHash(
      tokenSha256,
      new Date(this.now()).toISOString()
    );
    return { revoked };
  }

  public async validateRequestSession(
    req: Request,
    options?: { touch?: boolean }
  ): Promise<UserSessionValidationResult> {
    const parsed = extractUserAuthCookie(req.headers.cookie);
    if (!parsed.present) {
      return { valid: false, status: 'missing', user: null, session: null, rawToken: null };
    }
    if (parsed.ambiguous || !parsed.token) {
      return { valid: false, status: 'ambiguous', user: null, session: null, rawToken: null };
    }
    if (!isValidSessionTokenFormat(parsed.token)) {
      return { valid: false, status: 'invalid', user: null, session: null, rawToken: null };
    }

    const tokenSha256 = hashSessionToken(parsed.token);
    const found = await this.store.findSessionWithUserByTokenHash(tokenSha256);
    if (!found) {
      return { valid: false, status: 'invalid', user: null, session: null, rawToken: null };
    }
    if (found.session.revokedAt) {
      return {
        valid: false,
        status: 'revoked',
        user: null,
        session: null,
        rawToken: null,
      };
    }

    const nowMs = this.now();
    const expiresMs = Date.parse(found.session.expiresAt);
    if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) {
      return {
        valid: false,
        status: 'expired',
        user: null,
        session: null,
        rawToken: null,
      };
    }

    if (found.user.status !== 'active') {
      return {
        valid: false,
        status: 'account_inactive',
        user: found.user,
        session: found.session,
        rawToken: null,
      };
    }

    if (options?.touch !== false) {
      const lastSeenMs = Date.parse(found.session.lastSeenAt);
      if (!Number.isFinite(lastSeenMs) || nowMs - lastSeenMs >= USER_SESSION_TOUCH_INTERVAL_MS) {
        const nowIso = new Date(nowMs).toISOString();
        await this.store.touchUserSessionLastSeenAt(found.session.id, nowIso);
        found.session = { ...found.session, lastSeenAt: nowIso };
      }
    }

    return {
      valid: true,
      status: 'active',
      user: found.user,
      session: found.session,
      rawToken: parsed.token,
    };
  }

  public async rotateUserSession(
    oldSession: UserSessionRecord
  ): Promise<{ session: PublicUserSessionSummary; rawToken: string; maxAgeSec: number }> {
    const nowMs = this.now();
    const ttlMs = this.getSessionTtlMs();
    const nowIso = new Date(nowMs).toISOString();
    const expiresAtIso = new Date(nowMs + ttlMs).toISOString();
    const rawToken = generateSecureSessionToken();
    const tokenSha256 = hashSessionToken(rawToken);
    const rotated = await this.store.rotateUserSession(oldSession.id, {
      userId: oldSession.userId,
      tokenSha256,
      nowIso,
      expiresAtIso,
    });
    return {
      session: toPublicUserSessionSummary(rotated),
      rawToken,
      maxAgeSec: Math.floor(ttlMs / 1000),
    };
  }

  public async updateProfileDisplayName(
    userId: string,
    displayName: string
  ): Promise<PublicUserSummary> {
    const cleanName = normalizeDisplayName(displayName);
    const updated = await this.store.updateUserDisplayName(
      userId,
      cleanName,
      new Date(this.now()).toISOString()
    );
    return toPublicUserSummary(updated);
  }

  public async listActiveSessionsForUser(
    userId: string,
    currentSessionId?: string
  ): Promise<Array<PublicUserSessionSummary & { isCurrent: boolean }>> {
    const nowIso = new Date(this.now()).toISOString();
    const sessions = await this.store.listActiveUserSessions(userId, nowIso);
    return sessions.map((session) => ({
      ...toPublicUserSessionSummary(session),
      isCurrent: Boolean(currentSessionId && session.id === currentSessionId),
    }));
  }

  public async revokeUserSessionForUser(
    userId: string,
    sessionId: string
  ): Promise<boolean> {
    return this.store.revokeUserSessionForUser(
      userId,
      sessionId,
      new Date(this.now()).toISOString()
    );
  }

  public async revokeOtherUserSessions(
    userId: string,
    keepSessionId: string
  ): Promise<{ revokedCount: number }> {
    const revokedCount = await this.store.revokeOtherUserSessions(
      userId,
      keepSessionId,
      new Date(this.now()).toISOString()
    );
    return { revokedCount };
  }

  /**
   * Service-layer password change (revokes all other active sessions for this user).
   * Intentionally kept off the HTTP surface until a dedicated password-change UX/email
   * verification flow is authorized.
   */
  public async changePassword(input: {
    userId: string;
    currentPassword: string;
    newPassword: string;
    keepSessionId?: string | null;
  }): Promise<void> {
    const user = await this.store.findUserById(input.userId);
    if (!user) {
      throw new AuthenticationError('Authentication required.', {
        code: 'UNAUTHENTICATED',
      });
    }
    if (user.status !== 'active') {
      throw new ForbiddenError('This user account is not active.', {
        code: 'ACCOUNT_INACTIVE',
      });
    }
    if (!verifyUserPassword(input.currentPassword, user.passwordHash)) {
      throw new AuthenticationError('Current password is incorrect.', {
        code: 'INVALID_CREDENTIALS',
      });
    }
    validateUserPassword(input.newPassword);
    const newHash = this.hashWithArgon2id(input.newPassword);
    await this.store.updateUserPasswordHash(user.id, newHash, {
      revokeOtherThanSessionId: input.keepSessionId ?? null,
      nowIso: new Date(this.now()).toISOString(),
    });
  }

  /**
   * Issues a single-use, expiring email verification token (SHA-256 digest only in DB).
   * Always returns `{ accepted: true }` regardless of account existence to prevent
   * account enumeration. Never logs or returns the raw token.
   */
  public async requestEmailVerification(input: {
    email: string;
    clientIp?: string;
  }): Promise<{ accepted: true }> {
    const clientIp = input.clientIp ?? 'unknown';
    const nowMs = this.now();
    const rateCheck = this.verifyLimiter.check(`verify:${clientIp}`, nowMs);
    if (!rateCheck.allowed) {
      throw new RateLimitError('Too many verification requests. Please try again later.', {
        code: 'AUTH_RATE_LIMITED',
        retryAfterSec: rateCheck.retryAfterSec,
      });
    }
    const emailNormalized = normalizeUserEmail(input.email);
    const user = await this.store.findUserByEmail(emailNormalized);
    if (!user || user.status !== 'active' || user.emailVerifiedAt) {
      return { accepted: true };
    }
    const rawToken = generateSecureSessionToken();
    const tokenSha256 = hashSessionToken(rawToken);
    const nowIso = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + this.getEmailVerifyTtlMs()).toISOString();
    await this.store.createAuthToken({
      userId: user.id,
      purpose: 'email_verification',
      tokenSha256,
      expiresAtIso: expiresAt,
      revokeExisting: true,
      nowIso,
    });
    if (this.notificationSender?.sendEmailVerification) {
      try {
        await this.notificationSender.sendEmailVerification({
          userId: user.id,
          email: user.emailNormalized,
          displayName: user.displayName,
          token: rawToken,
          expiresAt,
        });
      } catch {
        // Notification failures must not reveal account existence or leak tokens
      }
    }
    return { accepted: true };
  }

  /**
   * Verifies and atomically consumes a single-use email verification token.
   */
  public async confirmEmailVerification(input: {
    token: string;
    clientIp?: string;
  }): Promise<{ verified: true; user: PublicUserSummary }> {
    const clientIp = input.clientIp ?? 'unknown';
    const nowMs = this.now();
    const rateCheck = this.verifyLimiter.check(`verify-confirm:${clientIp}`, nowMs);
    if (!rateCheck.allowed) {
      throw new RateLimitError('Too many verification attempts. Please try again later.', {
        code: 'AUTH_RATE_LIMITED',
        retryAfterSec: rateCheck.retryAfterSec,
      });
    }
    if (!isValidSessionTokenFormat(input.token)) {
      throw new ValidationError('Invalid or expired verification token.', {
        code: 'INVALID_OR_EXPIRED_TOKEN',
      });
    }
    const nowIso = new Date(nowMs).toISOString();
    const consumed = await this.store.consumeAuthToken({
      tokenSha256: hashSessionToken(input.token),
      purpose: 'email_verification',
      nowIso,
    });
    if (!consumed || consumed.user.status !== 'active') {
      throw new ValidationError('Invalid or expired verification token.', {
        code: 'INVALID_OR_EXPIRED_TOKEN',
      });
    }
    const verifiedUser = await this.store.markUserEmailVerified(consumed.user.id, nowIso);
    return { verified: true, user: toPublicUserSummary(verifiedUser) };
  }

  /**
   * Issues a single-use, expiring password reset token (SHA-256 digest only in DB).
   * Always returns `{ accepted: true }` regardless of account existence to prevent
   * account enumeration. Never logs or returns the raw token.
   */
  public async requestPasswordReset(input: {
    email: string;
    clientIp?: string;
  }): Promise<{ accepted: true }> {
    const clientIp = input.clientIp ?? 'unknown';
    const nowMs = this.now();
    const rateCheck = this.resetLimiter.check(`reset:${clientIp}`, nowMs);
    if (!rateCheck.allowed) {
      throw new RateLimitError('Too many password reset requests. Please try again later.', {
        code: 'AUTH_RATE_LIMITED',
        retryAfterSec: rateCheck.retryAfterSec,
      });
    }
    const emailNormalized = normalizeUserEmail(input.email);
    const user = await this.store.findUserByEmail(emailNormalized);
    if (!user || user.status !== 'active') {
      return { accepted: true };
    }
    const rawToken = generateSecureSessionToken();
    const tokenSha256 = hashSessionToken(rawToken);
    const nowIso = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + this.getPasswordResetTtlMs()).toISOString();
    await this.store.createAuthToken({
      userId: user.id,
      purpose: 'password_reset',
      tokenSha256,
      expiresAtIso: expiresAt,
      revokeExisting: true,
      nowIso,
    });
    if (this.notificationSender?.sendPasswordReset) {
      try {
        await this.notificationSender.sendPasswordReset({
          userId: user.id,
          email: user.emailNormalized,
          displayName: user.displayName,
          token: rawToken,
          expiresAt,
        });
      } catch {
        // Notification failures must not reveal account existence or leak tokens
      }
    }
    return { accepted: true };
  }

  /**
   * Atomically consumes a single-use, unexpired password reset token, updates the
   * user password using Argon2id, and revokes all active user sessions.
   */
  public async confirmPasswordReset(input: {
    token: string;
    newPassword: string;
    clientIp?: string;
  }): Promise<{ reset: true }> {
    const clientIp = input.clientIp ?? 'unknown';
    const nowMs = this.now();
    const rateCheck = this.resetLimiter.check(`reset-confirm:${clientIp}`, nowMs);
    if (!rateCheck.allowed) {
      throw new RateLimitError('Too many password reset attempts. Please try again later.', {
        code: 'AUTH_RATE_LIMITED',
        retryAfterSec: rateCheck.retryAfterSec,
      });
    }
    if (!isValidSessionTokenFormat(input.token)) {
      throw new ValidationError('Invalid or expired password reset token.', {
        code: 'INVALID_OR_EXPIRED_TOKEN',
      });
    }
    validateUserPassword(input.newPassword);
    const newPasswordHash = this.hashWithArgon2id(input.newPassword);
    const updatedUser = await this.store.consumePasswordResetTokenAndUpdatePassword({
      tokenSha256: hashSessionToken(input.token),
      newPasswordHash,
      nowIso: new Date(nowMs).toISOString(),
    });
    if (!updatedUser) {
      throw new ValidationError('Invalid or expired password reset token.', {
        code: 'INVALID_OR_EXPIRED_TOKEN',
      });
    }
    return { reset: true };
  }

  /**
   * Links a server-verified anonymous history session ID to the authenticated user.
   * Rejects cross-user claims with 409 Conflict; preserves existing anonymous history rows.
   */
  public async claimHistorySessionForUser(
    userId: string,
    anonymousSessionId: string
  ) {
    return this.store.linkHistorySessionToUser({
      sessionId: anonymousSessionId,
      userId,
      source: 'session_claim',
      linkedAtIso: new Date(this.now()).toISOString(),
    });
  }

  public async listHistorySessionsForUser(userId: string) {
    return this.store.listHistorySessionsForUser(userId);
  }

  public async getHistorySessionOwnerUserId(sessionId: string): Promise<string | null> {
    return this.store.getHistorySessionOwnerUserId(sessionId);
  }

  /**
   * Atomically suspends or disables a user account, revokes all active user sessions,
   * and immediately revokes all active/rotating API credentials owned by that user.
   */
  public async suspendUser(
    userId: string,
    status: Exclude<UserAccountStatus, 'active'>,
    reason: string
  ): Promise<{ revokedSessions: number; revokedCredentials: number }> {
    return this.store.suspendUserAndRevokeAccess(
      userId,
      status,
      reason,
      new Date(this.now()).toISOString()
    );
  }

  public requireUserAuth = async (
    req: Request,
    res: Response,
    next: NextFunction
  ): Promise<void> => {
    try {
      const result = await this.validateRequestSession(req);
      if (!result.valid || !result.user || !result.session || !result.rawToken) {
        if (result.status === 'account_inactive') {
          this.clearSessionCookie(req, res);
          sendError(
            res,
            new ForbiddenError('This user account is not active.', {
              code: 'ACCOUNT_INACTIVE',
            }),
            { req }
          );
          return;
        }
        const codeMap: Record<string, string> = {
          missing: 'UNAUTHENTICATED',
          ambiguous: 'INVALID_SESSION',
          invalid: 'INVALID_SESSION',
          expired: 'SESSION_EXPIRED',
          revoked: 'SESSION_REVOKED',
        };
        sendError(
          res,
          new AuthenticationError('Registered user authentication is required.', {
            code: codeMap[result.status] ?? 'UNAUTHENTICATED',
          }),
          { req }
        );
        return;
      }

      req.userAuth = {
        user: result.user,
        session: result.session,
        rawToken: result.rawToken,
      };
      next();
    } catch (err) {
      const apiError = classifyError(err);
      const pgDiag = getSanitizedPgDiagnostics(err);
      const rawEndpoint = `${req.baseUrl || ''}${req.path || ''}`.split('?')[0] || '/api';
      const safeEndpoint = rawEndpoint.replace(
        /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi,
        ':id'
      );
      const correlationId = getRequestContext(req)?.correlationId;
      logStructured(apiError.statusCode >= 500 ? 'error' : 'warn', 'account.auth.middleware_failed', 'User authentication middleware failed.', {
        context: {
          endpoint: safeEndpoint,
          method: req.method,
          stage: 'session_validate',
          errorCode: apiError.code,
          statusCode: apiError.statusCode,
          ...(pgDiag.code ? { pgCode: pgDiag.code } : {}),
          ...(pgDiag.constraint ? { constraint: pgDiag.constraint } : {}),
          ...(pgDiag.table ? { table: pgDiag.table } : {}),
          ...(pgDiag.detail ? { pgDetail: pgDiag.detail } : {}),
          storageBackend: this.store.backend,
          ...(correlationId ? { correlationId } : {}),
        },
      });
      sendError(res, err, { req });
    }
  };

  public requireCsrf = (req: Request, res: Response, next: NextFunction): void => {
    if (!this.verifyCsrfRequest(req)) {
      sendError(
        res,
        new ForbiddenError('Request failed CSRF origin validation.', {
          code: 'CSRF_VALIDATION_FAILED',
        }),
        { req }
      );
      return;
    }
    next();
  };
}

export function createUserAuthService(options: UserAuthServiceOptions): UserAuthService {
  return new UserAuthService(options);
}
