import crypto from 'node:crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import { SignJWT, jwtVerify } from 'jose';
import { z } from 'zod';
import {
  DatabaseNotConfiguredError,
  sanitizeAuditActor,
  sanitizeAuditTargetId,
  type Phase2Store,
} from './phase2Db.js';
import { sanitizeError } from './redaction.js';
import { createRateLimiter, validateSecurityEnvironment } from './security.js';

export type AdminRole = 'crawler_admin';

export interface AuthenticatedAdmin {
  username: string;
  role: AdminRole;
  jti: string;
  exp: number;
}

declare module 'express-serve-static-core' {
  interface Request {
    admin?: AuthenticatedAdmin;
  }
}

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
const DUMMY_SALT = '00112233445566778899aabbccddeeff';
const DUMMY_HASH = '0'.repeat(128);

export function hashAdminPassword(password: string): string {
  if (!password || password.length < 12) {
    throw new Error('Admin password must be at least 12 characters long.');
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
  return `scrypt$${salt}$${derived.toString('hex')}`;
}

export function verifyAdminPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') {
    crypto.scryptSync(password, DUMMY_SALT, SCRYPT_KEYLEN, {
      N: SCRYPT_N,
      r: SCRYPT_R,
      p: SCRYPT_P,
    });
    return false;
  }
  const [, saltHex, hashHex] = parts;
  if (!/^[0-9a-f]+$/i.test(saltHex) || !/^[0-9a-f]+$/i.test(hashHex)) {
    return false;
  }
  const expectedBuf = Buffer.from(hashHex, 'hex');
  const actualBuf = crypto.scryptSync(password, saltHex, expectedBuf.length, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
  if (actualBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  const maxLen = Math.max(bufA.length, bufB.length, 1);
  const paddedA = Buffer.alloc(maxLen);
  const paddedB = Buffer.alloc(maxLen);
  bufA.copy(paddedA);
  bufB.copy(paddedB);
  return crypto.timingSafeEqual(paddedA, paddedB) && bufA.length === bufB.length;
}

const LoginSchema = z
  .object({
    username: z.string().trim().min(1).max(64),
    password: z.string().min(1).max(256),
  })
  .strict();

export interface BruteForceTracker {
  isLocked(key: string, now?: number): { locked: boolean; retryAfterSec: number };
  recordFailure(key: string, now?: number): { lockedNow: boolean; retryAfterSec: number };
  clear(key: string): void;
}

export function createBruteForceTracker(
  maxAttempts = 5,
  windowMs = 15 * 60_000,
  lockoutMs = 15 * 60_000
): BruteForceTracker {
  const state = new Map<string, { attempts: number[]; lockedUntil: number }>();

  return {
    isLocked(key: string, now = Date.now()) {
      const entry = state.get(key);
      if (!entry) return { locked: false, retryAfterSec: 0 };
      if (entry.lockedUntil > now) {
        return {
          locked: true,
          retryAfterSec: Math.max(1, Math.ceil((entry.lockedUntil - now) / 1000)),
        };
      }
      if (entry.lockedUntil > 0 && entry.lockedUntil <= now) {
        state.delete(key);
      }
      return { locked: false, retryAfterSec: 0 };
    },
    recordFailure(key: string, now = Date.now()) {
      const cutoff = now - windowMs;
      const prev = state.get(key) ?? { attempts: [], lockedUntil: 0 };
      const fresh = prev.attempts.filter((t) => t > cutoff);
      fresh.push(now);
      let lockedUntil = prev.lockedUntil;
      if (fresh.length >= maxAttempts) {
        lockedUntil = now + lockoutMs;
      }
      state.set(key, { attempts: fresh, lockedUntil });
      if (state.size > 5000) {
        const firstKey = state.keys().next().value;
        if (firstKey !== undefined) state.delete(firstKey);
      }
      return {
        lockedNow: lockedUntil > now,
        retryAfterSec: lockedUntil > now ? Math.max(1, Math.ceil((lockedUntil - now) / 1000)) : 0,
      };
    },
    clear(key: string) {
      state.delete(key);
    },
  };
}

export async function signAdminToken(
  username: string,
  role: AdminRole,
  secret: string,
  expiresInSec: number
): Promise<{ token: string; jti: string; expiresAtIso: string }> {
  const jti = crypto.randomUUID();
  const boundedSec = Math.min(Math.max(expiresInSec, 60), 3600);
  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = nowSec + boundedSec;
  const key = new TextEncoder().encode(secret);

  const token = await new SignJWT({ role })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setSubject(username)
    .setJti(jti)
    .setIssuer('veriq-api')
    .setAudience('veriq-admin')
    .setIssuedAt(nowSec)
    .setExpirationTime(expSec)
    .sign(key);

  return {
    token,
    jti,
    expiresAtIso: new Date(expSec * 1000).toISOString(),
  };
}

export async function verifyAdminToken(
  token: string,
  secret: string
): Promise<AuthenticatedAdmin> {
  const key = new TextEncoder().encode(secret);
  const { payload } = await jwtVerify(token, key, {
    algorithms: ['HS256'],
    issuer: 'veriq-api',
    audience: 'veriq-admin',
  });

  if (
    typeof payload.sub !== 'string' ||
    !payload.sub ||
    typeof payload.jti !== 'string' ||
    !payload.jti ||
    typeof payload.role !== 'string' ||
    typeof payload.exp !== 'number'
  ) {
    throw new Error('INVALID_TOKEN_CLAIMS');
  }

  return {
    username: payload.sub,
    role: payload.role as AdminRole,
    jti: payload.jti,
    exp: payload.exp,
  };
}

export function getClientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

async function safeAudit(
  store: Phase2Store,
  entry: Parameters<Phase2Store['appendAuditLog']>[0]
): Promise<void> {
  try {
    await store.appendAuditLog(entry);
  } catch {
    // Do not mask authentication HTTP status responses if audit storage is temporarily unavailable.
  }
}

export function createAuthMiddleware(
  store: Phase2Store,
  getEnv: () => NodeJS.ProcessEnv = () => process.env
) {
  const authenticateAdmin = async (
    req: Request,
    res: Response,
    next: NextFunction
  ): Promise<void> => {
    const env = getEnv();
    const secStatus = validateSecurityEnvironment({ ...env, STRICT_ENV_VALIDATION: 'false' });
    if (!secStatus.adminAuthConfigured) {
      res.status(503).json({
        code: 'ADMIN_AUTH_NOT_CONFIGURED',
        message: 'Admin authentication is not configured on the server.',
      });
      return;
    }

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      await safeAudit(store, {
        eventType: 'unauthorized_access_attempt',
        actor: 'anonymous',
        ipAddress: getClientIp(req),
        targetType: 'route',
        targetId: sanitizeAuditTargetId(req.originalUrl, 'route'),
        status: 'blocked',
        detail: 'Missing Bearer token',
      });
      res.status(401).json({
        code: 'UNAUTHORIZED',
        message: 'Authentication required.',
      });
      return;
    }

    const token = authHeader.slice(7).trim();
    if (!token || token.length > 4096) {
      res.status(401).json({
        code: 'UNAUTHORIZED',
        message: 'Invalid authentication token.',
      });
      return;
    }

    try {
      const admin = await verifyAdminToken(token, env.JWT_SECRET!);
      let revoked = false;
      try {
        revoked = await store.isTokenRevoked(admin.jti);
      } catch (dbErr) {
        if (dbErr instanceof DatabaseNotConfiguredError) {
          res.status(503).json({
            code: 'DATABASE_NOT_CONFIGURED',
            message: 'PostgreSQL database is not configured.',
          });
          return;
        }
        res.status(503).json({
          code: 'AUTH_STORAGE_UNAVAILABLE',
          message: 'Session revocation check is temporarily unavailable.',
        });
        return;
      }

      if (revoked) {
        await safeAudit(store, {
          eventType: 'revoked_token_attempt',
          actor: sanitizeAuditActor(admin.username),
          role: admin.role,
          ipAddress: getClientIp(req),
          targetType: 'route',
          targetId: sanitizeAuditTargetId(req.originalUrl, 'route'),
          status: 'blocked',
          detail: 'Attempted use of revoked session token',
        });
        res.status(401).json({
          code: 'TOKEN_REVOKED',
          message: 'Session has been invalidated. Please sign in again.',
        });
        return;
      }

      req.admin = admin;
      next();
    } catch {
      await safeAudit(store, {
        eventType: 'unauthorized_access_attempt',
        actor: 'anonymous',
        ipAddress: getClientIp(req),
        targetType: 'route',
        targetId: sanitizeAuditTargetId(req.originalUrl, 'route'),
        status: 'blocked',
        detail: 'Invalid or expired JWT',
      });
      res.status(401).json({
        code: 'INVALID_TOKEN',
        message: 'Invalid or expired authentication token.',
      });
    }
  };

  const requireRole = (expectedRole: AdminRole) => {
    return (req: Request, res: Response, next: NextFunction): void => {
      if (!req.admin || req.admin.role !== expectedRole) {
        void safeAudit(store, {
          eventType: 'forbidden_role_attempt',
          actor: sanitizeAuditActor(req.admin?.username),
          role: req.admin?.role ?? null,
          ipAddress: getClientIp(req),
          targetType: 'route',
          targetId: sanitizeAuditTargetId(req.originalUrl, 'route'),
          status: 'blocked',
          detail: `Required role=${expectedRole}`,
        });
        res.status(403).json({
          code: 'FORBIDDEN_ROLE',
          message: 'Insufficient permissions for this administrative operation.',
        });
        return;
      }
      next();
    };
  };

  return { authenticateAdmin, requireRole };
}

export function createAdminAuthRouter(
  store: Phase2Store,
  options?: {
    getEnv?: () => NodeJS.ProcessEnv;
    loginRateLimitMax?: number;
    lockoutMaxAttempts?: number;
    signTokenFn?: typeof signAdminToken;
  }
) {
  const router = express.Router();
  const getEnv = options?.getEnv ?? (() => process.env);
  const signToken = options?.signTokenFn ?? signAdminToken;
  const loginLimiter = createRateLimiter({
    windowMs: 15 * 60_000,
    maxRequests: options?.loginRateLimitMax ?? 10,
  });
  const bruteForce = createBruteForceTracker(options?.lockoutMaxAttempts ?? 5);
  const { authenticateAdmin, requireRole } = createAuthMiddleware(store, getEnv);

  router.post(
    '/login',
    (req, res, next) => loginLimiter.middleware(req, res, next),
    async (req, res) => {
      const env = getEnv();
      const secStatus = validateSecurityEnvironment({ ...env, STRICT_ENV_VALIDATION: 'false' });
      if (!secStatus.adminAuthConfigured) {
        res.status(503).json({
          code: 'ADMIN_AUTH_NOT_CONFIGURED',
          message: 'Admin authentication is not configured on the server.',
        });
        return;
      }

      const parsed = LoginSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          code: 'INVALID_REQUEST',
          message: 'Username and password are required.',
        });
        return;
      }

      const ip = getClientIp(req);
      const { username, password } = parsed.data;
      const safeActor = sanitizeAuditActor(username);

      try {
        const lockKey = `${ip}:${username.toLowerCase()}`;
        const lockState = bruteForce.isLocked(lockKey);
        if (lockState.locked) {
          res.setHeader('Retry-After', String(lockState.retryAfterSec));
          await safeAudit(store, {
            eventType: 'admin_login_locked',
            actor: safeActor,
            ipAddress: ip,
            status: 'blocked',
            detail: 'Account/IP temporarily locked after repeated failures',
          });
          res.status(429).json({
            code: 'AUTH_LOCKED_OUT',
            message: 'Too many failed login attempts. Please wait before trying again.',
          });
          return;
        }

        const expectedUsername = env.ADMIN_USERNAME!.trim();
        const expectedHash = env.ADMIN_PASSWORD_HASH!.trim();
        const userMatches = timingSafeStringEqual(username, expectedUsername);
        const passMatches = verifyAdminPassword(password, userMatches ? expectedHash : `scrypt$${DUMMY_SALT}$${DUMMY_HASH}`);

        if (!userMatches || !passMatches) {
          const failRes = bruteForce.recordFailure(lockKey);
          await safeAudit(store, {
            eventType: 'admin_login_failed',
            actor: sanitizeAuditActor(userMatches ? expectedUsername : username),
            ipAddress: ip,
            status: failRes.lockedNow ? 'blocked' : 'failure',
            detail: failRes.lockedNow ? 'Locked after max failed login attempts' : 'Invalid credentials',
          });
          if (failRes.lockedNow) {
            res.setHeader('Retry-After', String(failRes.retryAfterSec));
            res.status(429).json({
              code: 'AUTH_LOCKED_OUT',
              message: 'Too many failed login attempts. Please wait before trying again.',
            });
            return;
          }
          res.status(401).json({
            code: 'INVALID_CREDENTIALS',
            message: 'Invalid username or password.',
          });
          return;
        }

        bruteForce.clear(lockKey);
        const issued = await signToken(
          expectedUsername,
          'crawler_admin',
          env.JWT_SECRET!,
          secStatus.jwtExpiresInSec
        );
        await safeAudit(store, {
          eventType: 'admin_login_success',
          actor: sanitizeAuditActor(expectedUsername),
          role: 'crawler_admin',
          ipAddress: ip,
          status: 'success',
          detail: `jti=${issued.jti}`,
        });

        res.json({
          token: issued.token,
          tokenType: 'Bearer',
          expiresInSec: secStatus.jwtExpiresInSec,
          expiresAt: issued.expiresAtIso,
          admin: {
            username: expectedUsername,
            role: 'crawler_admin',
          },
        });
      } catch (err) {
        if (!res.headersSent) {
          await safeAudit(store, {
            eventType: 'admin_login_error',
            actor: safeActor,
            ipAddress: ip,
            status: 'failure',
            detail: sanitizeError(err, { maxLength: 300 }),
          });
          res.status(500).json({
            code: 'AUTH_LOGIN_FAILED',
            message: 'Authentication service failed to issue a session token.',
          });
        }
      }
    }
  );

  router.post(
    '/logout',
    authenticateAdmin,
    requireRole('crawler_admin'),
    async (req, res) => {
      const admin = req.admin!;
      const expIso = new Date(admin.exp * 1000).toISOString();
      try {
        await store.revokeToken(admin.jti, expIso);
      } catch (err) {
        if (err instanceof DatabaseNotConfiguredError) {
          res.status(503).json({
            code: 'DATABASE_NOT_CONFIGURED',
            message: 'PostgreSQL database is not configured.',
          });
          return;
        }
        res.status(503).json({
          code: 'AUTH_STORAGE_UNAVAILABLE',
          message: 'Failed to persist session revocation.',
        });
        return;
      }
      await safeAudit(store, {
        eventType: 'admin_logout',
        actor: sanitizeAuditActor(admin.username),
        role: admin.role,
        ipAddress: getClientIp(req),
        status: 'success',
        detail: `Revoked jti=${admin.jti}`,
      });
      res.json({ ok: true, message: 'Admin session invalidated.' });
    }
  );

  router.get(
    '/me',
    authenticateAdmin,
    requireRole('crawler_admin'),
    (req, res) => {
      const admin = req.admin!;
      res.json({
        username: admin.username,
        role: admin.role,
        expiresAt: new Date(admin.exp * 1000).toISOString(),
      });
    }
  );

  router.use((_req, res) => {
    res.status(404).json({
      code: 'ADMIN_AUTH_ENDPOINT_NOT_FOUND',
      message: 'This admin authentication endpoint does not exist.',
    });
  });

  return router;
}
