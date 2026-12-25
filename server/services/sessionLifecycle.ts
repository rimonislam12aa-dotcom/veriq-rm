import type { Request, Response } from 'express';
import {
  resolveHistoryAbsoluteLifetimeMs,
  resolveHistorySessionTtlMs,
  type ClientSessionRecord,
  type HistoryBackend,
  type HistoryStore,
} from '../historyStore.js';
import {
  DatabaseNotConfiguredError,
  sanitizeAuditActor,
  sanitizeAuditIpAddress,
  sanitizeAuditTargetId,
  type Phase2Store,
} from '../phase2Db.js';
import { redactSensitiveText } from '../redaction.js';
import {
  createRateLimiter,
  isAiStudioPreviewRequest,
  isOriginAllowed,
  resolveAllowedOrigins,
  validateHostHeaderValue,
} from '../security.js';
import {
  AuditService,
  createAuditService,
} from './auditService.js';
import type { EventService } from './eventService.js';
import {
  IdentityResolutionError,
  createIdentityService,
  type IdentityKind,
  type IdentityService,
  type ResolvedIdentity,
} from './identityService.js';
import { isValidUuid } from './idGenerator.js';
import {
  generateSecureSessionToken,
  hashSessionToken,
  isValidSessionTokenFormat,
} from './sessionToken.js';

export const HISTORY_SESSION_COOKIE_NAME = 'veriq_history_sid';
export const HISTORY_COOKIE_PATH = '/api';
export const HISTORY_LEGACY_COOKIE_PATH = '/api/history';
export const EXPECTED_HISTORY_CSRF_HEADER = 'veriq-client';

export type SessionStatus = 'active' | 'rotated' | 'expired' | 'revoked';

export type SessionLifecycleAuditEventType =
  | 'session_created'
  | 'session_rotated'
  | 'session_expired'
  | 'session_revoked'
  | 'identity_association_changed';

export interface SessionAuditEvent {
  eventType: SessionLifecycleAuditEventType;
  actor: string;
  sessionId: string | null;
  identityId: string | null;
  ipAddress: string | null;
  status: 'success' | 'failure' | 'blocked';
  detail: string;
  timestamp: string;
}

export interface SessionMetadata {
  deviceLabel: string | null;
  transport: 'https' | 'http';
  status: SessionStatus;
  rotationCount: number;
}

export interface PublicSessionSummary {
  sessionId: string;
  identityId: string;
  identityKind: IdentityKind;
  status: SessionStatus;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  isCurrent: boolean;
  deviceLabel: string | null;
  transport: 'https' | 'http';
  multiDeviceSupported: boolean;
}

/**
 * Clean abstraction for future multi-device session lookup once registered accounts
 * and identity-indexed session tables exist. In the current anonymous schema, callers
 * see only their own cryptographically verified session.
 */
export interface IdentitySessionIndex {
  listSessionIdsForIdentity(identity: ResolvedIdentity): Promise<string[]>;
  onSessionCreated?(identity: ResolvedIdentity, session: ClientSessionRecord): Promise<void>;
  onSessionRevoked?(sessionId: string): Promise<void>;
}

export interface ParsedHistoryCookie {
  token: string | null;
  present: boolean;
  ambiguous: boolean;
}

export class SessionLifecycleError extends Error {
  public readonly code: string;
  public readonly status: number;

  constructor(code: string, message: string, status = 400) {
    super(message);
    this.name = 'SessionLifecycleError';
    this.code = code;
    this.status = status;
  }
}

export function extractHistorySessionCookie(
  cookieHeader: string | undefined
): ParsedHistoryCookie {
  if (!cookieHeader || typeof cookieHeader !== 'string') {
    return { token: null, present: false, ambiguous: false };
  }
  const matches: string[] = [];
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    if (key !== HISTORY_SESSION_COOKIE_NAME) continue;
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

export function isSecureHistoryTransport(req: Request, env: NodeJS.ProcessEnv): boolean {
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

export function isCrossSiteHistoryCookieRequired(
  req: Request,
  env: NodeJS.ProcessEnv
): boolean {
  if (env.ALLOW_CROSS_SITE_HISTORY_COOKIE === 'true') return true;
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

export function buildSessionCookieHeader(
  token: string,
  maxAgeSec: number,
  secure: boolean,
  crossSite: boolean,
  cookiePath = HISTORY_COOKIE_PATH
): string {
  const safeMaxAge = Math.max(0, Math.floor(maxAgeSec));
  const attrs = [
    `${HISTORY_SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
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

export function buildClearSessionCookieHeader(
  req: Request,
  env: NodeJS.ProcessEnv,
  cookiePath = HISTORY_COOKIE_PATH
): string {
  return buildSessionCookieHeader(
    '',
    0,
    isSecureHistoryTransport(req, env),
    isCrossSiteHistoryCookieRequired(req, env),
    cookiePath
  );
}

export function verifyHistoryMutationRequest(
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

  if (rawOrigin !== undefined && rawOrigin.toLowerCase() === 'null') {
    return false;
  }

  // Browser requests in production must supply a verifiable Origin header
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

  return requestedWith === EXPECTED_HISTORY_CSRF_HEADER;
}

/**
 * Extracts coarse, non-fingerprinting device/client category when User-Agent is present.
 * Never returns raw headers, versions, or fingerprintable hardware strings.
 */
export function extractSafeDeviceLabel(req: Request): string | null {
  const ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '';
  if (!ua.trim()) return null;

  const browser = /Edg\//i.test(ua)
    ? 'Edge'
    : /Chrome\//i.test(ua) && !/Chromium/i.test(ua)
      ? 'Chrome'
      : /Firefox\//i.test(ua)
        ? 'Firefox'
        : /Safari\//i.test(ua) && !/Chrome\//i.test(ua)
          ? 'Safari'
          : 'Browser/Client';

  const platform = /Android/i.test(ua)
    ? 'Android'
    : /iPhone|iPad|iOS/i.test(ua)
      ? 'iOS'
      : /Windows/i.test(ua)
        ? 'Windows'
        : /Mac OS X|Macintosh/i.test(ua)
          ? 'macOS'
          : /Linux/i.test(ua)
            ? 'Linux'
            : 'Unknown OS';

  return `${browser} on ${platform}`;
}

export interface SessionValidationResult {
  valid: boolean;
  status: SessionStatus | 'missing' | 'invalid';
  session: ClientSessionRecord | null;
  identity: ResolvedIdentity | null;
  rawToken: string | null;
  shouldClearCookie: boolean;
}

export type SessionCreateResult =
  | {
      ok: true;
      session: ClientSessionRecord;
      identity: ResolvedIdentity;
      summary: PublicSessionSummary;
    }
  | { ok: false; rateLimited: true; retryAfterSec: number };

export type SessionRotateResult =
  | {
      ok: true;
      session: ClientSessionRecord;
      identity: ResolvedIdentity;
      summary: PublicSessionSummary;
      rotatedAt: string;
    }
  | {
      ok: false;
      reason: 'no_active_session' | 'expired' | 'concurrent_rotation_conflict';
      status: number;
      code: string;
      message: string;
    };

export interface SessionLifecycleServiceOptions {
  getEnv?: () => NodeJS.ProcessEnv;
  identityService?: IdentityService;
  auditStore?: Phase2Store;
  auditService?: AuditService;
  eventService?: EventService;
  sessionIndex?: IdentitySessionIndex;
  onAuditEvent?: (event: SessionAuditEvent) => void | Promise<void>;
  sessionCreateRateLimitMax?: number;
}

/**
 * Central Session Lifecycle Service for VERIQ.
 *
 * Manages session creation, validation, expiration, atomic rotation,
 * revocation, renewal, multi-session ownership checks, cookie issuance,
 * and sanitized lifecycle audit events without storing or logging raw secrets.
 */
export class SessionLifecycleService {
  private readonly store: HistoryStore;
  private readonly identityService: IdentityService;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly auditStore: Phase2Store | null;
  private readonly auditService: AuditService;
  private readonly eventService: EventService | null;
  private readonly sessionIndex: IdentitySessionIndex | null;
  private readonly onAuditEvent?: (event: SessionAuditEvent) => void | Promise<void>;
  private readonly sessionCreateLimiter: ReturnType<typeof createRateLimiter>;
  private readonly metadataBySessionId = new Map<string, SessionMetadata>();
  private readonly expirationAuditedIds = new Set<string>();

  constructor(store: HistoryStore, options?: SessionLifecycleServiceOptions) {
    this.store = store;
    this.identityService =
      options?.identityService ??
      createIdentityService({ eventService: options?.eventService });
    this.getEnv = options?.getEnv ?? (() => process.env);
    this.auditStore = options?.auditStore ?? null;
    this.auditService =
      options?.auditService ?? createAuditService({ auditStore: this.auditStore });
    this.eventService = options?.eventService ?? null;
    this.sessionIndex = options?.sessionIndex ?? null;
    this.onAuditEvent = options?.onAuditEvent;
    this.sessionCreateLimiter = createRateLimiter({
      windowMs: 15 * 60_000,
      maxRequests: options?.sessionCreateRateLimitMax ?? 10,
    });
  }

  public get backend(): HistoryBackend {
    return this.store.backend;
  }

  public isConfigured(): boolean {
    return this.store.isConfigured();
  }

  public emitClearCookies(req: Request, res: Response, env: NodeJS.ProcessEnv): void {
    res.append('Set-Cookie', buildClearSessionCookieHeader(req, env, HISTORY_COOKIE_PATH));
    res.append('Set-Cookie', buildClearSessionCookieHeader(req, env, HISTORY_LEGACY_COOKIE_PATH));
  }

  public emitSessionCookie(
    req: Request,
    res: Response,
    token: string,
    ttlMs: number,
    env: NodeJS.ProcessEnv,
    clearLegacy = true
  ): void {
    if (clearLegacy) {
      res.append('Set-Cookie', buildClearSessionCookieHeader(req, env, HISTORY_LEGACY_COOKIE_PATH));
    }
    res.append(
      'Set-Cookie',
      buildSessionCookieHeader(
        token,
        Math.floor(ttlMs / 1000),
        isSecureHistoryTransport(req, env),
        isCrossSiteHistoryCookieRequired(req, env),
        HISTORY_COOKIE_PATH
      )
    );
    res.setHeader('Cache-Control', 'no-store, private');
    res.setHeader('Vary', 'Cookie, Origin');
  }

  private recordMetadata(sessionId: string, req: Request, status: SessionStatus, rotationDelta = 0): SessionMetadata {
    const prev = this.metadataBySessionId.get(sessionId);
    const meta: SessionMetadata = {
      deviceLabel: extractSafeDeviceLabel(req) ?? prev?.deviceLabel ?? null,
      transport: isSecureHistoryTransport(req, this.getEnv()) ? 'https' : 'http',
      status,
      rotationCount: (prev?.rotationCount ?? 0) + rotationDelta,
    };
    this.metadataBySessionId.set(sessionId, meta);
    if (this.metadataBySessionId.size > 5000) {
      const oldestKey = this.metadataBySessionId.keys().next().value;
      if (oldestKey !== undefined) this.metadataBySessionId.delete(oldestKey);
    }
    return meta;
  }

  private buildSummary(
    session: ClientSessionRecord,
    identity: ResolvedIdentity,
    isCurrent: boolean,
    req?: Request
  ): PublicSessionSummary {
    const storedMeta = this.metadataBySessionId.get(session.id);
    const transport: 'https' | 'http' = storedMeta
      ? storedMeta.transport
      : req
        ? isSecureHistoryTransport(req, this.getEnv())
          ? 'https'
          : 'http'
        : 'https';
    const deviceLabel = storedMeta?.deviceLabel ?? (req ? extractSafeDeviceLabel(req) : null);
    return {
      sessionId: session.id,
      identityId: identity.identityId,
      identityKind: identity.kind,
      status: storedMeta?.status ?? 'active',
      createdAt: session.createdAt,
      lastSeenAt: session.lastSeenAt,
      expiresAt: session.expiresAt,
      isCurrent,
      deviceLabel,
      transport,
      multiDeviceSupported: identity.capabilities.multiDeviceAccountBacked,
    };
  }

  private async emitAudit(
    req: Request | null,
    params: {
      eventType: SessionLifecycleAuditEventType;
      sessionId?: string | null;
      identityId?: string | null;
      status: 'success' | 'failure' | 'blocked';
      detail: string;
    }
  ): Promise<void> {
    const safeActor = sanitizeAuditActor(
      params.identityId ? `ident_${params.identityId.slice(0, 8)}` : 'anonymous_client'
    );
    const safeTargetId = sanitizeAuditTargetId(params.sessionId ?? null, 'client_session');
    const safeIp = sanitizeAuditIpAddress(
      req ? req.ip || req.socket?.remoteAddress || null : null
    );
    const safeDetail = redactSensitiveText(params.detail, { maxLength: 300 });
    const correlationId = this.eventService?.getCorrelationIdFromRequest(req) ?? null;

    const event: SessionAuditEvent = {
      eventType: params.eventType,
      actor: safeActor,
      sessionId: params.sessionId ?? null,
      identityId: params.identityId ?? null,
      ipAddress: safeIp,
      status: params.status,
      detail: safeDetail,
      timestamp: new Date().toISOString(),
    };

    if (this.onAuditEvent) {
      try {
        await this.onAuditEvent(event);
      } catch {
        // Audit hook failure must not break session lifecycle flows or leak errors
      }
    }

    await this.auditService.recordAuditEvent({
      eventType: event.eventType,
      actor: event.actor,
      role: 'anonymous_session',
      ipAddress: event.ipAddress,
      targetType: 'client_session',
      targetId: safeTargetId,
      status: event.status,
      detail: event.detail,
      correlationId,
    });

    if (this.eventService) {
      const ttlDays = Math.max(1, Math.round(resolveHistorySessionTtlMs(this.getEnv()) / 86_400_000));
      const actorCtx = {
        actorId: event.actor,
        actorKind: 'anonymous_session' as const,
        identityId: params.identityId ?? null,
        sessionId: params.sessionId ?? null,
        role: 'anonymous_session',
        verified: params.status === 'success',
        ipAddress: safeIp,
      };
      const resource = {
        type: 'client_session',
        id: safeTargetId,
      };
      if (params.eventType === 'session_created') {
        await this.eventService.emitSafe(
          {
            eventType: 'session.created',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: { backend: this.store.backend, ttlDays },
          },
          { audit: false }
        );
      } else if (params.eventType === 'session_rotated') {
        await this.eventService.emitSafe(
          {
            eventType: 'session.rotated',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: { backend: this.store.backend, reason: safeDetail.slice(0, 120) },
          },
          { audit: false }
        );
      } else if (params.eventType === 'session_expired') {
        await this.eventService.emitSafe(
          {
            eventType: 'session.expired',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: { backend: this.store.backend, reason: safeDetail.slice(0, 120) },
          },
          { audit: false }
        );
      } else if (params.eventType === 'session_revoked') {
        await this.eventService.emitSafe(
          {
            eventType: 'session.revoked',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: { backend: this.store.backend, reason: safeDetail.slice(0, 160) },
          },
          { audit: false }
        );
      } else if (params.eventType === 'identity_association_changed') {
        await this.eventService.emitSafe(
          {
            eventType: 'identity.association_changed',
            correlationId,
            actor: actorCtx,
            resource,
            metadata: {
              previousKind: 'anonymous_session',
              nextKind: 'anonymous_session',
            },
          },
          { audit: false }
        );
      }
    }
  }

  public async validateRequestSession(
    req: Request,
    res?: Response,
    options?: { touch?: boolean; clearInvalidCookie?: boolean }
  ): Promise<SessionValidationResult> {
    const env = this.getEnv();
    const correlationId = this.eventService?.getCorrelationIdFromRequest(req, res) ?? null;
    const cookie = extractHistorySessionCookie(req.headers.cookie);
    if (!cookie.present) {
      return {
        valid: false,
        status: 'missing',
        session: null,
        identity: null,
        rawToken: null,
        shouldClearCookie: false,
      };
    }
    if (cookie.ambiguous || !isValidSessionTokenFormat(cookie.token)) {
      if (options?.clearInvalidCookie && res) {
        this.emitClearCookies(req, res, env);
      }
      if (this.eventService) {
        await this.eventService.emitSafe({
          eventType: 'session.invalid_rejected',
          correlationId,
          actor: {
            actorKind: 'anonymous_session',
            verified: false,
            ipAddress: sanitizeAuditIpAddress(req.ip || req.socket?.remoteAddress || null),
          },
          resource: { type: 'client_session', id: null },
          metadata: {
            reason: cookie.ambiguous ? 'ambiguous_cookie' : 'invalid_token_format',
            cookieCleared: Boolean(options?.clearInvalidCookie && res),
          },
        });
      }
      return {
        valid: false,
        status: 'invalid',
        session: null,
        identity: null,
        rawToken: null,
        shouldClearCookie: true,
      };
    }

    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent session storage is not configured.');
    }

    const maxAgeMs = resolveHistoryAbsoluteLifetimeMs(env);
    const inspected = await this.store.inspectSessionToken(cookie.token, maxAgeMs);

    if (inspected.state === 'not_found' || !inspected.session) {
      if (options?.clearInvalidCookie && res) {
        this.emitClearCookies(req, res, env);
      }
      if (this.eventService) {
        await this.eventService.emitSafe({
          eventType: 'session.invalid_rejected',
          correlationId,
          actor: {
            actorKind: 'anonymous_session',
            verified: false,
            ipAddress: sanitizeAuditIpAddress(req.ip || req.socket?.remoteAddress || null),
          },
          resource: { type: 'client_session', id: null },
          metadata: {
            reason: 'session_not_found',
            cookieCleared: Boolean(options?.clearInvalidCookie && res),
          },
        });
      }
      return {
        valid: false,
        status: 'invalid',
        session: null,
        identity: null,
        rawToken: null,
        shouldClearCookie: true,
      };
    }

    if (inspected.state === 'expired') {
      const expiredSession = inspected.session;
      this.metadataBySessionId.set(expiredSession.id, {
        deviceLabel: extractSafeDeviceLabel(req),
        transport: isSecureHistoryTransport(req, env) ? 'https' : 'http',
        status: 'expired',
        rotationCount: this.metadataBySessionId.get(expiredSession.id)?.rotationCount ?? 0,
      });
      if (!this.expirationAuditedIds.has(expiredSession.id)) {
        this.expirationAuditedIds.add(expiredSession.id);
        if (this.expirationAuditedIds.size > 5000) {
          this.expirationAuditedIds.clear();
        }
        await this.emitAudit(req, {
          eventType: 'session_expired',
          sessionId: expiredSession.id,
          identityId: expiredSession.id,
          status: 'blocked',
          detail: 'Presented session credential has expired.',
        });
      }
      if (options?.clearInvalidCookie && res) {
        this.emitClearCookies(req, res, env);
      }
      return {
        valid: false,
        status: 'expired',
        session: null,
        identity: null,
        rawToken: null,
        shouldClearCookie: true,
      };
    }

    let activeSession = inspected.session;
    if (options?.touch) {
      const ttlMs = resolveHistorySessionTtlMs(env);
      const touched = await this.store.renewSession(activeSession.id, ttlMs);
      if (touched) {
        activeSession = touched;
      }
    }

    const identity = await this.identityService.resolveFromVerifiedSession(activeSession, 'active');
    if (!identity) {
      return {
        valid: false,
        status: 'invalid',
        session: null,
        identity: null,
        rawToken: null,
        shouldClearCookie: true,
      };
    }

    this.recordMetadata(activeSession.id, req, 'active', 0);
    return {
      valid: true,
      status: 'active',
      session: activeSession,
      identity,
      rawToken: cookie.token,
      shouldClearCookie: false,
    };
  }

  public async createNewSession(
    req: Request,
    res: Response,
    options?: { previousIdentity?: ResolvedIdentity | null; clearLegacy?: boolean }
  ): Promise<SessionCreateResult> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent session storage is not configured.');
    }

    const env = this.getEnv();
    const correlationId = this.eventService?.getCorrelationIdFromRequest(req, res) ?? null;
    const clientIp = req.ip || req.socket?.remoteAddress || 'unknown';
    const limitCheck = this.sessionCreateLimiter.check(clientIp);
    if (!limitCheck.allowed) {
      if (this.eventService) {
        await this.eventService.emitSafe({
          eventType: 'session.rate_limited',
          correlationId,
          actor: {
            actorKind: 'anonymous_session',
            verified: false,
            ipAddress: sanitizeAuditIpAddress(clientIp),
          },
          resource: { type: 'client_session', id: null },
          metadata: {
            retryAfterSec: limitCheck.retryAfterSec,
            scope: 'session_create',
          },
        });
      }
      return {
        ok: false,
        rateLimited: true,
        retryAfterSec: limitCheck.retryAfterSec,
      };
    }

    const ttlMs = resolveHistorySessionTtlMs(env);
    const { session, token } = await this.store.createSession(ttlMs);
    this.emitSessionCookie(req, res, token, ttlMs, env, Boolean(options?.clearLegacy));

    const identity = this.identityService.assertVerifiedIdentity(
      await this.identityService.resolveFromVerifiedSession(session, 'active')
    );
    this.recordMetadata(session.id, req, 'active', 0);

    if (this.sessionIndex?.onSessionCreated) {
      await this.sessionIndex.onSessionCreated(identity, session);
    }

    await this.emitAudit(req, {
      eventType: 'session_created',
      sessionId: session.id,
      identityId: identity.identityId,
      status: 'success',
      detail: `Created isolated ${identity.kind} session.`,
    });

    if (options?.previousIdentity) {
      const assoc = this.identityService.describeIdentityAssociationChange(
        options.previousIdentity,
        identity
      );
      if (assoc.changed) {
        await this.emitAudit(req, {
          eventType: 'identity_association_changed',
          sessionId: session.id,
          identityId: identity.identityId,
          status: 'success',
          detail: `Identity association transitioned (${assoc.previousKind ?? 'none'} -> ${assoc.nextKind}).`,
        });
      }
    }

    return {
      ok: true,
      session,
      identity,
      summary: this.buildSummary(session, identity, true, req),
    };
  }

  public async ensureActiveSession(
    req: Request,
    res: Response
  ): Promise<SessionCreateResult> {
    const validated = await this.validateRequestSession(req, res, {
      touch: true,
      clearInvalidCookie: false,
    });
    if (validated.valid && validated.session && validated.identity) {
      return {
        ok: true,
        session: validated.session,
        identity: validated.identity,
        summary: this.buildSummary(validated.session, validated.identity, true, req),
      };
    }
    return this.createNewSession(req, res, { clearLegacy: validated.shouldClearCookie });
  }

  public async getCurrentSessionInfo(
    req: Request,
    res: Response
  ): Promise<{
    hasSession: boolean;
    status: SessionStatus | 'missing' | 'invalid';
    session: PublicSessionSummary | null;
    identity: {
      identityId: string;
      kind: IdentityKind;
      verified: boolean;
      multiDeviceAccountBacked: boolean;
    } | null;
    backend: HistoryBackend;
  }> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent session storage is not configured.');
    }
    const validated = await this.validateRequestSession(req, res, {
      touch: false,
      clearInvalidCookie: true,
    });
    if (!validated.valid || !validated.session || !validated.identity) {
      return {
        hasSession: false,
        status: validated.status,
        session: null,
        identity: null,
        backend: this.store.backend,
      };
    }
    return {
      hasSession: true,
      status: 'active',
      session: this.buildSummary(validated.session, validated.identity, true, req),
      identity: {
        identityId: validated.identity.identityId,
        kind: validated.identity.kind,
        verified: validated.identity.verified,
        multiDeviceAccountBacked: validated.identity.capabilities.multiDeviceAccountBacked,
      },
      backend: this.store.backend,
    };
  }

  public async listSessionsForRequest(
    req: Request,
    res: Response
  ): Promise<{
    hasSession: boolean;
    sessions: PublicSessionSummary[];
    backend: HistoryBackend;
    multiDeviceSupported: boolean;
  }> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent session storage is not configured.');
    }
    const validated = await this.validateRequestSession(req, res, {
      touch: false,
      clearInvalidCookie: true,
    });
    if (!validated.valid || !validated.session || !validated.identity) {
      return {
        hasSession: false,
        sessions: [],
        backend: this.store.backend,
        multiDeviceSupported: false,
      };
    }

    const identity = validated.identity;
    const currentSession = validated.session;
    const candidateIds = this.sessionIndex
      ? await this.sessionIndex.listSessionIdsForIdentity(identity)
      : [currentSession.id];

    const uniqueIds = Array.from(
      new Set([currentSession.id, ...candidateIds.filter((id) => isValidUuid(id))])
    );
    const summaries: PublicSessionSummary[] = [];

    for (const sid of uniqueIds) {
      const ownership = this.identityService.verifySessionOwnership(
        identity,
        sid,
        candidateIds
      );
      if (!ownership.allowed) continue;

      const record =
        sid === currentSession.id
          ? currentSession
          : await this.store.findSessionById(sid);
      if (!record) continue;
      summaries.push(
        this.buildSummary(record, identity, record.id === currentSession.id, req)
      );
    }

    return {
      hasSession: true,
      sessions: summaries,
      backend: this.store.backend,
      multiDeviceSupported: identity.capabilities.multiDeviceAccountBacked,
    };
  }

  public async renewCurrentSession(
    req: Request,
    res: Response
  ): Promise<{
    renewed: boolean;
    session: PublicSessionSummary | null;
    backend: HistoryBackend;
  }> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent session storage is not configured.');
    }
    const env = this.getEnv();
    const validated = await this.validateRequestSession(req, res, {
      touch: false,
      clearInvalidCookie: true,
    });
    if (!validated.valid || !validated.session || !validated.identity || !validated.rawToken) {
      return {
        renewed: false,
        session: null,
        backend: this.store.backend,
      };
    }

    const ttlMs = resolveHistorySessionTtlMs(env);
    const renewed = await this.store.renewSession(validated.session.id, ttlMs);
    if (!renewed) {
      this.emitClearCookies(req, res, env);
      return {
        renewed: false,
        session: null,
        backend: this.store.backend,
      };
    }

    // Refresh cookie Max-Age cleanly while preserving existing CSPRNG credential
    const remainingMs = Math.max(60_000, Date.parse(renewed.expiresAt) - Date.now());
    this.emitSessionCookie(req, res, validated.rawToken, remainingMs, env, false);
    this.recordMetadata(renewed.id, req, 'active', 0);

    return {
      renewed: true,
      session: this.buildSummary(renewed, validated.identity, true, req),
      backend: this.store.backend,
    };
  }

  /**
   * Atomically rotates the current session's CSPRNG token while keeping the exact
   * same session UUIDv7 (`client_sessions.id`) and all linked history records intact.
   * Rejects concurrent stale-token rotation attempts cleanly with 409 conflict.
   */
  public async rotateCurrentSession(
    req: Request,
    res: Response
  ): Promise<SessionRotateResult> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent session storage is not configured.');
    }

    const env = this.getEnv();
    const validated = await this.validateRequestSession(req, res, {
      touch: false,
      clearInvalidCookie: true,
    });
    if (!validated.valid || !validated.session || !validated.identity || !validated.rawToken) {
      return {
        ok: false,
        reason: validated.status === 'expired' ? 'expired' : 'no_active_session',
        status: 401,
        code: validated.status === 'expired' ? 'SESSION_EXPIRED' : 'SESSION_REQUIRED',
        message:
          validated.status === 'expired'
            ? 'Session has expired and cannot be rotated.'
            : 'An active verified session is required to rotate credentials.',
      };
    }

    const expectedCurrentTokenHash = hashSessionToken(validated.rawToken);
    const nextToken = generateSecureSessionToken();
    const newTokenHash = hashSessionToken(nextToken);
    const ttlMs = resolveHistorySessionTtlMs(env);
    const maxAgeMs = resolveHistoryAbsoluteLifetimeMs(env);

    const rotated = await this.store.rotateSessionToken({
      sessionId: validated.session.id,
      expectedCurrentTokenHash,
      newTokenHash,
      ttlMs,
      maxAbsoluteLifetimeMs: maxAgeMs,
    });

    if (!rotated) {
      await this.emitAudit(req, {
        eventType: 'session_rotated',
        sessionId: validated.session.id,
        identityId: validated.identity.identityId,
        status: 'blocked',
        detail: 'Concurrent or stale session credential rotation rejected.',
      });
      return {
        ok: false,
        reason: 'concurrent_rotation_conflict',
        status: 409,
        code: 'SESSION_ROTATION_CONFLICT',
        message: 'Session credential was already rotated or invalidated by another request.',
      };
    }

    const remainingMs = Math.max(60_000, Date.parse(rotated.expiresAt) - Date.now());
    this.emitSessionCookie(req, res, nextToken, remainingMs, env, true);
    this.recordMetadata(rotated.id, req, 'active', 1);

    await this.emitAudit(req, {
      eventType: 'session_rotated',
      sessionId: rotated.id,
      identityId: validated.identity.identityId,
      status: 'success',
      detail: 'Rotated session credential atomically; previous token invalidated.',
    });

    return {
      ok: true,
      session: rotated,
      identity: validated.identity,
      summary: this.buildSummary(rotated, validated.identity, true, req),
      rotatedAt: rotated.lastSeenAt,
    };
  }

  public async revokeSessionById(
    req: Request,
    res: Response,
    rawTargetSessionId: string
  ): Promise<{
    revoked: boolean;
    sessionId: string;
    clearedCurrentCookie: boolean;
    backend: HistoryBackend;
  }> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent session storage is not configured.');
    }
    const targetId = String(rawTargetSessionId ?? '').trim().toLowerCase();
    if (!isValidUuid(targetId)) {
      throw new SessionLifecycleError('INVALID_SESSION_ID', 'Session ID must be a valid UUID.', 400);
    }

    const validated = await this.validateRequestSession(req, res, {
      touch: false,
      clearInvalidCookie: true,
    });
    if (!validated.valid || !validated.session || !validated.identity) {
      throw new IdentityResolutionError(
        'UNVERIFIED_IDENTITY',
        'A verified active session is required to revoke a session.',
        401
      );
    }

    const authorizedIds = this.sessionIndex
      ? await this.sessionIndex.listSessionIdsForIdentity(validated.identity)
      : [validated.session.id];
    const ownership = this.identityService.verifySessionOwnership(
      validated.identity,
      targetId,
      authorizedIds
    );
    if (!ownership.allowed) {
      await this.emitAudit(req, {
        eventType: 'session_revoked',
        sessionId: targetId,
        identityId: validated.identity.identityId,
        status: 'blocked',
        detail: `Cross-identity revocation attempt denied (${ownership.reason}).`,
      });
      throw new SessionLifecycleError(
        'SESSION_OWNERSHIP_DENIED',
        'You do not have permission to revoke this session.',
        403
      );
    }

    await this.store.clearSessionAndEntries(targetId);
    if (this.sessionIndex?.onSessionRevoked) {
      await this.sessionIndex.onSessionRevoked(targetId);
    }

    const prevMeta = this.metadataBySessionId.get(targetId);
    this.metadataBySessionId.set(targetId, {
      deviceLabel: prevMeta?.deviceLabel ?? null,
      transport: prevMeta?.transport ?? 'https',
      status: 'revoked',
      rotationCount: prevMeta?.rotationCount ?? 0,
    });

    const isCurrent = targetId === validated.session.id;
    if (isCurrent) {
      this.emitClearCookies(req, res, this.getEnv());
    }

    await this.emitAudit(req, {
      eventType: 'session_revoked',
      sessionId: targetId,
      identityId: validated.identity.identityId,
      status: 'success',
      detail: 'Session and associated anonymous history revoked cleanly.',
    });

    return {
      revoked: true,
      sessionId: targetId,
      clearedCurrentCookie: isCurrent,
      backend: this.store.backend,
    };
  }

  public async revokeCurrentSession(
    req: Request,
    res: Response
  ): Promise<{
    revoked: boolean;
    sessionId: string | null;
    backend: HistoryBackend;
  }> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent session storage is not configured.');
    }
    const env = this.getEnv();
    const validated = await this.validateRequestSession(req, res, {
      touch: false,
      clearInvalidCookie: false,
    });

    const targetId = validated.session?.id ?? null;
    if (targetId && validated.identity) {
      await this.store.clearSessionAndEntries(targetId);
      if (this.sessionIndex?.onSessionRevoked) {
        await this.sessionIndex.onSessionRevoked(targetId);
      }
      const prevMeta = this.metadataBySessionId.get(targetId);
      this.metadataBySessionId.set(targetId, {
        deviceLabel: prevMeta?.deviceLabel ?? null,
        transport: prevMeta?.transport ?? 'https',
        status: 'revoked',
        rotationCount: prevMeta?.rotationCount ?? 0,
      });
      await this.emitAudit(req, {
        eventType: 'session_revoked',
        sessionId: targetId,
        identityId: validated.identity.identityId,
        status: 'success',
        detail: 'Current session revoked cleanly.',
      });
    }

    this.emitClearCookies(req, res, env);
    return {
      revoked: Boolean(targetId),
      sessionId: targetId,
      backend: this.store.backend,
    };
  }
}

export function createSessionLifecycleService(
  store: HistoryStore,
  options?: SessionLifecycleServiceOptions
): SessionLifecycleService {
  return new SessionLifecycleService(store, options);
}
