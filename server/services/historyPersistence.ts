import type { Request, Response } from 'express';
import type {
  HistoryEntry,
  InvestigationReport,
  WebSearchResponse,
} from '../../src/types/veriq.js';
import {
  HISTORY_MAX_IMPORT_BATCH,
  HistoryValidationError,
  resolveHistoryMaxEntries,
  resolveHistorySessionTtlMs,
  validateAndNormalizeHistoryEntry,
  type ClientSessionRecord,
  type HistoryBackend,
  type HistoryStore,
  type NormalizedHistoryEntry,
} from '../historyStore.js';
import type { Phase2Store } from '../phase2Db.js';
import { DatabaseNotConfiguredError } from '../phase2Db.js';
import type { AuditService } from './auditService.js';
import type { EventService } from './eventService.js';
import {
  formatSafeHistoryDbTargetSummary,
  inspectHistoryDbTarget,
} from './historyDbDiagnostics.js';
import { isValidEntryIdentifier, isValidUuid } from './idGenerator.js';
import {
  createIdentityService,
  type IdentityService,
  type ResolvedIdentity,
} from './identityService.js';
import {
  buildClearSessionCookieHeader,
  buildSessionCookieHeader,
  createSessionLifecycleService,
  EXPECTED_HISTORY_CSRF_HEADER,
  extractHistorySessionCookie,
  HISTORY_COOKIE_PATH,
  HISTORY_LEGACY_COOKIE_PATH,
  HISTORY_SESSION_COOKIE_NAME,
  isCrossSiteHistoryCookieRequired,
  isSecureHistoryTransport,
  type ParsedHistoryCookie,
  type SessionLifecycleService,
  verifyHistoryMutationRequest,
} from './sessionLifecycle.js';

export {
  buildClearSessionCookieHeader,
  buildSessionCookieHeader,
  EXPECTED_HISTORY_CSRF_HEADER,
  extractHistorySessionCookie,
  HISTORY_COOKIE_PATH,
  HISTORY_LEGACY_COOKIE_PATH,
  HISTORY_SESSION_COOKIE_NAME,
  isCrossSiteHistoryCookieRequired,
  isSecureHistoryTransport,
  type ParsedHistoryCookie,
  verifyHistoryMutationRequest,
};

export type HistoryPersistenceStatus =
  | 'persisted'
  | 'not_configured'
  | 'database_error'
  | 'rate_limited'
  | 'skipped_csrf'
  | 'validation_error';

export interface HistoryMutationResult {
  persisted: boolean;
  status: HistoryPersistenceStatus;
  backend: HistoryBackend;
  hasSession: boolean;
  entry?: HistoryEntry;
  entries?: HistoryEntry[];
  errorCode?: string;
  message?: string;
  retryAfterSec?: number;
}

export function buildSearchHistoryEntry(searchResult: WebSearchResponse): HistoryEntry {
  return {
    id: searchResult.id,
    type: 'search',
    query: searchResult.query,
    language: searchResult.responseLanguage,
    createdAt: searchResult.createdAt,
    sourceCount: searchResult.sources.length,
    searchResult,
  };
}

export function buildInvestigationHistoryEntry(report: InvestigationReport): HistoryEntry {
  return {
    id: report.id,
    type: 'investigation',
    query: report.query,
    language: report.reportLanguage,
    createdAt: report.createdAt,
    assessment: report.assessment,
    sourceCount: report.sections.sourceAnalysis.length,
    report,
  };
}

export function applyHistoryResponseHeaders(
  res: Response,
  outcome: Pick<HistoryMutationResult, 'persisted' | 'status' | 'backend'>
): void {
  res.setHeader('X-VERIQ-History-Persisted', outcome.persisted ? 'true' : 'false');
  res.setHeader('X-VERIQ-History-Backend', outcome.backend);
  res.setHeader('X-VERIQ-History-Status', outcome.status);
}

export type HistoryErrorCategory =
  | 'permission_denied'
  | 'missing_relation'
  | 'auth_failed'
  | 'missing_database'
  | 'schema_mismatch'
  | 'constraint_violation'
  | 'invalid_input'
  | 'connection_exhausted'
  | 'server_unavailable'
  | 'connection_error'
  | 'postgres_error'
  | 'not_configured'
  | 'timeout'
  | 'storage_error';

export interface HistoryErrorDiagnostic {
  /** Safe uppercase identifier (<= 80 chars) suitable for logs and strict event metadata */
  diagnosticCode: string;
  /** Safe coarse failure category */
  category: HistoryErrorCategory;
  /** Validated 5-char PostgreSQL SQLSTATE code when present, otherwise null */
  sqlState: string | null;
}

const PG_SQLSTATE_RE = /^[0-9A-Z]{5}$/;

const PG_SQLSTATE_MAP: Record<
  string,
  { diagnosticCode: string; category: HistoryErrorCategory }
> = {
  '42501': { diagnosticCode: 'PG_42501_PERMISSION_DENIED', category: 'permission_denied' },
  '42P01': { diagnosticCode: 'PG_42P01_UNDEFINED_TABLE', category: 'missing_relation' },
  '28P01': { diagnosticCode: 'PG_28P01_AUTH_FAILED', category: 'auth_failed' },
  '28000': { diagnosticCode: 'PG_28000_INVALID_AUTH', category: 'auth_failed' },
  '3D000': { diagnosticCode: 'PG_3D000_INVALID_CATALOG', category: 'missing_database' },
  '42703': { diagnosticCode: 'PG_42703_UNDEFINED_COLUMN', category: 'schema_mismatch' },
  '23505': { diagnosticCode: 'PG_23505_UNIQUE_VIOLATION', category: 'constraint_violation' },
  '23514': { diagnosticCode: 'PG_23514_CHECK_VIOLATION', category: 'constraint_violation' },
  '23503': { diagnosticCode: 'PG_23503_FK_VIOLATION', category: 'constraint_violation' },
  '22P02': { diagnosticCode: 'PG_22P02_INVALID_SYNTAX', category: 'invalid_input' },
  '53300': {
    diagnosticCode: 'PG_53300_TOO_MANY_CONNECTIONS',
    category: 'connection_exhausted',
  },
  '57P01': { diagnosticCode: 'PG_57P01_SERVER_UNAVAILABLE', category: 'server_unavailable' },
  '57P02': { diagnosticCode: 'PG_57P02_SERVER_UNAVAILABLE', category: 'server_unavailable' },
  '57P03': { diagnosticCode: 'PG_57P03_SERVER_UNAVAILABLE', category: 'server_unavailable' },
  '08001': { diagnosticCode: 'PG_08001_CONNECTION_ERROR', category: 'connection_error' },
  '08003': { diagnosticCode: 'PG_08003_CONNECTION_ERROR', category: 'connection_error' },
  '08004': { diagnosticCode: 'PG_08004_CONNECTION_ERROR', category: 'connection_error' },
  '08006': { diagnosticCode: 'PG_08006_CONNECTION_ERROR', category: 'connection_error' },
  '08P01': { diagnosticCode: 'PG_08P01_CONNECTION_ERROR', category: 'connection_error' },
};

const SAFE_NETWORK_ERROR_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'ETIMEDOUT',
  'ENOTFOUND',
  'EAI_AGAIN',
  'EHOSTUNREACH',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'ERR_TLS_CERT_ALTNAME_INVALID',
]);

/**
 * Extracts only allowlisted PostgreSQL SQLSTATE codes, network error codes, and
 * coarse categories from an unknown error. Never returns raw messages, DSNs,
 * hostnames, credentials, tokens, or query parameters.
 */
export function classifyHistoryPersistenceError(err: unknown): HistoryErrorDiagnostic {
  const seen = new Set<object>();
  let current: unknown = err;

  for (let depth = 0; depth < 3 && current && typeof current === 'object'; depth++) {
    if (seen.has(current)) break;
    seen.add(current);

    if (current instanceof DatabaseNotConfiguredError) {
      return {
        diagnosticCode: 'DATABASE_NOT_CONFIGURED',
        category: 'not_configured',
        sqlState: null,
      };
    }

    const record = current as { code?: unknown; name?: unknown; cause?: unknown };
    const rawCode =
      typeof record.code === 'string' ? record.code.trim().toUpperCase() : '';

    if (rawCode && PG_SQLSTATE_MAP[rawCode]) {
      return {
        ...PG_SQLSTATE_MAP[rawCode],
        sqlState: rawCode,
      };
    }

    if (rawCode && PG_SQLSTATE_RE.test(rawCode)) {
      return {
        diagnosticCode: `PG_${rawCode}`,
        category: 'postgres_error',
        sqlState: rawCode,
      };
    }

    if (rawCode && SAFE_NETWORK_ERROR_CODES.has(rawCode)) {
      return {
        diagnosticCode: `NET_${rawCode}`,
        category: rawCode === 'ETIMEDOUT' ? 'timeout' : 'connection_error',
        sqlState: null,
      };
    }

    const rawName = typeof record.name === 'string' ? record.name : '';
    if (rawName === 'TimeoutError' || rawName === 'AbortError') {
      return {
        diagnosticCode: 'HISTORY_STORAGE_TIMEOUT',
        category: 'timeout',
        sqlState: null,
      };
    }

    current = record.cause;
  }

  return {
    diagnosticCode: 'HISTORY_STORAGE_UNAVAILABLE',
    category: 'storage_error',
    sqlState: null,
  };
}

/**
 * Logs a strictly sanitized, secret-free diagnostic line for history persistence failures.
 */
export function logSafeHistoryPersistenceFailure(
  context: string,
  err: unknown,
  backend: HistoryBackend | 'unknown' = 'unknown',
  env: NodeJS.ProcessEnv = process.env
): HistoryErrorDiagnostic {
  const safeContext = context.replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 64) || 'unknown';
  const safeBackend = backend === 'postgres' || backend === 'sqlite' ? backend : 'unknown';
  const diagnostic = classifyHistoryPersistenceError(err);
  console.warn(
    `[veriq-history] Persistence degraded (context=${safeContext}, backend=${safeBackend}, category=${diagnostic.category}, code=${diagnostic.diagnosticCode})`
  );
  if (safeBackend === 'postgres' && diagnostic.sqlState === '28P01') {
    console.warn(formatSafeHistoryDbTargetSummary(inspectHistoryDbTarget(env), false));
  }
  return diagnostic;
}

export interface HistoryOwnershipCheckHooks {
  /** Returns the owning registered user ID for a history session, or null if still anonymous. */
  getOwnerUserId: (sessionId: string) => Promise<string | null>;
  /** Returns the currently authenticated user ID from verified cookies, or null. */
  resolveAuthenticatedUserId: (req: Request) => Promise<string | null>;
}

export interface HistoryPersistenceServiceOptions {
  getEnv?: () => NodeJS.ProcessEnv;
  sessionCreateRateLimitMax?: number;
  identityService?: IdentityService;
  sessionLifecycle?: SessionLifecycleService;
  auditStore?: Phase2Store;
  auditService?: AuditService;
  eventService?: EventService;
  historyOwnershipCheck?: HistoryOwnershipCheckHooks;
}

export class HistoryPersistenceService {
  private readonly store: HistoryStore;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly identityService: IdentityService;
  private readonly sessionLifecycle: SessionLifecycleService;
  private readonly eventService: EventService | null;
  private readonly historyOwnershipCheck: HistoryOwnershipCheckHooks | null;

  constructor(store: HistoryStore, options?: HistoryPersistenceServiceOptions) {
    this.store = store;
    this.getEnv = options?.getEnv ?? (() => process.env);
    this.identityService =
      options?.identityService ??
      createIdentityService({ eventService: options?.eventService });
    this.eventService = options?.eventService ?? null;
    this.historyOwnershipCheck = options?.historyOwnershipCheck ?? null;
    this.sessionLifecycle =
      options?.sessionLifecycle ??
      createSessionLifecycleService(store, {
        getEnv: this.getEnv,
        identityService: this.identityService,
        auditStore: options?.auditStore,
        auditService: options?.auditService,
        eventService: options?.eventService,
        sessionCreateRateLimitMax: options?.sessionCreateRateLimitMax,
      });
  }

  private async isLinkedSessionAccessible(
    ownerSessionId: string,
    req: Request
  ): Promise<boolean> {
    if (!this.historyOwnershipCheck) return true;
    const ownerUserId = await this.historyOwnershipCheck.getOwnerUserId(ownerSessionId);
    if (!ownerUserId) return true;
    const callerUserId = await this.historyOwnershipCheck.resolveAuthenticatedUserId(req);
    return Boolean(callerUserId && callerUserId.toLowerCase() === ownerUserId.toLowerCase());
  }

  private async assertLinkedSessionAccessible(
    ownerSessionId: string,
    req: Request
  ): Promise<void> {
    const allowed = await this.isLinkedSessionAccessible(ownerSessionId, req);
    if (!allowed) {
      throw new HistoryValidationError(
        'HISTORY_SESSION_FORBIDDEN',
        'This history session belongs to another user account.',
        403
      );
    }
  }

  public get backend(): HistoryBackend {
    return this.store.backend;
  }

  public isConfigured(): boolean {
    return this.store.isConfigured();
  }

  /**
   * Performs a lightweight, read-only health check against the underlying HistoryStore.
   * Never throws and never exposes connection parameters or error messages.
   */
  public async healthCheck(): Promise<boolean> {
    if (!this.store.isConfigured()) {
      return false;
    }
    try {
      return await this.store.healthCheck();
    } catch {
      return false;
    }
  }

  public getSessionLifecycleService(): SessionLifecycleService {
    return this.sessionLifecycle;
  }

  public getIdentityService(): IdentityService {
    return this.identityService;
  }

  /**
   * Performs a read-only, session-isolated lookup for a single persisted investigation
   * entry owned by the authenticated caller. Never creates sessions, touches TTLs, or
   * exposes entries across sessions.
   */
  public async getInvestigationEntryForRequest(
    req: Request,
    res: Response,
    rawEntryId: string
  ): Promise<
    | {
        status: 'found';
        entry: HistoryEntry;
        backend: HistoryBackend;
        ownerSessionId: string;
        identity: ResolvedIdentity;
      }
    | {
        status: 'unauthenticated';
        entry: null;
        backend: HistoryBackend;
        ownerSessionId: null;
        identity: null;
      }
    | {
        status: 'forbidden';
        entry: null;
        backend: HistoryBackend;
        ownerSessionId: string | null;
        identity: ResolvedIdentity;
      }
    | {
        status: 'not_found';
        entry: null;
        backend: HistoryBackend;
        ownerSessionId: string;
        identity: ResolvedIdentity;
      }
  > {
    const entryId = String(rawEntryId ?? '').trim();
    const isUuidShaped =
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(entryId);
    if (!isValidEntryIdentifier(entryId) || (isUuidShaped && !isValidUuid(entryId))) {
      throw new HistoryValidationError('INVALID_ENTRY_ID', 'Invalid evidence ID format.', 400);
    }

    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent history storage is not configured.');
    }

    const validated = await this.sessionLifecycle.validateRequestSession(req, res, {
      touch: false,
      clearInvalidCookie: true,
    });
    if (!validated.valid || !validated.session || !validated.identity) {
      return {
        status: 'unauthenticated',
        entry: null,
        backend: this.store.backend,
        ownerSessionId: null,
        identity: null,
      };
    }

    const ownerSessionId = this.identityService.getHistoryOwnerSessionId(validated.identity);
    const ownership = this.identityService.verifyHistoryOwnership(
      validated.identity,
      ownerSessionId
    );
    const linkedAllowed =
      ownership.allowed && (await this.isLinkedSessionAccessible(ownerSessionId, req));
    if (!ownership.allowed || !linkedAllowed) {
      if (this.eventService) {
        await this.eventService.emitSafe({
          eventType: 'history.ownership_denied',
          correlationId: this.eventService.getCorrelationIdFromRequest(req, res),
          actor: {
            actorKind: validated.identity.kind,
            identityId: validated.identity.identityId,
            sessionId: validated.session.id,
            verified: true,
          },
          resource: {
            type: 'history_entry',
            id: entryId,
          },
          metadata: {
            reason: ownership.reason ?? 'account_ownership_mismatch',
            operation: 'get_evidence_verification',
          },
        });
      }
      return {
        status: 'forbidden',
        entry: null,
        backend: this.store.backend,
        ownerSessionId,
        identity: validated.identity,
      };
    }

    const maxEntries = resolveHistoryMaxEntries(this.getEnv());
    const entries = await this.store.listEntries(ownerSessionId, maxEntries);
    const normalizedLookupId = isUuidShaped ? entryId.toLowerCase() : entryId;
    const match = entries.find((entry) => {
      if (entry.type !== 'investigation') return false;
      return isUuidShaped ? entry.id.toLowerCase() === normalizedLookupId : entry.id === entryId;
    });

    if (!match) {
      return {
        status: 'not_found',
        entry: null,
        backend: this.store.backend,
        ownerSessionId,
        identity: validated.identity,
      };
    }

    // Defense-in-depth: fail closed if an entry ever carries explicit ownership metadata that mismatches caller
    const entryMeta = match as HistoryEntry & {
      ownerSessionId?: unknown;
      ownerIdentityId?: unknown;
    };
    if (
      (typeof entryMeta.ownerSessionId === 'string' &&
        entryMeta.ownerSessionId.toLowerCase() !== ownerSessionId.toLowerCase()) ||
      (typeof entryMeta.ownerIdentityId === 'string' &&
        entryMeta.ownerIdentityId.toLowerCase() !== validated.identity.identityId.toLowerCase())
    ) {
      if (this.eventService) {
        await this.eventService.emitSafe({
          eventType: 'history.ownership_denied',
          correlationId: this.eventService.getCorrelationIdFromRequest(req, res),
          actor: {
            actorKind: validated.identity.kind,
            identityId: validated.identity.identityId,
            sessionId: validated.session.id,
            verified: true,
          },
          resource: {
            type: 'history_entry',
            id: entryId,
          },
          metadata: {
            reason: 'entry_owner_mismatch',
            operation: 'get_evidence_verification',
          },
        });
      }
      return {
        status: 'forbidden',
        entry: null,
        backend: this.store.backend,
        ownerSessionId,
        identity: validated.identity,
      };
    }

    return {
      status: 'found',
      entry: match,
      backend: this.store.backend,
      ownerSessionId,
      identity: validated.identity,
    };
  }

  public async resolveExistingSession(
    req: Request
  ): Promise<{ session: ClientSessionRecord | null; shouldClearCookie: boolean }> {
    const validated = await this.sessionLifecycle.validateRequestSession(req, undefined, {
      touch: false,
      clearInvalidCookie: false,
    });
    return {
      session: validated.valid ? validated.session : null,
      shouldClearCookie: validated.shouldClearCookie,
    };
  }

  public async listForRequest(
    req: Request,
    res: Response
  ): Promise<{
    entries: HistoryEntry[];
    hasSession: boolean;
    persisted: boolean;
    backend: HistoryBackend;
    maxEntries: number;
  }> {
    const env = this.getEnv();
    const maxEntries = resolveHistoryMaxEntries(env);
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent history storage is not configured.');
    }

    const validated = await this.sessionLifecycle.validateRequestSession(req, res, {
      touch: false,
      clearInvalidCookie: true,
    });
    if (!validated.valid || !validated.session || !validated.identity) {
      return {
        entries: [],
        hasSession: false,
        persisted: true,
        backend: this.store.backend,
        maxEntries,
      };
    }

    const ownerSessionId = this.identityService.getHistoryOwnerSessionId(validated.identity);
    const ownership = this.identityService.verifyHistoryOwnership(
      validated.identity,
      ownerSessionId
    );
    const linkedAllowed =
      ownership.allowed && (await this.isLinkedSessionAccessible(ownerSessionId, req));
    if (!ownership.allowed || !linkedAllowed) {
      if (this.eventService) {
        await this.eventService.emitSafe({
          eventType: 'history.ownership_denied',
          correlationId: this.eventService.getCorrelationIdFromRequest(req, res),
          actor: {
            actorKind: validated.identity.kind,
            identityId: validated.identity.identityId,
            sessionId: validated.session.id,
            verified: true,
          },
          resource: {
            type: 'history_session',
            id: ownerSessionId,
          },
          metadata: {
            reason: ownership.reason ?? 'account_ownership_mismatch',
            operation: 'list_history',
          },
        });
      }
      return {
        entries: [],
        hasSession: false,
        persisted: true,
        backend: this.store.backend,
        maxEntries,
      };
    }

    const entries = await this.store.listEntries(ownerSessionId, maxEntries);
    return {
      entries,
      hasSession: true,
      persisted: true,
      backend: this.store.backend,
      maxEntries,
    };
  }

  public async saveEntryForRequest(
    req: Request,
    res: Response,
    rawEntry: unknown,
    options?: { preserveOriginalCreatedAt?: boolean }
  ): Promise<
    | {
        ok: true;
        entry: HistoryEntry;
        entries: HistoryEntry[];
        hasSession: true;
        persisted: true;
        backend: HistoryBackend;
        maxEntries: number;
      }
    | { ok: false; rateLimited: true; retryAfterSec: number }
  > {
    const env = this.getEnv();
    const maxEntries = resolveHistoryMaxEntries(env);
    const normalized = validateAndNormalizeHistoryEntry(rawEntry);

    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent history storage is not configured.');
    }

    const ensured = await this.sessionLifecycle.ensureActiveSession(req, res);
    if (!ensured.ok) {
      return {
        ok: false,
        rateLimited: true,
        retryAfterSec: ensured.retryAfterSec,
      };
    }

    const association = this.identityService.associateRecordWithIdentity(
      ensured.identity,
      normalized.entry
    );
    await this.assertLinkedSessionAccessible(association.ownerSessionId, req);

    const finalNormalized = options?.preserveOriginalCreatedAt
      ? await this.preserveExistingCreatedAt(association.ownerSessionId, normalized, maxEntries)
      : normalized;

    const entries = await this.store.upsertEntry(
      association.ownerSessionId,
      finalNormalized,
      maxEntries
    );
    if (this.eventService) {
      await this.eventService.emitSafe({
        eventType: 'history.entry_saved',
        correlationId: this.eventService.getCorrelationIdFromRequest(req, res),
        actor: {
          actorKind: ensured.identity.kind,
          identityId: ensured.identity.identityId,
          sessionId: association.ownerSessionId,
          verified: true,
        },
        resource: {
          type: 'history_entry',
          id: finalNormalized.entry.id,
        },
        metadata: {
          entryType: finalNormalized.entry.type,
          backend: this.store.backend,
          sourceCount: finalNormalized.entry.sourceCount,
        },
      });
    }
    return {
      ok: true,
      entry: finalNormalized.entry,
      entries,
      hasSession: true,
      persisted: true,
      backend: this.store.backend,
      maxEntries,
    };
  }

  private async preserveExistingCreatedAt(
    sessionId: string,
    normalized: NormalizedHistoryEntry,
    maxEntries: number
  ): Promise<NormalizedHistoryEntry> {
    const existingList = await this.store.listEntries(sessionId, maxEntries);
    const existing = existingList.find((item) => item.id === normalized.entry.id);
    if (!existing) return normalized;

    const preservedEntry: HistoryEntry = {
      ...normalized.entry,
      createdAt: existing.createdAt,
      ...(normalized.entry.report
        ? { report: { ...normalized.entry.report, createdAt: existing.createdAt } }
        : {}),
      ...(normalized.entry.searchResult
        ? {
            searchResult: {
              ...normalized.entry.searchResult,
              createdAt: existing.createdAt,
            },
          }
        : {}),
    };
    return validateAndNormalizeHistoryEntry(preservedEntry);
  }

  public async importEntriesForRequest(
    req: Request,
    res: Response,
    rawEntries: unknown
  ): Promise<
    | {
        ok: true;
        importedCount: number;
        skippedCount: number;
        entries: HistoryEntry[];
        hasSession: boolean;
        persisted: true;
        backend: HistoryBackend;
        maxEntries: number;
      }
    | { ok: false; rateLimited: true; retryAfterSec: number }
  > {
    const env = this.getEnv();
    const maxEntries = resolveHistoryMaxEntries(env);
    if (!Array.isArray(rawEntries)) {
      throw new HistoryValidationError(
        'INVALID_IMPORT_PAYLOAD',
        'Request body must contain an entries array.',
        400
      );
    }
    if (rawEntries.length > HISTORY_MAX_IMPORT_BATCH) {
      throw new HistoryValidationError(
        'IMPORT_BATCH_TOO_LARGE',
        `Import batch exceeds maximum of ${HISTORY_MAX_IMPORT_BATCH} entries.`,
        400
      );
    }

    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent history storage is not configured.');
    }

    const dedupedById = new Map<string, NormalizedHistoryEntry>();
    let skippedCount = 0;
    for (const candidate of rawEntries) {
      try {
        const normalized = validateAndNormalizeHistoryEntry(candidate);
        dedupedById.set(normalized.entry.id, normalized);
      } catch {
        skippedCount += 1;
      }
    }
    const normalizedItems = Array.from(dedupedById.values());

    if (normalizedItems.length === 0) {
      const validated = await this.sessionLifecycle.validateRequestSession(req, res, {
        touch: false,
        clearInvalidCookie: true,
      });
      const existing = validated.valid ? validated.session : null;
      const entries = existing ? await this.store.listEntries(existing.id, maxEntries) : [];
      return {
        ok: true,
        importedCount: 0,
        skippedCount,
        entries,
        hasSession: Boolean(existing),
        persisted: true,
        backend: this.store.backend,
        maxEntries,
      };
    }

    const ensured = await this.sessionLifecycle.ensureActiveSession(req, res);
    if (!ensured.ok) {
      return {
        ok: false,
        rateLimited: true,
        retryAfterSec: ensured.retryAfterSec,
      };
    }

    const ownerSessionId = this.identityService.getHistoryOwnerSessionId(ensured.identity);
    await this.assertLinkedSessionAccessible(ownerSessionId, req);
    const result = await this.store.importEntries(ownerSessionId, normalizedItems, maxEntries);
    if (this.eventService) {
      await this.eventService.emitSafe({
        eventType: 'history.entries_imported',
        correlationId: this.eventService.getCorrelationIdFromRequest(req, res),
        actor: {
          actorKind: ensured.identity.kind,
          identityId: ensured.identity.identityId,
          sessionId: ownerSessionId,
          verified: true,
        },
        resource: {
          type: 'history_session',
          id: ownerSessionId,
        },
        metadata: {
          backend: this.store.backend,
          importedCount: result.importedCount,
        },
      });
    }
    return {
      ok: true,
      importedCount: result.importedCount,
      skippedCount,
      entries: result.entries,
      hasSession: true,
      persisted: true,
      backend: this.store.backend,
      maxEntries,
    };
  }

  public async deleteEntryForRequest(
    req: Request,
    res: Response,
    rawEntryId: string
  ): Promise<{
    deleted: boolean;
    entries: HistoryEntry[];
    hasSession: boolean;
    backend: HistoryBackend;
  }> {
    const entryId = String(rawEntryId ?? '').trim();
    if (!isValidEntryIdentifier(entryId)) {
      throw new HistoryValidationError('INVALID_ENTRY_ID', 'Invalid history entry ID.', 400);
    }
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent history storage is not configured.');
    }

    const validated = await this.sessionLifecycle.validateRequestSession(req, res, {
      touch: false,
      clearInvalidCookie: true,
    });
    if (!validated.valid || !validated.session || !validated.identity) {
      return {
        deleted: false,
        entries: [],
        hasSession: false,
        backend: this.store.backend,
      };
    }
    const ownerSessionId = this.identityService.getHistoryOwnerSessionId(validated.identity);
    await this.assertLinkedSessionAccessible(ownerSessionId, req);
    const ownership = this.identityService.verifyHistoryOwnership(
      validated.identity,
      ownerSessionId
    );
    if (!ownership.allowed) {
      if (this.eventService) {
        await this.eventService.emitSafe({
          eventType: 'history.ownership_denied',
          correlationId: this.eventService.getCorrelationIdFromRequest(req, res),
          actor: {
            actorKind: validated.identity.kind,
            identityId: validated.identity.identityId,
            sessionId: validated.session.id,
            verified: true,
          },
          resource: {
            type: 'history_entry',
            id: entryId,
          },
          metadata: {
            reason: ownership.reason ?? 'ownership_mismatch',
            operation: 'delete_history_entry',
          },
        });
      }
      return {
        deleted: false,
        entries: [],
        hasSession: false,
        backend: this.store.backend,
      };
    }
    const result = await this.store.deleteEntry(ownerSessionId, entryId);
    if (this.eventService) {
      await this.eventService.emitSafe({
        eventType: 'history.entry_deleted',
        correlationId: this.eventService.getCorrelationIdFromRequest(req, res),
        actor: {
          actorKind: validated.identity.kind,
          identityId: validated.identity.identityId,
          sessionId: ownerSessionId,
          verified: true,
        },
        resource: {
          type: 'history_entry',
          id: entryId,
        },
        metadata: {
          backend: this.store.backend,
          deleted: result.deleted,
        },
      });
    }
    return {
      deleted: result.deleted,
      entries: result.entries,
      hasSession: true,
      backend: this.store.backend,
    };
  }

  public async clearForRequest(
    req: Request,
    res: Response
  ): Promise<{
    cleared: true;
    entries: HistoryEntry[];
    hasSession: false;
    backend: HistoryBackend;
  }> {
    if (!this.store.isConfigured()) {
      throw new DatabaseNotConfiguredError('Persistent history storage is not configured.');
    }
    if (this.historyOwnershipCheck) {
      const existing = await this.sessionLifecycle.validateRequestSession(req, undefined, {
        touch: false,
        clearInvalidCookie: false,
      });
      if (existing.valid && existing.session) {
        await this.assertLinkedSessionAccessible(existing.session.id, req);
      }
    }
    const revoked = await this.sessionLifecycle.revokeCurrentSession(req, res);
    if (this.eventService) {
      await this.eventService.emitSafe({
        eventType: 'history.cleared',
        correlationId: this.eventService.getCorrelationIdFromRequest(req, res),
        actor: {
          actorKind: 'anonymous_session',
          identityId: revoked.sessionId,
          sessionId: revoked.sessionId,
          verified: Boolean(revoked.sessionId),
        },
        resource: {
          type: 'history_session',
          id: revoked.sessionId,
        },
        metadata: {
          backend: this.store.backend,
          deletedCount: 0,
        },
      });
    }
    return {
      cleared: true,
      entries: [],
      hasSession: false,
      backend: this.store.backend,
    };
  }

  /**
   * Automatically persists a generated Search response into the caller's isolated history session.
   * Never throws or silently claims success when DB writes fail or storage is unconfigured.
   */
  public async persistSearchOutcome(
    req: Request,
    res: Response,
    searchResult: WebSearchResponse
  ): Promise<HistoryMutationResult> {
    return this.persistEntryFromExecution(req, res, buildSearchHistoryEntry(searchResult));
  }

  /**
   * Automatically persists a generated Investigation report into the caller's isolated history session.
   * Never throws or silently claims success when DB writes fail or storage is unconfigured.
   */
  public async persistInvestigationOutcome(
    req: Request,
    res: Response,
    report: InvestigationReport
  ): Promise<HistoryMutationResult> {
    return this.persistEntryFromExecution(req, res, buildInvestigationHistoryEntry(report));
  }

  private async persistEntryFromExecution(
    req: Request,
    res: Response,
    entry: HistoryEntry
  ): Promise<HistoryMutationResult> {
    const env = this.getEnv();
    if (!verifyHistoryMutationRequest(req, env)) {
      const outcome: HistoryMutationResult = {
        persisted: false,
        status: 'skipped_csrf',
        backend: this.store.backend,
        hasSession: false,
        errorCode: 'CSRF_VERIFICATION_REQUIRED',
        message: 'Automatic history persistence requires trusted client origin and X-Requested-With header.',
      };
      applyHistoryResponseHeaders(res, outcome);
      return outcome;
    }

    if (!this.store.isConfigured()) {
      const outcome: HistoryMutationResult = {
        persisted: false,
        status: 'not_configured',
        backend: this.store.backend,
        hasSession: false,
        errorCode: 'DATABASE_NOT_CONFIGURED',
        message: 'Persistent history storage is not configured.',
      };
      applyHistoryResponseHeaders(res, outcome);
      return outcome;
    }

    try {
      const saved = await this.saveEntryForRequest(req, res, entry);
      if (!saved.ok) {
        const outcome: HistoryMutationResult = {
          persisted: false,
          status: 'rate_limited',
          backend: this.store.backend,
          hasSession: false,
          errorCode: 'SESSION_CREATE_RATE_LIMIT',
          message: 'Session creation rate limit exceeded for automatic history persistence.',
          retryAfterSec: saved.retryAfterSec,
        };
        applyHistoryResponseHeaders(res, outcome);
        return outcome;
      }

      const outcome: HistoryMutationResult = {
        persisted: true,
        status: 'persisted',
        backend: saved.backend,
        hasSession: true,
        entry: saved.entry,
        entries: saved.entries,
      };
      applyHistoryResponseHeaders(res, outcome);
      return outcome;
    } catch (err) {
      if (err instanceof HistoryValidationError) {
        const outcome: HistoryMutationResult = {
          persisted: false,
          status: 'validation_error',
          backend: this.store.backend,
          hasSession: false,
          errorCode: err.code,
          message: err.message,
        };
        applyHistoryResponseHeaders(res, outcome);
        return outcome;
      }
      if (err instanceof DatabaseNotConfiguredError) {
        const outcome: HistoryMutationResult = {
          persisted: false,
          status: 'not_configured',
          backend: this.store.backend,
          hasSession: false,
          errorCode: err.code,
          message: 'Persistent history storage is not configured.',
        };
        applyHistoryResponseHeaders(res, outcome);
        return outcome;
      }
      const diagnostic = logSafeHistoryPersistenceFailure(
        `persist_${entry.type}`,
        err,
        this.store.backend,
        this.getEnv()
      );
      const outcome: HistoryMutationResult = {
        persisted: false,
        status: 'database_error',
        backend: this.store.backend,
        hasSession: false,
        errorCode: 'HISTORY_STORAGE_UNAVAILABLE',
        message: 'Persistent history storage write failed.',
      };
      if (this.eventService) {
        await this.eventService.emitSafe({
          eventType: 'history.persistence_degraded',
          correlationId: this.eventService.getCorrelationIdFromRequest(req, res),
          actor: {
            actorKind: 'system',
            verified: false,
          },
          resource: {
            type: 'history_entry',
            id: entry.id,
          },
          metadata: {
            operation: entry.type,
            errorCode: diagnostic.diagnosticCode,
          },
        });
      }
      applyHistoryResponseHeaders(res, outcome);
      return outcome;
    }
  }
}

export function createHistoryPersistenceService(
  store: HistoryStore,
  options?: HistoryPersistenceServiceOptions
): HistoryPersistenceService {
  return new HistoryPersistenceService(store, options);
}
