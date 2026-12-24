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
import { isValidEntryIdentifier } from './idGenerator.js';
import {
  createIdentityService,
  type IdentityService,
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

export interface HistoryPersistenceServiceOptions {
  getEnv?: () => NodeJS.ProcessEnv;
  sessionCreateRateLimitMax?: number;
  identityService?: IdentityService;
  sessionLifecycle?: SessionLifecycleService;
  auditStore?: Phase2Store;
  auditService?: AuditService;
  eventService?: EventService;
}

export class HistoryPersistenceService {
  private readonly store: HistoryStore;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly identityService: IdentityService;
  private readonly sessionLifecycle: SessionLifecycleService;
  private readonly eventService: EventService | null;

  constructor(store: HistoryStore, options?: HistoryPersistenceServiceOptions) {
    this.store = store;
    this.getEnv = options?.getEnv ?? (() => process.env);
    this.identityService =
      options?.identityService ??
      createIdentityService({ eventService: options?.eventService });
    this.eventService = options?.eventService ?? null;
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

  public get backend(): HistoryBackend {
    return this.store.backend;
  }

  public isConfigured(): boolean {
    return this.store.isConfigured();
  }

  public getSessionLifecycleService(): SessionLifecycleService {
    return this.sessionLifecycle;
  }

  public getIdentityService(): IdentityService {
    return this.identityService;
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
            type: 'history_session',
            id: ownerSessionId,
          },
          metadata: {
            reason: ownership.reason ?? 'ownership_mismatch',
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
            errorCode: 'HISTORY_STORAGE_UNAVAILABLE',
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
