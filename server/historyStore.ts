import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { URL } from 'node:url';
import { z } from 'zod';
import type {
  AssessmentLabel,
  HistoryEntry,
  InvestigationReport,
  Language,
  WebSearchResponse,
} from '../src/types/veriq.js';
import {
  DatabaseNotConfiguredError,
  resolvePhase2SqlitePath,
} from './phase2Db.js';
import {
  ManagedPostgresStoreLifecycle,
  PostgresConfigurationError,
  PostgresNodeAdapter,
  resolvePostgresConnectionString,
} from './postgresAdapter.js';
import { generateUuidV7, isValidUuid } from './services/idGenerator.js';
import {
  generateSecureSessionToken as generateOpaqueSessionToken,
  hashSessionToken,
  isValidSessionTokenFormat,
} from './services/sessionToken.js';

export { generateOpaqueSessionToken, hashSessionToken, isValidSessionTokenFormat };

const historySessionQueues = new Map<string, Promise<void>>();

function runPerSession<T>(sessionId: string, task: () => Promise<T>): Promise<T> {
  const run = (historySessionQueues.get(sessionId) ?? Promise.resolve()).then(task);
  const tail: Promise<void> = run.then(() => {}, () => {}).then(() => {
    if (historySessionQueues.get(sessionId) === tail) historySessionQueues.delete(sessionId);
  });
  historySessionQueues.set(sessionId, tail);
  return run;
}

export type HistoryBackend = 'postgres' | 'sqlite';

export const HISTORY_DEFAULT_TTL_DAYS = 30;
export const HISTORY_MAX_TTL_DAYS = 90;
export const HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS = 90;
export const HISTORY_DEFAULT_MAX_ENTRIES = 50;
export const HISTORY_MAX_ENTRY_BYTES = 250 * 1024; // 250 KB per entry
export const HISTORY_MAX_IMPORT_BATCH = 50;

const ENTRY_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

export const HISTORY_DEFAULT_REQUIRED_DB_ROLE = 'veriq_api_history';

export const FORBIDDEN_HISTORY_DB_ROLES = new Set([
  'veriq_api_admin',
  'veriq_crawler_rw',
  'veriq_api_ro',
  'veriq_backup_ro',
  'neondb_owner',
  'postgres',
]);

export const ASSESSMENT_LABELS = [
  'Strongly Supported',
  'Partially Supported',
  'Mixed Evidence',
  'Not Sufficiently Supported',
  'Contradicted by Available Evidence',
] as const;

const LanguageSchema = z.enum(['bn', 'en']);
const AssessmentSchema = z.enum(ASSESSMENT_LABELS);

const InvestigationReportMinimalSchema = z
  .object({
    id: z.string().trim().min(1).max(128),
    query: z.string().trim().min(1).max(1000),
    detectedLanguage: LanguageSchema,
    reportLanguage: LanguageSchema,
    createdAt: z.string().trim().min(1).max(64),
    assessment: AssessmentSchema,
    sections: z
      .object({
        directAnswer: z.string(),
        sourceAnalysis: z.array(z.record(z.string(), z.unknown())).max(100),
      })
      .passthrough(),
  })
  .passthrough();

const WebSearchResponseMinimalSchema = z
  .object({
    id: z.string().trim().min(1).max(128),
    query: z.string().trim().min(1).max(1000),
    detectedLanguage: LanguageSchema,
    responseLanguage: LanguageSchema,
    createdAt: z.string().trim().min(1).max(64),
    overview: z.string(),
    sources: z.array(z.record(z.string(), z.unknown())).max(100),
  })
  .passthrough();

export const HistoryEntryInputSchema = z
  .object({
    id: z.string().trim().regex(ENTRY_ID_RE),
    type: z.enum(['investigation', 'search']),
    query: z.string().trim().min(1).max(1000),
    language: LanguageSchema,
    createdAt: z.string().trim().min(1).max(64),
    assessment: AssessmentSchema.optional(),
    sourceCount: z.number().int().min(0).max(500),
    report: InvestigationReportMinimalSchema.optional(),
    searchResult: WebSearchResponseMinimalSchema.optional(),
  })
  .strict();

export class HistoryValidationError extends Error {
  public readonly code: string;
  public readonly status: number;

  constructor(code: string, message: string, status = 400) {
    super(message);
    this.name = 'HistoryValidationError';
    this.code = code;
    this.status = status;
  }
}

export interface ClientSessionRecord {
  id: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
}

export function resolveHistorySessionTtlMs(env: NodeJS.ProcessEnv = process.env): number {
  const rawDays = (env.HISTORY_SESSION_TTL_DAYS ?? '').trim();
  if (rawDays) {
    const parsed = Number.parseInt(rawDays, 10);
    if (Number.isInteger(parsed) && parsed >= 1 && parsed <= HISTORY_MAX_TTL_DAYS) {
      return parsed * 24 * 60 * 60 * 1000;
    }
  }
  return HISTORY_DEFAULT_TTL_DAYS * 24 * 60 * 60 * 1000;
}

export function resolveHistoryAbsoluteLifetimeMs(env: NodeJS.ProcessEnv = process.env): number {
  const rawDays = (env.HISTORY_SESSION_MAX_LIFETIME_DAYS ?? '').trim();
  if (rawDays) {
    const parsed = Number.parseInt(rawDays, 10);
    if (Number.isInteger(parsed) && parsed >= 1 && parsed <= HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS) {
      return parsed * 24 * 60 * 60 * 1000;
    }
  }
  return HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS * 24 * 60 * 60 * 1000;
}

export function resolveHistoryMaxEntries(env: NodeJS.ProcessEnv = process.env): number {
  const raw = (env.HISTORY_MAX_ENTRIES_PER_SESSION ?? '').trim();
  if (raw) {
    const parsed = Number.parseInt(raw, 10);
    if (Number.isInteger(parsed) && parsed >= 5 && parsed <= 200) {
      return parsed;
    }
  }
  return HISTORY_DEFAULT_MAX_ENTRIES;
}

function normalizeIsoTimestamp(raw: string): string {
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) {
    throw new HistoryValidationError(
      'INVALID_HISTORY_TIMESTAMP',
      'History entry createdAt must be a valid ISO timestamp.',
      400
    );
  }
  return new Date(ms).toISOString();
}

export interface NormalizedHistoryEntry {
  entry: HistoryEntry;
  payloadJson: string;
  payloadObj: Record<string, unknown>;
}

export function validateAndNormalizeHistoryEntry(raw: unknown): NormalizedHistoryEntry {
  const parsed = HistoryEntryInputSchema.safeParse(raw);
  if (!parsed.success) {
    throw new HistoryValidationError(
      'INVALID_HISTORY_ENTRY',
      'History entry payload is invalid or missing required fields.',
      400
    );
  }

  const data = parsed.data;
  const createdAt = normalizeIsoTimestamp(data.createdAt);

  if (data.type === 'investigation') {
    if (!data.report || data.searchResult) {
      throw new HistoryValidationError(
        'INVALID_HISTORY_PAYLOAD',
        'Investigation history entries must include report and omit searchResult.',
        400
      );
    }
    const normalizedReport = data.report as unknown as InvestigationReport;
    const entry: HistoryEntry = {
      id: data.id,
      type: 'investigation',
      query: data.query,
      language: data.language,
      createdAt,
      assessment: data.assessment ?? normalizedReport.assessment,
      sourceCount: Math.max(0, data.sourceCount),
      report: normalizedReport,
    };
    const payloadObj: Record<string, unknown> = { report: normalizedReport };
    const payloadJson = JSON.stringify(payloadObj);
    if (Buffer.byteLength(payloadJson, 'utf8') > HISTORY_MAX_ENTRY_BYTES) {
      throw new HistoryValidationError(
        'HISTORY_ENTRY_TOO_LARGE',
        `History entry payload exceeds maximum allowed size (${HISTORY_MAX_ENTRY_BYTES} bytes).`,
        413
      );
    }
    return { entry, payloadJson, payloadObj };
  }

  if (!data.searchResult || data.report) {
    throw new HistoryValidationError(
      'INVALID_HISTORY_PAYLOAD',
      'Search history entries must include searchResult and omit report.',
      400
    );
  }
  const normalizedSearch = data.searchResult as unknown as WebSearchResponse;
  const entry: HistoryEntry = {
    id: data.id,
    type: 'search',
    query: data.query,
    language: data.language,
    createdAt,
    sourceCount: Math.max(0, data.sourceCount),
    searchResult: normalizedSearch,
  };
  const payloadObj: Record<string, unknown> = { searchResult: normalizedSearch };
  const payloadJson = JSON.stringify(payloadObj);
  if (Buffer.byteLength(payloadJson, 'utf8') > HISTORY_MAX_ENTRY_BYTES) {
    throw new HistoryValidationError(
      'HISTORY_ENTRY_TOO_LARGE',
      `History entry payload exceeds maximum allowed size (${HISTORY_MAX_ENTRY_BYTES} bytes).`,
      413
    );
  }
  return { entry, payloadJson, payloadObj };
}

function toIso(val: unknown): string {
  if (val instanceof Date) return val.toISOString();
  if (typeof val === 'string') {
    const ms = Date.parse(val);
    if (Number.isFinite(ms)) return new Date(ms).toISOString();
  }
  return new Date().toISOString();
}

function mapRowToHistoryEntry(row: Record<string, unknown>): HistoryEntry | null {
  const entryType = row.entry_type === 'investigation' ? 'investigation' : row.entry_type === 'search' ? 'search' : null;
  if (!entryType) return null;

  let payload: Record<string, unknown> | null = null;
  const rawPayload = row.payload_json;
  if (typeof rawPayload === 'string') {
    try {
      const parsed = JSON.parse(rawPayload);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        payload = parsed as Record<string, unknown>;
      }
    } catch {
      payload = null;
    }
  } else if (rawPayload && typeof rawPayload === 'object' && !Array.isArray(rawPayload)) {
    payload = rawPayload as Record<string, unknown>;
  }

  if (!payload) return null;

  const lang: Language = row.language === 'en' ? 'en' : 'bn';
  const entry: HistoryEntry = {
    id: String(row.entry_id),
    type: entryType,
    query: String(row.query_text),
    language: lang,
    createdAt: toIso(row.created_at),
    sourceCount: Math.max(0, Number(row.source_count ?? 0)),
  };

  if (row.assessment && ASSESSMENT_LABELS.includes(row.assessment as AssessmentLabel)) {
    entry.assessment = row.assessment as AssessmentLabel;
  }

  if (entryType === 'investigation' && payload.report && typeof payload.report === 'object') {
    entry.report = payload.report as InvestigationReport;
    return entry;
  }
  if (entryType === 'search' && payload.searchResult && typeof payload.searchResult === 'object') {
    entry.searchResult = payload.searchResult as WebSearchResponse;
    return entry;
  }

  return null;
}

export interface SessionTokenInspection {
  state: 'active' | 'expired' | 'not_found';
  session: ClientSessionRecord | null;
}

export interface RotateSessionTokenInput {
  sessionId: string;
  expectedCurrentTokenHash: string;
  newTokenHash: string;
  ttlMs: number;
  maxAbsoluteLifetimeMs?: number;
}

export interface HistoryStore {
  readonly backend: HistoryBackend;
  isConfigured(): boolean;
  healthCheck(): Promise<boolean>;
  inspectSessionToken(rawToken: string, maxAbsoluteLifetimeMs?: number): Promise<SessionTokenInspection>;
  findActiveSessionByToken(rawToken: string): Promise<ClientSessionRecord | null>;
  findSessionById(sessionId: string): Promise<ClientSessionRecord | null>;
  createSession(ttlMs: number): Promise<{ session: ClientSessionRecord; token: string }>;
  touchSession(sessionId: string, ttlMs: number): Promise<void>;
  renewSession(sessionId: string, ttlMs: number): Promise<ClientSessionRecord | null>;
  rotateSessionToken(input: RotateSessionTokenInput): Promise<ClientSessionRecord | null>;
  listEntries(sessionId: string, limit?: number): Promise<HistoryEntry[]>;
  upsertEntry(sessionId: string, entry: NormalizedHistoryEntry, maxEntries: number): Promise<HistoryEntry[]>;
  importEntries(
    sessionId: string,
    entries: NormalizedHistoryEntry[],
    maxEntries: number
  ): Promise<{ entries: HistoryEntry[]; importedCount: number }>;
  deleteEntry(sessionId: string, entryId: string): Promise<{ deleted: boolean; entries: HistoryEntry[] }>;
  clearSessionAndEntries(sessionId: string): Promise<void>;
  close(): Promise<void>;
}

export class HistorySqliteStore implements HistoryStore {
  public readonly backend: 'sqlite' = 'sqlite';
  public readonly dbPath: string;
  private readonly db: DatabaseSync;

  constructor(dbPath?: string) {
    this.dbPath = resolvePhase2SqlitePath(dbPath);
    if (this.dbPath !== ':memory:') {
      const parentDir = path.dirname(path.resolve(this.dbPath));
      fs.mkdirSync(parentDir, { recursive: true });
    }
    this.db = new DatabaseSync(this.dbPath, {
      timeout: 5000,
      enableForeignKeyConstraints: true,
    });
    if (this.dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;');
    }
    this.initialize();
  }

  public isConfigured(): boolean {
    return true;
  }

  public getDatabase(): DatabaseSync {
    return this.db;
  }

  public initialize(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS client_sessions (
        id TEXT PRIMARY KEY,
        token_sha256 TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_sqlite_client_sessions_expires_at
        ON client_sessions (expires_at);

      CREATE TABLE IF NOT EXISTS investigation_history (
        session_id TEXT NOT NULL REFERENCES client_sessions(id) ON DELETE CASCADE,
        entry_id TEXT NOT NULL,
        entry_type TEXT NOT NULL CHECK (entry_type IN ('investigation', 'search')),
        query_text TEXT NOT NULL,
        language TEXT NOT NULL CHECK (language IN ('bn', 'en')),
        assessment TEXT,
        source_count INTEGER NOT NULL DEFAULT 0 CHECK (source_count >= 0),
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        synced_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (session_id, entry_id)
      );

      CREATE INDEX IF NOT EXISTS idx_sqlite_investigation_history_session_created
        ON investigation_history (session_id, created_at DESC, synced_at DESC);
    `);
  }

  public async healthCheck(): Promise<boolean> {
    try {
      const row = this.db.prepare('SELECT 1 AS ok').get() as { ok: number } | undefined;
      return row?.ok === 1;
    } catch {
      return false;
    }
  }

  private pruneExpiredSessions(nowIso: string): void {
    this.db.prepare('DELETE FROM client_sessions WHERE expires_at <= ?').run(nowIso);
  }

  public async inspectSessionToken(
    rawToken: string,
    maxAbsoluteLifetimeMs = HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS * 24 * 60 * 60 * 1000
  ): Promise<SessionTokenInspection> {
    if (!isValidSessionTokenFormat(rawToken)) {
      return { state: 'not_found', session: null };
    }
    const digest = hashSessionToken(rawToken);
    const nowMs = Date.now();
    const minCreatedMs = nowMs - Math.max(60_000, maxAbsoluteLifetimeMs);
    const row = this.db
      .prepare(
        `
        SELECT id, created_at, last_seen_at, expires_at
        FROM client_sessions
        WHERE token_sha256 = ?
        LIMIT 1;
        `
      )
      .get(digest) as Record<string, unknown> | undefined;
    if (!row) {
      return { state: 'not_found', session: null };
    }
    const session: ClientSessionRecord = {
      id: String(row.id),
      createdAt: toIso(row.created_at),
      lastSeenAt: toIso(row.last_seen_at),
      expiresAt: toIso(row.expires_at),
    };
    const createdMs = Date.parse(session.createdAt);
    const expiresMs = Date.parse(session.expiresAt);
    if (
      !Number.isFinite(expiresMs) ||
      expiresMs <= nowMs ||
      !Number.isFinite(createdMs) ||
      createdMs < minCreatedMs
    ) {
      return { state: 'expired', session };
    }
    return { state: 'active', session };
  }

  public async findActiveSessionByToken(
    rawToken: string,
    maxAbsoluteLifetimeMs = HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS * 24 * 60 * 60 * 1000
  ): Promise<ClientSessionRecord | null> {
    const inspected = await this.inspectSessionToken(rawToken, maxAbsoluteLifetimeMs);
    return inspected.state === 'active' ? inspected.session : null;
  }

  public async findSessionById(sessionId: string): Promise<ClientSessionRecord | null> {
    if (!isValidUuid(sessionId)) {
      return null;
    }
    const nowMs = Date.now();
    const maxAgeMs = resolveHistoryAbsoluteLifetimeMs();
    const minCreatedIso = new Date(nowMs - maxAgeMs).toISOString();
    const nowIso = new Date(nowMs).toISOString();
    const row = this.db
      .prepare(
        `
        SELECT id, created_at, last_seen_at, expires_at
        FROM client_sessions
        WHERE id = ? AND expires_at > ? AND created_at >= ?
        LIMIT 1;
        `
      )
      .get(sessionId.trim().toLowerCase(), nowIso, minCreatedIso) as
      | Record<string, unknown>
      | undefined;
    if (!row) return null;
    return {
      id: String(row.id),
      createdAt: toIso(row.created_at),
      lastSeenAt: toIso(row.last_seen_at),
      expiresAt: toIso(row.expires_at),
    };
  }

  public async createSession(
    ttlMs: number,
    maxAbsoluteLifetimeMs = HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS * 24 * 60 * 60 * 1000
  ): Promise<{ session: ClientSessionRecord; token: string }> {
    const token = generateOpaqueSessionToken();
    const digest = hashSessionToken(token);
    const id = generateUuidV7();
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const boundedTtl = Math.min(Math.max(60_000, ttlMs), Math.max(60_000, maxAbsoluteLifetimeMs));
    const expiresIso = new Date(nowMs + boundedTtl).toISOString();

    if (crypto.randomInt(0, 20) === 0) {
      this.pruneExpiredSessions(nowIso);
    }
    this.db
      .prepare(
        `
        INSERT INTO client_sessions (id, token_sha256, created_at, last_seen_at, expires_at)
        VALUES (?, ?, ?, ?, ?);
        `
      )
      .run(id, digest, nowIso, nowIso, expiresIso);

    return {
      token,
      session: {
        id,
        createdAt: nowIso,
        lastSeenAt: nowIso,
        expiresAt: expiresIso,
      },
    };
  }

  public async renewSession(
    sessionId: string,
    ttlMs: number,
    maxAbsoluteLifetimeMs = HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS * 24 * 60 * 60 * 1000
  ): Promise<ClientSessionRecord | null> {
    if (!isValidUuid(sessionId)) {
      return null;
    }
    const cleanId = sessionId.trim().toLowerCase();
    const row = this.db
      .prepare('SELECT id, created_at, expires_at FROM client_sessions WHERE id = ? LIMIT 1;')
      .get(cleanId) as { id: string; created_at: string; expires_at: string } | undefined;
    if (!row) return null;

    const nowMs = Date.now();
    const createdMs = Date.parse(row.created_at);
    const expiresMs = Date.parse(row.expires_at);
    const minCreatedMs = nowMs - Math.max(60_000, maxAbsoluteLifetimeMs);
    if (
      !Number.isFinite(expiresMs) ||
      expiresMs <= nowMs ||
      !Number.isFinite(createdMs) ||
      createdMs < minCreatedMs
    ) {
      return null;
    }

    const maxCapMs = createdMs + Math.max(60_000, maxAbsoluteLifetimeMs);
    const targetExpMs = Math.min(maxCapMs, nowMs + Math.max(60_000, ttlMs));
    const safeExpMs = Math.max(createdMs + 1000, targetExpMs);
    const nowIso = new Date(nowMs).toISOString();
    const nextExpiresIso = new Date(safeExpMs).toISOString();

    const updateRes = this.db
      .prepare(
        `
        UPDATE client_sessions
        SET last_seen_at = ?, expires_at = ?
        WHERE id = ? AND expires_at > ?;
        `
      )
      .run(nowIso, nextExpiresIso, cleanId, nowIso);
    if (Number(updateRes.changes ?? 0) === 0) {
      return null;
    }

    return {
      id: cleanId,
      createdAt: toIso(row.created_at),
      lastSeenAt: nowIso,
      expiresAt: nextExpiresIso,
    };
  }

  public async touchSession(
    sessionId: string,
    ttlMs: number,
    maxAbsoluteLifetimeMs = HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS * 24 * 60 * 60 * 1000
  ): Promise<void> {
    await this.renewSession(sessionId, ttlMs, maxAbsoluteLifetimeMs);
  }

  public async rotateSessionToken(
    input: RotateSessionTokenInput
  ): Promise<ClientSessionRecord | null> {
    if (!isValidUuid(input.sessionId)) {
      return null;
    }
    const cleanId = input.sessionId.trim().toLowerCase();
    const maxAbsoluteLifetimeMs =
      input.maxAbsoluteLifetimeMs ?? HISTORY_MAX_ABSOLUTE_LIFETIME_DAYS * 24 * 60 * 60 * 1000;
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const minCreatedMs = nowMs - Math.max(60_000, maxAbsoluteLifetimeMs);

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const row = this.db
        .prepare(
          `
          SELECT id, created_at, expires_at
          FROM client_sessions
          WHERE id = ? AND token_sha256 = ?
          LIMIT 1;
          `
        )
        .get(cleanId, input.expectedCurrentTokenHash) as
        | { id: string; created_at: string; expires_at: string }
        | undefined;
      if (!row) {
        this.db.exec('ROLLBACK;');
        return null;
      }

      const createdMs = Date.parse(row.created_at);
      const expiresMs = Date.parse(row.expires_at);
      if (
        !Number.isFinite(expiresMs) ||
        expiresMs <= nowMs ||
        !Number.isFinite(createdMs) ||
        createdMs < minCreatedMs
      ) {
        this.db.exec('ROLLBACK;');
        return null;
      }

      const maxCapMs = createdMs + Math.max(60_000, maxAbsoluteLifetimeMs);
      const targetExpMs = Math.min(maxCapMs, nowMs + Math.max(60_000, input.ttlMs));
      const safeExpMs = Math.max(createdMs + 1000, targetExpMs);
      const nextExpiresIso = new Date(safeExpMs).toISOString();

      const updateRes = this.db
        .prepare(
          `
          UPDATE client_sessions
          SET token_sha256 = ?, last_seen_at = ?, expires_at = ?
          WHERE id = ? AND token_sha256 = ? AND expires_at > ?;
          `
        )
        .run(
          input.newTokenHash,
          nowIso,
          nextExpiresIso,
          cleanId,
          input.expectedCurrentTokenHash,
          nowIso
        );
      if (Number(updateRes.changes ?? 0) !== 1) {
        this.db.exec('ROLLBACK;');
        return null;
      }

      this.db.exec('COMMIT;');
      return {
        id: cleanId,
        createdAt: toIso(row.created_at),
        lastSeenAt: nowIso,
        expiresAt: nextExpiresIso,
      };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback errors
      }
      throw err;
    }
  }

  public async listEntries(
    sessionId: string,
    limit = HISTORY_DEFAULT_MAX_ENTRIES
  ): Promise<HistoryEntry[]> {
    const bounded = Math.min(Math.max(1, Math.floor(limit)), 200);
    const rows = this.db
      .prepare(
        `
        SELECT session_id, entry_id, entry_type, query_text, language, assessment,
               source_count, payload_json, created_at, synced_at, updated_at
        FROM investigation_history
        WHERE session_id = ?
        ORDER BY created_at DESC, synced_at DESC
        LIMIT ?;
        `
      )
      .all(sessionId, bounded) as Array<Record<string, unknown>>;

    return rows
      .map(mapRowToHistoryEntry)
      .filter((item): item is HistoryEntry => item !== null);
  }

  private enforceSessionCap(sessionId: string, maxEntries: number): void {
    const bounded = Math.min(Math.max(1, Math.floor(maxEntries)), 200);
    this.db
      .prepare(
        `
        DELETE FROM investigation_history
        WHERE session_id = ?
          AND entry_id NOT IN (
            SELECT entry_id
            FROM investigation_history
            WHERE session_id = ?
            ORDER BY created_at DESC, synced_at DESC
            LIMIT ?
          );
        `
      )
      .run(sessionId, sessionId, bounded);
  }

  public async upsertEntry(
    sessionId: string,
    normalized: NormalizedHistoryEntry,
    maxEntries: number
  ): Promise<HistoryEntry[]> {
    const nowIso = new Date().toISOString();
    const { entry, payloadJson } = normalized;

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      this.db
        .prepare(
          `
          INSERT INTO investigation_history (
            session_id, entry_id, entry_type, query_text, language, assessment,
            source_count, payload_json, created_at, synced_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT (session_id, entry_id) DO UPDATE SET
            entry_type = excluded.entry_type,
            query_text = excluded.query_text,
            language = excluded.language,
            assessment = excluded.assessment,
            source_count = excluded.source_count,
            payload_json = excluded.payload_json,
            created_at = excluded.created_at,
            synced_at = excluded.synced_at,
            updated_at = excluded.updated_at;
          `
        )
        .run(
          sessionId,
          entry.id,
          entry.type,
          entry.query,
          entry.language,
          entry.assessment ?? null,
          entry.sourceCount,
          payloadJson,
          entry.createdAt,
          nowIso,
          nowIso
        );
      this.enforceSessionCap(sessionId, maxEntries);
      this.db.exec('COMMIT;');
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback errors
      }
      throw err;
    }

    return this.listEntries(sessionId, maxEntries);
  }

  public async importEntries(
    sessionId: string,
    entries: NormalizedHistoryEntry[],
    maxEntries: number
  ): Promise<{ entries: HistoryEntry[]; importedCount: number }> {
    const nowIso = new Date().toISOString();
    let importedCount = 0;

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const stmt = this.db.prepare(
        `
        INSERT INTO investigation_history (
          session_id, entry_id, entry_type, query_text, language, assessment,
          source_count, payload_json, created_at, synced_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (session_id, entry_id) DO UPDATE SET
          entry_type = excluded.entry_type,
          query_text = excluded.query_text,
          language = excluded.language,
          assessment = excluded.assessment,
          source_count = excluded.source_count,
          payload_json = excluded.payload_json,
          created_at = excluded.created_at,
          synced_at = excluded.synced_at,
          updated_at = excluded.updated_at;
        `
      );
      for (const item of entries) {
        const { entry, payloadJson } = item;
        stmt.run(
          sessionId,
          entry.id,
          entry.type,
          entry.query,
          entry.language,
          entry.assessment ?? null,
          entry.sourceCount,
          payloadJson,
          entry.createdAt,
          nowIso,
          nowIso
        );
        importedCount += 1;
      }
      this.enforceSessionCap(sessionId, maxEntries);
      this.db.exec('COMMIT;');
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback errors
      }
      throw err;
    }

    return {
      entries: await this.listEntries(sessionId, maxEntries),
      importedCount,
    };
  }

  public async deleteEntry(
    sessionId: string,
    entryId: string
  ): Promise<{ deleted: boolean; entries: HistoryEntry[] }> {
    const res = this.db
      .prepare('DELETE FROM investigation_history WHERE session_id = ? AND entry_id = ?;')
      .run(sessionId, entryId);
    const deleted = Number(res.changes ?? 0) > 0;
    return {
      deleted,
      entries: await this.listEntries(sessionId),
    };
  }

  public async clearSessionAndEntries(sessionId: string): Promise<void> {
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      this.db.prepare('DELETE FROM investigation_history WHERE session_id = ?;').run(sessionId);
      this.db.prepare('DELETE FROM client_sessions WHERE id = ?;').run(sessionId);
      this.db.exec('COMMIT;');
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback errors
      }
      throw err;
    }
  }

  public async close(): Promise<void> {
    try {
      this.db.close();
    } catch {
      // Suppress repeated close errors
    }
  }
}

export interface HistoryPostgresStoreOptions {
  adapter?: PostgresNodeAdapter;
  getEnv?: () => NodeJS.ProcessEnv;
}

export function resolveHistoryPostgresConnectionString(
  env: NodeJS.ProcessEnv = process.env
): string | null {
  const dedicated = (env.DATABASE_URL_HISTORY ?? '').trim();
  if (dedicated) {
    return dedicated;
  }
  // Never fall back silently to admin/owner DATABASE_URL.
  // Shared URL fallback is strictly forbidden in production and requires explicit non-prod opt-in.
  if (env.NODE_ENV !== 'production' && env.ALLOW_SHARED_HISTORY_DATABASE_URL === 'true') {
    return resolvePostgresConnectionString(env);
  }
  return null;
}

export function resolveHistoryRequiredDbRole(
  env: NodeJS.ProcessEnv = process.env
): string {
  const isProd = env.NODE_ENV === 'production';
  const configured = (env.HISTORY_REQUIRED_DB_ROLE ?? '').trim();
  const expectedRole = configured || (isProd ? HISTORY_DEFAULT_REQUIRED_DB_ROLE : '');
  if (expectedRole && FORBIDDEN_HISTORY_DB_ROLES.has(expectedRole)) {
    throw new DatabaseNotConfiguredError(
      'HISTORY_REQUIRED_DB_ROLE must not be set to a privileged or unrelated database role.'
    );
  }
  return expectedRole;
}

const FORBIDDEN_HISTORY_DSN_QUERY_OVERRIDES = new Set([
  'user',
  'password',
  'host',
  'hostaddr',
  'port',
  'database',
  'dbname',
  'service',
]);

const OPTIONS_ROLE_OVERRIDE_RE = /(?:^|[\s;,])-?c?\s*role\s*=/i;

export interface HistoryDsnQueryOverrides {
  hasQueryUserOverride: boolean;
  queryUser: string | null;
  hasQueryOptionsRoleOverride: boolean;
  hasQueryTargetOverride: boolean;
}

export function inspectHistoryDsnQueryOverrides(dsn: string): HistoryDsnQueryOverrides {
  try {
    const parsed = new URL(dsn);
    if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
      return {
        hasQueryUserOverride: false,
        queryUser: null,
        hasQueryOptionsRoleOverride: false,
        hasQueryTargetOverride: false,
      };
    }
    let hasQueryUserOverride = false;
    let queryUser: string | null = null;
    let hasQueryOptionsRoleOverride = false;
    let hasQueryTargetOverride = false;

    for (const [rawKey, rawVal] of parsed.searchParams.entries()) {
      const key = rawKey.toLowerCase();
      if (key === 'user') {
        hasQueryUserOverride = true;
        const trimmed = rawVal.trim();
        if (trimmed) queryUser = trimmed;
      } else if (FORBIDDEN_HISTORY_DSN_QUERY_OVERRIDES.has(key)) {
        hasQueryTargetOverride = true;
      } else if (key === 'options' && OPTIONS_ROLE_OVERRIDE_RE.test(rawVal)) {
        hasQueryOptionsRoleOverride = true;
      }
    }

    return {
      hasQueryUserOverride,
      queryUser,
      hasQueryOptionsRoleOverride,
      hasQueryTargetOverride,
    };
  } catch {
    return {
      hasQueryUserOverride: false,
      queryUser: null,
      hasQueryOptionsRoleOverride: false,
      hasQueryTargetOverride: false,
    };
  }
}

export function extractDsnUsername(dsn: string): string | null {
  try {
    const parsed = new URL(dsn);
    if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
      return null;
    }
    if (!parsed.username) {
      return null;
    }
    const decoded = decodeURIComponent(parsed.username).trim();
    return decoded || null;
  } catch {
    return null;
  }
}

/**
 * Validates the history runtime DSN username strictly BEFORE creating a pool
 * or opening any PostgreSQL connection. Rejects query-parameter overrides
 * (which pg-connection-string applies over URL authority), neondb_owner / admin /
 * crawler roles, and enforces HISTORY_REQUIRED_DB_ROLE without leaking secrets.
 */
export function assertHistoryRuntimeDsnRole(
  dsn: string,
  env: NodeJS.ProcessEnv = process.env
): string | null {
  const expectedRole = resolveHistoryRequiredDbRole(env);
  const overrides = inspectHistoryDsnQueryOverrides(dsn);
  if (overrides.hasQueryUserOverride || overrides.hasQueryOptionsRoleOverride) {
    throw new DatabaseNotConfiguredError(
      'History API refused query-parameter role override in connection string.'
    );
  }
  if (overrides.hasQueryTargetOverride) {
    throw new DatabaseNotConfiguredError(
      'History API refused query-parameter connection override in connection string.'
    );
  }

  const username = extractDsnUsername(dsn) ?? ((env.PGUSER ?? '').trim() || null);
  const isProd = env.NODE_ENV === 'production';

  if (username) {
    if (FORBIDDEN_HISTORY_DB_ROLES.has(username)) {
      throw new DatabaseNotConfiguredError(
        'History API refused privileged or unrelated database role in connection string.'
      );
    }
    if (expectedRole && username !== expectedRole) {
      throw new DatabaseNotConfiguredError(
        'History API connection role does not match required least-privilege role.'
      );
    }
  } else if (isProd || expectedRole) {
    throw new DatabaseNotConfiguredError(
      'History API connection string must specify an explicit least-privilege database role.'
    );
  }

  return username;
}

export class HistoryPostgresStore implements HistoryStore {
  public readonly backend: 'postgres' = 'postgres';
  private readonly injectedAdapter: PostgresNodeAdapter | null;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly lifecycle = new ManagedPostgresStoreLifecycle();
  private ownedAdapter: PostgresNodeAdapter | null = null;
  private ownedDsn: string | null = null;
  private verifiedAdapter: PostgresNodeAdapter | null = null;

  constructor(options?: HistoryPostgresStoreOptions) {
    this.injectedAdapter = options?.adapter ?? null;
    this.getEnv = options?.getEnv ?? (() => process.env);
  }

  public isConfigured(): boolean {
    if (this.lifecycle.isClosed()) return false;
    if (this.injectedAdapter) return true;
    try {
      const env = this.getEnv();
      const dsn = resolveHistoryPostgresConnectionString(env);
      if (!dsn || dsn.includes('CHANGE_ME')) {
        return false;
      }
      assertHistoryRuntimeDsnRole(dsn, env);
      return true;
    } catch {
      return false;
    }
  }

  private resolveAdapter(): PostgresNodeAdapter {
    this.lifecycle.assertOpen('PostgreSQL history store has been shut down.');
    if (this.injectedAdapter) {
      return this.lifecycle.wrapAdapter(this.injectedAdapter);
    }
    const env = this.getEnv();
    let dsn: string | null;
    try {
      dsn = resolveHistoryPostgresConnectionString(env);
    } catch (err) {
      throw new DatabaseNotConfiguredError(
        err instanceof PostgresConfigurationError
          ? err.message
          : 'Invalid PostgreSQL connection parameters.'
      );
    }
    if (!dsn || dsn.includes('CHANGE_ME')) {
      throw new DatabaseNotConfiguredError(
        'PostgreSQL database is not configured for persistent history.'
      );
    }
    assertHistoryRuntimeDsnRole(dsn, env);
    if (this.ownedAdapter && this.ownedDsn === dsn) {
      return this.lifecycle.wrapAdapter(this.ownedAdapter);
    }
    const adapter = new PostgresNodeAdapter({ connectionString: dsn, env });
    this.ownedAdapter = adapter;
    this.ownedDsn = dsn;
    return this.lifecycle.wrapAdapter(adapter);
  }

  private async verifyRuntimeRoleSafety(adapter: PostgresNodeAdapter): Promise<void> {
    const rawTarget = this.injectedAdapter ?? this.ownedAdapter ?? adapter;
    if (this.verifiedAdapter === rawTarget) return;
    const env = this.getEnv();
    const isProd = env.NODE_ENV === 'production';
    const expectedRole = resolveHistoryRequiredDbRole(env);

    const res = await adapter.query(
      `
      SELECT current_user AS role_name,
             r.rolsuper,
             r.rolcreaterole,
             r.rolcreatedb,
             r.rolbypassrls,
             r.rolinherit
      FROM pg_catalog.pg_roles r
      WHERE r.rolname = current_user
      LIMIT 1;
      `
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    if (!row) {
      throw new DatabaseNotConfiguredError('Unable to verify history database role.');
    }

    const roleName = String(row.role_name ?? '').trim();
    const isPrivileged =
      Boolean(row.rolsuper) ||
      Boolean(row.rolcreaterole) ||
      Boolean(row.rolcreatedb) ||
      Boolean(row.rolbypassrls);

    if (isPrivileged || FORBIDDEN_HISTORY_DB_ROLES.has(roleName)) {
      throw new DatabaseNotConfiguredError(
        'History API refused privileged or unrelated database role.'
      );
    }
    if (row.rolinherit === true && (isProd || expectedRole === HISTORY_DEFAULT_REQUIRED_DB_ROLE)) {
      throw new DatabaseNotConfiguredError(
        'History API database role must enforce NOINHERIT.'
      );
    }
    if (expectedRole && roleName !== expectedRole) {
      throw new DatabaseNotConfiguredError(
        'History API database role does not match required least-privilege role.'
      );
    }

    this.verifiedAdapter = rawTarget;
  }

  public async healthCheck(): Promise<boolean> {
    if (this.lifecycle.isClosed() || !this.isConfigured()) return false;
    try {
      const adapter = this.resolveAdapter();
      await this.verifyRuntimeRoleSafety(adapter);
      return await adapter.healthCheck();
    } catch {
      return false;
    }
  }

  public async inspectSessionToken(
    rawToken: string,
    maxAbsoluteLifetimeMs?: number
  ): Promise<SessionTokenInspection> {
    if (!isValidSessionTokenFormat(rawToken)) {
      return { state: 'not_found', session: null };
    }
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const digest = hashSessionToken(rawToken);
    const maxAgeMs = maxAbsoluteLifetimeMs ?? resolveHistoryAbsoluteLifetimeMs(this.getEnv());
    const minCreatedMs = Date.now() - Math.max(60_000, maxAgeMs);
    const res = await adapter.query(
      `
      SELECT id, created_at, last_seen_at, expires_at
      FROM public.client_sessions
      WHERE token_sha256 = $1
      LIMIT 1;
      `,
      [digest]
    );
    const row = res.rows[0];
    if (!row) {
      return { state: 'not_found', session: null };
    }
    const session: ClientSessionRecord = {
      id: String(row.id),
      createdAt: toIso(row.created_at),
      lastSeenAt: toIso(row.last_seen_at),
      expiresAt: toIso(row.expires_at),
    };
    const nowMs = Date.now();
    const createdMs = Date.parse(session.createdAt);
    const expiresMs = Date.parse(session.expiresAt);
    if (
      !Number.isFinite(expiresMs) ||
      expiresMs <= nowMs ||
      !Number.isFinite(createdMs) ||
      createdMs < minCreatedMs
    ) {
      return { state: 'expired', session };
    }
    return { state: 'active', session };
  }

  public async findActiveSessionByToken(rawToken: string): Promise<ClientSessionRecord | null> {
    if (!isValidSessionTokenFormat(rawToken)) {
      return null;
    }
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const digest = hashSessionToken(rawToken);
    const maxAgeMs = resolveHistoryAbsoluteLifetimeMs(this.getEnv());
    const minCreatedIso = new Date(Date.now() - maxAgeMs).toISOString();
    const res = await adapter.query(
      `
      SELECT id, created_at, last_seen_at, expires_at
      FROM public.client_sessions
      WHERE token_sha256 = $1
        AND expires_at > NOW()
        AND created_at >= $2::timestamptz
      LIMIT 1;
      `,
      [digest, minCreatedIso]
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      id: String(row.id),
      createdAt: toIso(row.created_at),
      lastSeenAt: toIso(row.last_seen_at),
      expiresAt: toIso(row.expires_at),
    };
  }

  public async findSessionById(sessionId: string): Promise<ClientSessionRecord | null> {
    if (!isValidUuid(sessionId)) {
      return null;
    }
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const maxAgeMs = resolveHistoryAbsoluteLifetimeMs(this.getEnv());
    const minCreatedIso = new Date(Date.now() - maxAgeMs).toISOString();
    const res = await adapter.query(
      `
      SELECT id, created_at, last_seen_at, expires_at
      FROM public.client_sessions
      WHERE id = $1
        AND expires_at > NOW()
        AND created_at >= $2::timestamptz
      LIMIT 1;
      `,
      [sessionId.trim().toLowerCase(), minCreatedIso]
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      id: String(row.id),
      createdAt: toIso(row.created_at),
      lastSeenAt: toIso(row.last_seen_at),
      expiresAt: toIso(row.expires_at),
    };
  }

  public async createSession(ttlMs: number): Promise<{ session: ClientSessionRecord; token: string }> {
    const token = generateOpaqueSessionToken();
    const digest = hashSessionToken(token);
    const id = generateUuidV7();
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const maxAgeMs = resolveHistoryAbsoluteLifetimeMs(this.getEnv());
    const boundedTtlMs = Math.min(Math.max(60_000, ttlMs), maxAgeMs);
    const expiresIso = new Date(nowMs + boundedTtlMs).toISOString();
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);

    if (crypto.randomInt(0, 20) === 0) {
      await adapter.query(
        `
        DELETE FROM public.client_sessions
        WHERE id IN (
          SELECT id FROM public.client_sessions
          WHERE expires_at <= NOW()
          LIMIT 200
        );
        `
      );
    }
    const res = await adapter.query(
      `
      INSERT INTO public.client_sessions (id, token_sha256, created_at, last_seen_at, expires_at)
      VALUES ($1, $2, $3::timestamptz, $3::timestamptz, $4::timestamptz)
      RETURNING id, created_at, last_seen_at, expires_at;
      `,
      [id, digest, nowIso, expiresIso]
    );
    const row = res.rows[0];
    return {
      token,
      session: {
        id: row ? String(row.id) : id,
        createdAt: toIso(row?.created_at ?? nowIso),
        lastSeenAt: toIso(row?.last_seen_at ?? nowIso),
        expiresAt: toIso(row?.expires_at ?? expiresIso),
      },
    };
  }

  public async renewSession(
    sessionId: string,
    ttlMs: number
  ): Promise<ClientSessionRecord | null> {
    if (!isValidUuid(sessionId)) {
      return null;
    }
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const maxAgeMs = resolveHistoryAbsoluteLifetimeMs(this.getEnv());
    const ttlSec = Math.max(60, Math.floor(Math.min(ttlMs, maxAgeMs) / 1000));
    const maxAgeSec = Math.max(ttlSec, Math.floor(maxAgeMs / 1000));
    const minCreatedIso = new Date(Date.now() - maxAgeMs).toISOString();
    const res = await adapter.query(
      `
      UPDATE public.client_sessions
      SET last_seen_at = NOW(),
          expires_at = GREATEST(
            created_at + INTERVAL '1 second',
            LEAST(
              created_at + make_interval(secs => $3),
              NOW() + make_interval(secs => $2)
            )
          )
      WHERE id = $1
        AND expires_at > NOW()
        AND created_at >= $4::timestamptz
      RETURNING id, created_at, last_seen_at, expires_at;
      `,
      [sessionId.trim().toLowerCase(), ttlSec, maxAgeSec, minCreatedIso]
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      id: String(row.id),
      createdAt: toIso(row.created_at),
      lastSeenAt: toIso(row.last_seen_at),
      expiresAt: toIso(row.expires_at),
    };
  }

  public async touchSession(sessionId: string, ttlMs: number): Promise<void> {
    await this.renewSession(sessionId, ttlMs);
  }

  public async rotateSessionToken(
    input: RotateSessionTokenInput
  ): Promise<ClientSessionRecord | null> {
    if (!isValidUuid(input.sessionId)) {
      return null;
    }
    const cleanId = input.sessionId.trim().toLowerCase();
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const maxAgeMs =
      input.maxAbsoluteLifetimeMs ?? resolveHistoryAbsoluteLifetimeMs(this.getEnv());
    const ttlSec = Math.max(60, Math.floor(Math.min(input.ttlMs, maxAgeMs) / 1000));
    const maxAgeSec = Math.max(ttlSec, Math.floor(maxAgeMs / 1000));
    const minCreatedIso = new Date(Date.now() - maxAgeMs).toISOString();

    return adapter.transaction(async (client) => {
      await client.query(
        "SELECT pg_advisory_xact_lock(hashtextextended('veriq_history_session:' || $1::text, 0));",
        [cleanId]
      );
      const res = await client.query(
        `
        UPDATE public.client_sessions
        SET token_sha256 = $2,
            last_seen_at = NOW(),
            expires_at = GREATEST(
              created_at + INTERVAL '1 second',
              LEAST(
                created_at + make_interval(secs => $5),
                NOW() + make_interval(secs => $4)
              )
            )
        WHERE id = $1
          AND token_sha256 = $3
          AND expires_at > NOW()
          AND created_at >= $6::timestamptz
        RETURNING id, created_at, last_seen_at, expires_at;
        `,
        [
          cleanId,
          input.newTokenHash,
          input.expectedCurrentTokenHash,
          ttlSec,
          maxAgeSec,
          minCreatedIso,
        ]
      );
      const row = res.rows[0];
      if (!row) return null;
      return {
        id: String(row.id),
        createdAt: toIso(row.created_at),
        lastSeenAt: toIso(row.last_seen_at),
        expiresAt: toIso(row.expires_at),
      };
    });
  }

  public async listEntries(
    sessionId: string,
    limit = HISTORY_DEFAULT_MAX_ENTRIES
  ): Promise<HistoryEntry[]> {
    const bounded = Math.min(Math.max(1, Math.floor(limit)), 200);
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const res = await adapter.query(
      `
      SELECT session_id, entry_id, entry_type, query_text, language, assessment,
             source_count, payload_json, created_at, synced_at, updated_at
      FROM public.investigation_history
      WHERE session_id = $1
      ORDER BY created_at DESC, synced_at DESC
      LIMIT $2;
      `,
      [sessionId, bounded]
    );
    return res.rows
      .map((r) => mapRowToHistoryEntry(r as Record<string, unknown>))
      .filter((item): item is HistoryEntry => item !== null);
  }

  public async upsertEntry(
    sessionId: string,
    normalized: NormalizedHistoryEntry,
    maxEntries: number
  ): Promise<HistoryEntry[]> {
    const bounded = Math.min(Math.max(1, Math.floor(maxEntries)), 200);
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const { entry, payloadJson } = normalized;

    return runPerSession(sessionId, () => adapter.transaction(async (client) => {
      // Serialize concurrent upserts & cap enforcement per session without blocking other sessions
      await client.query(
        "SELECT pg_advisory_xact_lock(hashtextextended('veriq_history_session:' || $1::text, 0));",
        [sessionId]
      );
      await client.query(
        `
        INSERT INTO public.investigation_history (
          session_id, entry_id, entry_type, query_text, language, assessment,
          source_count, payload_json, created_at, synced_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::timestamptz, NOW(), NOW())
        ON CONFLICT (session_id, entry_id) DO UPDATE SET
          entry_type = EXCLUDED.entry_type,
          query_text = EXCLUDED.query_text,
          language = EXCLUDED.language,
          assessment = EXCLUDED.assessment,
          source_count = EXCLUDED.source_count,
          payload_json = EXCLUDED.payload_json,
          created_at = EXCLUDED.created_at,
          synced_at = NOW(),
          updated_at = NOW();
        `,
        [
          sessionId,
          entry.id,
          entry.type,
          entry.query,
          entry.language,
          entry.assessment ?? null,
          entry.sourceCount,
          payloadJson,
          entry.createdAt,
        ]
      );

      await client.query(
        `
        DELETE FROM public.investigation_history
        WHERE session_id = $1
          AND entry_id NOT IN (
            SELECT entry_id
            FROM public.investigation_history
            WHERE session_id = $1
            ORDER BY created_at DESC, synced_at DESC
            LIMIT $2
          );
        `,
        [sessionId, bounded]
      );

      const listRes = await client.query(
        `
        SELECT session_id, entry_id, entry_type, query_text, language, assessment,
               source_count, payload_json, created_at, synced_at, updated_at
        FROM public.investigation_history
        WHERE session_id = $1
        ORDER BY created_at DESC, synced_at DESC
        LIMIT $2;
        `,
        [sessionId, bounded]
      );

      return listRes.rows
        .map((r) => mapRowToHistoryEntry(r as Record<string, unknown>))
        .filter((item): item is HistoryEntry => item !== null);
    }));
  }

  public async importEntries(
    sessionId: string,
    entries: NormalizedHistoryEntry[],
    maxEntries: number
  ): Promise<{ entries: HistoryEntry[]; importedCount: number }> {
    const bounded = Math.min(Math.max(1, Math.floor(maxEntries)), 200);
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);

    return adapter.transaction(async (client) => {
      await client.query(
        "SELECT pg_advisory_xact_lock(hashtextextended('veriq_history_session:' || $1::text, 0));",
        [sessionId]
      );
      let importedCount = 0;
      for (const item of entries) {
        const { entry, payloadJson } = item;
        await client.query(
          `
          INSERT INTO public.investigation_history (
            session_id, entry_id, entry_type, query_text, language, assessment,
            source_count, payload_json, created_at, synced_at, updated_at
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::timestamptz, NOW(), NOW())
          ON CONFLICT (session_id, entry_id) DO UPDATE SET
            entry_type = EXCLUDED.entry_type,
            query_text = EXCLUDED.query_text,
            language = EXCLUDED.language,
            assessment = EXCLUDED.assessment,
            source_count = EXCLUDED.source_count,
            payload_json = EXCLUDED.payload_json,
            created_at = EXCLUDED.created_at,
            synced_at = NOW(),
            updated_at = NOW();
          `,
          [
            sessionId,
            entry.id,
            entry.type,
            entry.query,
            entry.language,
            entry.assessment ?? null,
            entry.sourceCount,
            payloadJson,
            entry.createdAt,
          ]
        );
        importedCount += 1;
      }

      await client.query(
        `
        DELETE FROM public.investigation_history
        WHERE session_id = $1
          AND entry_id NOT IN (
            SELECT entry_id
            FROM public.investigation_history
            WHERE session_id = $1
            ORDER BY created_at DESC, synced_at DESC
            LIMIT $2
          );
        `,
        [sessionId, bounded]
      );

      const listRes = await client.query(
        `
        SELECT session_id, entry_id, entry_type, query_text, language, assessment,
               source_count, payload_json, created_at, synced_at, updated_at
        FROM public.investigation_history
        WHERE session_id = $1
        ORDER BY created_at DESC, synced_at DESC
        LIMIT $2;
        `,
        [sessionId, bounded]
      );

      return {
        importedCount,
        entries: listRes.rows
          .map((r) => mapRowToHistoryEntry(r as Record<string, unknown>))
          .filter((item): item is HistoryEntry => item !== null),
      };
    });
  }

  public async deleteEntry(
    sessionId: string,
    entryId: string
  ): Promise<{ deleted: boolean; entries: HistoryEntry[] }> {
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const res = await adapter.query(
      'DELETE FROM public.investigation_history WHERE session_id = $1 AND entry_id = $2;',
      [sessionId, entryId]
    );
    const deleted = Number(res.rowCount ?? 0) > 0;
    return {
      deleted,
      entries: await this.listEntries(sessionId),
    };
  }

  public async clearSessionAndEntries(sessionId: string): Promise<void> {
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    await adapter.transaction(async (client) => {
      await client.query(
        "SELECT pg_advisory_xact_lock(hashtextextended('veriq_history_session:' || $1::text, 0));",
        [sessionId]
      );
      await client.query('DELETE FROM public.investigation_history WHERE session_id = $1;', [
        sessionId,
      ]);
      await client.query('DELETE FROM public.client_sessions WHERE id = $1;', [sessionId]);
    });
  }

  public async close(): Promise<void> {
    return this.lifecycle.drainAndClose(async () => {
      const adapter = this.ownedAdapter;
      this.ownedAdapter = null;
      this.ownedDsn = null;
      this.verifiedAdapter = null;
      if (adapter) {
        await adapter.close();
      }
    });
  }
}

export function createHistoryStore(options?: {
  sqlitePath?: string;
  postgresAdapter?: PostgresNodeAdapter;
  getEnv?: () => NodeJS.ProcessEnv;
}): HistoryStore {
  const getEnv = options?.getEnv ?? (() => process.env);
  const env = getEnv();

  if (options?.postgresAdapter) {
    return new HistoryPostgresStore({ adapter: options.postgresAdapter, getEnv });
  }

  const explicitBackend = (env.VERIQ_STORAGE_BACKEND ?? '').trim().toLowerCase();
  if (options?.sqlitePath || explicitBackend === 'sqlite') {
    return new HistorySqliteStore(options?.sqlitePath);
  }

  // In production, never silently fall back to ephemeral SQLite or admin DATABASE_URL.
  if (env.NODE_ENV === 'production' || explicitBackend === 'postgres') {
    return new HistoryPostgresStore({ getEnv });
  }

  let hasDedicatedPg = false;
  try {
    const dsn = resolveHistoryPostgresConnectionString(env);
    hasDedicatedPg = Boolean(dsn && !dsn.includes('CHANGE_ME'));
  } catch {
    hasDedicatedPg = false;
  }

  if (hasDedicatedPg) {
    return new HistoryPostgresStore({ getEnv });
  }

  return new HistorySqliteStore();
}
