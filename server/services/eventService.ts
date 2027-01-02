import fs from 'node:fs';
import path from 'node:path';
import type { NextFunction, Request, Response } from 'express';
import { DatabaseSync } from 'node:sqlite';
import {
  assertHistoryRuntimeDsnRole,
  resolveHistoryPostgresConnectionString,
  type HistoryBackend,
} from '../historyStore.js';
import {
  DatabaseNotConfiguredError,
  resolvePhase2SqlitePath,
} from '../phase2Db.js';
import {
  ManagedPostgresStoreLifecycle,
  PostgresConfigurationError,
  PostgresNodeAdapter,
} from '../postgresAdapter.js';
import { redactSensitiveText } from '../redaction.js';
import {
  AuditService,
  createAuditService,
  type AuditStatus,
} from './auditService.js';
import {
  EventDispatcher,
  type DispatchReport,
  type EventDispatcherOptions,
  type EventHandlerFn,
  type RegisterHandlerOptions,
} from './eventDispatcher.js';
import {
  CORRELATION_HEADER,
  EVENT_REGISTRY,
  generateCorrelationId,
  sanitizeCorrelationId,
  validateAndBuildEvent,
  type EmitEventInput,
  type EventCategory,
  type VeriqDomainEvent,
  type VeriqEventType,
} from './eventRegistry.js';
import { isValidUuid } from './idGenerator.js';
import { generateSecureSessionToken, hashSessionToken } from './sessionToken.js';

export type DurableEventStatus = 'created' | 'processing' | 'processed' | 'failed';

export interface DurableEventRecord {
  id: string;
  eventType: VeriqEventType;
  category: EventCategory;
  status: DurableEventStatus;
  correlationId: string | null;
  idempotencyKey: string | null;
  actor: string;
  identityId: string | null;
  targetType: string | null;
  targetId: string | null;
  payload: VeriqDomainEvent;
  attemptCount: number;
  maxAttempts: number;
  nextAttemptAt: string;
  leaseOwner: string | null;
  leaseTokenHash: string | null;
  leaseExpiresAt: string | null;
  errorCode: string | null;
  errorMessage: string | null;
  processedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ClaimedDurableEvent {
  record: DurableEventRecord;
  leaseToken: string;
  leaseTokenHash: string;
}

export interface DurableEventTransitionResult {
  applied: boolean;
  record: DurableEventRecord | null;
  reason?: 'updated' | 'not_found' | 'stale_worker_or_invalid_state';
}

export interface DurableEventRecoveryOutcome {
  requeuedCount: number;
  failedCount: number;
  requeuedIds: string[];
  failedIds: string[];
}

export interface DurableEventStore {
  readonly backend: HistoryBackend;
  isConfigured(): boolean;
  healthCheck(): Promise<boolean>;
  close?(): void | Promise<void>;
  enqueueEvent(input: {
    event: VeriqDomainEvent;
    maxAttempts?: number;
  }): Promise<{ record: DurableEventRecord; deduplicated: boolean }>;
  getEventById(eventId: string): Promise<DurableEventRecord | null>;
  listEventsByCorrelation(correlationId: string, limit?: number): Promise<DurableEventRecord[]>;
  claimNextEvent(options: {
    workerId: string;
    leaseDurationMs?: number;
  }): Promise<ClaimedDurableEvent | null>;
  completeEvent(
    eventId: string,
    expectedLeaseTokenHash: string
  ): Promise<DurableEventTransitionResult>;
  failOrRetryEvent(input: {
    eventId: string;
    expectedLeaseTokenHash: string;
    errorCode: string;
    errorMessage: string;
    retryDelayMs: number;
  }): Promise<DurableEventTransitionResult>;
  recoverAbandonedEvents(retryBaseDelayMs?: number): Promise<DurableEventRecoveryOutcome>;
}

const DEFAULT_OUTBOX_MAX_ATTEMPTS = 5;
const DEFAULT_OUTBOX_LEASE_MS = 30_000;
const DEFAULT_OUTBOX_BACKOFF_MS = 250;
const MAX_OUTBOX_BACKOFF_MS = 60_000;

function computeOutboxBackoffMs(attemptCount: number, baseMs = DEFAULT_OUTBOX_BACKOFF_MS): number {
  const exponent = Math.max(0, Math.min(12, Math.floor(attemptCount) - 1));
  return Math.min(MAX_OUTBOX_BACKOFF_MS, Math.max(25, baseMs) * Math.pow(2, exponent));
}

function toIso(val: unknown): string {
  if (val instanceof Date) return val.toISOString();
  if (typeof val === 'string' && val.trim()) {
    const parsed = Date.parse(val);
    if (Number.isFinite(parsed)) return new Date(parsed).toISOString();
  }
  return new Date().toISOString();
}

function toIsoOrNull(val: unknown): string | null {
  if (val === null || val === undefined || val === '') return null;
  if (val instanceof Date) return val.toISOString();
  if (typeof val === 'string' && val.trim()) {
    const parsed = Date.parse(val);
    if (Number.isFinite(parsed)) return new Date(parsed).toISOString();
  }
  return null;
}

type RawEventRow = {
  id: string;
  event_type: string;
  category: EventCategory;
  status: DurableEventStatus;
  correlation_id: string | null;
  idempotency_key: string | null;
  actor: string;
  identity_id: string | null;
  target_type: string | null;
  target_id: string | null;
  payload_json: string | VeriqDomainEvent;
  attempt_count: number;
  max_attempts: number;
  next_attempt_at: string | Date;
  lease_owner: string | null;
  lease_token: string | null;
  lease_expires_at: string | Date | null;
  error_code: string | null;
  error_message: string | null;
  processed_at: string | Date | null;
  created_at: string | Date;
  updated_at: string | Date;
};

function mapEventRow(row: RawEventRow): DurableEventRecord {
  const payload =
    typeof row.payload_json === 'string'
      ? (JSON.parse(row.payload_json) as VeriqDomainEvent)
      : row.payload_json;
  return {
    id: row.id,
    eventType: row.event_type as VeriqEventType,
    category: row.category,
    status: row.status,
    correlationId: row.correlation_id,
    idempotencyKey: row.idempotency_key,
    actor: row.actor,
    identityId: row.identity_id,
    targetType: row.target_type,
    targetId: row.target_id,
    payload,
    attemptCount: Number(row.attempt_count ?? 0),
    maxAttempts: Number(row.max_attempts ?? DEFAULT_OUTBOX_MAX_ATTEMPTS),
    nextAttemptAt: toIso(row.next_attempt_at),
    leaseOwner: row.lease_owner,
    leaseTokenHash: row.lease_token,
    leaseExpiresAt: toIsoOrNull(row.lease_expires_at),
    errorCode: row.error_code,
    errorMessage: row.error_message,
    processedAt: toIsoOrNull(row.processed_at),
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

/**
 * SQLite durable event outbox store for local dev / automated offline test parity.
 * Mirrors PostgreSQL migration 008_durable_event_outbox.sql constraints and leasing semantics.
 */
export class SqliteDurableEventStore implements DurableEventStore {
  public readonly backend: HistoryBackend = 'sqlite';
  private readonly db: DatabaseSync;
  private readonly ownsDb: boolean;
  private configured = true;

  constructor(sqlitePathOrDb: string | DatabaseSync = resolvePhase2SqlitePath()) {
    if (typeof sqlitePathOrDb === 'string') {
      if (sqlitePathOrDb !== ':memory:') {
        fs.mkdirSync(path.dirname(sqlitePathOrDb), { recursive: true });
      }
      this.db = new DatabaseSync(sqlitePathOrDb);
      this.ownsDb = true;
      this.db.exec('PRAGMA journal_mode = WAL;');
      this.db.exec('PRAGMA foreign_keys = ON;');
      this.db.exec('PRAGMA busy_timeout = 5000;');
    } else {
      this.db = sqlitePathOrDb;
      this.ownsDb = false;
    }
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS domain_events (
        id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        category TEXT NOT NULL CHECK (category IN ('identity', 'session', 'search', 'investigation', 'jobs', 'history', 'domain', 'admin')),
        status TEXT NOT NULL DEFAULT 'created' CHECK (status IN ('created', 'processing', 'processed', 'failed')),
        correlation_id TEXT,
        idempotency_key TEXT,
        actor TEXT NOT NULL DEFAULT 'system',
        identity_id TEXT,
        target_type TEXT,
        target_id TEXT,
        payload_json TEXT NOT NULL,
        attempt_count INTEGER NOT NULL DEFAULT 0,
        max_attempts INTEGER NOT NULL DEFAULT 5,
        next_attempt_at TEXT NOT NULL,
        lease_owner TEXT,
        lease_token TEXT,
        lease_expires_at TEXT,
        error_code TEXT,
        error_message TEXT,
        processed_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE UNIQUE INDEX IF NOT EXISTS idx_domain_events_idempotency_unique
        ON domain_events (idempotency_key)
        WHERE idempotency_key IS NOT NULL;

      CREATE INDEX IF NOT EXISTS idx_domain_events_claimable
        ON domain_events (status, next_attempt_at, created_at);

      CREATE INDEX IF NOT EXISTS idx_domain_events_correlation
        ON domain_events (correlation_id, created_at DESC);
    `);
  }

  public isConfigured(): boolean {
    return this.configured;
  }

  public close(): void {
    if (!this.configured) return;
    this.configured = false;
    if (this.ownsDb) {
      try {
        this.db.close();
      } catch {
        // Suppress repeated close errors
      }
    }
  }

  public async healthCheck(): Promise<boolean> {
    if (!this.configured) return false;
    const row = this.db.prepare('SELECT 1 AS ok').get() as { ok: number } | undefined;
    return row?.ok === 1;
  }

  public async enqueueEvent(input: {
    event: VeriqDomainEvent;
    maxAttempts?: number;
  }): Promise<{ record: DurableEventRecord; deduplicated: boolean }> {
    const nowIso = new Date().toISOString();
    const maxAttempts = Math.min(20, Math.max(1, input.maxAttempts ?? DEFAULT_OUTBOX_MAX_ATTEMPTS));
    const event = input.event;

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      if (event.idempotencyKey) {
        const existing = this.db
          .prepare('SELECT * FROM domain_events WHERE idempotency_key = ? LIMIT 1')
          .get(event.idempotencyKey) as RawEventRow | undefined;
        if (existing) {
          this.db.exec('COMMIT;');
          return { record: mapEventRow(existing), deduplicated: true };
        }
      }

      const existingById = this.db
        .prepare('SELECT * FROM domain_events WHERE id = ? LIMIT 1')
        .get(event.eventId) as RawEventRow | undefined;
      if (existingById) {
        this.db.exec('COMMIT;');
        return { record: mapEventRow(existingById), deduplicated: true };
      }

      this.db
        .prepare(
          `
          INSERT INTO domain_events (
            id, event_type, category, status, correlation_id, idempotency_key,
            actor, identity_id, target_type, target_id, payload_json,
            attempt_count, max_attempts, next_attempt_at, created_at, updated_at
          ) VALUES (?, ?, ?, 'created', ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?);
          `
        )
        .run(
          event.eventId,
          event.eventType,
          event.category,
          event.correlationId,
          event.idempotencyKey,
          event.actor.actorId,
          event.actor.identityId,
          event.resource.type,
          event.resource.id,
          JSON.stringify(event),
          maxAttempts,
          nowIso,
          nowIso,
          nowIso
        );

      const inserted = this.db
        .prepare('SELECT * FROM domain_events WHERE id = ? LIMIT 1')
        .get(event.eventId) as RawEventRow | undefined;
      this.db.exec('COMMIT;');
      if (!inserted) {
        throw new Error('Failed to load inserted durable event record.');
      }
      return { record: mapEventRow(inserted), deduplicated: false };
    } catch (err) {
      this.db.exec('ROLLBACK;');
      throw err;
    }
  }

  public async getEventById(eventId: string): Promise<DurableEventRecord | null> {
    if (!isValidUuid(eventId)) return null;
    const row = this.db
      .prepare('SELECT * FROM domain_events WHERE id = ? LIMIT 1')
      .get(eventId.toLowerCase()) as RawEventRow | undefined;
    return row ? mapEventRow(row) : null;
  }

  public async listEventsByCorrelation(
    correlationId: string,
    limit = 50
  ): Promise<DurableEventRecord[]> {
    const clean = sanitizeCorrelationId(correlationId);
    if (!clean) return [];
    const safeLimit = Math.min(200, Math.max(1, limit));
    const rows = this.db
      .prepare(
        'SELECT * FROM domain_events WHERE correlation_id = ? ORDER BY created_at ASC LIMIT ?'
      )
      .all(clean, safeLimit) as unknown as RawEventRow[];
    return rows.map(mapEventRow);
  }

  public async claimNextEvent(options: {
    workerId: string;
    leaseDurationMs?: number;
  }): Promise<ClaimedDurableEvent | null> {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const leaseDurationMs = Math.max(200, options.leaseDurationMs ?? DEFAULT_OUTBOX_LEASE_MS);
    const leaseExpiresIso = new Date(nowMs + leaseDurationMs).toISOString();
    const leaseToken = generateSecureSessionToken();
    const leaseTokenHash = hashSessionToken(leaseToken);

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const candidate = this.db
        .prepare(
          `
          SELECT * FROM domain_events
          WHERE status = 'created'
            AND attempt_count < max_attempts
            AND next_attempt_at <= ?
          ORDER BY next_attempt_at ASC, created_at ASC
          LIMIT 1;
          `
        )
        .get(nowIso) as RawEventRow | undefined;

      if (!candidate) {
        this.db.exec('COMMIT;');
        return null;
      }

      const upd = this.db
        .prepare(
          `
          UPDATE domain_events
          SET
            status = 'processing',
            attempt_count = attempt_count + 1,
            lease_owner = ?,
            lease_token = ?,
            lease_expires_at = ?,
            updated_at = ?
          WHERE id = ? AND status = 'created';
          `
        )
        .run(options.workerId.slice(0, 128), leaseTokenHash, leaseExpiresIso, nowIso, candidate.id);

      if (upd.changes !== 1) {
        this.db.exec('COMMIT;');
        return null;
      }

      const claimed = this.db
        .prepare('SELECT * FROM domain_events WHERE id = ? LIMIT 1')
        .get(candidate.id) as unknown as RawEventRow;
      this.db.exec('COMMIT;');
      return {
        record: mapEventRow(claimed),
        leaseToken,
        leaseTokenHash,
      };
    } catch (err) {
      this.db.exec('ROLLBACK;');
      throw err;
    }
  }

  public async completeEvent(
    eventId: string,
    expectedLeaseTokenHash: string
  ): Promise<DurableEventTransitionResult> {
    if (!isValidUuid(eventId)) {
      return { applied: false, record: null, reason: 'not_found' };
    }
    const nowIso = new Date().toISOString();
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const upd = this.db
        .prepare(
          `
          UPDATE domain_events
          SET
            status = 'processed',
            lease_owner = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            error_code = NULL,
            error_message = NULL,
            processed_at = ?,
            updated_at = ?
          WHERE id = ? AND status = 'processing' AND lease_token = ?;
          `
        )
        .run(nowIso, nowIso, eventId.toLowerCase(), expectedLeaseTokenHash);

      const row = this.db
        .prepare('SELECT * FROM domain_events WHERE id = ? LIMIT 1')
        .get(eventId.toLowerCase()) as RawEventRow | undefined;
      this.db.exec('COMMIT;');

      if (!row) {
        return { applied: false, record: null, reason: 'not_found' };
      }
      return {
        applied: upd.changes === 1,
        record: mapEventRow(row),
        reason: upd.changes === 1 ? 'updated' : 'stale_worker_or_invalid_state',
      };
    } catch (err) {
      this.db.exec('ROLLBACK;');
      throw err;
    }
  }

  public async failOrRetryEvent(input: {
    eventId: string;
    expectedLeaseTokenHash: string;
    errorCode: string;
    errorMessage: string;
    retryDelayMs: number;
  }): Promise<DurableEventTransitionResult> {
    if (!isValidUuid(input.eventId)) {
      return { applied: false, record: null, reason: 'not_found' };
    }
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const cleanId = input.eventId.toLowerCase();
    const safeErrorCode = input.errorCode.trim().slice(0, 80) || 'EVENT_DISPATCH_FAILED';
    const safeErrorMsg = redactSensitiveText(input.errorMessage, { maxLength: 950 });

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const existing = this.db
        .prepare('SELECT * FROM domain_events WHERE id = ? LIMIT 1')
        .get(cleanId) as RawEventRow | undefined;
      if (!existing) {
        this.db.exec('COMMIT;');
        return { applied: false, record: null, reason: 'not_found' };
      }
      if (existing.status !== 'processing' || existing.lease_token !== input.expectedLeaseTokenHash) {
        this.db.exec('COMMIT;');
        return {
          applied: false,
          record: mapEventRow(existing),
          reason: 'stale_worker_or_invalid_state',
        };
      }

      const canRetry = Number(existing.attempt_count) < Number(existing.max_attempts);
      const nextStatus: DurableEventStatus = canRetry ? 'created' : 'failed';
      const nextAttemptIso = canRetry
        ? new Date(nowMs + Math.max(10, input.retryDelayMs)).toISOString()
        : existing.next_attempt_at;

      this.db
        .prepare(
          `
          UPDATE domain_events
          SET
            status = ?,
            next_attempt_at = ?,
            lease_owner = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            error_code = ?,
            error_message = ?,
            updated_at = ?
          WHERE id = ? AND status = 'processing' AND lease_token = ?;
          `
        )
        .run(
          nextStatus,
          String(nextAttemptIso),
          safeErrorCode,
          safeErrorMsg,
          nowIso,
          cleanId,
          input.expectedLeaseTokenHash
        );

      const updated = this.db
        .prepare('SELECT * FROM domain_events WHERE id = ? LIMIT 1')
        .get(cleanId) as unknown as RawEventRow;
      this.db.exec('COMMIT;');
      return { applied: true, record: mapEventRow(updated), reason: 'updated' };
    } catch (err) {
      this.db.exec('ROLLBACK;');
      throw err;
    }
  }

  public async recoverAbandonedEvents(
    retryBaseDelayMs = DEFAULT_OUTBOX_BACKOFF_MS
  ): Promise<DurableEventRecoveryOutcome> {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const requeuedIds: string[] = [];
    const failedIds: string[] = [];

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const expired = this.db
        .prepare(
          `
          SELECT * FROM domain_events
          WHERE status = 'processing'
            AND lease_expires_at IS NOT NULL
            AND lease_expires_at < ?
          LIMIT 100;
          `
        )
        .all(nowIso) as unknown as RawEventRow[];

      for (const row of expired) {
        const canRetry = Number(row.attempt_count) < Number(row.max_attempts);
        if (canRetry) {
          const delay = computeOutboxBackoffMs(Number(row.attempt_count), retryBaseDelayMs);
          const nextIso = new Date(nowMs + delay).toISOString();
          const upd = this.db
            .prepare(
              `
              UPDATE domain_events
              SET
                status = 'created',
                next_attempt_at = ?,
                lease_owner = NULL,
                lease_token = NULL,
                lease_expires_at = NULL,
                error_code = 'EVENT_LEASE_EXPIRED',
                error_message = 'Worker lease expired prior to completion; re-queued for safe retry.',
                updated_at = ?
              WHERE id = ? AND status = 'processing' AND lease_token = ?;
              `
            )
            .run(nextIso, nowIso, row.id, row.lease_token);
          if (upd.changes === 1) requeuedIds.push(row.id);
        } else {
          const upd = this.db
            .prepare(
              `
              UPDATE domain_events
              SET
                status = 'failed',
                lease_owner = NULL,
                lease_token = NULL,
                lease_expires_at = NULL,
                error_code = 'EVENT_MAX_ATTEMPTS_EXHAUSTED',
                error_message = 'Worker lease expired after exhausting maximum delivery attempts.',
                updated_at = ?
              WHERE id = ? AND status = 'processing' AND lease_token = ?;
              `
            )
            .run(nowIso, row.id, row.lease_token);
          if (upd.changes === 1) failedIds.push(row.id);
        }
      }

      this.db.exec('COMMIT;');
      return {
        requeuedCount: requeuedIds.length,
        failedCount: failedIds.length,
        requeuedIds,
        failedIds,
      };
    } catch (err) {
      this.db.exec('ROLLBACK;');
      throw err;
    }
  }
}

/**
 * PostgreSQL durable event outbox store backed by migration 008 (`public.domain_events`).
 * Uses `FOR UPDATE SKIP LOCKED` and lease token CAS fencing; fails closed when unconfigured.
 */
export class PostgresDurableEventStore implements DurableEventStore {
  public readonly backend: HistoryBackend = 'postgres';
  private readonly injectedAdapter: PostgresNodeAdapter | null;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly lifecycle = new ManagedPostgresStoreLifecycle();
  private ownedAdapter: PostgresNodeAdapter | null = null;
  private ownedDsn: string | null = null;

  constructor(options?: {
    adapter?: PostgresNodeAdapter;
    getEnv?: () => NodeJS.ProcessEnv;
  }) {
    this.getEnv = options?.getEnv ?? (() => process.env);
    this.injectedAdapter = options?.adapter ?? null;
  }

  public isConfigured(): boolean {
    if (this.lifecycle.isClosed()) return false;
    if (this.injectedAdapter !== null) return true;
    try {
      const env = this.getEnv();
      const dsn = resolveHistoryPostgresConnectionString(env);
      if (!dsn || dsn.includes('CHANGE_ME')) return false;
      assertHistoryRuntimeDsnRole(dsn, env);
      return true;
    } catch {
      return false;
    }
  }

  private getAdapter(): PostgresNodeAdapter {
    this.lifecycle.assertOpen('PostgreSQL durable event store has been shut down.');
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
        'PostgreSQL durable event outbox is not configured.'
      );
    }
    assertHistoryRuntimeDsnRole(dsn, env);
    if (this.ownedAdapter && this.ownedDsn === dsn) {
      return this.lifecycle.wrapAdapter(this.ownedAdapter);
    }
    try {
      const adapter = new PostgresNodeAdapter({
        connectionString: dsn,
        nodeEnv: env.NODE_ENV,
        env,
      });
      this.ownedAdapter = adapter;
      this.ownedDsn = dsn;
      return this.lifecycle.wrapAdapter(adapter);
    } catch (err) {
      if (err instanceof PostgresConfigurationError) {
        throw new DatabaseNotConfiguredError(err.message);
      }
      throw err;
    }
  }

  public async close(): Promise<void> {
    return this.lifecycle.drainAndClose(async () => {
      const adapter = this.ownedAdapter;
      this.ownedAdapter = null;
      this.ownedDsn = null;
      if (adapter) {
        await adapter.close();
      }
    });
  }

  public async healthCheck(): Promise<boolean> {
    if (this.lifecycle.isClosed() || !this.isConfigured()) return false;
    try {
      const res = await this.getAdapter().query<{ ok: number }>('SELECT 1 AS ok');
      return res.rows[0]?.ok === 1;
    } catch {
      return false;
    }
  }

  public async enqueueEvent(input: {
    event: VeriqDomainEvent;
    maxAttempts?: number;
  }): Promise<{ record: DurableEventRecord; deduplicated: boolean }> {
    const adapter = this.getAdapter();
    const maxAttempts = Math.min(20, Math.max(1, input.maxAttempts ?? DEFAULT_OUTBOX_MAX_ATTEMPTS));
    const event = input.event;

    return adapter.transaction(async (client) => {
      if (event.idempotencyKey) {
        const existing = await client.query<RawEventRow>(
          'SELECT * FROM public.domain_events WHERE idempotency_key = $1 LIMIT 1;',
          [event.idempotencyKey]
        );
        if (existing.rows[0]) {
          return { record: mapEventRow(existing.rows[0]), deduplicated: true };
        }
      }

      const inserted = await client.query<RawEventRow>(
        `
        INSERT INTO public.domain_events (
          id, event_type, category, status, correlation_id, idempotency_key,
          actor, identity_id, target_type, target_id, payload_json,
          attempt_count, max_attempts
        ) VALUES (
          $1::uuid, $2, $3, 'created', $4, $5,
          $6, $7::uuid, $8, $9, $10::jsonb,
          0, $11
        )
        ON CONFLICT DO NOTHING
        RETURNING *;
        `,
        [
          event.eventId,
          event.eventType,
          event.category,
          event.correlationId,
          event.idempotencyKey,
          event.actor.actorId,
          event.actor.identityId,
          event.resource.type,
          event.resource.id,
          JSON.stringify(event),
          maxAttempts,
        ]
      );

      if (inserted.rows[0]) {
        return { record: mapEventRow(inserted.rows[0]), deduplicated: false };
      }

      if (event.idempotencyKey) {
        const raced = await client.query<RawEventRow>(
          'SELECT * FROM public.domain_events WHERE idempotency_key = $1 LIMIT 1;',
          [event.idempotencyKey]
        );
        if (raced.rows[0]) {
          return { record: mapEventRow(raced.rows[0]), deduplicated: true };
        }
      }

      const byId = await client.query<RawEventRow>(
        'SELECT * FROM public.domain_events WHERE id = $1::uuid LIMIT 1;',
        [event.eventId]
      );
      if (!byId.rows[0]) {
        throw new Error('Failed to load durable event record after insert.');
      }
      return { record: mapEventRow(byId.rows[0]), deduplicated: true };
    });
  }

  public async getEventById(eventId: string): Promise<DurableEventRecord | null> {
    if (!isValidUuid(eventId)) return null;
    const res = await this.getAdapter().query<RawEventRow>(
      'SELECT * FROM public.domain_events WHERE id = $1::uuid LIMIT 1;',
      [eventId.toLowerCase()]
    );
    return res.rows[0] ? mapEventRow(res.rows[0]) : null;
  }

  public async listEventsByCorrelation(
    correlationId: string,
    limit = 50
  ): Promise<DurableEventRecord[]> {
    const clean = sanitizeCorrelationId(correlationId);
    if (!clean) return [];
    const safeLimit = Math.min(200, Math.max(1, limit));
    const res = await this.getAdapter().query<RawEventRow>(
      'SELECT * FROM public.domain_events WHERE correlation_id = $1 ORDER BY created_at ASC LIMIT $2;',
      [clean, safeLimit]
    );
    return res.rows.map(mapEventRow);
  }

  public async claimNextEvent(options: {
    workerId: string;
    leaseDurationMs?: number;
  }): Promise<ClaimedDurableEvent | null> {
    const adapter = this.getAdapter();
    const leaseDurationMs = Math.max(200, options.leaseDurationMs ?? DEFAULT_OUTBOX_LEASE_MS);
    const leaseExpiresIso = new Date(Date.now() + leaseDurationMs).toISOString();
    const leaseToken = generateSecureSessionToken();
    const leaseTokenHash = hashSessionToken(leaseToken);

    const claimed = await adapter.transaction(async (client) => {
      const candidate = await client.query<{ id: string }>(
        `
        SELECT id
        FROM public.domain_events
        WHERE status = 'created'
          AND attempt_count < max_attempts
          AND next_attempt_at <= NOW()
        ORDER BY next_attempt_at ASC, created_at ASC
        FOR UPDATE SKIP LOCKED
        LIMIT 1;
        `
      );
      if (!candidate.rows[0]) return null;

      const updated = await client.query<RawEventRow>(
        `
        UPDATE public.domain_events
        SET
          status = 'processing',
          attempt_count = attempt_count + 1,
          lease_owner = $2,
          lease_token = $3,
          lease_expires_at = $4::timestamptz,
          updated_at = NOW()
        WHERE id = $1::uuid AND status = 'created'
        RETURNING *;
        `,
        [
          candidate.rows[0].id,
          options.workerId.slice(0, 128),
          leaseTokenHash,
          leaseExpiresIso,
        ]
      );
      return updated.rows[0] ? mapEventRow(updated.rows[0]) : null;
    });

    if (!claimed) return null;
    return { record: claimed, leaseToken, leaseTokenHash };
  }

  public async completeEvent(
    eventId: string,
    expectedLeaseTokenHash: string
  ): Promise<DurableEventTransitionResult> {
    if (!isValidUuid(eventId)) {
      return { applied: false, record: null, reason: 'not_found' };
    }
    const cleanId = eventId.toLowerCase();
    const adapter = this.getAdapter();
    const upd = await adapter.query<RawEventRow>(
      `
      UPDATE public.domain_events
      SET
        status = 'processed',
        lease_owner = NULL,
        lease_token = NULL,
        lease_expires_at = NULL,
        error_code = NULL,
        error_message = NULL,
        processed_at = NOW(),
        updated_at = NOW()
      WHERE id = $1::uuid AND status = 'processing' AND lease_token = $2
      RETURNING *;
      `,
      [cleanId, expectedLeaseTokenHash]
    );
    if (upd.rows[0]) {
      return { applied: true, record: mapEventRow(upd.rows[0]), reason: 'updated' };
    }
    const existing = await this.getEventById(cleanId);
    return {
      applied: false,
      record: existing,
      reason: existing ? 'stale_worker_or_invalid_state' : 'not_found',
    };
  }

  public async failOrRetryEvent(input: {
    eventId: string;
    expectedLeaseTokenHash: string;
    errorCode: string;
    errorMessage: string;
    retryDelayMs: number;
  }): Promise<DurableEventTransitionResult> {
    if (!isValidUuid(input.eventId)) {
      return { applied: false, record: null, reason: 'not_found' };
    }
    const cleanId = input.eventId.toLowerCase();
    const safeCode = input.errorCode.trim().slice(0, 80) || 'EVENT_DISPATCH_FAILED';
    const safeMsg = redactSensitiveText(input.errorMessage, { maxLength: 950 });
    const nextAttemptIso = new Date(Date.now() + Math.max(10, input.retryDelayMs)).toISOString();

    return this.getAdapter().transaction(async (client) => {
      const res = await client.query<RawEventRow>(
        'SELECT * FROM public.domain_events WHERE id = $1::uuid FOR UPDATE;',
        [cleanId]
      );
      const existing = res.rows[0];
      if (!existing) {
        return { applied: false, record: null, reason: 'not_found' };
      }
      if (existing.status !== 'processing' || existing.lease_token !== input.expectedLeaseTokenHash) {
        return {
          applied: false,
          record: mapEventRow(existing),
          reason: 'stale_worker_or_invalid_state',
        };
      }

      const canRetry = Number(existing.attempt_count) < Number(existing.max_attempts);
      const nextStatus: DurableEventStatus = canRetry ? 'created' : 'failed';
      const updated = await client.query<RawEventRow>(
        `
        UPDATE public.domain_events
        SET
          status = $2,
          next_attempt_at = CASE WHEN $2 = 'created' THEN $3::timestamptz ELSE next_attempt_at END,
          lease_owner = NULL,
          lease_token = NULL,
          lease_expires_at = NULL,
          error_code = $4,
          error_message = $5,
          updated_at = NOW()
        WHERE id = $1::uuid AND status = 'processing' AND lease_token = $6
        RETURNING *;
        `,
        [cleanId, nextStatus, nextAttemptIso, safeCode, safeMsg, input.expectedLeaseTokenHash]
      );
      return {
        applied: Boolean(updated.rows[0]),
        record: updated.rows[0] ? mapEventRow(updated.rows[0]) : mapEventRow(existing),
        reason: updated.rows[0] ? 'updated' : 'stale_worker_or_invalid_state',
      };
    });
  }

  public async recoverAbandonedEvents(
    retryBaseDelayMs = DEFAULT_OUTBOX_BACKOFF_MS
  ): Promise<DurableEventRecoveryOutcome> {
    return this.getAdapter().transaction(async (client) => {
      const stale = await client.query<RawEventRow>(
        `
        SELECT * FROM public.domain_events
        WHERE status = 'processing'
          AND lease_expires_at IS NOT NULL
          AND lease_expires_at < NOW()
        FOR UPDATE SKIP LOCKED
        LIMIT 100;
        `
      );
      const requeuedIds: string[] = [];
      const failedIds: string[] = [];

      for (const row of stale.rows) {
        const canRetry = Number(row.attempt_count) < Number(row.max_attempts);
        if (canRetry) {
          const delay = computeOutboxBackoffMs(Number(row.attempt_count), retryBaseDelayMs);
          const nextIso = new Date(Date.now() + delay).toISOString();
          const upd = await client.query<{ id: string }>(
            `
            UPDATE public.domain_events
            SET
              status = 'created',
              next_attempt_at = $3::timestamptz,
              lease_owner = NULL,
              lease_token = NULL,
              lease_expires_at = NULL,
              error_code = 'EVENT_LEASE_EXPIRED',
              error_message = 'Worker lease expired prior to completion; re-queued for safe retry.',
              updated_at = NOW()
            WHERE id = $1::uuid AND status = 'processing' AND lease_token = $2
            RETURNING id;
            `,
            [row.id, row.lease_token, nextIso]
          );
          if (upd.rows[0]) requeuedIds.push(row.id);
        } else {
          const upd = await client.query<{ id: string }>(
            `
            UPDATE public.domain_events
            SET
              status = 'failed',
              lease_owner = NULL,
              lease_token = NULL,
              lease_expires_at = NULL,
              error_code = 'EVENT_MAX_ATTEMPTS_EXHAUSTED',
              error_message = 'Worker lease expired after exhausting maximum delivery attempts.',
              updated_at = NOW()
            WHERE id = $1::uuid AND status = 'processing' AND lease_token = $2
            RETURNING id;
            `,
            [row.id, row.lease_token]
          );
          if (upd.rows[0]) failedIds.push(row.id);
        }
      }

      return {
        requeuedCount: requeuedIds.length,
        failedCount: failedIds.length,
        requeuedIds,
        failedIds,
      };
    });
  }
}

export interface EventServiceOptions {
  auditService?: AuditService;
  durableStore?: DurableEventStore | null;
  dispatcherOptions?: EventDispatcherOptions;
  workerId?: string;
  leaseDurationMs?: number;
  outboxRetryBaseDelayMs?: number;
}

export interface EmitOptions {
  audit?: boolean;
  auditEventType?: string;
  auditStatus?: AuditStatus;
  auditDetail?: string | null;
  durable?: boolean;
  maxOutboxAttempts?: number;
}

/**
 * Central Unified Event & Audit Service for VERIQ.
 * Coordinates schema-validated event building, isolated dispatching, append-only
 * audit persistence, request correlation IDs, and durable transactional outbox delivery.
 */
export class EventService {
  public readonly dispatcher: EventDispatcher;
  public readonly auditService: AuditService;
  private readonly durableStore: DurableEventStore | null;
  private readonly workerId: string;
  private readonly leaseDurationMs: number;
  private readonly outboxRetryBaseDelayMs: number;

  constructor(options?: EventServiceOptions) {
    this.dispatcher = new EventDispatcher(options?.dispatcherOptions);
    this.auditService = options?.auditService ?? createAuditService();
    this.durableStore = options?.durableStore ?? null;
    this.workerId = options?.workerId ?? `veriq-event-worker-${generateCorrelationId().slice(0, 8)}`;
    this.leaseDurationMs = Math.max(200, options?.leaseDurationMs ?? DEFAULT_OUTBOX_LEASE_MS);
    this.outboxRetryBaseDelayMs = Math.max(
      25,
      options?.outboxRetryBaseDelayMs ?? DEFAULT_OUTBOX_BACKOFF_MS
    );
  }

  public hasDurableStore(): boolean {
    return Boolean(this.durableStore && this.durableStore.isConfigured());
  }

  public getDurableStore(): DurableEventStore | null {
    return this.durableStore;
  }

  /**
   * Resolves a safe incoming correlation ID (rejecting tokens/hashes/secrets)
   * or generates a fresh UUIDv7 correlation ID and binds it to the request/response.
   */
  public resolveOrCreateCorrelationId(req: Request, res?: Response): string {
    const existingOnRes =
      (typeof res?.locals?.veriqRequestId === 'string'
        ? sanitizeCorrelationId(res.locals.veriqRequestId)
        : null) ??
      (typeof res?.locals?.veriqCorrelationId === 'string'
        ? sanitizeCorrelationId(res.locals.veriqCorrelationId)
        : null);
    const rawHeader =
      req.headers?.['x-request-id'] ??
      req.headers?.['x-correlation-id'] ??
      req.headers?.[CORRELATION_HEADER];
    const headerVal = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
    const correlationId = existingOnRes ?? sanitizeCorrelationId(headerVal) ?? generateCorrelationId();

    if (res) {
      res.locals = res.locals || {};
      res.locals.veriqCorrelationId = correlationId;
      res.locals.veriqRequestId = correlationId;
      if (!res.headersSent) {
        res.setHeader('X-VERIQ-Correlation-Id', correlationId);
        res.setHeader('X-Request-Id', correlationId);
      }
    }
    return correlationId;
  }

  public getCorrelationIdFromRequest(req?: Request | null, res?: Response | null): string | null {
    if (typeof res?.locals?.veriqRequestId === 'string') {
      return sanitizeCorrelationId(res.locals.veriqRequestId);
    }
    if (typeof res?.locals?.veriqCorrelationId === 'string') {
      return sanitizeCorrelationId(res.locals.veriqCorrelationId);
    }
    const rawHeader =
      req?.headers?.['x-request-id'] ??
      req?.headers?.['x-correlation-id'] ??
      req?.headers?.[CORRELATION_HEADER];
    const headerVal = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
    return sanitizeCorrelationId(headerVal);
  }

  public correlationMiddleware() {
    return (req: Request, res: Response, next: NextFunction) => {
      this.resolveOrCreateCorrelationId(req, res);
      next();
    };
  }

  public on<T extends VeriqEventType>(
    eventType: T,
    handler: EventHandlerFn<T>,
    options?: RegisterHandlerOptions
  ): () => void {
    return this.dispatcher.on(eventType, handler, options);
  }

  public onCategory(
    category: EventCategory,
    handler: (event: VeriqDomainEvent) => void | Promise<void>,
    options?: RegisterHandlerOptions
  ): () => void {
    return this.dispatcher.onCategory(category, handler, options);
  }

  public onAny(
    handler: (event: VeriqDomainEvent) => void | Promise<void>,
    options?: RegisterHandlerOptions
  ): () => void {
    return this.dispatcher.onAny(handler, options);
  }

  /**
   * Validates, builds, optionally audits, and dispatches an event synchronously
   * in-process (or enqueues durably when `options.durable` is true and store exists).
   */
  public async emit<T extends VeriqEventType>(
    input: EmitEventInput<T>,
    options?: EmitOptions
  ): Promise<{
    event: VeriqDomainEvent<T>;
    dispatch: DispatchReport;
    auditPersisted: boolean;
    durableRecord?: DurableEventRecord;
    durableDeduplicated?: boolean;
  }> {
    const event = validateAndBuildEvent(input);
    const shouldAudit =
      options?.audit !== undefined
        ? options.audit
        : EVENT_REGISTRY[event.eventType].auditByDefault;

    let auditPersisted = false;
    if (shouldAudit) {
      const auditResult = await this.auditService.recordFromVeriqEvent(event, {
        eventTypeOverride: options?.auditEventType,
        status: options?.auditStatus,
        detail: options?.auditDetail,
      });
      auditPersisted = auditResult.persisted;
    }

    if (options?.durable) {
      if (!this.durableStore || !this.durableStore.isConfigured()) {
        throw new DatabaseNotConfiguredError(
          'Durable event outbox store is not configured.'
        );
      }
      const { record, deduplicated } = await this.durableStore.enqueueEvent({
        event,
        maxAttempts: options.maxOutboxAttempts,
      });
      return {
        event,
        dispatch: {
          eventId: event.eventId,
          eventType: event.eventType,
          deduplicated,
          executedHandlers: 0,
          failedHandlers: 0,
          errors: [],
          skippedReason: deduplicated ? 'duplicate_idempotency_key' : undefined,
        },
        auditPersisted,
        durableRecord: record,
        durableDeduplicated: deduplicated,
      };
    }

    const dispatch = await this.dispatcher.dispatch(event);
    return {
      event,
      dispatch,
      auditPersisted,
    };
  }

  /**
   * Non-throwing best-effort telemetry wrapper for request/domain paths where
   * telemetry failures must never abort primary user workflows.
   */
  public async emitSafe<T extends VeriqEventType>(
    input: EmitEventInput<T>,
    options?: Omit<EmitOptions, 'durable'>
  ): Promise<void> {
    try {
      await this.emit(input, { ...options, durable: false });
    } catch {
      // Telemetry failures are strictly isolated from request execution
    }
  }

  /**
   * Enqueues a validated event directly into the durable transactional outbox.
   * Fails closed if durable storage is not configured.
   */
  public async publishDurable<T extends VeriqEventType>(
    input: EmitEventInput<T>,
    options?: { maxAttempts?: number; audit?: boolean }
  ): Promise<{ event: VeriqDomainEvent<T>; record: DurableEventRecord; deduplicated: boolean }> {
    if (!this.durableStore || !this.durableStore.isConfigured()) {
      throw new DatabaseNotConfiguredError(
        'Durable event outbox store is not configured.'
      );
    }
    const event = validateAndBuildEvent(input);
    const { record, deduplicated } = await this.durableStore.enqueueEvent({
      event,
      maxAttempts: options?.maxAttempts,
    });
    if (options?.audit && !deduplicated) {
      await this.auditService.recordFromVeriqEvent(event);
    }
    return { event, record, deduplicated };
  }

  /**
   * Claims and processes pending durable outbox events safely (with worker leases,
   * exponential retry backoff, handler isolation, and crash recovery).
   */
  public async processPendingDurableEvents(options?: {
    maxEvents?: number;
    workerId?: string;
    leaseDurationMs?: number;
  }): Promise<{
    claimedCount: number;
    processedCount: number;
    retriedCount: number;
    failedCount: number;
    recovered: DurableEventRecoveryOutcome;
  }> {
    if (!this.durableStore || !this.durableStore.isConfigured()) {
      throw new DatabaseNotConfiguredError(
        'Durable event outbox store is not configured.'
      );
    }

    const recovered = await this.durableStore.recoverAbandonedEvents(
      this.outboxRetryBaseDelayMs
    );
    const maxEvents = Math.min(500, Math.max(1, options?.maxEvents ?? 50));
    const workerId = options?.workerId ?? this.workerId;
    const leaseDurationMs = options?.leaseDurationMs ?? this.leaseDurationMs;

    let claimedCount = 0;
    let processedCount = 0;
    let retriedCount = 0;
    let failedCount = 0;

    for (let i = 0; i < maxEvents; i++) {
      const claimed = await this.durableStore.claimNextEvent({
        workerId,
        leaseDurationMs,
      });
      if (!claimed) break;

      claimedCount += 1;
      const report = await this.dispatcher.dispatch(claimed.record.payload, {
        skipDeduplication: true,
      });

      if (report.failedHandlers === 0) {
        const completed = await this.durableStore.completeEvent(
          claimed.record.id,
          claimed.leaseTokenHash
        );
        if (completed.applied) {
          processedCount += 1;
        }
      } else {
        const summaryError = report.errors
          .map((e) => `${e.handlerId}: ${e.error}`)
          .slice(0, 3)
          .join(' | ');
        const retryDelayMs = computeOutboxBackoffMs(
          claimed.record.attemptCount,
          this.outboxRetryBaseDelayMs
        );
        const failed = await this.durableStore.failOrRetryEvent({
          eventId: claimed.record.id,
          expectedLeaseTokenHash: claimed.leaseTokenHash,
          errorCode: 'HANDLER_EXECUTION_FAILED',
          errorMessage: summaryError || 'One or more event handlers failed.',
          retryDelayMs,
        });
        if (failed.applied && failed.record) {
          if (failed.record.status === 'created') {
            retriedCount += 1;
          } else {
            failedCount += 1;
          }
        }
      }
    }

    return {
      claimedCount,
      processedCount,
      retriedCount,
      failedCount,
      recovered,
    };
  }

  /**
   * Registers the durable outbox processor onto a BackgroundJobService `'maintenance'`
   * queue handler without introducing circular module dependencies.
   */
  public registerWithBackgroundJobQueue(queue: {
    registerHandler: (
      jobType: 'maintenance',
      handler: (job: { id: string; payload: Record<string, unknown> }) => Promise<Record<string, unknown>>
    ) => void;
  }): void {
    queue.registerHandler('maintenance', async (job) => {
      const action = typeof job.payload.action === 'string' ? job.payload.action : 'process_event_outbox';
      const maxEvents =
        typeof job.payload.maxEvents === 'number' && Number.isFinite(job.payload.maxEvents)
          ? Math.min(200, Math.max(1, Math.floor(job.payload.maxEvents)))
          : 50;

      if (action === 'process_event_outbox') {
        const outcome = await this.processPendingDurableEvents({ maxEvents });
        return {
          kind: 'maintenance',
          action,
          ...outcome,
        };
      }

      return {
        kind: 'maintenance',
        action,
        status: 'acknowledged',
      };
    });
  }
}

export function createDurableEventStore(options?: {
  sqlitePath?: string;
  sqliteDb?: DatabaseSync;
  postgresAdapter?: PostgresNodeAdapter;
  getEnv?: () => NodeJS.ProcessEnv;
}): DurableEventStore {
  const getEnv = options?.getEnv ?? (() => process.env);
  if (options?.sqliteDb) {
    return new SqliteDurableEventStore(options.sqliteDb);
  }
  if (options?.postgresAdapter) {
    return new PostgresDurableEventStore({
      adapter: options.postgresAdapter,
      getEnv,
    });
  }
  if (options?.sqlitePath) {
    return new SqliteDurableEventStore(options.sqlitePath);
  }
  const env = getEnv();
  const backendRaw = (env.HISTORY_STORAGE_BACKEND ?? env.DATA_STORAGE_BACKEND ?? '')
    .trim()
    .toLowerCase();
  if (
    backendRaw === 'postgres' ||
    backendRaw === 'postgresql' ||
    resolveHistoryPostgresConnectionString(env) !== null
  ) {
    return new PostgresDurableEventStore({ getEnv });
  }
  const sqlitePath =
    (env.VERIQ_SQLITE_PATH ?? '').trim() ||
    resolvePhase2SqlitePath();
  return new SqliteDurableEventStore(sqlitePath);
}

export function createEventService(options?: EventServiceOptions): EventService {
  return new EventService(options);
}
