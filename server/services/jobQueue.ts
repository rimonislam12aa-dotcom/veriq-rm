import fs from 'node:fs';
import path from 'node:path';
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
import {
  formatSafeHistoryDbTargetSummary,
  inspectHistoryDbTarget,
} from './historyDbDiagnostics.js';
import type { IdentityKind } from './identityService.js';
import { generateUuidV7, isValidUuid } from './idGenerator.js';
import {
  assertValidJobTransition,
  computeJobRequestHash,
  computeNextRunAt,
  computeRetryBackoffMs,
  DEFAULT_JOB_LEASE_MS,
  DEFAULT_JOB_MAX_ATTEMPTS,
  DEFAULT_JOB_TTL_MS,
  DEFAULT_RETRY_POLICY,
  JobLifecycleError,
  sanitizeJobError,
  type BackgroundJobRecord,
  type BackgroundJobType,
  type JobIdentityKind,
  type JobStatus,
  type RetryBackoffPolicy,
} from './jobLifecycle.js';
import { generateSecureSessionToken, hashSessionToken } from './sessionToken.js';

export interface EnqueueBackgroundJobInput {
  jobType: BackgroundJobType;
  ownerSessionId?: string | null;
  ownerOrganizationId?: string | null;
  credentialId?: string | null;
  identityId: string;
  identityKind: JobIdentityKind;
  payload: Record<string, unknown>;
  idempotencyKey?: string | null;
  maxAttempts?: number;
  ttlMs?: number;
}

export interface ClaimedBackgroundJob {
  job: BackgroundJobRecord;
  leaseToken: string;
  leaseTokenHash: string;
}

export interface JobTransitionResult {
  applied: boolean;
  job: BackgroundJobRecord | null;
  reason?:
    | 'updated'
    | 'not_found'
    | 'stale_worker_or_invalid_state'
    | 'already_terminal';
}

export interface AbandonedJobRecoveryOutcome {
  requeuedCount: number;
  failedCount: number;
  requeuedIds: string[];
  failedIds: string[];
}

export interface BackgroundJobStore {
  readonly backend: HistoryBackend;
  isConfigured(): boolean;
  healthCheck(): Promise<boolean>;
  close?(): void | Promise<void>;
  enqueueJob(
    input: EnqueueBackgroundJobInput
  ): Promise<{ job: BackgroundJobRecord; deduplicated: boolean }>;
  getJobById(jobId: string): Promise<BackgroundJobRecord | null>;
  listJobsByOwner(
    ownerSessionId: string,
    options?: { limit?: number; status?: JobStatus }
  ): Promise<BackgroundJobRecord[]>;
  listJobsByOrganization(
    ownerOrganizationId: string,
    options?: { limit?: number; status?: JobStatus }
  ): Promise<BackgroundJobRecord[]>;
  claimNextJob(options: {
    workerId: string;
    leaseDurationMs?: number;
    jobTypes?: readonly BackgroundJobType[];
  }): Promise<ClaimedBackgroundJob | null>;
  renewJobLease(
    jobId: string,
    expectedLeaseTokenHash: string,
    leaseDurationMs?: number
  ): Promise<boolean>;
  completeJob(
    jobId: string,
    expectedLeaseTokenHash: string,
    result: Record<string, unknown>
  ): Promise<JobTransitionResult>;
  failOrRetryJob(input: {
    jobId: string;
    expectedLeaseTokenHash: string;
    errorCode: string;
    errorMessage: string;
    retryDelayMs?: number;
    retryable?: boolean;
  }): Promise<JobTransitionResult>;
  cancelJob(input: {
    jobId: string;
    reason?: string | null;
  }): Promise<JobTransitionResult>;
  recoverAbandonedJobs(
    retryPolicy?: Partial<RetryBackoffPolicy>
  ): Promise<AbandonedJobRecoveryOutcome>;
  cleanupExpiredJobs(batchLimit?: number): Promise<number>;
  purgeJobsForSession(ownerSessionId: string): Promise<number>;
  purgeJobsForOrganization(ownerOrganizationId: string): Promise<number>;
}

function toIso(val: unknown): string {
  if (val instanceof Date) return val.toISOString();
  if (typeof val === 'string' && val.trim()) {
    const parsed = Date.parse(val);
    if (Number.isFinite(parsed)) return new Date(parsed).toISOString();
  }
  return new Date().toISOString();
}

function toOptionalIso(val: unknown): string | null {
  if (val === null || val === undefined || val === '') return null;
  if (val instanceof Date) return val.toISOString();
  if (typeof val === 'string') {
    const parsed = Date.parse(val);
    if (Number.isFinite(parsed)) return new Date(parsed).toISOString();
  }
  return null;
}

function parseJsonObject(val: unknown): Record<string, unknown> | null {
  if (val === null || val === undefined) return null;
  if (typeof val === 'object' && !Array.isArray(val)) {
    return val as Record<string, unknown>;
  }
  if (typeof val === 'string' && val.trim()) {
    try {
      const parsed = JSON.parse(val) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return null;
    }
  }
  return null;
}

function isSqliteUniqueConstraintError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const code = String((err as { code?: unknown }).code ?? '').toUpperCase();
  const message = String((err as { message?: unknown }).message ?? '');
  return (
    code === 'SQLITE_CONSTRAINT_UNIQUE' ||
    code === 'SQLITE_CONSTRAINT_PRIMARYKEY' ||
    (code === 'SQLITE_CONSTRAINT' && /UNIQUE/i.test(message))
  );
}

function isPostgresUniqueViolationError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  return String((err as { code?: unknown }).code ?? '') === '23505';
}

function resolveJobOwnerXor(input: EnqueueBackgroundJobInput): {
  ownerSessionId: string | null;
  ownerOrganizationId: string | null;
  credentialId: string | null;
  identityKind: JobIdentityKind;
} {
  const hasSession = Boolean(input.ownerSessionId && String(input.ownerSessionId).trim());
  const hasOrg = Boolean(input.ownerOrganizationId && String(input.ownerOrganizationId).trim());
  if (hasSession === hasOrg) {
    throw new JobLifecycleError(
      'INVALID_JOB_OWNER',
      'Exactly one of ownerSessionId or ownerOrganizationId is required for background jobs.',
      400
    );
  }
  if (hasOrg) {
    const cleanOrg = String(input.ownerOrganizationId).trim().toLowerCase();
    if (!isValidUuid(cleanOrg)) {
      throw new JobLifecycleError('INVALID_JOB_OWNER', 'ownerOrganizationId must be a valid UUID.', 400);
    }
    const cleanCred =
      input.credentialId && isValidUuid(input.credentialId)
        ? input.credentialId.trim().toLowerCase()
        : null;
    return {
      ownerSessionId: null,
      ownerOrganizationId: cleanOrg,
      credentialId: cleanCred,
      identityKind: 'api_consumer',
    };
  }
  const cleanSession = String(input.ownerSessionId).trim().toLowerCase();
  if (!isValidUuid(cleanSession)) {
    throw new JobLifecycleError('INVALID_JOB_OWNER', 'ownerSessionId must be a valid UUID.', 400);
  }
  if (input.identityKind === 'api_consumer') {
    throw new JobLifecycleError(
      'INVALID_JOB_OWNER',
      'api_consumer jobs require ownerOrganizationId.',
      400
    );
  }
  return {
    ownerSessionId: cleanSession,
    ownerOrganizationId: null,
    credentialId: null,
    identityKind: input.identityKind,
  };
}

function mapJobRow(row: Record<string, unknown>): BackgroundJobRecord {
  const rawKind = String(row.identity_kind ?? 'anonymous_session');
  const identityKind: JobIdentityKind =
    rawKind === 'api_consumer'
      ? 'api_consumer'
      : rawKind === 'registered_user'
        ? 'registered_user'
        : 'anonymous_session';
  return {
    id: String(row.id),
    jobType: row.job_type as BackgroundJobType,
    status: row.status as JobStatus,
    ownerSessionId: row.owner_session_id ? String(row.owner_session_id) : null,
    ownerOrganizationId: row.owner_organization_id ? String(row.owner_organization_id) : null,
    credentialId: row.credential_id ? String(row.credential_id) : null,
    identityId: String(row.identity_id),
    identityKind,
    idempotencyKey: row.idempotency_key ? String(row.idempotency_key) : null,
    requestHash: String(row.request_hash),
    payload: parseJsonObject(row.payload_json) ?? {},
    result: parseJsonObject(row.result_json),
    attemptCount: Number(row.attempt_count ?? 0),
    maxAttempts: Number(row.max_attempts ?? DEFAULT_JOB_MAX_ATTEMPTS),
    nextRunAt: toIso(row.next_run_at),
    leaseOwner: row.lease_owner ? String(row.lease_owner) : null,
    leaseTokenHash: row.lease_token ? String(row.lease_token) : null,
    leaseExpiresAt: toOptionalIso(row.lease_expires_at),
    errorCode: row.error_code ? String(row.error_code) : null,
    errorMessage: row.error_message ? String(row.error_message) : null,
    cancelReason: row.cancel_reason ? String(row.cancel_reason) : null,
    startedAt: toOptionalIso(row.started_at),
    finishedAt: toOptionalIso(row.finished_at),
    cancelledAt: toOptionalIso(row.cancelled_at),
    expiresAt: toIso(row.expires_at),
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

export class SqliteBackgroundJobStore implements BackgroundJobStore {
  public readonly backend: 'sqlite' = 'sqlite';
  public readonly dbPath: string;
  private readonly db: DatabaseSync;
  private readonly ownsDb: boolean;
  private closed = false;

  constructor(sqlitePathOrDb?: string | DatabaseSync) {
    if (sqlitePathOrDb instanceof DatabaseSync) {
      this.dbPath = ':shared:';
      this.db = sqlitePathOrDb;
      this.ownsDb = false;
    } else {
      this.dbPath = resolvePhase2SqlitePath(sqlitePathOrDb);
      if (this.dbPath !== ':memory:') {
        fs.mkdirSync(path.dirname(path.resolve(this.dbPath)), { recursive: true });
      }
      this.db = new DatabaseSync(this.dbPath, {
        timeout: 5000,
        enableForeignKeyConstraints: true,
      });
      this.ownsDb = true;
      if (this.dbPath !== ':memory:') {
        this.db.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;');
      }
    }
    this.initialize();
  }

  public isConfigured(): boolean {
    return !this.closed;
  }

  public initialize(): void {
    const existingCols = this.db
      .prepare('PRAGMA table_info(background_jobs);')
      .all() as Array<{ name?: string }>;
    if (existingCols.length > 0 && !existingCols.some((c) => c.name === 'owner_organization_id')) {
      this.db.exec(`
        ALTER TABLE background_jobs RENAME TO background_jobs_legacy_v1;
        DROP INDEX IF EXISTS idx_sqlite_background_jobs_idempotency;
        DROP INDEX IF EXISTS idx_sqlite_background_jobs_active_dedup;
        DROP INDEX IF EXISTS idx_sqlite_background_jobs_claimable;
        DROP INDEX IF EXISTS idx_sqlite_background_jobs_stale_leases;
        DROP INDEX IF EXISTS idx_sqlite_background_jobs_owner_created;
        DROP INDEX IF EXISTS idx_sqlite_background_jobs_expires_at;
      `);
    }

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS background_jobs (
        id TEXT PRIMARY KEY,
        job_type TEXT NOT NULL CHECK (job_type IN ('search', 'investigation', 'maintenance')),
        status TEXT NOT NULL DEFAULT 'queued' CHECK (
          status IN ('queued', 'running', 'completed', 'failed', 'cancelled')
        ),
        owner_session_id TEXT,
        owner_organization_id TEXT,
        credential_id TEXT,
        identity_id TEXT NOT NULL,
        identity_kind TEXT NOT NULL DEFAULT 'anonymous_session' CHECK (
          identity_kind IN ('anonymous_session', 'registered_user', 'api_consumer')
        ),
        idempotency_key TEXT,
        request_hash TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        result_json TEXT,
        attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
        max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 20),
        next_run_at TEXT NOT NULL,
        lease_owner TEXT,
        lease_token TEXT,
        lease_expires_at TEXT,
        error_code TEXT,
        error_message TEXT,
        cancel_reason TEXT,
        started_at TEXT,
        finished_at TEXT,
        cancelled_at TEXT,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        CHECK (attempt_count <= max_attempts),
        CHECK (
          (owner_session_id IS NOT NULL AND owner_organization_id IS NULL AND credential_id IS NULL AND identity_kind IN ('anonymous_session', 'registered_user'))
          OR (owner_session_id IS NULL AND owner_organization_id IS NOT NULL AND identity_kind = 'api_consumer')
        ),
        CHECK (
          (lease_owner IS NULL AND lease_token IS NULL AND lease_expires_at IS NULL)
          OR (lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)
        )
      );

      CREATE UNIQUE INDEX IF NOT EXISTS idx_sqlite_background_jobs_idempotency
        ON background_jobs (owner_session_id, job_type, idempotency_key)
        WHERE idempotency_key IS NOT NULL AND owner_organization_id IS NULL;

      CREATE UNIQUE INDEX IF NOT EXISTS idx_sqlite_background_jobs_org_idempotency
        ON background_jobs (owner_organization_id, job_type, idempotency_key)
        WHERE idempotency_key IS NOT NULL AND owner_organization_id IS NOT NULL;

      CREATE UNIQUE INDEX IF NOT EXISTS idx_sqlite_background_jobs_active_dedup
        ON background_jobs (owner_session_id, job_type, request_hash)
        WHERE status IN ('queued', 'running') AND owner_organization_id IS NULL;

      CREATE UNIQUE INDEX IF NOT EXISTS idx_sqlite_background_jobs_org_active_dedup
        ON background_jobs (owner_organization_id, job_type, request_hash)
        WHERE status IN ('queued', 'running') AND owner_organization_id IS NOT NULL;

      CREATE INDEX IF NOT EXISTS idx_sqlite_background_jobs_claimable
        ON background_jobs (next_run_at ASC, created_at ASC)
        WHERE status = 'queued';

      CREATE INDEX IF NOT EXISTS idx_sqlite_background_jobs_stale_leases
        ON background_jobs (lease_expires_at ASC)
        WHERE status = 'running';

      CREATE INDEX IF NOT EXISTS idx_sqlite_background_jobs_owner_created
        ON background_jobs (owner_session_id, created_at DESC)
        WHERE owner_organization_id IS NULL;

      CREATE INDEX IF NOT EXISTS idx_sqlite_background_jobs_org_created
        ON background_jobs (owner_organization_id, created_at DESC)
        WHERE owner_organization_id IS NOT NULL;

      CREATE INDEX IF NOT EXISTS idx_sqlite_background_jobs_expires_at
        ON background_jobs (expires_at ASC);
    `);

    if (existingCols.length > 0 && !existingCols.some((c) => c.name === 'owner_organization_id')) {
      this.db.exec(`
        INSERT INTO background_jobs (
          id, job_type, status, owner_session_id, owner_organization_id, credential_id,
          identity_id, identity_kind, idempotency_key, request_hash, payload_json, result_json,
          attempt_count, max_attempts, next_run_at, lease_owner, lease_token, lease_expires_at,
          error_code, error_message, cancel_reason, started_at, finished_at, cancelled_at,
          expires_at, created_at, updated_at
        )
        SELECT
          id, job_type, status, owner_session_id, NULL, NULL,
          identity_id, identity_kind, idempotency_key, request_hash, payload_json, result_json,
          attempt_count, max_attempts, next_run_at, lease_owner, lease_token, lease_expires_at,
          error_code, error_message, cancel_reason, started_at, finished_at, cancelled_at,
          expires_at, created_at, updated_at
        FROM background_jobs_legacy_v1;
        DROP TABLE background_jobs_legacy_v1;
      `);
    }
  }

  public async healthCheck(): Promise<boolean> {
    try {
      const row = this.db.prepare('SELECT 1 AS ok').get() as { ok: number } | undefined;
      return row?.ok === 1;
    } catch {
      return false;
    }
  }

  public async enqueueJob(
    input: EnqueueBackgroundJobInput
  ): Promise<{ job: BackgroundJobRecord; deduplicated: boolean }> {
    const owner = resolveJobOwnerXor(input);
    const isOrg = owner.ownerOrganizationId !== null;
    const ownerWhereSql = isOrg
      ? 'owner_organization_id = ? AND owner_session_id IS NULL'
      : 'owner_session_id = ? AND owner_organization_id IS NULL';
    const ownerParam = isOrg ? owner.ownerOrganizationId! : owner.ownerSessionId!;

    const requestHash = computeJobRequestHash(input.jobType, input.payload);
    const idempotencyKey = input.idempotencyKey ?? null;
    const maxAttempts = input.maxAttempts ?? DEFAULT_JOB_MAX_ATTEMPTS;
    const ttlMs = Math.max(60_000, input.ttlMs ?? DEFAULT_JOB_TTL_MS);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresIso = new Date(nowMs + ttlMs).toISOString();
    const jobId = generateUuidV7();
    const payloadJson = JSON.stringify(input.payload);

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      if (idempotencyKey) {
        const byKey = this.db
          .prepare(
            `
            SELECT * FROM background_jobs
            WHERE ${ownerWhereSql} AND job_type = ? AND idempotency_key = ?
            LIMIT 1;
            `
          )
          .get(ownerParam, input.jobType, idempotencyKey) as
          | Record<string, unknown>
          | undefined;
        if (byKey) {
          this.db.exec('COMMIT;');
          if (String(byKey.request_hash) !== requestHash) {
            throw new JobLifecycleError(
              'IDEMPOTENCY_KEY_CONFLICT',
              'Idempotency key was already used with a different job payload.',
              409
            );
          }
          return { job: mapJobRow(byKey), deduplicated: true };
        }
      }

      const activeDup = this.db
        .prepare(
          `
          SELECT * FROM background_jobs
          WHERE ${ownerWhereSql} AND job_type = ? AND request_hash = ?
            AND status IN ('queued', 'running')
          LIMIT 1;
          `
        )
        .get(ownerParam, input.jobType, requestHash) as
        | Record<string, unknown>
        | undefined;
      if (activeDup) {
        this.db.exec('COMMIT;');
        return { job: mapJobRow(activeDup), deduplicated: true };
      }

      this.db
        .prepare(
          `
          INSERT INTO background_jobs (
            id, job_type, status, owner_session_id, owner_organization_id, credential_id,
            identity_id, identity_kind, idempotency_key, request_hash, payload_json, result_json,
            attempt_count, max_attempts, next_run_at,
            lease_owner, lease_token, lease_expires_at,
            error_code, error_message, cancel_reason,
            started_at, finished_at, cancelled_at,
            expires_at, created_at, updated_at
          ) VALUES (
            ?, ?, 'queued', ?, ?, ?,
            ?, ?, ?, ?, ?, NULL,
            0, ?, ?,
            NULL, NULL, NULL,
            NULL, NULL, NULL,
            NULL, NULL, NULL,
            ?, ?, ?
          );
          `
        )
        .run(
          jobId,
          input.jobType,
          owner.ownerSessionId,
          owner.ownerOrganizationId,
          owner.credentialId,
          input.identityId,
          owner.identityKind,
          idempotencyKey,
          requestHash,
          payloadJson,
          maxAttempts,
          nowIso,
          expiresIso,
          nowIso,
          nowIso
        );

      const inserted = this.db
        .prepare('SELECT * FROM background_jobs WHERE id = ? LIMIT 1;')
        .get(jobId) as Record<string, unknown>;
      this.db.exec('COMMIT;');
      return { job: mapJobRow(inserted), deduplicated: false };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback failure
      }
      if (isSqliteUniqueConstraintError(err)) {
        if (idempotencyKey) {
          const byKeyAfterRace = this.db
            .prepare(
              `
              SELECT * FROM background_jobs
              WHERE ${ownerWhereSql} AND job_type = ? AND idempotency_key = ?
              LIMIT 1;
              `
            )
            .get(ownerParam, input.jobType, idempotencyKey) as
            | Record<string, unknown>
            | undefined;
          if (byKeyAfterRace) {
            if (String(byKeyAfterRace.request_hash) !== requestHash) {
              throw new JobLifecycleError(
                'IDEMPOTENCY_KEY_CONFLICT',
                'Idempotency key was already used with a different job payload.',
                409
              );
            }
            return { job: mapJobRow(byKeyAfterRace), deduplicated: true };
          }
        }
        const activeDupAfterRace = this.db
          .prepare(
            `
            SELECT * FROM background_jobs
            WHERE ${ownerWhereSql} AND job_type = ? AND request_hash = ?
              AND status IN ('queued', 'running')
            LIMIT 1;
            `
          )
          .get(ownerParam, input.jobType, requestHash) as
          | Record<string, unknown>
          | undefined;
        if (activeDupAfterRace) {
          return { job: mapJobRow(activeDupAfterRace), deduplicated: true };
        }
      }
      throw err;
    }
  }

  public async getJobById(jobId: string): Promise<BackgroundJobRecord | null> {
    if (!isValidUuid(jobId)) return null;
    const row = this.db
      .prepare('SELECT * FROM background_jobs WHERE id = ? LIMIT 1;')
      .get(jobId.trim().toLowerCase()) as Record<string, unknown> | undefined;
    return row ? mapJobRow(row) : null;
  }

  public async listJobsByOwner(
    ownerSessionId: string,
    options?: { limit?: number; status?: JobStatus }
  ): Promise<BackgroundJobRecord[]> {
    const limit = Math.min(Math.max(1, Math.floor(options?.limit ?? 50)), 200);
    if (options?.status) {
      const rows = this.db
        .prepare(
          `
          SELECT * FROM background_jobs
          WHERE owner_session_id = ? AND owner_organization_id IS NULL AND status = ?
          ORDER BY created_at DESC
          LIMIT ?;
          `
        )
        .all(ownerSessionId, options.status, limit) as Record<string, unknown>[];
      return rows.map(mapJobRow);
    }
    const rows = this.db
      .prepare(
        `
        SELECT * FROM background_jobs
        WHERE owner_session_id = ? AND owner_organization_id IS NULL
        ORDER BY created_at DESC
        LIMIT ?;
        `
      )
      .all(ownerSessionId, limit) as Record<string, unknown>[];
    return rows.map(mapJobRow);
  }

  public async listJobsByOrganization(
    ownerOrganizationId: string,
    options?: { limit?: number; status?: JobStatus }
  ): Promise<BackgroundJobRecord[]> {
    if (!isValidUuid(ownerOrganizationId)) return [];
    const cleanOrgId = ownerOrganizationId.trim().toLowerCase();
    const limit = Math.min(Math.max(1, Math.floor(options?.limit ?? 50)), 200);
    if (options?.status) {
      const rows = this.db
        .prepare(
          `
          SELECT * FROM background_jobs
          WHERE owner_organization_id = ? AND owner_session_id IS NULL AND status = ?
          ORDER BY created_at DESC
          LIMIT ?;
          `
        )
        .all(cleanOrgId, options.status, limit) as Record<string, unknown>[];
      return rows.map(mapJobRow);
    }
    const rows = this.db
      .prepare(
        `
        SELECT * FROM background_jobs
        WHERE owner_organization_id = ? AND owner_session_id IS NULL
        ORDER BY created_at DESC
        LIMIT ?;
        `
      )
      .all(cleanOrgId, limit) as Record<string, unknown>[];
    return rows.map(mapJobRow);
  }

  public async claimNextJob(options: {
    workerId: string;
    leaseDurationMs?: number;
    jobTypes?: readonly BackgroundJobType[];
  }): Promise<ClaimedBackgroundJob | null> {
    const workerId = String(options.workerId ?? '').trim().slice(0, 128);
    if (!workerId) {
      throw new JobLifecycleError('INVALID_WORKER_ID', 'Worker ID is required to claim jobs.', 400);
    }
    const leaseMs = Math.max(100, options.leaseDurationMs ?? DEFAULT_JOB_LEASE_MS);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const leaseExpiresIso = new Date(nowMs + leaseMs).toISOString();
    const leaseToken = generateSecureSessionToken();
    const leaseTokenHash = hashSessionToken(leaseToken);

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      let candidate: Record<string, unknown> | undefined;
      if (options.jobTypes && options.jobTypes.length > 0) {
        const placeholders = options.jobTypes.map(() => '?').join(', ');
        candidate = this.db
          .prepare(
            `
            SELECT * FROM background_jobs
            WHERE status = 'queued'
              AND next_run_at <= ?
              AND expires_at > ?
              AND attempt_count < max_attempts
              AND job_type IN (${placeholders})
            ORDER BY next_run_at ASC, created_at ASC
            LIMIT 1;
            `
          )
          .get(nowIso, nowIso, ...options.jobTypes) as Record<string, unknown> | undefined;
      } else {
        candidate = this.db
          .prepare(
            `
            SELECT * FROM background_jobs
            WHERE status = 'queued'
              AND next_run_at <= ?
              AND expires_at > ?
              AND attempt_count < max_attempts
            ORDER BY next_run_at ASC, created_at ASC
            LIMIT 1;
            `
          )
          .get(nowIso, nowIso) as Record<string, unknown> | undefined;
      }

      if (!candidate) {
        this.db.exec('COMMIT;');
        return null;
      }

      const id = String(candidate.id);
      const startedAt = candidate.started_at ? String(candidate.started_at) : nowIso;
      const upd = this.db
        .prepare(
          `
          UPDATE background_jobs
          SET status = 'running',
              attempt_count = attempt_count + 1,
              lease_owner = ?,
              lease_token = ?,
              lease_expires_at = ?,
              started_at = ?,
              updated_at = ?
          WHERE id = ? AND status = 'queued';
          `
        )
        .run(workerId, leaseTokenHash, leaseExpiresIso, startedAt, nowIso, id);

      if (Number(upd.changes ?? 0) === 0) {
        this.db.exec('COMMIT;');
        return null;
      }

      const updatedRow = this.db
        .prepare('SELECT * FROM background_jobs WHERE id = ? LIMIT 1;')
        .get(id) as Record<string, unknown>;
      this.db.exec('COMMIT;');
      return {
        job: mapJobRow(updatedRow),
        leaseToken,
        leaseTokenHash,
      };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback failure
      }
      throw err;
    }
  }

  public async renewJobLease(
    jobId: string,
    expectedLeaseTokenHash: string,
    leaseDurationMs = DEFAULT_JOB_LEASE_MS
  ): Promise<boolean> {
    if (!isValidUuid(jobId) || !expectedLeaseTokenHash) return false;
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const nextLeaseIso = new Date(nowMs + Math.max(100, leaseDurationMs)).toISOString();
    const res = this.db
      .prepare(
        `
        UPDATE background_jobs
        SET lease_expires_at = ?, updated_at = ?
        WHERE id = ? AND status = 'running' AND lease_token = ?;
        `
      )
      .run(nextLeaseIso, nowIso, jobId.trim().toLowerCase(), expectedLeaseTokenHash);
    return Number(res.changes ?? 0) > 0;
  }

  public async completeJob(
    jobId: string,
    expectedLeaseTokenHash: string,
    result: Record<string, unknown>
  ): Promise<JobTransitionResult> {
    if (!isValidUuid(jobId)) {
      return { applied: false, job: null, reason: 'not_found' };
    }
    const cleanId = jobId.trim().toLowerCase();
    const nowIso = new Date().toISOString();
    const resultJson = JSON.stringify(result);

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const upd = this.db
        .prepare(
          `
          UPDATE background_jobs
          SET status = 'completed',
              result_json = ?,
              lease_owner = NULL,
              lease_token = NULL,
              lease_expires_at = NULL,
              error_code = NULL,
              error_message = NULL,
              finished_at = ?,
              updated_at = ?
          WHERE id = ? AND status = 'running' AND lease_token = ?;
          `
        )
        .run(resultJson, nowIso, nowIso, cleanId, expectedLeaseTokenHash);

      const row = this.db
        .prepare('SELECT * FROM background_jobs WHERE id = ? LIMIT 1;')
        .get(cleanId) as Record<string, unknown> | undefined;
      this.db.exec('COMMIT;');

      if (!row) {
        return { applied: false, job: null, reason: 'not_found' };
      }
      if (Number(upd.changes ?? 0) === 0) {
        return { applied: false, job: mapJobRow(row), reason: 'stale_worker_or_invalid_state' };
      }
      return { applied: true, job: mapJobRow(row), reason: 'updated' };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback failure
      }
      throw err;
    }
  }

  public async failOrRetryJob(input: {
    jobId: string;
    expectedLeaseTokenHash: string;
    errorCode: string;
    errorMessage: string;
    retryDelayMs?: number;
    retryable?: boolean;
  }): Promise<JobTransitionResult> {
    if (!isValidUuid(input.jobId)) {
      return { applied: false, job: null, reason: 'not_found' };
    }
    const cleanId = input.jobId.trim().toLowerCase();
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const existing = this.db
        .prepare('SELECT * FROM background_jobs WHERE id = ? LIMIT 1;')
        .get(cleanId) as Record<string, unknown> | undefined;
      if (!existing) {
        this.db.exec('COMMIT;');
        return { applied: false, job: null, reason: 'not_found' };
      }

      if (
        existing.status !== 'running' ||
        String(existing.lease_token ?? '') !== input.expectedLeaseTokenHash
      ) {
        this.db.exec('COMMIT;');
        return {
          applied: false,
          job: mapJobRow(existing),
          reason: 'stale_worker_or_invalid_state',
        };
      }

      const attempts = Number(existing.attempt_count ?? 0);
      const maxAttempts = Number(existing.max_attempts ?? DEFAULT_JOB_MAX_ATTEMPTS);
      const shouldRetry = (input.retryable ?? true) && attempts < maxAttempts;
      const delayMs =
        input.retryDelayMs ?? computeRetryBackoffMs(attempts, DEFAULT_RETRY_POLICY);
      const nextRunAt = new Date(nowMs + Math.max(0, delayMs)).toISOString();

      if (shouldRetry) {
        const upd = this.db
          .prepare(
            `
            UPDATE background_jobs
            SET status = 'queued',
                lease_owner = NULL,
                lease_token = NULL,
                lease_expires_at = NULL,
                next_run_at = ?,
                error_code = ?,
                error_message = ?,
                updated_at = ?
            WHERE id = ? AND status = 'running' AND lease_token = ?;
            `
          )
          .run(
            nextRunAt,
            input.errorCode.slice(0, 80),
            input.errorMessage.slice(0, 1000),
            nowIso,
            cleanId,
            input.expectedLeaseTokenHash
          );
        const updated = this.db
          .prepare('SELECT * FROM background_jobs WHERE id = ? LIMIT 1;')
          .get(cleanId) as Record<string, unknown>;
        this.db.exec('COMMIT;');
        return {
          applied: Number(upd.changes ?? 0) > 0,
          job: mapJobRow(updated),
          reason: Number(upd.changes ?? 0) > 0 ? 'updated' : 'stale_worker_or_invalid_state',
        };
      }

      const upd = this.db
        .prepare(
          `
          UPDATE background_jobs
          SET status = 'failed',
              lease_owner = NULL,
              lease_token = NULL,
              lease_expires_at = NULL,
              error_code = ?,
              error_message = ?,
              finished_at = ?,
              updated_at = ?
          WHERE id = ? AND status = 'running' AND lease_token = ?;
          `
        )
        .run(
          input.errorCode.slice(0, 80),
          input.errorMessage.slice(0, 1000),
          nowIso,
          nowIso,
          cleanId,
          input.expectedLeaseTokenHash
        );
      const updated = this.db
        .prepare('SELECT * FROM background_jobs WHERE id = ? LIMIT 1;')
        .get(cleanId) as Record<string, unknown>;
      this.db.exec('COMMIT;');
      return {
        applied: Number(upd.changes ?? 0) > 0,
        job: mapJobRow(updated),
        reason: Number(upd.changes ?? 0) > 0 ? 'updated' : 'stale_worker_or_invalid_state',
      };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback failure
      }
      throw err;
    }
  }

  public async cancelJob(input: {
    jobId: string;
    reason?: string | null;
  }): Promise<JobTransitionResult> {
    if (!isValidUuid(input.jobId)) {
      return { applied: false, job: null, reason: 'not_found' };
    }
    const cleanId = input.jobId.trim().toLowerCase();
    const nowIso = new Date().toISOString();
    const reason = input.reason ? input.reason.trim().slice(0, 300) : 'Cancelled by client';

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const existing = this.db
        .prepare('SELECT * FROM background_jobs WHERE id = ? LIMIT 1;')
        .get(cleanId) as Record<string, unknown> | undefined;
      if (!existing) {
        this.db.exec('COMMIT;');
        return { applied: false, job: null, reason: 'not_found' };
      }
      const currentStatus = existing.status as JobStatus;
      if (currentStatus !== 'queued' && currentStatus !== 'running') {
        this.db.exec('COMMIT;');
        return {
          applied: false,
          job: mapJobRow(existing),
          reason: 'already_terminal',
        };
      }
      assertValidJobTransition(currentStatus, 'cancelled');

      const upd = this.db
        .prepare(
          `
          UPDATE background_jobs
          SET status = 'cancelled',
              lease_owner = NULL,
              lease_token = NULL,
              lease_expires_at = NULL,
              cancel_reason = ?,
              cancelled_at = ?,
              finished_at = ?,
              updated_at = ?
          WHERE id = ? AND status IN ('queued', 'running');
          `
        )
        .run(reason, nowIso, nowIso, nowIso, cleanId);

      const updated = this.db
        .prepare('SELECT * FROM background_jobs WHERE id = ? LIMIT 1;')
        .get(cleanId) as Record<string, unknown>;
      this.db.exec('COMMIT;');
      return {
        applied: Number(upd.changes ?? 0) > 0,
        job: mapJobRow(updated),
        reason: Number(upd.changes ?? 0) > 0 ? 'updated' : 'already_terminal',
      };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback failure
      }
      throw err;
    }
  }

  public async recoverAbandonedJobs(
    retryPolicy: Partial<RetryBackoffPolicy> = {}
  ): Promise<AbandonedJobRecoveryOutcome> {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const requeuedIds: string[] = [];
    const failedIds: string[] = [];

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const expiredRows = this.db
        .prepare(
          `
          SELECT * FROM background_jobs
          WHERE status = 'running' AND lease_expires_at <= ?;
          `
        )
        .all(nowIso) as Record<string, unknown>[];

      for (const row of expiredRows) {
        const id = String(row.id);
        const attempts = Number(row.attempt_count ?? 0);
        const maxAttempts = Number(row.max_attempts ?? DEFAULT_JOB_MAX_ATTEMPTS);

        if (attempts < maxAttempts) {
          const nextRunAt = computeNextRunAt(attempts, retryPolicy, nowMs);
          const res = this.db
            .prepare(
              `
              UPDATE background_jobs
              SET status = 'queued',
                  lease_owner = NULL,
                  lease_token = NULL,
                  lease_expires_at = NULL,
                  next_run_at = ?,
                  error_code = 'WORKER_LEASE_EXPIRED',
                  error_message = 'Worker lease expired; job automatically re-queued for recovery.',
                  updated_at = ?
              WHERE id = ? AND status = 'running' AND lease_expires_at <= ?;
              `
            )
            .run(nextRunAt, nowIso, id, nowIso);
          if (Number(res.changes ?? 0) > 0) requeuedIds.push(id);
        } else {
          const res = this.db
            .prepare(
              `
              UPDATE background_jobs
              SET status = 'failed',
                  lease_owner = NULL,
                  lease_token = NULL,
                  lease_expires_at = NULL,
                  error_code = 'WORKER_ABANDONED_MAX_ATTEMPTS',
                  error_message = 'Worker lease expired after reaching maximum retry attempts.',
                  finished_at = ?,
                  updated_at = ?
              WHERE id = ? AND status = 'running' AND lease_expires_at <= ?;
              `
            )
            .run(nowIso, nowIso, id, nowIso);
          if (Number(res.changes ?? 0) > 0) failedIds.push(id);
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
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback failure
      }
      throw err;
    }
  }

  public async cleanupExpiredJobs(batchLimit = 200): Promise<number> {
    const safeLimit = Math.min(Math.max(1, Math.floor(batchLimit)), 1000);
    const nowIso = new Date().toISOString();
    const res = this.db
      .prepare(
        `
        DELETE FROM background_jobs
        WHERE id IN (
          SELECT id FROM background_jobs
          WHERE expires_at <= ? AND status IN ('completed', 'failed', 'cancelled', 'queued')
          LIMIT ?
        );
        `
      )
      .run(nowIso, safeLimit);
    return Number(res.changes ?? 0);
  }

  public async purgeJobsForSession(ownerSessionId: string): Promise<number> {
    if (!isValidUuid(ownerSessionId)) return 0;
    const res = this.db
      .prepare('DELETE FROM background_jobs WHERE owner_session_id = ? AND owner_organization_id IS NULL;')
      .run(ownerSessionId.trim().toLowerCase());
    return Number(res.changes ?? 0);
  }

  public async purgeJobsForOrganization(ownerOrganizationId: string): Promise<number> {
    if (!isValidUuid(ownerOrganizationId)) return 0;
    const res = this.db
      .prepare('DELETE FROM background_jobs WHERE owner_organization_id = ? AND owner_session_id IS NULL;')
      .run(ownerOrganizationId.trim().toLowerCase());
    return Number(res.changes ?? 0);
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this.ownsDb) {
      try {
        this.db.close();
      } catch {
        // Suppress repeated close errors
      }
    }
  }
}

export interface PostgresBackgroundJobStoreOptions {
  adapter?: PostgresNodeAdapter;
  getEnv?: () => NodeJS.ProcessEnv;
}

export class PostgresBackgroundJobStore implements BackgroundJobStore {
  public readonly backend: 'postgres' = 'postgres';
  private readonly injectedAdapter: PostgresNodeAdapter | null;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly lifecycle = new ManagedPostgresStoreLifecycle();
  private ownedAdapter: PostgresNodeAdapter | null = null;
  private ownedDsn: string | null = null;

  constructor(options?: PostgresBackgroundJobStoreOptions) {
    this.injectedAdapter = options?.adapter ?? null;
    this.getEnv = options?.getEnv ?? (() => process.env);
  }

  public getRuntimeEnv(): NodeJS.ProcessEnv {
    return this.getEnv();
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
    this.lifecycle.assertOpen('PostgreSQL background job store has been shut down.');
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
        'PostgreSQL database is not configured for background job storage.'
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

  public async healthCheck(): Promise<boolean> {
    if (this.lifecycle.isClosed() || !this.isConfigured()) return false;
    try {
      const res = await this.resolveAdapter().query('SELECT 1 AS health;');
      return res.rows[0]?.health === 1;
    } catch {
      return false;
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

  public async enqueueJob(
    input: EnqueueBackgroundJobInput
  ): Promise<{ job: BackgroundJobRecord; deduplicated: boolean }> {
    const owner = resolveJobOwnerXor(input);
    const isOrg = owner.ownerOrganizationId !== null;
    const ownerWhereSql = isOrg
      ? 'owner_organization_id = $1::uuid AND owner_session_id IS NULL'
      : 'owner_session_id = $1::uuid AND owner_organization_id IS NULL';
    const ownerParam = isOrg ? owner.ownerOrganizationId! : owner.ownerSessionId!;

    const adapter = this.resolveAdapter();
    const requestHash = computeJobRequestHash(input.jobType, input.payload);
    const idempotencyKey = input.idempotencyKey ?? null;
    const maxAttempts = input.maxAttempts ?? DEFAULT_JOB_MAX_ATTEMPTS;
    const ttlMs = Math.max(60_000, input.ttlMs ?? DEFAULT_JOB_TTL_MS);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresIso = new Date(nowMs + ttlMs).toISOString();
    const jobId = generateUuidV7();
    const payloadJson = JSON.stringify(input.payload);

    try {
      return await adapter.transaction(async (client) => {
        if (idempotencyKey) {
          const byKey = await client.query(
            `
            SELECT * FROM public.background_jobs
            WHERE ${ownerWhereSql} AND job_type = $2 AND idempotency_key = $3
            LIMIT 1;
            `,
            [ownerParam, input.jobType, idempotencyKey]
          );
          if (byKey.rows[0]) {
            if (String(byKey.rows[0].request_hash) !== requestHash) {
              throw new JobLifecycleError(
                'IDEMPOTENCY_KEY_CONFLICT',
                'Idempotency key was already used with a different job payload.',
                409
              );
            }
            return { job: mapJobRow(byKey.rows[0]), deduplicated: true };
          }
        }

        const activeDup = await client.query(
          `
          SELECT * FROM public.background_jobs
          WHERE ${ownerWhereSql} AND job_type = $2 AND request_hash = $3
            AND status IN ('queued', 'running')
          LIMIT 1;
          `,
          [ownerParam, input.jobType, requestHash]
        );
        if (activeDup.rows[0]) {
          return { job: mapJobRow(activeDup.rows[0]), deduplicated: true };
        }

        const inserted = await client.query(
          `
          INSERT INTO public.background_jobs (
            id, job_type, status, owner_session_id, owner_organization_id, credential_id,
            identity_id, identity_kind, idempotency_key, request_hash, payload_json,
            attempt_count, max_attempts, next_run_at, expires_at, created_at, updated_at
          ) VALUES (
            $1, $2, 'queued', $3::uuid, $4::uuid, $5::uuid,
            $6, $7, $8, $9, $10::jsonb,
            0, $11, $12::timestamptz, $13::timestamptz, $12::timestamptz, $12::timestamptz
          )
          RETURNING *;
          `,
          [
            jobId,
            input.jobType,
            owner.ownerSessionId,
            owner.ownerOrganizationId,
            owner.credentialId,
            input.identityId,
            owner.identityKind,
            idempotencyKey,
            requestHash,
            payloadJson,
            maxAttempts,
            nowIso,
            expiresIso,
          ]
        );
        return { job: mapJobRow(inserted.rows[0]), deduplicated: false };
      });
    } catch (err) {
      if (isPostgresUniqueViolationError(err)) {
        // Concurrent writer committed between our SELECT and INSERT: resolve outside rolled-back tx
        if (idempotencyKey) {
          const byKeyAfterRace = await adapter.query(
            `
            SELECT * FROM public.background_jobs
            WHERE ${ownerWhereSql} AND job_type = $2 AND idempotency_key = $3
            LIMIT 1;
            `,
            [ownerParam, input.jobType, idempotencyKey]
          );
          if (byKeyAfterRace.rows[0]) {
            if (String(byKeyAfterRace.rows[0].request_hash) !== requestHash) {
              throw new JobLifecycleError(
                'IDEMPOTENCY_KEY_CONFLICT',
                'Idempotency key was already used with a different job payload.',
                409
              );
            }
            return { job: mapJobRow(byKeyAfterRace.rows[0]), deduplicated: true };
          }
        }

        const activeDupAfterRace = await adapter.query(
          `
          SELECT * FROM public.background_jobs
          WHERE ${ownerWhereSql} AND job_type = $2 AND request_hash = $3
            AND status IN ('queued', 'running')
          LIMIT 1;
          `,
          [ownerParam, input.jobType, requestHash]
        );
        if (activeDupAfterRace.rows[0]) {
          return { job: mapJobRow(activeDupAfterRace.rows[0]), deduplicated: true };
        }
      }
      throw err;
    }
  }

  public async getJobById(jobId: string): Promise<BackgroundJobRecord | null> {
    if (!isValidUuid(jobId)) return null;
    const res = await this.resolveAdapter().query(
      'SELECT * FROM public.background_jobs WHERE id = $1 LIMIT 1;',
      [jobId.trim().toLowerCase()]
    );
    return res.rows[0] ? mapJobRow(res.rows[0]) : null;
  }

  public async listJobsByOwner(
    ownerSessionId: string,
    options?: { limit?: number; status?: JobStatus }
  ): Promise<BackgroundJobRecord[]> {
    const adapter = this.resolveAdapter();
    const limit = Math.min(Math.max(1, Math.floor(options?.limit ?? 50)), 200);
    if (options?.status) {
      const res = await adapter.query(
        `
        SELECT * FROM public.background_jobs
        WHERE owner_session_id = $1 AND owner_organization_id IS NULL AND status = $2
        ORDER BY created_at DESC
        LIMIT $3;
        `,
        [ownerSessionId, options.status, limit]
      );
      return res.rows.map(mapJobRow);
    }
    const res = await adapter.query(
      `
      SELECT * FROM public.background_jobs
      WHERE owner_session_id = $1 AND owner_organization_id IS NULL
      ORDER BY created_at DESC
      LIMIT $2;
      `,
      [ownerSessionId, limit]
    );
    return res.rows.map(mapJobRow);
  }

  public async listJobsByOrganization(
    ownerOrganizationId: string,
    options?: { limit?: number; status?: JobStatus }
  ): Promise<BackgroundJobRecord[]> {
    if (!isValidUuid(ownerOrganizationId)) return [];
    const cleanOrgId = ownerOrganizationId.trim().toLowerCase();
    const adapter = this.resolveAdapter();
    const limit = Math.min(Math.max(1, Math.floor(options?.limit ?? 50)), 200);
    if (options?.status) {
      const res = await adapter.query(
        `
        SELECT * FROM public.background_jobs
        WHERE owner_organization_id = $1::uuid AND owner_session_id IS NULL AND status = $2
        ORDER BY created_at DESC
        LIMIT $3;
        `,
        [cleanOrgId, options.status, limit]
      );
      return res.rows.map(mapJobRow);
    }
    const res = await adapter.query(
      `
      SELECT * FROM public.background_jobs
      WHERE owner_organization_id = $1::uuid AND owner_session_id IS NULL
      ORDER BY created_at DESC
      LIMIT $2;
      `,
      [cleanOrgId, limit]
    );
    return res.rows.map(mapJobRow);
  }

  public async claimNextJob(options: {
    workerId: string;
    leaseDurationMs?: number;
    jobTypes?: readonly BackgroundJobType[];
  }): Promise<ClaimedBackgroundJob | null> {
    const workerId = String(options.workerId ?? '').trim().slice(0, 128);
    if (!workerId) {
      throw new JobLifecycleError('INVALID_WORKER_ID', 'Worker ID is required to claim jobs.', 400);
    }
    const leaseMs = Math.max(100, options.leaseDurationMs ?? DEFAULT_JOB_LEASE_MS);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const leaseExpiresIso = new Date(nowMs + leaseMs).toISOString();
    const leaseToken = generateSecureSessionToken();
    const leaseTokenHash = hashSessionToken(leaseToken);

    const adapter = this.resolveAdapter();
    return adapter.transaction(async (client) => {
      const hasTypes = Boolean(options.jobTypes && options.jobTypes.length > 0);
      const selectSql = hasTypes
        ? `
          SELECT * FROM public.background_jobs
          WHERE status = 'queued'
            AND next_run_at <= $1::timestamptz
            AND expires_at > $1::timestamptz
            AND attempt_count < max_attempts
            AND job_type = ANY($2::text[])
          ORDER BY next_run_at ASC, created_at ASC
          FOR UPDATE SKIP LOCKED
          LIMIT 1;
          `
        : `
          SELECT * FROM public.background_jobs
          WHERE status = 'queued'
            AND next_run_at <= $1::timestamptz
            AND expires_at > $1::timestamptz
            AND attempt_count < max_attempts
          ORDER BY next_run_at ASC, created_at ASC
          FOR UPDATE SKIP LOCKED
          LIMIT 1;
          `;
      const selected = await client.query(
        selectSql,
        hasTypes ? [nowIso, options.jobTypes] : [nowIso]
      );
      const candidate = selected.rows[0];
      if (!candidate) return null;

      const startedAt = candidate.started_at ? toIso(candidate.started_at) : nowIso;
      const updated = await client.query(
        `
        UPDATE public.background_jobs
        SET status = 'running',
            attempt_count = attempt_count + 1,
            lease_owner = $2,
            lease_token = $3,
            lease_expires_at = $4::timestamptz,
            started_at = $5::timestamptz,
            updated_at = $6::timestamptz
        WHERE id = $1 AND status = 'queued'
        RETURNING *;
        `,
        [candidate.id, workerId, leaseTokenHash, leaseExpiresIso, startedAt, nowIso]
      );
      if (!updated.rows[0]) return null;
      return {
        job: mapJobRow(updated.rows[0]),
        leaseToken,
        leaseTokenHash,
      };
    });
  }

  public async renewJobLease(
    jobId: string,
    expectedLeaseTokenHash: string,
    leaseDurationMs = DEFAULT_JOB_LEASE_MS
  ): Promise<boolean> {
    if (!isValidUuid(jobId) || !expectedLeaseTokenHash) return false;
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const nextLeaseIso = new Date(nowMs + Math.max(100, leaseDurationMs)).toISOString();
    const res = await this.resolveAdapter().query(
      `
      UPDATE public.background_jobs
      SET lease_expires_at = $2::timestamptz, updated_at = $3::timestamptz
      WHERE id = $1 AND status = 'running' AND lease_token = $4;
      `,
      [jobId.trim().toLowerCase(), nextLeaseIso, nowIso, expectedLeaseTokenHash]
    );
    return (res.rowCount ?? 0) > 0;
  }

  public async completeJob(
    jobId: string,
    expectedLeaseTokenHash: string,
    result: Record<string, unknown>
  ): Promise<JobTransitionResult> {
    if (!isValidUuid(jobId)) {
      return { applied: false, job: null, reason: 'not_found' };
    }
    const cleanId = jobId.trim().toLowerCase();
    const nowIso = new Date().toISOString();
    const resultJson = JSON.stringify(result);
    const adapter = this.resolveAdapter();

    return adapter.transaction(async (client) => {
      const upd = await client.query(
        `
        UPDATE public.background_jobs
        SET status = 'completed',
            result_json = $2::jsonb,
            lease_owner = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            error_code = NULL,
            error_message = NULL,
            finished_at = $3::timestamptz,
            updated_at = $3::timestamptz
        WHERE id = $1 AND status = 'running' AND lease_token = $4
        RETURNING *;
        `,
        [cleanId, resultJson, nowIso, expectedLeaseTokenHash]
      );
      if (upd.rows[0]) {
        return { applied: true, job: mapJobRow(upd.rows[0]), reason: 'updated' };
      }
      const existing = await client.query(
        'SELECT * FROM public.background_jobs WHERE id = $1 LIMIT 1;',
        [cleanId]
      );
      if (!existing.rows[0]) {
        return { applied: false, job: null, reason: 'not_found' };
      }
      return {
        applied: false,
        job: mapJobRow(existing.rows[0]),
        reason: 'stale_worker_or_invalid_state',
      };
    });
  }

  public async failOrRetryJob(input: {
    jobId: string;
    expectedLeaseTokenHash: string;
    errorCode: string;
    errorMessage: string;
    retryDelayMs?: number;
    retryable?: boolean;
  }): Promise<JobTransitionResult> {
    if (!isValidUuid(input.jobId)) {
      return { applied: false, job: null, reason: 'not_found' };
    }
    const cleanId = input.jobId.trim().toLowerCase();
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();

    return this.resolveAdapter().transaction(async (client) => {
      const sel = await client.query(
        'SELECT * FROM public.background_jobs WHERE id = $1 FOR UPDATE LIMIT 1;',
        [cleanId]
      );
      const existing = sel.rows[0];
      if (!existing) {
        return { applied: false, job: null, reason: 'not_found' };
      }
      if (
        existing.status !== 'running' ||
        String(existing.lease_token ?? '') !== input.expectedLeaseTokenHash
      ) {
        return {
          applied: false,
          job: mapJobRow(existing),
          reason: 'stale_worker_or_invalid_state',
        };
      }

      const attempts = Number(existing.attempt_count ?? 0);
      const maxAttempts = Number(existing.max_attempts ?? DEFAULT_JOB_MAX_ATTEMPTS);
      const shouldRetry = (input.retryable ?? true) && attempts < maxAttempts;

      if (shouldRetry) {
        const delayMs =
          input.retryDelayMs ?? computeRetryBackoffMs(attempts, DEFAULT_RETRY_POLICY);
        const nextRunAt = new Date(nowMs + Math.max(0, delayMs)).toISOString();
        const upd = await client.query(
          `
          UPDATE public.background_jobs
          SET status = 'queued',
              lease_owner = NULL,
              lease_token = NULL,
              lease_expires_at = NULL,
              next_run_at = $2::timestamptz,
              error_code = $3,
              error_message = $4,
              updated_at = $5::timestamptz
          WHERE id = $1 AND status = 'running' AND lease_token = $6
          RETURNING *;
          `,
          [
            cleanId,
            nextRunAt,
            input.errorCode.slice(0, 80),
            input.errorMessage.slice(0, 1000),
            nowIso,
            input.expectedLeaseTokenHash,
          ]
        );
        return upd.rows[0]
          ? { applied: true, job: mapJobRow(upd.rows[0]), reason: 'updated' }
          : { applied: false, job: mapJobRow(existing), reason: 'stale_worker_or_invalid_state' };
      }

      const upd = await client.query(
        `
        UPDATE public.background_jobs
        SET status = 'failed',
            lease_owner = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            error_code = $2,
            error_message = $3,
            finished_at = $4::timestamptz,
            updated_at = $4::timestamptz
        WHERE id = $1 AND status = 'running' AND lease_token = $5
        RETURNING *;
        `,
        [
          cleanId,
          input.errorCode.slice(0, 80),
          input.errorMessage.slice(0, 1000),
          nowIso,
          input.expectedLeaseTokenHash,
        ]
      );
      return upd.rows[0]
        ? { applied: true, job: mapJobRow(upd.rows[0]), reason: 'updated' }
        : { applied: false, job: mapJobRow(existing), reason: 'stale_worker_or_invalid_state' };
    });
  }

  public async cancelJob(input: {
    jobId: string;
    reason?: string | null;
  }): Promise<JobTransitionResult> {
    if (!isValidUuid(input.jobId)) {
      return { applied: false, job: null, reason: 'not_found' };
    }
    const cleanId = input.jobId.trim().toLowerCase();
    const nowIso = new Date().toISOString();
    const reason = input.reason ? input.reason.trim().slice(0, 300) : 'Cancelled by client';

    return this.resolveAdapter().transaction(async (client) => {
      const sel = await client.query(
        'SELECT * FROM public.background_jobs WHERE id = $1 FOR UPDATE LIMIT 1;',
        [cleanId]
      );
      const existing = sel.rows[0];
      if (!existing) {
        return { applied: false, job: null, reason: 'not_found' };
      }
      const status = existing.status as JobStatus;
      if (status !== 'queued' && status !== 'running') {
        return {
          applied: false,
          job: mapJobRow(existing),
          reason: 'already_terminal',
        };
      }
      assertValidJobTransition(status, 'cancelled');

      const upd = await client.query(
        `
        UPDATE public.background_jobs
        SET status = 'cancelled',
            lease_owner = NULL,
            lease_token = NULL,
            lease_expires_at = NULL,
            cancel_reason = $2,
            cancelled_at = $3::timestamptz,
            finished_at = $3::timestamptz,
            updated_at = $3::timestamptz
        WHERE id = $1 AND status IN ('queued', 'running')
        RETURNING *;
        `,
        [cleanId, reason, nowIso]
      );
      return upd.rows[0]
        ? { applied: true, job: mapJobRow(upd.rows[0]), reason: 'updated' }
        : { applied: false, job: mapJobRow(existing), reason: 'already_terminal' };
    });
  }

  public async recoverAbandonedJobs(
    retryPolicy: Partial<RetryBackoffPolicy> = {}
  ): Promise<AbandonedJobRecoveryOutcome> {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const requeuedIds: string[] = [];
    const failedIds: string[] = [];

    await this.resolveAdapter().transaction(async (client) => {
      const expired = await client.query(
        `
        SELECT * FROM public.background_jobs
        WHERE status = 'running' AND lease_expires_at <= $1::timestamptz
        FOR UPDATE SKIP LOCKED;
        `,
        [nowIso]
      );
      for (const row of expired.rows) {
        const id = String(row.id);
        const attempts = Number(row.attempt_count ?? 0);
        const maxAttempts = Number(row.max_attempts ?? DEFAULT_JOB_MAX_ATTEMPTS);
        if (attempts < maxAttempts) {
          const nextRunAt = computeNextRunAt(attempts, retryPolicy, nowMs);
          await client.query(
            `
            UPDATE public.background_jobs
            SET status = 'queued',
                lease_owner = NULL,
                lease_token = NULL,
                lease_expires_at = NULL,
                next_run_at = $2::timestamptz,
                error_code = 'WORKER_LEASE_EXPIRED',
                error_message = 'Worker lease expired; job automatically re-queued for recovery.',
                updated_at = $3::timestamptz
            WHERE id = $1 AND status = 'running' AND lease_expires_at <= $3::timestamptz;
            `,
            [id, nextRunAt, nowIso]
          );
          requeuedIds.push(id);
        } else {
          await client.query(
            `
            UPDATE public.background_jobs
            SET status = 'failed',
                lease_owner = NULL,
                lease_token = NULL,
                lease_expires_at = NULL,
                error_code = 'WORKER_ABANDONED_MAX_ATTEMPTS',
                error_message = 'Worker lease expired after reaching maximum retry attempts.',
                finished_at = $2::timestamptz,
                updated_at = $2::timestamptz
            WHERE id = $1 AND status = 'running' AND lease_expires_at <= $2::timestamptz;
            `,
            [id, nowIso]
          );
          failedIds.push(id);
        }
      }
    });

    return {
      requeuedCount: requeuedIds.length,
      failedCount: failedIds.length,
      requeuedIds,
      failedIds,
    };
  }

  public async cleanupExpiredJobs(batchLimit = 200): Promise<number> {
    const safeLimit = Math.min(Math.max(1, Math.floor(batchLimit)), 1000);
    const nowIso = new Date().toISOString();
    const res = await this.resolveAdapter().query(
      `
      DELETE FROM public.background_jobs
      WHERE id IN (
        SELECT id FROM public.background_jobs
        WHERE expires_at <= $1::timestamptz
          AND status IN ('completed', 'failed', 'cancelled', 'queued')
        LIMIT $2
      );
      `,
      [nowIso, safeLimit]
    );
    return res.rowCount ?? 0;
  }

  public async purgeJobsForSession(ownerSessionId: string): Promise<number> {
    if (!isValidUuid(ownerSessionId)) return 0;
    const res = await this.resolveAdapter().query(
      'DELETE FROM public.background_jobs WHERE owner_session_id = $1 AND owner_organization_id IS NULL;',
      [ownerSessionId.trim().toLowerCase()]
    );
    return res.rowCount ?? 0;
  }

  public async purgeJobsForOrganization(ownerOrganizationId: string): Promise<number> {
    if (!isValidUuid(ownerOrganizationId)) return 0;
    const res = await this.resolveAdapter().query(
      'DELETE FROM public.background_jobs WHERE owner_organization_id = $1::uuid AND owner_session_id IS NULL;',
      [ownerOrganizationId.trim().toLowerCase()]
    );
    return res.rowCount ?? 0;
  }
}

export interface CreateBackgroundJobStoreOptions {
  sqlitePath?: string;
  sqliteDb?: DatabaseSync;
  postgresAdapter?: PostgresNodeAdapter;
  getEnv?: () => NodeJS.ProcessEnv;
}

export function createBackgroundJobStore(
  options?: CreateBackgroundJobStoreOptions
): BackgroundJobStore {
  const getEnv = options?.getEnv ?? (() => process.env);
  const env = getEnv();
  if (options?.postgresAdapter) {
    return new PostgresBackgroundJobStore({ adapter: options.postgresAdapter, getEnv });
  }
  const explicit = (env.VERIQ_STORAGE_BACKEND ?? '').trim().toLowerCase();
  if (explicit === 'postgres') {
    return new PostgresBackgroundJobStore({ getEnv });
  }
  if (options?.sqliteDb) {
    return new SqliteBackgroundJobStore(options.sqliteDb);
  }
  if (options?.sqlitePath || explicit === 'sqlite') {
    return new SqliteBackgroundJobStore(options?.sqlitePath);
  }
  if (env.NODE_ENV === 'production' || Boolean(resolveHistoryPostgresConnectionString(env))) {
    return new PostgresBackgroundJobStore({ getEnv });
  }
  return new SqliteBackgroundJobStore(options?.sqlitePath);
}

export type JobExecutionHandler = (
  job: BackgroundJobRecord,
  context: {
    workerId: string;
    leaseTokenHash: string;
    isStillValidLease: () => Promise<boolean>;
  }
) => Promise<Record<string, unknown>>;

export interface InProcessJobQueueOptions {
  workerId?: string;
  concurrency?: number;
  pollIntervalMs?: number;
  leaseDurationMs?: number;
  retryPolicy?: Partial<RetryBackoffPolicy>;
  onLifecycleEvent?: (evt: {
    eventType: 'job_claimed' | 'job_completed' | 'job_retry_scheduled' | 'job_failed' | 'job_recovered';
    job: BackgroundJobRecord;
    workerId?: string;
  }) => void | Promise<void>;
}

/**
 * In-process bounded-concurrency worker queue backed by atomic SQLite/PostgreSQL claims.
 * Requires no external broker while preventing duplicate execution and stale-worker overwrites.
 */
export class InProcessBackgroundJobQueue {
  private readonly store: BackgroundJobStore;
  private readonly workerId: string;
  private readonly concurrency: number;
  private readonly pollIntervalMs: number;
  private readonly leaseDurationMs: number;
  private readonly retryPolicy: Partial<RetryBackoffPolicy>;
  private readonly handlers = new Map<BackgroundJobType, JobExecutionHandler>();
  private readonly activeTasks = new Set<Promise<void>>();
  private readonly onLifecycleEvent?: InProcessJobQueueOptions['onLifecycleEvent'];
  private pollTimer: NodeJS.Timeout | null = null;
  private running = false;
  private pumping = false;
  private consecutiveTickErrors = 0;
  private nextTickRetryAt = 0;
  private lastTickErrorSignature: string | null = null;

  constructor(store: BackgroundJobStore, options?: InProcessJobQueueOptions) {
    this.store = store;
    this.workerId = options?.workerId ?? `veriq-worker-${generateUuidV7().slice(0, 8)}`;
    this.concurrency = Math.min(Math.max(1, Math.floor(options?.concurrency ?? 2)), 16);
    this.pollIntervalMs = Math.max(50, options?.pollIntervalMs ?? 500);
    this.leaseDurationMs = Math.max(200, options?.leaseDurationMs ?? DEFAULT_JOB_LEASE_MS);
    this.retryPolicy = options?.retryPolicy ?? DEFAULT_RETRY_POLICY;
    this.onLifecycleEvent = options?.onLifecycleEvent;
  }

  public registerHandler(jobType: BackgroundJobType, handler: JobExecutionHandler): void {
    this.handlers.set(jobType, handler);
  }

  private async runSafeBackgroundTick(force = false): Promise<void> {
    if (!this.running) return;
    if (!force && this.nextTickRetryAt > Date.now()) {
      return;
    }
    try {
      await this.tick();
      this.consecutiveTickErrors = 0;
      this.nextTickRetryAt = 0;
      this.lastTickErrorSignature = null;
    } catch (err) {
      this.consecutiveTickErrors += 1;
      const backoffMs = Math.min(
        30_000,
        this.pollIntervalMs * Math.pow(2, Math.min(this.consecutiveTickErrors, 6))
      );
      this.nextTickRetryAt = Date.now() + backoffMs;
      const safeErr = sanitizeJobError(err, 'JOB_POLL_FAILED');
      const signature = `${safeErr.errorCode}:${safeErr.errorMessage}`;
      if (signature !== this.lastTickErrorSignature) {
        this.lastTickErrorSignature = signature;
        console.warn(
          `[veriq-job-worker] Background poll error (${safeErr.errorCode}): ${safeErr.errorMessage} (backing off ${backoffMs}ms)`
        );
        if (this.store.backend === 'postgres' && safeErr.errorCode === '28P01') {
          const workerEnv =
            this.store instanceof PostgresBackgroundJobStore
              ? this.store.getRuntimeEnv()
              : process.env;
          console.warn(formatSafeHistoryDbTargetSummary(inspectHistoryDbTarget(workerEnv), false));
        }
      }
    }
  }

  public start(): void {
    if (this.running) return;
    this.running = true;
    this.pollTimer = setInterval(() => {
      void this.runSafeBackgroundTick(false);
    }, this.pollIntervalMs);
    this.pollTimer.unref?.();
    void this.runSafeBackgroundTick(true);
  }

  public stopPolling(): void {
    this.running = false;
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  public async stop(): Promise<void> {
    this.stopPolling();
    await this.drain();
  }

  public getActiveTaskCount(): number {
    return this.activeTasks.size;
  }

  public async drain(): Promise<void> {
    while (this.activeTasks.size > 0) {
      await Promise.allSettled(Array.from(this.activeTasks));
    }
  }

  public nudge(): void {
    if (!this.running) return;
    void this.runSafeBackgroundTick(true);
  }

  private async notifyLifecycle(
    eventType: 'job_claimed' | 'job_completed' | 'job_retry_scheduled' | 'job_failed' | 'job_recovered',
    job: BackgroundJobRecord,
    workerId?: string
  ): Promise<void> {
    if (!this.onLifecycleEvent) return;
    try {
      await this.onLifecycleEvent({ eventType, job, workerId });
    } catch {
      // Telemetry callbacks must never abort job execution
    }
  }

  public async tick(options?: { jobTypes?: readonly BackgroundJobType[] }): Promise<number> {
    if (this.pumping || !this.store.isConfigured()) {
      return 0;
    }
    this.pumping = true;
    let launched = 0;

    try {
      const recovery = await this.store.recoverAbandonedJobs(this.retryPolicy);
      if (recovery.requeuedCount > 0 || recovery.failedCount > 0) {
        for (const id of recovery.requeuedIds) {
          const j = await this.store.getJobById(id);
          if (j) await this.notifyLifecycle('job_recovered', j);
        }
        for (const id of recovery.failedIds) {
          const j = await this.store.getJobById(id);
          if (j) await this.notifyLifecycle('job_failed', j);
        }
      }

      const registeredTypes =
        options?.jobTypes ?? Array.from(this.handlers.keys());
      if (registeredTypes.length === 0) return 0;

      while (this.activeTasks.size < this.concurrency) {
        const claimed = await this.store.claimNextJob({
          workerId: this.workerId,
          leaseDurationMs: this.leaseDurationMs,
          jobTypes: registeredTypes,
        });
        if (!claimed) break;

        launched += 1;
        await this.notifyLifecycle('job_claimed', claimed.job, this.workerId);
        const taskPromise = this.executeClaimedJob(claimed).finally(() => {
          this.activeTasks.delete(taskPromise);
        });
        this.activeTasks.add(taskPromise);
      }
      return launched;
    } finally {
      this.pumping = false;
    }
  }

  private async executeClaimedJob(claimed: ClaimedBackgroundJob): Promise<void> {
    const handler = this.handlers.get(claimed.job.jobType);
    if (!handler) {
      await this.store.failOrRetryJob({
        jobId: claimed.job.id,
        expectedLeaseTokenHash: claimed.leaseTokenHash,
        errorCode: 'MISSING_JOB_HANDLER',
        errorMessage: `No registered worker handler for job type "${claimed.job.jobType}".`,
        retryable: false,
      });
      return;
    }

    const renewIntervalMs = Math.max(50, Math.floor(this.leaseDurationMs / 3));
    const renewTimer = setInterval(() => {
      void this.store
        .renewJobLease(claimed.job.id, claimed.leaseTokenHash, this.leaseDurationMs)
        .catch(() => {
          // Transient lease renewal failures must never crash the worker process
        });
    }, renewIntervalMs);
    renewTimer.unref?.();

    try {
      const result = await handler(claimed.job, {
        workerId: this.workerId,
        leaseTokenHash: claimed.leaseTokenHash,
        isStillValidLease: () =>
          this.store.renewJobLease(
            claimed.job.id,
            claimed.leaseTokenHash,
            this.leaseDurationMs
          ),
      });

      const outcome = await this.store.completeJob(
        claimed.job.id,
        claimed.leaseTokenHash,
        result
      );
      if (outcome.applied && outcome.job) {
        await this.notifyLifecycle('job_completed', outcome.job, this.workerId);
      }
    } catch (err) {
      const safeErr = sanitizeJobError(err);
      const retryDelayMs = computeRetryBackoffMs(
        claimed.job.attemptCount,
        this.retryPolicy
      );
      const outcome = await this.store.failOrRetryJob({
        jobId: claimed.job.id,
        expectedLeaseTokenHash: claimed.leaseTokenHash,
        errorCode: safeErr.errorCode,
        errorMessage: safeErr.errorMessage,
        retryDelayMs,
        retryable: safeErr.retryable,
      });
      if (outcome.applied && outcome.job) {
        await this.notifyLifecycle(
          outcome.job.status === 'queued' ? 'job_retry_scheduled' : 'job_failed',
          outcome.job,
          this.workerId
        );
      }
    } finally {
      clearInterval(renewTimer);
    }
  }
}
