import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  ManagedPostgresStoreLifecycle,
  PostgresConfigurationError,
  PostgresNodeAdapter,
  isPostgresConfigured,
  resolvePostgresConnectionString,
} from './postgresAdapter.js';
import { redactSensitiveText, redactUrlForLog } from './redaction.js';
import { normalizeHostname } from './services/domainResolver.js';
import { generateUuidV7 } from './services/idGenerator.js';

export type Phase2Backend = 'postgres' | 'sqlite';

export class DatabaseNotConfiguredError extends Error {
  public readonly code = 'DATABASE_NOT_CONFIGURED';
  constructor(message = 'PostgreSQL database is not configured. Set DATABASE_URL or PGHOST/PGDATABASE parameters.') {
    super(message);
    this.name = 'DatabaseNotConfiguredError';
  }
}

export type CrawlJobStatus =
  | 'queued'
  | 'running'
  | 'cancel_requested'
  | 'cancelled'
  | 'completed'
  | 'failed';

export interface CrawlJobRecord {
  id: string;
  runLabel: string;
  status: CrawlJobStatus;
  seedUrls: string[];
  urlsHash: string;
  maxDocuments: number;
  maxDepth: number;
  followLinks: boolean;
  timeoutSec: number;
  requestedBy: string;
  crawlRunId: string | null;
  workerPid: number | null;
  stats: Record<string, unknown> | null;
  errorCode: string | null;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  updatedAt: string;
}

export interface AuditLogRecord {
  id: string;
  eventType: string;
  actor: string;
  role: string | null;
  ipAddress: string | null;
  targetType: string | null;
  targetId: string | null;
  status: 'success' | 'failure' | 'blocked';
  detail: string | null;
  createdAt: string;
}

export interface CreateCrawlJobInput {
  runLabel: string;
  seedUrls: string[];
  maxDocuments: number;
  maxDepth: number;
  followLinks: boolean;
  timeoutSec: number;
  requestedBy: string;
  maxPendingJobs?: number;
}

export interface FrontierObservability {
  pending: number;
  processing: number;
  completed: number;
  failed: number;
  retryScheduled: number;
  activeWorkers: number;
  activeLeases: number;
  lastSuccessfulProcessingAt: string | null;
}

export class JobConflictError extends Error {
  constructor(
    public readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'JobConflictError';
  }
}

export const DEFAULT_PHASE2_SQLITE_PATH = 'data/veriq_crawler_temp.sqlite3';
const MAX_PILOT_DOCUMENTS = 1000;
const SAFE_AUDIT_ACTOR_RE = /^[A-Za-z0-9._-]{1,64}$/;

function stripAsciiControlChars(value: string): string {
  return value.replace(/[\r\n\t\x00-\x1f\x7f]/g, '').trim();
}

const REDACTED_MARKER_RE = /\[(?:REDACTED(?:_[A-Z_]+)?|INTERNAL_PATH)\]/g;

export function sanitizeAuditActor(rawActor: string | null | undefined): string {
  if (typeof rawActor !== 'string') {
    return 'anonymous';
  }
  const cleaned = stripAsciiControlChars(rawActor);
  if (!cleaned) {
    return 'anonymous';
  }
  const redacted = redactSensitiveText(cleaned, { maxLength: 64 }).trim();
  if (!redacted) {
    return 'anonymous';
  }
  const hasRedactedMarker = REDACTED_MARKER_RE.test(redacted);
  REDACTED_MARKER_RE.lastIndex = 0;
  const remainder = redacted.replace(REDACTED_MARKER_RE, '').trim();
  if (
    (!hasRedactedMarker && !SAFE_AUDIT_ACTOR_RE.test(redacted)) ||
    (hasRedactedMarker && remainder.length > 0 && !SAFE_AUDIT_ACTOR_RE.test(remainder))
  ) {
    return 'anonymous';
  }
  return redacted.slice(0, 64);
}

export function sanitizeAuditTargetId(
  rawTarget: string | null | undefined,
  targetType?: string | null
): string | null {
  if (typeof rawTarget !== 'string') {
    return null;
  }
  const cleaned = stripAsciiControlChars(rawTarget);
  if (!cleaned) {
    return targetType === 'route' ? '/' : null;
  }

  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(cleaned);
  const looksLikeRouteOrUrl =
    targetType === 'route' ||
    hasScheme ||
    cleaned.startsWith('/') ||
    cleaned.startsWith('?') ||
    cleaned.startsWith('#');

  if (!looksLikeRouteOrUrl) {
    const redacted = redactUrlForLog(cleaned);
    return redacted ? redacted.slice(0, 256) : null;
  }

  const queryOrFragIdx = cleaned.search(/[?#]/);
  const baseOnly = queryOrFragIdx === -1 ? cleaned : cleaned.slice(0, queryOrFragIdx);
  if (!baseOnly) {
    return '/';
  }

  let redacted = redactUrlForLog(baseOnly);
  if (!redacted) {
    return targetType === 'route' ? '/' : null;
  }

  if (redacted.startsWith('/') && !redacted.startsWith('//')) {
    redacted = redacted.replace(/\/{2,}/g, '/');
  } else if (redacted.startsWith('///') && !/^\/\/[^/]*@/.test(redacted)) {
    redacted = redacted.replace(/^\/+/, '/').replace(/\/{2,}/g, '/');
  }

  return redacted.slice(0, 256);
}

export function sanitizeAuditIpAddress(rawIp: string | null | undefined): string | null {
  if (typeof rawIp !== 'string') {
    return null;
  }
  const cleaned = stripAsciiControlChars(rawIp);
  if (!cleaned || cleaned.toLowerCase() === 'unknown') {
    return null;
  }
  if (cleaned === '[REDACTED_IP]') {
    return '[REDACTED_IP]';
  }

  const candidate = cleaned
    .split(',')[0]
    .trim()
    .replace(/\/\d{1,3}$/, '')
    .replace(/^\[([^\]]+)\](?::\d+)?$/, '$1')
    .replace(/%[A-Za-z0-9_.-]+$/, '');

  const redacted = redactSensitiveText(cleaned, { maxLength: 128 }).trim();
  const candidateRedacted = candidate
    ? redactSensitiveText(candidate, { maxLength: 128 }).trim()
    : '';

  if (
    redacted.includes('[REDACTED_IP]') ||
    candidateRedacted.includes('[REDACTED_IP]') ||
    net.isIP(candidate) !== 0
  ) {
    return '[REDACTED_IP]';
  }

  return null;
}

interface RawJobRow {
  id: string;
  run_label: string;
  status: CrawlJobStatus;
  seed_urls_json: string;
  urls_hash: string;
  max_documents: number;
  max_depth: number;
  follow_links: number;
  timeout_sec: number;
  requested_by: string;
  crawl_run_id: string | null;
  worker_pid: number | null;
  stats_json: string | null;
  error_code: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  updated_at: string;
}

interface RawAuditRow {
  id: string;
  event_type: string;
  actor: string;
  role: string | null;
  ip_address: string | null;
  target_type: string | null;
  target_id: string | null;
  status: 'success' | 'failure' | 'blocked';
  detail: string | null;
  created_at: string;
}

function safeJsonParse<T>(raw: string | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function mapJobRow(row: RawJobRow): CrawlJobRecord {
  return {
    id: row.id,
    runLabel: row.run_label,
    status: row.status,
    seedUrls: safeJsonParse<string[]>(row.seed_urls_json) ?? [],
    urlsHash: row.urls_hash,
    maxDocuments: Number(row.max_documents),
    maxDepth: Number(row.max_depth),
    followLinks: Boolean(row.follow_links),
    timeoutSec: Number(row.timeout_sec),
    requestedBy: row.requested_by,
    crawlRunId: row.crawl_run_id,
    workerPid: row.worker_pid !== null ? Number(row.worker_pid) : null,
    stats: safeJsonParse<Record<string, unknown>>(row.stats_json),
    errorCode: row.error_code,
    createdAt: row.created_at,
    startedAt: row.started_at,
    finishedAt: row.finished_at,
    updatedAt: row.updated_at,
  };
}

function mapAuditRow(row: RawAuditRow): AuditLogRecord {
  return {
    id: row.id,
    eventType: row.event_type,
    actor: row.actor,
    role: row.role,
    ipAddress: row.ip_address,
    targetType: row.target_type,
    targetId: row.target_id,
    status: row.status,
    detail: row.detail,
    createdAt: row.created_at,
  };
}

export function resolvePhase2SqlitePath(overridePath?: string): string {
  if (overridePath && overridePath.trim().length > 0) {
    return overridePath.trim();
  }
  const fromEnv = process.env.VERIQ_SQLITE_PATH?.trim();
  if (fromEnv && fromEnv.length > 0) {
    return fromEnv;
  }
  const dataDir = process.env.CRAWLER_DATA_DIR?.trim();
  if (dataDir && dataDir.length > 0) {
    return path.join(dataDir, 'veriq_crawler_temp.sqlite3');
  }
  return DEFAULT_PHASE2_SQLITE_PATH;
}

export function computeSeedUrlsHash(urls: string[]): string {
  const normalized = [...urls].sort();
  return crypto.createHash('sha256').update(JSON.stringify(normalized)).digest('hex');
}

export class Phase2SqliteStore {
  public readonly backend: 'sqlite' = 'sqlite';
  public readonly dbPath: string;
  private readonly db: DatabaseSync;
  private closed = false;

  public isConfigured(): boolean {
    return !this.closed;
  }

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
  }

  public healthCheck(): boolean {
    try {
      const res = this.db.prepare('SELECT 1 AS health').get() as { health: number } | undefined;
      return res?.health === 1;
    } catch {
      return false;
    }
  }

  public initialize(seedDomainsFile = path.resolve(process.cwd(), 'crawler/seed_domains.json')): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS crawl_domains (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        domain TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        base_url TEXT NOT NULL,
        category_hint TEXT NOT NULL CHECK (
          category_hint IN (
            'Government & Official',
            'Academic & Scientific',
            'International Organization',
            'Reputable Journalism',
            'Policy & Think Tank',
            'Other Web Source'
          )
        ),
        primary_language TEXT NOT NULL DEFAULT 'en' CHECK (primary_language IN ('bn', 'en', 'bilingual')),
        is_enabled INTEGER NOT NULL DEFAULT 1,
        crawl_delay_ms INTEGER NOT NULL DEFAULT 2000 CHECK (crawl_delay_ms >= 500),
        max_pages_per_run INTEGER NOT NULL DEFAULT 100 CHECK (max_pages_per_run BETWEEN 1 AND ${MAX_PILOT_DOCUMENTS}),
        robots_checked_at TEXT,
        robots_allowed INTEGER NOT NULL DEFAULT 1,
        copyright_policy TEXT NOT NULL DEFAULT 'excerpt_and_index_only',
        authority_score INTEGER NOT NULL DEFAULT 50 CHECK (authority_score BETWEEN 0 AND 100),
        notes TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
      );

      CREATE TABLE IF NOT EXISTS crawl_runs (
        id TEXT PRIMARY KEY,
        run_label TEXT NOT NULL DEFAULT 'pilot',
        status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'aborted', 'failed')),
        max_documents_limit INTEGER NOT NULL DEFAULT ${MAX_PILOT_DOCUMENTS} CHECK (max_documents_limit BETWEEN 1 AND ${MAX_PILOT_DOCUMENTS}),
        pages_fetched INTEGER NOT NULL DEFAULT 0 CHECK (pages_fetched >= 0),
        documents_inserted INTEGER NOT NULL DEFAULT 0 CHECK (documents_inserted >= 0),
        documents_updated INTEGER NOT NULL DEFAULT 0 CHECK (documents_updated >= 0),
        duplicates_skipped INTEGER NOT NULL DEFAULT 0 CHECK (duplicates_skipped >= 0),
        robots_skipped INTEGER NOT NULL DEFAULT 0 CHECK (robots_skipped >= 0),
        disallowed_domains_skipped INTEGER NOT NULL DEFAULT 0 CHECK (disallowed_domains_skipped >= 0),
        ssrf_blocked INTEGER NOT NULL DEFAULT 0 CHECK (ssrf_blocked >= 0),
        skipped_urls_count INTEGER NOT NULL DEFAULT 0 CHECK (skipped_urls_count >= 0),
        errors_count INTEGER NOT NULL DEFAULT 0 CHECK (errors_count >= 0),
        notes TEXT,
        started_at TEXT NOT NULL DEFAULT (datetime('now')),
        finished_at TEXT
      );

      CREATE TABLE IF NOT EXISTS crawl_jobs (
        id TEXT PRIMARY KEY,
        run_label TEXT NOT NULL DEFAULT 'admin-job',
        status TEXT NOT NULL DEFAULT 'queued' CHECK (
          status IN ('queued', 'running', 'cancel_requested', 'cancelled', 'completed', 'failed')
        ),
        seed_urls_json TEXT NOT NULL,
        urls_hash TEXT NOT NULL,
        max_documents INTEGER NOT NULL DEFAULT 25 CHECK (max_documents BETWEEN 1 AND ${MAX_PILOT_DOCUMENTS}),
        max_depth INTEGER NOT NULL DEFAULT 0 CHECK (max_depth BETWEEN 0 AND 2),
        follow_links INTEGER NOT NULL DEFAULT 0,
        timeout_sec INTEGER NOT NULL DEFAULT 120 CHECK (timeout_sec BETWEEN 10 AND 600),
        requested_by TEXT NOT NULL,
        crawl_run_id TEXT REFERENCES crawl_runs(id) ON DELETE SET NULL,
        worker_pid INTEGER,
        stats_json TEXT,
        error_code TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        started_at TEXT,
        finished_at TEXT,
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
      );

      CREATE INDEX IF NOT EXISTS idx_sqlite_crawl_jobs_status
        ON crawl_jobs (status, created_at DESC);

      CREATE TABLE IF NOT EXISTS revoked_tokens (
        jti TEXT PRIMARY KEY,
        expires_at TEXT NOT NULL,
        revoked_at TEXT NOT NULL DEFAULT (datetime('now'))
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        actor TEXT NOT NULL,
        role TEXT,
        ip_address TEXT,
        target_type TEXT,
        target_id TEXT,
        status TEXT NOT NULL CHECK (status IN ('success', 'failure', 'blocked')),
        detail TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      );

      CREATE INDEX IF NOT EXISTS idx_sqlite_audit_logs_created
        ON audit_logs (created_at DESC);
    `);

    if (fs.existsSync(seedDomainsFile)) {
      const raw = fs.readFileSync(seedDomainsFile, 'utf8');
      const entries = JSON.parse(raw) as Array<{
        domain: string;
        display_name: string;
        base_url: string;
        category_hint: string;
        primary_language?: string;
        is_enabled?: boolean;
        crawl_delay_ms?: number;
        max_pages_per_run?: number;
        authority_score?: number;
        notes?: string;
      }>;
      const insertStmt = this.db.prepare(`
        INSERT OR IGNORE INTO crawl_domains (
          domain, display_name, base_url, category_hint, primary_language,
          is_enabled, crawl_delay_ms, max_pages_per_run, authority_score, notes
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
      `);
      for (const item of entries) {
        const host = item.domain.toLowerCase().replace(/^www\./, '');
        insertStmt.run(
          host,
          item.display_name,
          item.base_url,
          item.category_hint,
          item.primary_language ?? 'en',
          item.is_enabled === false ? 0 : 1,
          Math.max(500, Number(item.crawl_delay_ms ?? 2000)),
          Math.min(MAX_PILOT_DOCUMENTS, Math.max(1, Number(item.max_pages_per_run ?? 50))),
          Number(item.authority_score ?? 50),
          item.notes ?? null
        );
      }
    }
  }

  public isDomainAllowed(hostname: string): boolean {
    const cleanHost = normalizeHostname(hostname, { stripWww: true }) ?? hostname.toLowerCase().replace(/^www\./, '');
    const row = this.db
      .prepare(
        'SELECT is_enabled, robots_allowed FROM crawl_domains WHERE domain = ? LIMIT 1'
      )
      .get(cleanHost) as { is_enabled: number; robots_allowed: number } | undefined;
    return Boolean(row && row.is_enabled === 1 && row.robots_allowed === 1);
  }

  public createJob(input: CreateCrawlJobInput): CrawlJobRecord {
    const id = generateUuidV7();
    const urlsHash = computeSeedUrlsHash(input.seedUrls);
    const maxPending = input.maxPendingJobs ?? 5;

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const dup = this.db
        .prepare(
          "SELECT id FROM crawl_jobs WHERE urls_hash = ? AND status IN ('queued', 'running', 'cancel_requested') LIMIT 1"
        )
        .get(urlsHash) as { id: string } | undefined;
      if (dup) {
        throw new JobConflictError(
          'DUPLICATE_ACTIVE_JOB',
          'An active or queued crawl job with the same seed URLs already exists.'
        );
      }

      const activeRow = this.db
        .prepare(
          "SELECT COUNT(*) AS cnt FROM crawl_jobs WHERE status IN ('queued', 'running', 'cancel_requested')"
        )
        .get() as { cnt: number };
      if (Number(activeRow.cnt) >= maxPending) {
        throw new JobConflictError(
          'QUEUE_CAPACITY_REACHED',
          `Maximum pending/active job limit (${maxPending}) reached. Wait for existing jobs to complete.`
        );
      }

      this.db
        .prepare(
          `
          INSERT INTO crawl_jobs (
            id, run_label, status, seed_urls_json, urls_hash,
            max_documents, max_depth, follow_links, timeout_sec, requested_by
          ) VALUES (?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?);
          `
        )
        .run(
          id,
          input.runLabel,
          JSON.stringify(input.seedUrls),
          urlsHash,
          input.maxDocuments,
          input.maxDepth,
          input.followLinks ? 1 : 0,
          input.timeoutSec,
          input.requestedBy
        );

      this.db.exec('COMMIT;');
    } catch (err) {
      this.db.exec('ROLLBACK;');
      throw err;
    }

    const created = this.getJobById(id);
    if (!created) {
      throw new Error('Failed to load newly created crawl job');
    }
    return created;
  }

  public getJobById(jobId: string): CrawlJobRecord | null {
    this.reconcileTimedOutJobs();
    const row = this.db
      .prepare('SELECT * FROM crawl_jobs WHERE id = ? LIMIT 1')
      .get(jobId) as RawJobRow | undefined;
    return row ? mapJobRow(row) : null;
  }

  public listJobs(limit = 20, offset = 0): CrawlJobRecord[] {
    this.reconcileTimedOutJobs();
    const rows = this.db
      .prepare(
        'SELECT * FROM crawl_jobs ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?'
      )
      .all(limit, offset) as unknown as RawJobRow[];
    return rows.map(mapJobRow);
  }

  public countRunningJobs(excludeJobId?: string): number {
    if (excludeJobId) {
      const row = this.db
        .prepare(
          "SELECT COUNT(*) AS cnt FROM crawl_jobs WHERE id != ? AND status IN ('running', 'cancel_requested')"
        )
        .get(excludeJobId) as { cnt: number };
      return Number(row.cnt);
    }
    const row = this.db
      .prepare("SELECT COUNT(*) AS cnt FROM crawl_jobs WHERE status IN ('running', 'cancel_requested')")
      .get() as { cnt: number };
    return Number(row.cnt);
  }

  public reconcileTimedOutJobs(): number {
    const expired = this.db
      .prepare(
        `
        SELECT id, requested_by
        FROM crawl_jobs
        WHERE status IN ('running', 'cancel_requested')
          AND started_at IS NOT NULL
          AND (CAST(strftime('%s', 'now') AS INTEGER) - CAST(strftime('%s', started_at) AS INTEGER)) > (timeout_sec + 5)
        `
      )
      .all() as Array<{ id: string; requested_by: string }>;

    if (expired.length === 0) return 0;

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const upd = this.db.prepare(`
        UPDATE crawl_jobs SET
          status = 'failed',
          error_code = 'JOB_TIMEOUT',
          finished_at = datetime('now'),
          updated_at = datetime('now')
        WHERE id = ? AND status IN ('running', 'cancel_requested');
      `);
      for (const row of expired) {
        upd.run(row.id);
        this.appendAuditLog({
          eventType: 'job_timeout_reconciled',
          actor: row.requested_by,
          role: 'crawler_admin',
          ipAddress: null,
          targetType: 'crawl_job',
          targetId: row.id,
          status: 'failure',
          detail: 'Marked failed after exceeding timeout_sec',
        });
      }
      this.db.exec('COMMIT;');
    } catch (err) {
      this.db.exec('ROLLBACK;');
      throw err;
    }
    return expired.length;
  }

  public requestStopJob(
    jobId: string,
    actor: string,
    ipAddress: string | null
  ): { job: CrawlJobRecord; outcome: 'cancelled_immediately' | 'cancel_requested' | 'already_stopping' } {
    this.reconcileTimedOutJobs();
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const row = this.db
        .prepare('SELECT * FROM crawl_jobs WHERE id = ? LIMIT 1')
        .get(jobId) as RawJobRow | undefined;
      if (!row) {
        throw new JobConflictError('JOB_NOT_FOUND', 'Crawl job not found.');
      }

      if (row.status === 'queued') {
        this.db
          .prepare(
            `
            UPDATE crawl_jobs SET
              status = 'cancelled',
              error_code = 'CANCELLED_BY_REQUEST',
              finished_at = datetime('now'),
              updated_at = datetime('now')
            WHERE id = ? AND status = 'queued';
            `
          )
          .run(jobId);
        this.appendAuditLog({
          eventType: 'job_cancelled',
          actor,
          role: 'crawler_admin',
          ipAddress,
          targetType: 'crawl_job',
          targetId: jobId,
          status: 'success',
          detail: 'Cancelled queued job before execution',
        });
        this.db.exec('COMMIT;');
        return { job: this.getJobById(jobId)!, outcome: 'cancelled_immediately' };
      }

      if (row.status === 'running') {
        this.db
          .prepare(
            `
            UPDATE crawl_jobs SET
              status = 'cancel_requested',
              updated_at = datetime('now')
            WHERE id = ? AND status = 'running';
            `
          )
          .run(jobId);
        this.appendAuditLog({
          eventType: 'job_stop_requested',
          actor,
          role: 'crawler_admin',
          ipAddress,
          targetType: 'crawl_job',
          targetId: jobId,
          status: 'success',
          detail: 'Cooperative stop requested for running worker job',
        });
        this.db.exec('COMMIT;');
        return { job: this.getJobById(jobId)!, outcome: 'cancel_requested' };
      }

      if (row.status === 'cancel_requested') {
        this.db.exec('COMMIT;');
        return { job: mapJobRow(row), outcome: 'already_stopping' };
      }

      throw new JobConflictError(
        'JOB_NOT_STOPPABLE',
        `Cannot stop job in terminal status "${row.status}".`
      );
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Already rolled back or committed
      }
      throw err;
    }
  }

  public revokeToken(jti: string, expiresAtIso: string): void {
    this.db
      .prepare('DELETE FROM revoked_tokens WHERE expires_at < datetime(\'now\')')
      .run();
    this.db
      .prepare(
        'INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)'
      )
      .run(jti, expiresAtIso);
  }

  public isTokenRevoked(jti: string): boolean {
    const row = this.db
      .prepare('SELECT 1 FROM revoked_tokens WHERE jti = ? LIMIT 1')
      .get(jti);
    return row !== undefined;
  }

  private insertAuditStmt() {
    return this.db.prepare(`
      INSERT INTO audit_logs (
        id, event_type, actor, role, ip_address, target_type, target_id, status, detail
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
    `);
  }

  public appendAuditLog(entry: {
    eventType: string;
    actor: string;
    role?: string | null;
    ipAddress?: string | null;
    targetType?: string | null;
    targetId?: string | null;
    status: 'success' | 'failure' | 'blocked';
    detail?: string | null;
  }): void {
    const safeActor = sanitizeAuditActor(entry.actor);
    const safeIpAddress = sanitizeAuditIpAddress(entry.ipAddress);
    const safeTargetId = sanitizeAuditTargetId(entry.targetId, entry.targetType);
    const safeDetail = entry.detail ? redactSensitiveText(entry.detail, { maxLength: 500 }) : null;
    this.insertAuditStmt().run(
      generateUuidV7(),
      entry.eventType,
      safeActor,
      entry.role ?? null,
      safeIpAddress,
      entry.targetType ?? null,
      safeTargetId,
      entry.status,
      safeDetail
    );
  }

  public listAuditLogs(limit = 50, offset = 0): AuditLogRecord[] {
    const rows = this.db
      .prepare(
        'SELECT * FROM audit_logs ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?'
      )
      .all(limit, offset) as unknown as RawAuditRow[];
    return rows.map(mapAuditRow);
  }

  public getFrontierObservability(activeWindowSec = 120): FrontierObservability {
    const empty: FrontierObservability = {
      pending: 0,
      processing: 0,
      completed: 0,
      failed: 0,
      retryScheduled: 0,
      activeWorkers: 0,
      activeLeases: 0,
      lastSuccessfulProcessingAt: null,
    };

    try {
      const tables = this.db
        .prepare(
          "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('crawl_urls', 'crawler_workers')"
        )
        .all() as Array<{ name: string }>;
      const tableNames = new Set(tables.map((t) => t.name));

      if (tableNames.has('crawl_urls')) {
        const statusRows = this.db
          .prepare('SELECT status, COUNT(*) AS cnt FROM crawl_urls GROUP BY status')
          .all() as Array<{ status: string; cnt: number }>;
        const statusMap = new Map<string, number>();
        for (const r of statusRows) {
          statusMap.set(String(r.status), Number(r.cnt));
        }

        empty.pending = (statusMap.get('pending') ?? 0) + (statusMap.get('queued') ?? 0);
        empty.processing = statusMap.get('processing') ?? 0;
        empty.completed = (statusMap.get('fetched') ?? 0) + (statusMap.get('completed') ?? 0);
        empty.failed = statusMap.get('failed') ?? 0;
        empty.retryScheduled = statusMap.get('retry_scheduled') ?? 0;

        const lastSuccess = this.db
          .prepare(
            "SELECT MAX(last_crawled_at) AS ts FROM crawl_urls WHERE status IN ('fetched', 'completed')"
          )
          .get() as { ts: string | null } | undefined;
        empty.lastSuccessfulProcessingAt = lastSuccess?.ts ?? null;

        const urlCols = this.db
          .prepare('PRAGMA table_info(crawl_urls)')
          .all() as Array<{ name: string }>;
        const hasLeaseOwner = urlCols.some((c) => c.name === 'lease_owner');
        if (hasLeaseOwner) {
          const leaseRow = this.db
            .prepare(
              "SELECT COUNT(*) AS cnt FROM crawl_urls WHERE status = 'processing' AND lease_owner IS NOT NULL"
            )
            .get() as { cnt: number } | undefined;
          empty.activeLeases = Number(leaseRow?.cnt ?? 0);
        } else {
          empty.activeLeases = empty.processing;
        }
      }

      if (tableNames.has('crawler_workers')) {
        const cutoffIso = new Date(
          Date.now() - Math.max(1, activeWindowSec) * 1000
        ).toISOString();
        const workerRow = this.db
          .prepare(
            `
            SELECT COUNT(*) AS cnt
            FROM crawler_workers
            WHERE status IN ('starting', 'idle', 'running', 'stopping')
              AND julianday(last_heartbeat_at) >= julianday(?)
            `
          )
          .get(cutoffIso) as { cnt: number } | undefined;
        empty.activeWorkers = Number(workerRow?.cnt ?? 0);
      }
    } catch {
      return empty;
    }

    return empty;
  }

  public close(): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    try {
      this.db.close();
    } catch {
      // Suppress repeated close errors
    }
  }
}

function toIsoString(val: unknown): string | null {
  if (val === null || val === undefined) return null;
  if (val instanceof Date) return val.toISOString();
  const s = String(val).trim();
  return s ? s : null;
}

function parsePgJson<T>(val: unknown): T | null {
  if (val === null || val === undefined) return null;
  if (typeof val === 'string') {
    return safeJsonParse<T>(val);
  }
  if (typeof val === 'object') {
    return val as T;
  }
  return null;
}

function mapPgJobRow(row: Record<string, any>): CrawlJobRecord {
  const seedRaw = parsePgJson<string[]>(row.seed_urls_json);
  return {
    id: String(row.id),
    runLabel: String(row.run_label ?? 'admin-job'),
    status: row.status as CrawlJobStatus,
    seedUrls: Array.isArray(seedRaw) ? seedRaw : [],
    urlsHash: String(row.urls_hash ?? ''),
    maxDocuments: Number(row.max_documents),
    maxDepth: Number(row.max_depth),
    followLinks: Boolean(row.follow_links),
    timeoutSec: Number(row.timeout_sec),
    requestedBy: String(row.requested_by ?? ''),
    crawlRunId: row.crawl_run_id ? String(row.crawl_run_id) : null,
    workerPid: row.worker_pid !== null && row.worker_pid !== undefined ? Number(row.worker_pid) : null,
    stats: parsePgJson<Record<string, unknown>>(row.stats_json),
    errorCode: row.error_code ? String(row.error_code) : null,
    createdAt: toIsoString(row.created_at) ?? new Date().toISOString(),
    startedAt: toIsoString(row.started_at),
    finishedAt: toIsoString(row.finished_at),
    updatedAt: toIsoString(row.updated_at) ?? new Date().toISOString(),
  };
}

function mapPgAuditRow(row: Record<string, any>): AuditLogRecord {
  return {
    id: String(row.id),
    eventType: String(row.event_type ?? ''),
    actor: String(row.actor ?? 'anonymous'),
    role: row.role ? String(row.role) : null,
    ipAddress: row.ip_address ? String(row.ip_address) : null,
    targetType: row.target_type ? String(row.target_type) : null,
    targetId: row.target_id ? String(row.target_id) : null,
    status: row.status as 'success' | 'failure' | 'blocked',
    detail: row.detail ? String(row.detail) : null,
    createdAt: toIsoString(row.created_at) ?? new Date().toISOString(),
  };
}

export interface Phase2PostgresStoreOptions {
  adapter?: PostgresNodeAdapter;
  getEnv?: () => NodeJS.ProcessEnv;
}

export class Phase2PostgresStore {
  public readonly backend: 'postgres' = 'postgres';
  private readonly injectedAdapter: PostgresNodeAdapter | null;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly lifecycle = new ManagedPostgresStoreLifecycle();
  private ownedAdapter: PostgresNodeAdapter | null = null;
  private ownedDsn: string | null = null;

  constructor(options?: Phase2PostgresStoreOptions) {
    this.injectedAdapter = options?.adapter ?? null;
    this.getEnv = options?.getEnv ?? (() => process.env);
  }

  public isConfigured(): boolean {
    if (this.lifecycle.isClosed()) {
      return false;
    }
    if (this.injectedAdapter) {
      return true;
    }
    return isPostgresConfigured(this.getEnv());
  }

  private resolveAdapter(): PostgresNodeAdapter {
    this.lifecycle.assertOpen('PostgreSQL store has been shut down.');
    if (this.injectedAdapter) {
      return this.lifecycle.wrapAdapter(this.injectedAdapter);
    }
    const env = this.getEnv();
    let dsn: string | null;
    try {
      dsn = resolvePostgresConnectionString(env);
    } catch (err) {
      throw new DatabaseNotConfiguredError(
        err instanceof PostgresConfigurationError
          ? err.message
          : 'Invalid PostgreSQL connection parameters.'
      );
    }
    if (!dsn || dsn.includes('CHANGE_ME')) {
      throw new DatabaseNotConfiguredError();
    }
    if (this.ownedAdapter && this.ownedDsn === dsn) {
      return this.lifecycle.wrapAdapter(this.ownedAdapter);
    }
    const adapter = new PostgresNodeAdapter({ connectionString: dsn, env });
    this.ownedAdapter = adapter;
    this.ownedDsn = dsn;
    return this.lifecycle.wrapAdapter(adapter);
  }

  public initialize(): void {
    // PostgreSQL schema and roles are managed strictly via db/migrations/001..005.
    // Connection pooling initializes lazily on first query so missing env vars
    // fail closed cleanly instead of crashing the HTTP server at startup.
  }

  public async healthCheck(): Promise<boolean> {
    if (this.lifecycle.isClosed() || !this.isConfigured()) {
      return false;
    }
    try {
      return await this.resolveAdapter().healthCheck();
    } catch {
      return false;
    }
  }

  public async isDomainAllowed(hostname: string): Promise<boolean> {
    const cleanHost = normalizeHostname(hostname, { stripWww: true }) ?? hostname.toLowerCase().replace(/^www\./, '');
    const res = await this.resolveAdapter().query(
      'SELECT is_enabled, robots_allowed FROM public.crawl_domains WHERE domain = $1 LIMIT 1;',
      [cleanHost]
    );
    const row = res.rows[0];
    return Boolean(row && row.is_enabled === true && row.robots_allowed === true);
  }

  public async createJob(input: CreateCrawlJobInput): Promise<CrawlJobRecord> {
    const id = generateUuidV7();
    const urlsHash = computeSeedUrlsHash(input.seedUrls);
    const maxPending = input.maxPendingJobs ?? 5;
    const adapter = this.resolveAdapter();

    let domainError: JobConflictError | null = null;
    try {
      return await adapter.transaction(async (client) => {
        await client.query("SELECT pg_advisory_xact_lock(hashtextextended('veriq_crawl_jobs_queue', 0));");

        const dup = await client.query(
          "SELECT id FROM public.crawl_jobs WHERE urls_hash = $1 AND status IN ('queued', 'running', 'cancel_requested') LIMIT 1;",
          [urlsHash]
        );
        if (dup.rows.length > 0) {
          domainError = new JobConflictError(
            'DUPLICATE_ACTIVE_JOB',
            'An active or queued crawl job with the same seed URLs already exists.'
          );
          throw domainError;
        }

        const activeRow = await client.query(
          "SELECT COUNT(*)::int AS cnt FROM public.crawl_jobs WHERE status IN ('queued', 'running', 'cancel_requested');"
        );
        if (Number(activeRow.rows[0]?.cnt ?? 0) >= maxPending) {
          domainError = new JobConflictError(
            'QUEUE_CAPACITY_REACHED',
            `Maximum pending/active job limit (${maxPending}) reached. Wait for existing jobs to complete.`
          );
          throw domainError;
        }

        const inserted = await client.query(
          `
          INSERT INTO public.crawl_jobs (
            id, run_label, status, seed_urls_json, urls_hash,
            max_documents, max_depth, follow_links, timeout_sec, requested_by
          ) VALUES ($1, $2, 'queued', $3::jsonb, $4, $5, $6, $7, $8, $9)
          RETURNING *;
          `,
          [
            id,
            input.runLabel,
            JSON.stringify(input.seedUrls),
            urlsHash,
            input.maxDocuments,
            input.maxDepth,
            Boolean(input.followLinks),
            input.timeoutSec,
            input.requestedBy,
          ]
        );

        if (!inserted.rows[0]) {
          throw new Error('Failed to load newly created crawl job');
        }
        return mapPgJobRow(inserted.rows[0]);
      });
    } catch (err) {
      if (domainError) {
        throw domainError;
      }
      throw err;
    }
  }

  public async getJobById(jobId: string): Promise<CrawlJobRecord | null> {
    await this.reconcileTimedOutJobs();
    const res = await this.resolveAdapter().query(
      'SELECT * FROM public.crawl_jobs WHERE id = $1 LIMIT 1;',
      [jobId]
    );
    return res.rows[0] ? mapPgJobRow(res.rows[0]) : null;
  }

  public async listJobs(limit = 20, offset = 0): Promise<CrawlJobRecord[]> {
    await this.reconcileTimedOutJobs();
    const res = await this.resolveAdapter().query(
      'SELECT * FROM public.crawl_jobs ORDER BY created_at DESC, id DESC LIMIT $1 OFFSET $2;',
      [limit, offset]
    );
    return res.rows.map(mapPgJobRow);
  }

  public async countRunningJobs(excludeJobId?: string): Promise<number> {
    if (excludeJobId) {
      const res = await this.resolveAdapter().query(
        "SELECT COUNT(*)::int AS cnt FROM public.crawl_jobs WHERE id != $1 AND status IN ('running', 'cancel_requested');",
        [excludeJobId]
      );
      return Number(res.rows[0]?.cnt ?? 0);
    }
    const res = await this.resolveAdapter().query(
      "SELECT COUNT(*)::int AS cnt FROM public.crawl_jobs WHERE status IN ('running', 'cancel_requested');"
    );
    return Number(res.rows[0]?.cnt ?? 0);
  }

  public async reconcileTimedOutJobs(): Promise<number> {
    const adapter = this.resolveAdapter();
    return adapter.transaction(async (client) => {
      const expired = await client.query(
        `
        UPDATE public.crawl_jobs
        SET status = 'failed',
            error_code = 'JOB_TIMEOUT',
            finished_at = NOW(),
            updated_at = NOW()
        WHERE status IN ('running', 'cancel_requested')
          AND started_at IS NOT NULL
          AND (started_at + make_interval(secs => timeout_sec + 5)) < NOW()
        RETURNING id, requested_by;
        `
      );
      for (const row of expired.rows) {
        const safeActor = sanitizeAuditActor(row.requested_by ? String(row.requested_by) : null);
        const safeTarget = sanitizeAuditTargetId(String(row.id), 'crawl_job');
        await client.query(
          `
          INSERT INTO public.audit_logs (
            id, event_type, actor, role, ip_address, target_type, target_id, status, detail
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);
          `,
          [
            generateUuidV7(),
            'job_timeout_reconciled',
            safeActor,
            'crawler_admin',
            null,
            'crawl_job',
            safeTarget,
            'failure',
            'Marked failed after exceeding timeout_sec',
          ]
        );
      }
      return expired.rows.length;
    });
  }

  public async requestStopJob(
    jobId: string,
    actor: string,
    ipAddress: string | null
  ): Promise<{ job: CrawlJobRecord; outcome: 'cancelled_immediately' | 'cancel_requested' | 'already_stopping' }> {
    await this.reconcileTimedOutJobs();
    const adapter = this.resolveAdapter();

    let domainError: JobConflictError | null = null;
    try {
      return await adapter.transaction(async (client) => {
        const found = await client.query(
          'SELECT * FROM public.crawl_jobs WHERE id = $1 FOR UPDATE;',
          [jobId]
        );
        const row = found.rows[0];
        if (!row) {
          domainError = new JobConflictError('JOB_NOT_FOUND', 'Crawl job not found.');
          throw domainError;
        }

      const safeActor = sanitizeAuditActor(actor);
      const safeIp = sanitizeAuditIpAddress(ipAddress);
      const safeTarget = sanitizeAuditTargetId(jobId, 'crawl_job');

      if (row.status === 'queued') {
        const updated = await client.query(
          `
          UPDATE public.crawl_jobs
          SET status = 'cancelled',
              error_code = 'CANCELLED_BY_REQUEST',
              finished_at = NOW(),
              updated_at = NOW()
          WHERE id = $1 AND status = 'queued'
          RETURNING *;
          `,
          [jobId]
        );
        await client.query(
          `
          INSERT INTO public.audit_logs (
            id, event_type, actor, role, ip_address, target_type, target_id, status, detail
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);
          `,
          [
            generateUuidV7(),
            'job_cancelled',
            safeActor,
            'crawler_admin',
            safeIp,
            'crawl_job',
            safeTarget,
            'success',
            'Cancelled queued job before execution',
          ]
        );
        return { job: mapPgJobRow(updated.rows[0]), outcome: 'cancelled_immediately' };
      }

      if (row.status === 'running') {
        const updated = await client.query(
          `
          UPDATE public.crawl_jobs
          SET status = 'cancel_requested',
              updated_at = NOW()
          WHERE id = $1 AND status = 'running'
          RETURNING *;
          `,
          [jobId]
        );
        await client.query(
          `
          INSERT INTO public.audit_logs (
            id, event_type, actor, role, ip_address, target_type, target_id, status, detail
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);
          `,
          [
            generateUuidV7(),
            'job_stop_requested',
            safeActor,
            'crawler_admin',
            safeIp,
            'crawl_job',
            safeTarget,
            'success',
            'Cooperative stop requested for running worker job',
          ]
        );
        return { job: mapPgJobRow(updated.rows[0]), outcome: 'cancel_requested' };
      }

      if (row.status === 'cancel_requested') {
        return { job: mapPgJobRow(row), outcome: 'already_stopping' };
      }

      domainError = new JobConflictError(
        'JOB_NOT_STOPPABLE',
        `Cannot stop job in terminal status "${String(row.status)}".`
      );
      throw domainError;
    });
    } catch (err) {
      if (domainError) {
        throw domainError;
      }
      throw err;
    }
  }

  public async revokeToken(jti: string, expiresAtIso: string): Promise<void> {
    const adapter = this.resolveAdapter();
    await adapter.query('DELETE FROM public.revoked_tokens WHERE expires_at < NOW();');
    await adapter.query(
      'INSERT INTO public.revoked_tokens (jti, expires_at) VALUES ($1, $2::timestamptz) ON CONFLICT (jti) DO NOTHING;',
      [jti, expiresAtIso]
    );
  }

  public async isTokenRevoked(jti: string): Promise<boolean> {
    const res = await this.resolveAdapter().query(
      'SELECT 1 FROM public.revoked_tokens WHERE jti = $1 AND expires_at > NOW() LIMIT 1;',
      [jti]
    );
    return res.rows.length > 0;
  }

  public async appendAuditLog(entry: {
    eventType: string;
    actor: string;
    role?: string | null;
    ipAddress?: string | null;
    targetType?: string | null;
    targetId?: string | null;
    status: 'success' | 'failure' | 'blocked';
    detail?: string | null;
  }): Promise<void> {
    const safeActor = sanitizeAuditActor(entry.actor);
    const safeIpAddress = sanitizeAuditIpAddress(entry.ipAddress);
    const safeTargetId = sanitizeAuditTargetId(entry.targetId, entry.targetType);
    const safeDetail = entry.detail ? redactSensitiveText(entry.detail, { maxLength: 500 }) : null;
    await this.resolveAdapter().query(
      `
      INSERT INTO public.audit_logs (
        id, event_type, actor, role, ip_address, target_type, target_id, status, detail
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);
      `,
      [
        generateUuidV7(),
        entry.eventType,
        safeActor,
        entry.role ?? null,
        safeIpAddress,
        entry.targetType ?? null,
        safeTargetId,
        entry.status,
        safeDetail,
      ]
    );
  }

  public async listAuditLogs(limit = 50, offset = 0): Promise<AuditLogRecord[]> {
    const res = await this.resolveAdapter().query(
      'SELECT * FROM public.audit_logs ORDER BY created_at DESC, id DESC LIMIT $1 OFFSET $2;',
      [limit, offset]
    );
    return res.rows.map(mapPgAuditRow);
  }

  public async getFrontierObservability(activeWindowSec = 120): Promise<FrontierObservability> {
    const empty: FrontierObservability = {
      pending: 0,
      processing: 0,
      completed: 0,
      failed: 0,
      retryScheduled: 0,
      activeWorkers: 0,
      activeLeases: 0,
      lastSuccessfulProcessingAt: null,
    };

    if (!this.isConfigured()) {
      return empty;
    }

    try {
      const adapter = this.resolveAdapter();
      const tblCheck = await adapter.query(
        "SELECT to_regclass('public.crawl_urls') AS crawl_urls, to_regclass('public.crawler_workers') AS crawler_workers;"
      );
      const reg = tblCheck.rows[0] ?? {};

      if (reg.crawl_urls) {
        const statusRes = await adapter.query(
          'SELECT status, COUNT(*)::int AS cnt FROM public.crawl_urls GROUP BY status;'
        );
        const statusMap = new Map<string, number>();
        for (const r of statusRes.rows) {
          statusMap.set(String(r.status), Number(r.cnt));
        }

        empty.pending = (statusMap.get('pending') ?? 0) + (statusMap.get('queued') ?? 0);
        empty.processing = statusMap.get('processing') ?? 0;
        empty.completed = (statusMap.get('fetched') ?? 0) + (statusMap.get('completed') ?? 0);
        empty.failed = statusMap.get('failed') ?? 0;
        empty.retryScheduled = statusMap.get('retry_scheduled') ?? 0;

        const lastSuccess = await adapter.query(
          "SELECT MAX(last_crawled_at) AS ts FROM public.crawl_urls WHERE status IN ('fetched', 'completed');"
        );
        empty.lastSuccessfulProcessingAt = toIsoString(lastSuccess.rows[0]?.ts);

        const colCheck = await adapter.query(
          `
          SELECT 1 FROM information_schema.columns
          WHERE table_schema = 'public' AND table_name = 'crawl_urls' AND column_name = 'lease_owner'
          LIMIT 1;
          `
        );
        if (colCheck.rows.length > 0) {
          const leaseRow = await adapter.query(
            "SELECT COUNT(*)::int AS cnt FROM public.crawl_urls WHERE status = 'processing' AND lease_owner IS NOT NULL;"
          );
          empty.activeLeases = Number(leaseRow.rows[0]?.cnt ?? 0);
        } else {
          empty.activeLeases = empty.processing;
        }
      }

      if (reg.crawler_workers) {
        const cutoffIso = new Date(
          Date.now() - Math.max(1, activeWindowSec) * 1000
        ).toISOString();
        const workerRes = await adapter.query(
          `
          SELECT COUNT(*)::int AS cnt
          FROM public.crawler_workers
          WHERE status IN ('starting', 'idle', 'running', 'stopping')
            AND last_heartbeat_at >= $1::timestamptz;
          `,
          [cutoffIso]
        );
        empty.activeWorkers = Number(workerRes.rows[0]?.cnt ?? 0);
      }
    } catch {
      return empty;
    }

    return empty;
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
}

export type Phase2Store = Phase2PostgresStore | Phase2SqliteStore;

export function createPhase2Store(options?: {
  sqlitePath?: string;
  postgresAdapter?: PostgresNodeAdapter;
  getEnv?: () => NodeJS.ProcessEnv;
}): Phase2Store {
  const getEnv = options?.getEnv ?? (() => process.env);
  const env = getEnv();
  if (options?.postgresAdapter) {
    return new Phase2PostgresStore({ adapter: options.postgresAdapter, getEnv });
  }
  const explicitBackend = (env.VERIQ_STORAGE_BACKEND ?? '').trim().toLowerCase();
  if (options?.sqlitePath || explicitBackend === 'sqlite') {
    const store = new Phase2SqliteStore(options?.sqlitePath);
    store.initialize();
    return store;
  }
  const store = new Phase2PostgresStore({ getEnv });
  store.initialize();
  return store;
}
