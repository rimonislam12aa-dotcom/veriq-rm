import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { Request } from 'express';
import {
  assertHistoryRuntimeDsnRole,
  resolveHistoryPostgresConnectionString,
  type HistoryBackend,
} from '../../historyStore.js';
import {
  DatabaseNotConfiguredError,
  resolvePhase2SqlitePath,
} from '../../phase2Db.js';
import {
  ManagedPostgresStoreLifecycle,
  PostgresAdapterClosedError,
  PostgresConfigurationError,
  PostgresNodeAdapter,
} from '../../postgresAdapter.js';
import { redactSensitiveText } from '../../redaction.js';
import { assertValidUuid, generateUuidV7, isValidUuid } from '../idGenerator.js';
import { isValidSessionTokenFormat } from '../sessionToken.js';
import { ConflictError, ValidationError } from './apiError.js';

export const IDEMPOTENCY_KEY_HEADER = 'idempotency-key' as const;
export const IDEMPOTENCY_REPLAY_HEADER = 'X-VERIQ-Idempotency-Replayed' as const;
export const DEFAULT_IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;
export const MAX_STORED_RESPONSE_BYTES = 512 * 1024;
export const SAFE_IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9._:-]{1,128}$/;

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SECRET_LEDGER_KEY_RE =
  /^(?:authorization|cookie|set-cookie|token|access_token|refresh_token|id_token|session_token|secret|password|passwd|pwd|api_key|apikey|x-api-key|x_api_key|secret_hmac_sha256|consumer_secret|hmac_secret|signing_secret|pepper|dsn|connectionstring|connection_string|private_key|client_secret|jwt_secret)$/i;

const ALLOWLISTED_REPLAY_HEADER_MAP = new Map<string, string>([
  ['x-veriq-evidence-status', 'X-VERIQ-Evidence-Status'],
  ['x-veriq-independent-clusters', 'X-VERIQ-Independent-Clusters'],
]);

export type HttpIdempotencyMethod = 'POST' | 'PUT' | 'PATCH' | 'DELETE';
export type ApiIdempotencyStatus = 'in_progress' | 'completed' | 'failed';

export interface StoredIdempotencyResponseBody {
  format: 'evidence_report' | 'error';
  data?: unknown;
  code?: string;
  message?: string;
}

export interface ApiIdempotencyRecord {
  id: string;
  ownerSessionId: string | null;
  ownerOrganizationId: string | null;
  credentialId: string | null;
  httpMethod: HttpIdempotencyMethod;
  endpoint: string;
  idempotencyKey: string;
  requestHash: string;
  status: ApiIdempotencyStatus;
  responseStatusCode: number | null;
  responseBodyJson: StoredIdempotencyResponseBody | null;
  responseHeadersJson: Record<string, string> | null;
  failureCode: string | null;
  retryable: boolean;
  responseTooLarge: boolean;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
}

export type IdempotencyBeginResult =
  | {
      outcome: 'acquired';
      record: ApiIdempotencyRecord;
    }
  | {
      outcome: 'replay';
      record: ApiIdempotencyRecord;
    }
  | {
      outcome: 'conflict';
      existingHash: string;
    }
  | {
      outcome: 'in_progress';
      record: ApiIdempotencyRecord;
    };

export interface BeginIdempotencyInput {
  ownerSessionId?: string | null;
  ownerOrganizationId?: string | null;
  credentialId?: string | null;
  /** Optional API environment ('live' | 'test') to isolate org-scoped idempotency namespaces on schema 012. */
  environment?: 'live' | 'test' | null;
  httpMethod: HttpIdempotencyMethod;
  endpoint: string;
  idempotencyKey: string;
  requestHash: string;
  ttlMs?: number;
}

export interface CompleteIdempotencyInput {
  recordId: string;
  ownerSessionId?: string | null;
  ownerOrganizationId?: string | null;
  requestHash: string;
  statusCode: number;
  body: Record<string, unknown> | StoredIdempotencyResponseBody;
  headers?: Record<string, string>;
}

export interface FailIdempotencyInput {
  recordId: string;
  ownerSessionId?: string | null;
  ownerOrganizationId?: string | null;
  requestHash: string;
  statusCode: number;
  failureCode: string;
  retryable: boolean;
  body?: StoredIdempotencyResponseBody | null;
  headers?: Record<string, string>;
}

export interface ApiIdempotencyStore {
  readonly backend: HistoryBackend;
  isConfigured(): boolean;
  healthCheck(): Promise<boolean>;
  close?(): void | Promise<void>;
  beginOrReplay(input: BeginIdempotencyInput): Promise<IdempotencyBeginResult>;
  complete(input: CompleteIdempotencyInput): Promise<{ stored: boolean; responseTooLarge: boolean }>;
  fail(input: FailIdempotencyInput): Promise<boolean>;
  cleanupExpired(batchLimit?: number): Promise<number>;
}

/**
 * Extracts and validates the optional `Idempotency-Key` HTTP header without echoing
 * raw client input in error responses.
 */
export function extractAndValidateIdempotencyKey(
  headers: Request['headers'] | Record<string, string | string[] | undefined>
): { present: boolean; key: string | null } {
  const raw = headers[IDEMPOTENCY_KEY_HEADER];
  if (raw === undefined) {
    return { present: false, key: null };
  }
  if (Array.isArray(raw)) {
    throw new ValidationError('Duplicate Idempotency-Key headers are not allowed.', {
      code: 'INVALID_IDEMPOTENCY_KEY',
    });
  }
  if (typeof raw !== 'string') {
    throw new ValidationError('Invalid Idempotency-Key header format.', {
      code: 'INVALID_IDEMPOTENCY_KEY',
    });
  }
  const trimmed = raw.trim();
  if (!trimmed || !SAFE_IDEMPOTENCY_KEY_RE.test(trimmed)) {
    throw new ValidationError(
      'Idempotency-Key must be 1-128 safe characters ([A-Za-z0-9._:-]).',
      { code: 'INVALID_IDEMPOTENCY_KEY' }
    );
  }
  if (isValidSessionTokenFormat(trimmed)) {
    throw new ValidationError('Idempotency-Key must not match a session token format.', {
      code: 'INVALID_IDEMPOTENCY_KEY',
    });
  }
  return { present: true, key: trimmed };
}

export function normalizeIdempotencyEndpoint(req: Request): string {
  const base = typeof req.baseUrl === 'string' ? req.baseUrl : '';
  const routePath = typeof req.path === 'string' ? req.path : '';
  const combined = `${base}${routePath}`.replace(/\/+$/, '');
  if (combined && combined.length <= 200) {
    return combined;
  }
  const original = typeof req.originalUrl === 'string' ? req.originalUrl.split('?')[0] : '';
  const cleanOriginal = original.replace(/\/+$/, '');
  return (cleanOriginal || '/api/v1/evidence/verify').slice(0, 200);
}

export function stableSortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => stableSortJsonValue(item));
  }
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const entry = record[key];
      if (entry !== undefined) {
        sorted[key] = stableSortJsonValue(entry);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Computes a canonical SHA-256 hex digest over HTTP method, endpoint, and sorted JSON body.
 * Preserves Unicode / Bengali characters verbatim while staying invariant to JSON key order.
 */
export function computeHttpIdempotencyHash(input: {
  method: HttpIdempotencyMethod | string;
  endpoint: string;
  body: unknown;
}): string {
  const canonical = JSON.stringify({
    method: String(input.method).toUpperCase(),
    endpoint: String(input.endpoint).trim(),
    body: stableSortJsonValue(input.body),
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function sanitizeResponseHeadersForLedger(
  headers?: Record<string, string> | null
): Record<string, string> | null {
  if (!headers || typeof headers !== 'object') {
    return null;
  }
  const clean: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    if (typeof rawValue !== 'string') continue;
    const canonicalName = ALLOWLISTED_REPLAY_HEADER_MAP.get(rawKey.trim().toLowerCase());
    if (!canonicalName) continue;
    const safeVal = redactSensitiveText(rawValue, {
      stripStacks: true,
      maxLength: 200,
    }).trim();
    if (safeVal) {
      clean[canonicalName] = safeVal;
    }
  }
  return Object.keys(clean).length > 0 ? clean : null;
}

const LONG_STRING_REDACTION_TRIGGER_RE =
  /[@:=$\/%\\._-]|(?:Bearer|Basic|eyJ|AIza|sk-|gh[pousr]_|github_pat_|xox|SCRAM|scrypt|veriq_(?:live|test)_)/i;

function sanitizeStringForLedger(value: string): string {
  if (value.length <= 4096) {
    return redactSensitiveText(value, { stripStacks: false });
  }
  if (!LONG_STRING_REDACTION_TRIGGER_RE.test(value)) {
    return value;
  }
  // Process in ~3072-char segments split at whitespace/delimiter boundaries to prevent O(N^2) regex scans
  const out: string[] = [];
  let cursor = 0;
  while (cursor < value.length) {
    let end = Math.min(value.length, cursor + 3072);
    if (end < value.length) {
      const wsBreak = value.lastIndexOf(' ', end);
      const nlBreak = value.lastIndexOf('\n', end);
      const splitAt = Math.max(wsBreak, nlBreak);
      if (splitAt > cursor + 512) {
        end = splitAt + 1;
      }
    }
    const slice = value.slice(cursor, end);
    out.push(
      slice.length > 4096 && !LONG_STRING_REDACTION_TRIGGER_RE.test(slice)
        ? slice
        : redactSensitiveText(slice, { stripStacks: false })
    );
    cursor = end;
  }
  return out.join('');
}

function sanitizeJsonLedgerNode(value: unknown, depth = 0): unknown {
  if (depth > 24 || value === undefined || value === null) {
    return null;
  }
  if (typeof value === 'string') {
    return sanitizeStringForLedger(value);
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeJsonLedgerNode(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (entry === undefined) continue;
      if (SECRET_LEDGER_KEY_RE.test(key.trim())) {
        continue;
      }
      out[key] = sanitizeJsonLedgerNode(entry, depth + 1);
    }
    return out;
  }
  return null;
}

export function sanitizeResponseBodyForLedger(
  rawBody: Record<string, unknown> | StoredIdempotencyResponseBody | null | undefined,
  maxBytes = MAX_STORED_RESPONSE_BYTES
): {
  bodyJson: string | null;
  responseTooLarge: boolean;
} {
  if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
    return { bodyJson: null, responseTooLarge: false };
  }
  const sanitized = sanitizeJsonLedgerNode(rawBody, 0);
  if (!sanitized || typeof sanitized !== 'object' || Array.isArray(sanitized)) {
    return { bodyJson: null, responseTooLarge: false };
  }
  const serialized = JSON.stringify(sanitized);
  if (Buffer.byteLength(serialized, 'utf8') > maxBytes) {
    return { bodyJson: null, responseTooLarge: true };
  }
  return { bodyJson: serialized, responseTooLarge: false };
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

function parseJsonObject<T extends Record<string, unknown>>(val: unknown): T | null {
  if (val === null || val === undefined) return null;
  if (typeof val === 'object' && !Array.isArray(val)) {
    return val as T;
  }
  if (typeof val === 'string' && val.trim()) {
    try {
      const parsed = JSON.parse(val) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed as T;
      }
    } catch {
      return null;
    }
  }
  return null;
}

const ENV_SCOPED_ENDPOINT_PREFIX_RE = /^env:(?:live|test):/;

export function scopeIdempotencyEndpointForStorage(
  endpoint: string,
  ownerOrganizationId: string | null,
  environment: 'live' | 'test' | null
): string {
  if (!ownerOrganizationId || (environment !== 'live' && environment !== 'test')) {
    return endpoint;
  }
  const clean = endpoint.replace(ENV_SCOPED_ENDPOINT_PREFIX_RE, '');
  const prefix = `env:${environment}:`;
  const maxEndpointLen = 200 - prefix.length;
  if (clean.length <= maxEndpointLen) {
    return `${prefix}${clean}`;
  }
  // Deterministically hash overly long endpoints so environment prefix + uniqueness both fit <= 200 chars
  const digest = crypto.createHash('sha256').update(clean, 'utf8').digest('hex').slice(0, 16);
  const keep = Math.max(1, maxEndpointLen - digest.length - 1);
  return `${prefix}${clean.slice(0, keep)}#${digest}`;
}

export function unscopeIdempotencyEndpoint(storedEndpoint: string): string {
  return String(storedEndpoint).replace(ENV_SCOPED_ENDPOINT_PREFIX_RE, '');
}

/**
 * Note on Batch 4C.3.1 legacy compatibility under Schema 012 + Role 006:
 * `public.api_idempotency_keys` (migration 012) has no `environment` column, and
 * `veriq_api_history` (role 005/006) intentionally has ZERO SELECT privileges on
 * `public.api_credentials` / `public.api_consumers` / `public.organizations`.
 * However, under schema 011 (`fk_api_credentials_org_consumer_env`), each non-null
 * `credential_id` belongs immutably to a single `(organization_id, environment)`.
 * Matching `credential_id` therefore proves same-environment provenance without
 * privileged table joins, whereas null or mismatched `credential_id` must fail
 * closed until Migration 014 backfills `environment`.
 */
function isSameIdempotencyCredential(
  incomingCredentialId: string | null,
  existingCredentialId: unknown
): boolean {
  if (!incomingCredentialId) return false;
  if (typeof existingCredentialId !== 'string' || !existingCredentialId.trim()) {
    return false;
  }
  return (
    incomingCredentialId.trim().toLowerCase() ===
    existingCredentialId.trim().toLowerCase()
  );
}

function mapIdempotencyRow(row: Record<string, unknown>): ApiIdempotencyRecord {
  const parsedBody = parseJsonObject<Record<string, unknown>>(row.response_body_json);
  const parsedHeaders = parseJsonObject<Record<string, string>>(row.response_headers_json);
  return {
    id: String(row.id),
    ownerSessionId: row.owner_session_id ? String(row.owner_session_id) : null,
    ownerOrganizationId: row.owner_organization_id ? String(row.owner_organization_id) : null,
    credentialId: row.credential_id ? String(row.credential_id) : null,
    httpMethod: String(row.http_method).toUpperCase() as HttpIdempotencyMethod,
    endpoint: unscopeIdempotencyEndpoint(String(row.endpoint)),
    idempotencyKey: String(row.idempotency_key),
    requestHash: String(row.request_hash),
    status: String(row.status) as ApiIdempotencyStatus,
    responseStatusCode:
      row.response_status_code === null || row.response_status_code === undefined
        ? null
        : Number(row.response_status_code),
    responseBodyJson: parsedBody as StoredIdempotencyResponseBody | null,
    responseHeadersJson: sanitizeResponseHeadersForLedger(parsedHeaders),
    failureCode: row.failure_code ? String(row.failure_code) : null,
    retryable: Boolean(
      typeof row.retryable === 'number' ? row.retryable === 1 : row.retryable
    ),
    responseTooLarge: Boolean(
      typeof row.response_too_large === 'number'
        ? row.response_too_large === 1
        : row.response_too_large
    ),
    expiresAt: toIso(row.expires_at),
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
    completedAt: toOptionalIso(row.completed_at),
  };
}

function resolveIdempotencyOwnerXor(input: {
  ownerSessionId?: string | null;
  ownerOrganizationId?: string | null;
  credentialId?: string | null;
}): {
  ownerSessionId: string | null;
  ownerOrganizationId: string | null;
  credentialId: string | null;
} {
  const hasSession = Boolean(input.ownerSessionId && String(input.ownerSessionId).trim());
  const hasOrg = Boolean(input.ownerOrganizationId && String(input.ownerOrganizationId).trim());
  if (hasSession === hasOrg) {
    throw new ValidationError(
      'Exactly one of ownerSessionId or ownerOrganizationId is required for idempotency.',
      { code: 'INVALID_IDEMPOTENCY_OWNER' }
    );
  }
  if (hasSession) {
    if (input.credentialId) {
      throw new ValidationError(
        'credentialId cannot be set on session-owned idempotency records.',
        { code: 'INVALID_IDEMPOTENCY_OWNER' }
      );
    }
    return {
      ownerSessionId: assertValidUuid(String(input.ownerSessionId), 'ownerSessionId'),
      ownerOrganizationId: null,
      credentialId: null,
    };
  }
  const ownerOrganizationId = assertValidUuid(
    String(input.ownerOrganizationId),
    'ownerOrganizationId'
  );
  const credentialId =
    input.credentialId && String(input.credentialId).trim()
      ? assertValidUuid(String(input.credentialId), 'credentialId')
      : null;
  return {
    ownerSessionId: null,
    ownerOrganizationId,
    credentialId,
  };
}

function validateBeginInput(input: BeginIdempotencyInput): {
  ownerSessionId: string | null;
  ownerOrganizationId: string | null;
  credentialId: string | null;
  environment: 'live' | 'test' | null;
  httpMethod: HttpIdempotencyMethod;
  endpoint: string;
  legacyEndpoint: string | null;
  idempotencyKey: string;
  requestHash: string;
  ttlMs: number;
} {
  const owner = resolveIdempotencyOwnerXor(input);
  let environment: 'live' | 'test' | null = null;
  if (input.environment !== undefined && input.environment !== null) {
    if (input.environment !== 'live' && input.environment !== 'test') {
      throw new ValidationError('Invalid environment for idempotency.', {
        code: 'INVALID_IDEMPOTENCY_ENVIRONMENT',
      });
    }
    if (!owner.ownerOrganizationId) {
      throw new ValidationError(
        'environment cannot be set on session-owned idempotency records.',
        { code: 'INVALID_IDEMPOTENCY_OWNER' }
      );
    }
    environment = input.environment;
  }
  const httpMethod = String(input.httpMethod).toUpperCase() as HttpIdempotencyMethod;
  if (
    httpMethod !== 'POST' &&
    httpMethod !== 'PUT' &&
    httpMethod !== 'PATCH' &&
    httpMethod !== 'DELETE'
  ) {
    throw new ValidationError('Unsupported HTTP method for idempotency.', {
      code: 'INVALID_IDEMPOTENCY_METHOD',
    });
  }
  const rawEndpoint = String(input.endpoint ?? '').trim();
  if (!rawEndpoint || rawEndpoint.length > 200) {
    throw new ValidationError('Invalid endpoint for idempotency.', {
      code: 'INVALID_IDEMPOTENCY_ENDPOINT',
    });
  }
  const cleanEndpoint = rawEndpoint.replace(ENV_SCOPED_ENDPOINT_PREFIX_RE, '');
  const endpoint = scopeIdempotencyEndpointForStorage(
    rawEndpoint,
    owner.ownerOrganizationId,
    environment
  );
  const legacyEndpoint =
    owner.ownerOrganizationId &&
    (environment === 'live' || environment === 'test') &&
    endpoint !== cleanEndpoint
      ? cleanEndpoint
      : null;
  const idempotencyKey = String(input.idempotencyKey ?? '').trim();
  if (!SAFE_IDEMPOTENCY_KEY_RE.test(idempotencyKey) || isValidSessionTokenFormat(idempotencyKey)) {
    throw new ValidationError('Invalid Idempotency-Key header format.', {
      code: 'INVALID_IDEMPOTENCY_KEY',
    });
  }
  const requestHash = String(input.requestHash ?? '').trim().toLowerCase();
  if (!SHA256_HEX_RE.test(requestHash)) {
    throw new ValidationError('Invalid request hash format.', {
      code: 'INVALID_REQUEST_HASH',
    });
  }
  const ttlMs = Math.max(1_000, Math.floor(input.ttlMs ?? DEFAULT_IDEMPOTENCY_TTL_MS));
  return {
    ...owner,
    environment,
    httpMethod,
    endpoint,
    legacyEndpoint,
    idempotencyKey,
    requestHash,
    ttlMs,
  };
}

export class SqliteApiIdempotencyStore implements ApiIdempotencyStore {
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

  public initialize(): void {
    const existingCols = this.db
      .prepare('PRAGMA table_info(api_idempotency_keys);')
      .all() as Array<{ name?: string }>;
    if (existingCols.length > 0 && !existingCols.some((c) => c.name === 'owner_organization_id')) {
      this.db.exec(`
        ALTER TABLE api_idempotency_keys RENAME TO api_idempotency_keys_legacy_v1;
        DROP INDEX IF EXISTS idx_sqlite_api_idempotency_keys_scope;
        DROP INDEX IF EXISTS idx_sqlite_api_idempotency_keys_expires_at;
        DROP INDEX IF EXISTS idx_sqlite_api_idempotency_keys_status_updated;
      `);
    }

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS api_idempotency_keys (
        id TEXT PRIMARY KEY,
        owner_session_id TEXT,
        owner_organization_id TEXT,
        credential_id TEXT,
        http_method TEXT NOT NULL CHECK (http_method IN ('POST', 'PUT', 'PATCH', 'DELETE')),
        endpoint TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        request_hash TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'in_progress' CHECK (status IN ('in_progress', 'completed', 'failed')),
        response_status_code INTEGER,
        response_body_json TEXT,
        response_headers_json TEXT,
        failure_code TEXT,
        retryable INTEGER NOT NULL DEFAULT 0,
        response_too_large INTEGER NOT NULL DEFAULT 0,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT,
        CHECK (
          (owner_session_id IS NOT NULL AND owner_organization_id IS NULL AND credential_id IS NULL)
          OR (owner_session_id IS NULL AND owner_organization_id IS NOT NULL)
        )
      );

      CREATE UNIQUE INDEX IF NOT EXISTS idx_sqlite_api_idempotency_keys_scope
        ON api_idempotency_keys (owner_session_id, http_method, endpoint, idempotency_key)
        WHERE owner_organization_id IS NULL;

      CREATE UNIQUE INDEX IF NOT EXISTS idx_sqlite_api_idempotency_keys_org_scope
        ON api_idempotency_keys (owner_organization_id, http_method, endpoint, idempotency_key)
        WHERE owner_organization_id IS NOT NULL;

      CREATE INDEX IF NOT EXISTS idx_sqlite_api_idempotency_keys_expires_at
        ON api_idempotency_keys (expires_at ASC);

      CREATE INDEX IF NOT EXISTS idx_sqlite_api_idempotency_keys_status_updated
        ON api_idempotency_keys (status, updated_at ASC);
    `);

    if (existingCols.length > 0 && !existingCols.some((c) => c.name === 'owner_organization_id')) {
      this.db.exec(`
        INSERT INTO api_idempotency_keys (
          id, owner_session_id, owner_organization_id, credential_id,
          http_method, endpoint, idempotency_key, request_hash,
          status, response_status_code, response_body_json, response_headers_json,
          failure_code, retryable, response_too_large,
          expires_at, created_at, updated_at, completed_at
        )
        SELECT
          id, owner_session_id, NULL, NULL,
          http_method, endpoint, idempotency_key, request_hash,
          status, response_status_code, response_body_json, response_headers_json,
          failure_code, retryable, response_too_large,
          expires_at, created_at, updated_at, completed_at
        FROM api_idempotency_keys_legacy_v1;
        DROP TABLE api_idempotency_keys_legacy_v1;
      `);
    }
  }

  public async healthCheck(): Promise<boolean> {
    if (this.closed) return false;
    try {
      const row = this.db.prepare('SELECT 1 AS ok').get() as { ok: number } | undefined;
      return row?.ok === 1;
    } catch {
      return false;
    }
  }

  public async beginOrReplay(input: BeginIdempotencyInput): Promise<IdempotencyBeginResult> {
    if (this.closed) {
      throw new PostgresAdapterClosedError('API idempotency store has been shut down.');
    }
    const valid = validateBeginInput(input);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresIso = new Date(nowMs + valid.ttlMs).toISOString();
    const newId = generateUuidV7();

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const isOrg = valid.ownerOrganizationId !== null;
      const ownerWhereSql = isOrg
        ? 'owner_organization_id = ? AND owner_session_id IS NULL'
        : 'owner_session_id = ? AND owner_organization_id IS NULL';
      const ownerParam = isOrg ? valid.ownerOrganizationId! : valid.ownerSessionId!;

      const existing = this.db
        .prepare(
          `
          SELECT * FROM api_idempotency_keys
          WHERE ${ownerWhereSql} AND http_method = ? AND endpoint = ? AND idempotency_key = ?
          LIMIT 1;
          `
        )
        .get(ownerParam, valid.httpMethod, valid.endpoint, valid.idempotencyKey) as
        | Record<string, unknown>
        | undefined;

      if (existing) {
        const existingExpiresMs = Date.parse(String(existing.expires_at ?? ''));
        const isExpired = !Number.isFinite(existingExpiresMs) || existingExpiresMs <= nowMs;
        if (isExpired) {
          this.db
            .prepare(
              `
              UPDATE api_idempotency_keys
              SET id = ?,
                  credential_id = ?,
                  request_hash = ?,
                  status = 'in_progress',
                  response_status_code = NULL,
                  response_body_json = NULL,
                  response_headers_json = NULL,
                  failure_code = NULL,
                  retryable = 0,
                  response_too_large = 0,
                  expires_at = ?,
                  created_at = ?,
                  updated_at = ?,
                  completed_at = NULL
              WHERE ${ownerWhereSql} AND http_method = ? AND endpoint = ? AND idempotency_key = ?;
              `
            )
            .run(
              newId,
              valid.credentialId,
              valid.requestHash,
              expiresIso,
              nowIso,
              nowIso,
              ownerParam,
              valid.httpMethod,
              valid.endpoint,
              valid.idempotencyKey
            );
          const acquired = this.db
            .prepare('SELECT * FROM api_idempotency_keys WHERE id = ? LIMIT 1;')
            .get(newId) as Record<string, unknown>;
          this.db.exec('COMMIT;');
          return { outcome: 'acquired', record: mapIdempotencyRow(acquired) };
        }

        const existingHash = String(existing.request_hash);
        if (existingHash !== valid.requestHash) {
          this.db.exec('COMMIT;');
          return { outcome: 'conflict', existingHash };
        }

        const existingStatus = String(existing.status);
        const existingRetryable = Number(existing.retryable ?? 0) === 1;
        if (existingStatus === 'in_progress') {
          this.db.exec('COMMIT;');
          return { outcome: 'in_progress', record: mapIdempotencyRow(existing) };
        }
        if (existingStatus === 'completed' || (existingStatus === 'failed' && !existingRetryable)) {
          this.db.exec('COMMIT;');
          return { outcome: 'replay', record: mapIdempotencyRow(existing) };
        }

        // Retryable failed record with matching hash -> reclaim atomically
        this.db
          .prepare(
            `
            UPDATE api_idempotency_keys
            SET id = ?,
                credential_id = ?,
                status = 'in_progress',
                response_status_code = NULL,
                response_body_json = NULL,
                response_headers_json = NULL,
                failure_code = NULL,
                retryable = 0,
                response_too_large = 0,
                expires_at = ?,
                created_at = ?,
                updated_at = ?,
                completed_at = NULL
            WHERE ${ownerWhereSql} AND http_method = ? AND endpoint = ? AND idempotency_key = ?;
            `
          )
          .run(
            newId,
            valid.credentialId,
            expiresIso,
            nowIso,
            nowIso,
            ownerParam,
            valid.httpMethod,
            valid.endpoint,
            valid.idempotencyKey
          );
        const reclaimed = this.db
          .prepare('SELECT * FROM api_idempotency_keys WHERE id = ? LIMIT 1;')
          .get(newId) as Record<string, unknown>;
        this.db.exec('COMMIT;');
        return { outcome: 'acquired', record: mapIdempotencyRow(reclaimed) };
      }

      if (isOrg && valid.legacyEndpoint) {
        const legacyExisting = this.db
          .prepare(
            `
            SELECT * FROM api_idempotency_keys
            WHERE owner_organization_id = ? AND owner_session_id IS NULL
              AND http_method = ? AND endpoint = ? AND idempotency_key = ?
            LIMIT 1;
            `
          )
          .get(
            valid.ownerOrganizationId!,
            valid.httpMethod,
            valid.legacyEndpoint,
            valid.idempotencyKey
          ) as Record<string, unknown> | undefined;

        if (legacyExisting) {
          const legacyExpiresMs = Date.parse(String(legacyExisting.expires_at ?? ''));
          const legacyExpired = !Number.isFinite(legacyExpiresMs) || legacyExpiresMs <= nowMs;
          if (!legacyExpired) {
            if (!isSameIdempotencyCredential(valid.credentialId, legacyExisting.credential_id)) {
              throw new ConflictError(
                'Legacy unprefixed idempotency record cannot be safely verified across environments without schema migration 014.',
                { code: 'IDEMPOTENCY_LEGACY_SCOPE_AMBIGUOUS' }
              );
            }
            const legacyHash = String(legacyExisting.request_hash);
            if (legacyHash !== valid.requestHash) {
              this.db.exec('COMMIT;');
              return { outcome: 'conflict', existingHash: legacyHash };
            }
            const legacyStatus = String(legacyExisting.status);
            const legacyRetryable = Number(legacyExisting.retryable ?? 0) === 1;
            if (legacyStatus === 'in_progress') {
              this.db.exec('COMMIT;');
              return { outcome: 'in_progress', record: mapIdempotencyRow(legacyExisting) };
            }
            if (legacyStatus === 'completed' || (legacyStatus === 'failed' && !legacyRetryable)) {
              this.db.exec('COMMIT;');
              return { outcome: 'replay', record: mapIdempotencyRow(legacyExisting) };
            }

            // Retryable legacy record owned by the same credential -> reclaim atomically
            this.db
              .prepare(
                `
                UPDATE api_idempotency_keys
                SET id = ?,
                    credential_id = ?,
                    status = 'in_progress',
                    response_status_code = NULL,
                    response_body_json = NULL,
                    response_headers_json = NULL,
                    failure_code = NULL,
                    retryable = 0,
                    response_too_large = 0,
                    expires_at = ?,
                    created_at = ?,
                    updated_at = ?,
                    completed_at = NULL
                WHERE id = ? AND owner_organization_id = ? AND owner_session_id IS NULL;
                `
              )
              .run(
                newId,
                valid.credentialId,
                expiresIso,
                nowIso,
                nowIso,
                String(legacyExisting.id),
                valid.ownerOrganizationId!
              );
            const reclaimedLegacy = this.db
              .prepare('SELECT * FROM api_idempotency_keys WHERE id = ? LIMIT 1;')
              .get(newId) as Record<string, unknown>;
            this.db.exec('COMMIT;');
            return { outcome: 'acquired', record: mapIdempotencyRow(reclaimedLegacy) };
          }
        }
      }

      this.db
        .prepare(
          `
          INSERT INTO api_idempotency_keys (
            id, owner_session_id, owner_organization_id, credential_id,
            http_method, endpoint, idempotency_key, request_hash,
            status, response_status_code, response_body_json, response_headers_json,
            failure_code, retryable, response_too_large,
            expires_at, created_at, updated_at, completed_at
          ) VALUES (
            ?, ?, ?, ?,
            ?, ?, ?, ?,
            'in_progress', NULL, NULL, NULL,
            NULL, 0, 0,
            ?, ?, ?, NULL
          );
          `
        )
        .run(
          newId,
          valid.ownerSessionId,
          valid.ownerOrganizationId,
          valid.credentialId,
          valid.httpMethod,
          valid.endpoint,
          valid.idempotencyKey,
          valid.requestHash,
          expiresIso,
          nowIso,
          nowIso
        );

      const inserted = this.db
        .prepare('SELECT * FROM api_idempotency_keys WHERE id = ? LIMIT 1;')
        .get(newId) as Record<string, unknown>;
      this.db.exec('COMMIT;');
      return { outcome: 'acquired', record: mapIdempotencyRow(inserted) };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback failure
      }
      throw err;
    }
  }

  public async complete(
    input: CompleteIdempotencyInput
  ): Promise<{ stored: boolean; responseTooLarge: boolean }> {
    if (!isValidUuid(input.recordId)) {
      return { stored: false, responseTooLarge: false };
    }
    let owner: ReturnType<typeof resolveIdempotencyOwnerXor>;
    try {
      owner = resolveIdempotencyOwnerXor(input);
    } catch {
      return { stored: false, responseTooLarge: false };
    }
    const cleanHeaders = sanitizeResponseHeadersForLedger(input.headers);
    const headersJson = cleanHeaders ? JSON.stringify(cleanHeaders) : null;
    const { bodyJson, responseTooLarge } = sanitizeResponseBodyForLedger(input.body);
    const nowIso = new Date().toISOString();
    const isOrg = owner.ownerOrganizationId !== null;

    const res = this.db
      .prepare(
        `
        UPDATE api_idempotency_keys
        SET status = 'completed',
            response_status_code = ?,
            response_body_json = ?,
            response_headers_json = ?,
            failure_code = NULL,
            retryable = 0,
            response_too_large = ?,
            completed_at = ?,
            updated_at = ?
        WHERE id = ?
          AND ${isOrg ? 'owner_organization_id = ? AND owner_session_id IS NULL' : 'owner_session_id = ? AND owner_organization_id IS NULL'}
          AND request_hash = ?
          AND status = 'in_progress';
        `
      )
      .run(
        input.statusCode,
        responseTooLarge ? null : bodyJson,
        headersJson,
        responseTooLarge ? 1 : 0,
        nowIso,
        nowIso,
        input.recordId.trim().toLowerCase(),
        isOrg ? owner.ownerOrganizationId! : owner.ownerSessionId!,
        input.requestHash.trim().toLowerCase()
      );
    return {
      stored: Number(res.changes ?? 0) > 0,
      responseTooLarge,
    };
  }

  public async fail(input: FailIdempotencyInput): Promise<boolean> {
    if (!isValidUuid(input.recordId)) {
      return false;
    }
    let owner: ReturnType<typeof resolveIdempotencyOwnerXor>;
    try {
      owner = resolveIdempotencyOwnerXor(input);
    } catch {
      return false;
    }
    const cleanHeaders = sanitizeResponseHeadersForLedger(input.headers);
    const headersJson = cleanHeaders ? JSON.stringify(cleanHeaders) : null;
    const { bodyJson, responseTooLarge } = sanitizeResponseBodyForLedger(input.body);
    const nowIso = new Date().toISOString();
    const safeCode = redactSensitiveText(input.failureCode || 'IDEMPOTENT_EXECUTION_FAILED', {
      maxLength: 80,
    }).trim();
    const isOrg = owner.ownerOrganizationId !== null;

    const res = this.db
      .prepare(
        `
        UPDATE api_idempotency_keys
        SET status = 'failed',
            response_status_code = ?,
            response_body_json = ?,
            response_headers_json = ?,
            failure_code = ?,
            retryable = ?,
            response_too_large = ?,
            updated_at = ?
        WHERE id = ?
          AND ${isOrg ? 'owner_organization_id = ? AND owner_session_id IS NULL' : 'owner_session_id = ? AND owner_organization_id IS NULL'}
          AND request_hash = ?
          AND status = 'in_progress';
        `
      )
      .run(
        input.statusCode,
        input.retryable || responseTooLarge ? null : bodyJson,
        headersJson,
        safeCode || 'IDEMPOTENT_EXECUTION_FAILED',
        input.retryable ? 1 : 0,
        responseTooLarge ? 1 : 0,
        nowIso,
        input.recordId.trim().toLowerCase(),
        isOrg ? owner.ownerOrganizationId! : owner.ownerSessionId!,
        input.requestHash.trim().toLowerCase()
      );
    return Number(res.changes ?? 0) > 0;
  }

  public async cleanupExpired(batchLimit = 200): Promise<number> {
    const safeLimit = Math.min(Math.max(1, Math.floor(batchLimit)), 1000);
    const nowIso = new Date().toISOString();
    const res = this.db
      .prepare(
        `
        DELETE FROM api_idempotency_keys
        WHERE id IN (
          SELECT id FROM api_idempotency_keys
          WHERE expires_at <= ?
          ORDER BY expires_at ASC
          LIMIT ?
        );
        `
      )
      .run(nowIso, safeLimit);
    return Number(res.changes ?? 0);
  }
}

export interface PostgresApiIdempotencyStoreOptions {
  adapter?: PostgresNodeAdapter;
  getEnv?: () => NodeJS.ProcessEnv;
}

export class PostgresApiIdempotencyStore implements ApiIdempotencyStore {
  public readonly backend: 'postgres' = 'postgres';
  private readonly injectedAdapter: PostgresNodeAdapter | null;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly lifecycle = new ManagedPostgresStoreLifecycle();
  private ownedAdapter: PostgresNodeAdapter | null = null;
  private ownedDsn: string | null = null;

  constructor(options?: PostgresApiIdempotencyStoreOptions) {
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
    this.lifecycle.assertOpen('PostgreSQL API idempotency store has been shut down.');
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
        'PostgreSQL database is not configured for API idempotency storage.'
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

  public async beginOrReplay(input: BeginIdempotencyInput): Promise<IdempotencyBeginResult> {
    const valid = validateBeginInput(input);
    const adapter = this.resolveAdapter();
    const isOrg = valid.ownerOrganizationId !== null;

    for (let attempt = 0; attempt < 2; attempt += 1) {
      const nowMs = Date.now();
      const nowIso = new Date(nowMs).toISOString();
      const expiresIso = new Date(nowMs + valid.ttlMs).toISOString();
      const recordId = generateUuidV7();

      if (isOrg && valid.legacyEndpoint) {
        const legacyProbe = await adapter.query(
          `
          SELECT * FROM public.api_idempotency_keys
          WHERE owner_organization_id = $1::uuid
            AND owner_session_id IS NULL
            AND http_method = $2
            AND endpoint IN ($3, $4)
            AND idempotency_key = $5
          LIMIT 2;
          `,
          [
            valid.ownerOrganizationId,
            valid.httpMethod,
            valid.endpoint,
            valid.legacyEndpoint,
            valid.idempotencyKey,
          ]
        );
        const prefixedRow = legacyProbe.rows.find(
          (row) => String(row.endpoint) === valid.endpoint
        );
        if (!prefixedRow) {
          const legacyRow = legacyProbe.rows.find(
            (row) => String(row.endpoint) === valid.legacyEndpoint
          );
          if (legacyRow) {
            const legacyExpiresMs = Date.parse(String(legacyRow.expires_at ?? ''));
            const legacyExpired = !Number.isFinite(legacyExpiresMs) || legacyExpiresMs <= nowMs;
            if (!legacyExpired) {
              if (!isSameIdempotencyCredential(valid.credentialId, legacyRow.credential_id)) {
                throw new ConflictError(
                  'Legacy unprefixed idempotency record cannot be safely verified across environments without schema migration 014.',
                  { code: 'IDEMPOTENCY_LEGACY_SCOPE_AMBIGUOUS' }
                );
              }
              const legacyHash = String(legacyRow.request_hash);
              if (legacyHash !== valid.requestHash) {
                return { outcome: 'conflict', existingHash: legacyHash };
              }
              const legacyStatus = String(legacyRow.status);
              const legacyRetryable = Boolean(legacyRow.retryable);
              if (legacyStatus === 'in_progress') {
                return { outcome: 'in_progress', record: mapIdempotencyRow(legacyRow) };
              }
              if (legacyStatus === 'completed' || (legacyStatus === 'failed' && !legacyRetryable)) {
                return { outcome: 'replay', record: mapIdempotencyRow(legacyRow) };
              }
              const reclaimedLegacy = await adapter.query(
                `
                UPDATE public.api_idempotency_keys
                SET id = $1::uuid,
                    credential_id = $2::uuid,
                    status = 'in_progress',
                    response_status_code = NULL,
                    response_body_json = NULL,
                    response_headers_json = NULL,
                    failure_code = NULL,
                    retryable = FALSE,
                    response_too_large = FALSE,
                    expires_at = $3::timestamptz,
                    created_at = $4::timestamptz,
                    updated_at = $4::timestamptz,
                    completed_at = NULL
                WHERE id = $5::uuid
                  AND owner_organization_id = $6::uuid
                  AND owner_session_id IS NULL
                  AND request_hash = $7
                  AND status = 'failed'
                  AND retryable = TRUE
                RETURNING *;
                `,
                [
                  recordId,
                  valid.credentialId,
                  expiresIso,
                  nowIso,
                  String(legacyRow.id),
                  valid.ownerOrganizationId,
                  valid.requestHash,
                ]
              );
              if (reclaimedLegacy.rows[0]) {
                return {
                  outcome: 'acquired',
                  record: mapIdempotencyRow(reclaimedLegacy.rows[0]),
                };
              }
              continue;
            }
          }
        }
      }

      const claimed = isOrg
        ? await adapter.query(
            `
            INSERT INTO public.api_idempotency_keys (
              id, owner_session_id, owner_organization_id, credential_id,
              http_method, endpoint, idempotency_key, request_hash,
              status, response_status_code, response_body_json, response_headers_json,
              failure_code, retryable, response_too_large,
              expires_at, created_at, updated_at, completed_at
            ) VALUES (
              $1::uuid, NULL, $2::uuid, $3::uuid,
              $4, $5, $6, $7,
              'in_progress', NULL, NULL, NULL,
              NULL, FALSE, FALSE,
              $8::timestamptz, $9::timestamptz, $9::timestamptz, NULL
            )
            ON CONFLICT (owner_organization_id, http_method, endpoint, idempotency_key)
              WHERE owner_organization_id IS NOT NULL
            DO UPDATE SET
              id = EXCLUDED.id,
              credential_id = EXCLUDED.credential_id,
              request_hash = EXCLUDED.request_hash,
              status = 'in_progress',
              response_status_code = NULL,
              response_body_json = NULL,
              response_headers_json = NULL,
              failure_code = NULL,
              retryable = FALSE,
              response_too_large = FALSE,
              expires_at = EXCLUDED.expires_at,
              created_at = EXCLUDED.created_at,
              updated_at = EXCLUDED.updated_at,
              completed_at = NULL
            WHERE public.api_idempotency_keys.expires_at <= $9::timestamptz
               OR (
                 public.api_idempotency_keys.status = 'failed'
                 AND public.api_idempotency_keys.retryable = TRUE
                 AND public.api_idempotency_keys.request_hash = EXCLUDED.request_hash
               )
            RETURNING *;
            `,
            [
              recordId,
              valid.ownerOrganizationId,
              valid.credentialId,
              valid.httpMethod,
              valid.endpoint,
              valid.idempotencyKey,
              valid.requestHash,
              expiresIso,
              nowIso,
            ]
          )
        : await adapter.query(
            `
            INSERT INTO public.api_idempotency_keys (
              id, owner_session_id, owner_organization_id, credential_id,
              http_method, endpoint, idempotency_key, request_hash,
              status, response_status_code, response_body_json, response_headers_json,
              failure_code, retryable, response_too_large,
              expires_at, created_at, updated_at, completed_at
            ) VALUES (
              $1::uuid, $2::uuid, NULL, NULL,
              $3, $4, $5, $6,
              'in_progress', NULL, NULL, NULL,
              NULL, FALSE, FALSE,
              $7::timestamptz, $8::timestamptz, $8::timestamptz, NULL
            )
            ON CONFLICT (owner_session_id, http_method, endpoint, idempotency_key)
              WHERE owner_organization_id IS NULL
            DO UPDATE SET
              id = EXCLUDED.id,
              request_hash = EXCLUDED.request_hash,
              status = 'in_progress',
              response_status_code = NULL,
              response_body_json = NULL,
              response_headers_json = NULL,
              failure_code = NULL,
              retryable = FALSE,
              response_too_large = FALSE,
              expires_at = EXCLUDED.expires_at,
              created_at = EXCLUDED.created_at,
              updated_at = EXCLUDED.updated_at,
              completed_at = NULL
            WHERE public.api_idempotency_keys.expires_at <= $8::timestamptz
               OR (
                 public.api_idempotency_keys.status = 'failed'
                 AND public.api_idempotency_keys.retryable = TRUE
                 AND public.api_idempotency_keys.request_hash = EXCLUDED.request_hash
               )
            RETURNING *;
            `,
            [
              recordId,
              valid.ownerSessionId,
              valid.httpMethod,
              valid.endpoint,
              valid.idempotencyKey,
              valid.requestHash,
              expiresIso,
              nowIso,
            ]
          );

      if (claimed.rows[0]) {
        return { outcome: 'acquired', record: mapIdempotencyRow(claimed.rows[0]) };
      }

      const existingRes = await adapter.query(
        isOrg
          ? `
            SELECT * FROM public.api_idempotency_keys
            WHERE owner_organization_id = $1::uuid
              AND owner_session_id IS NULL
              AND http_method = $2
              AND endpoint = $3
              AND idempotency_key = $4
            LIMIT 1;
            `
          : `
            SELECT * FROM public.api_idempotency_keys
            WHERE owner_session_id = $1::uuid
              AND owner_organization_id IS NULL
              AND http_method = $2
              AND endpoint = $3
              AND idempotency_key = $4
            LIMIT 1;
            `,
        [
          isOrg ? valid.ownerOrganizationId : valid.ownerSessionId,
          valid.httpMethod,
          valid.endpoint,
          valid.idempotencyKey,
        ]
      );

      const existing = existingRes.rows[0];
      if (!existing) {
        continue;
      }

      const existingHash = String(existing.request_hash);
      if (existingHash !== valid.requestHash) {
        return { outcome: 'conflict', existingHash };
      }

      const existingStatus = String(existing.status);
      const existingRetryable = Boolean(existing.retryable);
      if (existingStatus === 'in_progress') {
        return { outcome: 'in_progress', record: mapIdempotencyRow(existing) };
      }
      if (existingStatus === 'completed' || (existingStatus === 'failed' && !existingRetryable)) {
        return { outcome: 'replay', record: mapIdempotencyRow(existing) };
      }
    }

    throw new Error('Failed to resolve durable idempotency slot after concurrent retry.');
  }

  public async complete(
    input: CompleteIdempotencyInput
  ): Promise<{ stored: boolean; responseTooLarge: boolean }> {
    if (!isValidUuid(input.recordId)) {
      return { stored: false, responseTooLarge: false };
    }
    let owner: ReturnType<typeof resolveIdempotencyOwnerXor>;
    try {
      owner = resolveIdempotencyOwnerXor(input);
    } catch {
      return { stored: false, responseTooLarge: false };
    }
    const cleanHeaders = sanitizeResponseHeadersForLedger(input.headers);
    const headersJson = cleanHeaders ? JSON.stringify(cleanHeaders) : null;
    const { bodyJson, responseTooLarge } = sanitizeResponseBodyForLedger(input.body);
    const nowIso = new Date().toISOString();
    const isOrg = owner.ownerOrganizationId !== null;

    const res = await this.resolveAdapter().query(
      `
      UPDATE public.api_idempotency_keys
      SET status = 'completed',
          response_status_code = $4,
          response_body_json = $5::jsonb,
          response_headers_json = $6::jsonb,
          failure_code = NULL,
          retryable = FALSE,
          response_too_large = $7,
          completed_at = $8::timestamptz,
          updated_at = $8::timestamptz
      WHERE id = $1::uuid
        AND ${isOrg ? 'owner_organization_id = $2::uuid AND owner_session_id IS NULL' : 'owner_session_id = $2::uuid AND owner_organization_id IS NULL'}
        AND request_hash = $3
        AND status = 'in_progress';
      `,
      [
        input.recordId.trim().toLowerCase(),
        isOrg ? owner.ownerOrganizationId! : owner.ownerSessionId!,
        input.requestHash.trim().toLowerCase(),
        input.statusCode,
        responseTooLarge ? null : bodyJson,
        headersJson,
        responseTooLarge,
        nowIso,
      ]
    );
    return {
      stored: (res.rowCount ?? 0) > 0,
      responseTooLarge,
    };
  }

  public async fail(input: FailIdempotencyInput): Promise<boolean> {
    if (!isValidUuid(input.recordId)) {
      return false;
    }
    let owner: ReturnType<typeof resolveIdempotencyOwnerXor>;
    try {
      owner = resolveIdempotencyOwnerXor(input);
    } catch {
      return false;
    }
    const cleanHeaders = sanitizeResponseHeadersForLedger(input.headers);
    const headersJson = cleanHeaders ? JSON.stringify(cleanHeaders) : null;
    const { bodyJson, responseTooLarge } = sanitizeResponseBodyForLedger(input.body);
    const nowIso = new Date().toISOString();
    const safeCode = redactSensitiveText(input.failureCode || 'IDEMPOTENT_EXECUTION_FAILED', {
      maxLength: 80,
    }).trim();
    const isOrg = owner.ownerOrganizationId !== null;

    const res = await this.resolveAdapter().query(
      `
      UPDATE public.api_idempotency_keys
      SET status = 'failed',
          response_status_code = $4,
          response_body_json = $5::jsonb,
          response_headers_json = $6::jsonb,
          failure_code = $7,
          retryable = $8,
          response_too_large = $9,
          updated_at = $10::timestamptz
      WHERE id = $1::uuid
        AND ${isOrg ? 'owner_organization_id = $2::uuid AND owner_session_id IS NULL' : 'owner_session_id = $2::uuid AND owner_organization_id IS NULL'}
        AND request_hash = $3
        AND status = 'in_progress';
      `,
      [
        input.recordId.trim().toLowerCase(),
        isOrg ? owner.ownerOrganizationId! : owner.ownerSessionId!,
        input.requestHash.trim().toLowerCase(),
        input.statusCode,
        input.retryable || responseTooLarge ? null : bodyJson,
        headersJson,
        safeCode || 'IDEMPOTENT_EXECUTION_FAILED',
        input.retryable,
        responseTooLarge,
        nowIso,
      ]
    );
    return (res.rowCount ?? 0) > 0;
  }

  public async cleanupExpired(batchLimit = 200): Promise<number> {
    const safeLimit = Math.min(Math.max(1, Math.floor(batchLimit)), 1000);
    const nowIso = new Date().toISOString();
    const res = await this.resolveAdapter().query(
      `
      DELETE FROM public.api_idempotency_keys
      WHERE id IN (
        SELECT id FROM public.api_idempotency_keys
        WHERE expires_at <= $1::timestamptz
        ORDER BY expires_at ASC
        LIMIT $2
      );
      `,
      [nowIso, safeLimit]
    );
    return res.rowCount ?? 0;
  }
}

export interface CreateApiIdempotencyStoreOptions {
  sqlitePath?: string;
  sqliteDb?: DatabaseSync;
  postgresAdapter?: PostgresNodeAdapter;
  getEnv?: () => NodeJS.ProcessEnv;
}

export function createApiIdempotencyStore(
  options?: CreateApiIdempotencyStoreOptions
): ApiIdempotencyStore {
  const getEnv = options?.getEnv ?? (() => process.env);
  const env = getEnv();
  if (options?.postgresAdapter) {
    return new PostgresApiIdempotencyStore({ adapter: options.postgresAdapter, getEnv });
  }
  const explicit = (env.VERIQ_STORAGE_BACKEND ?? '').trim().toLowerCase();
  if (explicit === 'postgres') {
    return new PostgresApiIdempotencyStore({ getEnv });
  }
  if (options?.sqliteDb) {
    return new SqliteApiIdempotencyStore(options.sqliteDb);
  }
  if (options?.sqlitePath || explicit === 'sqlite') {
    return new SqliteApiIdempotencyStore(options?.sqlitePath);
  }
  if (env.NODE_ENV === 'production' || Boolean(resolveHistoryPostgresConnectionString(env))) {
    return new PostgresApiIdempotencyStore({ getEnv });
  }
  return new SqliteApiIdempotencyStore(options?.sqlitePath);
}
