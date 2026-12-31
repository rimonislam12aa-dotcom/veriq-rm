import fs from 'node:fs';
import path from 'node:path';
import type { ConnectionOptions } from 'node:tls';
import { Pool, PoolClient, QueryResult, QueryResultRow } from 'pg';
import { URL } from 'url';
import { redactSensitiveText, sanitizeError } from './redaction.js';

export function redactPostgresErrorText(input: string): string {
  return redactSensitiveText(input);
}

export function sanitizePostgresError(err: unknown): string {
  return sanitizeError(err, { maxLength: 600 });
}

/**
 * Marker symbol allowing explicitly sanitized application domain errors (such as
 * ApiError subclasses and RateLimitBucketRejectedError) to survive
 * PostgresNodeAdapter.transaction() rollback without losing their type or code.
 * Raw database errors and arbitrary throws never carry this symbol and remain sanitized.
 */
export const SAFE_DOMAIN_TRANSACTION_ERROR = Symbol.for('veriq.safeDomainTransactionError');

function isSafeDomainTransactionError(err: unknown): err is Error {
  return (
    err instanceof Error &&
    (err as unknown as Record<symbol, unknown>)[SAFE_DOMAIN_TRANSACTION_ERROR] === true
  );
}

function extractSafeErrorCode(err: unknown): string | undefined {
  if (typeof err !== 'object' || err === null) {
    return undefined;
  }
  try {
    const rawCode = (err as { code?: unknown }).code;
    if (typeof rawCode === 'string' && /^[A-Za-z0-9_.-]{1,64}$/.test(rawCode)) {
      return rawCode;
    }
  } catch {
    // Ignore throwing code getters
  }
  return undefined;
}

export const PG_DIAGNOSTICS_SYMBOL = Symbol.for('veriq.pgDiagnostics');

export interface SanitizedPgDiagnostics {
  code?: string;
  constraint?: string;
  table?: string;
  schema?: string;
  detail?: string;
}

export function sanitizePostgresDiagnosticDetail(
  rawDetail: unknown,
  maxLength = 240
): string | undefined {
  if (typeof rawDetail !== 'string') return undefined;
  const trimmed = rawDetail.trim();
  if (!trimmed) return undefined;

  const strippedTuples = trimmed
    .replace(/Failing row contains\s*\([^)]*(?:\)|$)/gi, 'Failing row contains ([REDACTED_ROW_VALUES])')
    .replace(
      /\bKey\s*\(([^)]{1,128})\)\s*=\s*\([^)]*(?:\)|$)/gi,
      (_match, cols: string) => `Key (${cols})=([REDACTED_VALUE])`
    );

  const safe = redactSensitiveText(strippedTuples, {
    stripStacks: true,
    maxLength,
  }).trim();
  return safe || undefined;
}

function extractSafePgIdentifier(err: unknown, field: 'constraint' | 'table' | 'schema'): string | undefined {
  if (typeof err !== 'object' || err === null) {
    return undefined;
  }
  try {
    const raw = (err as Record<string, unknown>)[field];
    if (typeof raw === 'string') {
      const trimmed = raw.trim();
      if (/^[A-Za-z_][A-Za-z0-9_$.-]{0,127}$/.test(trimmed)) {
        return trimmed;
      }
    }
  } catch {
    // Ignore throwing property getters
  }
  return undefined;
}

function extractSafePgDetail(err: unknown, safeCode: string | undefined): string | undefined {
  if (typeof err !== 'object' || err === null) {
    return undefined;
  }
  try {
    const rawDetail = (err as { detail?: unknown }).detail;
    const sanitizedDetail = sanitizePostgresDiagnosticDetail(rawDetail);
    if (sanitizedDetail) return sanitizedDetail;
    if (safeCode === '2201B') {
      return sanitizePostgresDiagnosticDetail((err as { message?: unknown }).message);
    }
  } catch {
    // Ignore throwing property getters
  }
  return undefined;
}

export function getSanitizedPgDiagnostics(err: unknown): SanitizedPgDiagnostics {
  if (typeof err !== 'object' || err === null) {
    return {};
  }
  const existing = (err as Record<symbol, unknown>)[PG_DIAGNOSTICS_SYMBOL];
  if (existing && typeof existing === 'object') {
    const diag = existing as SanitizedPgDiagnostics;
    return {
      code: diag.code ?? extractSafeErrorCode(err),
      constraint: diag.constraint,
      table: diag.table,
      schema: diag.schema,
      detail: diag.detail,
    };
  }
  const code = extractSafeErrorCode(err);
  const constraint = extractSafePgIdentifier(err, 'constraint');
  const table = extractSafePgIdentifier(err, 'table');
  const schema = extractSafePgIdentifier(err, 'schema');
  const detail = extractSafePgDetail(err, code);
  return {
    ...(code ? { code } : {}),
    ...(constraint ? { constraint } : {}),
    ...(table ? { table } : {}),
    ...(schema ? { schema } : {}),
    ...(detail ? { detail } : {}),
  };
}

export class PostgresConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PostgresConfigurationError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class PostgresAdapterClosedError extends Error {
  public readonly [SAFE_DOMAIN_TRANSACTION_ERROR] = true as const;
  public readonly code = 'POSTGRES_ADAPTER_CLOSED';
  public readonly statusCode = 503;

  constructor(message = 'PostgreSQL database connection has been closed.') {
    super(redactPostgresErrorText(message));
    this.name = 'PostgresAdapterClosedError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class ManagedPostgresStoreLifecycle {
  private activeOperations = 0;
  private idleWaiters: Array<() => void> = [];
  private closed = false;
  private closePromise: Promise<void> | null = null;

  public isClosed(): boolean {
    return this.closed;
  }

  public getActiveOperationCount(): number {
    return this.activeOperations;
  }

  public assertOpen(message?: string): void {
    if (this.closed) {
      throw new PostgresAdapterClosedError(message);
    }
  }

  public async run<T>(
    operation: () => Promise<T>,
    options?: { allowWhileClosing?: boolean; closedMessage?: string }
  ): Promise<T> {
    if (this.closed && !options?.allowWhileClosing) {
      throw new PostgresAdapterClosedError(options?.closedMessage);
    }
    this.activeOperations += 1;
    try {
      return await operation();
    } finally {
      this.activeOperations = Math.max(0, this.activeOperations - 1);
      if (this.activeOperations === 0 && this.idleWaiters.length > 0) {
        const waiters = this.idleWaiters.splice(0, this.idleWaiters.length);
        for (const resolve of waiters) resolve();
      }
    }
  }

  public wrapAdapter<TAdapter extends Pick<PostgresNodeAdapter, 'query'>>(
    adapter: TAdapter
  ): TAdapter {
    this.assertOpen();
    const candidate = adapter as unknown as Partial<PostgresNodeAdapter>;
    return {
      ...(typeof candidate.getTlsStatus === 'function'
        ? { getTlsStatus: () => candidate.getTlsStatus!() }
        : {}),
      query: (text: string, params?: any[]) => this.run(() => candidate.query!(text, params)),
      ...(typeof candidate.readOnlyQuery === 'function'
        ? {
            readOnlyQuery: (text: string, params?: any[]) =>
              this.run(() => candidate.readOnlyQuery!(text, params)),
          }
        : {}),
      ...(typeof candidate.transaction === 'function'
        ? {
            transaction: <T>(callback: (client: PoolClient) => Promise<T>) =>
              this.run(() => candidate.transaction!(callback)),
          }
        : {}),
      ...(typeof candidate.getStats === 'function'
        ? { getStats: () => this.run(() => candidate.getStats!()) }
        : {}),
      ...(typeof candidate.healthCheck === 'function'
        ? {
            healthCheck: () => {
              if (this.closed) return Promise.resolve(false);
              return this.run(() => candidate.healthCheck!());
            },
          }
        : {}),
      close: () => Promise.resolve(),
    } as unknown as TAdapter;
  }

  public async drainAndClose(closeOwnedAdapters: () => Promise<void>): Promise<void> {
    if (this.closePromise) {
      return this.closePromise;
    }
    this.closed = true;
    this.closePromise = (async () => {
      if (this.activeOperations > 0) {
        await new Promise<void>((resolve) => {
          this.idleWaiters.push(resolve);
        });
      }
      await closeOwnedAdapters();
    })();
    return this.closePromise;
  }
}

export interface PostgresAdapterConfig {
  connectionString?: string;
  max?: number;
  idleTimeoutMillis?: number;
  connectionTimeoutMillis?: number;
  nodeEnv?: string;
  sslCa?: string;
  env?: NodeJS.ProcessEnv;
}

const INSECURE_PROD_SSL_MODES = new Set(['disable', 'allow', 'prefer', 'no-verify']);
const INSECURE_PROD_SSL_VALUES = new Set(['false', '0', 'no', 'off', 'no-verify']);
const TRUTHY_COMPAT_VALUES = new Set(['true', '1', 'yes']);
const OVERRIDING_SSL_QUERY_PARAMS = new Set([
  'ssl',
  'sslmode',
  'sslrootcert',
  'sslcert',
  'sslkey',
  'uselibpqcompat',
]);
const PEM_CERT_RE = /-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----/;

function getQueryParamsCaseInsensitive(parsedUrl: URL, targetName: string): string[] {
  const lower = targetName.toLowerCase();
  const values: string[] = [];
  for (const [k, v] of parsedUrl.searchParams.entries()) {
    if (k.toLowerCase() === lower) {
      values.push(v.trim());
    }
  }
  return values;
}

function stripOverridingSslParams(dsn: string): string {
  const sanitizedUrl = new URL(dsn);
  const keysToDelete: string[] = [];
  for (const key of sanitizedUrl.searchParams.keys()) {
    if (OVERRIDING_SSL_QUERY_PARAMS.has(key.toLowerCase())) {
      keysToDelete.push(key);
    }
  }
  for (const key of keysToDelete) {
    sanitizedUrl.searchParams.delete(key);
  }
  return sanitizedUrl.toString();
}

function readPemFileOrThrow(filePath: string, label: string): string {
  const resolvedPath = path.resolve(filePath);
  let pemContent = '';
  try {
    pemContent = fs.readFileSync(resolvedPath, 'utf8').trim();
  } catch {
    throw new PostgresConfigurationError(`${label} could not be read.`);
  }
  return pemContent;
}

function resolveTrustedCaPem(
  parsedUrl: URL,
  config: PostgresAdapterConfig | undefined,
  env: NodeJS.ProcessEnv
): string | undefined {
  const inlineCaRaw = (config?.sslCa ?? env.DATABASE_SSL_CA ?? '').trim();
  const caFileRaw = (env.DATABASE_SSL_CA_FILE ?? env.PGSSLROOTCERT ?? '').trim();
  const urlRootCerts = getQueryParamsCaseInsensitive(parsedUrl, 'sslrootcert');
  const urlRootCert = urlRootCerts.length > 0 ? urlRootCerts[urlRootCerts.length - 1] : '';

  if (inlineCaRaw) {
    const normalizedPem = inlineCaRaw.replace(/\\n/g, '\n').trim();
    if (!PEM_CERT_RE.test(normalizedPem)) {
      throw new PostgresConfigurationError(
        'Invalid DATABASE_SSL_CA PEM certificate format.'
      );
    }
    return normalizedPem;
  }

  const candidatePath = caFileRaw || (urlRootCert && urlRootCert.toLowerCase() !== 'system' ? urlRootCert : '');
  if (candidatePath) {
    const pemContent = readPemFileOrThrow(
      candidatePath,
      'PostgreSQL trusted CA certificate file'
    );
    if (!PEM_CERT_RE.test(pemContent)) {
      throw new PostgresConfigurationError(
        'PostgreSQL trusted CA certificate file does not contain a valid PEM certificate.'
      );
    }
    return pemContent;
  }

  return undefined;
}

function attachClientCertOptions(parsedUrl: URL, sslOpts: ConnectionOptions): ConnectionOptions {
  const certPaths = getQueryParamsCaseInsensitive(parsedUrl, 'sslcert');
  const keyPaths = getQueryParamsCaseInsensitive(parsedUrl, 'sslkey');
  const out: ConnectionOptions = { ...sslOpts };
  if (certPaths.length > 0 && certPaths[certPaths.length - 1]) {
    out.cert = readPemFileOrThrow(
      certPaths[certPaths.length - 1],
      'PostgreSQL client certificate file'
    );
  }
  if (keyPaths.length > 0 && keyPaths[keyPaths.length - 1]) {
    out.key = readPemFileOrThrow(
      keyPaths[keyPaths.length - 1],
      'PostgreSQL client key file'
    );
  }
  return out;
}

function resolvePostgresTlsConfig(
  parsedUrl: URL,
  config: PostgresAdapterConfig | undefined,
  env: NodeJS.ProcessEnv
): { sslConfig: ConnectionOptions | undefined; stripSslParams: boolean } {
  const isProd = (config?.nodeEnv ?? env.NODE_ENV) === 'production';
  const urlSslModes = getQueryParamsCaseInsensitive(parsedUrl, 'sslmode').map((v) => v.toLowerCase());
  const envSslMode = (env.PGSSLMODE ?? '').trim().toLowerCase();
  const effectiveSslModes = envSslMode ? [...urlSslModes, envSslMode] : urlSslModes;
  const urlSslValues = getQueryParamsCaseInsensitive(parsedUrl, 'ssl').map((v) => v.toLowerCase());
  const urlLibpqCompatValues = getQueryParamsCaseInsensitive(parsedUrl, 'uselibpqcompat').map((v) =>
    v.toLowerCase()
  );
  const rejectEnv = (env.DATABASE_SSL_REJECT_UNAUTHORIZED ?? '').trim().toLowerCase();
  const ca = resolveTrustedCaPem(parsedUrl, config, env);

  if (isProd) {
    if (envSslMode && INSECURE_PROD_SSL_MODES.has(envSslMode)) {
      throw new PostgresConfigurationError(
        `Production PostgreSQL connections must enforce TLS certificate verification; insecure PGSSLMODE (${envSslMode}) is not permitted.`
      );
    }
    if (effectiveSslModes.some((mode) => INSECURE_PROD_SSL_MODES.has(mode))) {
      throw new PostgresConfigurationError(
        'Production PostgreSQL connections must enforce TLS certificate verification; insecure sslmode is not permitted.'
      );
    }
    if (urlSslValues.some((val) => INSECURE_PROD_SSL_VALUES.has(val))) {
      throw new PostgresConfigurationError(
        'Production PostgreSQL connections must enforce TLS certificate verification; insecure ssl parameter is not permitted.'
      );
    }
    if (urlLibpqCompatValues.some((val) => TRUTHY_COMPAT_VALUES.has(val))) {
      throw new PostgresConfigurationError(
        'Production PostgreSQL connections must enforce TLS certificate verification; uselibpqcompat=true is not permitted.'
      );
    }
    if (rejectEnv === 'false' || rejectEnv === '0' || rejectEnv === 'no') {
      throw new PostgresConfigurationError(
        'Disabling PostgreSQL TLS certificate verification is not permitted in production.'
      );
    }
    const baseOpts: ConnectionOptions = ca
      ? { rejectUnauthorized: true, ca }
      : { rejectUnauthorized: true };
    return {
      sslConfig: attachClientCertOptions(parsedUrl, baseOpts),
      stripSslParams: true,
    };
  }

  if (ca) {
    return {
      sslConfig: attachClientCertOptions(parsedUrl, { rejectUnauthorized: true, ca }),
      stripSslParams: true,
    };
  }

  return { sslConfig: undefined, stripSslParams: false };
}

function createSanitizedPostgresError(err: unknown, prefix = ''): Error {
  const sanitizedDetail = sanitizePostgresError(err);
  const safeErr = new Error(prefix ? `${prefix}${sanitizedDetail}` : sanitizedDetail) as Error & {
    code?: string;
  };
  const safeCode = extractSafeErrorCode(err);
  if (safeCode !== undefined) {
    safeErr.code = safeCode;
  }
  const diagnostics = getSanitizedPgDiagnostics(err);
  if (safeCode !== undefined) {
    diagnostics.code = safeCode;
  }
  if (diagnostics.code || diagnostics.constraint || diagnostics.table || diagnostics.schema || diagnostics.detail) {
    Object.defineProperty(safeErr, PG_DIAGNOSTICS_SYMBOL, {
      value: diagnostics,
      enumerable: false,
      configurable: true,
    });
  }
  if (typeof safeErr.stack === 'string') {
    safeErr.stack = redactPostgresErrorText(safeErr.stack);
  }
  return safeErr;
}

function toDestroyError(err: unknown): Error {
  return err instanceof Error ? err : createSanitizedPostgresError(err);
}

export function resolvePostgresConnectionString(
  env: NodeJS.ProcessEnv = process.env
): string | null {
  const direct = (env.DATABASE_URL ?? '').trim();
  if (direct) {
    return direct;
  }

  const host = (env.PGHOST ?? '').trim();
  const database = (env.PGDATABASE ?? '').trim();
  if (!host || !database) {
    return null;
  }

  const rawPort = (env.PGPORT ?? '5432').trim();
  const parsedPort = Number(rawPort);
  if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
    throw new PostgresConfigurationError('Invalid PGPORT value; expected integer between 1 and 65535.');
  }

  const user = (env.PGUSER ?? '').trim();
  const password = env.PGPASSWORD ?? '';
  const auth =
    user
      ? `${encodeURIComponent(user)}${password ? `:${encodeURIComponent(password)}` : ''}@`
      : '';
  const formattedHost = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  const baseUri = `postgresql://${auth}${formattedHost}:${parsedPort}/${encodeURIComponent(database)}`;

  const queryParams = new URLSearchParams();
  const sslMode = (env.PGSSLMODE ?? '').trim();
  const sslRootCert = (env.PGSSLROOTCERT ?? '').trim();
  const sslCert = (env.PGSSLCERT ?? '').trim();
  const sslKey = (env.PGSSLKEY ?? '').trim();
  if (sslMode) queryParams.set('sslmode', sslMode);
  if (sslRootCert) queryParams.set('sslrootcert', sslRootCert);
  if (sslCert) queryParams.set('sslcert', sslCert);
  if (sslKey) queryParams.set('sslkey', sslKey);

  const qs = queryParams.toString();
  return qs ? `${baseUri}?${qs}` : baseUri;
}

export function isPostgresConfigured(
  env: NodeJS.ProcessEnv = process.env
): boolean {
  try {
    const resolved = resolvePostgresConnectionString(env);
    return Boolean(resolved && !resolved.includes('CHANGE_ME'));
  } catch {
    return false;
  }
}

export class PostgresNodeAdapter {
  private pool: Pool | null = null;
  private connectionString: string;
  private maxPoolSize: number;
  private idleTimeout: number;
  private connectionTimeout: number;
  private readonly sslConfig: ConnectionOptions | undefined;
  private activeOperations = 0;
  private idleWaiters: Array<() => void> = [];
  private closed = false;
  private closePromise: Promise<void> | null = null;

  constructor(config?: PostgresAdapterConfig) {
    const env = config?.env ?? process.env;
    const explicitDsn = (config?.connectionString ?? '').trim();
    const dsn = explicitDsn || (resolvePostgresConnectionString(env) ?? '');

    if (!dsn || dsn.includes('CHANGE_ME')) {
      throw new PostgresConfigurationError(
        'PostgreSQL backend requires DATABASE_URL or standard PGHOST/PGDATABASE connection parameters.'
      );
    }

    let parsed: URL;
    try {
      parsed = new URL(dsn);
      if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
        throw new PostgresConfigurationError(
          'Invalid DATABASE_URL scheme; expected postgresql:// or postgres://.'
        );
      }
    } catch (err) {
      if (err instanceof PostgresConfigurationError) {
        throw err;
      }
      throw new PostgresConfigurationError('Invalid DATABASE_URL format.');
    }

    const resolvedTls = resolvePostgresTlsConfig(parsed, config, env);
    this.sslConfig = resolvedTls.sslConfig;
    this.connectionString = resolvedTls.stripSslParams ? stripOverridingSslParams(dsn) : dsn;
    this.maxPoolSize = config?.max || 10;
    this.idleTimeout = config?.idleTimeoutMillis || 30000;
    this.connectionTimeout = config?.connectionTimeoutMillis || 10000;
  }

  public isAdapterClosed(): boolean {
    return this.closed;
  }

  public getActiveOperationCount(): number {
    return this.activeOperations;
  }

  private async runTrackedOperation<T>(operation: () => Promise<T>): Promise<T> {
    if (this.closed) {
      throw new PostgresAdapterClosedError();
    }
    this.activeOperations += 1;
    try {
      return await operation();
    } finally {
      this.activeOperations = Math.max(0, this.activeOperations - 1);
      if (this.activeOperations === 0 && this.idleWaiters.length > 0) {
        const waiters = this.idleWaiters.splice(0, this.idleWaiters.length);
        for (const resolve of waiters) resolve();
      }
    }
  }

  public getTlsStatus(): {
    tlsEnabled: boolean;
    rejectUnauthorized: boolean;
    hasCustomCa: boolean;
  } {
    if (!this.sslConfig) {
      return {
        tlsEnabled: false,
        rejectUnauthorized: false,
        hasCustomCa: false,
      };
    }
    return {
      tlsEnabled: true,
      rejectUnauthorized: this.sslConfig.rejectUnauthorized !== false,
      hasCustomCa: Boolean(this.sslConfig.ca),
    };
  }

  public getPool(): Pool {
    if (this.closed) {
      throw new PostgresAdapterClosedError();
    }
    if (!this.pool) {
      this.pool = new Pool({
        connectionString: this.connectionString,
        max: this.maxPoolSize,
        idleTimeoutMillis: this.idleTimeout,
        connectionTimeoutMillis: this.connectionTimeout,
        ssl: this.sslConfig,
      });

      this.pool.on('error', (err) => {
        console.error('Unexpected error on idle PostgreSQL client:', sanitizePostgresError(err));
      });
    }
    return this.pool;
  }

  public async query<T extends QueryResultRow = any>(
    text: string,
    params?: any[]
  ): Promise<QueryResult<T>> {
    return this.runTrackedOperation(async () => {
      const pool = this.getPool();
      try {
        return await pool.query<T>(text, params);
      } catch (err: any) {
        if (err instanceof PostgresAdapterClosedError) {
          throw err;
        }
        throw createSanitizedPostgresError(err, 'PostgreSQL Query Error: ');
      }
    });
  }

  public async readOnlyQuery<T extends QueryResultRow = any>(
    text: string,
    params?: any[]
  ): Promise<QueryResult<T>> {
    return this.runTrackedOperation(async () => {
      const pool = this.getPool();
      let client: PoolClient | undefined;
      let begun = false;
      let committed = false;
      let hasPrimaryError = false;
      let primaryError: unknown;
      let rollbackError: unknown;
      let released = false;

      try {
        client = await pool.connect();
        await client.query('BEGIN READ ONLY');
        begun = true;
        const res = await client.query<T>(text, params);
        await client.query('COMMIT');
        committed = true;
        return res;
      } catch (err: any) {
        hasPrimaryError = true;
        primaryError = err;
        if (client && begun && !committed) {
          try {
            await client.query('ROLLBACK');
          } catch (rbErr) {
            rollbackError = rbErr;
          }
        }
        if (err instanceof PostgresAdapterClosedError) {
          throw err;
        }
        throw createSanitizedPostgresError(err, 'PostgreSQL Read-Only Query Error: ');
      } finally {
        if (client && !released) {
          released = true;
          const destroyErr =
            rollbackError !== undefined
              ? toDestroyError(rollbackError)
              : hasPrimaryError && !begun
                ? toDestroyError(primaryError)
                : undefined;
          if (destroyErr) {
            client.release(destroyErr);
          } else {
            client.release();
          }
        }
      }
    });
  }

  public async transaction<T>(
    callback: (client: PoolClient) => Promise<T>
  ): Promise<T> {
    return this.runTrackedOperation(async () => {
      const pool = this.getPool();
      let client: PoolClient | undefined;
      let begun = false;
      let committed = false;
      let hasPrimaryError = false;
      let primaryError: unknown;
      let rollbackError: unknown;
      let released = false;

      try {
        client = await pool.connect();
        await client.query('BEGIN');
        begun = true;
        const result = await callback(client);
        await client.query('COMMIT');
        committed = true;
        return result;
      } catch (err: any) {
        hasPrimaryError = true;
        primaryError = err;
        if (client && begun && !committed) {
          try {
            await client.query('ROLLBACK');
          } catch (rbErr) {
            rollbackError = rbErr;
          }
        }
        if (isSafeDomainTransactionError(err)) {
          throw err;
        }
        throw createSanitizedPostgresError(err);
      } finally {
        if (client && !released) {
          released = true;
          const destroyErr =
            rollbackError !== undefined
              ? toDestroyError(rollbackError)
              : hasPrimaryError && !begun
                ? toDestroyError(primaryError)
                : undefined;
          if (destroyErr) {
            client.release(destroyErr);
          } else {
            client.release();
          }
        }
      }
    });
  }

  public async getStats(): Promise<Record<string, number>> {
    const tables = ['crawl_domains', 'crawl_urls', 'documents', 'crawl_runs', 'crawl_jobs', 'audit_logs'];
    const counts: Record<string, number> = {};
    for (const table of tables) {
      try {
        const res = await this.query(`SELECT count(*) AS cnt FROM public.${table};`);
        counts[table] = parseInt(res.rows[0]?.cnt || '0', 10);
      } catch {
        counts[table] = 0;
      }
    }
    return counts;
  }

  public async healthCheck(): Promise<boolean> {
    if (this.closed) {
      return false;
    }
    try {
      const res = await this.query('SELECT 1 AS health;');
      return res.rows[0]?.health === 1;
    } catch {
      return false;
    }
  }

  public async close(): Promise<void> {
    if (this.closePromise) {
      return this.closePromise;
    }
    this.closed = true;
    this.closePromise = (async () => {
      if (this.activeOperations > 0) {
        await new Promise<void>((resolve) => {
          this.idleWaiters.push(resolve);
        });
      }
      if (this.pool) {
        try {
          await this.pool.end();
        } catch {
          // Suppress shutdown errors
        }
        this.pool = null;
      }
    })();
    return this.closePromise;
  }
}

let globalPostgresAdapter: PostgresNodeAdapter | null = null;

export function getPostgresAdapter(): PostgresNodeAdapter {
  if (!globalPostgresAdapter) {
    globalPostgresAdapter = new PostgresNodeAdapter();
  }
  return globalPostgresAdapter;
}

export async function closeGlobalPostgresAdapter(): Promise<void> {
  const adapter = globalPostgresAdapter;
  globalPostgresAdapter = null;
  if (adapter) {
    await adapter.close();
  }
}
