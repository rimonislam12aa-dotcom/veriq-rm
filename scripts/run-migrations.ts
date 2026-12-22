import fs from 'node:fs';
import path from 'node:path';
import {
  PostgresConfigurationError,
  PostgresNodeAdapter,
  resolvePostgresConnectionString,
} from '../server/postgresAdapter.js';
import { redactSensitiveText } from '../server/redaction.js';

const REQUIRED_VERSIONS = ['001', '002', '003', '004', '005'] as const;

export const MIGRATION_CONFIRM_ENV = 'VERIQ_MIGRATION_CONFIRM';
export const MIGRATION_CONFIRM_VALUE = 'RUN_MIGRATIONS';
export const MIGRATION_ALLOWED_HOST_ENV = 'VERIQ_MIGRATION_ALLOWED_HOST';
export const MIGRATION_BLOCKED_HOSTS_ENV = 'VERIQ_MIGRATION_BLOCKED_HOSTS';
export const MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV = 'VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID';
export const MIGRATION_EXPECTED_NEON_BRANCH_ID_ENV = 'VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID';

const PROD_HOST_TOKEN_RE = /(?:^|[.\-_])(prod|production)(?:$|[.\-_])/i;
const DNS_HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/;
const FORBIDDEN_DSN_QUERY_PARAMS = new Set(['host', 'hostaddr', 'service']);
const INSECURE_SSL_MODES = new Set(['disable', 'allow', 'prefer', 'no-verify']);
const CONTROL_OR_SPACE_RE = /[\s\x00-\x1f\x7f]/;

export class MigrationSafetyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MigrationSafetyError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface ValidatedMigrationTarget {
  connectionString: string;
  hostname: string;
  allowedHostname: string;
  databaseName: string;
}

export interface DatabaseIdentity {
  databaseName: string;
  schemaName: string | null;
  databaseUser: string | null;
  neonProjectId: string | null;
  neonBranchId: string | null;
}

export interface StaticMigrationCheckResult {
  version: string;
  filename: string;
  passed: boolean;
  issues: string[];
}

function normalizeBareHostname(raw: string, label: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    throw new MigrationSafetyError(`${label} is missing or empty.`);
  }
  if (/change_me/i.test(trimmed)) {
    throw new MigrationSafetyError(`${label} contains a placeholder value.`);
  }
  if (CONTROL_OR_SPACE_RE.test(trimmed)) {
    throw new MigrationSafetyError(`${label} must not contain whitespace or control characters.`);
  }
  if (
    trimmed.includes('://') ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    trimmed.includes('@') ||
    trimmed.includes('?') ||
    trimmed.includes('#') ||
    trimmed.includes('*') ||
    trimmed.includes(',')
  ) {
    throw new MigrationSafetyError(
      `${label} must be a single bare hostname (no scheme, path, port, wildcard, list, or credentials).`
    );
  }
  if (trimmed.endsWith('..')) {
    throw new MigrationSafetyError(`${label} is malformed.`);
  }
  const withoutTrailingDot = trimmed.endsWith('.') ? trimmed.slice(0, -1) : trimmed;

  // Handle bracketed IPv6 literal if supplied
  if (withoutTrailingDot.startsWith('[') && withoutTrailingDot.endsWith(']')) {
    const inner = withoutTrailingDot.slice(1, -1);
    if (!inner || !/^[0-9a-f:.]+$/i.test(inner)) {
      throw new MigrationSafetyError(`${label} contains a malformed IPv6 hostname.`);
    }
    return inner;
  }

  if (withoutTrailingDot.includes(':')) {
    throw new MigrationSafetyError(`${label} must not include a port number or unbracketed colon.`);
  }

  if (!DNS_HOSTNAME_RE.test(withoutTrailingDot)) {
    throw new MigrationSafetyError(`${label} is not a valid hostname.`);
  }
  return withoutTrailingDot;
}

function parseBlockedHosts(env: NodeJS.ProcessEnv): Set<string> {
  const raw = (env[MIGRATION_BLOCKED_HOSTS_ENV] ?? '').trim();
  const blocked = new Set<string>();
  if (!raw) {
    return blocked;
  }
  for (const part of raw.split(',')) {
    const candidate = part.trim();
    if (!candidate) continue;
    blocked.add(normalizeBareHostname(candidate, MIGRATION_BLOCKED_HOSTS_ENV));
  }
  return blocked;
}

function extractSafeHostnameFromUrl(parsed: URL): string {
  const rawHost = (parsed.hostname ?? '').trim().toLowerCase();
  if (!rawHost) {
    throw new MigrationSafetyError('DATABASE_URL is missing a hostname.');
  }
  if (rawHost.startsWith('[') && rawHost.endsWith(']')) {
    const inner = rawHost.slice(1, -1);
    if (!inner || !/^[0-9a-f:.]+$/i.test(inner)) {
      throw new MigrationSafetyError('DATABASE_URL contains a malformed IPv6 hostname.');
    }
    return inner;
  }
  if (rawHost.endsWith('..')) {
    throw new MigrationSafetyError('DATABASE_URL contains a malformed hostname.');
  }
  const normalized = rawHost.endsWith('.') ? rawHost.slice(0, -1) : rawHost;
  if (!DNS_HOSTNAME_RE.test(normalized)) {
    throw new MigrationSafetyError('DATABASE_URL contains an invalid hostname.');
  }
  return normalized;
}

function isProductionDesignatedHost(hostname: string, blockedHosts: Set<string>): boolean {
  return blockedHosts.has(hostname) || PROD_HOST_TOKEN_RE.test(hostname);
}

export function validateMigrationTarget(
  env: NodeJS.ProcessEnv = process.env
): ValidatedMigrationTarget {
  const dsn = resolvePostgresConnectionString(env);
  if (!dsn || /change_me/i.test(dsn)) {
    throw new PostgresConfigurationError(
      'PostgreSQL connection is not configured. Set DATABASE_URL or standard PGHOST/PGPORT/PGDATABASE/PGUSER/PGPASSWORD/PGSSLMODE variables.'
    );
  }

  const confirmValue = (env[MIGRATION_CONFIRM_ENV] ?? '').trim();
  if (confirmValue !== MIGRATION_CONFIRM_VALUE) {
    throw new MigrationSafetyError(
      `Migration execution blocked: set ${MIGRATION_CONFIRM_ENV}=${MIGRATION_CONFIRM_VALUE} to explicitly authorize running migrations.`
    );
  }

  const rawAllowedHost = env[MIGRATION_ALLOWED_HOST_ENV] ?? '';
  if (!rawAllowedHost.trim()) {
    throw new MigrationSafetyError(
      `Migration execution blocked: ${MIGRATION_ALLOWED_HOST_ENV} must be set to the explicitly approved Test Database hostname.`
    );
  }
  const allowedHostname = normalizeBareHostname(rawAllowedHost, MIGRATION_ALLOWED_HOST_ENV);
  const blockedHosts = parseBlockedHosts(env);

  if (isProductionDesignatedHost(allowedHostname, blockedHosts)) {
    throw new MigrationSafetyError(
      `Migration execution blocked: ${MIGRATION_ALLOWED_HOST_ENV} ("${allowedHostname}") is designated as a Production/blocked database target.`
    );
  }

  const rawDirectDsn = env.DATABASE_URL;
  if (typeof rawDirectDsn === 'string' && /[\r\n\t\x00-\x1f\x7f]/.test(rawDirectDsn)) {
    throw new MigrationSafetyError('DATABASE_URL is malformed (contains whitespace or control characters).');
  }

  if (CONTROL_OR_SPACE_RE.test(dsn)) {
    throw new MigrationSafetyError('DATABASE_URL is malformed (contains whitespace or control characters).');
  }

  let parsed: URL;
  try {
    parsed = new URL(dsn);
  } catch {
    throw new MigrationSafetyError('DATABASE_URL is malformed and could not be parsed.');
  }

  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new MigrationSafetyError(
      'DATABASE_URL scheme is invalid; expected postgresql:// or postgres://.'
    );
  }

  for (const [key, value] of parsed.searchParams.entries()) {
    const lowerKey = key.toLowerCase();
    if (FORBIDDEN_DSN_QUERY_PARAMS.has(lowerKey)) {
      throw new MigrationSafetyError(
        `DATABASE_URL must not contain the "${lowerKey}" query parameter (host override is forbidden).`
      );
    }
    if (lowerKey === 'sslmode' && INSECURE_SSL_MODES.has(value.trim().toLowerCase())) {
      throw new MigrationSafetyError(
        `Migration execution blocked: insecure sslmode "${value.trim().toLowerCase()}" is not permitted.`
      );
    }
  }

  const envSslMode = (env.PGSSLMODE ?? '').trim().toLowerCase();
  if (envSslMode && INSECURE_SSL_MODES.has(envSslMode)) {
    throw new MigrationSafetyError(
      `Migration execution blocked: insecure PGSSLMODE "${envSslMode}" is not permitted.`
    );
  }

  const hostname = extractSafeHostnameFromUrl(parsed);

  const rawPath = (parsed.pathname ?? '').replace(/^\/+/, '');
  if (!rawPath) {
    throw new MigrationSafetyError('DATABASE_URL is malformed (missing or invalid database name).');
  }

  let databaseName: string;
  try {
    databaseName = decodeURIComponent(rawPath);
  } catch {
    throw new MigrationSafetyError(
      'DATABASE_URL is malformed (invalid percent-encoding in database name).'
    );
  }

  if (
    !databaseName ||
    databaseName !== databaseName.trim() ||
    databaseName.includes('/') ||
    databaseName.includes('\\') ||
    /[\x00-\x1f\x7f]/.test(databaseName)
  ) {
    throw new MigrationSafetyError('DATABASE_URL is malformed (missing or invalid database name).');
  }

  if (isProductionDesignatedHost(hostname, blockedHosts)) {
    throw new MigrationSafetyError(
      `Migration execution blocked: target hostname "${hostname}" is designated as a Production/blocked database.`
    );
  }

  if (hostname !== allowedHostname) {
    throw new MigrationSafetyError(
      `Migration execution blocked: target hostname "${hostname}" does not match ${MIGRATION_ALLOWED_HOST_ENV} ("${allowedHostname}").`
    );
  }

  return {
    connectionString: dsn,
    hostname,
    allowedHostname,
    databaseName,
  };
}

export async function verifyConnectedDatabaseIdentity(
  client: { query: (sql: string) => Promise<{ rows?: Array<Record<string, unknown>> }> },
  target: ValidatedMigrationTarget,
  env: NodeJS.ProcessEnv = process.env
): Promise<DatabaseIdentity> {
  let rows: Array<Record<string, unknown>> | undefined;
  try {
    const res = await client.query(
      "SELECT current_database() AS db_name, current_schema() AS schema_name, current_user AS db_user, current_setting('neon.project_id', true) AS neon_project_id, current_setting('neon.branch_id', true) AS neon_branch_id;"
    );
    rows = res?.rows;
  } catch {
    throw new MigrationSafetyError(
      'Migration execution blocked: unable to verify connected database identity.'
    );
  }

  const row = rows && rows.length > 0 ? rows[0] : null;
  const dbName = typeof row?.db_name === 'string' ? row.db_name.trim() : '';
  const schemaName = typeof row?.schema_name === 'string' ? row.schema_name.trim() : null;
  const databaseUser = typeof row?.db_user === 'string' ? row.db_user.trim() : null;
  const neonProjectId =
    typeof row?.neon_project_id === 'string' && row.neon_project_id.trim()
      ? row.neon_project_id.trim()
      : null;
  const neonBranchId =
    typeof row?.neon_branch_id === 'string' && row.neon_branch_id.trim()
      ? row.neon_branch_id.trim()
      : null;

  if (!dbName) {
    throw new MigrationSafetyError(
      'Migration execution blocked: connected database identity is unavailable (current_database() missing).'
    );
  }

  if (dbName !== target.databaseName) {
    throw new MigrationSafetyError(
      `Migration execution blocked: connected database "${dbName}" does not match expected target database "${target.databaseName}".`
    );
  }

  if (schemaName && schemaName !== 'public') {
    throw new MigrationSafetyError(
      `Migration execution blocked: connected default schema "${schemaName}" is not "public".`
    );
  }

  const expectedProjectId = (env[MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV] ?? '').trim();
  if (expectedProjectId) {
    if (!neonProjectId) {
      throw new MigrationSafetyError(
        `Migration execution blocked: ${MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV} is configured, but server did not report neon.project_id.`
      );
    }
    if (neonProjectId !== expectedProjectId) {
      throw new MigrationSafetyError(
        `Migration execution blocked: connected Neon project ID does not match ${MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV}.`
      );
    }
  }

  const expectedBranchId = (env[MIGRATION_EXPECTED_NEON_BRANCH_ID_ENV] ?? '').trim();
  if (expectedBranchId) {
    if (!neonBranchId) {
      throw new MigrationSafetyError(
        `Migration execution blocked: ${MIGRATION_EXPECTED_NEON_BRANCH_ID_ENV} is configured, but server did not report neon.branch_id.`
      );
    }
    if (neonBranchId !== expectedBranchId) {
      throw new MigrationSafetyError(
        `Migration execution blocked: connected Neon branch ID does not match ${MIGRATION_EXPECTED_NEON_BRANCH_ID_ENV}.`
      );
    }
  }

  return {
    databaseName: dbName,
    schemaName,
    databaseUser,
    neonProjectId,
    neonBranchId,
  };
}

export interface DiscoveredMigration {
  version: string;
  filename: string;
  fullPath: string;
}

export function discoverMigrations(
  migrationsDir = path.resolve(process.cwd(), 'db/migrations')
): DiscoveredMigration[] {
  if (!fs.existsSync(migrationsDir)) {
    throw new Error('Migrations directory db/migrations does not exist.');
  }

  const entries = fs
    .readdirSync(migrationsDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && /^\d+_.*\.sql$/i.test(entry.name))
    .map((entry) => entry.name)
    .sort((a, b) => a.localeCompare(b, 'en'));

  const migrations = entries.map((filename) => {
    const match = filename.match(/^(\d+)_/);
    return {
      version: match ? match[1] : filename,
      filename,
      fullPath: path.join(migrationsDir, filename),
    };
  });

  const foundVersions = new Set(migrations.map((m) => m.version));
  for (const required of REQUIRED_VERSIONS) {
    if (!foundVersions.has(required)) {
      throw new Error(`Missing required migration version: ${required}`);
    }
  }

  return migrations;
}

export function runStaticMigrationChecks(
  migrations: DiscoveredMigration[]
): StaticMigrationCheckResult[] {
  return migrations.map((mig) => {
    const issues: string[] = [];
    const sql = fs.readFileSync(mig.fullPath, 'utf8');
    if (!sql.trim()) {
      issues.push('SQL file is empty');
    }
    if (!/^\s*BEGIN\s*;/im.test(sql) || !/^\s*COMMIT\s*;/im.test(sql)) {
      issues.push('Missing explicit BEGIN;/COMMIT; transaction wrapper');
    }
    if (!/pg_advisory_xact_lock\s*\(/i.test(sql)) {
      issues.push('Missing pg_advisory_xact_lock serialization');
    }
    if (/^\s*\\[a-z]/im.test(sql)) {
      issues.push('Contains psql meta-command');
    }
    if (/\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\b/i.test(sql)) {
      issues.push('Contains non-transactional CREATE INDEX CONCURRENTLY');
    }
    if (/\bDROP\s+TABLE\b/i.test(sql)) {
      issues.push('Contains DROP TABLE');
    }
    if (/\bTRUNCATE\b/i.test(sql)) {
      issues.push('Contains TRUNCATE');
    }
    return {
      version: mig.version,
      filename: mig.filename,
      passed: issues.length === 0,
      issues,
    };
  });
}

export async function runMigrations(options?: {
  dryRun?: boolean;
  migrationsDir?: string;
  env?: NodeJS.ProcessEnv;
  adapter?: PostgresNodeAdapter;
}): Promise<{
  applied: string[];
  skipped: string[];
  total: number;
  dryRun: boolean;
  staticChecks?: StaticMigrationCheckResult[];
}> {
  const dryRun = Boolean(options?.dryRun);
  const env = options?.env ?? process.env;
  const migrations = discoverMigrations(options?.migrationsDir);

  if (dryRun) {
    const staticChecks = runStaticMigrationChecks(migrations);
    return {
      applied: [],
      skipped: [],
      total: migrations.length,
      dryRun: true,
      staticChecks,
    };
  }

  // Fail-closed target hostname & authorization guard BEFORE opening any connection
  const target = validateMigrationTarget(env);

  let adapter = options?.adapter;
  let ownsAdapter = false;

  if (!adapter) {
    adapter = new PostgresNodeAdapter({ connectionString: target.connectionString, env });
    ownsAdapter = true;
  }

  const pool = adapter.getPool();
  const client = await pool.connect();
  const applied: string[] = [];
  const skipped: string[] = [];
  let activeMigration = false;
  let rollbackError: unknown;

  try {
    // Independently confirm server-side database identity before any schema query or migration
    await verifyConnectedDatabaseIdentity(client, target, env);

    const tableCheck = await client.query<{ tbl: string | null }>(
      "SELECT to_regclass('public.schema_migrations')::text AS tbl;"
    );
    const existingVersions = new Set<string>();
    if (tableCheck.rows[0]?.tbl) {
      const rows = await client.query<{ version: string }>(
        'SELECT version FROM public.schema_migrations ORDER BY version ASC;'
      );
      for (const row of rows.rows) {
        existingVersions.add(String(row.version).trim());
      }
    }

    for (const mig of migrations) {
      if (existingVersions.has(mig.version)) {
        skipped.push(mig.filename);
        continue;
      }
      const sql = fs.readFileSync(mig.fullPath, 'utf8');
      activeMigration = true;
      await client.query(sql);
      activeMigration = false;
      applied.push(mig.filename);
    }

    const verifyRows = await client.query<{ version: string }>(
      'SELECT version FROM public.schema_migrations ORDER BY version ASC;'
    );
    const finalVersions = new Set(verifyRows.rows.map((r) => String(r.version).trim()));
    for (const required of REQUIRED_VERSIONS) {
      if (!finalVersions.has(required)) {
        throw new Error(
          `Migration verification failed: version ${required} is missing from public.schema_migrations.`
        );
      }
    }

    return {
      applied,
      skipped,
      total: migrations.length,
      dryRun: false,
    };
  } catch (err) {
    if (activeMigration) {
      try {
        await client.query('ROLLBACK;');
      } catch (rbErr) {
        rollbackError = rbErr;
      }
    }
    throw err;
  } finally {
    if (rollbackError !== undefined) {
      const destroyErr =
        rollbackError instanceof Error
          ? rollbackError
          : new Error('Migration rollback failed.');
      client.release(destroyErr);
    } else {
      client.release();
    }
    if (ownsAdapter) {
      await adapter.close();
    }
  }
}

async function main() {
  const args = new Set(process.argv.slice(2));
  const dryRun = args.has('--dry-run');
  const migrations = discoverMigrations();

  if (dryRun) {
    const staticChecks = runStaticMigrationChecks(migrations);
    console.log('VERIQ PostgreSQL migrations (dry-run — no database connection opened):');
    for (const check of staticChecks) {
      const statusLabel = check.passed ? 'STATIC_OK' : `STATIC_WARN(${check.issues.join('; ')})`;
      console.log(`  - ${check.version}: db/migrations/${check.filename} [${statusLabel}]`);
    }
    if (staticChecks.some((c) => !c.passed)) {
      process.exitCode = 1;
    }
    return;
  }

  const target = validateMigrationTarget(process.env);
  console.log(
    `Running ${migrations.length} VERIQ PostgreSQL migrations on approved target host "${target.hostname}"...`
  );
  const result = await runMigrations({ dryRun: false, env: process.env });
  if (result.skipped.length > 0) {
    console.log(`Skipped already applied (${result.skipped.length}): ${result.skipped.join(', ')}`);
  }
  if (result.applied.length > 0) {
    console.log(`Applied (${result.applied.length}): ${result.applied.join(', ')}`);
  } else {
    console.log('Database schema is already up to date (0 new migrations applied).');
  }
  console.log('Verified public.schema_migrations contains versions 001..005.');
}

const isDirectEntry =
  typeof process.argv[1] === 'string' &&
  path.basename(process.argv[1]).startsWith('run-migrations');

if (isDirectEntry) {
  main().catch((err: unknown) => {
    const rawMsg = err instanceof Error ? err.message : 'Migration failed.';
    console.error(redactSensitiveText(rawMsg));
    process.exit(1);
  });
}
