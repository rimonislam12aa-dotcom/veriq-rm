import fs from 'node:fs';
import path from 'node:path';
import type { PoolClient } from 'pg';
import {
  PostgresConfigurationError,
  PostgresNodeAdapter,
  resolvePostgresConnectionString,
} from '../server/postgresAdapter.js';
import { redactSensitiveText } from '../server/redaction.js';

export const REQUIRED_VERSIONS = [
  '001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011', '012', '013',
  '015', '016', '017', '018', '019',
] as const;

/**
 * Atomic, idempotent, fail-closed prerequisite guard executed immediately before
 * Migration 013 ONLY when Migration 011 is already recorded in schema_migrations.
 * Repairs schema drift where an earlier revision of Migration 011 created
 * public.api_credentials without UNIQUE (organization_id, id), preventing
 * SQLSTATE 42830 without modifying immutable migrations 001..015 or deleting data.
 */
export const PRE_013_API_CREDENTIALS_UNIQUE_GUARD_SQL = `
BEGIN;

SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('veriq_schema_migrations', 0));

DO $$
DECLARE
  v_bad_col TEXT;
  v_pk_cols NAME[];
  v_pk_valid BOOLEAN;
  v_uq_name TEXT;
  v_uq_valid BOOLEAN;
  v_uq_idx_valid BOOLEAN;
  v_reusable_idx TEXT;
  v_name_conflict BOOLEAN;
  v_cred_null_count BIGINT;
  v_cred_dup_count BIGINT;
BEGIN
  IF pg_catalog.to_regclass('public.api_credentials') IS NULL
     OR pg_catalog.to_regclass('public.api_consumers') IS NULL THEN
    RAISE EXCEPTION
      'Pre-013 prerequisite check failed: public.api_credentials or public.api_consumers is missing.';
  END IF;

  SELECT pg_catalog.string_agg(req.label, ', ' ORDER BY req.label)
    INTO v_bad_col
  FROM (
    VALUES
      ('api_credentials.id uuid NOT NULL', 'api_credentials', 'id'),
      ('api_credentials.organization_id uuid NOT NULL', 'api_credentials', 'organization_id'),
      ('api_consumers.id uuid NOT NULL', 'api_consumers', 'id'),
      ('api_consumers.organization_id uuid NOT NULL', 'api_consumers', 'organization_id')
  ) AS req(label, relname, colname)
  WHERE NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_attribute a
    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relname = req.relname
      AND a.attname = req.colname
      AND a.attnum > 0
      AND NOT a.attisdropped
      AND pg_catalog.format_type(a.atttypid, a.atttypmod) = 'uuid'
      AND a.attnotnull
  );

  IF v_bad_col IS NOT NULL THEN
    RAISE EXCEPTION
      'Pre-013 prerequisite check failed — missing or incompatible column(s): %.',
      v_bad_col;
  END IF;

  SELECT
    pg_catalog.array_agg(att.attname ORDER BY u.ord),
    bool_and(con.convalidated AND COALESCE(idx.indisvalid AND idx.indisready AND idx.indislive, false))
  INTO v_pk_cols, v_pk_valid
  FROM pg_catalog.pg_constraint con
  JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
  JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
  LEFT JOIN pg_catalog.pg_index idx ON idx.indexrelid = con.conindid
  JOIN LATERAL pg_catalog.unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord) ON true
  JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
  WHERE nsp.nspname = 'public'
    AND rel.relname = 'api_credentials'
    AND con.contype = 'p'
  GROUP BY con.oid;

  IF v_pk_cols IS DISTINCT FROM ARRAY['id']::NAME[] OR NOT COALESCE(v_pk_valid, false) THEN
    RAISE EXCEPTION
      'Pre-013 prerequisite check failed: public.api_credentials must have a valid PRIMARY KEY on (id) (observed cols=%, valid=%).',
      v_pk_cols, v_pk_valid;
  END IF;

  -- Verify public.api_consumers(organization_id, id) UNIQUE/PK prerequisite (read-only, fail-closed)
  v_uq_name := NULL;
  SELECT con.conname,
         con.convalidated,
         COALESCE(
           idx.indisvalid AND idx.indisready AND idx.indislive
           AND idx.indpred IS NULL AND idx.indexprs IS NULL,
           false
         )
    INTO v_uq_name, v_uq_valid, v_uq_idx_valid
  FROM pg_catalog.pg_constraint con
  JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
  JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
  LEFT JOIN pg_catalog.pg_index idx ON idx.indexrelid = con.conindid
  WHERE nsp.nspname = 'public'
    AND rel.relname = 'api_consumers'
    AND con.contype IN ('p', 'u')
    AND con.condeferrable = false
    AND (
      SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
      FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
      JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
    ) = ARRAY['organization_id', 'id']::NAME[]
  ORDER BY (con.conname = 'uq_api_consumers_org_id') DESC, con.conname ASC
  LIMIT 1;

  IF v_uq_name IS NULL OR NOT COALESCE(v_uq_valid, false) OR NOT COALESCE(v_uq_idx_valid, false) THEN
    RAISE EXCEPTION
      'Pre-013 prerequisite check failed: public.api_consumers lacks a valid non-partial UNIQUE/PK constraint on ordered (organization_id, id) (found=%, validated=%, idx_ok=%).',
      v_uq_name, v_uq_valid, v_uq_idx_valid;
  END IF;

  -- Ensure public.api_credentials(organization_id, id) UNIQUE/PK exists without duplicating constraints/indexes
  v_uq_name := NULL;
  SELECT con.conname,
         con.convalidated,
         COALESCE(
           idx.indisvalid AND idx.indisready AND idx.indislive
           AND idx.indpred IS NULL AND idx.indexprs IS NULL,
           false
         )
    INTO v_uq_name, v_uq_valid, v_uq_idx_valid
  FROM pg_catalog.pg_constraint con
  JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
  JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
  LEFT JOIN pg_catalog.pg_index idx ON idx.indexrelid = con.conindid
  WHERE nsp.nspname = 'public'
    AND rel.relname = 'api_credentials'
    AND con.contype IN ('p', 'u')
    AND con.condeferrable = false
    AND (
      SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
      FROM pg_catalog.unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
      JOIN pg_catalog.pg_attribute att ON att.attrelid = rel.oid AND att.attnum = u.attnum
    ) = ARRAY['organization_id', 'id']::NAME[]
  ORDER BY (con.conname = 'uq_api_credentials_org_id') DESC, con.conname ASC
  LIMIT 1;

  IF v_uq_name IS NOT NULL THEN
    IF NOT COALESCE(v_uq_valid, false) OR NOT COALESCE(v_uq_idx_valid, false) THEN
      RAISE EXCEPTION
        'Pre-013 prerequisite check failed: existing constraint "%" on public.api_credentials(organization_id, id) is invalid or backed by an unusable index.',
        v_uq_name;
    END IF;
    RAISE NOTICE 'Pre-013 check OK: public.api_credentials(organization_id, id) already enforced by "%".', v_uq_name;
    RETURN;
  END IF;

  SELECT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint con
    WHERE con.conrelid = 'public.api_credentials'::regclass
      AND con.conname = 'uq_api_credentials_org_id'
  ) INTO v_name_conflict;

  IF v_name_conflict THEN
    RAISE EXCEPTION
      'Pre-013 prerequisite check failed: constraint name uq_api_credentials_org_id already exists with an incompatible definition.';
  END IF;

  SELECT COUNT(*)
    INTO v_cred_null_count
  FROM public.api_credentials
  WHERE organization_id IS NULL OR id IS NULL;

  IF v_cred_null_count > 0 THEN
    RAISE EXCEPTION
      'Pre-013 prerequisite check failed: % public.api_credentials row(s) have NULL organization_id or id.',
      v_cred_null_count;
  END IF;

  SELECT COUNT(*)
    INTO v_cred_dup_count
  FROM (
    SELECT organization_id, id
    FROM public.api_credentials
    GROUP BY organization_id, id
    HAVING COUNT(*) > 1
  ) dup;

  IF v_cred_dup_count > 0 THEN
    RAISE EXCEPTION
      'Pre-013 prerequisite check failed: % duplicate (organization_id, id) pair(s) in public.api_credentials.',
      v_cred_dup_count;
  END IF;

  SELECT idx_cls.relname
    INTO v_reusable_idx
  FROM pg_catalog.pg_index idx
  JOIN pg_catalog.pg_class tbl ON tbl.oid = idx.indrelid
  JOIN pg_catalog.pg_namespace nsp ON nsp.oid = tbl.relnamespace
  JOIN pg_catalog.pg_class idx_cls ON idx_cls.oid = idx.indexrelid
  JOIN pg_catalog.pg_am am ON am.oid = idx_cls.relam
  WHERE nsp.nspname = 'public'
    AND tbl.relname = 'api_credentials'
    AND idx.indisunique = true
    AND idx.indisvalid = true
    AND idx.indisready = true
    AND idx.indislive = true
    AND idx.indpred IS NULL
    AND idx.indexprs IS NULL
    AND am.amname = 'btree'
    AND idx.indnatts = 2
    AND idx.indnkeyatts = 2
    AND idx.indoption[0] = 0
    AND idx.indoption[1] = 0
    AND idx.indcollation[0] = 0
    AND idx.indcollation[1] = 0
    AND NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_constraint con
      WHERE con.conindid = idx.indexrelid
    )
    AND (
      SELECT pg_catalog.array_agg(att.attname ORDER BY u.ord)
      FROM pg_catalog.unnest(idx.indkey::SMALLINT[]) WITH ORDINALITY AS u(attnum, ord)
      JOIN pg_catalog.pg_attribute att ON att.attrelid = tbl.oid AND att.attnum = u.attnum
    ) = ARRAY['organization_id', 'id']::NAME[]
  ORDER BY (idx_cls.relname = 'uq_api_credentials_org_id') DESC, idx_cls.relname ASC
  LIMIT 1;

  IF v_reusable_idx IS NOT NULL THEN
    EXECUTE pg_catalog.format(
      'ALTER TABLE public.api_credentials ADD CONSTRAINT uq_api_credentials_org_id UNIQUE USING INDEX %I',
      v_reusable_idx
    );
    RAISE NOTICE 'Pre-013 guard promoted existing unique index "%" to uq_api_credentials_org_id.', v_reusable_idx;
  ELSE
    IF EXISTS (
      SELECT 1
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public'
        AND c.relname = 'uq_api_credentials_org_id'
    ) THEN
      RAISE EXCEPTION
        'Pre-013 prerequisite check failed: public.uq_api_credentials_org_id already exists but is ineligible for UNIQUE USING INDEX.';
    END IF;

    ALTER TABLE public.api_credentials
      ADD CONSTRAINT uq_api_credentials_org_id UNIQUE (organization_id, id);
    RAISE NOTICE 'Pre-013 guard added uq_api_credentials_org_id UNIQUE (organization_id, id) on public.api_credentials.';
  END IF;
END
$$;

COMMIT;
`.trim();

export const MIGRATION_CONFIRM_ENV = 'VERIQ_MIGRATION_CONFIRM';
export const MIGRATION_CONFIRM_VALUE = 'RUN_MIGRATIONS';
export const MIGRATION_ALLOWED_HOST_ENV = 'VERIQ_MIGRATION_ALLOWED_HOST';
export const MIGRATION_BLOCKED_HOSTS_ENV = 'VERIQ_MIGRATION_BLOCKED_HOSTS';
export const MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV = 'VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID';
export const MIGRATION_EXPECTED_NEON_BRANCH_ID_ENV = 'VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID';
export const MIGRATION_LOCK_TIMEOUT_MS_ENV = 'VERIQ_MIGRATION_LOCK_TIMEOUT_MS';
export const MIGRATION_STATEMENT_TIMEOUT_MS_ENV = 'VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS';

const MAX_LOCK_TIMEOUT_MS = 300_000;
const MAX_STATEMENT_TIMEOUT_MS = 3_600_000;
const POSITIVE_INT_RE = /^\d+$/;
const PG_SQLSTATE_RE = /^[0-9A-Z]{5}$/;

const PROD_HOST_TOKEN_RE = /(?:^|[.\-_])(prod|production)(?:$|[.\-_])/i;
const NEON_POOLER_HOST_RE = /(?:^|[.-])pooler\./i;
const DNS_HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/;
const FORBIDDEN_DSN_QUERY_PARAMS = new Set(['host', 'hostaddr', 'service']);
const INSECURE_SSL_MODES = new Set(['disable', 'allow', 'prefer', 'no-verify']);
const INSECURE_SSL_VALUES = new Set(['false', '0', 'no', 'off', 'no-verify']);
const TRUTHY_COMPAT_VALUES = new Set(['true', '1', 'yes']);
const REQUIRED_SSL_MODE = 'verify-full';
const CONTROL_OR_SPACE_RE = /[\s\x00-\x1f\x7f]/;

export class MigrationSafetyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MigrationSafetyError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export type MigrationRollbackStatus = 'ok' | 'failed' | 'not_needed';

export class MigrationExecutionError extends Error {
  readonly version: string;
  readonly filename: string;
  readonly rollbackStatus: MigrationRollbackStatus;
  readonly sqlState: string | null;

  constructor(params: {
    version: string;
    filename: string;
    rollbackStatus: MigrationRollbackStatus;
    sqlState: string | null;
    causeMessage: string;
    rollbackErrorMessage?: string | null;
  }) {
    const safeCause = redactSensitiveText(params.causeMessage || 'Unknown migration error.');
    const sqlStateTag = params.sqlState ? `, sqlstate=${params.sqlState}` : '';
    const rbSuffix = params.rollbackErrorMessage
      ? ` (rollback error: ${redactSensitiveText(params.rollbackErrorMessage)})`
      : '';
    super(
      `Migration ${params.version} (${params.filename}) failed [rollback=${params.rollbackStatus}${sqlStateTag}]: ${safeCause}${rbSuffix}`
    );
    this.name = 'MigrationExecutionError';
    this.version = params.version;
    this.filename = params.filename;
    this.rollbackStatus = params.rollbackStatus;
    this.sqlState = params.sqlState;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface MigrationExecutionTimeouts {
  lockTimeoutMs: number;
  statementTimeoutMs: number;
}

function parseRequiredTimeoutMs(
  env: NodeJS.ProcessEnv,
  envName: string,
  maxMs: number
): number {
  const raw = env[envName];
  if (raw === undefined || raw.trim() === '') {
    throw new MigrationSafetyError(
      `Migration execution blocked: ${envName} must be set to a positive safe integer in milliseconds (1..${maxMs}).`
    );
  }
  const trimmed = raw.trim();
  if (!POSITIVE_INT_RE.test(trimmed)) {
    throw new MigrationSafetyError(
      `Migration execution blocked: ${envName} must be a positive safe integer in milliseconds (1..${maxMs}).`
    );
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > maxMs) {
    throw new MigrationSafetyError(
      `Migration execution blocked: ${envName} must be between 1 and ${maxMs} milliseconds.`
    );
  }
  return parsed;
}

export function parseMigrationExecutionTimeouts(
  env: NodeJS.ProcessEnv = process.env
): MigrationExecutionTimeouts {
  return {
    lockTimeoutMs: parseRequiredTimeoutMs(env, MIGRATION_LOCK_TIMEOUT_MS_ENV, MAX_LOCK_TIMEOUT_MS),
    statementTimeoutMs: parseRequiredTimeoutMs(
      env,
      MIGRATION_STATEMENT_TIMEOUT_MS_ENV,
      MAX_STATEMENT_TIMEOUT_MS
    ),
  };
}

function extractSqlState(err: unknown): string | null {
  if (!err || typeof err !== 'object') {
    return null;
  }
  const candidate = (err as { code?: unknown }).code;
  if (typeof candidate === 'string' && PG_SQLSTATE_RE.test(candidate)) {
    return candidate;
  }
  return null;
}

export interface ValidatedMigrationTarget {
  connectionString: string;
  hostname: string;
  allowedHostname: string;
  databaseName: string;
  expectedNeonProjectId: string;
  expectedNeonBranchId: string;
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
  const raw = env[MIGRATION_BLOCKED_HOSTS_ENV];
  if (raw === undefined || raw.trim() === '') {
    throw new MigrationSafetyError(
      `Migration execution blocked: ${MIGRATION_BLOCKED_HOSTS_ENV} is mandatory and must list Production/blocked hostnames.`
    );
  }
  const blocked = new Set<string>();
  for (const part of raw.split(',')) {
    const candidate = part.trim();
    if (!candidate) {
      throw new MigrationSafetyError(
        `Migration execution blocked: ${MIGRATION_BLOCKED_HOSTS_ENV} contains an empty or ambiguous host entry.`
      );
    }
    const normalized = normalizeBareHostname(candidate, MIGRATION_BLOCKED_HOSTS_ENV);
    if (blocked.has(normalized)) {
      throw new MigrationSafetyError(
        `Migration execution blocked: ${MIGRATION_BLOCKED_HOSTS_ENV} contains duplicate or ambiguous host entries.`
      );
    }
    blocked.add(normalized);
  }
  if (blocked.size === 0) {
    throw new MigrationSafetyError(
      `Migration execution blocked: ${MIGRATION_BLOCKED_HOSTS_ENV} must contain at least one blocked hostname.`
    );
  }
  return blocked;
}

function parseRequiredNeonId(env: NodeJS.ProcessEnv, envName: string): string {
  const raw = env[envName];
  if (raw === undefined || raw.trim() === '') {
    throw new MigrationSafetyError(
      `Migration execution blocked: ${envName} is mandatory and must be set to the exact expected Neon identifier.`
    );
  }
  const trimmed = raw.trim();
  if (/change_me/i.test(trimmed)) {
    throw new MigrationSafetyError(
      `Migration execution blocked: ${envName} contains a placeholder value.`
    );
  }
  if (CONTROL_OR_SPACE_RE.test(trimmed)) {
    throw new MigrationSafetyError(
      `Migration execution blocked: ${envName} must not contain whitespace or control characters.`
    );
  }
  return trimmed;
}

function parseExpectedNeonIdentity(env: NodeJS.ProcessEnv): {
  expectedNeonProjectId: string;
  expectedNeonBranchId: string;
} {
  return {
    expectedNeonProjectId: parseRequiredNeonId(env, MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV),
    expectedNeonBranchId: parseRequiredNeonId(env, MIGRATION_EXPECTED_NEON_BRANCH_ID_ENV),
  };
}

function isNeonPoolerHost(hostname: string): boolean {
  return NEON_POOLER_HOST_RE.test(hostname);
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
  const { expectedNeonProjectId, expectedNeonBranchId } = parseExpectedNeonIdentity(env);

  if (isProductionDesignatedHost(allowedHostname, blockedHosts)) {
    throw new MigrationSafetyError(
      `Migration execution blocked: ${MIGRATION_ALLOWED_HOST_ENV} ("${allowedHostname}") is designated as a Production/blocked database target.`
    );
  }

  if (isNeonPoolerHost(allowedHostname)) {
    throw new MigrationSafetyError(
      `Migration execution blocked: ${MIGRATION_ALLOWED_HOST_ENV} ("${allowedHostname}") is a pooler endpoint; a direct (non-pooler) endpoint is required.`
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

  const urlSslModes: string[] = [];
  for (const [key, value] of parsed.searchParams.entries()) {
    const lowerKey = key.toLowerCase();
    const trimmedLowerValue = value.trim().toLowerCase();
    if (FORBIDDEN_DSN_QUERY_PARAMS.has(lowerKey)) {
      throw new MigrationSafetyError(
        `DATABASE_URL must not contain the "${lowerKey}" query parameter (host override is forbidden).`
      );
    }
    if (lowerKey === 'sslmode') {
      urlSslModes.push(trimmedLowerValue);
      if (INSECURE_SSL_MODES.has(trimmedLowerValue)) {
        throw new MigrationSafetyError(
          `Migration execution blocked: insecure sslmode "${trimmedLowerValue}" is not permitted.`
        );
      }
      if (trimmedLowerValue !== REQUIRED_SSL_MODE) {
        throw new MigrationSafetyError(
          `Migration execution blocked: sslmode "${trimmedLowerValue || '(empty)'}" is not permitted; explicit sslmode=${REQUIRED_SSL_MODE} is required.`
        );
      }
    }
    if (lowerKey === 'ssl' && INSECURE_SSL_VALUES.has(trimmedLowerValue)) {
      throw new MigrationSafetyError(
        `Migration execution blocked: insecure ssl parameter "${trimmedLowerValue}" is not permitted.`
      );
    }
    if (lowerKey === 'uselibpqcompat' && TRUTHY_COMPAT_VALUES.has(trimmedLowerValue)) {
      throw new MigrationSafetyError(
        'Migration execution blocked: uselibpqcompat=true is not permitted; explicit sslmode=verify-full is required.'
      );
    }
  }

  const rawEnvSslMode = env.PGSSLMODE;
  const envSslMode = typeof rawEnvSslMode === 'string' ? rawEnvSslMode.trim().toLowerCase() : '';
  if (envSslMode) {
    if (INSECURE_SSL_MODES.has(envSslMode)) {
      throw new MigrationSafetyError(
        `Migration execution blocked: insecure PGSSLMODE "${envSslMode}" is not permitted.`
      );
    }
    if (envSslMode !== REQUIRED_SSL_MODE) {
      throw new MigrationSafetyError(
        `Migration execution blocked: PGSSLMODE "${envSslMode}" is not permitted; explicit PGSSLMODE=${REQUIRED_SSL_MODE} is required.`
      );
    }
  }

  if (urlSslModes.length === 0 && !envSslMode) {
    throw new MigrationSafetyError(
      `Migration execution blocked: explicit sslmode=${REQUIRED_SSL_MODE} is required via DATABASE_URL or PGSSLMODE.`
    );
  }

  const rejectEnv = (env.DATABASE_SSL_REJECT_UNAUTHORIZED ?? '').trim().toLowerCase();
  if (rejectEnv === 'false' || rejectEnv === '0' || rejectEnv === 'no') {
    throw new MigrationSafetyError(
      'Migration execution blocked: disabling TLS certificate verification via DATABASE_SSL_REJECT_UNAUTHORIZED is not permitted.'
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

  if (isNeonPoolerHost(hostname)) {
    throw new MigrationSafetyError(
      `Migration execution blocked: target hostname "${hostname}" is a pooler endpoint; a direct (non-pooler) endpoint is required.`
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
    expectedNeonProjectId,
    expectedNeonBranchId,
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

  if (schemaName !== 'public') {
    throw new MigrationSafetyError(
      `Migration execution blocked: connected default schema "${schemaName ?? '(unavailable)'}" is not "public".`
    );
  }

  const { expectedNeonProjectId, expectedNeonBranchId } = parseExpectedNeonIdentity(env);

  if (!neonProjectId) {
    throw new MigrationSafetyError(
      `Migration execution blocked: unable to verify Neon identity (server did not report neon.project_id).`
    );
  }
  if (neonProjectId !== expectedNeonProjectId) {
    throw new MigrationSafetyError(
      `Migration execution blocked: connected Neon project ID does not match ${MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV}.`
    );
  }

  if (!neonBranchId) {
    throw new MigrationSafetyError(
      `Migration execution blocked: unable to verify Neon identity (server did not report neon.branch_id).`
    );
  }
  if (neonBranchId !== expectedNeonBranchId) {
    throw new MigrationSafetyError(
      `Migration execution blocked: connected Neon branch ID does not match ${MIGRATION_EXPECTED_NEON_BRANCH_ID_ENV}.`
    );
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

  // Fail-closed target hostname, authorization, and optional timeout guards BEFORE opening any connection
  const target = validateMigrationTarget(env);
  const timeouts = parseMigrationExecutionTimeouts(env);

  let adapter = options?.adapter;
  let ownsAdapter = false;

  if (!adapter) {
    adapter = new PostgresNodeAdapter({
      connectionString: target.connectionString,
      nodeEnv: 'production',
      env,
    });
    ownsAdapter = true;
  }

  const pool = adapter.getPool();
  let client: PoolClient;
  try {
    client = await pool.connect();
  } catch (err) {
    if (ownsAdapter) {
      await adapter.close();
    }
    if (err instanceof MigrationSafetyError) {
      throw err;
    }
    const causeMessage = err instanceof Error ? err.message : String(err);
    throw new MigrationExecutionError({
      version: 'runner',
      filename: 'pool.connect',
      rollbackStatus: 'not_needed',
      sqlState: extractSqlState(err),
      causeMessage,
    });
  }

  const applied: string[] = [];
  const skipped: string[] = [];
  let activeMigration = false;
  let currentMigration: DiscoveredMigration | null = null;
  let currentStage = 'verify_identity';
  let appliedLockTimeout = false;
  let appliedStatementTimeout = false;
  let rollbackError: unknown;
  let cleanupError: unknown;

  try {
    // Independently confirm server-side database identity before any schema query or migration
    await verifyConnectedDatabaseIdentity(client, target, env);

    // Mandatory session-level timeouts are always applied after identity verification and reset in finally
    currentStage = 'set_lock_timeout';
    await client.query(`SET lock_timeout = '${timeouts.lockTimeoutMs}ms';`);
    appliedLockTimeout = true;

    currentStage = 'set_statement_timeout';
    await client.query(`SET statement_timeout = '${timeouts.statementTimeoutMs}ms';`);
    appliedStatementTimeout = true;

    currentStage = 'table_check';
    const tableCheck = await client.query<{ tbl: string | null }>(
      "SELECT to_regclass('public.schema_migrations')::text AS tbl;"
    );
    const existingVersions = new Set<string>();
    if (tableCheck.rows[0]?.tbl) {
      currentStage = 'read_ledger';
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
      if (mig.version === '013' && existingVersions.has('011')) {
        currentStage = 'pre_013_api_credentials_unique_guard';
        currentMigration = mig;
        activeMigration = true;
        await client.query(PRE_013_API_CREDENTIALS_UNIQUE_GUARD_SQL);
        activeMigration = false;
        currentMigration = null;
      }
      const sql = fs.readFileSync(mig.fullPath, 'utf8');
      currentStage = `migration_${mig.version}`;
      currentMigration = mig;
      activeMigration = true;
      await client.query(sql);
      activeMigration = false;
      currentMigration = null;
      applied.push(mig.filename);
    }

    currentStage = 'verify_ledger';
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
    let rollbackStatus: MigrationRollbackStatus = 'not_needed';
    if (activeMigration) {
      try {
        await client.query('ROLLBACK;');
        rollbackStatus = 'ok';
      } catch (rbErr) {
        rollbackError = rbErr;
        rollbackStatus = 'failed';
      }
    }
    if (err instanceof MigrationSafetyError) {
      throw err;
    }
    const causeMessage = err instanceof Error ? err.message : String(err);
    const rollbackErrorMessage =
      rollbackError === undefined
        ? null
        : rollbackError instanceof Error
          ? rollbackError.message
          : String(rollbackError);
    throw new MigrationExecutionError({
      version: currentMigration ? currentMigration.version : 'runner',
      filename: currentMigration ? currentMigration.filename : currentStage,
      rollbackStatus,
      sqlState: extractSqlState(err),
      causeMessage,
      rollbackErrorMessage,
    });
  } finally {
    if (rollbackError === undefined) {
      if (appliedLockTimeout) {
        try {
          await client.query('RESET lock_timeout;');
        } catch (err) {
          cleanupError = err;
        }
      }
      if (appliedStatementTimeout && cleanupError === undefined) {
        try {
          await client.query('RESET statement_timeout;');
        } catch (err) {
          cleanupError = err;
        }
      }
    }

    const fatalClientError = rollbackError ?? cleanupError;
    if (fatalClientError !== undefined) {
      const rawDestroyMsg =
        fatalClientError instanceof Error
          ? fatalClientError.message
          : rollbackError !== undefined
            ? 'Migration rollback failed.'
            : 'Session timeout reset failed.';
      client.release(new Error(redactSensitiveText(rawDestroyMsg || 'Migration client cleanup failed.')));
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
  parseMigrationExecutionTimeouts(process.env);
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
  console.log('Verified public.schema_migrations contains versions 001..013 and 015..019 (014 reserved).');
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
