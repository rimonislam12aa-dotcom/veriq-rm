import { URL } from 'node:url';
import { PostgresNodeAdapter } from '../postgresAdapter.js';
import { redactSensitiveText } from '../redaction.js';

export const EXPECTED_NEON_PROJECT_ID_ENV = 'VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID';
export const EXPECTED_NEON_BRANCH_ID_ENV = 'VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID';
export const HISTORY_LIVE_ALLOWED_HOST_ENV = 'VERIQ_HISTORY_LIVE_ALLOWED_HOST';
export const HISTORY_LIVE_BLOCKED_HOSTS_ENV = 'VERIQ_HISTORY_LIVE_BLOCKED_HOSTS';

const PROD_HOST_TOKEN_RE = /(?:^|[.\-_])(prod|production)(?:$|[.\-_])/i;
const POOLER_HOST_RE = /(?:^|[.-])pooler\./i;
const DNS_HOSTNAME_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/;
const CONTROL_OR_SPACE_RE = /[\s\x00-\x1f\x7f]/;
const FORBIDDEN_DSN_QUERY_PARAMS = new Set(['host', 'hostaddr', 'service']);
const INSECURE_SSL_MODES = new Set(['disable', 'allow', 'prefer', 'no-verify']);
const INSECURE_SSL_VALUES = new Set(['false', '0', 'no', 'off', 'no-verify']);
const TRUTHY_COMPAT_VALUES = new Set(['true', '1', 'yes']);
const REQUIRED_REMOTE_SSL_MODE = 'verify-full';

export class NeonBranchGuardError extends Error {
  constructor(message: string) {
    super(redactSensitiveText(message, { maxLength: 320 }));
    this.name = 'NeonBranchGuardError';
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface ValidatedLiveNeonTarget {
  hostname: string;
  allowedHostname: string;
  databaseName: string;
  username: string | null;
  expectedUsername?: string;
  expectedNeonProjectId: string;
  expectedNeonBranchId: string;
  blockedHosts: ReadonlySet<string>;
}

export interface VerifiedNeonServerIdentity {
  databaseName: string;
  schemaName: string;
  databaseUser: string | null;
  neonProjectId: string;
  neonBranchId: string;
}

export interface NeonIdentityQueryClient {
  query: (sql: string) => Promise<{ rows?: Array<Record<string, unknown>> }>;
}

export function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  return normalized === '127.0.0.1' || normalized === 'localhost' || normalized === '::1';
}

export function isNeonPoolerHostname(hostname: string): boolean {
  return POOLER_HOST_RE.test(hostname.trim().toLowerCase());
}

export function normalizeBareHostname(raw: string, label: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    throw new NeonBranchGuardError(`${label} is missing or empty.`);
  }
  if (/change_me/i.test(trimmed)) {
    throw new NeonBranchGuardError(`${label} contains a placeholder value.`);
  }
  if (CONTROL_OR_SPACE_RE.test(trimmed)) {
    throw new NeonBranchGuardError(`${label} must not contain whitespace or control characters.`);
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
    throw new NeonBranchGuardError(
      `${label} must be a single bare hostname (no scheme, path, port, wildcard, list, or credentials).`
    );
  }
  if (trimmed.endsWith('..')) {
    throw new NeonBranchGuardError(`${label} is malformed.`);
  }
  const withoutTrailingDot = trimmed.endsWith('.') ? trimmed.slice(0, -1) : trimmed;

  if (withoutTrailingDot.startsWith('[') && withoutTrailingDot.endsWith(']')) {
    const inner = withoutTrailingDot.slice(1, -1);
    if (!inner || !/^[0-9a-f:.]+$/i.test(inner)) {
      throw new NeonBranchGuardError(`${label} contains a malformed IPv6 hostname.`);
    }
    return inner;
  }

  if (withoutTrailingDot.includes(':')) {
    throw new NeonBranchGuardError(`${label} must not include a port number or unbracketed colon.`);
  }

  if (!DNS_HOSTNAME_RE.test(withoutTrailingDot)) {
    throw new NeonBranchGuardError(`${label} is not a valid hostname.`);
  }
  return withoutTrailingDot;
}

function parseRequiredNeonId(env: NodeJS.ProcessEnv, envName: string): string {
  const raw = env[envName];
  if (raw === undefined || raw.trim() === '') {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${envName} is mandatory and must be set to the exact expected Neon identifier.`
    );
  }
  const trimmed = raw.trim();
  if (/change_me/i.test(trimmed)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${envName} contains a placeholder value.`
    );
  }
  if (CONTROL_OR_SPACE_RE.test(trimmed)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${envName} must not contain whitespace or control characters.`
    );
  }
  return trimmed;
}

function parseBlockedHosts(
  env: NodeJS.ProcessEnv,
  envName: string = HISTORY_LIVE_BLOCKED_HOSTS_ENV
): Set<string> {
  const raw = env[envName];
  if (raw === undefined || raw.trim() === '') {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${envName} is mandatory and must list Production/blocked hostnames.`
    );
  }
  const blocked = new Set<string>();
  for (const part of raw.split(',')) {
    const candidate = part.trim();
    if (!candidate) {
      throw new NeonBranchGuardError(
        `Live test connection blocked: ${envName} contains an empty or ambiguous host entry.`
      );
    }
    const normalized = normalizeBareHostname(candidate, envName);
    if (blocked.has(normalized)) {
      throw new NeonBranchGuardError(
        `Live test connection blocked: ${envName} contains duplicate or ambiguous host entries.`
      );
    }
    blocked.add(normalized);
  }
  if (blocked.size === 0) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${envName} must contain at least one blocked hostname.`
    );
  }
  return blocked;
}

function isProductionDesignatedHost(hostname: string, blockedHosts: ReadonlySet<string>): boolean {
  return blockedHosts.has(hostname) || PROD_HOST_TOKEN_RE.test(hostname);
}

function extractSafeHostnameFromUrl(parsed: URL, dsnLabel: string): string {
  const rawHost = (parsed.hostname ?? '').trim().toLowerCase();
  if (!rawHost) {
    throw new NeonBranchGuardError(`${dsnLabel} is missing a hostname.`);
  }
  if (rawHost.startsWith('[') && rawHost.endsWith(']')) {
    const inner = rawHost.slice(1, -1);
    if (!inner || !/^[0-9a-f:.]+$/i.test(inner)) {
      throw new NeonBranchGuardError(`${dsnLabel} contains a malformed IPv6 hostname.`);
    }
    return inner;
  }
  if (rawHost.endsWith('..')) {
    throw new NeonBranchGuardError(`${dsnLabel} contains a malformed hostname.`);
  }
  const normalized = rawHost.endsWith('.') ? rawHost.slice(0, -1) : rawHost;
  if (!DNS_HOSTNAME_RE.test(normalized)) {
    throw new NeonBranchGuardError(`${dsnLabel} contains an invalid hostname.`);
  }
  return normalized;
}

/**
 * Validates all required Neon test-branch environment guards and the target DSN
 * strictly BEFORE opening any database connection. Never falls back to DATABASE_URL.
 */
export function validateLiveNeonTarget(options: {
  dsn: string | undefined;
  dsnLabel: string;
  requireDirect?: boolean;
  expectedUsername?: string;
  forbiddenUsernames?: ReadonlySet<string> | ReadonlyArray<string>;
  env?: NodeJS.ProcessEnv;
}): ValidatedLiveNeonTarget {
  const env = options.env ?? process.env;
  const dsnLabel = options.dsnLabel;
  const requireDirect = options.requireDirect === true;
  const expectedUsername = options.expectedUsername?.trim() || undefined;
  const forbiddenSet = options.forbiddenUsernames
    ? new Set(
        Array.from(options.forbiddenUsernames, (u) => u.trim()).filter((u) => u.length > 0)
      )
    : null;

  // Validate all required branch identity & allowlist/blocklist variables before touching DSN
  const rawAllowedHost = env[HISTORY_LIVE_ALLOWED_HOST_ENV] ?? '';
  if (!rawAllowedHost.trim()) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${HISTORY_LIVE_ALLOWED_HOST_ENV} must be set to the approved Test Branch hostname.`
    );
  }
  const allowedHostname = normalizeBareHostname(rawAllowedHost, HISTORY_LIVE_ALLOWED_HOST_ENV);
  const blockedHosts = parseBlockedHosts(env, HISTORY_LIVE_BLOCKED_HOSTS_ENV);
  const expectedNeonProjectId = parseRequiredNeonId(env, EXPECTED_NEON_PROJECT_ID_ENV);
  const expectedNeonBranchId = parseRequiredNeonId(env, EXPECTED_NEON_BRANCH_ID_ENV);

  if (isProductionDesignatedHost(allowedHostname, blockedHosts)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${HISTORY_LIVE_ALLOWED_HOST_ENV} ("${allowedHostname}") is designated as a Production/blocked database target.`
    );
  }
  if (requireDirect && isNeonPoolerHostname(allowedHostname)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${HISTORY_LIVE_ALLOWED_HOST_ENV} ("${allowedHostname}") is a pooler endpoint; a direct (non-pooler) endpoint is required.`
    );
  }

  const rawDsn = (options.dsn ?? '').trim();
  if (!rawDsn || /change_me/i.test(rawDsn)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} must be explicitly configured (DATABASE_URL fallback is forbidden).`
    );
  }
  if (CONTROL_OR_SPACE_RE.test(rawDsn)) {
    throw new NeonBranchGuardError(
      `${dsnLabel} is malformed (contains whitespace or control characters).`
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(rawDsn);
  } catch {
    throw new NeonBranchGuardError(`${dsnLabel} is malformed and could not be parsed.`);
  }

  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new NeonBranchGuardError(
      `${dsnLabel} scheme is invalid; expected postgresql:// or postgres://.`
    );
  }

  let username: string | null = null;
  if (parsed.username) {
    try {
      const decodedUser = decodeURIComponent(parsed.username).trim();
      username = decodedUser || null;
    } catch {
      throw new NeonBranchGuardError(
        `${dsnLabel} is malformed (invalid percent-encoding in username).`
      );
    }
  }

  if (username && forbiddenSet?.has(username)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} must not authenticate as privileged or forbidden role "${username}".`
    );
  }
  if (expectedUsername && username !== expectedUsername) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} must authenticate as "${expectedUsername}".`
    );
  }

  const hostname = extractSafeHostnameFromUrl(parsed, dsnLabel);

  const rejectEnv = (env.DATABASE_SSL_REJECT_UNAUTHORIZED ?? '').trim().toLowerCase();
  if (rejectEnv === 'false' || rejectEnv === '0' || rejectEnv === 'no') {
    throw new NeonBranchGuardError(
      'Live test connection blocked: disabling TLS verification via DATABASE_SSL_REJECT_UNAUTHORIZED is not permitted.'
    );
  }

  const urlSslModes: string[] = [];
  for (const [key, value] of parsed.searchParams.entries()) {
    const lowerKey = key.toLowerCase();
    const trimmedLowerValue = value.trim().toLowerCase();
    if (FORBIDDEN_DSN_QUERY_PARAMS.has(lowerKey)) {
      throw new NeonBranchGuardError(
        `${dsnLabel} must not contain the "${lowerKey}" query parameter (host override is forbidden).`
      );
    }
    if (lowerKey === 'sslmode') {
      urlSslModes.push(trimmedLowerValue);
      if (INSECURE_SSL_MODES.has(trimmedLowerValue)) {
        throw new NeonBranchGuardError(
          `Live test connection blocked: insecure sslmode "${trimmedLowerValue}" is not permitted.`
        );
      }
      if (!isLoopbackHostname(hostname) && trimmedLowerValue !== REQUIRED_REMOTE_SSL_MODE) {
        throw new NeonBranchGuardError(
          `Live test connection blocked: remote ${dsnLabel} requires explicit sslmode=${REQUIRED_REMOTE_SSL_MODE}.`
        );
      }
    }
    if (lowerKey === 'ssl' && INSECURE_SSL_VALUES.has(trimmedLowerValue)) {
      throw new NeonBranchGuardError(
        `Live test connection blocked: insecure ssl parameter "${trimmedLowerValue}" is not permitted.`
      );
    }
    if (lowerKey === 'uselibpqcompat' && TRUTHY_COMPAT_VALUES.has(trimmedLowerValue)) {
      throw new NeonBranchGuardError(
        `Live test connection blocked: uselibpqcompat=true is not permitted; explicit sslmode=${REQUIRED_REMOTE_SSL_MODE} is required.`
      );
    }
  }

  if (!isLoopbackHostname(hostname)) {
    const envSslMode = (env.PGSSLMODE ?? '').trim().toLowerCase();
    const effectiveHasVerifyFull =
      urlSslModes.some((m) => m === REQUIRED_REMOTE_SSL_MODE) &&
      (!envSslMode || envSslMode === REQUIRED_REMOTE_SSL_MODE);
    if (!effectiveHasVerifyFull) {
      throw new NeonBranchGuardError(
        `Live test connection blocked: remote ${dsnLabel} must enforce sslmode=${REQUIRED_REMOTE_SSL_MODE}.`
      );
    }
  }

  const rawPath = (parsed.pathname ?? '').replace(/^\/+/, '');
  if (!rawPath) {
    throw new NeonBranchGuardError(
      `${dsnLabel} is malformed (missing database name).`
    );
  }
  let databaseName: string;
  try {
    databaseName = decodeURIComponent(rawPath);
  } catch {
    throw new NeonBranchGuardError(
      `${dsnLabel} is malformed (invalid percent-encoding in database name).`
    );
  }
  if (
    !databaseName ||
    databaseName !== databaseName.trim() ||
    databaseName.includes('/') ||
    databaseName.includes('\\') ||
    /[\x00-\x1f\x7f]/.test(databaseName)
  ) {
    throw new NeonBranchGuardError(`${dsnLabel} contains an invalid database name.`);
  }

  if (isProductionDesignatedHost(hostname, blockedHosts)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} hostname "${hostname}" is designated as a Production/blocked database target.`
    );
  }
  if (requireDirect && isNeonPoolerHostname(hostname)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} hostname "${hostname}" is a pooler endpoint; direct (non-pooler) endpoint is required.`
    );
  }
  if (hostname !== allowedHostname) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} hostname "${hostname}" does not match ${HISTORY_LIVE_ALLOWED_HOST_ENV} ("${allowedHostname}").`
    );
  }

  return {
    hostname,
    allowedHostname,
    databaseName,
    username,
    expectedUsername,
    expectedNeonProjectId,
    expectedNeonBranchId,
    blockedHosts,
  };
}

/**
 * Verifies the server-reported Neon project ID, branch ID, database name, and schema
 * immediately after connecting and BEFORE any test query or write executes.
 * Fails closed if the server cannot report neon.project_id or neon.branch_id.
 */
export async function verifyLiveNeonServerIdentity(
  client: NeonIdentityQueryClient,
  target: ValidatedLiveNeonTarget
): Promise<VerifiedNeonServerIdentity> {
  let rows: Array<Record<string, unknown>> | undefined;
  try {
    const res = await client.query(
      "SELECT current_database() AS db_name, current_schema() AS schema_name, current_user AS db_user, current_setting('neon.project_id', true) AS neon_project_id, current_setting('neon.branch_id', true) AS neon_branch_id;"
    );
    rows = res?.rows;
  } catch {
    throw new NeonBranchGuardError(
      'Live test connection blocked: unable to query server-reported Neon database identity.'
    );
  }

  const row = rows && rows.length > 0 ? rows[0] : null;
  const dbName = typeof row?.db_name === 'string' ? row.db_name.trim() : '';
  const schemaName = typeof row?.schema_name === 'string' ? row.schema_name.trim() : '';
  const databaseUser = typeof row?.db_user === 'string' && row.db_user.trim() ? row.db_user.trim() : null;
  const neonProjectId =
    typeof row?.neon_project_id === 'string' && row.neon_project_id.trim()
      ? row.neon_project_id.trim()
      : '';
  const neonBranchId =
    typeof row?.neon_branch_id === 'string' && row.neon_branch_id.trim()
      ? row.neon_branch_id.trim()
      : '';

  if (!dbName) {
    throw new NeonBranchGuardError(
      'Live test connection blocked: connected database identity is unavailable (current_database() missing).'
    );
  }
  if (dbName !== target.databaseName) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: connected database "${dbName}" does not match expected target database "${target.databaseName}".`
    );
  }
  if (schemaName !== 'public') {
    throw new NeonBranchGuardError(
      `Live test connection blocked: connected default schema "${schemaName || '(unavailable)'}" is not "public".`
    );
  }
  if (!neonProjectId) {
    throw new NeonBranchGuardError(
      'Live test connection blocked: server did not report neon.project_id (unverifiable Neon project identity).'
    );
  }
  if (neonProjectId !== target.expectedNeonProjectId) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: server-reported Neon project ID does not match ${EXPECTED_NEON_PROJECT_ID_ENV}.`
    );
  }
  if (!neonBranchId) {
    throw new NeonBranchGuardError(
      'Live test connection blocked: server did not report neon.branch_id (unverifiable Neon branch identity).'
    );
  }
  if (neonBranchId !== target.expectedNeonBranchId) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: server-reported Neon branch ID does not match ${EXPECTED_NEON_BRANCH_ID_ENV}.`
    );
  }

  if (target.expectedUsername && databaseUser !== target.expectedUsername) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: server-reported database user "${databaseUser || '(unavailable)'}" does not match expected role "${target.expectedUsername}".`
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

/**
 * Validates pre-connect target guards BEFORE creating any PostgresNodeAdapter,
 * then immediately verifies server-reported Neon project_id & branch_id before returning.
 * Ensures rejected configurations open ZERO connections and closes the adapter if server verification fails.
 */
export async function connectVerifiedLiveNeonAdapter<
  TAdapter extends NeonIdentityQueryClient & { close: () => Promise<void> } = PostgresNodeAdapter
>(options: {
  dsn: string | undefined;
  dsnLabel: string;
  requireDirect?: boolean;
  expectedUsername?: string;
  forbiddenUsernames?: ReadonlySet<string> | ReadonlyArray<string>;
  env?: NodeJS.ProcessEnv;
  createAdapter?: (target: ValidatedLiveNeonTarget, dsn: string) => TAdapter;
}): Promise<{
  adapter: TAdapter;
  target: ValidatedLiveNeonTarget;
  identity: VerifiedNeonServerIdentity;
}> {
  const target = validateLiveNeonTarget({
    dsn: options.dsn,
    dsnLabel: options.dsnLabel,
    requireDirect: options.requireDirect,
    expectedUsername: options.expectedUsername,
    forbiddenUsernames: options.forbiddenUsernames,
    env: options.env,
  });

  const dsn = (options.dsn ?? '').trim();
  const adapter = options.createAdapter
    ? options.createAdapter(target, dsn)
    : (new PostgresNodeAdapter({
        connectionString: dsn,
        nodeEnv: isLoopbackHostname(target.hostname) ? 'development' : 'production',
        env: options.env,
      }) as unknown as TAdapter);

  try {
    const identity = await verifyLiveNeonServerIdentity(adapter, target);
    return { adapter, target, identity };
  } catch (err) {
    try {
      await adapter.close();
    } catch {
      // Ignore cleanup errors on failed identity gate
    }
    throw err;
  }
}
