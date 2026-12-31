import { URL } from 'node:url';
import { PostgresNodeAdapter } from '../postgresAdapter.js';
import { redactSensitiveText } from '../redaction.js';

export const EXPECTED_NEON_PROJECT_ID_ENV = 'VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID';
export const EXPECTED_NEON_BRANCH_ID_ENV = 'VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID';
export const HISTORY_LIVE_ALLOWED_HOST_ENV = 'VERIQ_HISTORY_LIVE_ALLOWED_HOST';
export const HISTORY_LIVE_BLOCKED_HOSTS_ENV = 'VERIQ_HISTORY_LIVE_BLOCKED_HOSTS';
export const HISTORY_LIVE_DB_URL_ENV = 'VERIQ_HISTORY_LIVE_DB_URL';
export const HISTORY_LIVE_ADMIN_URL_ENV = 'VERIQ_HISTORY_LIVE_ADMIN_URL';
export const HISTORY_LIVE_TESTS_ENV = 'VERIQ_HISTORY_LIVE_TESTS';
export const HISTORY_REQUIRED_DB_ROLE_ENV = 'HISTORY_REQUIRED_DB_ROLE';
export const HISTORY_DEFAULT_REQUIRED_ROLE = 'veriq_api_history';

export const FORBIDDEN_HISTORY_RUNTIME_DB_ROLES: ReadonlySet<string> = new Set([
  'neondb_owner',
  'postgres',
  'veriq_api_admin',
  'veriq_crawler_rw',
  'veriq_api_ro',
  'veriq_backup_ro',
  'veriq_api_control_plane',
]);

export const FORBIDDEN_HISTORY_ADMIN_DB_ROLES: ReadonlySet<string> = new Set([
  'veriq_api_history',
  'veriq_api_ro',
  'veriq_backup_ro',
  'veriq_crawler_rw',
]);

export const HISTORY_LIVE_TEST_ENV_CONTRACT = {
  githubRuntimeSecretName: 'DATABASE_URL_HISTORY',
  runtimeDsnEnv: HISTORY_LIVE_DB_URL_ENV,
  githubAdminSecretName: 'VERIQ_HISTORY_LIVE_ADMIN_URL',
  adminDsnEnv: HISTORY_LIVE_ADMIN_URL_ENV,
  enableTestsEnv: HISTORY_LIVE_TESTS_ENV,
  requiredRoleEnv: HISTORY_REQUIRED_DB_ROLE_ENV,
  expectedRequiredRole: HISTORY_DEFAULT_REQUIRED_ROLE,
  allowedHostEnv: HISTORY_LIVE_ALLOWED_HOST_ENV,
  blockedHostsEnv: HISTORY_LIVE_BLOCKED_HOSTS_ENV,
  expectedProjectIdEnv: EXPECTED_NEON_PROJECT_ID_ENV,
  expectedBranchIdEnv: EXPECTED_NEON_BRANCH_ID_ENV,
} as const;

const PROD_HOST_TOKEN_RE = /(?:^|[.\-_])(prod|production)(?:$|[.\-_])/i;
const POOLER_HOST_RE = /(?:^|[.-])pooler\./i;
const DNS_HOSTNAME_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/;

const BOM_RE = /\uFEFF/;
const LINE_BREAK_RE = /[\r\n\u2028\u2029]/;
const INVISIBLE_UNICODE_OR_C1_RE =
  /[\u0080-\u009F\u00A0\u00AD\u1680\u180E\u2000-\u200F\u202A-\u202E\u202F\u205F\u2060-\u206F\u3000]/;
const ASCII_CONTROL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/;
const LEADING_TRAILING_ASCII_WS_RE = /^[ \t]+|[ \t]+$/g;
const ANY_WHITESPACE_RE = /\s/;
const URL_SCHEME_PREFIX_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;

const FORBIDDEN_DSN_QUERY_PARAMS = new Set(['host', 'hostaddr', 'service', 'user', 'password', 'port', 'database', 'dbname']);
const INSECURE_SSL_MODES = new Set(['disable', 'allow', 'prefer', 'no-verify']);
const INSECURE_SSL_VALUES = new Set(['false', '0', 'no', 'off', 'no-verify']);
const TRUTHY_COMPAT_VALUES = new Set(['true', '1', 'yes']);
const REQUIRED_REMOTE_SSL_MODE = 'verify-full';

export class NeonBranchGuardError extends Error {
  public readonly code: string;

  constructor(message: string, code: string = 'NEON_BRANCH_GUARD_ERROR') {
    super(redactSensitiveText(message, { maxLength: 320 }));
    this.name = 'NeonBranchGuardError';
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface ValidatedLiveNeonTarget {
  normalizedDsn: string;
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

export interface ExtractedPostgresCredentials {
  user: string;
  password: string;
}

export interface ValidatedHistoryLiveTestEnv {
  liveEnabled: boolean;
  requiredRole: string;
  runtimeDsn: string;
  runtimeUrl: URL;
  runtimeTarget: ValidatedLiveNeonTarget;
  adminDsn: string | null;
  adminUrl: URL | null;
  adminTarget: ValidatedLiveNeonTarget | null;
}

function assertNoForbiddenRawChars(raw: string, label: string): void {
  if (BOM_RE.test(raw)) {
    throw new NeonBranchGuardError(
      `${label} is malformed (contains UTF-8 BOM character).`,
      'DSN_BOM'
    );
  }
  if (LINE_BREAK_RE.test(raw)) {
    throw new NeonBranchGuardError(
      `${label} is malformed (contains CRLF or line break characters).`,
      'DSN_LINE_BREAK'
    );
  }
  if (INVISIBLE_UNICODE_OR_C1_RE.test(raw)) {
    throw new NeonBranchGuardError(
      `${label} is malformed (contains invisible Unicode or C1 control characters).`,
      'DSN_INVISIBLE_UNICODE'
    );
  }
  if (ASCII_CONTROL_RE.test(raw)) {
    throw new NeonBranchGuardError(
      `${label} is malformed (contains ASCII control characters).`,
      'DSN_CONTROL_CHAR'
    );
  }
}

function trimSurroundingAsciiWhitespace(raw: string): string {
  return raw.replace(LEADING_TRAILING_ASCII_WS_RE, '');
}

export function isLoopbackHostname(hostname: string): boolean {
  const normalized = trimSurroundingAsciiWhitespace(hostname).toLowerCase();
  return normalized === '127.0.0.1' || normalized === 'localhost' || normalized === '::1';
}

export function isNeonPoolerHostname(hostname: string): boolean {
  return POOLER_HOST_RE.test(trimSurroundingAsciiWhitespace(hostname).toLowerCase());
}

export function isProductionHostnameToken(hostname: string): boolean {
  return PROD_HOST_TOKEN_RE.test(trimSurroundingAsciiWhitespace(hostname).toLowerCase());
}

export function normalizeBareHostname(raw: string, label: string): string {
  assertNoForbiddenRawChars(raw, label);
  const trimmed = trimSurroundingAsciiWhitespace(raw).toLowerCase();
  if (!trimmed) {
    throw new NeonBranchGuardError(`${label} is missing or empty.`);
  }
  if (/change_me/i.test(trimmed)) {
    throw new NeonBranchGuardError(`${label} contains a placeholder value.`);
  }
  if (ANY_WHITESPACE_RE.test(trimmed)) {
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
  if (raw === undefined) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${envName} is mandatory and must be set to the exact expected Neon identifier.`
    );
  }
  assertNoForbiddenRawChars(raw, envName);
  const trimmed = trimSurroundingAsciiWhitespace(raw);
  if (!trimmed) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${envName} is mandatory and must be set to the exact expected Neon identifier.`
    );
  }
  if (/change_me/i.test(trimmed)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${envName} contains a placeholder value.`
    );
  }
  if (ANY_WHITESPACE_RE.test(trimmed)) {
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
  if (raw === undefined) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${envName} is mandatory and must list Production/blocked hostnames.`
    );
  }
  assertNoForbiddenRawChars(raw, envName);
  if (!trimSurroundingAsciiWhitespace(raw)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${envName} is mandatory and must list Production/blocked hostnames.`
    );
  }
  const blocked = new Set<string>();
  for (const part of raw.split(',')) {
    const candidate = trimSurroundingAsciiWhitespace(part);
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
  return blockedHosts.has(hostname) || isProductionHostnameToken(hostname);
}

function extractSafeHostnameFromUrl(parsed: URL, dsnLabel: string): string {
  const rawHost = trimSurroundingAsciiWhitespace(parsed.hostname ?? '').toLowerCase();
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
 * Authoritative PostgreSQL DSN syntax & component validator using Node.js native
 * URL parsing without silently trimming or rewriting credentials or URLs.
 * Rejects leading/trailing accidental whitespace, CR/LF, BOM, invisible Unicode,
 * control characters, pre-query unencoded whitespace, and invalid components,
 * while permitting valid percent-encoded credentials and ordinary spaces in
 * query values (e.g. `options=-c search_path=public`).
 */
export function normalizeAndValidatePostgresDsn(
  rawInput: string | undefined,
  dsnLabel: string,
  options?: {
    requireUsername?: boolean;
    requirePassword?: boolean;
  }
): {
  normalizedDsn: string;
  parsed: URL;
  username: string | null;
  hasPassword: boolean;
} {
  if (rawInput === undefined) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} is missing or not configured (DATABASE_URL fallback is forbidden).`,
      'DSN_MISSING'
    );
  }

  assertNoForbiddenRawChars(rawInput, dsnLabel);

  if (rawInput === '' || /^[ \t]+$/.test(rawInput)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} is empty (DATABASE_URL fallback is forbidden).`,
      'DSN_EMPTY'
    );
  }

  if (/^[ \t]|[ \t]$/.test(rawInput)) {
    throw new NeonBranchGuardError(
      `${dsnLabel} is malformed (contains accidental leading or trailing whitespace).`,
      'DSN_BOUNDARY_WHITESPACE'
    );
  }

  if (/\t/.test(rawInput)) {
    throw new NeonBranchGuardError(
      `${dsnLabel} is malformed (contains horizontal tab character).`,
      'DSN_CONTROL_CHAR'
    );
  }

  if (/change_me/i.test(rawInput)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} must be explicitly configured (DATABASE_URL fallback is forbidden).`,
      'DSN_PLACEHOLDER'
    );
  }

  if (!URL_SCHEME_PREFIX_RE.test(rawInput)) {
    throw new NeonBranchGuardError(
      `${dsnLabel} is malformed (missing URL scheme; expected postgresql:// or postgres://).`,
      'DSN_INVALID_SCHEME'
    );
  }

  const queryIdx = rawInput.indexOf('?');
  const hashIdx = rawInput.indexOf('#');
  const preQueryEnd =
    queryIdx !== -1 && hashIdx !== -1
      ? Math.min(queryIdx, hashIdx)
      : queryIdx !== -1
        ? queryIdx
        : hashIdx !== -1
          ? hashIdx
          : rawInput.length;
  const preQuery = rawInput.slice(0, preQueryEnd);

  if (ANY_WHITESPACE_RE.test(preQuery)) {
    const schemeSepIdx = preQuery.indexOf('://');
    const afterScheme = preQuery.slice(schemeSepIdx + 3);
    const pathSlashIdx = afterScheme.indexOf('/');
    const rawAuthority = pathSlashIdx === -1 ? afterScheme : afterScheme.slice(0, pathSlashIdx);
    const rawPathPart = pathSlashIdx === -1 ? '' : afterScheme.slice(pathSlashIdx);
    const atIdx = rawAuthority.lastIndexOf('@');

    if (atIdx !== -1) {
      const rawUserInfo = rawAuthority.slice(0, atIdx);
      const rawHostPort = rawAuthority.slice(atIdx + 1);
      const colonIdx = rawUserInfo.indexOf(':');
      if (colonIdx !== -1) {
        const rawUser = rawUserInfo.slice(0, colonIdx);
        const rawPass = rawUserInfo.slice(colonIdx + 1);
        if (ANY_WHITESPACE_RE.test(rawUser)) {
          throw new NeonBranchGuardError(
            `${dsnLabel} is malformed (username contains unencoded whitespace).`,
            'DSN_INVALID_USERNAME'
          );
        }
        if (ANY_WHITESPACE_RE.test(rawPass)) {
          throw new NeonBranchGuardError(
            `${dsnLabel} is malformed (password contains unencoded whitespace; percent-encode spaces as %20).`,
            'DSN_INVALID_PASSWORD'
          );
        }
      } else if (ANY_WHITESPACE_RE.test(rawUserInfo)) {
        throw new NeonBranchGuardError(
          `${dsnLabel} is malformed (username contains unencoded whitespace).`,
          'DSN_INVALID_USERNAME'
        );
      }
      if (ANY_WHITESPACE_RE.test(rawHostPort)) {
        throw new NeonBranchGuardError(
          `${dsnLabel} is malformed (hostname or port contains whitespace).`,
          'DSN_INVALID_HOST'
        );
      }
    } else if (ANY_WHITESPACE_RE.test(rawAuthority)) {
      throw new NeonBranchGuardError(
        `${dsnLabel} is malformed (authority contains whitespace).`,
        'DSN_INVALID_HOST'
      );
    }

    if (ANY_WHITESPACE_RE.test(rawPathPart)) {
      throw new NeonBranchGuardError(
        `${dsnLabel} is malformed (database path contains unencoded whitespace).`,
        'DSN_INVALID_DATABASE'
      );
    }

    throw new NeonBranchGuardError(
      `${dsnLabel} is malformed (contains unencoded whitespace before query string).`,
      'DSN_INVALID_URL'
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(rawInput);
  } catch {
    throw new NeonBranchGuardError(
      `${dsnLabel} is malformed and could not be parsed as a PostgreSQL URL.`,
      'DSN_INVALID_URL'
    );
  }

  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new NeonBranchGuardError(
      `${dsnLabel} scheme is invalid; expected postgresql:// or postgres://.`,
      'DSN_INVALID_SCHEME'
    );
  }

  if (parsed.hash) {
    throw new NeonBranchGuardError(
      `${dsnLabel} is malformed (contains an unencoded # fragment; percent-encode # in passwords as %23).`,
      'DSN_UNENCODED_FRAGMENT'
    );
  }

  if (parsed.search && parsed.search.length > 1) {
    for (const rawPair of parsed.search.slice(1).split('&')) {
      if (!rawPair) continue;
      const eqIdx = rawPair.indexOf('=');
      const rawKey = eqIdx === -1 ? rawPair : rawPair.slice(0, eqIdx);
      let decodedKey: string;
      let decodedPair: string;
      try {
        decodedKey = decodeURIComponent(rawKey);
        decodedPair = decodeURIComponent(rawPair);
      } catch {
        throw new NeonBranchGuardError(
          `${dsnLabel} is malformed (invalid percent-encoding in query parameters).`,
          'DSN_INVALID_QUERY'
        );
      }
      if (ANY_WHITESPACE_RE.test(rawKey) || ANY_WHITESPACE_RE.test(decodedKey)) {
        throw new NeonBranchGuardError(
          `${dsnLabel} is malformed (query parameter name contains whitespace).`,
          'DSN_INVALID_QUERY'
        );
      }
      if (LINE_BREAK_RE.test(decodedPair) || ASCII_CONTROL_RE.test(decodedPair) || /\t/.test(decodedPair)) {
        throw new NeonBranchGuardError(
          `${dsnLabel} is malformed (query parameters contain invalid control or line-break characters).`,
          'DSN_INVALID_QUERY'
        );
      }
    }
  }

  let username: string | null = null;
  if (parsed.username) {
    let decodedUser: string;
    try {
      decodedUser = decodeURIComponent(parsed.username);
    } catch {
      throw new NeonBranchGuardError(
        `${dsnLabel} is malformed (invalid percent-encoding in username).`,
        'DSN_INVALID_USERNAME'
      );
    }
    if (ANY_WHITESPACE_RE.test(decodedUser) || /[\x00-\x1f\x7f]/.test(decodedUser)) {
      throw new NeonBranchGuardError(
        `${dsnLabel} is malformed (username contains invalid whitespace or control characters).`,
        'DSN_INVALID_USERNAME'
      );
    }
    username = decodedUser.trim() || null;
  }

  const requireUsername = options?.requireUsername !== false;
  if (requireUsername && !username) {
    throw new NeonBranchGuardError(
      `${dsnLabel} is malformed (missing database username).`,
      'DSN_INVALID_USERNAME'
    );
  }

  let hasPassword = false;
  if (parsed.password) {
    let decodedPassword: string;
    try {
      decodedPassword = decodeURIComponent(parsed.password);
    } catch {
      throw new NeonBranchGuardError(
        `${dsnLabel} is malformed (invalid percent-encoding in password).`,
        'DSN_INVALID_PASSWORD'
      );
    }
    if (LINE_BREAK_RE.test(decodedPassword) || ASCII_CONTROL_RE.test(decodedPassword)) {
      throw new NeonBranchGuardError(
        `${dsnLabel} is malformed (password contains encoded control or line-break characters).`,
        'DSN_INVALID_PASSWORD'
      );
    }
    hasPassword = decodedPassword.length > 0;
  }

  const requirePassword = options?.requirePassword !== false;
  if (requirePassword && !hasPassword) {
    throw new NeonBranchGuardError(
      `${dsnLabel} is malformed (missing database password).`,
      'DSN_INVALID_PASSWORD'
    );
  }

  return {
    normalizedDsn: rawInput,
    parsed,
    username,
    hasPassword,
  };
}

/**
 * Safely extracts decoded username and password from a PostgreSQL DSN via the
 * authoritative validator without reconstructing, trimming, or logging the
 * connection string. Returns null on invalid URLs or malformed percent encoding.
 */
export function extractPostgresDsnCredentials(
  rawDsn: string | undefined
): ExtractedPostgresCredentials | null {
  if (!rawDsn) return null;
  try {
    const { parsed, username } = normalizeAndValidatePostgresDsn(rawDsn, 'DSN', {
      requireUsername: false,
      requirePassword: false,
    });
    return {
      user: username ?? '',
      password: parsed.password ? decodeURIComponent(parsed.password) : '',
    };
  } catch {
    return null;
  }
}

/**
 * Authoritative PostgreSQL TLS / SSL validation function using Node.js native URL.
 * Recognizes exactly one explicit sslmode=verify-full on remote PostgreSQL connections.
 * Strictly rejects missing sslmode, duplicate sslmode, conflicting sslmode, insecure
 * sslmode values (disable, allow, prefer, no-verify, require, verify-ca), insecure
 * boolean ssl parameters (ssl=false/0/no/off), and insecure uselibpqcompat overrides.
 * Preserves other valid PostgreSQL query parameters (e.g. options=-c search_path=public).
 * Never exposes credentials or full DSN in error messages.
 */
export function assertAuthoritativePostgresSslMode(options: {
  parsedUrl: URL;
  dsnLabel: string;
  hostname: string;
  env?: NodeJS.ProcessEnv;
}): void {
  const env = options.env ?? process.env;
  const dsnLabel = options.dsnLabel;
  const hostname = options.hostname;
  const isLoopback = isLoopbackHostname(hostname);

  const rejectEnv = trimSurroundingAsciiWhitespace(
    env.DATABASE_SSL_REJECT_UNAUTHORIZED ?? ''
  ).toLowerCase();
  if (rejectEnv === 'false' || rejectEnv === '0' || rejectEnv === 'no') {
    throw new NeonBranchGuardError(
      'Live test connection blocked: disabling TLS verification via DATABASE_SSL_REJECT_UNAUTHORIZED is not permitted.',
      'DSN_INSECURE_SSL'
    );
  }

  const sslModes: string[] = [];
  let hasInsecureSslParam = false;
  let insecureSslParamVal = '';
  let hasInsecureLibpqCompat = false;

  for (const [rawKey, rawValue] of options.parsedUrl.searchParams.entries()) {
    const lowerKey = rawKey.toLowerCase().trim();
    const lowerVal = rawValue.toLowerCase().trim();

    if (lowerKey === 'sslmode') {
      sslModes.push(lowerVal);
    } else if (lowerKey === 'ssl' && INSECURE_SSL_VALUES.has(lowerVal)) {
      hasInsecureSslParam = true;
      insecureSslParamVal = lowerVal;
    } else if (lowerKey === 'uselibpqcompat' && TRUTHY_COMPAT_VALUES.has(lowerVal)) {
      hasInsecureLibpqCompat = true;
    }
  }

  if (hasInsecureSslParam) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: insecure ssl parameter "${insecureSslParamVal}" is not permitted.`,
      'DSN_INSECURE_SSL'
    );
  }

  if (hasInsecureLibpqCompat) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: uselibpqcompat=true is not permitted; explicit sslmode=${REQUIRED_REMOTE_SSL_MODE} is required.`,
      'DSN_INSECURE_SSL'
    );
  }

  if (!isLoopback && sslModes.length === 0) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: remote ${dsnLabel} requires explicit sslmode=${REQUIRED_REMOTE_SSL_MODE} (missing sslmode parameter).`,
      'DSN_INSECURE_SSL'
    );
  }

  if (sslModes.length > 1) {
    const uniqueModes = Array.from(new Set(sslModes));
    if (uniqueModes.length > 1) {
      throw new NeonBranchGuardError(
        `Live test connection blocked: conflicting sslmode parameters detected in ${dsnLabel} (${uniqueModes.join(', ')}); exactly one explicit sslmode=${REQUIRED_REMOTE_SSL_MODE} is required.`,
        'DSN_INSECURE_SSL'
      );
    }
    throw new NeonBranchGuardError(
      `Live test connection blocked: duplicate sslmode parameter detected in ${dsnLabel} (${sslModes.length} instances); exactly one explicit sslmode=${REQUIRED_REMOTE_SSL_MODE} is required.`,
      'DSN_INSECURE_SSL'
    );
  }

  if (sslModes.length === 1) {
    const singleMode = sslModes[0];
    if (INSECURE_SSL_MODES.has(singleMode)) {
      throw new NeonBranchGuardError(
        `Live test connection blocked: insecure sslmode "${singleMode}" is not permitted.`,
        'DSN_INSECURE_SSL'
      );
    }
    if (!isLoopback && singleMode !== REQUIRED_REMOTE_SSL_MODE) {
      throw new NeonBranchGuardError(
        `Live test connection blocked: remote ${dsnLabel} requires explicit sslmode=${REQUIRED_REMOTE_SSL_MODE} (received "${singleMode}").`,
        'DSN_INSECURE_SSL'
      );
    }
  }

  if (!isLoopback) {
    const envSslMode = trimSurroundingAsciiWhitespace(env.PGSSLMODE ?? '').toLowerCase();
    if (envSslMode && envSslMode !== REQUIRED_REMOTE_SSL_MODE) {
      throw new NeonBranchGuardError(
        `Live test connection blocked: remote ${dsnLabel} must enforce sslmode=${REQUIRED_REMOTE_SSL_MODE} (PGSSLMODE was set to "${envSslMode}").`,
        'DSN_INSECURE_SSL'
      );
    }
  }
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
  requireCredentials?: boolean;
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
  if (!trimSurroundingAsciiWhitespace(rawAllowedHost)) {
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

  const requireCredentials = options.requireCredentials !== false;
  const { normalizedDsn, parsed, username } = normalizeAndValidatePostgresDsn(
    options.dsn,
    dsnLabel,
    {
      requireUsername: requireCredentials,
      requirePassword: requireCredentials,
    }
  );

  if (username && forbiddenSet?.has(username)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} must not authenticate as privileged or forbidden role "${username}".`,
      'DSN_FORBIDDEN_ROLE'
    );
  }
  if (expectedUsername && username !== expectedUsername) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} must authenticate as "${expectedUsername}".`,
      'DSN_ROLE_MISMATCH'
    );
  }

  const hostname = extractSafeHostnameFromUrl(parsed, dsnLabel);

  // Check for forbidden query parameters overriding connection credentials
  for (const [key] of parsed.searchParams.entries()) {
    const lowerKey = key.toLowerCase();
    if (FORBIDDEN_DSN_QUERY_PARAMS.has(lowerKey)) {
      throw new NeonBranchGuardError(
        `${dsnLabel} must not contain the "${lowerKey}" query parameter (target/credential override is forbidden).`,
        'DSN_INVALID_QUERY'
      );
    }
  }

  // Authoritative single-function SSL/TLS mode validation
  assertAuthoritativePostgresSslMode({
    parsedUrl: parsed,
    dsnLabel,
    hostname,
    env,
  });

  const rawPath = (parsed.pathname ?? '').replace(/^\/+/, '');
  if (!rawPath) {
    throw new NeonBranchGuardError(
      `${dsnLabel} is malformed (missing database name).`,
      'DSN_INVALID_DATABASE'
    );
  }
  let databaseName: string;
  try {
    databaseName = decodeURIComponent(rawPath);
  } catch {
    throw new NeonBranchGuardError(
      `${dsnLabel} is malformed (invalid percent-encoding in database name).`,
      'DSN_INVALID_DATABASE'
    );
  }
  if (
    !databaseName ||
    databaseName !== databaseName.trim() ||
    databaseName.includes('/') ||
    databaseName.includes('\\') ||
    /[\x00-\x1f\x7f]/.test(databaseName)
  ) {
    throw new NeonBranchGuardError(
      `${dsnLabel} contains an invalid database name.`,
      'DSN_INVALID_DATABASE'
    );
  }

  if (isProductionDesignatedHost(hostname, blockedHosts)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} hostname "${hostname}" is designated as a Production/blocked database target.`,
      'DSN_FORBIDDEN_HOST'
    );
  }
  if (requireDirect && isNeonPoolerHostname(hostname)) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} hostname "${hostname}" is a pooler endpoint; direct (non-pooler) endpoint is required.`,
      'DSN_FORBIDDEN_HOST'
    );
  }
  if (hostname !== allowedHostname) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${dsnLabel} hostname "${hostname}" does not match ${HISTORY_LIVE_ALLOWED_HOST_ENV} ("${allowedHostname}").`,
      'DSN_HOST_MISMATCH'
    );
  }

  return {
    normalizedDsn,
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

function assertCredentialSeparation(
  adminDsn: string,
  runtimeDsn: string
): void {
  if (adminDsn === runtimeDsn) {
    throw new NeonBranchGuardError(
      'Live test connection blocked: VERIQ_HISTORY_LIVE_ADMIN_URL must remain separate from runtime history credentials.'
    );
  }
  const adminCreds = extractPostgresDsnCredentials(adminDsn);
  const rtCreds = extractPostgresDsnCredentials(runtimeDsn);
  if (adminCreds && rtCreds) {
    if (adminCreds.user && rtCreds.user && adminCreds.user === rtCreds.user) {
      throw new NeonBranchGuardError(
        'Live test connection blocked: VERIQ_HISTORY_LIVE_ADMIN_URL must not reuse the runtime history database role.'
      );
    }
    if (adminCreds.password && rtCreds.password && adminCreds.password === rtCreds.password) {
      throw new NeonBranchGuardError(
        'Live test connection blocked: VERIQ_HISTORY_LIVE_ADMIN_URL must not reuse the runtime history password.'
      );
    }
  }
}

/**
 * Authoritative single-source validation for a History live integration DSN
 * (either runtime VERIQ_HISTORY_LIVE_DB_URL or optional VERIQ_HISTORY_LIVE_ADMIN_URL).
 * Never falls back to DATABASE_URL and never mutates password characters.
 */
export function assertSafeHistoryLiveDsn(
  dsn: string | undefined,
  label: string,
  requireDirect: boolean,
  env: NodeJS.ProcessEnv = process.env
): { url: URL; normalizedDsn: string; target: ValidatedLiveNeonTarget } {
  const configuredRequiredRole = trimSurroundingAsciiWhitespace(
    env[HISTORY_REQUIRED_DB_ROLE_ENV] ?? ''
  );
  if (!configuredRequiredRole || configuredRequiredRole !== HISTORY_DEFAULT_REQUIRED_ROLE) {
    throw new NeonBranchGuardError(
      `Live test connection blocked: ${HISTORY_REQUIRED_DB_ROLE_ENV} is mandatory and must be "${HISTORY_DEFAULT_REQUIRED_ROLE}".`
    );
  }

  const isRuntimeHistoryDsn = label === HISTORY_LIVE_DB_URL_ENV;
  const target = validateLiveNeonTarget({
    dsn,
    dsnLabel: label,
    requireDirect,
    expectedUsername: isRuntimeHistoryDsn ? HISTORY_DEFAULT_REQUIRED_ROLE : undefined,
    forbiddenUsernames: isRuntimeHistoryDsn
      ? FORBIDDEN_HISTORY_RUNTIME_DB_ROLES
      : FORBIDDEN_HISTORY_ADMIN_DB_ROLES,
    env,
  });

  if (isRuntimeHistoryDsn) {
    const rawRuntimeAppDsn = env.DATABASE_URL_HISTORY;
    if (rawRuntimeAppDsn !== undefined && rawRuntimeAppDsn !== '') {
      validateLiveNeonTarget({
        dsn: rawRuntimeAppDsn,
        dsnLabel: 'DATABASE_URL_HISTORY',
        requireDirect: false,
        expectedUsername: HISTORY_DEFAULT_REQUIRED_ROLE,
        forbiddenUsernames: FORBIDDEN_HISTORY_RUNTIME_DB_ROLES,
        env,
      });
    }
  } else if (label === HISTORY_LIVE_ADMIN_URL_ENV) {
    for (const candidateRaw of [env[HISTORY_LIVE_DB_URL_ENV], env.DATABASE_URL_HISTORY]) {
      if (candidateRaw === undefined || candidateRaw === '' || /^[ \t]+$/.test(candidateRaw)) {
        continue;
      }
      const rtCreds = extractPostgresDsnCredentials(candidateRaw);
      const adminCreds = extractPostgresDsnCredentials(target.normalizedDsn);
      if (target.normalizedDsn === candidateRaw) {
        throw new NeonBranchGuardError(
          'Live test connection blocked: VERIQ_HISTORY_LIVE_ADMIN_URL must remain separate from runtime history credentials.',
          'CREDENTIAL_SEPARATION_VIOLATION'
        );
      }
      if (adminCreds && rtCreds) {
        if (adminCreds.user && rtCreds.user && adminCreds.user === rtCreds.user) {
          throw new NeonBranchGuardError(
            'Live test connection blocked: VERIQ_HISTORY_LIVE_ADMIN_URL must not reuse the runtime history database role.',
            'CREDENTIAL_SEPARATION_VIOLATION'
          );
        }
        if (adminCreds.password && rtCreds.password && adminCreds.password === rtCreds.password) {
          throw new NeonBranchGuardError(
            'Live test connection blocked: VERIQ_HISTORY_LIVE_ADMIN_URL must not reuse the runtime history password.',
            'CREDENTIAL_SEPARATION_VIOLATION'
          );
        }
      }
    }
  }

  return {
    url: new URL(target.normalizedDsn),
    normalizedDsn: target.normalizedDsn,
    target,
  };
}

/**
 * Validates the complete History live integration environment contract at once
 * (used identically by tests/historyLiveIntegration.test.ts and diagnostics).
 * Clearly separates missing secrets, malformed DSNs, forbidden hosts/roles, and
 * optional admin URL validation without opening connections, trimming/rewriting
 * credentials, or leaking secrets.
 */
export function validateHistoryLiveTestEnv(
  env: NodeJS.ProcessEnv = process.env
): ValidatedHistoryLiveTestEnv {
  const runtimeRaw = env[HISTORY_LIVE_DB_URL_ENV];
  if (runtimeRaw === undefined) {
    throw new NeonBranchGuardError(
      `Missing required secret configuration: ${HISTORY_LIVE_DB_URL_ENV} (mapped from GitHub Secret ${HISTORY_LIVE_TEST_ENV_CONTRACT.githubRuntimeSecretName}) is not set (DATABASE_URL fallback is forbidden).`,
      'DSN_MISSING'
    );
  }
  assertNoForbiddenRawChars(runtimeRaw, HISTORY_LIVE_DB_URL_ENV);
  if (runtimeRaw === '' || /^[ \t]+$/.test(runtimeRaw)) {
    throw new NeonBranchGuardError(
      `Missing required secret configuration: ${HISTORY_LIVE_DB_URL_ENV} (mapped from GitHub Secret ${HISTORY_LIVE_TEST_ENV_CONTRACT.githubRuntimeSecretName}) is empty (DATABASE_URL fallback is forbidden).`,
      'DSN_EMPTY'
    );
  }

  const runtimeValidated = assertSafeHistoryLiveDsn(
    runtimeRaw,
    HISTORY_LIVE_DB_URL_ENV,
    false,
    env
  );

  let adminDsn: string | null = null;
  let adminUrl: URL | null = null;
  let adminTarget: ValidatedLiveNeonTarget | null = null;

  const adminRaw = env[HISTORY_LIVE_ADMIN_URL_ENV];
  if (adminRaw !== undefined && adminRaw !== '') {
    assertNoForbiddenRawChars(adminRaw, HISTORY_LIVE_ADMIN_URL_ENV);
    if (/^[ \t]+$/.test(adminRaw)) {
      throw new NeonBranchGuardError(
        `${HISTORY_LIVE_ADMIN_URL_ENV} is malformed (contains whitespace without a connection URL).`,
        'DSN_EMPTY'
      );
    }
    const adminValidated = assertSafeHistoryLiveDsn(
      adminRaw,
      HISTORY_LIVE_ADMIN_URL_ENV,
      true,
      env
    );
    assertCredentialSeparation(adminValidated.normalizedDsn, runtimeValidated.normalizedDsn);
    adminDsn = adminValidated.normalizedDsn;
    adminUrl = adminValidated.url;
    adminTarget = adminValidated.target;
  }

  return {
    liveEnabled: env[HISTORY_LIVE_TESTS_ENV] === '1',
    requiredRole: HISTORY_DEFAULT_REQUIRED_ROLE,
    runtimeDsn: runtimeValidated.normalizedDsn,
    runtimeUrl: runtimeValidated.url,
    runtimeTarget: runtimeValidated.target,
    adminDsn,
    adminUrl,
    adminTarget,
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
  const isPermittedSchema =
    schemaName === 'public' ||
    (schemaName === 'pg_catalog' && databaseUser === 'veriq_api_history');
  if (!isPermittedSchema) {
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

  const dsn = target.normalizedDsn;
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
