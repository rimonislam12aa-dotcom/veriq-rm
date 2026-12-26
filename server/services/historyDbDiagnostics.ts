import { URL } from 'node:url';
import {
  inspectHistoryDsnQueryOverrides,
  resolveHistoryPostgresConnectionString,
} from '../historyStore.js';
import { isNeonPoolerHostname } from './neonBranchGuard.js';

export type SelectedHistoryEnvVar = 'DATABASE_URL_HISTORY' | 'DATABASE_URL' | 'PG*' | 'NONE';
export type HistoryPasswordSource = 'dsn' | 'pgpassword_env' | 'none';
export type HistoryDsnParseError =
  | 'invalid_url'
  | 'invalid_scheme'
  | 'malformed_percent_encoding'
  | null;

/**
 * Strictly non-secret metadata describing how the history/worker/event-outbox
 * PostgreSQL pool resolves its target connection. Never contains passwords,
 * complete DSNs, tokens, or raw query parameter values.
 */
export interface HistoryDbTargetDiagnostics {
  selectedEnvVar: SelectedHistoryEnvVar;
  nodeEnv: string;
  hostname: string | null;
  port: string | null;
  database: string | null;
  username: string | null;
  effectiveUser: string | null;
  hasQueryUserOverride: boolean;
  hasQueryOptionsRoleOverride: boolean;
  hasQueryTargetOverride: boolean;
  sslMode: string;
  passwordPresent: boolean;
  passwordSource: HistoryPasswordSource;
  doubleEncodedHint: boolean;
  unencodedPercentHint: boolean;
  whitespaceHint: boolean;
  isPoolerEndpoint: boolean;
  hasEndpointOption: boolean;
  hasChannelBindingParam: boolean;
  parseError: HistoryDsnParseError;
  sameHostAsDatabaseUrl: boolean | null;
  sameDatabaseAsDatabaseUrl: boolean | null;
  sameUserAsDatabaseUrl: boolean | null;
}

const DOUBLE_ENCODING_RE = /%25[0-9a-fA-F]{2}/;
const UNENCODED_PERCENT_RE = /%(?![0-9a-fA-F]{2})/;

function getQueryParamCaseInsensitive(parsed: URL, targetName: string): string | null {
  const lower = targetName.toLowerCase();
  let found: string | null = null;
  for (const [k, v] of parsed.searchParams.entries()) {
    if (k.toLowerCase() === lower) {
      found = v.trim();
    }
  }
  return found;
}

function parseBasicUrlParts(rawDsn: string): {
  hostname: string | null;
  port: string | null;
  database: string | null;
  username: string | null;
} | null {
  try {
    const parsed = new URL(rawDsn);
    if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
      return null;
    }
    const hostname = parsed.hostname ? parsed.hostname.replace(/^\[(.+)\]$/, '$1').toLowerCase() : null;
    const port = parsed.port || '5432';
    const rawPath = (parsed.pathname ?? '').replace(/^\/+/, '');
    const database = rawPath ? decodeURIComponent(rawPath) : null;
    const username = parsed.username ? decodeURIComponent(parsed.username) : null;
    return { hostname, port, database, username };
  } catch {
    return null;
  }
}

export function resolveSelectedHistoryEnvVar(
  env: NodeJS.ProcessEnv = process.env
): SelectedHistoryEnvVar {
  if ((env.DATABASE_URL_HISTORY ?? '').trim()) {
    return 'DATABASE_URL_HISTORY';
  }
  if (env.NODE_ENV !== 'production' && env.ALLOW_SHARED_HISTORY_DATABASE_URL === 'true') {
    if ((env.DATABASE_URL ?? '').trim()) {
      return 'DATABASE_URL';
    }
    if ((env.PGHOST ?? '').trim() && (env.PGDATABASE ?? '').trim()) {
      return 'PG*';
    }
  }
  return 'NONE';
}

export function inspectHistoryDbTarget(
  env: NodeJS.ProcessEnv = process.env
): HistoryDbTargetDiagnostics {
  const selectedEnvVar = resolveSelectedHistoryEnvVar(env);
  const nodeEnv = (env.NODE_ENV ?? '').trim() || 'unset';
  const envSslMode = (env.PGSSLMODE ?? '').trim().toLowerCase();
  const hasPgPasswordEnv = Boolean(env.PGPASSWORD && env.PGPASSWORD.length > 0);
  const isProd = nodeEnv === 'production';

  let dsn: string | null = null;
  try {
    dsn = resolveHistoryPostgresConnectionString(env);
  } catch {
    return {
      selectedEnvVar,
      nodeEnv,
      hostname: null,
      port: null,
      database: null,
      username: null,
      effectiveUser: null,
      hasQueryUserOverride: false,
      hasQueryOptionsRoleOverride: false,
      hasQueryTargetOverride: false,
      sslMode: envSslMode ? `env:${envSslMode}` : isProd ? 'prod-enforced-verify-full' : 'unspecified',
      passwordPresent: false,
      passwordSource: 'none',
      doubleEncodedHint: false,
      unencodedPercentHint: false,
      whitespaceHint: false,
      isPoolerEndpoint: false,
      hasEndpointOption: false,
      hasChannelBindingParam: false,
      parseError: 'invalid_url',
      sameHostAsDatabaseUrl: null,
      sameDatabaseAsDatabaseUrl: null,
      sameUserAsDatabaseUrl: null,
    };
  }

  if (!dsn) {
    return {
      selectedEnvVar,
      nodeEnv,
      hostname: null,
      port: null,
      database: null,
      username: null,
      effectiveUser: null,
      hasQueryUserOverride: false,
      hasQueryOptionsRoleOverride: false,
      hasQueryTargetOverride: false,
      sslMode: envSslMode ? `env:${envSslMode}` : isProd ? 'prod-enforced-verify-full' : 'unspecified',
      passwordPresent: false,
      passwordSource: 'none',
      doubleEncodedHint: false,
      unencodedPercentHint: false,
      whitespaceHint: false,
      isPoolerEndpoint: false,
      hasEndpointOption: false,
      hasChannelBindingParam: false,
      parseError: null,
      sameHostAsDatabaseUrl: null,
      sameDatabaseAsDatabaseUrl: null,
      sameUserAsDatabaseUrl: null,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(dsn);
  } catch {
    return {
      selectedEnvVar,
      nodeEnv,
      hostname: null,
      port: null,
      database: null,
      username: null,
      effectiveUser: null,
      hasQueryUserOverride: false,
      hasQueryOptionsRoleOverride: false,
      hasQueryTargetOverride: false,
      sslMode: envSslMode ? `env:${envSslMode}` : isProd ? 'prod-enforced-verify-full' : 'unspecified',
      passwordPresent: false,
      passwordSource: 'none',
      doubleEncodedHint: false,
      unencodedPercentHint: false,
      whitespaceHint: false,
      isPoolerEndpoint: false,
      hasEndpointOption: false,
      hasChannelBindingParam: false,
      parseError: 'invalid_url',
      sameHostAsDatabaseUrl: null,
      sameDatabaseAsDatabaseUrl: null,
      sameUserAsDatabaseUrl: null,
    };
  }

  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    return {
      selectedEnvVar,
      nodeEnv,
      hostname: null,
      port: null,
      database: null,
      username: null,
      effectiveUser: null,
      hasQueryUserOverride: false,
      hasQueryOptionsRoleOverride: false,
      hasQueryTargetOverride: false,
      sslMode: envSslMode ? `env:${envSslMode}` : isProd ? 'prod-enforced-verify-full' : 'unspecified',
      passwordPresent: false,
      passwordSource: 'none',
      doubleEncodedHint: false,
      unencodedPercentHint: false,
      whitespaceHint: false,
      isPoolerEndpoint: false,
      hasEndpointOption: false,
      hasChannelBindingParam: false,
      parseError: 'invalid_scheme',
      sameHostAsDatabaseUrl: null,
      sameDatabaseAsDatabaseUrl: null,
      sameUserAsDatabaseUrl: null,
    };
  }

  let parseError: HistoryDsnParseError = null;
  let username: string | null = null;
  try {
    username = parsed.username ? decodeURIComponent(parsed.username).trim() || null : null;
  } catch {
    parseError = 'malformed_percent_encoding';
  }
  if (!username && (env.PGUSER ?? '').trim()) {
    username = (env.PGUSER ?? '').trim();
  }

  let database: string | null = null;
  const rawPath = (parsed.pathname ?? '').replace(/^\/+/, '');
  if (rawPath) {
    try {
      database = decodeURIComponent(rawPath) || null;
    } catch {
      parseError = 'malformed_percent_encoding';
    }
  } else if ((env.PGDATABASE ?? '').trim()) {
    database = (env.PGDATABASE ?? '').trim();
  }

  const rawPassword = parsed.password ?? '';
  const hasDsnPassword = rawPassword.length > 0;
  let doubleEncodedHint = false;
  let unencodedPercentHint = false;
  let whitespaceHint = false;

  if (hasDsnPassword) {
    doubleEncodedHint = DOUBLE_ENCODING_RE.test(rawPassword);
    unencodedPercentHint = UNENCODED_PERCENT_RE.test(rawPassword);
    try {
      const decodedPw = decodeURIComponent(rawPassword);
      whitespaceHint = decodedPw !== decodedPw.trim();
    } catch {
      parseError = 'malformed_percent_encoding';
    }
  }

  const passwordSource: HistoryPasswordSource = hasDsnPassword
    ? 'dsn'
    : hasPgPasswordEnv
      ? 'pgpassword_env'
      : 'none';

  const hostname = parsed.hostname
    ? parsed.hostname.replace(/^\[(.+)\]$/, '$1').toLowerCase()
    : ((env.PGHOST ?? '').trim().toLowerCase() || null);
  const port = parsed.port || (env.PGPORT ?? '').trim() || '5432';

  const urlSslMode = getQueryParamCaseInsensitive(parsed, 'sslmode')?.toLowerCase() ?? null;
  const sslMode = isProd
    ? urlSslMode
      ? `verify-full(url:${urlSslMode})`
      : envSslMode
        ? `verify-full(env:${envSslMode})`
        : 'prod-enforced-verify-full'
    : urlSslMode ?? (envSslMode ? `env:${envSslMode}` : 'unspecified');

  const optionsParam = getQueryParamCaseInsensitive(parsed, 'options') ?? '';
  const hasEndpointOption = /\bendpoint\s*=/i.test(optionsParam);
  const hasChannelBindingParam = getQueryParamCaseInsensitive(parsed, 'channel_binding') !== null;

  let sameHostAsDatabaseUrl: boolean | null = null;
  let sameDatabaseAsDatabaseUrl: boolean | null = null;
  let sameUserAsDatabaseUrl: boolean | null = null;
  const primaryRaw = (env.DATABASE_URL ?? '').trim();
  if (selectedEnvVar === 'DATABASE_URL_HISTORY' && primaryRaw) {
    const primaryParts = parseBasicUrlParts(primaryRaw);
    if (primaryParts) {
      sameHostAsDatabaseUrl =
        hostname !== null && primaryParts.hostname !== null
          ? hostname === primaryParts.hostname
          : null;
      sameDatabaseAsDatabaseUrl =
        database !== null && primaryParts.database !== null
          ? database === primaryParts.database
          : null;
      sameUserAsDatabaseUrl =
        username !== null && primaryParts.username !== null
          ? username === primaryParts.username
          : null;
    }
  }

  const queryOverrides = inspectHistoryDsnQueryOverrides(dsn);
  const effectiveUser = queryOverrides.queryUser ?? username;

  return {
    selectedEnvVar,
    nodeEnv,
    hostname,
    port,
    database,
    username,
    effectiveUser,
    hasQueryUserOverride: queryOverrides.hasQueryUserOverride,
    hasQueryOptionsRoleOverride: queryOverrides.hasQueryOptionsRoleOverride,
    hasQueryTargetOverride: queryOverrides.hasQueryTargetOverride,
    sslMode,
    passwordPresent: hasDsnPassword,
    passwordSource,
    doubleEncodedHint,
    unencodedPercentHint,
    whitespaceHint,
    isPoolerEndpoint: hostname ? isNeonPoolerHostname(hostname) : false,
    hasEndpointOption,
    hasChannelBindingParam,
    parseError,
    sameHostAsDatabaseUrl,
    sameDatabaseAsDatabaseUrl,
    sameUserAsDatabaseUrl,
  };
}

export function formatSafeHistoryDbTargetSummary(
  diag: HistoryDbTargetDiagnostics,
  authOk?: boolean
): string {
  const parts = [
    `env=${diag.selectedEnvVar}`,
    `host=${diag.hostname ?? 'none'}`,
    `port=${diag.port ?? 'none'}`,
    `db=${diag.database ?? 'none'}`,
    `user=${diag.username ?? 'none'}`,
    `effectiveUser=${diag.effectiveUser ?? 'none'}`,
    `queryUserOverride=${diag.hasQueryUserOverride}`,
    `queryOptionsRoleOverride=${diag.hasQueryOptionsRoleOverride}`,
    `queryTargetOverride=${diag.hasQueryTargetOverride}`,
    `sslmode=${diag.sslMode}`,
    `passwordPresent=${diag.passwordPresent}`,
    `passwordSource=${diag.passwordSource}`,
    `doubleEncodedHint=${diag.doubleEncodedHint}`,
    `unencodedPercentHint=${diag.unencodedPercentHint}`,
    `whitespaceHint=${diag.whitespaceHint}`,
    `pooler=${diag.isPoolerEndpoint}`,
    `endpointOption=${diag.hasEndpointOption}`,
    `channelBinding=${diag.hasChannelBindingParam}`,
    `parseError=${diag.parseError ?? 'none'}`,
  ];
  if (diag.sameHostAsDatabaseUrl !== null) {
    parts.push(`sameHostAsDATABASE_URL=${diag.sameHostAsDatabaseUrl}`);
  }
  if (diag.sameDatabaseAsDatabaseUrl !== null) {
    parts.push(`sameDbAsDATABASE_URL=${diag.sameDatabaseAsDatabaseUrl}`);
  }
  if (diag.sameUserAsDatabaseUrl !== null) {
    parts.push(`sameUserAsDATABASE_URL=${diag.sameUserAsDatabaseUrl}`);
  }
  if (typeof authOk === 'boolean') {
    parts.push(`authOk=${authOk}`);
  }
  return `[veriq-history-diag] ${parts.join(' ')}`;
}
