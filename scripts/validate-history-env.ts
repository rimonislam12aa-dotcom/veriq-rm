import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  FORBIDDEN_HISTORY_DB_ROLES,
  HISTORY_DEFAULT_REQUIRED_DB_ROLE,
  assertHistoryRuntimeDsnRole,
} from '../server/historyStore.js';
import {
  EXPECTED_NEON_BRANCH_ID_ENV,
  EXPECTED_NEON_PROJECT_ID_ENV,
  HISTORY_LIVE_ALLOWED_HOST_ENV,
  HISTORY_LIVE_BLOCKED_HOSTS_ENV,
  isLoopbackHostname,
  isNeonPoolerHostname,
  normalizeBareHostname,
  validateLiveNeonTarget,
} from '../server/services/neonBranchGuard.js';
import {
  HISTORY_ROLE_ADMIN_DSN_ENV,
  HISTORY_ROLE_PROVISION_CONFIRM_ENV,
  HISTORY_ROLE_PROVISION_CONFIRM_VALUE,
  HISTORY_ROLE_VERIFIER_ENV,
  validateHistoryRoleProvisionConfig,
} from './provision-history-role.js';

export type EnvCheckStatus = 'PASS' | 'FAIL' | 'MISSING';

export interface EnvCheckEntry {
  name: string;
  status: EnvCheckStatus;
}

const SCRAM_SHA256_VERIFIER_RE =
  /^SCRAM-SHA-256\$[1-9][0-9]*:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;
const PROD_HOST_TOKEN_RE = /(?:^|[.\-_])(prod|production)(?:$|[.\-_])/i;
const FORBIDDEN_ADMIN_ROLES = new Set([
  'veriq_api_history',
  'veriq_api_ro',
  'veriq_backup_ro',
  'veriq_crawler_rw',
]);

const PLACEHOLDER_ID_RE = /(?:change_me|placeholder|^<.*>$|^todo$|^tbd$|^example)/i;

function checkNeonId(env: NodeJS.ProcessEnv, key: string): EnvCheckStatus {
  const raw = (env[key] ?? '').trim();
  if (!raw) return 'MISSING';
  if (PLACEHOLDER_ID_RE.test(raw) || /[\s\x00-\x1f\x7f]/.test(raw)) return 'FAIL';
  return 'PASS';
}

function parseBlockedHostsSafe(env: NodeJS.ProcessEnv): {
  status: EnvCheckStatus;
  hosts: Set<string>;
} {
  const raw = (env[HISTORY_LIVE_BLOCKED_HOSTS_ENV] ?? '').trim();
  if (!raw) return { status: 'MISSING', hosts: new Set() };

  const hosts = new Set<string>();
  for (const part of raw.split(',')) {
    const candidate = part.trim();
    if (!candidate) return { status: 'FAIL', hosts: new Set() };
    try {
      const normalized = normalizeBareHostname(candidate, HISTORY_LIVE_BLOCKED_HOSTS_ENV);
      if (hosts.has(normalized) || !/\.neon\.tech$/i.test(normalized)) {
        return { status: 'FAIL', hosts: new Set() };
      }
      hosts.add(normalized);
    } catch {
      return { status: 'FAIL', hosts: new Set() };
    }
  }
  return { status: hosts.size > 0 ? 'PASS' : 'FAIL', hosts };
}

function checkBlockedDirectAndPooler(
  blockedStatus: EnvCheckStatus,
  blockedHosts: ReadonlySet<string>
): EnvCheckStatus {
  if (blockedStatus !== 'PASS') return blockedStatus;
  let hasDirect = false;
  let hasPooler = false;
  for (const h of blockedHosts) {
    if (isNeonPoolerHostname(h)) hasPooler = true;
    else hasDirect = true;
  }
  return hasDirect && hasPooler ? 'PASS' : 'FAIL';
}

function checkAllowedHost(
  env: NodeJS.ProcessEnv,
  blockedHosts: ReadonlySet<string>
): EnvCheckStatus {
  const raw = (env[HISTORY_LIVE_ALLOWED_HOST_ENV] ?? '').trim();
  if (!raw) return 'MISSING';
  try {
    const host = normalizeBareHostname(raw, HISTORY_LIVE_ALLOWED_HOST_ENV);
    if (
      isLoopbackHostname(host) ||
      isNeonPoolerHostname(host) ||
      PROD_HOST_TOKEN_RE.test(host) ||
      blockedHosts.has(host) ||
      !/\.neon\.tech$/i.test(host)
    ) {
      return 'FAIL';
    }
    return 'PASS';
  } catch {
    return 'FAIL';
  }
}

function checkTlsEnvOverrides(env: NodeJS.ProcessEnv): EnvCheckStatus {
  const rejectEnv = (env.DATABASE_SSL_REJECT_UNAUTHORIZED ?? '').trim().toLowerCase();
  if (rejectEnv === 'false' || rejectEnv === '0' || rejectEnv === 'no') {
    return 'FAIL';
  }
  const pgSslMode = (env.PGSSLMODE ?? '').trim().toLowerCase();
  if (pgSslMode && pgSslMode !== 'verify-full') {
    return 'FAIL';
  }
  return 'PASS';
}

function checkAdminDsn(env: NodeJS.ProcessEnv, key: string): EnvCheckStatus {
  const raw = (env[key] ?? '').trim();
  if (!raw) return 'MISSING';
  try {
    const target = validateLiveNeonTarget({
      dsn: raw,
      dsnLabel: key,
      requireDirect: true,
      forbiddenUsernames: FORBIDDEN_ADMIN_ROLES,
      env,
    });
    if (!target.username || isLoopbackHostname(target.hostname)) {
      return 'FAIL';
    }
    return 'PASS';
  } catch {
    return 'FAIL';
  }
}

function checkRuntimeDsn(env: NodeJS.ProcessEnv, key: string): EnvCheckStatus {
  const raw = (env[key] ?? '').trim();
  if (!raw) return 'MISSING';
  try {
    assertHistoryRuntimeDsnRole(raw, {
      ...env,
      NODE_ENV: 'production',
      HISTORY_REQUIRED_DB_ROLE: HISTORY_DEFAULT_REQUIRED_DB_ROLE,
    });
    const target = validateLiveNeonTarget({
      dsn: raw,
      dsnLabel: key,
      requireDirect: false,
      expectedUsername: HISTORY_DEFAULT_REQUIRED_DB_ROLE,
      forbiddenUsernames: FORBIDDEN_HISTORY_DB_ROLES,
      env,
    });
    if (isLoopbackHostname(target.hostname)) {
      return 'FAIL';
    }
    return 'PASS';
  } catch {
    return 'FAIL';
  }
}

function extractCredentials(dsn: string): { user: string; password: string } | null {
  try {
    const parsed = new URL(dsn);
    if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') return null;
    return {
      user: parsed.username ? decodeURIComponent(parsed.username).trim() : '',
      password: parsed.password ? decodeURIComponent(parsed.password) : '',
    };
  } catch {
    return null;
  }
}

function checkCredentialSeparation(env: NodeJS.ProcessEnv): EnvCheckStatus {
  const admins = [
    (env[HISTORY_ROLE_ADMIN_DSN_ENV] ?? '').trim(),
    (env.VERIQ_HISTORY_LIVE_ADMIN_URL ?? '').trim(),
  ].filter(Boolean);
  const runtimes = [
    (env.DATABASE_URL_HISTORY ?? '').trim(),
    (env.VERIQ_HISTORY_LIVE_DB_URL ?? '').trim(),
  ].filter(Boolean);

  if (admins.length === 0 && runtimes.length === 0) return 'MISSING';
  for (const admin of admins) {
    const adminCreds = extractCredentials(admin);
    for (const rt of runtimes) {
      if (admin === rt) return 'FAIL';
      const rtCreds = extractCredentials(rt);
      if (adminCreds && rtCreds) {
        if (adminCreds.user && rtCreds.user && adminCreds.user === rtCreds.user) return 'FAIL';
        if (adminCreds.password && rtCreds.password && adminCreds.password === rtCreds.password) {
          return 'FAIL';
        }
      }
    }
  }
  if (admins.length === 0 || runtimes.length === 0) return 'MISSING';
  return 'PASS';
}

/**
 * Pure zero-connection validation over an explicit env object (never reads .env).
 * Returns ONLY gate names and PASS / FAIL / MISSING statuses.
 */
export function evaluateHistoryEnvReadiness(
  env: NodeJS.ProcessEnv = process.env
): EnvCheckEntry[] {
  const confirmRaw = (env[HISTORY_ROLE_PROVISION_CONFIRM_ENV] ?? '').trim();
  const confirmStatus: EnvCheckStatus = !confirmRaw
    ? 'MISSING'
    : confirmRaw === HISTORY_ROLE_PROVISION_CONFIRM_VALUE
      ? 'PASS'
      : 'FAIL';

  const verifierRaw = (env[HISTORY_ROLE_VERIFIER_ENV] ?? '').trim();
  const verifierStatus: EnvCheckStatus = !verifierRaw
    ? 'MISSING'
    : SCRAM_SHA256_VERIFIER_RE.test(verifierRaw)
      ? 'PASS'
      : 'FAIL';

  const requiredRoleRaw = (env.HISTORY_REQUIRED_DB_ROLE ?? '').trim();
  const requiredRoleStatus: EnvCheckStatus = !requiredRoleRaw
    ? 'MISSING'
    : requiredRoleRaw === HISTORY_DEFAULT_REQUIRED_DB_ROLE
      ? 'PASS'
      : 'FAIL';

  const blocked = parseBlockedHostsSafe(env);
  const allowedStatus = checkAllowedHost(env, blocked.hosts);
  const blockedCoverageStatus = checkBlockedDirectAndPooler(blocked.status, blocked.hosts);
  const tlsOverrideStatus = checkTlsEnvOverrides(env);

  let provisionGateStatus: EnvCheckStatus = 'PASS';
  try {
    validateHistoryRoleProvisionConfig(env);
  } catch {
    const anyMissing =
      confirmStatus === 'MISSING' ||
      verifierStatus === 'MISSING' ||
      checkNeonId(env, EXPECTED_NEON_PROJECT_ID_ENV) === 'MISSING' ||
      checkNeonId(env, EXPECTED_NEON_BRANCH_ID_ENV) === 'MISSING' ||
      blocked.status === 'MISSING' ||
      allowedStatus === 'MISSING' ||
      !(env[HISTORY_ROLE_ADMIN_DSN_ENV] ?? '').trim();
    provisionGateStatus = anyMissing ? 'MISSING' : 'FAIL';
  }

  return [
    { name: HISTORY_ROLE_PROVISION_CONFIRM_ENV, status: confirmStatus },
    { name: HISTORY_ROLE_VERIFIER_ENV, status: verifierStatus },
    { name: EXPECTED_NEON_PROJECT_ID_ENV, status: checkNeonId(env, EXPECTED_NEON_PROJECT_ID_ENV) },
    { name: EXPECTED_NEON_BRANCH_ID_ENV, status: checkNeonId(env, EXPECTED_NEON_BRANCH_ID_ENV) },
    { name: HISTORY_LIVE_BLOCKED_HOSTS_ENV, status: blocked.status },
    { name: 'BLOCKED_HOSTS_DIRECT_AND_POOLER', status: blockedCoverageStatus },
    { name: HISTORY_LIVE_ALLOWED_HOST_ENV, status: allowedStatus },
    { name: 'TLS_ENV_OVERRIDES', status: tlsOverrideStatus },
    { name: HISTORY_ROLE_ADMIN_DSN_ENV, status: checkAdminDsn(env, HISTORY_ROLE_ADMIN_DSN_ENV) },
    { name: 'VERIQ_HISTORY_LIVE_ADMIN_URL', status: checkAdminDsn(env, 'VERIQ_HISTORY_LIVE_ADMIN_URL') },
    { name: 'HISTORY_REQUIRED_DB_ROLE', status: requiredRoleStatus },
    { name: 'DATABASE_URL_HISTORY', status: checkRuntimeDsn(env, 'DATABASE_URL_HISTORY') },
    { name: 'VERIQ_HISTORY_LIVE_DB_URL', status: checkRuntimeDsn(env, 'VERIQ_HISTORY_LIVE_DB_URL') },
    { name: 'CREDENTIAL_SEPARATION', status: checkCredentialSeparation(env) },
    { name: 'PROVISIONING_CONFIG_GATE', status: provisionGateStatus },
  ];
}

function main(): void {
  const results = evaluateHistoryEnvReadiness(process.env);
  for (const entry of results) {
    console.log(`${entry.name}: ${entry.status}`);
  }
  if (results.some((entry) => entry.status !== 'PASS')) {
    process.exitCode = 1;
  }
}

const isEntrypoint =
  Boolean(process.argv[1]) &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  main();
}
