import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { URL, pathToFileURL } from 'node:url';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import { redactSensitiveText } from '../server/redaction.js';
import {
  HISTORY_LIVE_ALLOWED_HOST_ENV,
  HISTORY_LIVE_BLOCKED_HOSTS_ENV,
  NeonBranchGuardError,
  type NeonIdentityQueryClient,
  type ValidatedLiveNeonTarget,
  type VerifiedNeonServerIdentity,
  connectVerifiedLiveNeonAdapter,
  isLoopbackHostname,
  isNeonPoolerHostname,
  validateLiveNeonTarget,
} from '../server/services/neonBranchGuard.js';

export const HISTORY_ROLE_PROVISION_CONFIRM_ENV = 'VERIQ_HISTORY_ROLE_PROVISION_CONFIRM';
export const HISTORY_ROLE_PROVISION_CONFIRM_VALUE = 'PROVISION_HISTORY_ROLE';
export const HISTORY_ROLE_ADMIN_DSN_ENV = 'ADMIN_DIRECT_DATABASE_URL';
export const HISTORY_ROLE_VERIFIER_ENV = 'VERIQ_API_HISTORY_PG_VERIFIER';
export const HISTORY_ROLE_SQL_PATH = 'db/roles/005_history_role_grants.sql';

const SCRAM_SHA256_VERIFIER_RE =
  /^SCRAM-SHA-256\$[1-9][0-9]*:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;

const FORBIDDEN_ADMIN_PROVISION_ROLES = new Set([
  'veriq_api_history',
  'veriq_api_ro',
  'veriq_backup_ro',
  'veriq_crawler_rw',
]);

export interface ValidatedHistoryRoleProvisionConfig {
  target: ValidatedLiveNeonTarget;
  adminDsn: string;
  verifier: string;
  sqlFilePath: string;
}

/**
 * Validates all environment, identity, host allowlist/blocklist, direct-endpoint,
 * TLS, operator confirmation, and SCRAM-SHA-256 verifier preconditions strictly
 * BEFORE opening any PostgreSQL connection or executing psql.
 * Never falls back to DATABASE_URL or DATABASE_URL_HISTORY.
 */
export function validateHistoryRoleProvisionConfig(
  env: NodeJS.ProcessEnv = process.env,
  rootDir: string = process.cwd()
): ValidatedHistoryRoleProvisionConfig {
  const confirm = (env[HISTORY_ROLE_PROVISION_CONFIRM_ENV] ?? '').trim();
  if (confirm !== HISTORY_ROLE_PROVISION_CONFIRM_VALUE) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${HISTORY_ROLE_PROVISION_CONFIRM_ENV} must be set to ${HISTORY_ROLE_PROVISION_CONFIRM_VALUE}.`
    );
  }

  const verifier = (env[HISTORY_ROLE_VERIFIER_ENV] ?? '').trim();
  if (!verifier || !SCRAM_SHA256_VERIFIER_RE.test(verifier)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${HISTORY_ROLE_VERIFIER_ENV} must hold a valid SCRAM-SHA-256 verifier.`
    );
  }

  const adminDsn = (env[HISTORY_ROLE_ADMIN_DSN_ENV] ?? '').trim();
  const target = validateLiveNeonTarget({
    dsn: adminDsn,
    dsnLabel: HISTORY_ROLE_ADMIN_DSN_ENV,
    requireDirect: true,
    forbiddenUsernames: FORBIDDEN_ADMIN_PROVISION_ROLES,
    env,
  });

  if (isLoopbackHostname(target.hostname)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${HISTORY_ROLE_ADMIN_DSN_ENV} must target the isolated remote Neon migration-test branch (loopback is not permitted).`
    );
  }

  if (!/\.neon\.tech$/i.test(target.allowedHostname) || !/\.neon\.tech$/i.test(target.hostname)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${HISTORY_LIVE_ALLOWED_HOST_ENV} and ${HISTORY_ROLE_ADMIN_DSN_ENV} must target an isolated Neon (*.neon.tech) host.`
    );
  }

  let hasBlockedDirect = false;
  let hasBlockedPooler = false;
  for (const blockedHost of target.blockedHosts) {
    if (!/\.neon\.tech$/i.test(blockedHost)) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${HISTORY_LIVE_BLOCKED_HOSTS_ENV} entries must be valid Neon (*.neon.tech) hostnames.`
      );
    }
    if (isNeonPoolerHostname(blockedHost)) {
      hasBlockedPooler = true;
    } else {
      hasBlockedDirect = true;
    }
  }
  if (!hasBlockedDirect || !hasBlockedPooler) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${HISTORY_LIVE_BLOCKED_HOSTS_ENV} must include both direct and pooler Production hostnames.`
    );
  }

  if (!target.username) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${HISTORY_ROLE_ADMIN_DSN_ENV} must specify the migration-test admin/owner username.`
    );
  }

  const parsedAdmin = new URL(adminDsn);
  const adminPassword = parsedAdmin.password ? decodeURIComponent(parsedAdmin.password) : '';
  const runtimeCandidates = [
    (env.DATABASE_URL_HISTORY ?? '').trim(),
    (env.VERIQ_HISTORY_LIVE_DB_URL ?? '').trim(),
  ].filter(Boolean);

  for (const runtimeDsn of runtimeCandidates) {
    if (runtimeDsn === adminDsn) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${HISTORY_ROLE_ADMIN_DSN_ENV} must not be identical to runtime history credentials.`
      );
    }
    try {
      const parsedRuntime = new URL(runtimeDsn);
      const rtUser = parsedRuntime.username ? decodeURIComponent(parsedRuntime.username).trim() : '';
      const rtPassword = parsedRuntime.password ? decodeURIComponent(parsedRuntime.password) : '';
      if (rtUser && rtUser === target.username) {
        throw new NeonBranchGuardError(
          `Provisioning blocked: ${HISTORY_ROLE_ADMIN_DSN_ENV} must use a separate role from runtime history credentials.`
        );
      }
      if (adminPassword && rtPassword && rtPassword === adminPassword) {
        throw new NeonBranchGuardError(
          `Provisioning blocked: ${HISTORY_ROLE_ADMIN_DSN_ENV} must not reuse the runtime history password.`
        );
      }
    } catch (err) {
      if (err instanceof NeonBranchGuardError) throw err;
    }
  }

  const sqlFilePath = path.resolve(rootDir, HISTORY_ROLE_SQL_PATH);
  if (!fs.existsSync(sqlFilePath)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: required role script is missing (${HISTORY_ROLE_SQL_PATH}).`
    );
  }

  return {
    target,
    adminDsn,
    verifier,
    sqlFilePath,
  };
}

/**
 * Strips any password from the psql CLI arguments and passes it solely via child
 * environment PGPASSWORD so admin secrets never appear in process argument listings.
 * Clears ambient PG* routing vars so psql cannot be redirected by shell defaults.
 */
export function buildSafePsqlInvocation(params: {
  adminDsn: string;
  sqlFilePath: string;
  verifier: string;
}): {
  args: string[];
  envOverrides: Record<string, string | undefined>;
} {
  const parsed = new URL(params.adminDsn);
  const password = parsed.password ? decodeURIComponent(parsed.password) : '';
  parsed.password = '';
  const sanitizedUri = parsed.toString();

  const envOverrides: Record<string, string | undefined> = {
    [HISTORY_ROLE_VERIFIER_ENV]: params.verifier,
    PGSSLMODE: 'verify-full',
    PGHOST: undefined,
    PGHOSTADDR: undefined,
    PGPORT: undefined,
    PGDATABASE: undefined,
    PGUSER: undefined,
    PGSERVICE: undefined,
    PGSERVICEFILE: undefined,
    PGPASSWORD: password || undefined,
  };

  return {
    args: ['-X', '-v', 'ON_ERROR_STOP=1', '-f', params.sqlFilePath, '-d', sanitizedUri],
    envOverrides,
  };
}

export async function runGuardedHistoryRoleProvision<
  TAdapter extends NeonIdentityQueryClient & { close: () => Promise<void> } = PostgresNodeAdapter
>(options?: {
  env?: NodeJS.ProcessEnv;
  rootDir?: string;
  dryRun?: boolean;
  createAdapter?: (target: ValidatedLiveNeonTarget, dsn: string) => TAdapter;
  executePsql?: (params: {
    adminDsn: string;
    sqlFilePath: string;
    verifier: string;
  }) => void;
}): Promise<{
  mode: 'dry_run' | 'provisioned';
  target: ValidatedLiveNeonTarget;
  identity: VerifiedNeonServerIdentity | null;
}> {
  const env = options?.env ?? process.env;
  const rootDir = options?.rootDir ?? process.cwd();
  const dryRun = options?.dryRun === true;

  const validated = validateHistoryRoleProvisionConfig(env, rootDir);
  if (dryRun) {
    return {
      mode: 'dry_run',
      target: validated.target,
      identity: null,
    };
  }

  const { adapter, identity } = await connectVerifiedLiveNeonAdapter<TAdapter>({
    dsn: validated.adminDsn,
    dsnLabel: HISTORY_ROLE_ADMIN_DSN_ENV,
    requireDirect: true,
    forbiddenUsernames: FORBIDDEN_ADMIN_PROVISION_ROLES,
    env,
    createAdapter: options?.createAdapter,
  });

  try {
    if (
      !identity.databaseUser ||
      FORBIDDEN_ADMIN_PROVISION_ROLES.has(identity.databaseUser)
    ) {
      throw new NeonBranchGuardError(
        'Provisioning blocked: server-reported current_user is not a permitted admin/owner provisioning role.'
      );
    }
  } finally {
    await adapter.close();
  }

  if (options?.executePsql) {
    try {
      options.executePsql({
        adminDsn: validated.adminDsn,
        sqlFilePath: validated.sqlFilePath,
        verifier: validated.verifier,
      });
    } catch {
      throw new NeonBranchGuardError(
        'Provisioning aborted: psql execution failed during role provisioning.'
      );
    }
  } else {
    const psqlPlan = buildSafePsqlInvocation({
      adminDsn: validated.adminDsn,
      sqlFilePath: validated.sqlFilePath,
      verifier: validated.verifier,
    });
    try {
      execFileSync('psql', psqlPlan.args, {
        stdio: 'inherit',
        env: {
          ...env,
          ...psqlPlan.envOverrides,
        },
      });
    } catch {
      throw new NeonBranchGuardError(
        'Provisioning aborted: psql execution failed during role provisioning.'
      );
    }
  }

  return {
    mode: 'provisioned',
    target: validated.target,
    identity,
  };
}

export function redactProvisionLogMessage(rawMsg: string): string {
  const scrubbed = rawMsg
    .replace(/[a-z0-9.-]+\.neon\.tech\b/gi, '[REDACTED_HOST]')
    .replace(/\b(?:host(?:name)?)\s+"[^"]+"/gi, (m) => m.replace(/"[^"]+"/, '"[REDACTED_HOST]"'))
    .replace(/\("[^"]+"\)/g, '("[REDACTED]")');
  return redactSensitiveText(scrubbed, { maxLength: 320 });
}

export function parseProvisionCliArgs(argv: string[]): { dryRun: boolean } {
  if (argv.length === 0) return { dryRun: false };
  if (argv.length === 1 && argv[0] === '--dry-run') return { dryRun: true };
  throw new NeonBranchGuardError(
    'Provisioning blocked: unrecognized CLI argument (only optional --dry-run is permitted).'
  );
}

async function main(): Promise<void> {
  try {
    const { dryRun } = parseProvisionCliArgs(process.argv.slice(2));
    const result = await runGuardedHistoryRoleProvision({ dryRun });
    if (result.mode === 'dry_run') {
      console.log(
        `VERIQ history role provisioning dry-run PASS (host=[REDACTED], db=${result.target.databaseName}, role=${result.target.username}).`
      );
    } else {
      console.log(
        `VERIQ history role provisioning PASS (project=MATCHED, branch=MATCHED, db=${result.identity?.databaseName}).`
      );
    }
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    console.error(`VERIQ history role provisioning BLOCKED: ${redactProvisionLogMessage(rawMsg)}`);
    process.exitCode = 1;
  }
}

const isEntrypoint =
  Boolean(process.argv[1]) &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  void main();
}
