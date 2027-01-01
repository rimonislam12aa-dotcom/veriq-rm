import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { URL, pathToFileURL } from 'node:url';
import { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import { redactSensitiveText } from '../server/redaction.js';
import { FORBIDDEN_API_GATEWAY_DB_ROLES } from '../server/services/api/apiTenantStore.js';
import {
  EXPECTED_NEON_BRANCH_ID_ENV,
  EXPECTED_NEON_PROJECT_ID_ENV,
  HISTORY_LIVE_ALLOWED_HOST_ENV,
  HISTORY_LIVE_BLOCKED_HOSTS_ENV,
  NeonBranchGuardError,
  assertAuthoritativePostgresSslMode,
  extractPostgresDsnCredentials,
  isLoopbackHostname,
  isNeonPoolerHostname,
  isProductionHostnameToken,
  normalizeAndValidatePostgresDsn,
  normalizeBareHostname,
  type NeonIdentityQueryClient,
  type ValidatedLiveNeonTarget,
  type VerifiedNeonServerIdentity,
} from '../server/services/neonBranchGuard.js';

export type ApiGatewayTargetEnvironment = 'migration-test' | 'production';

export const API_GATEWAY_ROLE_NAME = 'veriq_api_gateway';
export const CONTROL_PLANE_ROLE_NAME = 'veriq_api_control_plane';
export const HISTORY_ROLE_NAME = 'veriq_api_history';

export const API_GATEWAY_ROLE_PROVISION_CONFIRM_ENV =
  'VERIQ_API_GATEWAY_ROLE_PROVISION_CONFIRM';
export const API_GATEWAY_ROLE_PROVISION_CONFIRM_VALUE =
  'PROVISION_API_GATEWAY_ROLE';
export const API_GATEWAY_TARGET_ENV = 'VERIQ_TARGET_ENVIRONMENT';
export const API_GATEWAY_PROD_APPROVAL_ENV =
  'VERIQ_PRODUCTION_GATEWAY_ROLE_PROVISION_CONFIRM';
export const API_GATEWAY_PROD_APPROVAL_VALUE =
  'APPROVE_PRODUCTION_API_GATEWAY_ROLE';
export const API_GATEWAY_ALLOW_ROTATION_ENV =
  'VERIQ_API_GATEWAY_ALLOW_CREDENTIAL_ROTATION';

export const API_GATEWAY_ADMIN_DSN_ENV = 'ADMIN_DIRECT_DATABASE_URL';
export const API_GATEWAY_VERIFIER_ENV = 'VERIQ_API_GATEWAY_PG_VERIFIER';
export const API_GATEWAY_ROLE_SQL_PATH =
  'db/roles/006_api_consumer_role_grants.sql';
export const API_GATEWAY_RUNTIME_ROLE_SQL_PATH =
  'db/roles/007_api_distributed_runtime_grants.sql';

export const MIGRATION_ALLOWED_HOST_ENV = 'VERIQ_MIGRATION_ALLOWED_HOST';
export const MIGRATION_BLOCKED_HOSTS_ENV = 'VERIQ_MIGRATION_BLOCKED_HOSTS';

export const PROD_ALLOWED_HOST_ENV = 'VERIQ_PRODUCTION_ALLOWED_HOST';
export const PROD_EXPECTED_PROJECT_ID_ENV = 'VERIQ_PRODUCTION_EXPECTED_NEON_PROJECT_ID';
export const PROD_EXPECTED_BRANCH_ID_ENV = 'VERIQ_PRODUCTION_EXPECTED_NEON_BRANCH_ID';

const SCRAM_SHA256_VERIFIER_RE =
  /^SCRAM-SHA-256\$[1-9][0-9]*:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;

export const FORBIDDEN_GATEWAY_ADMIN_ROLES: ReadonlySet<string> = new Set([
  API_GATEWAY_ROLE_NAME,
  CONTROL_PLANE_ROLE_NAME,
  HISTORY_ROLE_NAME,
  'veriq_api_ro',
  'veriq_backup_ro',
  'veriq_crawler_rw',
]);

export const GATEWAY_DENIED_UNRELATED_TABLES = [
  'public.users',
  'public.user_sessions',
  'public.user_auth_tokens',
  'public.user_history_sessions',
  'public.investigation_history_account_links',
  'public.organization_members',
  'public.client_sessions',
  'public.investigation_history',
  'public.audit_logs',
  'public.revoked_tokens',
  'public.crawler_workers',
  'public.crawl_domains',
  'public.crawl_urls',
  'public.documents',
  'public.crawl_runs',
  'public.crawl_jobs',
  'public.domain_events',
  'public.schema_migrations',
] as const;

export interface ValidatedApiGatewayRoleConfig {
  targetEnvironment: ApiGatewayTargetEnvironment;
  target: ValidatedLiveNeonTarget;
  adminDsn: string;
  verifier: string | null;
  allowCredentialRotation: boolean;
  verifyOnly: boolean;
  primarySqlFilePath: string;
  runtimeSqlFilePath: string;
}

export interface ApiGatewayVerificationReport {
  roleName: string;
  exists: boolean;
  canLogin: boolean;
  noInherit: boolean;
  noPrivilegedFlags: boolean;
  membershipCount: number;
  ownedObjectsCount: number;
  canConnectDb: boolean;
  canCreateDb: boolean;
  canCreatePublicSchema: boolean;
  distributedRuntimeTablesPresent: boolean;
  distributedRuntimeGrantsApplied: boolean;
  verifiedTables: string[];
  deniedUnrelatedTables: string[];
  violations: string[];
  compliant: boolean;
}

function parseRequiredNonEmptyEnv(env: NodeJS.ProcessEnv, envName: string): string {
  const raw = env[envName];
  if (raw === undefined || raw.trim() === '') {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${envName} is mandatory and must be configured.`,
      'MISSING_ENV'
    );
  }
  const trimmed = raw.trim();
  if (/change_me/i.test(trimmed)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${envName} contains a placeholder value.`,
      'PLACEHOLDER_ENV'
    );
  }
  if (/[\s\x00-\x1f\x7f]/.test(trimmed)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${envName} must not contain whitespace or control characters.`,
      'INVALID_ENV'
    );
  }
  return trimmed;
}

function resolveAllowedHostEnvForTestBranch(env: NodeJS.ProcessEnv): {
  allowedHost: string;
  sourceEnvName: string;
} {
  const migAllowed = (env[MIGRATION_ALLOWED_HOST_ENV] ?? '').trim();
  const histAllowed = (env[HISTORY_LIVE_ALLOWED_HOST_ENV] ?? '').trim();
  if (migAllowed && histAllowed && migAllowed.toLowerCase() !== histAllowed.toLowerCase()) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${MIGRATION_ALLOWED_HOST_ENV} and ${HISTORY_LIVE_ALLOWED_HOST_ENV} disagree.`,
      'HOST_MISMATCH'
    );
  }
  if (migAllowed) {
    return { allowedHost: migAllowed, sourceEnvName: MIGRATION_ALLOWED_HOST_ENV };
  }
  if (histAllowed) {
    return { allowedHost: histAllowed, sourceEnvName: HISTORY_LIVE_ALLOWED_HOST_ENV };
  }
  throw new NeonBranchGuardError(
    `Provisioning blocked: ${MIGRATION_ALLOWED_HOST_ENV} (or ${HISTORY_LIVE_ALLOWED_HOST_ENV}) must be set for migration-test.`,
    'MISSING_ALLOWED_HOST'
  );
}

function resolveBlockedHostsEnvForTestBranch(env: NodeJS.ProcessEnv): string[] {
  const raw = (env[MIGRATION_BLOCKED_HOSTS_ENV] ?? env[HISTORY_LIVE_BLOCKED_HOSTS_ENV] ?? '').trim();
  if (!raw) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${MIGRATION_BLOCKED_HOSTS_ENV} (or ${HISTORY_LIVE_BLOCKED_HOSTS_ENV}) must list both direct and pooler Production hostnames.`,
      'MISSING_BLOCKED_HOSTS'
    );
  }
  const hosts = raw
    .split(',')
    .map((entry) => normalizeBareHostname(entry, MIGRATION_BLOCKED_HOSTS_ENV))
    .filter(Boolean);
  let hasDirect = false;
  let hasPooler = false;
  for (const h of hosts) {
    if (!/\.neon\.tech$/i.test(h)) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${MIGRATION_BLOCKED_HOSTS_ENV} entries must be valid Neon (*.neon.tech) hostnames.`,
        'INVALID_BLOCKED_HOST'
      );
    }
    if (isNeonPoolerHostname(h)) hasPooler = true;
    else hasDirect = true;
  }
  if (!hasDirect || !hasPooler) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${MIGRATION_BLOCKED_HOSTS_ENV} must include both direct and pooler Production hostnames.`,
      'INCOMPLETE_BLOCKED_HOSTS'
    );
  }
  return Array.from(new Set(hosts));
}

function assertRuntimeRoleSeparation(
  adminDsn: string,
  adminUsername: string,
  env: NodeJS.ProcessEnv
): void {
  const adminCreds = extractPostgresDsnCredentials(adminDsn);
  const adminPassword = adminCreds?.password ?? '';

  const runtimeDsnDefs: Array<{
    envName: string;
    expectedRole?: string;
    forbiddenRoles?: ReadonlySet<string>;
  }> = [
    {
      envName: 'VERIQ_API_GATEWAY_DATABASE_URL',
      expectedRole: (env.VERIQ_API_GATEWAY_REQUIRED_DB_ROLE ?? API_GATEWAY_ROLE_NAME).trim().toLowerCase(),
      forbiddenRoles: FORBIDDEN_API_GATEWAY_DB_ROLES,
    },
    {
      envName: 'VERIQ_API_CONTROL_PLANE_DATABASE_URL',
      expectedRole: CONTROL_PLANE_ROLE_NAME,
      forbiddenRoles: new Set([API_GATEWAY_ROLE_NAME, HISTORY_ROLE_NAME]),
    },
    {
      envName: 'DATABASE_URL_HISTORY',
      expectedRole: HISTORY_ROLE_NAME,
      forbiddenRoles: new Set([API_GATEWAY_ROLE_NAME, CONTROL_PLANE_ROLE_NAME]),
    },
    {
      envName: 'VERIQ_HISTORY_LIVE_DB_URL',
      forbiddenRoles: new Set([API_GATEWAY_ROLE_NAME, CONTROL_PLANE_ROLE_NAME]),
    },
  ];

  const seenRuntimeUsers = new Map<string, string>();
  const seenRuntimePasswords = new Map<string, string>();

  // Admin DSN must never equal DATABASE_URL fallback or share credentials with runtime DSNs
  const generalDsn = (env.DATABASE_URL ?? '').trim();
  if (generalDsn) {
    if (generalDsn === adminDsn) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} must not reuse DATABASE_URL.`,
        'CREDENTIAL_REUSE'
      );
    }
    const genCreds = extractPostgresDsnCredentials(generalDsn);
    if (genCreds?.user && genCreds.user === adminUsername) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} must use a dedicated admin/owner role separate from DATABASE_URL.`,
        'CREDENTIAL_REUSE'
      );
    }
  }

  for (const def of runtimeDsnDefs) {
    const raw = (env[def.envName] ?? '').trim();
    if (!raw) continue;

    if (raw === adminDsn) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} must not be identical to ${def.envName}.`,
        'CREDENTIAL_REUSE'
      );
    }

    const creds = extractPostgresDsnCredentials(raw);
    const rtUser = creds?.user?.trim().toLowerCase() ?? '';
    const rtPassword = creds?.password ?? '';

    if (def.envName === 'VERIQ_API_GATEWAY_DATABASE_URL' && def.expectedRole) {
      if (FORBIDDEN_API_GATEWAY_DB_ROLES.has(def.expectedRole)) {
        throw new NeonBranchGuardError(
          `Provisioning blocked: VERIQ_API_GATEWAY_REQUIRED_DB_ROLE cannot be a forbidden privileged/sibling role.`,
          'FORBIDDEN_ROLE'
        );
      }
      if (rtUser !== def.expectedRole) {
        throw new NeonBranchGuardError(
          `Provisioning blocked: ${def.envName} must authenticate as ${def.expectedRole}.`,
          'ROLE_SEPARATION_VIOLATION'
        );
      }
    } else if (def.forbiddenRoles && rtUser && def.forbiddenRoles.has(rtUser)) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${def.envName} must not share a sibling runtime database role.`,
        'ROLE_SEPARATION_VIOLATION'
      );
    }

    if (rtUser && rtUser === adminUsername.toLowerCase()) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} must use a separate role from ${def.envName}.`,
        'CREDENTIAL_REUSE'
      );
    }
    if (adminPassword && rtPassword && adminPassword === rtPassword) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} must not reuse the password from ${def.envName}.`,
        'CREDENTIAL_REUSE'
      );
    }

    if (rtUser) {
      const priorEnv = seenRuntimeUsers.get(rtUser);
      const isHistoryAlias =
        (priorEnv === 'DATABASE_URL_HISTORY' && def.envName === 'VERIQ_HISTORY_LIVE_DB_URL') ||
        (priorEnv === 'VERIQ_HISTORY_LIVE_DB_URL' && def.envName === 'DATABASE_URL_HISTORY');
      if (priorEnv && !isHistoryAlias) {
        throw new NeonBranchGuardError(
          `Provisioning blocked: ${def.envName} and ${priorEnv} must use distinct PostgreSQL roles.`,
          'ROLE_SEPARATION_VIOLATION'
        );
      }
      seenRuntimeUsers.set(rtUser, def.envName);
    }

    if (rtPassword) {
      const priorPwEnv = seenRuntimePasswords.get(rtPassword);
      const isHistoryAlias =
        (priorPwEnv === 'DATABASE_URL_HISTORY' && def.envName === 'VERIQ_HISTORY_LIVE_DB_URL') ||
        (priorPwEnv === 'VERIQ_HISTORY_LIVE_DB_URL' && def.envName === 'DATABASE_URL_HISTORY');
      if (priorPwEnv && !isHistoryAlias) {
        throw new NeonBranchGuardError(
          `Provisioning blocked: ${def.envName} and ${priorPwEnv} must use distinct passwords.`,
          'CREDENTIAL_REUSE'
        );
      }
      seenRuntimePasswords.set(rtPassword, def.envName);
    }
  }
}

/**
 * Strictly validates environment, target branch identity, direct non-pooler Neon endpoint,
 * TLS verify-full, role/credential separation, operator confirmations, and SCRAM-SHA-256
 * verifier BEFORE opening any PostgreSQL connection or spawning psql.
 */
export function validateApiGatewayRoleProvisionConfig(
  env: NodeJS.ProcessEnv = process.env,
  rootDir: string = process.cwd(),
  options?: { verifyOnly?: boolean; allowRotatePassword?: boolean }
): ValidatedApiGatewayRoleConfig {
  const verifyOnly = options?.verifyOnly === true;
  const allowCredentialRotation =
    !verifyOnly &&
    (options?.allowRotatePassword === true ||
      (env[API_GATEWAY_ALLOW_ROTATION_ENV] ?? '').trim().toLowerCase() === 'true');

  if (!verifyOnly) {
    const confirm = (env[API_GATEWAY_ROLE_PROVISION_CONFIRM_ENV] ?? '').trim();
    if (confirm !== API_GATEWAY_ROLE_PROVISION_CONFIRM_VALUE) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${API_GATEWAY_ROLE_PROVISION_CONFIRM_ENV} must be set to ${API_GATEWAY_ROLE_PROVISION_CONFIRM_VALUE}.`,
        'MISSING_CONFIRMATION'
      );
    }
  }

  const rawTargetEnv = (env[API_GATEWAY_TARGET_ENV] ?? 'migration-test').trim().toLowerCase();
  if (rawTargetEnv !== 'migration-test' && rawTargetEnv !== 'production') {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${API_GATEWAY_TARGET_ENV} must be "migration-test" or "production".`,
      'INVALID_TARGET_ENV'
    );
  }
  const targetEnvironment: ApiGatewayTargetEnvironment = rawTargetEnv;

  let verifier: string | null = null;
  if (!verifyOnly) {
    const rawVerifier = (env[API_GATEWAY_VERIFIER_ENV] ?? '').trim();
    if (!rawVerifier || !SCRAM_SHA256_VERIFIER_RE.test(rawVerifier)) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${API_GATEWAY_VERIFIER_ENV} must hold a valid SCRAM-SHA-256 verifier.`,
        'INVALID_VERIFIER'
      );
    }
    verifier = rawVerifier;
  }

  const adminDsnRaw = parseRequiredNonEmptyEnv(env, API_GATEWAY_ADMIN_DSN_ENV);
  const { normalizedDsn, parsed, username: rawUsername } =
    normalizeAndValidatePostgresDsn(adminDsnRaw, API_GATEWAY_ADMIN_DSN_ENV, {
      requireUsername: true,
      requirePassword: true,
    });

  const hostname = normalizeBareHostname(parsed.hostname, API_GATEWAY_ADMIN_DSN_ENV);
  const databaseName = decodeURIComponent(parsed.pathname.replace(/^\/+/, '').trim());
  const username = (rawUsername ?? '').trim();

  assertAuthoritativePostgresSslMode({
    parsedUrl: parsed,
    dsnLabel: API_GATEWAY_ADMIN_DSN_ENV,
    hostname,
    env,
  });

  if (isLoopbackHostname(hostname)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} must target a remote Neon branch (loopback is not permitted).`,
      'LOOPBACK_NOT_ALLOWED'
    );
  }
  if (!/\.neon\.tech$/i.test(hostname)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} must target a Neon (*.neon.tech) endpoint.`,
      'INVALID_NEON_HOST'
    );
  }
  if (isNeonPoolerHostname(hostname)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} must use a direct non-pooler Neon endpoint.`,
      'POOLER_NOT_ALLOWED'
    );
  }
  if (!username) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} must specify a privileged admin/owner username.`,
      'MISSING_USERNAME'
    );
  }
  if (FORBIDDEN_GATEWAY_ADMIN_ROLES.has(username.toLowerCase())) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} cannot use runtime role "${username}" (NOCREATEROLE).`,
      'FORBIDDEN_ADMIN_ROLE'
    );
  }

  let allowedHostname: string;
  let blockedHosts: string[] = [];
  let expectedProjectId: string;
  let expectedBranchId: string;

  if (targetEnvironment === 'production') {
    if (!verifyOnly) {
      const prodConfirm = (env[API_GATEWAY_PROD_APPROVAL_ENV] ?? '').trim();
      if (prodConfirm !== API_GATEWAY_PROD_APPROVAL_VALUE) {
        throw new NeonBranchGuardError(
          `Provisioning blocked: targeting production requires ${API_GATEWAY_PROD_APPROVAL_ENV}=${API_GATEWAY_PROD_APPROVAL_VALUE}.`,
          'MISSING_PROD_APPROVAL'
        );
      }
    }
    allowedHostname = normalizeBareHostname(
      parseRequiredNonEmptyEnv(env, PROD_ALLOWED_HOST_ENV),
      PROD_ALLOWED_HOST_ENV
    );
    if (!/\.neon\.tech$/i.test(allowedHostname) || isNeonPoolerHostname(allowedHostname)) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${PROD_ALLOWED_HOST_ENV} must be a direct Neon (*.neon.tech) hostname.`,
        'INVALID_ALLOWED_HOST'
      );
    }
    if (hostname !== allowedHostname) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} hostname does not match ${PROD_ALLOWED_HOST_ENV}.`,
        'HOST_MISMATCH'
      );
    }
    expectedProjectId = parseRequiredNonEmptyEnv(env, PROD_EXPECTED_PROJECT_ID_ENV);
    expectedBranchId = parseRequiredNonEmptyEnv(env, PROD_EXPECTED_BRANCH_ID_ENV);
  } else {
    const resolvedAllowed = resolveAllowedHostEnvForTestBranch(env);
    allowedHostname = normalizeBareHostname(
      resolvedAllowed.allowedHost,
      resolvedAllowed.sourceEnvName
    );
    if (!/\.neon\.tech$/i.test(allowedHostname) || isNeonPoolerHostname(allowedHostname)) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${resolvedAllowed.sourceEnvName} must be a direct Neon (*.neon.tech) hostname.`,
        'INVALID_ALLOWED_HOST'
      );
    }
    blockedHosts = resolveBlockedHostsEnvForTestBranch(env);
    if (blockedHosts.includes(hostname)) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} targets a blocked Production host while running in migration-test mode.`,
        'BLOCKED_HOST'
      );
    }
    if (isProductionHostnameToken(hostname)) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} hostname appears to target Production while running in migration-test mode.`,
        'PROD_HOST_TOKEN'
      );
    }
    if (hostname !== allowedHostname) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${API_GATEWAY_ADMIN_DSN_ENV} hostname does not match ${resolvedAllowed.sourceEnvName}.`,
        'HOST_MISMATCH'
      );
    }
    expectedProjectId = parseRequiredNonEmptyEnv(env, EXPECTED_NEON_PROJECT_ID_ENV);
    expectedBranchId = parseRequiredNonEmptyEnv(env, EXPECTED_NEON_BRANCH_ID_ENV);
  }

  assertRuntimeRoleSeparation(normalizedDsn, username, env);

  const primarySqlFilePath = path.resolve(rootDir, API_GATEWAY_ROLE_SQL_PATH);
  if (!verifyOnly && !fs.existsSync(primarySqlFilePath)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: required role script is missing (${API_GATEWAY_ROLE_SQL_PATH}).`,
      'MISSING_SQL_FILE'
    );
  }
  const runtimeSqlFilePath = path.resolve(rootDir, API_GATEWAY_RUNTIME_ROLE_SQL_PATH);
  if (!verifyOnly && !fs.existsSync(runtimeSqlFilePath)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: required runtime grant script is missing (${API_GATEWAY_RUNTIME_ROLE_SQL_PATH}).`,
      'MISSING_SQL_FILE'
    );
  }

  const target: ValidatedLiveNeonTarget = {
    normalizedDsn,
    hostname,
    databaseName,
    username,
    allowedHostname,
    blockedHosts: new Set(blockedHosts),
    expectedNeonProjectId: expectedProjectId,
    expectedNeonBranchId: expectedBranchId,
  };

  return {
    targetEnvironment,
    target,
    adminDsn: normalizedDsn,
    verifier,
    allowCredentialRotation,
    verifyOnly,
    primarySqlFilePath,
    runtimeSqlFilePath,
  };
}

/**
 * Strips any password from psql CLI arguments and injects it exclusively via PGPASSWORD
 * environment override. Clears ambient PG* routing variables so psql cannot be redirected.
 */
export function buildSafeApiGatewayPsqlInvocation(params: {
  adminDsn: string;
  sqlFilePath: string;
  verifier?: string | null;
}): {
  args: string[];
  envOverrides: Record<string, string | undefined>;
} {
  const parsed = new URL(params.adminDsn);
  const password = parsed.password ? decodeURIComponent(parsed.password) : '';
  parsed.password = '';
  const sanitizedUri = parsed.toString();

  const envOverrides: Record<string, string | undefined> = {
    [API_GATEWAY_VERIFIER_ENV]: params.verifier ?? undefined,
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

async function verifyServerIdentityAndRuntimeState(
  adapter: NeonIdentityQueryClient,
  target: ValidatedLiveNeonTarget
): Promise<{
  identity: VerifiedNeonServerIdentity;
  roleExists: boolean;
  distributedRuntimeTablesPresent: boolean;
}> {
  const res = await adapter.query(`
    SELECT
      current_database() AS db_name,
      current_user AS db_user,
      inet_server_addr()::text AS server_addr,
      inet_server_port() AS server_port,
      current_setting('neon.project_id', true) AS neon_project_id,
      current_setting('neon.branch_id', true) AS neon_branch_id,
      EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_gateway'
      ) AS role_exists,
      (
        to_regclass('public.api_rate_limit_buckets') IS NOT NULL AND
        to_regclass('public.api_concurrency_leases') IS NOT NULL AND
        to_regclass('public.api_usage_events') IS NOT NULL
      ) AS has_012_tables;
  `);

  const row = res?.rows?.[0];
  if (!row) {
    throw new NeonBranchGuardError(
      'Provisioning blocked: unable to read Neon server identity.',
      'IDENTITY_QUERY_FAILED'
    );
  }

  const dbUser = String(row.db_user ?? '').trim();
  const neonProjectId = String(row.neon_project_id ?? '').trim();
  const neonBranchId = String(row.neon_branch_id ?? '').trim();
  const dbName = String(row.db_name ?? '').trim();

  if (!dbUser || FORBIDDEN_GATEWAY_ADMIN_ROLES.has(dbUser.toLowerCase())) {
    throw new NeonBranchGuardError(
      'Provisioning blocked: server-reported current_user is not a permitted admin/owner provisioning role.',
      'FORBIDDEN_ADMIN_ROLE'
    );
  }
  if (!neonProjectId || neonProjectId !== target.expectedNeonProjectId) {
    throw new NeonBranchGuardError(
      'Provisioning blocked: server-reported neon.project_id does not match expected project.',
      'PROJECT_MISMATCH'
    );
  }
  if (!neonBranchId || neonBranchId !== target.expectedNeonBranchId) {
    throw new NeonBranchGuardError(
      'Provisioning blocked: server-reported neon.branch_id does not match expected branch.',
      'BRANCH_MISMATCH'
    );
  }

  return {
    identity: {
      databaseName: dbName,
      schemaName: 'public',
      databaseUser: dbUser,
      neonProjectId,
      neonBranchId,
    },
    roleExists: row.role_exists === true,
    distributedRuntimeTablesPresent: row.has_012_tables === true,
  };
}

/**
 * Strictly read-only audit verifying veriq_api_gateway attributes, zero memberships,
 * zero object ownership, exact 006/007 table and column grants, and zero access to
 * unrelated or sensitive tables. Runs inside BEGIN READ ONLY ... ROLLBACK.
 */
export async function verifyApiGatewayLeastPrivilege(
  adapter: NeonIdentityQueryClient,
  distributedRuntimeTablesPresent: boolean
): Promise<ApiGatewayVerificationReport> {
  await adapter.query('BEGIN READ ONLY;');
  try {
    const roleRes = await adapter.query(`
      SELECT
        r.rolcanlogin,
        r.rolinherit,
        r.rolsuper,
        r.rolcreatedb,
        r.rolcreaterole,
        r.rolreplication,
        r.rolbypassrls,
        (SELECT COUNT(*) FROM pg_catalog.pg_auth_members am WHERE am.member = r.oid) AS membership_count,
        (
          (SELECT COUNT(*) FROM pg_catalog.pg_database WHERE datdba = r.oid) +
          (SELECT COUNT(*) FROM pg_catalog.pg_namespace WHERE nspowner = r.oid) +
          (SELECT COUNT(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relowner = r.oid AND n.nspname = 'public')
        ) AS owned_objects_count,
        has_database_privilege(r.rolname, current_database(), 'CONNECT') AS can_connect_db,
        has_database_privilege(r.rolname, current_database(), 'CREATE') AS can_create_db,
        has_schema_privilege(r.rolname, 'public', 'CREATE') AS can_create_public,
        (
          to_regclass('public.organizations') IS NOT NULL AND
          has_table_privilege(r.rolname, 'public.organizations', 'SELECT') AND
          NOT has_table_privilege(r.rolname, 'public.organizations', 'INSERT') AND
          NOT has_table_privilege(r.rolname, 'public.organizations', 'UPDATE') AND
          NOT has_table_privilege(r.rolname, 'public.organizations', 'DELETE') AND
          NOT has_table_privilege(r.rolname, 'public.organizations', 'TRUNCATE')
        ) AS orgs_ok,
        (
          to_regclass('public.api_consumers') IS NOT NULL AND
          has_table_privilege(r.rolname, 'public.api_consumers', 'SELECT') AND
          NOT has_table_privilege(r.rolname, 'public.api_consumers', 'INSERT') AND
          NOT has_table_privilege(r.rolname, 'public.api_consumers', 'UPDATE') AND
          NOT has_table_privilege(r.rolname, 'public.api_consumers', 'DELETE') AND
          NOT has_table_privilege(r.rolname, 'public.api_consumers', 'TRUNCATE')
        ) AS consumers_ok,
        (
          to_regclass('public.api_credentials') IS NOT NULL AND
          has_table_privilege(r.rolname, 'public.api_credentials', 'SELECT') AND
          has_column_privilege(r.rolname, 'public.api_credentials', 'last_used_at', 'UPDATE') AND
          NOT has_column_privilege(r.rolname, 'public.api_credentials', 'secret_hmac_sha256', 'UPDATE') AND
          NOT has_table_privilege(r.rolname, 'public.api_credentials', 'INSERT') AND
          NOT has_table_privilege(r.rolname, 'public.api_credentials', 'DELETE') AND
          NOT has_table_privilege(r.rolname, 'public.api_credentials', 'TRUNCATE')
        ) AS creds_ok,
        (
          to_regclass('public.api_idempotency_keys') IS NOT NULL AND
          has_table_privilege(r.rolname, 'public.api_idempotency_keys', 'SELECT') AND
          has_table_privilege(r.rolname, 'public.api_idempotency_keys', 'INSERT') AND
          has_table_privilege(r.rolname, 'public.api_idempotency_keys', 'UPDATE') AND
          has_table_privilege(r.rolname, 'public.api_idempotency_keys', 'DELETE') AND
          NOT has_table_privilege(r.rolname, 'public.api_idempotency_keys', 'TRUNCATE')
        ) AS idempotency_ok,
        (
          to_regclass('public.background_jobs') IS NOT NULL AND
          has_table_privilege(r.rolname, 'public.background_jobs', 'SELECT') AND
          has_table_privilege(r.rolname, 'public.background_jobs', 'INSERT') AND
          has_table_privilege(r.rolname, 'public.background_jobs', 'UPDATE') AND
          has_table_privilege(r.rolname, 'public.background_jobs', 'DELETE') AND
          NOT has_table_privilege(r.rolname, 'public.background_jobs', 'TRUNCATE')
        ) AS jobs_ok,
        (
          to_regclass('public.tenant_evidence_records') IS NOT NULL AND
          has_table_privilege(r.rolname, 'public.tenant_evidence_records', 'SELECT') AND
          has_table_privilege(r.rolname, 'public.tenant_evidence_records', 'INSERT') AND
          has_table_privilege(r.rolname, 'public.tenant_evidence_records', 'UPDATE') AND
          has_table_privilege(r.rolname, 'public.tenant_evidence_records', 'DELETE') AND
          NOT has_table_privilege(r.rolname, 'public.tenant_evidence_records', 'TRUNCATE')
        ) AS evidence_ok,
        (
          to_regclass('public.api_rate_limit_buckets') IS NOT NULL AND
          has_table_privilege(r.rolname, 'public.api_rate_limit_buckets', 'SELECT') AND
          has_table_privilege(r.rolname, 'public.api_rate_limit_buckets', 'INSERT') AND
          has_table_privilege(r.rolname, 'public.api_rate_limit_buckets', 'UPDATE') AND
          has_table_privilege(r.rolname, 'public.api_rate_limit_buckets', 'DELETE') AND
          NOT has_table_privilege(r.rolname, 'public.api_rate_limit_buckets', 'TRUNCATE')
        ) AS rate_limit_ok,
        (
          to_regclass('public.api_concurrency_leases') IS NOT NULL AND
          has_table_privilege(r.rolname, 'public.api_concurrency_leases', 'SELECT') AND
          has_table_privilege(r.rolname, 'public.api_concurrency_leases', 'INSERT') AND
          has_table_privilege(r.rolname, 'public.api_concurrency_leases', 'UPDATE') AND
          has_table_privilege(r.rolname, 'public.api_concurrency_leases', 'DELETE') AND
          NOT has_table_privilege(r.rolname, 'public.api_concurrency_leases', 'TRUNCATE')
        ) AS concurrency_ok,
        (
          to_regclass('public.api_usage_events') IS NOT NULL AND
          has_table_privilege(r.rolname, 'public.api_usage_events', 'SELECT') AND
          has_table_privilege(r.rolname, 'public.api_usage_events', 'INSERT') AND
          NOT has_table_privilege(r.rolname, 'public.api_usage_events', 'UPDATE') AND
          NOT has_table_privilege(r.rolname, 'public.api_usage_events', 'DELETE') AND
          NOT has_table_privilege(r.rolname, 'public.api_usage_events', 'TRUNCATE')
        ) AS usage_events_ok
      FROM pg_catalog.pg_roles r
      WHERE r.rolname = 'veriq_api_gateway';
    `);

    const row = roleRes?.rows?.[0];
    if (!row) {
      return {
        roleName: API_GATEWAY_ROLE_NAME,
        exists: false,
        canLogin: false,
        noInherit: false,
        noPrivilegedFlags: false,
        membershipCount: 0,
        ownedObjectsCount: 0,
        canConnectDb: false,
        canCreateDb: false,
        canCreatePublicSchema: false,
        distributedRuntimeTablesPresent,
        distributedRuntimeGrantsApplied: false,
        verifiedTables: [],
        deniedUnrelatedTables: [],
        violations: ['Role veriq_api_gateway does not exist on target branch.'],
        compliant: false,
      };
    }

    const canLogin = row.rolcanlogin === true;
    const noInherit = row.rolinherit === false;
    const noPrivilegedFlags =
      row.rolsuper === false &&
      row.rolcreatedb === false &&
      row.rolcreaterole === false &&
      row.rolreplication === false &&
      row.rolbypassrls === false;
    const membershipCount = Number(row.membership_count ?? -1);
    const ownedObjectsCount = Number(row.owned_objects_count ?? -1);
    const canConnectDb = row.can_connect_db === true;
    const canCreateDb = row.can_create_db === true;
    const canCreatePublicSchema = row.can_create_public === true;

    const violations: string[] = [];
    if (!canLogin) violations.push('LOGIN must be enabled.');
    if (!noInherit) violations.push('NOINHERIT must be enforced.');
    if (!noPrivilegedFlags) {
      violations.push(
        'SUPERUSER/CREATEDB/CREATEROLE/REPLICATION/BYPASSRLS flags must all be false.'
      );
    }
    if (membershipCount !== 0) {
      violations.push(
        `Role must have zero pg_auth_members memberships (found ${membershipCount}).`
      );
    }
    if (ownedObjectsCount !== 0) {
      violations.push(
        `Role must own zero database/schema/public objects (found ${ownedObjectsCount}).`
      );
    }
    if (!canConnectDb) violations.push('CONNECT on target database is missing.');
    if (canCreateDb) violations.push('CREATE on target database must be denied.');
    if (canCreatePublicSchema) violations.push('CREATE on schema public must be denied.');

    const verifiedTables: string[] = [];
    const baseTableChecks: Array<[string, boolean]> = [
      ['public.organizations', row.orgs_ok === true],
      ['public.api_consumers', row.consumers_ok === true],
      ['public.api_credentials', row.creds_ok === true],
      ['public.api_idempotency_keys', row.idempotency_ok === true],
      ['public.background_jobs', row.jobs_ok === true],
      ['public.tenant_evidence_records', row.evidence_ok === true],
    ];
    for (const [tbl, ok] of baseTableChecks) {
      if (ok) verifiedTables.push(tbl);
      else violations.push(`Table grant mismatch on ${tbl}.`);
    }

    let distributedRuntimeGrantsApplied = false;
    if (distributedRuntimeTablesPresent) {
      const runtimeChecks: Array<[string, boolean]> = [
        ['public.api_rate_limit_buckets', row.rate_limit_ok === true],
        ['public.api_concurrency_leases', row.concurrency_ok === true],
        ['public.api_usage_events', row.usage_events_ok === true],
      ];
      distributedRuntimeGrantsApplied = runtimeChecks.every(([, ok]) => ok);
      for (const [tbl, ok] of runtimeChecks) {
        if (ok) verifiedTables.push(tbl);
        else violations.push(`Runtime table grant mismatch on ${tbl}.`);
      }
    }

    const deniedUnrelatedTables: string[] = [];
    for (const tbl of GATEWAY_DENIED_UNRELATED_TABLES) {
      const leakRes = await adapter.query(`
        SELECT
          to_regclass('${tbl}') IS NOT NULL AS tbl_exists,
          has_table_privilege('veriq_api_gateway', '${tbl}', 'SELECT') OR
          has_table_privilege('veriq_api_gateway', '${tbl}', 'INSERT') OR
          has_table_privilege('veriq_api_gateway', '${tbl}', 'UPDATE') OR
          has_table_privilege('veriq_api_gateway', '${tbl}', 'DELETE') OR
          has_table_privilege('veriq_api_gateway', '${tbl}', 'TRUNCATE') AS has_any_priv;
      `);
      const p = leakRes?.rows?.[0];
      if (p?.tbl_exists === true) {
        if (p.has_any_priv === true) {
          violations.push(`Unexpected privilege granted on unrelated table ${tbl}.`);
        } else {
          deniedUnrelatedTables.push(tbl);
        }
      }
    }

    return {
      roleName: API_GATEWAY_ROLE_NAME,
      exists: true,
      canLogin,
      noInherit,
      noPrivilegedFlags,
      membershipCount,
      ownedObjectsCount,
      canConnectDb,
      canCreateDb,
      canCreatePublicSchema,
      distributedRuntimeTablesPresent,
      distributedRuntimeGrantsApplied,
      verifiedTables,
      deniedUnrelatedTables,
      violations,
      compliant: violations.length === 0,
    };
  } finally {
    try {
      await adapter.query('ROLLBACK;');
    } catch {
      // Ignore rollback errors on closed connection
    }
  }
}

export async function runGuardedApiGatewayRoleProvision<
  TAdapter extends NeonIdentityQueryClient & { close: () => Promise<void> } = PostgresNodeAdapter
>(options?: {
  env?: NodeJS.ProcessEnv;
  rootDir?: string;
  dryRun?: boolean;
  verifyOnly?: boolean;
  allowRotatePassword?: boolean;
  createAdapter?: (target: ValidatedLiveNeonTarget, dsn: string) => TAdapter;
  executePsql?: (params: {
    adminDsn: string;
    sqlFilePath: string;
    verifier: string;
  }) => void;
}): Promise<{
  mode: 'dry_run' | 'verified' | 'provisioned';
  targetEnvironment: ApiGatewayTargetEnvironment;
  target: ValidatedLiveNeonTarget;
  identity: VerifiedNeonServerIdentity | null;
  report: ApiGatewayVerificationReport | null;
}> {
  const env = options?.env ?? process.env;
  const rootDir = options?.rootDir ?? process.cwd();
  const dryRun = options?.dryRun === true;
  const verifyOnly = options?.verifyOnly === true;

  const validated = validateApiGatewayRoleProvisionConfig(env, rootDir, {
    verifyOnly,
    allowRotatePassword: options?.allowRotatePassword,
  });

  if (dryRun) {
    return {
      mode: 'dry_run',
      targetEnvironment: validated.targetEnvironment,
      target: validated.target,
      identity: null,
      report: null,
    };
  }

  const createAdapter =
    options?.createAdapter ??
    ((_target, dsn) =>
      new PostgresNodeAdapter({
        connectionString: dsn,
        nodeEnv: 'production',
        env,
      }) as unknown as TAdapter);

  const preAdapter = createAdapter(validated.target, validated.adminDsn);
  let identity: VerifiedNeonServerIdentity;
  let roleExists = false;
  let distributedRuntimeTablesPresent = false;
  let verifyOnlyReport: ApiGatewayVerificationReport | null = null;

  try {
    const preCheck = await verifyServerIdentityAndRuntimeState(
      preAdapter,
      validated.target
    );
    identity = preCheck.identity;
    roleExists = preCheck.roleExists;
    distributedRuntimeTablesPresent = preCheck.distributedRuntimeTablesPresent;

    if (verifyOnly) {
      verifyOnlyReport = await verifyApiGatewayLeastPrivilege(
        preAdapter,
        distributedRuntimeTablesPresent
      );
    }
  } finally {
    await preAdapter.close();
  }

  if (verifyOnly) {
    return {
      mode: 'verified',
      targetEnvironment: validated.targetEnvironment,
      target: validated.target,
      identity,
      report: verifyOnlyReport,
    };
  }

  // Never silently overwrite an existing role credential unless operator explicitly opts in.
  if (roleExists && !validated.allowCredentialRotation) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: role ${API_GATEWAY_ROLE_NAME} already exists. Refusing to overwrite existing credential silently. Use --verify-only to audit grants, or explicitly pass --allow-rotate-password (or ${API_GATEWAY_ALLOW_ROTATION_ENV}=true) for intentional rotation.`,
      'ROLE_ALREADY_EXISTS'
    );
  }

  const verifier = validated.verifier!;
  const runSqlFile = (sqlFilePath: string) => {
    if (options?.executePsql) {
      options.executePsql({
        adminDsn: validated.adminDsn,
        sqlFilePath,
        verifier,
      });
      return;
    }
    const psqlPlan = buildSafeApiGatewayPsqlInvocation({
      adminDsn: validated.adminDsn,
      sqlFilePath,
      verifier,
    });
    execFileSync('psql', psqlPlan.args, {
      stdio: 'inherit',
      env: {
        ...env,
        ...psqlPlan.envOverrides,
      },
    });
  };

  try {
    runSqlFile(validated.primarySqlFilePath);
    if (distributedRuntimeTablesPresent) {
      runSqlFile(validated.runtimeSqlFilePath);
    }
  } catch {
    throw new NeonBranchGuardError(
      'Provisioning aborted: psql execution failed during API gateway role provisioning.',
      'PSQL_FAILED'
    );
  }

  const verifyAdapter = createAdapter(validated.target, validated.adminDsn);
  let report: ApiGatewayVerificationReport;
  try {
    report = await verifyApiGatewayLeastPrivilege(
      verifyAdapter,
      distributedRuntimeTablesPresent
    );
  } finally {
    await verifyAdapter.close();
  }

  if (!report.compliant) {
    throw new NeonBranchGuardError(
      `Post-provision verification failed: ${report.violations.join(' ')}`,
      'POST_PROVISION_VIOLATION'
    );
  }

  return {
    mode: 'provisioned',
    targetEnvironment: validated.targetEnvironment,
    target: validated.target,
    identity,
    report,
  };
}

export function redactApiGatewayProvisionLog(rawMsg: string): string {
  const scrubbed = rawMsg
    .replace(/[a-z0-9.-]+\.neon\.tech\b/gi, '[REDACTED_HOST]')
    .replace(/SCRAM-SHA-256\$[^\s'"]+/gi, '[REDACTED_SCRAM_VERIFIER]')
    .replace(/\b(?:host(?:name)?)\s+"[^"]+"/gi, (m) =>
      m.replace(/"[^"]+"/, '"[REDACTED_HOST]"')
    );
  return redactSensitiveText(scrubbed, { maxLength: 400 });
}

export function parseApiGatewayCliArgs(argv: string[]): {
  dryRun: boolean;
  verifyOnly: boolean;
  allowRotatePassword: boolean;
  json: boolean;
  help: boolean;
} {
  let dryRun = false;
  let verifyOnly = false;
  let allowRotatePassword = false;
  let json = false;
  let help = false;

  for (const arg of argv) {
    if (arg === '--dry-run') dryRun = true;
    else if (arg === '--verify-only') verifyOnly = true;
    else if (arg === '--allow-rotate-password') allowRotatePassword = true;
    else if (arg === '--json') json = true;
    else if (arg === '--help' || arg === '-h') help = true;
    else {
      throw new NeonBranchGuardError(
        'Provisioning blocked: unrecognized CLI argument (permitted: --dry-run, --verify-only, --allow-rotate-password, --json, --help).',
        'INVALID_CLI_ARG'
      );
    }
  }
  if (verifyOnly && allowRotatePassword) {
    throw new NeonBranchGuardError(
      'Provisioning blocked: --verify-only and --allow-rotate-password cannot be combined.',
      'INVALID_CLI_ARG'
    );
  }
  return { dryRun, verifyOnly, allowRotatePassword, json, help };
}

function printHelp(): void {
  console.log(
    [
      'VERIQ API Gateway Role Provisioner (veriq_api_gateway)',
      'Usage: tsx scripts/provision-api-gateway-role.ts [--dry-run | --verify-only [--json] | --allow-rotate-password | --help]',
      '',
      'Privilege note: CREATE ROLE / ALTER ROLE / GRANT must be run via a separate',
      'privileged DB admin/owner direct connection (ADMIN_DIRECT_DATABASE_URL).',
      'Existing role credentials are NEVER overwritten silently unless',
      `--allow-rotate-password (or ${API_GATEWAY_ALLOW_ROTATION_ENV}=true) is explicitly set.`,
      '',
      'Required env vars (provision mode):',
      `  - ${API_GATEWAY_ROLE_PROVISION_CONFIRM_ENV}=${API_GATEWAY_ROLE_PROVISION_CONFIRM_VALUE}`,
      `  - ${API_GATEWAY_TARGET_ENV}=migration-test | production`,
      `  - ${API_GATEWAY_ADMIN_DSN_ENV}=postgresql://... (direct non-pooler TLS verify-full)`,
      `  - ${API_GATEWAY_VERIFIER_ENV}=SCRAM-SHA-256$<iter>:<salt>$<stored>:<server>`,
      `  - For production: ${API_GATEWAY_PROD_APPROVAL_ENV}=${API_GATEWAY_PROD_APPROVAL_VALUE},`,
      `    ${PROD_ALLOWED_HOST_ENV}, ${PROD_EXPECTED_PROJECT_ID_ENV}, ${PROD_EXPECTED_BRANCH_ID_ENV}`,
      `  - For migration-test: ${MIGRATION_ALLOWED_HOST_ENV}, ${MIGRATION_BLOCKED_HOSTS_ENV},`,
      `    ${EXPECTED_NEON_PROJECT_ID_ENV}, ${EXPECTED_NEON_BRANCH_ID_ENV}`,
      '',
      'Read-only validation mode (--verify-only):',
      '  Does not require VERIQ_API_GATEWAY_PG_VERIFIER or provision confirmation.',
      '  Executes strictly inside BEGIN READ ONLY ... ROLLBACK.',
    ].join('\n')
  );
}

async function main(): Promise<void> {
  try {
    const args = parseApiGatewayCliArgs(process.argv.slice(2));
    if (args.help) {
      printHelp();
      return;
    }
    const result = await runGuardedApiGatewayRoleProvision({
      dryRun: args.dryRun,
      verifyOnly: args.verifyOnly,
      allowRotatePassword: args.allowRotatePassword,
    });

    if (args.json) {
      console.log(
        JSON.stringify(
          {
            mode: result.mode,
            targetEnvironment: result.targetEnvironment,
            databaseName: result.identity?.databaseName ?? result.target.databaseName,
            projectMatched: Boolean(result.identity),
            branchMatched: Boolean(result.identity),
            report: result.report,
          },
          null,
          2
        )
      );
      if (result.mode === 'verified' && result.report && !result.report.compliant) {
        process.exitCode = 1;
      }
      return;
    }

    if (result.mode === 'dry_run') {
      console.log(
        `VERIQ API gateway role provisioning dry-run PASS (env=${result.targetEnvironment}, db=${result.target.databaseName}, adminRole=${result.target.username}, verifyOnly=${args.verifyOnly}).`
      );
    } else if (result.mode === 'verified') {
      const r = result.report!;
      if (r.compliant) {
        console.log(
          `VERIQ API gateway role read-only verification PASS (env=${result.targetEnvironment}, role=${r.roleName}, noInherit=${r.noInherit}, runtime007=${r.distributedRuntimeGrantsApplied}, verifiedTables=${r.verifiedTables.length}, deniedUnrelated=${r.deniedUnrelatedTables.length}).`
        );
      } else {
        console.error(
          `VERIQ API gateway role read-only verification FAIL (env=${result.targetEnvironment}, exists=${r.exists}, violations=${redactApiGatewayProvisionLog(r.violations.join(' | '))}).`
        );
        process.exitCode = 1;
      }
    } else {
      const r = result.report!;
      console.log(
        `VERIQ API gateway role provisioning PASS (env=${result.targetEnvironment}, role=${r.roleName}, noInherit=${r.noInherit}, runtime007=${r.distributedRuntimeGrantsApplied}, verifiedTables=${r.verifiedTables.length}, deniedUnrelated=${r.deniedUnrelatedTables.length}).`
      );
    }
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    console.error(
      `VERIQ API gateway role provisioning BLOCKED: ${redactApiGatewayProvisionLog(rawMsg)}`
    );
    process.exitCode = 1;
  }
}

const isEntrypoint =
  Boolean(process.argv[1]) &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  void main();
}
