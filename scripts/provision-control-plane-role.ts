import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { URL, pathToFileURL } from 'node:url';
import { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import { redactSensitiveText } from '../server/redaction.js';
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

export type ControlPlaneTargetEnvironment = 'migration-test' | 'production';

export const CONTROL_PLANE_ROLE_NAME = 'veriq_api_control_plane';
export const CONTROL_PLANE_ROLE_PROVISION_CONFIRM_ENV =
  'VERIQ_CONTROL_PLANE_ROLE_PROVISION_CONFIRM';
export const CONTROL_PLANE_ROLE_PROVISION_CONFIRM_VALUE =
  'PROVISION_CONTROL_PLANE_ROLE';
export const CONTROL_PLANE_TARGET_ENV = 'VERIQ_TARGET_ENVIRONMENT';
export const CONTROL_PLANE_PROD_APPROVAL_ENV =
  'VERIQ_PRODUCTION_ROLE_PROVISION_CONFIRM';
export const CONTROL_PLANE_PROD_APPROVAL_VALUE =
  'APPROVE_PRODUCTION_CONTROL_PLANE_ROLE';

export const CONTROL_PLANE_ADMIN_DSN_ENV = 'ADMIN_DIRECT_DATABASE_URL';
export const CONTROL_PLANE_VERIFIER_ENV = 'VERIQ_API_CONTROL_PLANE_PG_VERIFIER';
export const CONTROL_PLANE_ROLE_SQL_PATH =
  'db/roles/008_user_auth_and_control_plane_grants.sql';
export const CONTROL_PLANE_TOKENS_ROLE_SQL_PATH =
  'db/roles/009_user_auth_tokens_grants.sql';

export const MIGRATION_ALLOWED_HOST_ENV = 'VERIQ_MIGRATION_ALLOWED_HOST';
export const MIGRATION_BLOCKED_HOSTS_ENV = 'VERIQ_MIGRATION_BLOCKED_HOSTS';

export const PROD_ALLOWED_HOST_ENV = 'VERIQ_PRODUCTION_ALLOWED_HOST';
export const PROD_EXPECTED_PROJECT_ID_ENV = 'VERIQ_PRODUCTION_EXPECTED_NEON_PROJECT_ID';
export const PROD_EXPECTED_BRANCH_ID_ENV = 'VERIQ_PRODUCTION_EXPECTED_NEON_BRANCH_ID';

const SCRAM_SHA256_VERIFIER_RE =
  /^SCRAM-SHA-256\$[1-9][0-9]*:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/;

export const FORBIDDEN_CONTROL_PLANE_ADMIN_ROLES: ReadonlySet<string> = new Set([
  'veriq_api_control_plane',
  'veriq_api_gateway',
  'veriq_api_history',
  'veriq_api_ro',
  'veriq_backup_ro',
  'veriq_crawler_rw',
]);

export interface ValidatedControlPlaneRoleProvisionConfig {
  targetEnvironment: ControlPlaneTargetEnvironment;
  target: ValidatedLiveNeonTarget;
  adminDsn: string;
  verifier: string;
  primarySqlFilePath: string;
  tokensSqlFilePath: string;
}

export interface ControlPlanePostProvisionReport {
  roleName: string;
  canLogin: boolean;
  noInherit: boolean;
  noPrivilegedFlags: boolean;
  roleMembershipCount: number;
  tokensGrantsApplied: boolean;
  verifiedTables: string[];
  deniedUnrelatedTables: string[];
}

function parseRequiredNonEmptyEnv(
  env: NodeJS.ProcessEnv,
  envName: string
): string {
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
    return {
      allowedHost: normalizeBareHostname(migAllowed, MIGRATION_ALLOWED_HOST_ENV),
      sourceEnvName: MIGRATION_ALLOWED_HOST_ENV,
    };
  }
  if (histAllowed) {
    return {
      allowedHost: normalizeBareHostname(histAllowed, HISTORY_LIVE_ALLOWED_HOST_ENV),
      sourceEnvName: HISTORY_LIVE_ALLOWED_HOST_ENV,
    };
  }
  throw new NeonBranchGuardError(
    `Provisioning blocked: ${MIGRATION_ALLOWED_HOST_ENV} must be set to the approved migration-test direct hostname.`,
    'MISSING_ALLOWED_HOST'
  );
}

function parseTestBlockedHosts(env: NodeJS.ProcessEnv): Set<string> {
  const raw =
    (env[MIGRATION_BLOCKED_HOSTS_ENV] ?? '').trim() ||
    (env[HISTORY_LIVE_BLOCKED_HOSTS_ENV] ?? '').trim();
  const envName = (env[MIGRATION_BLOCKED_HOSTS_ENV] ?? '').trim()
    ? MIGRATION_BLOCKED_HOSTS_ENV
    : HISTORY_LIVE_BLOCKED_HOSTS_ENV;
  if (!raw) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${MIGRATION_BLOCKED_HOSTS_ENV} must list Production direct and pooler hostnames.`,
      'MISSING_BLOCKED_HOSTS'
    );
  }
  const blocked = new Set<string>();
  let hasDirect = false;
  let hasPooler = false;
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${envName} contains an empty host entry.`,
        'INVALID_BLOCKED_HOSTS'
      );
    }
    const normalized = normalizeBareHostname(trimmed, envName);
    if (!/\.neon\.tech$/i.test(normalized)) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${envName} entries must be valid Neon (*.neon.tech) hostnames.`,
        'INVALID_BLOCKED_HOSTS'
      );
    }
    if (isNeonPoolerHostname(normalized)) {
      hasPooler = true;
    } else {
      hasDirect = true;
    }
    blocked.add(normalized);
  }
  if (!hasDirect || !hasPooler) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${envName} must include both direct and pooler Production hostnames.`,
      'INVALID_BLOCKED_HOSTS'
    );
  }
  return blocked;
}

function parseTargetEnvironment(
  env: NodeJS.ProcessEnv
): ControlPlaneTargetEnvironment {
  const raw = (env[CONTROL_PLANE_TARGET_ENV] ?? '').trim().toLowerCase();
  if (raw === 'migration-test' || raw === 'production') {
    return raw;
  }
  throw new NeonBranchGuardError(
    `Provisioning blocked: ${CONTROL_PLANE_TARGET_ENV} must be explicitly set to "migration-test" or "production".`,
    'INVALID_TARGET_ENVIRONMENT'
  );
}

/**
 * Validates all environment, operator confirmation, target isolation, TLS,
 * direct-endpoint, credential-separation, and SCRAM-SHA-256 verifier preconditions
 * strictly BEFORE opening any PostgreSQL connection or spawning psql.
 *
 * NOTE: `CREATE ROLE` / `ALTER ROLE` cannot be executed by `veriq_api_control_plane`
 * (`NOCREATEROLE`). This script requires a separate privileged admin/owner DSN
 * supplied exclusively via `ADMIN_DIRECT_DATABASE_URL`.
 */
export function validateControlPlaneRoleProvisionConfig(
  env: NodeJS.ProcessEnv = process.env,
  rootDir: string = process.cwd()
): ValidatedControlPlaneRoleProvisionConfig {
  const confirm = (env[CONTROL_PLANE_ROLE_PROVISION_CONFIRM_ENV] ?? '').trim();
  if (confirm !== CONTROL_PLANE_ROLE_PROVISION_CONFIRM_VALUE) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${CONTROL_PLANE_ROLE_PROVISION_CONFIRM_ENV} must be set to ${CONTROL_PLANE_ROLE_PROVISION_CONFIRM_VALUE}.`,
      'MISSING_CONFIRMATION'
    );
  }

  const targetEnvironment = parseTargetEnvironment(env);
  if (targetEnvironment === 'production') {
    const prodApproval = (env[CONTROL_PLANE_PROD_APPROVAL_ENV] ?? '').trim();
    if (prodApproval !== CONTROL_PLANE_PROD_APPROVAL_VALUE) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: targeting "production" requires ${CONTROL_PLANE_PROD_APPROVAL_ENV}=${CONTROL_PLANE_PROD_APPROVAL_VALUE}.`,
        'MISSING_PRODUCTION_APPROVAL'
      );
    }
  }

  const verifier = (env[CONTROL_PLANE_VERIFIER_ENV] ?? '').trim();
  if (!verifier || !SCRAM_SHA256_VERIFIER_RE.test(verifier)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${CONTROL_PLANE_VERIFIER_ENV} must hold a pre-hashed SCRAM-SHA-256 verifier (never a plaintext password).`,
      'INVALID_VERIFIER'
    );
  }

  let allowedHostname = '';
  let expectedNeonProjectId = '';
  let expectedNeonBranchId = '';
  let blockedHosts = new Set<string>();

  if (targetEnvironment === 'production') {
    const rawProdHost = (env[PROD_ALLOWED_HOST_ENV] ?? '').trim();
    if (!rawProdHost) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${PROD_ALLOWED_HOST_ENV} is mandatory when targeting "production".`,
        'MISSING_ALLOWED_HOST'
      );
    }
    allowedHostname = normalizeBareHostname(rawProdHost, PROD_ALLOWED_HOST_ENV);
    expectedNeonProjectId = parseRequiredNonEmptyEnv(
      env,
      PROD_EXPECTED_PROJECT_ID_ENV
    );
    expectedNeonBranchId = parseRequiredNonEmptyEnv(
      env,
      PROD_EXPECTED_BRANCH_ID_ENV
    );

    const rawTestHost = (env[MIGRATION_ALLOWED_HOST_ENV] ?? '').trim();
    if (rawTestHost) {
      const testHost = normalizeBareHostname(rawTestHost, MIGRATION_ALLOWED_HOST_ENV);
      if (testHost === allowedHostname) {
        throw new NeonBranchGuardError(
          `Provisioning blocked: ${PROD_ALLOWED_HOST_ENV} must be distinct from ${MIGRATION_ALLOWED_HOST_ENV}.`,
          'TARGET_CONFLICT'
        );
      }
      blockedHosts.add(testHost);
    }
  } else {
    const resolved = resolveAllowedHostEnvForTestBranch(env);
    allowedHostname = resolved.allowedHost;
    blockedHosts = parseTestBlockedHosts(env);
    expectedNeonProjectId = parseRequiredNonEmptyEnv(
      env,
      EXPECTED_NEON_PROJECT_ID_ENV
    );
    expectedNeonBranchId = parseRequiredNonEmptyEnv(
      env,
      EXPECTED_NEON_BRANCH_ID_ENV
    );

    if (
      blockedHosts.has(allowedHostname) ||
      isProductionHostnameToken(allowedHostname)
    ) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${resolved.sourceEnvName} is designated as a Production/blocked target while ${CONTROL_PLANE_TARGET_ENV}=migration-test.`,
        'PRODUCTION_TARGET_BLOCKED'
      );
    }
  }

  if (isLoopbackHostname(allowedHostname)) {
    throw new NeonBranchGuardError(
      'Provisioning blocked: loopback hosts are not permitted for Neon control-plane provisioning.',
      'DSN_LOOPBACK_FORBIDDEN'
    );
  }
  if (!/\.neon\.tech$/i.test(allowedHostname)) {
    throw new NeonBranchGuardError(
      'Provisioning blocked: allowed hostname must be a direct Neon (*.neon.tech) endpoint.',
      'INVALID_NEON_HOST'
    );
  }
  if (isNeonPoolerHostname(allowedHostname)) {
    throw new NeonBranchGuardError(
      'Provisioning blocked: pooler endpoints are not permitted for role provisioning; a direct endpoint is required.',
      'POOLER_FORBIDDEN'
    );
  }

  const { normalizedDsn, parsed, username } = normalizeAndValidatePostgresDsn(
    env[CONTROL_PLANE_ADMIN_DSN_ENV],
    CONTROL_PLANE_ADMIN_DSN_ENV,
    { requireUsername: true, requirePassword: true }
  );

  if (!username || FORBIDDEN_CONTROL_PLANE_ADMIN_ROLES.has(username)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${CONTROL_PLANE_ADMIN_DSN_ENV} must authenticate as a privileged DB admin/owner role (runtime roles like ${CONTROL_PLANE_ROLE_NAME} hold NOCREATEROLE and cannot run CREATE ROLE).`,
      'DSN_FORBIDDEN_ROLE'
    );
  }

  const hostname = (parsed.hostname ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (!hostname || isLoopbackHostname(hostname) || !/\.neon\.tech$/i.test(hostname)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${CONTROL_PLANE_ADMIN_DSN_ENV} must target a direct Neon (*.neon.tech) endpoint.`,
      'DSN_FORBIDDEN_HOST'
    );
  }
  if (isNeonPoolerHostname(hostname)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${CONTROL_PLANE_ADMIN_DSN_ENV} must use a direct (non-pooler) endpoint.`,
      'POOLER_FORBIDDEN'
    );
  }
  if (targetEnvironment === 'migration-test' && (blockedHosts.has(hostname) || isProductionHostnameToken(hostname))) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${CONTROL_PLANE_ADMIN_DSN_ENV} targets a blocked/Production host while ${CONTROL_PLANE_TARGET_ENV}=migration-test.`,
      'DSN_FORBIDDEN_HOST'
    );
  }
  if (hostname !== allowedHostname) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: ${CONTROL_PLANE_ADMIN_DSN_ENV} hostname does not match the approved ${targetEnvironment} hostname.`,
      'DSN_HOST_MISMATCH'
    );
  }

  assertAuthoritativePostgresSslMode({
    parsedUrl: parsed,
    dsnLabel: CONTROL_PLANE_ADMIN_DSN_ENV,
    hostname,
    env,
  });

  const databaseName = decodeURIComponent((parsed.pathname ?? '').replace(/^\/+/, ''));
  if (!databaseName || /[\r\n\x00-\x1f\x7f/\\]/.test(databaseName)) {
    throw new NeonBranchGuardError(
      `${CONTROL_PLANE_ADMIN_DSN_ENV} contains an invalid database name.`,
      'DSN_INVALID_DATABASE'
    );
  }

  const adminCreds = extractPostgresDsnCredentials(normalizedDsn);
  const adminPassword = adminCreds?.password ?? '';
  const runtimeCandidates = [
    env.VERIQ_API_CONTROL_PLANE_DATABASE_URL,
    env.VERIQ_API_GATEWAY_DATABASE_URL,
  ].filter((v): v is string => typeof v === 'string' && v.trim().length > 0);

  for (const runtimeDsn of runtimeCandidates) {
    if (runtimeDsn === normalizedDsn) {
      throw new NeonBranchGuardError(
        `Provisioning blocked: ${CONTROL_PLANE_ADMIN_DSN_ENV} must not be identical to runtime control-plane or gateway credentials.`,
        'CREDENTIAL_SEPARATION_VIOLATION'
      );
    }
    const rtCreds = extractPostgresDsnCredentials(runtimeDsn);
    if (rtCreds) {
      if (rtCreds.user && rtCreds.user === username) {
        throw new NeonBranchGuardError(
          `Provisioning blocked: ${CONTROL_PLANE_ADMIN_DSN_ENV} must use a separate role from runtime credentials.`,
          'CREDENTIAL_SEPARATION_VIOLATION'
        );
      }
      if (adminPassword && rtCreds.password && rtCreds.password === adminPassword) {
        throw new NeonBranchGuardError(
          `Provisioning blocked: ${CONTROL_PLANE_ADMIN_DSN_ENV} must not reuse a runtime role password.`,
          'CREDENTIAL_SEPARATION_VIOLATION'
        );
      }
    }
  }

  const primarySqlFilePath = path.resolve(rootDir, CONTROL_PLANE_ROLE_SQL_PATH);
  if (!fs.existsSync(primarySqlFilePath)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: required role script is missing (${CONTROL_PLANE_ROLE_SQL_PATH}).`,
      'MISSING_SQL_FILE'
    );
  }
  const tokensSqlFilePath = path.resolve(
    rootDir,
    CONTROL_PLANE_TOKENS_ROLE_SQL_PATH
  );
  if (!fs.existsSync(tokensSqlFilePath)) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: required role script is missing (${CONTROL_PLANE_TOKENS_ROLE_SQL_PATH}).`,
      'MISSING_SQL_FILE'
    );
  }

  return {
    targetEnvironment,
    adminDsn: normalizedDsn,
    verifier,
    primarySqlFilePath,
    tokensSqlFilePath,
    target: {
      normalizedDsn,
      hostname,
      allowedHostname,
      databaseName,
      username,
      expectedNeonProjectId,
      expectedNeonBranchId,
      blockedHosts,
    },
  };
}

/**
 * Strips any password from psql CLI args and passes it solely via PGPASSWORD
 * in the child process environment while clearing ambient PG* routing vars.
 */
export function buildSafeControlPlanePsqlInvocation(params: {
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

  return {
    args: ['-X', '-v', 'ON_ERROR_STOP=1', '-f', params.sqlFilePath, '-d', sanitizedUri],
    envOverrides: {
      [CONTROL_PLANE_VERIFIER_ENV]: params.verifier,
      PGSSLMODE: 'verify-full',
      PGHOST: undefined,
      PGHOSTADDR: undefined,
      PGPORT: undefined,
      PGDATABASE: undefined,
      PGUSER: undefined,
      PGSERVICE: undefined,
      PGSERVICEFILE: undefined,
      PGPASSWORD: password || undefined,
    },
  };
}

async function verifyServerIdentityAndHas016Tables(
  client: NeonIdentityQueryClient,
  target: ValidatedLiveNeonTarget
): Promise<{ identity: VerifiedNeonServerIdentity; has016Tables: boolean }> {
  const identityRes = await client.query(
    "SELECT current_database() AS db_name, current_schema() AS schema_name, current_user AS db_user, current_setting('neon.project_id', true) AS neon_project_id, current_setting('neon.branch_id', true) AS neon_branch_id;"
  );
  const row = identityRes?.rows?.[0] ?? null;
  const dbName = typeof row?.db_name === 'string' ? row.db_name.trim() : '';
  const schemaName = typeof row?.schema_name === 'string' ? row.schema_name.trim() : '';
  const dbUser = typeof row?.db_user === 'string' ? row.db_user.trim() : '';
  const projectId =
    typeof row?.neon_project_id === 'string' ? row.neon_project_id.trim() : '';
  const branchId =
    typeof row?.neon_branch_id === 'string' ? row.neon_branch_id.trim() : '';

  if (!dbName || dbName !== target.databaseName) {
    throw new NeonBranchGuardError(
      `Provisioning blocked: connected database "${dbName || '(unknown)'}" does not match expected target "${target.databaseName}".`
    );
  }
  if (schemaName !== 'public') {
    throw new NeonBranchGuardError(
      `Provisioning blocked: connected schema "${schemaName || '(unknown)'}" must be "public".`
    );
  }
  if (!projectId || projectId !== target.expectedNeonProjectId) {
    throw new NeonBranchGuardError(
      'Provisioning blocked: server-reported neon.project_id does not match expected Neon project.'
    );
  }
  if (!branchId || branchId !== target.expectedNeonBranchId) {
    throw new NeonBranchGuardError(
      'Provisioning blocked: server-reported neon.branch_id does not match expected Neon branch.'
    );
  }
  if (!dbUser || FORBIDDEN_CONTROL_PLANE_ADMIN_ROLES.has(dbUser)) {
    throw new NeonBranchGuardError(
      'Provisioning blocked: server current_user is not a permitted admin/owner provisioning role.'
    );
  }

  const tablesRes = await client.query(
    "SELECT to_regclass('public.user_auth_tokens')::text AS tok_tbl, to_regclass('public.investigation_history_account_links')::text AS link_tbl;"
  );
  const tblRow = tablesRes?.rows?.[0] ?? null;
  const has016Tables = Boolean(tblRow?.tok_tbl && tblRow?.link_tbl);

  return {
    identity: {
      databaseName: dbName,
      schemaName,
      databaseUser: dbUser,
      neonProjectId: projectId,
      neonBranchId: branchId,
    },
    has016Tables,
  };
}

async function verifyPostProvisionLeastPrivilege(
  client: NeonIdentityQueryClient,
  has016Tables: boolean
): Promise<ControlPlanePostProvisionReport> {
  const roleRes = await client.query(
    `SELECT
       r.rolname,
       r.rolcanlogin,
       r.rolinherit,
       r.rolsuper,
       r.rolcreatedb,
       r.rolcreaterole,
       r.rolreplication,
       r.rolbypassrls,
       (SELECT COUNT(*)::int FROM pg_catalog.pg_auth_members am WHERE am.member = r.oid) AS membership_count,
       has_table_privilege('veriq_api_control_plane', 'public.users', 'SELECT')
         AND has_table_privilege('veriq_api_control_plane', 'public.users', 'INSERT')
         AND has_table_privilege('veriq_api_control_plane', 'public.users', 'UPDATE')
         AND NOT has_table_privilege('veriq_api_control_plane', 'public.users', 'DELETE') AS users_ok,
       has_table_privilege('veriq_api_control_plane', 'public.user_sessions', 'SELECT,INSERT,UPDATE,DELETE') AS sessions_ok,
       has_table_privilege('veriq_api_control_plane', 'public.organizations', 'SELECT,INSERT')
         AND NOT has_table_privilege('veriq_api_control_plane', 'public.organizations', 'UPDATE')
         AND NOT has_table_privilege('veriq_api_control_plane', 'public.organizations', 'DELETE') AS orgs_ok,
       has_table_privilege('veriq_api_control_plane', 'public.organization_members', 'SELECT,INSERT,UPDATE')
         AND NOT has_table_privilege('veriq_api_control_plane', 'public.organization_members', 'DELETE') AS org_members_ok,
       has_table_privilege('veriq_api_control_plane', 'public.api_consumers', 'SELECT,INSERT')
         AND NOT has_table_privilege('veriq_api_control_plane', 'public.api_consumers', 'UPDATE') AS consumers_ok,
       has_table_privilege('veriq_api_control_plane', 'public.api_credentials', 'SELECT,INSERT')
         AND has_column_privilege('veriq_api_control_plane', 'public.api_credentials', 'status', 'UPDATE')
         AND NOT has_column_privilege('veriq_api_control_plane', 'public.api_credentials', 'secret_hmac_sha256', 'UPDATE') AS creds_ok,
       CASE
         WHEN to_regclass('public.schema_migrations') IS NOT NULL
         THEN has_table_privilege('veriq_api_control_plane', 'public.schema_migrations', 'SELECT')
         ELSE false
       END AS leaks_migrations,
       CASE
         WHEN to_regclass('public.documents') IS NOT NULL
         THEN has_table_privilege('veriq_api_control_plane', 'public.documents', 'SELECT')
         ELSE false
       END AS leaks_documents
     FROM pg_catalog.pg_roles r
     WHERE r.rolname = 'veriq_api_control_plane';`
  );
  const row = roleRes?.rows?.[0];
  if (!row) {
    throw new NeonBranchGuardError(
      'Post-provision verification failed: veriq_api_control_plane role was not found.'
    );
  }

  const noInherit = row.rolinherit === false;
  const canLogin = row.rolcanlogin === true;
  const noPrivilegedFlags =
    row.rolsuper === false &&
    row.rolcreatedb === false &&
    row.rolcreaterole === false &&
    row.rolreplication === false &&
    row.rolbypassrls === false;
  const membershipCount = Number(row.membership_count ?? -1);

  if (!canLogin || !noInherit || !noPrivilegedFlags || membershipCount !== 0) {
    throw new NeonBranchGuardError(
      'Post-provision verification failed: role attributes or inherited memberships violate least-privilege policy.'
    );
  }
  if (
    !row.users_ok ||
    !row.sessions_ok ||
    !row.orgs_ok ||
    !row.org_members_ok ||
    !row.consumers_ok ||
    !row.creds_ok
  ) {
    throw new NeonBranchGuardError(
      'Post-provision verification failed: required control-plane table/column privileges are incomplete or overly broad.'
    );
  }
  if (row.leaks_migrations || row.leaks_documents) {
    throw new NeonBranchGuardError(
      'Post-provision verification failed: veriq_api_control_plane holds unexpected privileges on unrelated tables.'
    );
  }

  const verifiedTables = [
    'public.users',
    'public.user_sessions',
    'public.organizations',
    'public.organization_members',
    'public.api_consumers',
    'public.api_credentials',
    ...(has016Tables
      ? ['public.user_auth_tokens', 'public.investigation_history_account_links']
      : []),
  ];

  return {
    roleName: CONTROL_PLANE_ROLE_NAME,
    canLogin,
    noInherit,
    noPrivilegedFlags,
    roleMembershipCount: membershipCount,
    tokensGrantsApplied: has016Tables,
    verifiedTables,
    deniedUnrelatedTables: ['public.schema_migrations', 'public.documents'],
  };
}

export async function runGuardedControlPlaneRoleProvision<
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
  targetEnvironment: ControlPlaneTargetEnvironment;
  target: ValidatedLiveNeonTarget;
  identity: VerifiedNeonServerIdentity | null;
  report: ControlPlanePostProvisionReport | null;
}> {
  const env = options?.env ?? process.env;
  const rootDir = options?.rootDir ?? process.cwd();
  const dryRun = options?.dryRun === true;

  const validated = validateControlPlaneRoleProvisionConfig(env, rootDir);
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

  const adapter = createAdapter(validated.target, validated.adminDsn);
  let identity: VerifiedNeonServerIdentity;
  let has016Tables = false;

  try {
    const preCheck = await verifyServerIdentityAndHas016Tables(
      adapter,
      validated.target
    );
    identity = preCheck.identity;
    has016Tables = preCheck.has016Tables;
  } finally {
    await adapter.close();
  }

  const runSqlFile = (sqlFilePath: string) => {
    if (options?.executePsql) {
      options.executePsql({
        adminDsn: validated.adminDsn,
        sqlFilePath,
        verifier: validated.verifier,
      });
      return;
    }
    const psqlPlan = buildSafeControlPlanePsqlInvocation({
      adminDsn: validated.adminDsn,
      sqlFilePath,
      verifier: validated.verifier,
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
    if (has016Tables) {
      runSqlFile(validated.tokensSqlFilePath);
    }
  } catch {
    throw new NeonBranchGuardError(
      'Provisioning aborted: psql execution failed during control-plane role provisioning.'
    );
  }

  const verifyAdapter = createAdapter(validated.target, validated.adminDsn);
  let report: ControlPlanePostProvisionReport;
  try {
    report = await verifyPostProvisionLeastPrivilege(verifyAdapter, has016Tables);
  } finally {
    await verifyAdapter.close();
  }

  return {
    mode: 'provisioned',
    targetEnvironment: validated.targetEnvironment,
    target: validated.target,
    identity,
    report,
  };
}

export function redactControlPlaneProvisionLog(rawMsg: string): string {
  const scrubbed = rawMsg
    .replace(/[a-z0-9.-]+\.neon\.tech\b/gi, '[REDACTED_HOST]')
    .replace(/\b(?:host(?:name)?)\s+"[^"]+"/gi, (m) =>
      m.replace(/"[^"]+"/, '"[REDACTED_HOST]"')
    );
  return redactSensitiveText(scrubbed, { maxLength: 320 });
}

export function parseControlPlaneCliArgs(argv: string[]): {
  dryRun: boolean;
  help: boolean;
} {
  let dryRun = false;
  let help = false;
  for (const arg of argv) {
    if (arg === '--dry-run') {
      dryRun = true;
    } else if (arg === '--help' || arg === '-h') {
      help = true;
    } else {
      throw new NeonBranchGuardError(
        'Provisioning blocked: unrecognized CLI argument (only --dry-run and --help are permitted).'
      );
    }
  }
  return { dryRun, help };
}

function printHelp(): void {
  console.log(
    [
      'VERIQ Control-Plane Role Provisioner (veriq_api_control_plane)',
      'Usage: tsx scripts/provision-control-plane-role.ts [--dry-run | --help]',
      '',
      'Privilege note: CREATE ROLE / ALTER ROLE / GRANT cannot be run by the runtime',
      'control-plane role (NOCREATEROLE). Provide a separate privileged DB admin/owner',
      'direct connection via ADMIN_DIRECT_DATABASE_URL.',
      '',
      'Required env vars:',
      `  - ${CONTROL_PLANE_ROLE_PROVISION_CONFIRM_ENV}=${CONTROL_PLANE_ROLE_PROVISION_CONFIRM_VALUE}`,
      `  - ${CONTROL_PLANE_TARGET_ENV}=migration-test | production`,
      `  - ${CONTROL_PLANE_ADMIN_DSN_ENV}=postgresql://... (direct non-pooler TLS verify-full)`,
      `  - ${CONTROL_PLANE_VERIFIER_ENV}=SCRAM-SHA-256$<iter>:<salt>$<stored>:<server>`,
      `  - For production: ${CONTROL_PLANE_PROD_APPROVAL_ENV}=${CONTROL_PLANE_PROD_APPROVAL_VALUE},`,
      `    ${PROD_ALLOWED_HOST_ENV}, ${PROD_EXPECTED_PROJECT_ID_ENV}, ${PROD_EXPECTED_BRANCH_ID_ENV}`,
      `  - For migration-test: ${MIGRATION_ALLOWED_HOST_ENV}, ${MIGRATION_BLOCKED_HOSTS_ENV},`,
      `    ${EXPECTED_NEON_PROJECT_ID_ENV}, ${EXPECTED_NEON_BRANCH_ID_ENV}`,
    ].join('\n')
  );
}

async function main(): Promise<void> {
  try {
    const { dryRun, help } = parseControlPlaneCliArgs(process.argv.slice(2));
    if (help) {
      printHelp();
      return;
    }
    const result = await runGuardedControlPlaneRoleProvision({ dryRun });
    if (result.mode === 'dry_run') {
      console.log(
        `VERIQ control-plane role provisioning dry-run PASS (env=${result.targetEnvironment}, db=${result.target.databaseName}, adminRole=${result.target.username}).`
      );
    } else {
      console.log(
        `VERIQ control-plane role provisioning PASS (env=${result.targetEnvironment}, role=${result.report?.roleName}, noInherit=${result.report?.noInherit}, tokensGrants=${result.report?.tokensGrantsApplied}, tables=${result.report?.verifiedTables.length}).`
      );
    }
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    console.error(
      `VERIQ control-plane role provisioning BLOCKED: ${redactControlPlaneProvisionLog(rawMsg)}`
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
