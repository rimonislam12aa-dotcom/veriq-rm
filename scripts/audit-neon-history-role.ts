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

export const FORBIDDEN_ADMIN_ROLES = new Set([
  'veriq_api_history',
  'veriq_api_ro',
  'veriq_backup_ro',
  'veriq_crawler_rw',
]);

const REQUIRED_MIGRATION_VERSIONS = ['001', '002', '003', '004', '005', '006', '007', '008'] as const;

export const UNRELATED_AUDIT_TABLES = [
  'public.crawl_domains',
  'public.crawl_urls',
  'public.documents',
  'public.crawl_runs',
  'public.crawl_jobs',
  'public.revoked_tokens',
  'public.audit_logs',
  'public.crawler_workers',
  'public.schema_migrations',
] as const;

export interface NeonTestBranchAuditReport {
  mode: 'dry_run' | 'audited';
  identity: VerifiedNeonServerIdentity | null;
  target: ValidatedLiveNeonTarget;
  migrations: {
    ledgerTableExists: boolean;
    appliedVersions: string[];
    missingRequiredVersions: string[];
  };
  tables: {
    clientSessionsExists: boolean;
    investigationHistoryExists: boolean;
    backgroundJobsExists: boolean;
    domainEventsExists: boolean;
  };
  historyRole: {
    exists: boolean;
    canLogin: boolean;
    noInherit: boolean;
    isSuperuser: boolean;
    rolcreatedb: boolean;
    rolcreaterole: boolean;
    rolreplication: boolean;
    rolbypassrls: boolean;
    membershipsCount: number;
    ownedObjectsCount: number;
    canConnectDb: boolean;
    canCreateDb: boolean;
    canCreatePublicSchema: boolean;
  } | null;
  tablePrivileges: Record<
    string,
    {
      canSelect: boolean;
      canInsert: boolean;
      canUpdate: boolean;
      canDelete: boolean;
      canTruncate: boolean;
    }
  >;
}

export function validateNeonTestAuditConfig(
  env: NodeJS.ProcessEnv = process.env
): { target: ValidatedLiveNeonTarget; adminDsn: string } {
  const adminDsn = (env.ADMIN_DIRECT_DATABASE_URL ?? env.VERIQ_HISTORY_LIVE_ADMIN_URL ?? '').trim();
  if (!adminDsn) {
    throw new NeonBranchGuardError(
      'Audit blocked: ADMIN_DIRECT_DATABASE_URL (or VERIQ_HISTORY_LIVE_ADMIN_URL) must be configured.'
    );
  }

  const target = validateLiveNeonTarget({
    dsn: adminDsn,
    dsnLabel: 'ADMIN_DIRECT_DATABASE_URL',
    requireDirect: true,
    forbiddenUsernames: FORBIDDEN_ADMIN_ROLES,
    env,
  });

  if (isLoopbackHostname(target.hostname)) {
    throw new NeonBranchGuardError(
      'Audit blocked: ADMIN_DIRECT_DATABASE_URL must target an isolated remote Neon migration-test branch (loopback is not permitted).'
    );
  }

  if (!/\.neon\.tech$/i.test(target.allowedHostname) || !/\.neon\.tech$/i.test(target.hostname)) {
    throw new NeonBranchGuardError(
      `Audit blocked: ${HISTORY_LIVE_ALLOWED_HOST_ENV} and ADMIN_DIRECT_DATABASE_URL must target an isolated Neon (*.neon.tech) host.`
    );
  }

  let hasBlockedDirect = false;
  let hasBlockedPooler = false;
  for (const blockedHost of target.blockedHosts) {
    if (!/\.neon\.tech$/i.test(blockedHost)) {
      throw new NeonBranchGuardError(
        `Audit blocked: ${HISTORY_LIVE_BLOCKED_HOSTS_ENV} entries must be valid Neon (*.neon.tech) hostnames.`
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
      `Audit blocked: ${HISTORY_LIVE_BLOCKED_HOSTS_ENV} must include both direct and pooler Production hostnames.`
    );
  }

  return { target, adminDsn };
}

export function parseAuditCliArgs(argv: string[]): { dryRun: boolean; json: boolean } {
  let dryRun = false;
  let json = false;
  for (const arg of argv) {
    if (arg === '--dry-run') dryRun = true;
    else if (arg === '--json') json = true;
    else {
      throw new NeonBranchGuardError(
        `Audit blocked: unrecognized CLI argument "${arg}" (only optional --dry-run and --json are permitted).`
      );
    }
  }
  return { dryRun, json };
}

export function redactAuditLogMessage(rawMsg: string): string {
  const scrubbed = rawMsg
    .replace(/[a-z0-9.-]+\.neon\.tech\b/gi, '[REDACTED_HOST]')
    .replace(/\b(?:host(?:name)?)\s+"[^"]+"/gi, (m) => m.replace(/"[^"]+"/, '"[REDACTED_HOST]"'))
    .replace(/\("[^"]+"\)/g, '("[REDACTED]")');
  return redactSensitiveText(scrubbed, { maxLength: 320 });
}

export async function runNeonTestBranchAudit<
  TAdapter extends NeonIdentityQueryClient & { close: () => Promise<void> } = PostgresNodeAdapter
>(options?: {
  env?: NodeJS.ProcessEnv;
  dryRun?: boolean;
  createAdapter?: (target: ValidatedLiveNeonTarget, dsn: string) => TAdapter;
}): Promise<NeonTestBranchAuditReport> {
  const env = options?.env ?? process.env;
  const dryRun = options?.dryRun === true;

  const validated = validateNeonTestAuditConfig(env);
  if (dryRun) {
    return {
      mode: 'dry_run',
      identity: null,
      target: validated.target,
      migrations: {
        ledgerTableExists: false,
        appliedVersions: [],
        missingRequiredVersions: [...REQUIRED_MIGRATION_VERSIONS],
      },
      tables: {
        clientSessionsExists: false,
        investigationHistoryExists: false,
        backgroundJobsExists: false,
        domainEventsExists: false,
      },
      historyRole: null,
      tablePrivileges: {},
    };
  }

  const { adapter, target, identity } = await connectVerifiedLiveNeonAdapter<TAdapter>({
    dsn: validated.adminDsn,
    dsnLabel: 'ADMIN_DIRECT_DATABASE_URL',
    requireDirect: true,
    forbiddenUsernames: FORBIDDEN_ADMIN_ROLES,
    env,
    createAdapter: options?.createAdapter,
  });

  try {
    await adapter.query('BEGIN READ ONLY;');

    // 1. Audit public.schema_migrations
    const ledgerCheck = await adapter.query(
      "SELECT to_regclass('public.schema_migrations')::text AS tbl;"
    );
    const ledgerTableExists = Boolean(ledgerCheck.rows?.[0]?.tbl);
    const appliedVersions: string[] = [];
    if (ledgerTableExists) {
      const migRows = await adapter.query(
        'SELECT version FROM public.schema_migrations ORDER BY version ASC;'
      );
      for (const row of migRows.rows ?? []) {
        if (typeof row.version === 'string' && row.version.trim()) {
          appliedVersions.push(row.version.trim());
        }
      }
    }
    const appliedSet = new Set(appliedVersions);
    const missingRequiredVersions = REQUIRED_MIGRATION_VERSIONS.filter((v) => !appliedSet.has(v));

    // 2. Audit history, job, and event table existence
    const tablesCheck = await adapter.query(`
      SELECT
        to_regclass('public.client_sessions')::text AS cs,
        to_regclass('public.investigation_history')::text AS ih,
        to_regclass('public.background_jobs')::text AS bj,
        to_regclass('public.domain_events')::text AS de;
    `);
    const tRow = tablesCheck.rows?.[0] ?? {};
    const tables = {
      clientSessionsExists: Boolean(tRow.cs),
      investigationHistoryExists: Boolean(tRow.ih),
      backgroundJobsExists: Boolean(tRow.bj),
      domainEventsExists: Boolean(tRow.de),
    };

    // 3. Audit veriq_api_history role existence and attributes
    const roleCheck = await adapter.query(`
      SELECT
        r.rolname,
        r.rolcanlogin,
        r.rolinherit,
        r.rolsuper,
        r.rolcreatedb,
        r.rolcreaterole,
        r.rolreplication,
        r.rolbypassrls,
        (SELECT COUNT(*) FROM pg_catalog.pg_auth_members am WHERE am.member = r.oid) AS memberships_count,
        (
          (SELECT COUNT(*) FROM pg_catalog.pg_database WHERE datdba = r.oid) +
          (SELECT COUNT(*) FROM pg_catalog.pg_namespace WHERE nspowner = r.oid) +
          (SELECT COUNT(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relowner = r.oid AND n.nspname = 'public')
        ) AS owned_count,
        has_database_privilege(r.rolname, current_database(), 'CONNECT') AS can_connect_db,
        has_database_privilege(r.rolname, current_database(), 'CREATE') AS can_create_db,
        has_schema_privilege(r.rolname, 'public', 'CREATE') AS can_create_public
      FROM pg_catalog.pg_roles r
      WHERE r.rolname = 'veriq_api_history';
    `);
    const rRow = roleCheck.rows?.[0];
    const historyRole = rRow
      ? {
          exists: true,
          canLogin: Boolean(rRow.rolcanlogin),
          noInherit: !rRow.rolinherit,
          isSuperuser: Boolean(rRow.rolsuper),
          rolcreatedb: Boolean(rRow.rolcreatedb),
          rolcreaterole: Boolean(rRow.rolcreaterole),
          rolreplication: Boolean(rRow.rolreplication),
          rolbypassrls: Boolean(rRow.rolbypassrls),
          membershipsCount: Number(rRow.memberships_count ?? 0),
          ownedObjectsCount: Number(rRow.owned_count ?? 0),
          canConnectDb: Boolean(rRow.can_connect_db),
          canCreateDb: Boolean(rRow.can_create_db),
          canCreatePublicSchema: Boolean(rRow.can_create_public),
        }
      : null;

    // 4. Audit table privileges for history, jobs, events, and 9 unrelated tables
    const auditTables = [
      'public.client_sessions',
      'public.investigation_history',
      'public.background_jobs',
      'public.domain_events',
      ...UNRELATED_AUDIT_TABLES,
    ];
    const tablePrivileges: NeonTestBranchAuditReport['tablePrivileges'] = {};
    if (historyRole) {
      for (const tbl of auditTables) {
        const privRes = await adapter.query(`
          SELECT
            to_regclass('${tbl}') IS NOT NULL AS tbl_exists,
            has_table_privilege('veriq_api_history', '${tbl}', 'SELECT') AS can_select,
            has_table_privilege('veriq_api_history', '${tbl}', 'INSERT') AS can_insert,
            has_table_privilege('veriq_api_history', '${tbl}', 'UPDATE') AS can_update,
            has_table_privilege('veriq_api_history', '${tbl}', 'DELETE') AS can_delete,
            has_table_privilege('veriq_api_history', '${tbl}', 'TRUNCATE') AS can_truncate;
        `);
        const p = privRes.rows?.[0] ?? {};
        if (p.tbl_exists) {
          tablePrivileges[tbl] = {
            canSelect: Boolean(p.can_select),
            canInsert: Boolean(p.can_insert),
            canUpdate: Boolean(p.can_update),
            canDelete: Boolean(p.can_delete),
            canTruncate: Boolean(p.can_truncate),
          };
        }
      }
    }

    await adapter.query('ROLLBACK;');

    return {
      mode: 'audited',
      identity,
      target,
      migrations: {
        ledgerTableExists,
        appliedVersions,
        missingRequiredVersions,
      },
      tables,
      historyRole,
      tablePrivileges,
    };
  } finally {
    try {
      await adapter.query('ROLLBACK;');
    } catch {
      // Ignore rollback cleanup on closed connection
    }
    await adapter.close();
  }
}

export function printAuditReport(report: NeonTestBranchAuditReport): void {
  if (report.mode === 'dry_run') {
    console.log(
      `VERIQ Neon migration-test read-only audit dry-run PASS (host=[REDACTED], db=${report.target.databaseName}).`
    );
    return;
  }

  console.log('=== VERIQ Neon Migration-Test Read-Only Audit ===');
  console.log(`Neon Project ID:     MATCHED (${report.identity?.neonProjectId})`);
  console.log(`Neon Branch ID:      MATCHED (${report.identity?.neonBranchId})`);
  console.log(`Database Name:       ${report.identity?.databaseName}`);
  console.log(`Active Caller Role:  ${report.identity?.databaseUser}`);
  console.log('-------------------------------------------------');
  console.log(`Schema Migrations:   ${report.migrations.ledgerTableExists ? 'PRESENT' : 'MISSING'}`);
  console.log(`Applied Versions:    ${report.migrations.appliedVersions.join(', ') || '(none)'}`);
  if (report.migrations.missingRequiredVersions.length > 0) {
    console.log(`Missing Versions:    ${report.migrations.missingRequiredVersions.join(', ')}`);
  } else {
    console.log('All Core Versions:   001..008 COMPLETE');
  }
  console.log('-------------------------------------------------');
  console.log(`client_sessions:     ${report.tables.clientSessionsExists ? 'EXISTS' : 'MISSING'}`);
  console.log(`investigation_history: ${report.tables.investigationHistoryExists ? 'EXISTS' : 'MISSING'}`);
  console.log(`background_jobs:     ${report.tables.backgroundJobsExists ? 'EXISTS' : 'MISSING'}`);
  console.log(`domain_events:       ${report.tables.domainEventsExists ? 'EXISTS' : 'MISSING'}`);
  console.log('-------------------------------------------------');
  if (report.historyRole) {
    console.log('Role veriq_api_history: PROVISIONED');
    console.log(`  LOGIN: ${report.historyRole.canLogin ? 'YES' : 'NO'}`);
    console.log(`  NOINHERIT: ${report.historyRole.noInherit ? 'YES' : 'NO'}`);
    console.log(`  Superuser: ${report.historyRole.isSuperuser ? 'YES (UNSAFE)' : 'NO'}`);
    console.log(`  rolcreatedb: ${report.historyRole.rolcreatedb ? 'YES (UNSAFE)' : 'NO'}`);
    console.log(`  rolcreaterole: ${report.historyRole.rolcreaterole ? 'YES (UNSAFE)' : 'NO'}`);
    console.log(`  rolreplication: ${report.historyRole.rolreplication ? 'YES (UNSAFE)' : 'NO'}`);
    console.log(`  rolbypassrls: ${report.historyRole.rolbypassrls ? 'YES (UNSAFE)' : 'NO'}`);
    console.log(`  Memberships: ${report.historyRole.membershipsCount}`);
    console.log(`  Owned Objects: ${report.historyRole.ownedObjectsCount}`);
    console.log(`  DB CREATE: ${report.historyRole.canCreateDb ? 'YES (UNSAFE)' : 'DENIED'}`);
    console.log(`  Schema CREATE: ${report.historyRole.canCreatePublicSchema ? 'YES (UNSAFE)' : 'DENIED'}`);
  } else {
    console.log('Role veriq_api_history: NOT YET PROVISIONED');
  }
  console.log('=================================================');
}

async function main(): Promise<void> {
  try {
    const { dryRun, json } = parseAuditCliArgs(process.argv.slice(2));
    const report = await runNeonTestBranchAudit({ dryRun });
    if (json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      printAuditReport(report);
    }
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    console.error(`VERIQ Neon migration-test audit BLOCKED: ${redactAuditLogMessage(rawMsg)}`);
    process.exitCode = 1;
  }
}

const isEntrypoint =
  Boolean(process.argv[1]) &&
  pathToFileURL(process.argv[1]).href === import.meta.url;

if (isEntrypoint) {
  void main();
}
