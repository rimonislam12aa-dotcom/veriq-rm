import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { PoolClient, QueryResult, QueryResultRow } from 'pg';
import {
  PostgresConfigurationError,
  PostgresNodeAdapter,
  redactPostgresErrorText,
  sanitizePostgresError,
} from '../server/postgresAdapter.js';

export type CheckStatus = 'PASS' | 'FAIL' | 'PENDING' | 'BLOCKED';

export interface AuditCheck {
  id: string;
  area: string;
  status: CheckStatus;
  summary: string;
  evidence?: string;
}

interface TableRow {
  schema_name: string;
  table_name: string;
  relkind: string;
  owner_role: string;
  rls_enabled: boolean;
  approx_live_tuples: string | number | null;
}

interface ConstraintRow {
  schema_name: string;
  table_name: string;
  constraint_name: string;
  constraint_type: string;
  referenced_table: string | null;
  on_delete_action: string | null;
  on_update_action: string | null;
  is_validated: boolean;
  definition: string;
}

interface ColumnSummaryRow {
  table_name: string;
  column_count: number;
  generated_cols: number;
  identity_cols: number;
}

interface IndexRow {
  schema_name: string;
  table_name: string;
  index_name: string;
  access_method: string;
  is_primary: boolean;
  is_unique: boolean;
  is_valid: boolean;
  is_ready: boolean;
  index_def: string;
}

interface TriggerRow {
  table_name: string;
  trigger_name: string;
  enabled_mode: string;
  trigger_function: string;
  function_owner: string;
  is_security_definer: boolean;
  proconfig: string[] | null;
}

interface FunctionRow {
  schema_name: string;
  function_name: string;
  identity_args: string;
  owner_role: string;
  is_security_definer: boolean;
  proconfig: string[] | null;
  language_name: string;
  public_has_execute: boolean;
  execute_acls: string[];
}

interface ExtensionRow {
  extname: string;
  extversion: string;
  schema_name: string;
}

interface RoleRow {
  rolname: string;
  rolcanlogin: boolean;
  rolsuper: boolean;
  rolinherit: boolean;
  rolcreaterole: boolean;
  rolcreatedb: boolean;
  rolreplication: boolean;
  rolbypassrls: boolean;
  rolconfig: string[] | null;
}

interface RoleMemberRow {
  granted_role: string;
  member_role: string;
  admin_option: boolean;
  inherit_option: boolean;
  set_option: boolean;
}

interface DatabaseOwnerInfo {
  database_name: string;
  owner_role: string;
  owner_attrs_visible: boolean;
  owner_can_login: boolean | null;
  owner_is_super: boolean | null;
  owner_createrole: boolean | null;
  owner_createdb: boolean | null;
  owner_replication: boolean | null;
  owner_inherit: boolean | null;
  owner_bypassrls: boolean | null;
}

interface SequenceRow {
  schema_name: string;
  sequence_name: string;
  owner_role: string;
  data_type: string;
  start_value: string;
  min_value: string;
  max_value: string;
  increment_by: string;
  is_cycle: boolean;
  cache_size: string;
}

interface DetailedAclRow {
  object_type: string;
  schema_name: string;
  object_name: string;
  owner_role: string;
  grantee: string;
  grantor: string;
  privilege_type: string;
  is_grantable: boolean;
  grant_source: 'direct' | 'owner_default' | 'empty_acl_owner_only';
}

interface DefaultAclRow {
  owner_role: string;
  schema_name: string;
  object_type: string;
  grantee: string;
  grantor: string;
  privilege_type: string;
  is_grantable: boolean;
}

interface AclRow {
  object_name: string;
  owner_role: string;
  grantee: string;
  privileges: string;
}

interface MigrationLedgerRow {
  version: string;
  filename?: string;
  description?: string;
  applied_at?: string;
  applied_by?: string;
}

export interface Phase0DiagnosticOptions {
  adapter?: Pick<PostgresNodeAdapter, 'getPool' | 'close'>;
  rootDir?: string;
  env?: NodeJS.ProcessEnv;
  cliArgs?: string[];
}

const EXPECTED_001_005_TABLES = [
  'crawl_domains',
  'crawl_urls',
  'documents',
  'crawl_runs',
  'crawl_jobs',
  'revoked_tokens',
  'audit_logs',
  'crawler_workers',
  'schema_migrations',
] as const;

const EXPECTED_006_TABLES = [
  'metadata_enrichment_workers',
  'metadata_enrichment_jobs',
  'metadata_enrichment_attempts',
  'metadata_conflicts',
  'metadata_change_history',
] as const;

const EXPECTED_006_RPCS = [
  'veriq_register_metadata_worker',
  'veriq_enqueue_metadata_job',
  'veriq_request_cancel_metadata_job',
  'veriq_recover_expired_metadata_jobs',
  'veriq_claim_metadata_job',
  'veriq_heartbeat_metadata_job',
  'veriq_complete_metadata_job',
  'veriq_fail_metadata_job',
  'veriq_resolve_metadata_conflict',
] as const;

const EXPECTED_RUNTIME_ROLES = [
  'veriq_crawler_rw',
  'veriq_api_ro',
  'veriq_api_admin',
] as const;

const EXPECTED_MIGRATION_FILES = [
  '001_init_hybrid_schema.sql',
  '002_phase2_jobs_audit.sql',
  '003_phase1b_hardening_and_fts.sql',
  '004_phase23a_persistent_frontier.sql',
  '005_phase23b_metadata_enrichment.sql',
] as const;

export const DIAG_DSN_ENV = 'VERIQ_PHASE0_DIAG_DATABASE_URL';
export const DIAG_CONFIRM_TARGET_ENV = 'VERIQ_PHASE0_DIAG_CONFIRM_TARGET';
export const DIAG_CONFIRM_NON_PROD_ENV = 'VERIQ_PHASE0_DIAG_CONFIRM_NON_PROD';

const PLACEHOLDER_DSN_RE = /(?:CHANGE_ME|MY_|REPLACE_|EXAMPLE_|YOUR_)/i;
const KNOWN_DEFAULT_ACL_TYPES = new Set(['TABLE', 'SEQUENCE', 'FUNCTION', 'TYPE', 'SCHEMA']);
const UNRESOLVED_OID_RE = /^\d+$/;

export function redactDiagnosticText(input: string): string {
  return redactPostgresErrorText(input);
}

export function sanitizeDiagnosticError(err: unknown): string {
  return sanitizePostgresError(err);
}

function sanitizeError(err: unknown): string {
  return sanitizeDiagnosticError(err);
}

function redactActor(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  return redactDiagnosticText(String(value));
}

function isLoopbackDsn(dsn: string): boolean {
  try {
    const parsed = new URL(dsn);
    const host = parsed.hostname.toLowerCase();
    return host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
  } catch {
    return false;
  }
}

export function resolveDiagnosticTarget(
  env: NodeJS.ProcessEnv,
  cliArgs: string[] = []
): { dsn: string; confirmedTarget: string; adapterEnv: NodeJS.ProcessEnv } {
  const dsn = (env[DIAG_DSN_ENV] ?? '').trim();
  if (!dsn) {
    throw new PostgresConfigurationError(
      `Missing ${DIAG_DSN_ENV}. Silent fallback to DATABASE_URL is disabled for Phase 0 diagnostic.`
    );
  }
  if (PLACEHOLDER_DSN_RE.test(dsn)) {
    throw new PostgresConfigurationError(
      `${DIAG_DSN_ENV} appears to contain a placeholder value; refusing to connect.`
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(dsn);
  } catch {
    throw new PostgresConfigurationError(`Invalid ${DIAG_DSN_ENV} format.`);
  }
  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new PostgresConfigurationError(
      `Invalid ${DIAG_DSN_ENV} scheme; expected postgresql:// or postgres://.`
    );
  }

  const hostLower = parsed.hostname.toLowerCase();
  if (hostLower.includes('-pooler')) {
    throw new PostgresConfigurationError(
      `${DIAG_DSN_ENV} points to a pooled (-pooler) endpoint; Phase 0 diagnostic requires a direct non-pooler endpoint.`
    );
  }

  const cliTargetArg = cliArgs.find(
    (a) => a.startsWith('--confirm-target=') || a.startsWith('--target=')
  );
  const cliTarget = cliTargetArg ? cliTargetArg.split('=').slice(1).join('=').trim() : '';
  const confirmedTarget = (cliTarget || env[DIAG_CONFIRM_TARGET_ENV] || '').trim();
  if (!confirmedTarget) {
    throw new PostgresConfigurationError(
      `Missing explicit target confirmation. Set ${DIAG_CONFIRM_TARGET_ENV}=migration-test or pass --confirm-target=migration-test.`
    );
  }
  if (confirmedTarget !== 'migration-test') {
    throw new PostgresConfigurationError(
      `Refusing diagnostic target confirmation "${redactDiagnosticText(confirmedTarget)}"; only explicit "migration-test" is permitted.`
    );
  }

  const cliNonProd = cliArgs.includes('--confirm-non-prod');
  const envNonProd = (env[DIAG_CONFIRM_NON_PROD_ENV] ?? '').trim().toLowerCase() === 'true';
  if (!cliNonProd && !envNonProd) {
    throw new PostgresConfigurationError(
      `Missing explicit non-production confirmation. Set ${DIAG_CONFIRM_NON_PROD_ENV}=true or pass --confirm-non-prod.`
    );
  }

  // Strip DATABASE_URL from the env object passed downstream so PostgresNodeAdapter cannot read it.
  const adapterEnv: NodeJS.ProcessEnv = { ...env };
  delete adapterEnv.DATABASE_URL;

  return { dsn, confirmedTarget, adapterEnv };
}

export async function runReadOnlyBlock<T>(
  adapter: Pick<PostgresNodeAdapter, 'getPool'>,
  fn: (client: PoolClient) => Promise<T>,
  onRollbackError?: (err: unknown) => void
): Promise<T> {
  const pool = adapter.getPool();
  let client: PoolClient | undefined;
  let hasPrimaryError = false;
  let primaryError: unknown;
  let rollbackError: unknown;
  let begun = false;
  let released = false;

  try {
    client = await pool.connect();
    await client.query('BEGIN READ ONLY');
    begun = true;
    await client.query("SET LOCAL statement_timeout = '10000ms'");
    await client.query("SET LOCAL lock_timeout = '2000ms'");
    await client.query("SET LOCAL idle_in_transaction_session_timeout = '15000ms'");
    return await fn(client);
  } catch (err) {
    hasPrimaryError = true;
    primaryError = err;
    throw err;
  } finally {
    if (client) {
      if (begun) {
        try {
          await client.query('ROLLBACK');
        } catch (err) {
          rollbackError = err;
          try {
            onRollbackError?.(err);
          } catch {
            // Never mask the original query error or prevent client release
          }
        }
      }
      const destroyErr =
        rollbackError !== undefined
          ? rollbackError instanceof Error
            ? rollbackError
            : new Error(sanitizeDiagnosticError(rollbackError))
          : hasPrimaryError && !begun
            ? primaryError instanceof Error
              ? primaryError
              : new Error(sanitizeDiagnosticError(primaryError))
            : undefined;
      if (!released) {
        released = true;
        if (destroyErr) {
          client.release(destroyErr);
        } else {
          client.release();
        }
      }
    }
  }
}

async function roQuery<T extends QueryResultRow = QueryResultRow>(
  client: PoolClient,
  sql: string,
  params?: unknown[]
): Promise<QueryResult<T>> {
  return client.query<T>(sql, params);
}

function inspectRepoMigrations(rootDir: string): {
  files: string[];
  has001To005: boolean;
  missing001To005: string[];
  has006: boolean;
  matching006: string[];
  renderPlan: string;
} {
  const migDir = path.join(rootDir, 'db', 'migrations');
  const files = fs.existsSync(migDir)
    ? fs
        .readdirSync(migDir)
        .filter((f) => f.endsWith('.sql'))
        .sort()
    : [];
  const missing001To005 = EXPECTED_MIGRATION_FILES.filter((f) => !files.includes(f));
  const matching006 = files.filter((f) => f.startsWith('006'));

  let renderPlan = 'unknown';
  const renderPath = path.join(rootDir, 'render.yaml');
  if (fs.existsSync(renderPath)) {
    const content = fs.readFileSync(renderPath, 'utf8');
    const match = content.match(/^\s*plan:\s*([A-Za-z0-9_-]+)/m);
    renderPlan = match ? match[1] : 'unspecified';
  }

  return {
    files,
    has001To005: missing001To005.length === 0,
    missing001To005,
    has006: matching006.length > 0,
    matching006,
    renderPlan,
  };
}

export async function runPhase0Diagnostic(
  options?: Phase0DiagnosticOptions
): Promise<{
  markdown: string;
  goDecision: 'GO' | 'NO-GO';
}> {
  const rootDir = options?.rootDir ?? process.cwd();
  const runtimeEnv = options?.env ?? process.env;
  const repoState = inspectRepoMigrations(rootDir);
  const checks: AuditCheck[] = [];
  const blockers: string[] = [];
  const securityFindings: string[] = [];
  const discrepancies: string[] = [];

  // Local repository checks (always available, zero DB needed)
  checks.push({
    id: 'REPO-01',
    area: 'Existing Migration Files (001-005)',
    status: repoState.has001To005 ? 'PASS' : 'FAIL',
    summary: repoState.has001To005
      ? 'All 5 baseline migration files (001-005) verified present in db/migrations/.'
      : `Missing baseline migration file(s): ${repoState.missing001To005.join(', ')}`,
    evidence: repoState.files.join(', ') || 'none',
  });

  checks.push({
    id: 'REPO-02',
    area: 'Migration 006 & Phase 2.3C Spec',
    status: repoState.has006 ? 'PENDING' : 'FAIL',
    summary: repoState.has006
      ? `Found 006 file (${repoState.matching006.join(', ')}); static/runtime spec verification still required.`
      : 'db/migrations/006_*.sql does not exist; Phase 2.3C DDL specs remain MISSING per docs/PHASE23C_REMAINING_SPECIFICATION_GAPS.md.',
  });
  if (!repoState.has006) {
    blockers.push(
      'Authoritative Phase 2.3C Migration 006 specification is MISSING (5 tables / 78 cols / 61 constraints, 14 indexes, 4 trigger guard/history bodies + 8 trigger names, 9 SECURITY DEFINER RPC bodies).'
    );
  }

  checks.push({
    id: 'ENV-01',
    area: 'Render Execution Environment',
    status: repoState.renderPlan === 'free' ? 'BLOCKED' : 'PENDING',
    summary:
      repoState.renderPlan === 'free'
        ? 'render.yaml specifies plan: free; Render Dashboard Shell and One-Off Jobs are unavailable on Free tier.'
        : `render.yaml plan=${repoState.renderPlan}; Shell availability depends on Render plan.`,
  });

  // Attempt read-only live PostgreSQL inspection via explicit diagnostic target only (no DATABASE_URL fallback)
  let adapter: Pick<PostgresNodeAdapter, 'getPool' | 'close'> | null = null;

  let identity: {
    db: string;
    execUser: string;
    sessionUser: string;
    serverVersion: string;
    serverVersionNum: number;
    searchPath: string;
    activeSchemas: string[];
    isRecovery: boolean;
    txReadOnly: string;
    defaultTxReadOnly: string;
    isSuperuser: string;
  } | null = null;

  let dbOwner: DatabaseOwnerInfo | null = null;
  let dbOwnerStatus: 'PASS' | 'BLOCKED' | 'NOT_VISIBLE' = 'BLOCKED';
  let dbOwnerNote = 'Not executed.';

  const rollbackWarnings: string[] = [];
  const recordRollbackError = (label: string) => (err: unknown) => {
    rollbackWarnings.push(`${label}: ROLLBACK failed (${sanitizeError(err)})`);
  };

  let schemas: Array<{ schema_name: string; schema_owner: string }> = [];
  let schemasStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let schemasNote = 'Not executed.';
  let tables: TableRow[] = [];
  let tablesStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let tablesNote = 'Not executed.';
  let colSummaries: ColumnSummaryRow[] = [];
  let colSummariesStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let colSummariesNote = 'Not executed.';
  let constraints: ConstraintRow[] = [];
  let constraintsStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let constraintsNote = 'Not executed.';
  let fkTypeMismatches: Array<{
    child_table: string;
    fk_name: string;
    child_col: string;
    child_type: string;
    parent_table: string;
    parent_col: string;
    parent_type: string;
  }> = [];
  let fkTypeMismatchesStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let fkTypeMismatchesNote = 'Not executed.';
  let workerFkDeps: Array<{
    source_table: string;
    conname: string;
    referenced_table: string;
    definition: string;
  }> = [];
  let workerFkDepsStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let workerFkDepsNote = 'Not executed.';
  let indexes: IndexRow[] = [];
  let indexesStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let indexesNote = 'Not executed.';
  let triggers: TriggerRow[] = [];
  let triggersStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let triggersNote = 'Not executed.';
  let functions: FunctionRow[] = [];
  let functionsStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let functionsNote = 'Not executed.';
  let extensions: ExtensionRow[] = [];
  let extensionsStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let extensionsNote = 'Not executed.';

  let sequences: SequenceRow[] = [];
  let sequenceStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let sequenceNote = 'Not executed.';

  let roles: RoleRow[] = [];
  let rolesStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let rolesNote = 'Not executed.';

  let roleMembers: RoleMemberRow[] = [];
  let roleMembersStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let roleMembersNote = 'Not executed.';

  let schemaAcls: AclRow[] = [];
  let tableAcls: AclRow[] = [];
  let sequenceAcls: AclRow[] = [];
  let detailedSchemaAcls: DetailedAclRow[] = [];
  let detailedTableAcls: DetailedAclRow[] = [];
  let detailedSequenceAcls: DetailedAclRow[] = [];
  let defaultAclRows: DefaultAclRow[] = [];
  let schemaAclStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let tableAclStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let sequenceAclStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let defaultAclStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let schemaAclNote = 'Not executed.';
  let tableAclNote = 'Not executed.';
  let sequenceAclNote = 'Not executed.';
  let defaultAclNote = 'Not executed.';
  let defaultAclsCount = 0;

  let ledgerColumns: string[] = [];
  let ledgerShapeStatus: 'PASS' | 'BLOCKED' = 'BLOCKED';
  let ledgerShapeNote = 'Not executed.';
  let ledgerRows: MigrationLedgerRow[] = [];
  let ledgerRowStatus: CheckStatus = 'BLOCKED';
  let ledgerRowNote = 'Not executed.';
  let db09MissingEvidence: string[] = [];
  const securityIncompleteReasons: string[] = [];

  try {
    if (options?.adapter) {
      adapter = options.adapter;
    } else {
      const target = resolveDiagnosticTarget(runtimeEnv, options?.cliArgs ?? []);
      const forceTls = !isLoopbackDsn(target.dsn);
      adapter = new PostgresNodeAdapter({
        connectionString: target.dsn,
        nodeEnv: forceTls ? 'production' : runtimeEnv.NODE_ENV,
        env: target.adapterEnv,
        max: 2,
        connectionTimeoutMillis: 10000,
        idleTimeoutMillis: 5000,
      });
    }

    // Block 1: Identity & Read-Only Safety Verification
    identity = await runReadOnlyBlock(adapter, async (client) => {
      const res = await roQuery<{
        db: string;
        exec_user: string;
        session_user: string;
        server_version: string;
        server_version_num: number;
        search_path: string;
        active_schemas: string[];
        is_recovery: boolean;
        tx_read_only: string;
        default_tx_read_only: string;
        is_superuser: string;
      }>(
        client,
        `SELECT
          pg_catalog.current_database() AS db,
          current_user AS exec_user,
          session_user AS session_user,
          pg_catalog.current_setting('server_version') AS server_version,
          pg_catalog.current_setting('server_version_num')::int AS server_version_num,
          pg_catalog.current_setting('search_path') AS search_path,
          pg_catalog.current_schemas(false) AS active_schemas,
          pg_catalog.pg_is_in_recovery() AS is_recovery,
          pg_catalog.current_setting('transaction_read_only') AS tx_read_only,
          pg_catalog.current_setting('default_transaction_read_only') AS default_tx_read_only,
          pg_catalog.current_setting('is_superuser') AS is_superuser;`
      );
      const r = res.rows[0];
      return {
        db: r.db,
        execUser: r.exec_user,
        sessionUser: r.session_user,
        serverVersion: r.server_version,
        serverVersionNum: Number(r.server_version_num),
        searchPath: r.search_path,
        activeSchemas: r.active_schemas ?? [],
        isRecovery: Boolean(r.is_recovery),
        txReadOnly: r.tx_read_only,
        defaultTxReadOnly: r.default_tx_read_only,
        isSuperuser: r.is_superuser,
      };
    }, recordRollbackError('Block 1 (identity)'));

    if (identity.txReadOnly !== 'on') {
      throw new Error('Safety stop: transaction_read_only is not active.');
    }

    checks.push({
      id: 'DB-01',
      area: 'Read-Only Transaction Guard',
      status: 'PASS',
      summary: `Confirmed transaction_read_only=${identity.txReadOnly} (role default=${identity.defaultTxReadOnly}, is_superuser=${identity.isSuperuser}).`,
    });

    const isExpectedDb = identity.db === 'neondb';
    const isPg18 = identity.serverVersionNum >= 180000 && identity.serverVersionNum < 190000;
    checks.push({
      id: 'DB-02',
      area: 'Database Identity & PostgreSQL Version',
      status: isExpectedDb && isPg18 ? 'PENDING' : 'FAIL',
      summary: `Connected to db="${identity.db}" as "${redactActor(identity.execUser)}" on PostgreSQL ${identity.serverVersion} (${identity.serverVersionNum}). Neon branch identity (migration-test vs main) cannot be proven via SQL alone.`,
    });
    blockers.push(
      `Confirm in Neon Console that the endpoint used by ${DIAG_DSN_ENV} belongs strictly to branch "migration-test" (not "main").`
    );

    // Block 1B: Database Ownership & Owner Attributes (isolated so 42501 never breaks other blocks)
    try {
      const ownerRow = await runReadOnlyBlock(adapter, async (client) => {
        const res = await roQuery<{
          database_name: string;
          owner_role: string | null;
          owner_role_lookup: string | null;
          owner_can_login: boolean | null;
          owner_is_super: boolean | null;
          owner_createrole: boolean | null;
          owner_createdb: boolean | null;
          owner_replication: boolean | null;
          owner_inherit: boolean | null;
          owner_bypassrls: boolean | null;
        }>(
          client,
          `SELECT
             d.datname AS database_name,
             pg_catalog.pg_get_userbyid(d.datdba) AS owner_role,
             r.rolname AS owner_role_lookup,
             r.rolcanlogin AS owner_can_login,
             r.rolsuper AS owner_is_super,
             r.rolcreaterole AS owner_createrole,
             r.rolcreatedb AS owner_createdb,
             r.rolreplication AS owner_replication,
             r.rolinherit AS owner_inherit,
             r.rolbypassrls AS owner_bypassrls
           FROM pg_catalog.pg_database d
           LEFT JOIN pg_catalog.pg_roles r ON r.oid = d.datdba
           WHERE d.datname = pg_catalog.current_database();`
        );
        return res.rows[0] ?? null;
      }, recordRollbackError('Block 1B (database owner)'));
      if (!ownerRow || !ownerRow.owner_role) {
        dbOwnerStatus = 'NOT_VISIBLE';
        dbOwnerNote = 'pg_catalog.pg_database returned no visible row for current_database(); ownership not inferred.';
      } else {
        dbOwner = {
          database_name: ownerRow.database_name,
          owner_role: ownerRow.owner_role,
          owner_attrs_visible: Boolean(ownerRow.owner_role_lookup),
          owner_can_login: ownerRow.owner_can_login,
          owner_is_super: ownerRow.owner_is_super,
          owner_createrole: ownerRow.owner_createrole,
          owner_createdb: ownerRow.owner_createdb,
          owner_replication: ownerRow.owner_replication,
          owner_inherit: ownerRow.owner_inherit,
          owner_bypassrls: ownerRow.owner_bypassrls,
        };
        dbOwnerStatus = ownerRow.owner_role_lookup ? 'PASS' : 'NOT_VISIBLE';
        dbOwnerNote = ownerRow.owner_role_lookup
          ? 'Database owner and role attributes inspected from pg_database / pg_roles.'
          : 'Database owner inspected from pg_database; owner role attributes not visible in pg_roles.';
      }
    } catch (err) {
      dbOwnerStatus = 'BLOCKED';
      dbOwnerNote = `Database owner inspection blocked: ${sanitizeError(err)}`;
    }
    checks.push({
      id: 'DB-OWN',
      area: 'Database Ownership & Owner Attributes',
      status: dbOwnerStatus === 'PASS' ? 'PASS' : 'BLOCKED',
      summary: dbOwner
        ? `db="${dbOwner.database_name}", owner="${redactActor(dbOwner.owner_role)}", owner_attrs_visible=${dbOwner.owner_attrs_visible}, rolcreaterole=${dbOwner.owner_createrole ?? 'NOT_VISIBLE'}, rolsuper=${dbOwner.owner_is_super ?? 'NOT_VISIBLE'}.`
        : `${dbOwnerStatus}: ${dbOwnerNote}`,
    });

    // Block 2: Schemas, Tables, Column Summaries, Constraints & Worker Discrepancies (isolated per query)
    try {
      schemas = await runReadOnlyBlock(adapter, async (client) => {
        const schemaRes = await roQuery<{ schema_name: string; schema_owner: string }>(
          client,
          `SELECT n.nspname AS schema_name, pg_catalog.pg_get_userbyid(n.nspowner) AS schema_owner
           FROM pg_catalog.pg_namespace n
           WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
             AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
           ORDER BY n.nspname;`
        );
        return schemaRes.rows;
      }, recordRollbackError('Block 2 (schemas)'));
      schemasStatus = 'PASS';
      schemasNote = `Inspected ${schemas.length} schema(s).`;
    } catch (err) {
      schemasStatus = 'BLOCKED';
      schemasNote = `Schema inventory blocked: ${sanitizeError(err)}`;
    }

    try {
      tables = await runReadOnlyBlock(adapter, async (client) => {
        const tblRes = await roQuery<TableRow>(
          client,
          `SELECT
             n.nspname AS schema_name,
             c.relname AS table_name,
             c.relkind::text AS relkind,
             pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
             c.relrowsecurity AS rls_enabled,
             pg_catalog.pg_stat_get_live_tuples(c.oid) AS approx_live_tuples
           FROM pg_catalog.pg_class c
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
             AND n.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\'
             AND c.relkind IN ('r', 'p', 'f', 'v', 'm')
           ORDER BY n.nspname, c.relkind, c.relname;`
        );
        return tblRes.rows;
      }, recordRollbackError('Block 2 (tables)'));
      tablesStatus = 'PASS';
      tablesNote = `Inspected ${tables.length} table/view relation(s).`;
    } catch (err) {
      tablesStatus = 'BLOCKED';
      tablesNote = `Table inventory blocked: ${sanitizeError(err)}`;
    }

    try {
      colSummaries = await runReadOnlyBlock(adapter, async (client) => {
        const colRes = await roQuery<ColumnSummaryRow>(
          client,
          `SELECT
             n.nspname || '.' || c.relname AS table_name,
             count(*)::int AS column_count,
             count(*) FILTER (WHERE a.attgenerated <> '')::int AS generated_cols,
             count(*) FILTER (WHERE a.attidentity <> '')::int AS identity_cols
           FROM pg_catalog.pg_attribute a
           JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
             AND n.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\'
             AND c.relkind IN ('r', 'p', 'f')
             AND a.attnum > 0
             AND NOT a.attisdropped
           GROUP BY 1
           ORDER BY 1;`
        );
        return colRes.rows;
      }, recordRollbackError('Block 2 (columns)'));
      colSummariesStatus = 'PASS';
      colSummariesNote = `Inspected ${colSummaries.length} table column summary row(s).`;
    } catch (err) {
      colSummariesStatus = 'BLOCKED';
      colSummariesNote = `Column summary blocked: ${sanitizeError(err)}`;
    }

    try {
      constraints = await runReadOnlyBlock(adapter, async (client) => {
        const conRes = await roQuery<ConstraintRow>(
          client,
          `SELECT
             n.nspname AS schema_name,
             c.relname AS table_name,
             con.conname AS constraint_name,
             CASE con.contype
               WHEN 'p' THEN 'PRIMARY KEY'
               WHEN 'u' THEN 'UNIQUE'
               WHEN 'c' THEN 'CHECK'
               WHEN 'f' THEN 'FOREIGN KEY'
               WHEN 'x' THEN 'EXCLUDE'
               ELSE con.contype::text
             END AS constraint_type,
             ref_ns.nspname || '.' || ref_cls.relname AS referenced_table,
             CASE con.confdeltype
               WHEN 'a' THEN 'NO ACTION' WHEN 'r' THEN 'RESTRICT' WHEN 'c' THEN 'CASCADE'
               WHEN 'n' THEN 'SET NULL'  WHEN 'd' THEN 'SET DEFAULT' ELSE NULL
             END AS on_delete_action,
             CASE con.confupdtype
               WHEN 'a' THEN 'NO ACTION' WHEN 'r' THEN 'RESTRICT' WHEN 'c' THEN 'CASCADE'
               WHEN 'n' THEN 'SET NULL'  WHEN 'd' THEN 'SET DEFAULT' ELSE NULL
             END AS on_update_action,
             con.convalidated AS is_validated,
             pg_catalog.pg_get_constraintdef(con.oid, true) AS definition
           FROM pg_catalog.pg_constraint con
           JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           LEFT JOIN pg_catalog.pg_class ref_cls ON ref_cls.oid = con.confrelid
           LEFT JOIN pg_catalog.pg_namespace ref_ns ON ref_ns.oid = ref_cls.relnamespace
           WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
           ORDER BY n.nspname, c.relname, con.contype, con.conname;`
        );
        return conRes.rows;
      }, recordRollbackError('Block 2 (constraints)'));
      constraintsStatus = 'PASS';
      constraintsNote = `Inspected ${constraints.length} constraint(s).`;
    } catch (err) {
      constraintsStatus = 'BLOCKED';
      constraintsNote = `Constraints inspection blocked: ${sanitizeError(err)}`;
    }

    try {
      fkTypeMismatches = await runReadOnlyBlock(adapter, async (client) => {
        const fkTypeRes = await roQuery<{
          child_table: string;
          fk_name: string;
          child_col: string;
          child_type: string;
          parent_table: string;
          parent_col: string;
          parent_type: string;
        }>(
          client,
          `SELECT
             n.nspname || '.' || child_cls.relname AS child_table,
             fk.conname AS fk_name,
             a_child.attname AS child_col,
             pg_catalog.format_type(a_child.atttypid, a_child.atttypmod) AS child_type,
             ref_ns.nspname || '.' || parent_cls.relname AS parent_table,
             a_parent.attname AS parent_col,
             pg_catalog.format_type(a_parent.atttypid, a_parent.atttypmod) AS parent_type
           FROM pg_catalog.pg_constraint fk
           JOIN pg_catalog.pg_class child_cls ON child_cls.oid = fk.conrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = child_cls.relnamespace
           JOIN pg_catalog.pg_class parent_cls ON parent_cls.oid = fk.confrelid
           JOIN pg_catalog.pg_namespace ref_ns ON ref_ns.oid = parent_cls.relnamespace
           JOIN LATERAL unnest(fk.conkey, fk.confkey) WITH ORDINALITY AS k(c_att, p_att, ord) ON true
           JOIN pg_catalog.pg_attribute a_child ON a_child.attrelid = fk.conrelid AND a_child.attnum = k.c_att
           JOIN pg_catalog.pg_attribute a_parent ON a_parent.attrelid = fk.confrelid AND a_parent.attnum = k.p_att
           WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
             AND fk.contype = 'f'
             AND (a_child.atttypid <> a_parent.atttypid OR a_child.atttypmod <> a_parent.atttypmod)
           ORDER BY child_table, fk.conname, k.ord;`
        );
        return fkTypeRes.rows;
      }, recordRollbackError('Block 2 (fk_types)'));
      fkTypeMismatchesStatus = 'PASS';
      fkTypeMismatchesNote = `Found ${fkTypeMismatches.length} FK type mismatch(es).`;
    } catch (err) {
      fkTypeMismatchesStatus = 'BLOCKED';
      fkTypeMismatchesNote = `FK type inspection blocked: ${sanitizeError(err)}`;
    }

    try {
      workerFkDeps = await runReadOnlyBlock(adapter, async (client) => {
        const workerDepRes = await roQuery<{
          source_table: string;
          conname: string;
          referenced_table: string;
          definition: string;
        }>(
          client,
          `SELECT
             ns_src.nspname || '.' || cls_src.relname AS source_table,
             con.conname,
             ns_ref.nspname || '.' || cls_ref.relname AS referenced_table,
             pg_catalog.pg_get_constraintdef(con.oid, true) AS definition
           FROM pg_catalog.pg_constraint con
           JOIN pg_catalog.pg_class cls_src ON cls_src.oid = con.conrelid
           JOIN pg_catalog.pg_namespace ns_src ON ns_src.oid = cls_src.relnamespace
           LEFT JOIN pg_catalog.pg_class cls_ref ON cls_ref.oid = con.confrelid
           LEFT JOIN pg_catalog.pg_namespace ns_ref ON ns_ref.oid = cls_ref.relnamespace
           WHERE con.conrelid IN (
             pg_catalog.to_regclass('public.crawl_workers'),
             pg_catalog.to_regclass('public.crawler_workers'),
             pg_catalog.to_regclass('public.metadata_enrichment_workers')
           )
              OR con.confrelid IN (
             pg_catalog.to_regclass('public.crawl_workers'),
             pg_catalog.to_regclass('public.crawler_workers'),
             pg_catalog.to_regclass('public.metadata_enrichment_workers')
           );`
        );
        return workerDepRes.rows;
      }, recordRollbackError('Block 2 (worker_fks)'));
      workerFkDepsStatus = 'PASS';
      workerFkDepsNote = `Inspected ${workerFkDeps.length} worker FK dependency row(s).`;
    } catch (err) {
      workerFkDepsStatus = 'BLOCKED';
      workerFkDepsNote = `Worker FK dependency inspection blocked: ${sanitizeError(err)}`;
    }

    // Block 3: Indexes, Triggers, Functions, Extensions (isolated per query)
    try {
      indexes = await runReadOnlyBlock(adapter, async (client) => {
        const idxRes = await roQuery<IndexRow>(
          client,
          `SELECT
             n.nspname AS schema_name,
             t.relname AS table_name,
             i.relname AS index_name,
             am.amname AS access_method,
             idx.indisprimary AS is_primary,
             idx.indisunique AS is_unique,
             idx.indisvalid AS is_valid,
             idx.indisready AS is_ready,
             pg_catalog.pg_get_indexdef(idx.indexrelid) AS index_def
           FROM pg_catalog.pg_index idx
           JOIN pg_catalog.pg_class t ON t.oid = idx.indrelid
           JOIN pg_catalog.pg_class i ON i.oid = idx.indexrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
           JOIN pg_catalog.pg_am am ON am.oid = i.relam
           WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
             AND n.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\'
           ORDER BY n.nspname, t.relname, i.relname;`
        );
        return idxRes.rows;
      }, recordRollbackError('Block 3 (indexes)'));
      indexesStatus = 'PASS';
      indexesNote = `Inspected ${indexes.length} index(es).`;
    } catch (err) {
      indexesStatus = 'BLOCKED';
      indexesNote = `Index inspection blocked: ${sanitizeError(err)}`;
    }

    try {
      triggers = await runReadOnlyBlock(adapter, async (client) => {
        const trigRes = await roQuery<TriggerRow>(
          client,
          `SELECT
             n.nspname || '.' || c.relname AS table_name,
             tg.tgname AS trigger_name,
             tg.tgenabled::text AS enabled_mode,
             pn.nspname || '.' || p.proname AS trigger_function,
             pg_catalog.pg_get_userbyid(p.proowner) AS function_owner,
             p.prosecdef AS is_security_definer,
             p.proconfig AS proconfig
           FROM pg_catalog.pg_trigger tg
           JOIN pg_catalog.pg_class c ON c.oid = tg.tgrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           JOIN pg_catalog.pg_proc p ON p.oid = tg.tgfoid
           JOIN pg_catalog.pg_namespace pn ON pn.oid = p.pronamespace
           WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
             AND NOT tg.tgisinternal
           ORDER BY table_name, tg.tgname;`
        );
        return trigRes.rows;
      }, recordRollbackError('Block 3 (triggers)'));
      triggersStatus = 'PASS';
      triggersNote = `Inspected ${triggers.length} trigger(s).`;
    } catch (err) {
      triggersStatus = 'BLOCKED';
      triggersNote = `Trigger inspection blocked: ${sanitizeError(err)}`;
    }

    try {
      functions = await runReadOnlyBlock(adapter, async (client) => {
        const fnRes = await roQuery<FunctionRow>(
          client,
          `SELECT
             n.nspname AS schema_name,
             p.proname AS function_name,
             pg_catalog.pg_get_function_identity_arguments(p.oid) AS identity_args,
             pg_catalog.pg_get_userbyid(p.proowner) AS owner_role,
             p.prosecdef AS is_security_definer,
             p.proconfig AS proconfig,
             l.lanname AS language_name,
             (
               p.proacl IS NULL
               OR EXISTS (
                 SELECT 1
                 FROM pg_catalog.aclexplode(p.proacl) pa
                 WHERE pa.grantee = 0 AND pa.privilege_type = 'EXECUTE'
               )
             ) AS public_has_execute,
             ARRAY(
               SELECT
                 CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END
                 || ':' || a.privilege_type
               FROM pg_catalog.aclexplode(
                 coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))
               ) a
               ORDER BY 1
             ) AS execute_acls
           FROM pg_catalog.pg_proc p
           JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
           JOIN pg_catalog.pg_language l ON l.oid = p.prolang
           LEFT JOIN pg_catalog.pg_depend dep
             ON dep.objid = p.oid
            AND dep.classid = 'pg_catalog.pg_proc'::regclass
            AND dep.deptype = 'e'
           WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
             AND dep.objid IS NULL
             AND l.lanname NOT IN ('internal', 'c')
           ORDER BY n.nspname, p.proname, identity_args;`
        );
        return fnRes.rows;
      }, recordRollbackError('Block 3 (functions)'));
      functionsStatus = 'PASS';
      functionsNote = `Inspected ${functions.length} custom function(s).`;
    } catch (err) {
      functionsStatus = 'BLOCKED';
      functionsNote = `Function inspection blocked: ${sanitizeError(err)}`;
    }

    try {
      extensions = await runReadOnlyBlock(adapter, async (client) => {
        const extRes = await roQuery<ExtensionRow>(
          client,
          `SELECT e.extname, e.extversion, n.nspname AS schema_name
           FROM pg_catalog.pg_extension e
           JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
           ORDER BY e.extname;`
        );
        return extRes.rows;
      }, recordRollbackError('Block 3 (extensions)'));
      extensionsStatus = 'PASS';
      extensionsNote = `Inspected ${extensions.length} extension(s).`;
    } catch (err) {
      extensionsStatus = 'BLOCKED';
      extensionsNote = `Extension inspection blocked: ${sanitizeError(err)}`;
    }

    // Block 3B: Complete Sequence Inventory (metadata only — never calls nextval/setval/currval/lastval)
    try {
      sequences = await runReadOnlyBlock(adapter, async (client) => {
        const seqRes = await roQuery<SequenceRow>(
          client,
          `SELECT
             n.nspname AS schema_name,
             c.relname AS sequence_name,
             pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
             pg_catalog.format_type(s.seqtypid, NULL) AS data_type,
             s.seqstart::text AS start_value,
             s.seqmin::text AS min_value,
             s.seqmax::text AS max_value,
             s.seqincrement::text AS increment_by,
             s.seqcycle AS is_cycle,
             s.seqcache::text AS cache_size
           FROM pg_catalog.pg_sequence s
           JOIN pg_catalog.pg_class c ON c.oid = s.seqrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
             AND n.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\'
             AND c.relkind = 'S'
           ORDER BY n.nspname, c.relname;`
        );
        return seqRes.rows;
      }, recordRollbackError('Block 3B (sequences)'));
      sequenceStatus = 'PASS';
      sequenceNote = `Inspected ${sequences.length} sequence(s) via pg_catalog.pg_sequence (metadata only; no sequence state mutated or extracted).`;
    } catch (err) {
      sequenceStatus = 'BLOCKED';
      sequenceNote = `Sequence inventory blocked: ${sanitizeError(err)}`;
    }
    checks.push({
      id: 'DB-SEQ',
      area: 'Sequence Inventory',
      status: sequenceStatus,
      summary: sequenceNote,
    });

    // Block 4: Roles, Memberships, Individual ACL Matrix & Default Privileges (isolated per query)
    try {
      roles = await runReadOnlyBlock(adapter, async (client) => {
        const roleRes = await roQuery<RoleRow>(
          client,
          `SELECT
             r.rolname, r.rolcanlogin, r.rolsuper, r.rolinherit,
             r.rolcreaterole, r.rolcreatedb, r.rolreplication, r.rolbypassrls,
             r.rolconfig
           FROM pg_catalog.pg_roles r
           WHERE r.rolname NOT LIKE 'pg\\_%' ESCAPE '\\'
           ORDER BY r.rolname;`
        );
        return roleRes.rows;
      }, recordRollbackError('Block 4 (roles)'));
      rolesStatus = 'PASS';
      rolesNote = `Inspected ${roles.length} non-system role(s) from pg_catalog.pg_roles (no credentials/hashes queried).`;
    } catch (err) {
      rolesStatus = 'BLOCKED';
      rolesNote = `Role attributes inspection blocked: ${sanitizeError(err)}`;
    }

    try {
      roleMembers = await runReadOnlyBlock(adapter, async (client) => {
        const memRes = await roQuery<RoleMemberRow>(
          client,
          `SELECT
             g.rolname AS granted_role,
             m.rolname AS member_role,
             am.admin_option,
             am.inherit_option,
             am.set_option
           FROM pg_catalog.pg_auth_members am
           JOIN pg_catalog.pg_roles g ON g.oid = am.roleid
           JOIN pg_catalog.pg_roles m ON m.oid = am.member
           WHERE g.rolname NOT LIKE 'pg\\_%' ESCAPE '\\'
              OR m.rolname NOT LIKE 'pg\\_%' ESCAPE '\\'
           ORDER BY g.rolname, m.rolname;`
        );
        return memRes.rows;
      }, recordRollbackError('Block 4 (role memberships)'));
      roleMembersStatus = 'PASS';
      roleMembersNote = `Inspected ${roleMembers.length} role membership row(s) from pg_catalog.pg_auth_members.`;
    } catch (err) {
      roleMembersStatus = 'BLOCKED';
      roleMembersNote = `Role memberships inspection blocked: ${sanitizeError(err)}`;
    }

    try {
      detailedSchemaAcls = await runReadOnlyBlock(adapter, async (client) => {
        const res = await roQuery<DetailedAclRow>(
          client,
          `SELECT
             'SCHEMA'::text AS object_type,
             n.nspname AS schema_name,
             n.nspname AS object_name,
             pg_catalog.pg_get_userbyid(n.nspowner) AS owner_role,
             CASE
               WHEN n.nspacl = '{}'::aclitem[] THEN '(EMPTY_ACL_OWNER_ONLY)'
               WHEN a.grantee = 0 THEN 'PUBLIC'
               ELSE pg_catalog.pg_get_userbyid(a.grantee)
             END AS grantee,
             CASE
               WHEN n.nspacl = '{}'::aclitem[] THEN '(NONE)'
               ELSE pg_catalog.pg_get_userbyid(a.grantor)
             END AS grantor,
             coalesce(a.privilege_type, '(NONE)') AS privilege_type,
             coalesce(a.is_grantable, false) AS is_grantable,
             CASE
               WHEN n.nspacl = '{}'::aclitem[] THEN 'empty_acl_owner_only'
               WHEN n.nspacl IS NULL THEN 'owner_default'
               ELSE 'direct'
             END AS grant_source
           FROM pg_catalog.pg_namespace n
           LEFT JOIN LATERAL pg_catalog.aclexplode(
             coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner))
           ) a ON true
           WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
             AND n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'
           ORDER BY n.nspname, grantee, privilege_type;`
        );
        return res.rows;
      }, recordRollbackError('Block 4 (schema ACLs)'));
      schemaAclStatus = 'PASS';
      schemaAclNote = `Inspected ${detailedSchemaAcls.length} schema ACL entry/entries.`;
    } catch (err) {
      schemaAclStatus = 'BLOCKED';
      schemaAclNote = `BLOCKED: ${sanitizeError(err)}`;
    }

    try {
      detailedTableAcls = await runReadOnlyBlock(adapter, async (client) => {
        const res = await roQuery<DetailedAclRow>(
          client,
          `SELECT
             CASE c.relkind
               WHEN 'r' THEN 'TABLE'
               WHEN 'p' THEN 'PARTITIONED_TABLE'
               WHEN 'v' THEN 'VIEW'
               WHEN 'm' THEN 'MATERIALIZED_VIEW'
               WHEN 'f' THEN 'FOREIGN_TABLE'
               ELSE c.relkind::text
             END AS object_type,
             n.nspname AS schema_name,
             c.relname AS object_name,
             pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
             CASE
               WHEN c.relacl = '{}'::aclitem[] THEN '(EMPTY_ACL_OWNER_ONLY)'
               WHEN a.grantee = 0 THEN 'PUBLIC'
               ELSE pg_catalog.pg_get_userbyid(a.grantee)
             END AS grantee,
             CASE
               WHEN c.relacl = '{}'::aclitem[] THEN '(NONE)'
               ELSE pg_catalog.pg_get_userbyid(a.grantor)
             END AS grantor,
             coalesce(a.privilege_type, '(NONE)') AS privilege_type,
             coalesce(a.is_grantable, false) AS is_grantable,
             CASE
               WHEN c.relacl = '{}'::aclitem[] THEN 'empty_acl_owner_only'
               WHEN c.relacl IS NULL THEN 'owner_default'
               ELSE 'direct'
             END AS grant_source
           FROM pg_catalog.pg_class c
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           LEFT JOIN LATERAL pg_catalog.aclexplode(
             coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))
           ) a ON true
           WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
             AND n.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\'
             AND c.relkind IN ('r', 'p', 'f', 'v', 'm')
           ORDER BY n.nspname, c.relname, grantee, privilege_type;`
        );
        return res.rows;
      }, recordRollbackError('Block 4 (table ACLs)'));
      tableAclStatus = 'PASS';
      tableAclNote = `Inspected ${detailedTableAcls.length} table/view ACL entry/entries.`;
    } catch (err) {
      tableAclStatus = 'BLOCKED';
      tableAclNote = `BLOCKED: ${sanitizeError(err)}`;
    }

    try {
      detailedSequenceAcls = await runReadOnlyBlock(adapter, async (client) => {
        const res = await roQuery<DetailedAclRow>(
          client,
          `SELECT
             'SEQUENCE'::text AS object_type,
             n.nspname AS schema_name,
             c.relname AS object_name,
             pg_catalog.pg_get_userbyid(c.relowner) AS owner_role,
             CASE
               WHEN c.relacl = '{}'::aclitem[] THEN '(EMPTY_ACL_OWNER_ONLY)'
               WHEN a.grantee = 0 THEN 'PUBLIC'
               ELSE pg_catalog.pg_get_userbyid(a.grantee)
             END AS grantee,
             CASE
               WHEN c.relacl = '{}'::aclitem[] THEN '(NONE)'
               ELSE pg_catalog.pg_get_userbyid(a.grantor)
             END AS grantor,
             coalesce(a.privilege_type, '(NONE)') AS privilege_type,
             coalesce(a.is_grantable, false) AS is_grantable,
             CASE
               WHEN c.relacl = '{}'::aclitem[] THEN 'empty_acl_owner_only'
               WHEN c.relacl IS NULL THEN 'owner_default'
               ELSE 'direct'
             END AS grant_source
           FROM pg_catalog.pg_class c
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           LEFT JOIN LATERAL pg_catalog.aclexplode(
             coalesce(c.relacl, pg_catalog.acldefault('s', c.relowner))
           ) a ON true
           WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
             AND n.nspname NOT LIKE 'pg\\_toast%' ESCAPE '\\'
             AND c.relkind = 'S'
           ORDER BY n.nspname, c.relname, grantee, privilege_type;`
        );
        return res.rows;
      }, recordRollbackError('Block 4 (sequence ACLs)'));
      sequenceAclStatus = 'PASS';
      sequenceAclNote = `Inspected ${detailedSequenceAcls.length} sequence ACL entry/entries.`;
    } catch (err) {
      sequenceAclStatus = 'BLOCKED';
      sequenceAclNote = `BLOCKED: ${sanitizeError(err)}`;
    }

    try {
      defaultAclRows = await runReadOnlyBlock(adapter, async (client) => {
        const res = await roQuery<DefaultAclRow>(
          client,
          `SELECT
             pg_catalog.pg_get_userbyid(d.defaclrole) AS owner_role,
             CASE
               WHEN d.defaclnamespace = 0 THEN 'ALL_SCHEMAS'
               ELSE coalesce(n.nspname, d.defaclnamespace::text)
             END AS schema_name,
             CASE d.defaclobjtype
               WHEN 'r' THEN 'TABLE'
               WHEN 'S' THEN 'SEQUENCE'
               WHEN 'f' THEN 'FUNCTION'
               WHEN 'T' THEN 'TYPE'
               WHEN 'n' THEN 'SCHEMA'
               ELSE d.defaclobjtype::text
             END AS object_type,
             CASE
               WHEN a.grantee = 0 THEN 'PUBLIC'
               ELSE pg_catalog.pg_get_userbyid(a.grantee)
             END AS grantee,
             pg_catalog.pg_get_userbyid(a.grantor) AS grantor,
             a.privilege_type,
             a.is_grantable
           FROM pg_catalog.pg_default_acl d
           LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace
           CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) a
           ORDER BY owner_role, schema_name, object_type, grantee, privilege_type;`
        );
        return res.rows;
      }, recordRollbackError('Block 4 (default ACLs)'));
      const hasAmbiguousDefaultAcl = defaultAclRows.some(
        (d) =>
          !d.object_type ||
          !KNOWN_DEFAULT_ACL_TYPES.has(d.object_type.toUpperCase()) ||
          !d.grantee ||
          !d.privilege_type ||
          !d.owner_role ||
          !d.schema_name ||
          UNRESOLVED_OID_RE.test(d.schema_name)
      );
      defaultAclsCount = defaultAclRows.length;
      if (hasAmbiguousDefaultAcl) {
        defaultAclStatus = 'BLOCKED';
        defaultAclNote = 'BLOCKED: pg_default_acl returned incomplete/ambiguous row metadata.';
      } else {
        defaultAclStatus = 'PASS';
        defaultAclNote = `Inspected ${defaultAclRows.length} default ACL rule(s) (future objects only; includes schema-specific and ALL_SCHEMAS global rules).`;
      }
    } catch (err) {
      defaultAclStatus = 'BLOCKED';
      defaultAclNote = `BLOCKED: ${sanitizeError(err)}`;
    }

    // Derive compact ACL summaries from detailed ACL rows (avoids duplicate catalog queries)
    const groupAcls = (rows: DetailedAclRow[], qualified: boolean): AclRow[] => {
      const map = new Map<string, { object_name: string; owner_role: string; grantee: string; privs: Set<string> }>();
      for (const r of rows) {
        const objName = qualified ? `${r.schema_name}.${r.object_name}` : r.object_name;
        const key = `${objName}|${r.owner_role}|${r.grantee}`;
        let entry = map.get(key);
        if (!entry) {
          entry = { object_name: objName, owner_role: r.owner_role, grantee: r.grantee, privs: new Set<string>() };
          map.set(key, entry);
        }
        entry.privs.add(r.privilege_type);
      }
      return [...map.values()].map((e) => ({
        object_name: e.object_name,
        owner_role: e.owner_role,
        grantee: e.grantee,
        privileges: [...e.privs].sort().join(', '),
      }));
    };
    schemaAcls = groupAcls(detailedSchemaAcls, false);
    tableAcls = groupAcls(detailedTableAcls, true);
    sequenceAcls = groupAcls(detailedSequenceAcls, true);

    const aclAnyBlocked =
      schemaAclStatus !== 'PASS' ||
      tableAclStatus !== 'PASS' ||
      sequenceAclStatus !== 'PASS' ||
      defaultAclStatus !== 'PASS';
    checks.push({
      id: 'DB-ACL',
      area: 'Individual ACL Matrix & Default Privileges',
      status: aclAnyBlocked ? 'BLOCKED' : 'PASS',
      summary: `schema=${detailedSchemaAcls.length}, table/view=${detailedTableAcls.length}, sequence=${detailedSequenceAcls.length}, default_acl_rules=${defaultAclRows.length}${aclAnyBlocked ? ' (one or more ACL queries blocked)' : ''}.`,
    });

    // Block 5A: schema_migrations shape check (isolated so 42501 never breaks earlier blocks)
    try {
      ledgerColumns = await runReadOnlyBlock(adapter, async (client) => {
        const colRes = await roQuery<{ column_name: string }>(
          client,
          `SELECT a.attname AS column_name
           FROM pg_catalog.pg_attribute a
           JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public'
             AND c.relname = 'schema_migrations'
             AND a.attnum > 0
             AND NOT a.attisdropped
           ORDER BY a.attnum;`
        );
        return colRes.rows.map((r) => r.column_name);
      }, recordRollbackError('Block 5A (schema_migrations shape)'));
      ledgerShapeStatus = 'PASS';
      ledgerShapeNote = `Inspected ${ledgerColumns.length} column(s) on public.schema_migrations.`;
    } catch (err) {
      ledgerShapeStatus = 'BLOCKED';
      ledgerShapeNote = `public.schema_migrations shape inspection blocked: ${sanitizeError(err)}`;
    }

    // Block 5B: schema_migrations rows (isolated tx so 42501 never breaks earlier blocks)
    if (ledgerShapeStatus !== 'PASS') {
      ledgerRowStatus = 'BLOCKED';
      ledgerRowNote = ledgerShapeNote;
      blockers.push(`schema_migrations shape inspection blocked: ${ledgerShapeNote}`);
    } else if (ledgerColumns.length === 0) {
      ledgerRowStatus = 'FAIL';
      ledgerRowNote = 'public.schema_migrations does not exist.';
      discrepancies.push('public.schema_migrations table is missing on target database.');
    } else {
      const allowedCols = ['version', 'filename', 'description', 'applied_at', 'applied_by'];
      const selectCols = allowedCols.filter((c) => ledgerColumns.includes(c));
      if (!selectCols.includes('version')) {
        ledgerRowStatus = 'FAIL';
        ledgerRowNote = `public.schema_migrations exists but lacks "version" column (found: ${ledgerColumns.join(', ')}).`;
      } else {
        try {
          ledgerRows = await runReadOnlyBlock(adapter, async (client) => {
            const sql = `SELECT ${selectCols.join(', ')} FROM public.schema_migrations ORDER BY version;`;
            const res = await roQuery<MigrationLedgerRow>(client, sql);
            return res.rows;
          }, recordRollbackError('Block 5B (schema_migrations rows)'));
          ledgerRowStatus = 'PASS';
          ledgerRowNote = `Read ${ledgerRows.length} migration record(s).`;
        } catch (err) {
          const code = (err as { code?: string })?.code;
          ledgerRowStatus = 'BLOCKED';
          ledgerRowNote =
            code === '42501'
              ? 'Permission denied (42501) reading public.schema_migrations under current role (expected for veriq_api_ro/runtime roles).'
              : `Failed reading public.schema_migrations: ${sanitizeError(err)}`;
          blockers.push(`schema_migrations row inspection blocked: ${ledgerRowNote}`);
        }
      }
    }

    // Evaluate live catalog findings (never turn BLOCKED queries into false PASS/FAIL)
    const publicTables = tables.filter(
      (t) => t.schema_name === 'public' && (t.relkind === 'r' || t.relkind === 'p')
    );
    const publicTableNames = publicTables.map((t) => t.table_name);
    const missing005Tables = EXPECTED_001_005_TABLES.filter(
      (name) => !publicTableNames.includes(name)
    );
    const extraTables = publicTableNames.filter(
      (name) => !(EXPECTED_001_005_TABLES as readonly string[]).includes(name)
    );
    const present006Tables = EXPECTED_006_TABLES.filter((name) =>
      publicTableNames.includes(name)
    );

    if (tablesStatus !== 'PASS') {
      checks.push({
        id: 'DB-03',
        area: 'Public Tables & 13-vs-9 Discrepancy',
        status: 'BLOCKED',
        summary: `NOT_VISIBLE: ${tablesNote}`,
      });
      blockers.push(`Public table inventory blocked: ${tablesNote}`);
    } else {
      const tableCountMatch =
        publicTables.length === EXPECTED_001_005_TABLES.length &&
        missing005Tables.length === 0 &&
        extraTables.length === 0;
      checks.push({
        id: 'DB-03',
        area: 'Public Tables & 13-vs-9 Discrepancy',
        status: tableCountMatch ? 'PASS' : 'FAIL',
        summary: `Found ${publicTables.length} public table(s) (expected ${EXPECTED_001_005_TABLES.length} for 001-005). Missing baseline: [${missing005Tables.join(', ') || 'none'}]. Unexpected/extra: [${extraTables.join(', ') || 'none'}]. Phase 2.3C tables present: [${present006Tables.join(', ') || 'none'}].`,
      });
      if (!tableCountMatch) {
        discrepancies.push(
          `Public table count mismatch: live=${publicTables.length}, expected 001-005=${EXPECTED_001_005_TABLES.length}. Extra=[${extraTables.join(', ') || 'none'}], Missing=[${missing005Tables.join(', ') || 'none'}].`
        );
        blockers.push('Reconcile unexpected or missing public tables before Migration 006.');
      }
    }

    const hasCrawlWorkers = publicTableNames.includes('crawl_workers');
    const hasCrawlerWorkers = publicTableNames.includes('crawler_workers');
    const hasWorkerTableViolation = tablesStatus === 'PASS' && (hasCrawlWorkers || !hasCrawlerWorkers);
    const staleCrawlWorkerFks =
      workerFkDepsStatus === 'PASS'
        ? workerFkDeps.filter(
            (d) =>
              d.source_table === 'public.crawl_workers' ||
              d.referenced_table === 'public.crawl_workers'
          )
        : [];
    const hasStaleCrawlWorkerFk = staleCrawlWorkerFks.length > 0;
    const db04MissingEvidence = [
      tablesStatus !== 'PASS' ? 'tables' : '',
      workerFkDepsStatus !== 'PASS' ? 'worker_fks' : '',
    ].filter(Boolean);
    const db04Status: CheckStatus =
      hasWorkerTableViolation || hasStaleCrawlWorkerFk
        ? 'FAIL'
        : db04MissingEvidence.length > 0
          ? 'BLOCKED'
          : 'PASS';

    checks.push({
      id: 'DB-04',
      area: 'crawl_workers vs crawler_workers',
      status: db04Status,
      summary:
        tablesStatus !== 'PASS'
          ? `NOT_VISIBLE: table inventory blocked; worker FK dependencies=${workerFkDepsStatus === 'PASS' ? workerFkDeps.length : 'BLOCKED'}${db04MissingEvidence.length > 0 ? `; incomplete=[${db04MissingEvidence.join(', ')}]` : ''}.`
          : `crawler_workers=${hasCrawlerWorkers}, crawl_workers=${hasCrawlWorkers}, worker FK dependencies=${workerFkDepsStatus === 'PASS' ? workerFkDeps.length : 'BLOCKED'}${hasStaleCrawlWorkerFk ? ` (stale crawl_workers refs=${staleCrawlWorkerFks.length})` : ''}${db04MissingEvidence.length > 0 ? `; incomplete=[${db04MissingEvidence.join(', ')}]` : ''}.`,
    });
    if (hasWorkerTableViolation) {
      discrepancies.push(
        `Worker table discrepancy: crawler_workers=${hasCrawlerWorkers}, crawl_workers=${hasCrawlWorkers} (repo expects crawler_workers only).`
      );
      blockers.push('Resolve crawl_workers vs crawler_workers discrepancy.');
    }
    if (hasStaleCrawlWorkerFk) {
      discrepancies.push(
        `Worker FK dependency discrepancy: found ${staleCrawlWorkerFks.length} constraint(s) referencing public.crawl_workers.`
      );
      blockers.push('Resolve stale foreign-key dependencies on public.crawl_workers.');
    }

    const crawlUrlsJobFks = constraints.filter(
      (c) =>
        c.schema_name === 'public' &&
        c.table_name === 'crawl_urls' &&
        c.constraint_type === 'FOREIGN KEY' &&
        c.definition.includes('(job_id)')
    );
    const unvalidatedConstraints = constraints.filter((c) => !c.is_validated);
    const db05BlockedParts = [
      colSummariesStatus !== 'PASS' ? 'columns' : '',
      constraintsStatus !== 'PASS' ? 'constraints' : '',
      fkTypeMismatchesStatus !== 'PASS' ? 'fk_types' : '',
    ].filter(Boolean);
    const db05HasFailure =
      (fkTypeMismatchesStatus === 'PASS' && fkTypeMismatches.length > 0) ||
      (constraintsStatus === 'PASS' && unvalidatedConstraints.length > 0);
    checks.push({
      id: 'DB-05',
      area: 'Columns, Constraints & Foreign Keys',
      status: db05HasFailure ? 'FAIL' : db05BlockedParts.length > 0 ? 'BLOCKED' : 'PASS',
      summary: `${colSummariesStatus === 'PASS' ? `${colSummaries.length} tables with columns` : 'columns=BLOCKED'}; ${constraintsStatus === 'PASS' ? `${constraints.length} constraints` : 'constraints=BLOCKED'}; FK type mismatches=${fkTypeMismatchesStatus === 'PASS' ? fkTypeMismatches.length : 'BLOCKED'}; unvalidated constraints=${constraintsStatus === 'PASS' ? unvalidatedConstraints.length : 'BLOCKED'}; crawl_urls.job_id FKs=${constraintsStatus === 'PASS' ? crawlUrlsJobFks.length : 'BLOCKED'}.`,
    });
    if (db05HasFailure) {
      discrepancies.push(
        `Constraint issues: FK type mismatches=${fkTypeMismatchesStatus === 'PASS' ? fkTypeMismatches.length : 'BLOCKED'}, unvalidated=${constraintsStatus === 'PASS' ? unvalidatedConstraints.length : 'BLOCKED'}.`
      );
    }

    const invalidIndexes = indexes.filter((i) => !i.is_valid || !i.is_ready);
    if (indexesStatus !== 'PASS') {
      checks.push({
        id: 'DB-06',
        area: 'Indexes Validity & Readiness',
        status: 'BLOCKED',
        summary: `NOT_VISIBLE: ${indexesNote}`,
      });
    } else {
      checks.push({
        id: 'DB-06',
        area: 'Indexes Validity & Readiness',
        status: invalidIndexes.length === 0 ? 'PASS' : 'FAIL',
        summary: `${indexes.length} non-system index(es) inspected; invalid=${indexes.filter((i) => !i.is_valid).length}, unready=${indexes.filter((i) => !i.is_ready).length}.`,
      });
      if (invalidIndexes.length > 0) {
        blockers.push(
          `Invalid/unready indexes present: ${invalidIndexes.map((i) => `${i.table_name}.${i.index_name}`).join(', ')}`
        );
      }
    }

    const hasUpdatedAtFn = functions.some(
      (f) => f.schema_name === 'public' && f.function_name === 'veriq_set_updated_at'
    );
    const fnIncompleteEvidence =
      functionsStatus === 'PASS' &&
      functions.some(
        (f) =>
          typeof f.is_security_definer !== 'boolean' ||
          typeof f.public_has_execute !== 'boolean' ||
          (f.is_security_definer && !Array.isArray(f.execute_acls))
      );
    const secDefFns = functions.filter((f) => f.is_security_definer === true);
    const publicExecSecDef = secDefFns.filter((f) => f.public_has_execute === true);
    const secDefMissingSearchPath = secDefFns.filter(
      (f) =>
        !Array.isArray(f.proconfig) ||
        !f.proconfig.some((c) => /^\s*search_path\s*=/i.test(String(c)))
    );
    const secDefRuntimeExec = secDefFns
      .map((f) => {
        const runtimeGrantees = Array.isArray(f.execute_acls)
          ? f.execute_acls
              .map((entry) => {
                const [grantee, priv] = String(entry).split(':');
                return { grantee: grantee ?? '', priv: (priv ?? '').toUpperCase() };
              })
              .filter(
                (a) =>
                  a.priv === 'EXECUTE' &&
                  a.grantee !== f.owner_role &&
                  (EXPECTED_RUNTIME_ROLES as readonly string[]).includes(a.grantee)
              )
              .map((a) => redactActor(a.grantee))
          : [];
        return {
          name: `${f.schema_name}.${f.function_name}`,
          grantees: [...new Set(runtimeGrantees)].sort(),
        };
      })
      .filter((item) => item.grantees.length > 0);
    const db07BlockedParts = [
      triggersStatus !== 'PASS' ? 'triggers' : '',
      functionsStatus !== 'PASS' ? 'functions' : '',
      fnIncompleteEvidence ? 'function_acl_evidence' : '',
    ].filter(Boolean);
    const db07HasFailure =
      functionsStatus === 'PASS' &&
      (!hasUpdatedAtFn ||
        publicExecSecDef.length > 0 ||
        secDefMissingSearchPath.length > 0 ||
        secDefRuntimeExec.length > 0);
    checks.push({
      id: 'DB-07',
      area: 'Triggers & PostgreSQL Functions',
      status: db07HasFailure ? 'FAIL' : db07BlockedParts.length > 0 ? 'BLOCKED' : 'PASS',
      summary: `${triggersStatus === 'PASS' ? `${triggers.length} non-internal trigger(s)` : 'triggers=BLOCKED'}; veriq_set_updated_at=${functionsStatus === 'PASS' ? hasUpdatedAtFn : 'NOT_VISIBLE'}; custom functions=${functionsStatus === 'PASS' ? functions.length : 'BLOCKED'}; SECURITY DEFINER=${functionsStatus === 'PASS' ? secDefFns.length : 'BLOCKED'}; PUBLIC-executable SECURITY DEFINER=${functionsStatus === 'PASS' ? publicExecSecDef.length : 'BLOCKED'}; missing search_path=${functionsStatus === 'PASS' ? secDefMissingSearchPath.length : 'BLOCKED'}; runtime-role EXECUTE=${functionsStatus === 'PASS' ? (fnIncompleteEvidence ? 'BLOCKED' : secDefRuntimeExec.length) : 'BLOCKED'}${db07BlockedParts.length > 0 ? `; incomplete=[${db07BlockedParts.join(', ')}]` : ''}.`,
    });
    if (functionsStatus === 'PASS' && publicExecSecDef.length > 0) {
      securityFindings.push(
        `SECURITY DEFINER function(s) executable by PUBLIC: ${publicExecSecDef.map((f) => `${f.schema_name}.${f.function_name}`).join(', ')}`
      );
    }
    if (functionsStatus === 'PASS' && secDefMissingSearchPath.length > 0) {
      securityFindings.push(
        `SECURITY DEFINER function(s) missing pinned search_path: ${secDefMissingSearchPath.map((f) => `${f.schema_name}.${f.function_name}`).join(', ')}`
      );
    }
    if (functionsStatus === 'PASS' && secDefRuntimeExec.length > 0) {
      securityFindings.push(
        `SECURITY DEFINER function(s) granting EXECUTE to runtime role(s): ${secDefRuntimeExec.map((r) => `${r.name} (${r.grantees.join(', ')})`).join('; ')}`
      );
    }
    if (fnIncompleteEvidence) {
      securityIncompleteReasons.push('custom function / SECURITY DEFINER ACL evidence incomplete');
    }

    const extNames = extensions.map((e) => e.extname);
    const hasCoreExts = extNames.includes('pgcrypto') && extNames.includes('pg_trgm');
    if (extensionsStatus !== 'PASS') {
      checks.push({
        id: 'DB-08',
        area: 'PostgreSQL Extensions',
        status: 'BLOCKED',
        summary: `NOT_VISIBLE: ${extensionsNote}`,
      });
    } else {
      checks.push({
        id: 'DB-08',
        area: 'PostgreSQL Extensions',
        status: hasCoreExts ? 'PASS' : 'FAIL',
        summary: `Installed extensions: ${extensions.map((e) => `${e.extname}@${e.extversion}`).join(', ') || 'none'}.`,
      });
      if (!hasCoreExts) {
        blockers.push('Required extensions pgcrypto and/or pg_trgm are missing.');
      }
    }

    // Roles, Ownership & Permissions (DB-09: never report PASS when security evidence is incomplete)
    const docsTable =
      tablesStatus === 'PASS'
        ? tables.find((t) => t.schema_name === 'public' && t.table_name === 'documents')
        : undefined;
    const docsOwner =
      tablesStatus === 'PASS' ? (docsTable?.owner_role ?? 'MISSING') : 'NOT_VISIBLE';
    const docsOwnerIsRuntime =
      tablesStatus === 'PASS' &&
      (EXPECTED_RUNTIME_ROLES as readonly string[]).includes(docsOwner);
    const presentRuntimeRoles =
      rolesStatus === 'PASS'
        ? EXPECTED_RUNTIME_ROLES.filter((r) => roles.some((row) => row.rolname === r))
        : [];
    const badRuntimeRoleFlags =
      rolesStatus === 'PASS'
        ? roles.filter(
            (r) =>
              (EXPECTED_RUNTIME_ROLES as readonly string[]).includes(r.rolname) &&
              (r.rolsuper || r.rolcreatedb || r.rolcreaterole || r.rolreplication || r.rolbypassrls)
          )
        : [];
    const runtimeMemberships =
      roleMembersStatus === 'PASS'
        ? roleMembers.filter((m) =>
            (EXPECTED_RUNTIME_ROLES as readonly string[]).includes(m.member_role)
          )
        : [];
    const publicSchemaCreate =
      schemaAclStatus === 'PASS' &&
      schemaAcls.some(
        (a) =>
          a.object_name === 'public' &&
          a.grantee === 'PUBLIC' &&
          a.privileges.includes('CREATE')
      );
    const publicTableGrants =
      tableAclStatus === 'PASS' ? tableAcls.filter((a) => a.grantee === 'PUBLIC') : [];
    const publicSequenceGrants =
      sequenceAclStatus === 'PASS' ? sequenceAcls.filter((a) => a.grantee === 'PUBLIC') : [];

    // Future-object default grants from pg_default_acl (reported separately from direct object grants)
    const SEQUENCE_DEFAULT_PRIVS = new Set(['USAGE', 'SELECT', 'UPDATE']);
    const DEFAULT_ACL_POLICY_PRIVS: Record<string, Set<string>> = {
      TABLE: new Set([
        'SELECT',
        'INSERT',
        'UPDATE',
        'DELETE',
        'TRUNCATE',
        'REFERENCES',
        'TRIGGER',
        'MAINTAIN',
      ]),
      FUNCTION: new Set(['EXECUTE']),
      SCHEMA: new Set(['CREATE', 'USAGE']),
      TYPE: new Set(['USAGE']),
    };
    const publicDefaultSeqMap = new Map<
      string,
      { owner_role: string; schema_name: string; privs: Set<string> }
    >();
    const publicDefaultOtherMap = new Map<
      string,
      { owner_role: string; schema_name: string; object_type: string; privs: Set<string> }
    >();
    if (defaultAclStatus === 'PASS') {
      for (const d of defaultAclRows) {
        const objType = d.object_type.toUpperCase();
        const priv = d.privilege_type.toUpperCase();
        if (d.grantee !== 'PUBLIC') continue;
        if (objType === 'SEQUENCE' && SEQUENCE_DEFAULT_PRIVS.has(priv)) {
          const key = `${d.owner_role}|${d.schema_name}`;
          let entry = publicDefaultSeqMap.get(key);
          if (!entry) {
            entry = { owner_role: d.owner_role, schema_name: d.schema_name, privs: new Set<string>() };
            publicDefaultSeqMap.set(key, entry);
          }
          entry.privs.add(priv);
        } else {
          const allowedPrivs = DEFAULT_ACL_POLICY_PRIVS[objType];
          if (allowedPrivs && allowedPrivs.has(priv)) {
            const key = `${d.owner_role}|${d.schema_name}|${objType}`;
            let entry = publicDefaultOtherMap.get(key);
            if (!entry) {
              entry = {
                owner_role: d.owner_role,
                schema_name: d.schema_name,
                object_type: objType,
                privs: new Set<string>(),
              };
              publicDefaultOtherMap.set(key, entry);
            }
            entry.privs.add(priv);
          }
        }
      }
    }
    const publicDefaultSequenceGrants = [...publicDefaultSeqMap.values()].map((e) => ({
      owner_role: e.owner_role,
      schema_name: e.schema_name,
      privileges: [...e.privs].sort().join(', '),
    }));
    const publicDefaultOtherGrants = [...publicDefaultOtherMap.values()].map((e) => ({
      owner_role: e.owner_role,
      schema_name: e.schema_name,
      object_type: e.object_type,
      privileges: [...e.privs].sort().join(', '),
    }));

    db09MissingEvidence = [
      tablesStatus !== 'PASS' ? 'tables' : '',
      rolesStatus !== 'PASS' ? 'roles' : '',
      roleMembersStatus !== 'PASS' ? 'role_memberships' : '',
      schemaAclStatus !== 'PASS' ? 'schema_acls' : '',
      tableAclStatus !== 'PASS' ? 'table_acls' : '',
      sequenceAclStatus !== 'PASS' ? 'sequence_acls' : '',
      defaultAclStatus !== 'PASS' ? 'default_acls' : '',
    ].filter(Boolean);

    const db09HasFailure =
      (tablesStatus === 'PASS' && (!docsTable || docsOwnerIsRuntime)) ||
      (rolesStatus === 'PASS' &&
        (presentRuntimeRoles.length < EXPECTED_RUNTIME_ROLES.length ||
          badRuntimeRoleFlags.length > 0)) ||
      (roleMembersStatus === 'PASS' && runtimeMemberships.length > 0) ||
      (schemaAclStatus === 'PASS' && publicSchemaCreate) ||
      (tableAclStatus === 'PASS' && publicTableGrants.length > 0) ||
      (sequenceAclStatus === 'PASS' && publicSequenceGrants.length > 0) ||
      (defaultAclStatus === 'PASS' &&
        (publicDefaultSequenceGrants.length > 0 || publicDefaultOtherGrants.length > 0));

    const db09Status: CheckStatus = db09HasFailure
      ? 'FAIL'
      : db09MissingEvidence.length > 0
        ? 'BLOCKED'
        : 'PASS';

    checks.push({
      id: 'DB-09',
      area: 'Roles, Ownership & PUBLIC Lockdown',
      status: db09Status,
      summary: `public.documents owner="${redactActor(docsOwner)}"; runtime roles=${rolesStatus === 'PASS' ? `${presentRuntimeRoles.length}/3` : 'BLOCKED'}; elevated runtime flags=${rolesStatus === 'PASS' ? badRuntimeRoleFlags.length : 'BLOCKED'}; runtime role memberships=${roleMembersStatus === 'PASS' ? runtimeMemberships.length : 'BLOCKED'}; PUBLIC CREATE on public=${schemaAclStatus === 'PASS' ? publicSchemaCreate : 'BLOCKED'}; PUBLIC table grants=${tableAclStatus === 'PASS' ? publicTableGrants.length : 'BLOCKED'}; PUBLIC sequence grants=${sequenceAclStatus === 'PASS' ? publicSequenceGrants.length : 'BLOCKED'}; PUBLIC default sequence grants=${defaultAclStatus === 'PASS' ? publicDefaultSequenceGrants.length : 'BLOCKED'}; PUBLIC default non-sequence grants=${defaultAclStatus === 'PASS' ? publicDefaultOtherGrants.length : 'BLOCKED'}${db09MissingEvidence.length > 0 ? `; incomplete=[${db09MissingEvidence.join(', ')}]` : ''}.`,
    });
    if (docsOwnerIsRuntime) {
      securityFindings.push(`public.documents is owned by runtime role "${redactActor(docsOwner)}" instead of a non-runtime owner.`);
    }
    if (publicSchemaCreate) {
      securityFindings.push('PUBLIC has CREATE privilege on schema public.');
    }
    if (publicTableGrants.length > 0) {
      securityFindings.push(
        `PUBLIC holds table grants on: ${publicTableGrants.map((g) => `${g.object_name} (${g.privileges})`).join('; ')}`
      );
    }
    if (publicSequenceGrants.length > 0) {
      securityFindings.push(
        `PUBLIC holds sequence grants on: ${publicSequenceGrants.map((g) => `${g.object_name} (${g.privileges})`).join('; ')}`
      );
    }
    if (publicDefaultSequenceGrants.length > 0) {
      securityFindings.push(
        `PUBLIC holds default (future-object) sequence grants in pg_default_acl: ${publicDefaultSequenceGrants.map((g) => `${redactActor(g.owner_role)} @ ${g.schema_name} (${g.privileges})`).join('; ')}`
      );
    }
    if (publicDefaultOtherGrants.length > 0) {
      securityFindings.push(
        `PUBLIC holds default (future-object) non-sequence grants in pg_default_acl: ${publicDefaultOtherGrants.map((g) => `${g.object_type} ${redactActor(g.owner_role)} @ ${g.schema_name} (${g.privileges})`).join('; ')}`
      );
    }
    if (badRuntimeRoleFlags.length > 0 || runtimeMemberships.length > 0) {
      securityFindings.push('One or more runtime roles hold elevated role flags or role memberships.');
    }
    if (rolesStatus === 'PASS' && presentRuntimeRoles.length < EXPECTED_RUNTIME_ROLES.length) {
      discrepancies.push(
        `Missing runtime roles: ${EXPECTED_RUNTIME_ROLES.filter((r) => !presentRuntimeRoles.includes(r)).join(', ')}.`
      );
    }
    if (db09MissingEvidence.length > 0) {
      blockers.push(`DB-09 security evidence incomplete/blocked: ${db09MissingEvidence.join(', ')}.`);
    }

    if (db09MissingEvidence.length > 0) {
      securityIncompleteReasons.push(`DB-09 evidence blocked/missing (${db09MissingEvidence.join(', ')})`);
    }
    if (triggersStatus !== 'PASS') {
      securityIncompleteReasons.push('trigger inspection blocked');
    }
    if (functionsStatus !== 'PASS') {
      securityIncompleteReasons.push('custom function / SECURITY DEFINER inspection blocked');
    }
    if (defaultAclStatus !== 'PASS') {
      securityIncompleteReasons.push('pg_default_acl inspection blocked');
    }
    if (dbOwnerStatus !== 'PASS') {
      securityIncompleteReasons.push(`database ownership/attributes check ${dbOwnerStatus}`);
    }
    if (sequenceStatus !== 'PASS') {
      securityIncompleteReasons.push('sequence inventory inspection blocked');
    }

    // schema_migrations ledger check
    const recordedVersions = ledgerRows.map((r) => r.version);
    const missing005Versions = ['001', '002', '003', '004', '005'].filter(
      (v) => !recordedVersions.includes(v)
    );
    let ledgerFinalStatus: CheckStatus = ledgerRowStatus;
    if (ledgerRowStatus === 'PASS' && missing005Versions.length > 0) {
      ledgerFinalStatus = 'FAIL';
      discrepancies.push(`schema_migrations missing versions: ${missing005Versions.join(', ')}.`);
    }
    checks.push({
      id: 'DB-10',
      area: 'schema_migrations Ledger & History',
      status: ledgerFinalStatus,
      summary: `${ledgerRowNote} Columns=[${ledgerColumns.join(', ') || 'none'}]. Versions=[${recordedVersions.join(', ') || 'unreadable'}].`,
    });
  } catch (err) {
    const errMsg =
      err instanceof PostgresConfigurationError
        ? sanitizeError(err)
        : `Live PostgreSQL inspection failed: ${sanitizeError(err)}`;
    checks.push({
      id: 'DB-CONN',
      area: 'Live PostgreSQL Connection & Inspection',
      status: 'BLOCKED',
      summary: errMsg,
    });
    blockers.push(`Live database catalog inspection could not run: ${errMsg}`);
  } finally {
    if (adapter) {
      await adapter.close();
    }
  }

  if (rollbackWarnings.length > 0) {
    checks.push({
      id: 'DB-RB',
      area: 'Transaction Rollback & Connection Hygiene',
      status: 'BLOCKED',
      summary: `Observed ${rollbackWarnings.length} rollback failure(s); affected client(s) discarded via release(err).`,
    });
    blockers.push(`Transaction rollback failure(s) observed: ${rollbackWarnings.join('; ')}`);
  }

  const counts = {
    PASS: checks.filter((c) => c.status === 'PASS').length,
    FAIL: checks.filter((c) => c.status === 'FAIL').length,
    PENDING: checks.filter((c) => c.status === 'PENDING').length,
    BLOCKED: checks.filter((c) => c.status === 'BLOCKED').length,
  };
  const goDecision: 'GO' | 'NO-GO' =
    counts.FAIL === 0 && counts.BLOCKED === 0 && counts.PENDING === 0 ? 'GO' : 'NO-GO';

  const lines: string[] = [];
  lines.push('# VERIQ — Phase 0 Automated Database Diagnostic Report (Redacted)');
  lines.push(`Generated At: ${new Date().toISOString()}`);
  lines.push('');
  lines.push('## 1. Executive Summary');
  lines.push(
    `- **Summary Counts**: PASS=${counts.PASS} | FAIL=${counts.FAIL} | PENDING=${counts.PENDING} | BLOCKED=${counts.BLOCKED}`
  );
  lines.push(`- **Overall Phase 0 / Migration 006 Readiness**: **${goDecision}**`);
  lines.push('');
  lines.push('| Check ID | Area | Status | Summary |');
  lines.push('|---|---|---|---|');
  for (const c of checks) {
    lines.push(`| ${c.id} | ${c.area} | **${c.status}** | ${c.summary.replace(/\|/g, '/')} |`);
  }

  lines.push('');
  lines.push('## 2. Database Inventory');
  if (!identity) {
    lines.push('- **Live Inventory**: **BLOCKED** (no active database session).');
  } else {
    lines.push(
      `- **Identity**: database=\`${identity.db}\`, exec_user=\`${redactActor(identity.execUser)}\`, pg_version=\`${identity.serverVersion}\` (${identity.serverVersionNum}), search_path=\`${identity.searchPath}\`, is_recovery=${identity.isRecovery}`
    );
    lines.push(
      `- **Extensions (${extensions.length})**: ${extensions.map((e) => `${e.extname}@${e.extversion} (${e.schema_name})`).join(', ') || 'none'}`
    );
    lines.push(
      `- **Schemas (${schemas.length})**: ${schemas.map((s) => `${s.schema_name} (owner=${redactActor(s.schema_owner)})`).join(', ') || 'none'}`
    );
    lines.push(`- **Tables / Views (${tables.length})**:`);
    for (const t of tables) {
      const colInfo = colSummaries.find((c) => c.table_name === `${t.schema_name}.${t.table_name}`);
      lines.push(
        `  - \`${t.schema_name}.${t.table_name}\` (kind=${t.relkind}, owner=${redactActor(t.owner_role)}, cols=${colInfo?.column_count ?? 0}, generated=${colInfo?.generated_cols ?? 0}, approx_rows=${t.approx_live_tuples ?? 0})`
      );
    }
    lines.push(`- **Indexes (${indexes.length})**: invalid=${indexes.filter((i) => !i.is_valid).length}, unready=${indexes.filter((i) => !i.is_ready).length}`);
    lines.push(
      `- **Triggers (${triggers.length})**: ${triggers.map((t) => `${t.table_name}.${t.trigger_name} -> ${t.trigger_function} (secdef=${t.is_security_definer})`).join('; ') || 'none'}`
    );
    lines.push(
      `- **Custom Functions (${functions.length})**: ${functions.map((f) => {
        const hasSearchPath = Array.isArray(f.proconfig) && f.proconfig.some((c) => /^\s*search_path\s*=/i.test(String(c)));
        const acls = Array.isArray(f.execute_acls) ? f.execute_acls.map((a) => redactActor(a)).join(', ') : 'NOT_VISIBLE';
        return `${f.schema_name}.${f.function_name}(${f.identity_args}) [secdef=${f.is_security_definer}, public_exec=${f.public_has_execute}, search_path_pinned=${hasSearchPath}, execute_acls=[${acls}]]`;
      }).join('; ') || 'none'}`
    );
    lines.push(`- **pg_default_acl entries**: ${defaultAclsCount}`);
    if (ledgerRows.length > 0) {
      lines.push('- **schema_migrations Rows**:');
      for (const row of ledgerRows) {
        lines.push(
          `  - version=\`${row.version}\`, filename=\`${row.filename ?? ''}\`, applied_by=\`${redactActor(row.applied_by)}\``
        );
      }
    } else {
      lines.push(`- **schema_migrations Rows**: ${ledgerRowStatus} — ${ledgerRowNote}`);
    }

    lines.push('');
    lines.push('### 2.1 Database Ownership');
    if (dbOwner) {
      lines.push(
        `- **Database**: \`${dbOwner.database_name}\` | **Owner**: \`${redactActor(dbOwner.owner_role)}\` | **Owner Attributes Visible**: ${dbOwner.owner_attrs_visible}`
      );
      if (dbOwner.owner_attrs_visible) {
        lines.push(
          `- **Owner Role Attributes**: \`rolsuper=${dbOwner.owner_is_super}\`, \`rolcreaterole=${dbOwner.owner_createrole}\`, \`rolcreatedb=${dbOwner.owner_createdb}\`, \`rolreplication=${dbOwner.owner_replication}\`, \`rolinherit=${dbOwner.owner_inherit}\`, \`rolcanlogin=${dbOwner.owner_can_login}\`, \`rolbypassrls=${dbOwner.owner_bypassrls}\``
        );
      } else {
        lines.push('- **Owner Role Attributes**: `NOT_VISIBLE` (pg_roles lookup returned no row for owner OID).');
      }
    } else {
      lines.push(`- **Database Ownership**: **${dbOwnerStatus}** — ${dbOwnerNote}`);
    }

    lines.push('');
    lines.push('### 2.2 Non-System Role Attributes');
    lines.push('_Note: Role attributes are distinct from object-level GRANT/REVOKE privileges. No password hashes or verifiers are queried._');
    if (rolesStatus !== 'PASS') {
      lines.push(`- **${rolesStatus}**: ${rolesNote}`);
    } else if (roles.length === 0) {
      lines.push('- No non-system roles visible.');
    } else {
      lines.push('| Role | rolsuper | rolcreaterole | rolcreatedb | rolreplication | rolinherit | rolcanlogin | rolbypassrls |');
      lines.push('|---|---|---|---|---|---|---|---|');
      for (const r of roles) {
        lines.push(
          `| ${redactActor(r.rolname)} | ${r.rolsuper} | ${r.rolcreaterole} | ${r.rolcreatedb} | ${r.rolreplication} | ${r.rolinherit} | ${r.rolcanlogin} | ${r.rolbypassrls} |`
        );
      }
    }

    lines.push('');
    lines.push('### 2.3 Role Memberships');
    if (roleMembersStatus !== 'PASS') {
      lines.push(`- **${roleMembersStatus}**: ${roleMembersNote}`);
    } else if (roleMembers.length === 0) {
      lines.push('- No non-system role memberships observed.');
    } else {
      lines.push('| Granted Role | Member Role | admin_option | inherit_option | set_option |');
      lines.push('|---|---|---|---|---|');
      for (const m of roleMembers) {
        lines.push(
          `| ${redactActor(m.granted_role)} | ${redactActor(m.member_role)} | ${m.admin_option} | ${m.inherit_option} | ${m.set_option} |`
        );
      }
    }

    lines.push('');
    lines.push('### 2.4 Sequence Inventory');
    lines.push('_Metadata only from `pg_catalog.pg_sequence` (never calls `nextval()`, `setval()`, `currval()`, or `lastval()`)._');
    if (sequenceStatus !== 'PASS') {
      lines.push(`- **${sequenceStatus}**: ${sequenceNote}`);
    } else if (sequences.length === 0) {
      lines.push('- No sequences found in non-system schemas.');
    } else {
      lines.push('| Schema | Sequence | Owner | Data Type | Start | Min | Max | Increment | Cycle | Cache |');
      lines.push('|---|---|---|---|---|---|---|---|---|---|');
      for (const s of sequences) {
        lines.push(
          `| ${s.schema_name} | ${s.sequence_name} | ${redactActor(s.owner_role)} | ${s.data_type} | ${s.start_value} | ${s.min_value} | ${s.max_value} | ${s.increment_by} | ${s.is_cycle} | ${s.cache_size} |`
        );
      }
    }

    lines.push('');
    lines.push('### 2.5 Individual ACL Matrix (Tables, Sequences & Schemas)');
    lines.push('_Direct ACL entries vs synthesized owner defaults (`owner_default`) and locked-down empty ACLs (`empty_acl_owner_only`). Effective access may also depend on role inheritance, ownership, or RLS and is not inferred beyond catalog evidence._');
    const allAclEntries = [...detailedSchemaAcls, ...detailedTableAcls, ...detailedSequenceAcls];
    lines.push(`- **Inspection Status**: schema=[${schemaAclNote}] | table/view=[${tableAclNote}] | sequence=[${sequenceAclNote}]`);
    if (allAclEntries.length === 0) {
      lines.push('- No ACL entries visible.');
    } else {
      lines.push('| Object Type | Schema | Object Name | Owner | Grantee | Grantor | Privilege | Grantable | Source |');
      lines.push('|---|---|---|---|---|---|---|---|---|');
      for (const a of allAclEntries) {
        lines.push(
          `| ${a.object_type} | ${a.schema_name} | ${a.object_name} | ${redactActor(a.owner_role)} | ${redactActor(a.grantee)} | ${redactActor(a.grantor)} | ${a.privilege_type} | ${a.is_grantable} | ${a.grant_source} |`
        );
      }
    }

    lines.push('');
    lines.push('### 2.6 Default Privileges (Future Objects Only)');
    lines.push('_Applies ONLY to future objects created by the listed owner role in the specified schema (or globally for `ALL_SCHEMAS` / `defaclnamespace = 0`). PostgreSQL built-in defaults (such as implicit `EXECUTE` to `PUBLIC` on newly created functions when no `ALTER DEFAULT PRIVILEGES` row exists) are not enumerated in `pg_default_acl` and are evaluated separately on existing functions in `DB-07`._');
    if (defaultAclNote.startsWith('BLOCKED')) {
      lines.push(`- **${defaultAclNote}**`);
    } else if (defaultAclRows.length === 0) {
      lines.push('- No `pg_default_acl` rules configured.');
    } else {
      lines.push('| Owner Role | Schema | Object Type | Grantee | Grantor | Privilege | Grantable |');
      lines.push('|---|---|---|---|---|---|---|');
      for (const d of defaultAclRows) {
        lines.push(
          `| ${redactActor(d.owner_role)} | ${d.schema_name} | ${d.object_type} | ${redactActor(d.grantee)} | ${redactActor(d.grantor)} | ${d.privilege_type} | ${d.is_grantable} |`
        );
      }
    }
  }

  lines.push('');
  lines.push('## 3. Conflicts and Discrepancies');
  if (discrepancies.length === 0 && identity) {
    lines.push('- No schema/naming/ledger discrepancies detected.');
  } else if (discrepancies.length === 0) {
    lines.push('- **BLOCKED**: Live discrepancies (including 13-vs-9 tables and crawl_workers vs crawler_workers) cannot be verified until connected.');
  } else {
    for (const d of discrepancies) lines.push(`- ${d}`);
  }
  if (workerFkDeps.length > 0) {
    lines.push('- **Worker Table Constraints**:');
    for (const dep of workerFkDeps) {
      lines.push(`  - \`${dep.source_table}\` (${dep.conname}) -> \`${dep.referenced_table}\`: ${dep.definition}`);
    }
  }

  lines.push('');
  lines.push('## 4. Missing Migration Specifications (Phase 2.3C / Migration 006)');
  lines.push('- **006 Migration File**: ' + (repoState.has006 ? repoState.matching006.join(', ') : 'MISSING (`db/migrations/006_*.sql` absent).'));
  lines.push(`- **Target 2.3C Tables (5)**: ${EXPECTED_006_TABLES.join(', ')} (78 columns / 61 constraints DDL MISSING).`);
  lines.push('- **Target 2.3C Indexes (14)**: Exact names, columns, and partial predicates MISSING.');
  lines.push('- **Target 2.3C Triggers (8) & Guard/History Functions (4)**: Exact trigger names and PL/pgSQL bodies MISSING.');
  lines.push(`- **Target 2.3C SECURITY DEFINER RPCs (9)**: ${EXPECTED_006_RPCS.join(', ')} (signatures recovered; parameter names, RETURNS schemas, and SQL bodies MISSING).`);

  lines.push('');
  lines.push('## 5. Security Findings');
  if (!identity) {
    lines.push(`- **BLOCKED**: Live privilege/ACL audit could not run without verified ${DIAG_DSN_ENV} and explicit non-production confirmation.`);
  } else if (
    securityFindings.length === 0 &&
    securityIncompleteReasons.length === 0 &&
    rollbackWarnings.length === 0
  ) {
    lines.push('- No live privilege escalation, PUBLIC grant leak, or runtime ownership violations detected across verified checks.');
  } else {
    for (const s of securityFindings) lines.push(`- **FAIL**: ${s}`);
    if (securityIncompleteReasons.length > 0) {
      lines.push(
        `- **BLOCKED**: Security posture cannot be declared clean because required evidence is incomplete/blocked: ${securityIncompleteReasons.join('; ')}.`
      );
    }
  }
  if (rollbackWarnings.length > 0) {
    for (const w of rollbackWarnings) lines.push(`- **BLOCKED (Connection Hygiene)**: ${w}`);
  }

  lines.push('');
  lines.push('## 6. Exact Remaining Blockers');
  for (const b of blockers) lines.push(`- ${b}`);

  lines.push('');
  lines.push('## 7. Final GO / NO-GO Recommendation');
  lines.push(`- **Recommendation: ${goDecision}**`);
  lines.push(
    goDecision === 'GO'
      ? '- All Phase 0 checks passed without blockers.'
      : '- Do NOT proceed to Migration 006 authoring or execution until every FAIL, PENDING, and BLOCKED item above is resolved.'
  );

  return { markdown: redactDiagnosticText(lines.join('\n')), goDecision };
}

const isEntryPoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntryPoint) {
  runPhase0Diagnostic({ cliArgs: process.argv.slice(2) })
    .then(({ markdown }) => {
      console.log(markdown);
    })
    .catch((err) => {
      console.error('Phase 0 diagnostic failed:', sanitizeError(err));
      process.exitCode = 1;
    });
}
