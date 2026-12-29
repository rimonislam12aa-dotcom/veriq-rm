import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  HISTORY_DEFAULT_REQUIRED_DB_ROLE,
  assertHistoryRuntimeDsnRole,
  resolveHistoryPostgresConnectionString,
  resolveHistoryRequiredDbRole,
} from '../server/historyStore.js';
import { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import {
  formatSafeHistoryDbTargetSummary,
  inspectHistoryDbTarget,
  type HistoryDbTargetDiagnostics,
} from '../server/services/historyDbDiagnostics.js';
import { classifyHistoryPersistenceError } from '../server/services/historyPersistence.js';

export const AUTH_DIAG_CONFIRM_ENV = 'VERIQ_AUTH_DIAG_CONFIRM';
export const AUTH_DIAG_CONFIRM_VALUE = 'READ_ONLY_AUTH_CHECK';
export const AUTH_DIAG_QUERY = 'SELECT current_user, current_database();';

export interface AuthDiagAdapterLike {
  readOnlyQuery: <T = Record<string, unknown>>(
    text: string
  ) => Promise<{ rows: T[] }>;
  close: () => Promise<void>;
}

export interface HistoryAuthDiagnosticResult {
  mode: 'dry_run' | 'connect';
  diagnostics: HistoryDbTargetDiagnostics;
  summary: string;
  authOk: boolean | null;
  expectedUser: string;
  currentUser: string | null;
  currentDatabase: string | null;
  errorCode: string | null;
  errorCategory: string | null;
}

export function parseAuthDiagCliArgs(argv: string[]): { connect: boolean } {
  if (argv.length === 0) return { connect: false };
  if (argv.length === 1 && argv[0] === '--connect') return { connect: true };
  if (argv.length === 1 && argv[0] === '--dry-run') return { connect: false };
  throw new Error('Unrecognized CLI argument (only optional --dry-run or --connect is permitted).');
}

/**
 * Runs a strictly read-only authentication diagnostic mirroring the exact
 * connection resolution path used by PostgresBackgroundJobStore and HistoryPostgresStore:
 *   resolveHistoryPostgresConnectionString(env) + assertHistoryRuntimeDsnRole(dsn, env)
 *   + new PostgresNodeAdapter({ connectionString: dsn, env }).
 *
 * When connect=false (default), opens ZERO network connections.
 * When connect=true, requires VERIQ_AUTH_DIAG_CONFIRM=READ_ONLY_AUTH_CHECK and executes
 * strictly: SELECT current_user, current_database(); inside BEGIN READ ONLY.
 */
export async function runHistoryAuthDiagnostic(options?: {
  env?: NodeJS.ProcessEnv;
  connect?: boolean;
  createAdapter?: (dsn: string, env: NodeJS.ProcessEnv) => AuthDiagAdapterLike;
}): Promise<HistoryAuthDiagnosticResult> {
  const env = options?.env ?? process.env;
  const connect = options?.connect === true;
  const diagnostics = inspectHistoryDbTarget(env);

  let expectedUser = HISTORY_DEFAULT_REQUIRED_DB_ROLE;
  try {
    expectedUser = resolveHistoryRequiredDbRole(env) || HISTORY_DEFAULT_REQUIRED_DB_ROLE;
  } catch {
    return {
      mode: connect ? 'connect' : 'dry_run',
      diagnostics,
      summary: formatSafeHistoryDbTargetSummary(diagnostics, connect ? false : undefined),
      authOk: connect ? false : null,
      expectedUser: HISTORY_DEFAULT_REQUIRED_DB_ROLE,
      currentUser: null,
      currentDatabase: null,
      errorCode: 'INVALID_REQUIRED_ROLE',
      errorCategory: 'auth_failed',
    };
  }

  if (!connect) {
    return {
      mode: 'dry_run',
      diagnostics,
      summary: formatSafeHistoryDbTargetSummary(diagnostics),
      authOk: null,
      expectedUser,
      currentUser: null,
      currentDatabase: null,
      errorCode: null,
      errorCategory: null,
    };
  }

  const confirm = (env[AUTH_DIAG_CONFIRM_ENV] ?? '').trim();
  if (confirm !== AUTH_DIAG_CONFIRM_VALUE) {
    return {
      mode: 'connect',
      diagnostics,
      summary: formatSafeHistoryDbTargetSummary(diagnostics, false),
      authOk: false,
      expectedUser,
      currentUser: null,
      currentDatabase: null,
      errorCode: 'CONFIRMATION_REQUIRED',
      errorCategory: 'not_configured',
    };
  }

  let dsn: string | null = null;
  try {
    dsn = resolveHistoryPostgresConnectionString(env);
  } catch {
    return {
      mode: 'connect',
      diagnostics,
      summary: formatSafeHistoryDbTargetSummary(diagnostics, false),
      authOk: false,
      expectedUser,
      currentUser: null,
      currentDatabase: null,
      errorCode: 'INVALID_CONNECTION_CONFIG',
      errorCategory: 'not_configured',
    };
  }

  if (!dsn || dsn.includes('CHANGE_ME')) {
    return {
      mode: 'connect',
      diagnostics,
      summary: formatSafeHistoryDbTargetSummary(diagnostics, false),
      authOk: false,
      expectedUser,
      currentUser: null,
      currentDatabase: null,
      errorCode: 'DATABASE_NOT_CONFIGURED',
      errorCategory: 'not_configured',
    };
  }

  try {
    assertHistoryRuntimeDsnRole(dsn, env);
  } catch {
    return {
      mode: 'connect',
      diagnostics,
      summary: formatSafeHistoryDbTargetSummary(diagnostics, false),
      authOk: false,
      expectedUser,
      currentUser: null,
      currentDatabase: null,
      errorCode: 'ROLE_GUARD_REJECTED',
      errorCategory: 'auth_failed',
    };
  }

  const adapter = options?.createAdapter
    ? options.createAdapter(dsn, env)
    : (new PostgresNodeAdapter({ connectionString: dsn, env }) as unknown as AuthDiagAdapterLike);

  try {
    const res = await adapter.readOnlyQuery<{ current_user?: unknown; current_database?: unknown }>(
      AUTH_DIAG_QUERY
    );
    const row = res.rows[0] ?? {};
    const currentUser =
      typeof row.current_user === 'string' && row.current_user.trim()
        ? row.current_user.trim()
        : null;
    const currentDatabase =
      typeof row.current_database === 'string' && row.current_database.trim()
        ? row.current_database.trim()
        : null;

    if (currentUser !== expectedUser) {
      return {
        mode: 'connect',
        diagnostics,
        summary: formatSafeHistoryDbTargetSummary(diagnostics, false),
        authOk: false,
        expectedUser,
        currentUser,
        currentDatabase,
        errorCode: 'ROLE_IDENTITY_MISMATCH',
        errorCategory: 'auth_failed',
      };
    }

    return {
      mode: 'connect',
      diagnostics,
      summary: formatSafeHistoryDbTargetSummary(diagnostics, true),
      authOk: true,
      expectedUser,
      currentUser,
      currentDatabase,
      errorCode: null,
      errorCategory: null,
    };
  } catch (err) {
    const classified = classifyHistoryPersistenceError(err);
    return {
      mode: 'connect',
      diagnostics,
      summary: formatSafeHistoryDbTargetSummary(diagnostics, false),
      authOk: false,
      expectedUser,
      currentUser: null,
      currentDatabase: null,
      errorCode: classified.diagnosticCode,
      errorCategory: classified.category,
    };
  } finally {
    await adapter.close();
  }
}

async function main(): Promise<void> {
  const { connect } = parseAuthDiagCliArgs(process.argv.slice(2));
  const result = await runHistoryAuthDiagnostic({ connect });
  console.log(result.summary);
  if (result.mode === 'dry_run') {
    console.log(
      'Mode: dry_run (zero connections opened). To run read-only SELECT current_user, current_database(); set VERIQ_AUTH_DIAG_CONFIRM=READ_ONLY_AUTH_CHECK and pass --connect.'
    );
    return;
  }
  if (result.authOk) {
    console.log(
      `Read-only authentication PASS (expected_user=${result.expectedUser}, current_user=${result.currentUser ?? 'unknown'}, current_database=${result.currentDatabase ?? 'unknown'}).`
    );
    return;
  }
  console.error(
    `Read-only authentication FAIL (category=${result.errorCategory ?? 'unknown'}, code=${result.errorCode ?? 'unknown'}, expected_user=${result.expectedUser}, actual_user=${result.currentUser ?? 'none'}, current_database=${result.currentDatabase ?? 'none'}).`
  );
  process.exitCode = 1;
}

const isEntrypoint =
  Boolean(process.argv[1]) &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  main().catch((err: unknown) => {
    console.error(err instanceof Error ? err.message : 'Diagnostic failed.');
    process.exit(1);
  });
}
