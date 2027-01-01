import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  MigrationExecutionError,
  REQUIRED_VERSIONS,
  discoverMigrations,
  runMigrations,
  runStaticMigrationChecks,
} from '../scripts/run-migrations.js';
import { PostgresNodeAdapter } from '../server/postgresAdapter.js';

const MIGRATION_019_PATH = path.resolve(
  process.cwd(),
  'db/migrations/019_api_gateway_security_hardening.sql'
);

function readMigration019(): string {
  return fs.readFileSync(MIGRATION_019_PATH, 'utf8');
}

function assertBalancedSql(sql: string, label: string): void {
  let parenDepth = 0;
  let inSingleQuote = false;
  let inLineComment = false;
  let inDollarQuote = false;

  for (let i = 0; i < sql.length; i += 1) {
    const ch = sql[i];
    const next = sql[i + 1];

    if (inLineComment) {
      if (ch === '\n') inLineComment = false;
      continue;
    }
    if (!inSingleQuote && ch === '-' && next === '-') {
      inLineComment = true;
      i += 1;
      continue;
    }
    if (!inSingleQuote && ch === '$' && next === '$') {
      inDollarQuote = !inDollarQuote;
      i += 1;
      continue;
    }
    if (ch === "'") {
      if (inSingleQuote && next === "'") {
        i += 1;
      } else {
        inSingleQuote = !inSingleQuote;
      }
      continue;
    }
    if (inSingleQuote) continue;
    if (ch === '(') parenDepth += 1;
    if (ch === ')') parenDepth -= 1;
    assert.ok(parenDepth >= 0, `${label}: unexpected closing parenthesis at index ${i}`);
  }

  assert.equal(inSingleQuote, false, `${label}: unclosed single-quoted literal`);
  assert.equal(inDollarQuote, false, `${label}: unclosed $$ dollar-quoted block`);
  assert.equal(parenDepth, 0, `${label}: unbalanced parentheses`);
}

describe('Migration 019: Deep PG18 & Neon Security Review', () => {
  it('discovers 019 without disturbing 001..018 or reserved 014 and passes static runner checks on all 18 migrations', () => {
    const discovered = discoverMigrations();
    const versions = discovered.map((m) => m.version);

    assert.equal(versions.includes('014'), false, 'Migration 014 must remain reserved');
    assert.equal(
      discovered.find((m) => m.version === '018')?.filename,
      '018_restore_organization_quota_columns.sql'
    );
    assert.equal(
      discovered.find((m) => m.version === '019')?.filename,
      '019_api_gateway_security_hardening.sql'
    );
    assert.deepEqual([...REQUIRED_VERSIONS], versions);

    const staticChecks = runStaticMigrationChecks(discovered);
    assert.equal(staticChecks.length, 18);
    for (const check of staticChecks) {
      assert.equal(
        check.passed,
        true,
        `Static check failed for ${check.filename}: ${check.issues.join('; ')}`
      );
    }
  });

  it('uses balanced pure transactional PostgreSQL 16/17/18 SQL with zero destructive DDL, password resets, or psql meta-commands', () => {
    const sql = readMigration019();
    assertBalancedSql(sql, '019_api_gateway_security_hardening.sql');

    assert.match(sql, /^\s*BEGIN\s*;/im);
    assert.match(sql, /^\s*COMMIT\s*;/im);
    assert.match(
      sql,
      /pg_catalog\.pg_advisory_xact_lock\(\s*pg_catalog\.hashtextextended\('veriq_schema_migrations',\s*0\)\s*\)/is
    );
    assert.match(sql, /SET LOCAL lock_timeout = '5s';/);
    assert.match(sql, /SET LOCAL statement_timeout = '60s';/);
    assert.match(sql, /SET LOCAL standard_conforming_strings = on;/);

    // Forbidden tokens / patterns
    assert.doesNotMatch(sql, /^\s*\\[a-z]/im, 'Must not contain psql meta-commands');
    assert.doesNotMatch(sql, /\bDROP\s+ROLE\b/i);
    assert.doesNotMatch(sql, /\bDROP\s+TABLE\b/i);
    assert.doesNotMatch(sql, /\bDROP\s+SCHEMA\b/i);
    assert.doesNotMatch(sql, /\bTRUNCATE\b/i);
    assert.doesNotMatch(sql, /\bCREATE\s+ROLE\b/i);
    assert.doesNotMatch(sql, /\bOWNER\s+TO\b/i);
    assert.doesNotMatch(sql, /\bALTER\s+ROLE\b[^;]*\bPASSWORD\b/i);
    assert.doesNotMatch(sql, /\bRESET\s+PASSWORD\b/i);
    assert.doesNotMatch(sql, /has_table_privilege\([^)]*'MAINTAIN'/i, 'Avoid PG17-only privilege string; use aclexplode');
    assert.doesNotMatch(sql, /pg_has_role\([^)]*'ADMIN'/i, "pg_has_role does not accept 'ADMIN' privilege argument");

    const dollarOpenCount = (sql.match(/DO\s+\$\$/g) ?? []).length;
    const dollarCloseCount = (sql.match(/\$\$;/g) ?? []).length;
    assert.equal(dollarOpenCount, 2, 'Expected exactly 2 DO $$ blocks (preflight + hardening)');
    assert.equal(dollarCloseCount, dollarOpenCount, 'DO $$ blocks must be cleanly terminated');
  });

  it('A/B: distinguishes pg_proc prokind (f/w/p/a + zero-arg aggregate) and covers foreign tables and standalone types', () => {
    const sql = readMigration019();

    // A. pg_proc prokind dispatch
    assert.match(sql, /p\.prokind = 'a' AND p\.pronargs = 0 THEN '\*'/);
    assert.match(sql, /pg_catalog\.pg_get_function_identity_arguments\(p\.oid\)/);
    assert.match(sql, /REVOKE ALL PRIVILEGES ON PROCEDURE %s FROM veriq_api_gateway/);
    assert.match(sql, /REVOKE ALL PRIVILEGES ON AGGREGATE %s FROM veriq_api_gateway/);
    assert.match(sql, /REVOKE ALL PRIVILEGES ON FUNCTION %s FROM veriq_api_gateway/);
    assert.match(sql, /unsupported pg_proc\.prokind/i);

    // B. pg_class coverage including foreign tables (f) and sequences (S)
    assert.match(sql, /c\.relkind IN \('r', 'p', 'v', 'm', 'f', 'S'\)/);
    assert.match(sql, /REVOKE ALL PRIVILEGES ON FOREIGN TABLE public\.%I FROM veriq_api_gateway/);
    assert.match(sql, /REVOKE ALL PRIVILEGES \(%I\) ON FOREIGN TABLE public\.%I FROM veriq_api_gateway/);
    assert.match(sql, /REVOKE ALL PRIVILEGES ON SEQUENCE public\.%I FROM veriq_api_gateway/);
    assert.match(sql, /acldefault\(CASE WHEN c\.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END/);
    assert.match(sql, /pg_catalog\.has_sequence_privilege\(/);

    // Standalone pg_type grants (typrelid = 0)
    assert.match(sql, /t\.typrelid = 0/);
    assert.match(sql, /acldefault\('T',\s*t\.typowner\)/);
    assert.match(sql, /REVOKE ALL PRIVILEGES ON TYPE %I\.%I FROM veriq_api_gateway/);
  });

  it('C/D/E: checks Neon neondb_owner authority pre-flight, preserves exact 9-table matrix, blocks effective escalation, and avoids over-revoking PUBLIC', () => {
    const sql = readMigration019();

    // E. Neon / PG16+ pre-mutation authority checks
    assert.match(sql, /current_setting\('server_version'\)/);
    assert.match(sql, /current_setting\('neon\.project_id',\s*true\)/);
    assert.match(sql, /current_setting\('neon\.branch_id',\s*true\)/);
    assert.match(sql, /lacks CREATEROLE \+ ADMIN OPTION on veriq_api_gateway/i);
    assert.match(sql, /am\.admin_option/);
    assert.match(sql, /pg_catalog\.pg_has_role\(v_caller_oid,\s*am\.member,\s*'USAGE'\)/);
    assert.match(sql, /holds elevated flag\(s\)/i);
    assert.match(sql, /lacks authority to revoke/i);

    // Conditional NOSUPERUSER / NOREPLICATION / NOBYPASSRLS
    assert.match(sql, /v_alter_opts := 'LOGIN NOINHERIT NOCREATEDB NOCREATEROLE';/);
    assert.match(sql, /IF v_rolsuper THEN\s+v_alter_opts := v_alter_opts \|\| ' NOSUPERUSER';/is);
    assert.match(sql, /IF v_rolrepl THEN\s+v_alter_opts := v_alter_opts \|\| ' NOREPLICATION';/is);
    assert.match(sql, /IF v_rolbypassrls THEN\s+v_alter_opts := v_alter_opts \|\| ' NOBYPASSRLS';/is);

    // D. pg_default_acl, GRANT OPTION (is_grantable), REFERENCES, TRIGGER, dynamic non-gateway scan
    assert.match(sql, /pg_catalog\.pg_default_acl/);
    assert.match(sql, /a\.is_grantable/);
    assert.match(sql, /'REFERENCES'/);
    assert.match(sql, /'TRIGGER'/);
    assert.match(sql, /att\.attname <> 'last_used_at'/);
    assert.match(sql, /non-gateway public object\(s\)/i);

    // C. Must NOT silently revoke PUBLIC on DB or unrelated crawler/chat tables
    assert.doesNotMatch(sql, /REVOKE\s+[^;]*\bON\s+DATABASE\b[^;]*FROM\s+PUBLIC\b/i);
    assert.doesNotMatch(sql, /'public\.crawl_domains'/);
    assert.doesNotMatch(sql, /'public\.documents'/);
    assert.doesNotMatch(sql, /'public\.chat_threads'/);

    // Exact 9-table matrix + zero sibling role changes
    assert.match(sql, /GRANT UPDATE \(last_used_at\) ON TABLE public\.api_credentials TO veriq_api_gateway;/);
    assert.match(sql, /GRANT SELECT, INSERT ON TABLE\s+public\.api_usage_events\s+TO veriq_api_gateway;/is);
    assert.doesNotMatch(sql, /\b(?:GRANT|REVOKE)\b[^;]*\bTO\s+(?:veriq_api_control_plane|veriq_api_history|veriq_api_ro|veriq_crawler_rw|veriq_backup_ro|neondb_owner)\b/i);
    assert.doesNotMatch(sql, /\b(?:GRANT|REVOKE)\b[^;]*\bFROM\s+(?:veriq_api_control_plane|veriq_api_history|veriq_api_ro|veriq_crawler_rw|veriq_backup_ro|neondb_owner)\b/i);
  });

  it('G: ends with a NULL-safe, missing-object-safe 20-check PASS/FAIL report plus 4 INFO diagnostics', () => {
    const sql = readMigration019();
    const commitIdx = sql.indexOf('COMMIT;');
    assert.ok(commitIdx > 0);
    const trailingReport = sql.slice(commitIdx + 'COMMIT;'.length);

    assert.match(trailingReport, /WITH gw_role AS \(/);
    assert.match(trailingReport, /m\.present_gateway_tables = 9/);
    assert.match(trailingReport, /COUNT\(\*\) FILTER \(WHERE ord < 50\) = 20/);
    assert.match(trailingReport, /COALESCE\(bool_and\(status = 'PASS'\) FILTER \(WHERE ord < 50\), false\)/);
    assert.match(trailingReport, /'effective DB TEMPORARY via PUBLIC \(not revoked\)'/);
    assert.match(trailingReport, /'reverse memberships \(roles granted veriq_api_gateway\)'/);
    assert.match(trailingReport, /'PUBLIC grants on unrelated public relations \(not revoked\)'/);
    assert.match(trailingReport, /'PUBLIC EXECUTE routines \/ SECURITY DEFINER count in public'/);
    assert.match(trailingReport, /'overall_compliance'/);
    const trailingCodeOnly = trailingReport
      .replace(/--[^\n]*/g, '')
      .replace(/'(?:''|[^'])*'/g, "''");
    assert.doesNotMatch(
      trailingCodeOnly,
      /\b(?:INSERT\s+INTO|UPDATE\b|DELETE\s+FROM|ALTER\s+ROLE|GRANT\b|REVOKE\b|CREATE\s+TABLE)\b/i,
      'Trailing verification query must be strictly read-only'
    );
  });

  it('F: applies via runMigrations when pending, skips idempotently on rerun, and rolls back cleanly on error', async () => {
    const appliedVersions = new Set<string>([
      '001', '002', '003', '004', '005', '006', '007', '008', '009',
      '010', '011', '012', '013', '015', '016', '017', '018',
    ]);
    let shouldFail019 = false;
    const executedSql: string[] = [];

    const adapter = new PostgresNodeAdapter({
      connectionString: 'postgresql://neondb_owner:DummyPass123@127.0.0.1:5432/veriq_test?sslmode=verify-full',
      nodeEnv: 'test',
    });
    const pool = adapter.getPool();
    const origConnect = pool.connect;

    (pool as unknown as { connect: () => Promise<unknown> }).connect = async () => ({
      query: async (sql: string) => {
        executedSql.push(sql);
        if (sql.includes('current_database()') && !sql.includes('INSERT INTO public.schema_migrations')) {
          return {
            rows: [{
              db_name: 'veriq_test',
              schema_name: 'public',
              db_user: 'neondb_owner',
              neon_project_id: 'proj_test',
              neon_branch_id: 'br_test',
            }],
            rowCount: 1,
          };
        }
        if (sql.includes("to_regclass('public.schema_migrations')") && !sql.includes('INSERT')) {
          return { rows: [{ tbl: 'public.schema_migrations' }], rowCount: 1 };
        }
        if (sql.includes('SELECT version FROM public.schema_migrations')) {
          return {
            rows: Array.from(appliedVersions).sort().map((version) => ({ version })),
            rowCount: appliedVersions.size,
          };
        }
        if (sql.includes("'019_api_gateway_security_hardening.sql'") && sql.includes('INSERT INTO public.schema_migrations')) {
          if (shouldFail019) {
            throw new Error('simulated pre-flight authority failure');
          }
          appliedVersions.add('019');
        }
        return { rows: [], rowCount: 0 };
      },
      release: () => {},
    });

    const env = {
      DATABASE_URL: 'postgresql://neondb_owner:DummyPass123@127.0.0.1:5432/veriq_test?sslmode=verify-full',
      VERIQ_MIGRATION_ALLOWED_HOST: '127.0.0.1',
      VERIQ_MIGRATION_BLOCKED_HOSTS: 'ep-prod.us-east-2.aws.neon.tech',
      VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID: 'proj_test',
      VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID: 'br_test',
      VERIQ_MIGRATION_LOCK_TIMEOUT_MS: '5000',
      VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS: '60000',
      VERIQ_MIGRATION_CONFIRM: 'RUN_MIGRATIONS',
    } as NodeJS.ProcessEnv;

    try {
      // Rollback safety test
      shouldFail019 = true;
      await assert.rejects(
        () => runMigrations({ adapter, env }),
        (err: unknown) => {
          assert.ok(err instanceof MigrationExecutionError);
          assert.equal(err.version, '019');
          assert.equal(err.rollbackStatus, 'ok');
          return true;
        }
      );
      assert.equal(appliedVersions.has('019'), false);
      assert.ok(executedSql.includes('ROLLBACK;'));

      // Normal apply + idempotent rerun test
      shouldFail019 = false;
      const firstRun = await runMigrations({ adapter, env });
      assert.deepEqual(firstRun.applied, ['019_api_gateway_security_hardening.sql']);
      assert.equal(firstRun.skipped.length, 17);
      assert.equal(appliedVersions.has('019'), true);
      assert.equal(appliedVersions.has('014'), false);

      const secondRun = await runMigrations({ adapter, env });
      assert.deepEqual(secondRun.applied, []);
      assert.equal(secondRun.skipped.length, 18);
    } finally {
      (pool as unknown as { connect: typeof origConnect }).connect = origConnect;
      await adapter.close();
    }
  });

  it('verifies scripts/verify-pg16.sh bootstraps veriq_api_gateway strictly in isolated loopback CI DB before Migration 019', () => {
    const verifyScript = fs.readFileSync(
      path.resolve(process.cwd(), 'scripts/verify-pg16.sh'),
      'utf8'
    );

    assert.match(verifyScript, /"db\/migrations\/019_api_gateway_security_hardening\.sql"/);
    assert.match(verifyScript, /EXPECTED_MIG_VERSIONS="001,002,003,004,005,006,007,008,009,010,011,012,013,015,016,017,018,019"/);
    assert.match(verifyScript, /VERIQ_API_GATEWAY_PG_VERIFIER=/);
    assert.match(verifyScript, /mask_secret "\$VERIQ_API_GATEWAY_PG_VERIFIER"/);
    assert.match(verifyScript, /export VERIQ_CRAWLER_PG_VERIFIER VERIQ_API_RO_PG_VERIFIER VERIQ_API_ADMIN_PG_VERIFIER VERIQ_API_GATEWAY_PG_VERIFIER/);
    assert.match(verifyScript, /pg_super -d "\$target_db" -f db\/roles\/006_api_consumer_role_grants\.sql/);
    assert.match(verifyScript, /SELECT count\(\*\) FROM pg_catalog\.pg_roles WHERE rolname = 'veriq_api_gateway';/);
    assert.match(verifyScript, /overall\\\|overall_compliance\\\|PASS \\\(20\/20 mandatory\\\)\\\|20\/20\\\|PASS\$/);
    assert.match(verifyScript, /apply_migrations_with_ci_gateway_bootstrap veriq_verify_fresh false/);
    assert.match(verifyScript, /apply_migrations_with_ci_gateway_bootstrap veriq_verify_integration true/);
    assert.match(verifyScript, /grep -q "skipping DDL mutations"/);
  });
});
