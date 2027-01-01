/**
 * OFFLINE UNIT & STATIC CONTRACT TESTS — Pre-013 api_credentials(organization_id, id) Guard
 *
 * Strictly zero live PostgreSQL/Neon connections. All tests verify the SQL
 * contract and migration runner invocation/rollback behavior using an
 * in-memory mocked PostgresNodeAdapter.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import {
  MigrationExecutionError,
  PRE_013_API_CREDENTIALS_UNIQUE_GUARD_SQL,
  runMigrations,
} from '../scripts/run-migrations.js';

function createMockedAdapter(opts: {
  initialVersions: string[];
  failGuardWith?: Error;
}) {
  const executedSql: string[] = [];
  const appliedVersions = new Set<string>(opts.initialVersions);
  let released = 0;

  const adapter = new PostgresNodeAdapter({
    connectionString: 'postgresql://veriq_admin:secret@127.0.0.1:5432/veriq_hybrid',
    nodeEnv: 'test',
  });
  const pool = adapter.getPool();
  const origConnect = pool.connect;

  (pool as any).connect = async () => ({
    query: async (sql: string) => {
      executedSql.push(sql);
      if (sql.includes('current_database()') && !sql.includes('INSERT INTO public.schema_migrations')) {
        return {
          rows: [
            {
              db_name: 'veriq_hybrid',
              schema_name: 'public',
              db_user: 'veriq_admin',
              neon_project_id: 'proj_test',
              neon_branch_id: 'br_test',
            },
          ],
          rowCount: 1,
        };
      }
      if (
        sql.startsWith('SET lock_timeout =') ||
        sql.startsWith('SET statement_timeout =') ||
        sql === 'RESET lock_timeout;' ||
        sql === 'RESET statement_timeout;' ||
        sql === 'ROLLBACK;'
      ) {
        return { rows: [], rowCount: 0 };
      }
      if (sql.includes("to_regclass('public.schema_migrations')") && !sql.includes('INSERT INTO public.schema_migrations')) {
        return { rows: [{ tbl: 'schema_migrations' }], rowCount: 1 };
      }
      if (sql.includes('SELECT version FROM public.schema_migrations')) {
        return {
          rows: Array.from(appliedVersions).sort().map((version) => ({ version })),
          rowCount: appliedVersions.size,
        };
      }
      if (sql === PRE_013_API_CREDENTIALS_UNIQUE_GUARD_SQL && opts.failGuardWith) {
        throw opts.failGuardWith;
      }
      for (const v of ['001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011', '012', '013', '015', '016', '017', '018', '019']) {
        if (sql.includes(`'${v}'`) && sql.includes('INSERT INTO public.schema_migrations')) {
          appliedVersions.add(v);
        }
      }
      return { rows: [], rowCount: 0 };
    },
    release: () => {
      released += 1;
    },
  });

  const env = {
    DATABASE_URL: 'postgresql://veriq_admin:secret@127.0.0.1:5432/veriq_hybrid?sslmode=verify-full',
    VERIQ_MIGRATION_ALLOWED_HOST: '127.0.0.1',
    VERIQ_MIGRATION_BLOCKED_HOSTS: 'ep-blocked-prod.us-east-2.aws.neon.tech',
    VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID: 'proj_test',
    VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID: 'br_test',
    VERIQ_MIGRATION_LOCK_TIMEOUT_MS: '5000',
    VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS: '60000',
    VERIQ_MIGRATION_CONFIRM: 'RUN_MIGRATIONS',
  } as NodeJS.ProcessEnv;

  return {
    adapter,
    env,
    executedSql,
    appliedVersions,
    getReleased: () => released,
    restore: async () => {
      pool.connect = origConnect;
      await adapter.close();
    },
  };
}

describe('VERIQ Pre-013 api_credentials(organization_id, id) Unique Guard', () => {
  it('has balanced transactional SQL, NULL/duplicate checks, index promotion, and zero destructive ops', () => {
    const sql = PRE_013_API_CREDENTIALS_UNIQUE_GUARD_SQL;
    assert.match(sql, /^BEGIN;/);
    assert.match(sql, /COMMIT;$/);
    assert.match(sql, /pg_advisory_xact_lock\(pg_catalog\.hashtextextended\('veriq_schema_migrations',\s*0\)\)/i);
    assert.match(sql, /ARRAY\['organization_id',\s*'id'\]::NAME\[\]/i);
    assert.match(sql, /organization_id IS NULL OR id IS NULL/i);
    assert.match(sql, /GROUP BY organization_id,\s*id\s+HAVING COUNT\(\*\)\s*>\s*1/i);
    assert.match(sql, /UNIQUE USING INDEX/i);
    assert.match(sql, /indpred IS NULL/i);
    assert.match(sql, /indexprs IS NULL/i);
    assert.match(sql, /rel\.relname\s*=\s*'api_consumers'/i);
    assert.doesNotMatch(sql, /\b(?:DELETE|UPDATE|DROP|TRUNCATE|INSERT|GRANT|REVOKE|SECURITY DEFINER|CONCURRENTLY)\b/i);
    assert.doesNotMatch(sql, /schema_migrations/i.source ? /INSERT INTO public\.schema_migrations/i : /$^/);
  });

  it('runs the pre-013 guard strictly before Migration 013 when 011 is already recorded', async () => {
    const mock = createMockedAdapter({
      initialVersions: ['001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011', '012'],
    });
    try {
      const res = await runMigrations({ adapter: mock.adapter, env: mock.env });
      assert.deepEqual(res.applied, [
        '013_distributed_api_runtime_storage.sql',
        '015_end_user_identity_and_api_key_ownership.sql',
        '016_user_auth_tokens_and_history_ownership.sql',
        '017_fix_user_auth_validation_constraints.sql',
        '018_restore_organization_quota_columns.sql',
        '019_api_gateway_security_hardening.sql',
      ]);
      const guardIdx = mock.executedSql.indexOf(PRE_013_API_CREDENTIALS_UNIQUE_GUARD_SQL);
      const mig013Idx = mock.executedSql.findIndex((s) => s.includes('CREATE TABLE IF NOT EXISTS public.api_concurrency_leases'));
      assert.ok(guardIdx > 0, 'Pre-013 guard must execute when 011 is already recorded and 013 is pending');
      assert.ok(mig013Idx > guardIdx, 'Pre-013 guard must execute strictly before Migration 013');
      assert.equal(mock.appliedVersions.has('013'), true);
      assert.equal(mock.appliedVersions.has('015'), true);
      assert.equal(mock.appliedVersions.has('016'), true);
      assert.equal(mock.appliedVersions.has('017'), true);
      assert.equal(mock.appliedVersions.has('018'), true);
      assert.equal(mock.appliedVersions.has('019'), true);
      assert.equal(mock.appliedVersions.has('014'), false);
    } finally {
      await mock.restore();
    }
  });

  it('skips the pre-013 guard on fresh runs where 011 executes in the same batch', async () => {
    const mock = createMockedAdapter({ initialVersions: ['001', '002'] });
    try {
      await runMigrations({ adapter: mock.adapter, env: mock.env });
      assert.equal(
        mock.executedSql.includes(PRE_013_API_CREDENTIALS_UNIQUE_GUARD_SQL),
        false,
        'Fresh runs applying 011 in the same invocation must not execute the pre-013 guard'
      );
    } finally {
      await mock.restore();
    }
  });

  it('rolls back cleanly and leaves Migration 013 unapplied if the pre-013 guard fails closed', async () => {
    const mock = createMockedAdapter({
      initialVersions: ['001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011', '012'],
      failGuardWith: new Error('Pre-013 prerequisite check failed: 1 duplicate (organization_id, id) pair(s)'),
    });
    try {
      await assert.rejects(
        () => runMigrations({ adapter: mock.adapter, env: mock.env }),
        (err: unknown) =>
          err instanceof MigrationExecutionError &&
          err.version === '013' &&
          err.rollbackStatus === 'ok' &&
          /duplicate \(organization_id, id\)/i.test(err.message)
      );
      assert.ok(mock.executedSql.includes('ROLLBACK;'));
      assert.equal(mock.appliedVersions.has('013'), false);
      assert.equal(mock.executedSql.some((s) => s.includes('CREATE TABLE IF NOT EXISTS public.api_concurrency_leases')), false);
      assert.equal(mock.getReleased(), 1);
    } finally {
      await mock.restore();
    }
  });
});
