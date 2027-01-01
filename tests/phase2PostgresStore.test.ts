import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  isPostgresConfigured,
  PostgresNodeAdapter,
  resolvePostgresConnectionString,
} from '../server/postgresAdapter.js';
import {
  createPhase2Store,
  DatabaseNotConfiguredError,
  JobConflictError,
  Phase2PostgresStore,
} from '../server/phase2Db.js';

describe('PostgreSQL connection parameter resolution', () => {
  it('prefers DATABASE_URL when set', () => {
    const dsn = resolvePostgresConnectionString({
      DATABASE_URL: 'postgresql://veriq_admin:pw1@db.example.com:5432/veriq_hybrid?sslmode=verify-full',
      PGHOST: 'ignored.example.com',
      PGDATABASE: 'ignored_db',
    } as NodeJS.ProcessEnv);
    assert.equal(
      dsn,
      'postgresql://veriq_admin:pw1@db.example.com:5432/veriq_hybrid?sslmode=verify-full'
    );
    assert.equal(
      isPostgresConfigured({
        DATABASE_URL: 'postgresql://veriq_admin:pw1@db.example.com:5432/veriq_hybrid',
      } as NodeJS.ProcessEnv),
      true
    );
  });

  it('builds a properly encoded DSN from standard PG* libpq parameters including IPv6 hosts', () => {
    const dsn = resolvePostgresConnectionString({
      PGHOST: '2001:db8::1',
      PGPORT: '6432',
      PGDATABASE: 'veriq_prod',
      PGUSER: 'veriq@user',
      PGPASSWORD: 'p:w/s?e#t',
      PGSSLMODE: 'verify-full',
      PGSSLROOTCERT: '/etc/ssl/certs/ca.pem',
    } as NodeJS.ProcessEnv);
    assert.ok(dsn);
    const parsed = new URL(dsn);
    assert.equal(parsed.protocol, 'postgresql:');
    assert.equal(parsed.hostname, '[2001:db8::1]');
    assert.equal(parsed.port, '6432');
    assert.equal(parsed.pathname, '/veriq_prod');
    assert.equal(decodeURIComponent(parsed.username), 'veriq@user');
    assert.equal(decodeURIComponent(parsed.password), 'p:w/s?e#t');
    assert.equal(parsed.searchParams.get('sslmode'), 'verify-full');
    assert.equal(parsed.searchParams.get('sslrootcert'), '/etc/ssl/certs/ca.pem');
  });

  it('returns null when PGHOST or PGDATABASE is missing and throws on invalid PGPORT', () => {
    assert.equal(resolvePostgresConnectionString({} as NodeJS.ProcessEnv), null);
    assert.equal(resolvePostgresConnectionString({ PGHOST: 'db.example.com' } as NodeJS.ProcessEnv), null);
    assert.equal(isPostgresConfigured({ PGHOST: 'db.example.com' } as NodeJS.ProcessEnv), false);
    assert.throws(
      () =>
        resolvePostgresConnectionString({
          PGHOST: 'db.example.com',
          PGDATABASE: 'veriq',
          PGPORT: 'not-a-port',
        } as NodeJS.ProcessEnv),
      /Invalid PGPORT/
    );
    assert.throws(
      () =>
        resolvePostgresConnectionString({
          PGHOST: 'db.example.com',
          PGDATABASE: 'veriq',
          PGPORT: '70000',
        } as NodeJS.ProcessEnv),
      /Invalid PGPORT/
    );
  });
});

describe('Phase2Store factory & Phase2PostgresStore unit tests', () => {
  it('createPhase2Store defaults to postgres even with no env vars and fails closed', async () => {
    const store = createPhase2Store({ getEnv: () => ({} as NodeJS.ProcessEnv) });
    assert.ok(store instanceof Phase2PostgresStore);
    assert.equal(store.backend, 'postgres');
    assert.equal(store.isConfigured(), false);
    assert.equal(await store.healthCheck(), false);
    assert.doesNotThrow(() => store.initialize());
    await assert.rejects(async () => store.isDomainAllowed('who.int'), DatabaseNotConfiguredError);
    await assert.rejects(async () => store.isTokenRevoked('jti-1'), DatabaseNotConfiguredError);
    await store.close();
  });

  it('executes parameterized SQL for domain check, token revocation, audit redaction, and job transactions', async () => {
    const validDsn = 'postgresql://veriq_admin:secret@127.0.0.1:5432/veriq_hybrid';
    const adapter = new PostgresNodeAdapter({ connectionString: validDsn, nodeEnv: 'test' });
    const pool = adapter.getPool();
    const calls: Array<{ sql: string; params?: unknown[] }> = [];
    const txCalls: Array<{ sql: string; params?: unknown[] }> = [];

    const origQuery = pool.query;
    const origConnect = pool.connect;

    const jobRow = {
      id: '11111111-1111-4111-8111-111111111111',
      run_label: 'test-run',
      status: 'queued',
      seed_urls_json: ['https://who.int/news'],
      urls_hash: 'abc123',
      max_documents: 10,
      max_depth: 1,
      follow_links: false,
      timeout_sec: 120,
      requested_by: 'veriq_admin',
      crawl_run_id: null,
      worker_pid: null,
      stats_json: null,
      error_code: null,
      created_at: new Date('2026-12-01T00:00:00Z'),
      started_at: null,
      finished_at: null,
      updated_at: new Date('2026-12-01T00:00:00Z'),
    };

    (pool as any).query = async (sql: string, params?: unknown[]) => {
      calls.push({ sql, params });
      if (sql.includes('SELECT 1 AS health')) {
        return { rows: [{ health: 1 }], rowCount: 1 };
      }
      if (sql.includes('FROM public.crawl_domains')) {
        return { rows: [{ is_enabled: true, robots_allowed: true }], rowCount: 1 };
      }
      if (sql.includes('FROM public.revoked_tokens')) {
        return { rows: [{ ok: 1 }], rowCount: 1 };
      }
      if (sql.includes('INSERT INTO public.audit_logs')) {
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    };

    let duplicateOnNextInsert = false;
    (pool as any).connect = async () => ({
      query: async (sql: string, params?: unknown[]) => {
        txCalls.push({ sql, params });
        if (sql.includes('pg_advisory_xact_lock')) {
          return { rows: [], rowCount: 0 };
        }
        if (sql.includes('COUNT(*)::int AS cnt')) {
          return { rows: [{ cnt: 0 }], rowCount: 1 };
        }
        if (sql.includes("WHERE urls_hash = $1")) {
          return {
            rows: duplicateOnNextInsert ? [{ id: jobRow.id }] : [],
            rowCount: duplicateOnNextInsert ? 1 : 0,
          };
        }
        if (sql.includes('INSERT INTO public.crawl_jobs')) {
          return { rows: [jobRow], rowCount: 1 };
        }
        if (sql.includes('FOR UPDATE')) {
          return { rows: [jobRow], rowCount: 1 };
        }
        if (sql.includes("SET status = 'cancelled'")) {
          return { rows: [{ ...jobRow, status: 'cancelled' }], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      },
      release: () => {},
    });

    const store = new Phase2PostgresStore({ adapter });
    try {
      assert.equal(await store.healthCheck(), true);
      assert.equal(await store.isDomainAllowed('who.int'), true);
      assert.equal(await store.isTokenRevoked('jti-123'), true);

      const allowedCall = calls.find((c) => c.sql.includes('FROM public.crawl_domains'));
      assert.deepEqual(allowedCall?.params, ['who.int']);

      await store.appendAuditLog({
        eventType: 'admin_login_failed',
        actor: 'alice@example.org',
        role: 'admin',
        ipAddress: '203.0.113.5',
        targetType: 'session',
        targetId: 'tok-1',
        status: 'failure',
        detail: 'DSN postgresql://u:SuperSecret@db.example.com/veriq failed',
      });
      const auditCall = calls.find((c) => c.sql.includes('INSERT INTO public.audit_logs'));
      assert.ok(auditCall?.params);
      assert.equal(String(auditCall.params[7]).includes('SuperSecret'), false);

      const created = await store.createJob({
        runLabel: 'test-run',
        seedUrls: ['https://who.int/news'],
        maxDocuments: 10,
        maxDepth: 1,
        followLinks: false,
        timeoutSec: 120,
        requestedBy: 'veriq_admin',
      });
      assert.equal(created.status, 'queued');
      assert.ok(txCalls.some((c) => c.sql.includes('pg_advisory_xact_lock')));
      assert.ok(txCalls.some((c) => c.sql === 'COMMIT'));

      duplicateOnNextInsert = true;
      await assert.rejects(
        () =>
          store.createJob({
            runLabel: 'dup-run',
            seedUrls: ['https://who.int/news'],
            maxDocuments: 10,
            maxDepth: 1,
            followLinks: false,
            timeoutSec: 120,
            requestedBy: 'veriq_admin',
          }),
        JobConflictError
      );
      assert.ok(txCalls.some((c) => c.sql === 'ROLLBACK'));

      const stopped = await store.requestStopJob(jobRow.id, 'veriq_admin', '203.0.113.5');
      assert.equal(stopped.outcome, 'cancelled_immediately');
      assert.equal(stopped.job.status, 'cancelled');
    } finally {
      pool.query = origQuery;
      pool.connect = origConnect;
      await store.close();
    }
  });
});

describe('PostgreSQL migration runner (001..013, 015..019; 014 reserved)', () => {
  it('discovers 001..013 and 015..019 in order, supports dry-run, and fails closed without DB env vars', async () => {
    const { discoverMigrations, runMigrations } = await import('../scripts/run-migrations.js');
    const migrations = discoverMigrations();
    assert.deepEqual(
      migrations.map((m) => m.version),
      ['001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011', '012', '013', '015', '016', '017', '018', '019']
    );

    const dry = await runMigrations({ dryRun: true, env: {} as NodeJS.ProcessEnv });
    assert.equal(dry.dryRun, true);
    assert.equal(dry.total, 18);
    assert.deepEqual(dry.applied, []);

    await assert.rejects(
      async () => runMigrations({ dryRun: false, env: {} as NodeJS.ProcessEnv }),
      /not configured/i
    );
  });

  it('skips already-applied migrations, applies pending SQL verbatim, and verifies 001..013, 015..019', async () => {
    const { runMigrations } = await import('../scripts/run-migrations.js');
    const adapter = new PostgresNodeAdapter({
      connectionString: 'postgresql://veriq_admin:secret@127.0.0.1:5432/veriq_hybrid',
      nodeEnv: 'test',
    });
    const pool = adapter.getPool();
    const origConnect = pool.connect;
    const appliedVersions = new Set<string>(['001', '002']);
    let sqlExecutedCount = 0;

    (pool as any).connect = async () => ({
      query: async (sql: string) => {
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
          sql === 'RESET statement_timeout;'
        ) {
          return { rows: [], rowCount: 0 };
        }
        if (
          sql.includes("to_regclass('public.schema_migrations')") &&
          !sql.includes('INSERT INTO public.schema_migrations')
        ) {
          return { rows: [{ tbl: 'schema_migrations' }], rowCount: 1 };
        }
        if (sql.includes('SELECT version FROM public.schema_migrations')) {
          return {
            rows: Array.from(appliedVersions)
              .sort()
              .map((version) => ({ version })),
            rowCount: appliedVersions.size,
          };
        }
        sqlExecutedCount += 1;
        if (sql.includes("'003'")) appliedVersions.add('003');
        if (sql.includes("'004'")) appliedVersions.add('004');
        if (sql.includes("'005'")) appliedVersions.add('005');
        if (sql.includes("'006'")) appliedVersions.add('006');
        if (sql.includes("'007'")) appliedVersions.add('007');
        if (sql.includes("'008'")) appliedVersions.add('008');
        if (sql.includes("'009'")) appliedVersions.add('009');
        if (sql.includes("'010'")) appliedVersions.add('010');
        if (sql.includes("'011'")) appliedVersions.add('011');
        if (sql.includes("'012'")) appliedVersions.add('012');
        if (sql.includes("'013'")) appliedVersions.add('013');
        if (sql.includes("'015'")) appliedVersions.add('015');
        if (sql.includes("'016'")) appliedVersions.add('016');
        if (sql.includes("'017'")) appliedVersions.add('017');
        if (sql.includes("'018'")) appliedVersions.add('018');
        if (sql.includes("'019'")) appliedVersions.add('019');
        return { rows: [], rowCount: 0 };
      },
      release: () => {},
    });

    try {
      const res = await runMigrations({
        adapter,
        env: {
          DATABASE_URL: 'postgresql://veriq_admin:secret@127.0.0.1:5432/veriq_hybrid?sslmode=verify-full',
          VERIQ_MIGRATION_ALLOWED_HOST: '127.0.0.1',
          VERIQ_MIGRATION_BLOCKED_HOSTS: 'ep-blocked-prod.us-east-2.aws.neon.tech',
          VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID: 'proj_test',
          VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID: 'br_test',
          VERIQ_MIGRATION_LOCK_TIMEOUT_MS: '5000',
          VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS: '60000',
          VERIQ_MIGRATION_CONFIRM: 'RUN_MIGRATIONS',
        } as NodeJS.ProcessEnv,
      });
      assert.equal(res.dryRun, false);
      assert.equal(res.skipped.length, 2);
      assert.equal(res.applied.length, 16);
      assert.equal(sqlExecutedCount, 16);
      assert.deepEqual(
        res.skipped.map((f) => f.slice(0, 3)),
        ['001', '002']
      );
      assert.deepEqual(
        res.applied.map((f) => f.slice(0, 3)),
        ['003', '004', '005', '006', '007', '008', '009', '010', '011', '012', '013', '015', '016', '017', '018', '019']
      );
    } finally {
      pool.connect = origConnect;
      await adapter.close();
    }
  });
});

