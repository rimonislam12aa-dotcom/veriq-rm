import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import {
  MIGRATION_ALLOWED_HOST_ENV,
  MIGRATION_BLOCKED_HOSTS_ENV,
  MIGRATION_CONFIRM_ENV,
  MIGRATION_CONFIRM_VALUE,
  MIGRATION_EXPECTED_NEON_BRANCH_ID_ENV,
  MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV,
  MIGRATION_LOCK_TIMEOUT_MS_ENV,
  MIGRATION_STATEMENT_TIMEOUT_MS_ENV,
  MigrationExecutionError,
  MigrationSafetyError,
  parseMigrationExecutionTimeouts,
  runMigrations,
  validateMigrationTarget,
  verifyConnectedDatabaseIdentity,
} from '../scripts/run-migrations.js';
import {
  verifyLiveNeonServerIdentity,
  NeonBranchGuardError,
  type ValidatedLiveNeonTarget,
} from '../server/services/neonBranchGuard.js';

const TEST_HOST = 'ep-veriq-rm-test.us-east-2.aws.neon.tech';
const PROD_BLOCKED_HOST = 'ep-cool-morning-987654.us-east-2.aws.neon.tech';
const PROD_BLOCKED_POOLER_HOST = 'ep-cool-morning-987654-pooler.us-east-2.aws.neon.tech';
const TEST_PROJECT_ID = 'proj_test';
const TEST_BRANCH_ID = 'br_test';
const TEST_LOCK_TIMEOUT_MS = '5000';
const TEST_STATEMENT_TIMEOUT_MS = '60000';
const TEST_SECRET = 'UltraSecretTestPw_9988';
const TEST_URL = `postgresql://test_owner:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full`;

function makeValidEnv(overrides?: Partial<Record<string, string>>): NodeJS.ProcessEnv {
  return {
    DATABASE_URL: TEST_URL,
    [MIGRATION_ALLOWED_HOST_ENV]: TEST_HOST,
    [MIGRATION_BLOCKED_HOSTS_ENV]: `${PROD_BLOCKED_HOST},${PROD_BLOCKED_POOLER_HOST}`,
    [MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV]: TEST_PROJECT_ID,
    [MIGRATION_EXPECTED_NEON_BRANCH_ID_ENV]: TEST_BRANCH_ID,
    [MIGRATION_LOCK_TIMEOUT_MS_ENV]: TEST_LOCK_TIMEOUT_MS,
    [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: TEST_STATEMENT_TIMEOUT_MS,
    [MIGRATION_CONFIRM_ENV]: MIGRATION_CONFIRM_VALUE,
    ...overrides,
  } as NodeJS.ProcessEnv;
}

describe('Migration runner production safety guard', () => {
  it('accepts an exact approved Test direct hostname with all mandatory guards and explicit authorization', () => {
    const validated = validateMigrationTarget(
      makeValidEnv({
        [MIGRATION_ALLOWED_HOST_ENV]: `  ${TEST_HOST.toUpperCase()}. `,
      })
    );
    assert.equal(validated.hostname, TEST_HOST);
    assert.equal(validated.allowedHostname, TEST_HOST);
    assert.equal(validated.databaseName, 'neondb');
    assert.equal(validated.expectedNeonProjectId, TEST_PROJECT_ID);
    assert.equal(validated.expectedNeonBranchId, TEST_BRANCH_ID);

    // Also accepts PGSSLMODE=verify-full when query param is omitted
    const dsnWithoutSslQuery = `postgresql://test_owner:${TEST_SECRET}@${TEST_HOST}:5432/neondb`;
    const viaEnvSsl = validateMigrationTarget(
      makeValidEnv({
        DATABASE_URL: dsnWithoutSslQuery,
        PGSSLMODE: 'verify-full',
      })
    );
    assert.equal(viaEnvSsl.hostname, TEST_HOST);
  });

  it('allows dry-run without database credentials, expected hostname, or authorization', async () => {
    const result = await runMigrations({ dryRun: true, env: {} as NodeJS.ProcessEnv });
    assert.equal(result.dryRun, true);
    assert.equal(result.total, 18);
    assert.deepEqual(result.applied, []);
    assert.deepEqual(result.skipped, []);
  });

  it('rejects missing authorization before opening any connection', async () => {
    let connectCalled = false;
    const adapter = new PostgresNodeAdapter({ connectionString: TEST_URL, nodeEnv: 'test' });
    const pool = adapter.getPool();
    const origConnect = pool.connect;
    (pool as any).connect = async () => {
      connectCalled = true;
      throw new Error('should never connect');
    };

    try {
      await assert.rejects(
        () =>
          runMigrations({
            adapter,
            env: makeValidEnv({ [MIGRATION_CONFIRM_ENV]: '' }),
          }),
        (err: unknown) => {
          assert.ok(err instanceof MigrationSafetyError);
          assert.match(err.message, /VERIQ_MIGRATION_CONFIRM/);
          assert.equal(err.message.includes(TEST_SECRET), false);
          return true;
        }
      );

      await assert.rejects(
        () =>
          runMigrations({
            adapter,
            env: makeValidEnv({ [MIGRATION_CONFIRM_ENV]: 'yes' }),
          }),
        MigrationSafetyError
      );
      assert.equal(connectCalled, false);
    } finally {
      pool.connect = origConnect;
      await adapter.close();
    }
  });

  it('rejects missing, wildcard, URL-formatted, or credential-bearing expected hostnames', () => {
    for (const badAllowedHost of [
      '',
      '   ',
      'CHANGE_ME',
      '*.neon.tech',
      `https://${TEST_HOST}`,
      `${TEST_HOST}:5432`,
      `${TEST_HOST}/neondb`,
      `user@${TEST_HOST}`,
      `${TEST_HOST},other.example.com`,
      `${TEST_HOST}..`,
    ]) {
      assert.throws(
        () =>
          validateMigrationTarget(
            makeValidEnv({
              [MIGRATION_ALLOWED_HOST_ENV]: badAllowedHost,
            })
          ),
        (err: unknown) => {
          assert.ok(err instanceof MigrationSafetyError);
          assert.equal(err.message.includes(TEST_SECRET), false);
          return true;
        },
        `Expected rejection for VERIQ_MIGRATION_ALLOWED_HOST="${badAllowedHost}"`
      );
    }
  });

  it('rejects mismatched, pooled-vs-direct, and Production-designated hostnames without leaking credentials', async () => {
    const prodHost = 'ep-veriq-prod-main.us-east-2.aws.neon.tech';
    const prodSecret = 'LiveProdSecret_7766';
    const prodUrl = `postgresql://prod_owner:${prodSecret}@${prodHost}:5432/neondb?sslmode=verify-full`;

    // Mismatched production target against approved test host
    let connectCalled = false;
    const adapter = new PostgresNodeAdapter({ connectionString: prodUrl, nodeEnv: 'test' });
    const pool = adapter.getPool();
    const origConnect = pool.connect;
    (pool as any).connect = async () => {
      connectCalled = true;
      throw new Error('should never connect');
    };

    try {
      await assert.rejects(
        () =>
          runMigrations({
            adapter,
            env: makeValidEnv({ DATABASE_URL: prodUrl }),
          }),
        (err: unknown) => {
          assert.ok(err instanceof MigrationSafetyError);
          assert.match(err.message, /Production\/blocked/i);
          assert.equal(err.message.includes(prodSecret), false);
          assert.equal(err.message.includes(prodUrl), false);
          return true;
        }
      );
      assert.equal(connectCalled, false);
    } finally {
      pool.connect = origConnect;
      await adapter.close();
    }

    // Even if an operator accidentally copies a prod-designated hostname into VERIQ_MIGRATION_ALLOWED_HOST
    assert.throws(
      () =>
        validateMigrationTarget(
          makeValidEnv({
            DATABASE_URL: prodUrl,
            [MIGRATION_ALLOWED_HOST_ENV]: prodHost,
          })
        ),
      (err: unknown) => {
        assert.ok(err instanceof MigrationSafetyError);
        assert.match(err.message, /Production\/blocked/i);
        assert.equal(err.message.includes(prodSecret), false);
        return true;
      }
    );

    // Explicit VERIQ_MIGRATION_BLOCKED_HOSTS denies even a non-prod-named host
    assert.throws(
      () =>
        validateMigrationTarget(
          makeValidEnv({
            [MIGRATION_BLOCKED_HOSTS_ENV]: `other.example.com, ${TEST_HOST}`,
          })
        ),
      /Production\/blocked/i
    );

    // Pooled hostname is explicitly rejected by R-03 pooler protection
    const pooledUrl = `postgresql://test_owner:${TEST_SECRET}@ep-veriq-rm-test-pooler.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full`;
    assert.throws(
      () =>
        validateMigrationTarget(
          makeValidEnv({
            DATABASE_URL: pooledUrl,
          })
        ),
      (err: unknown) => {
        assert.ok(err instanceof MigrationSafetyError);
        assert.match(err.message, /pooler endpoint/i);
        assert.equal(err.message.includes(TEST_SECRET), false);
        return true;
      }
    );

    // Non-pooler mismatched hostname fails exact allowlist match
    const otherDirectUrl = `postgresql://test_owner:${TEST_SECRET}@ep-veriq-rm-other.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full`;
    assert.throws(
      () =>
        validateMigrationTarget(
          makeValidEnv({
            DATABASE_URL: otherDirectUrl,
          })
        ),
      (err: unknown) => {
        assert.ok(err instanceof MigrationSafetyError);
        assert.match(err.message, /does not match/i);
        assert.equal(err.message.includes(TEST_SECRET), false);
        return true;
      }
    );

    // PGHOST fallback cannot bypass hostname validation
    assert.throws(
      () =>
        validateMigrationTarget(
          makeValidEnv({
            DATABASE_URL: '',
            PGHOST: 'ep-other-db.us-east-2.aws.neon.tech',
            PGDATABASE: 'neondb',
            PGUSER: 'test_owner',
            PGPASSWORD: TEST_SECRET,
            PGSSLMODE: 'verify-full',
          })
        ),
      (err: unknown) => {
        assert.ok(err instanceof MigrationSafetyError);
        assert.equal(err.message.includes(TEST_SECRET), false);
        return true;
      }
    );

    // Non-prod-named Production endpoint listed in VERIQ_MIGRATION_BLOCKED_HOSTS is blocked even if copied into ALLOWED_HOST
    const randomProdUrl = `postgresql://prod_owner:${prodSecret}@${PROD_BLOCKED_HOST}:5432/neondb?sslmode=verify-full`;
    assert.throws(
      () =>
        validateMigrationTarget(
          makeValidEnv({
            DATABASE_URL: randomProdUrl,
            [MIGRATION_ALLOWED_HOST_ENV]: PROD_BLOCKED_HOST,
          })
        ),
      (err: unknown) => {
        assert.ok(err instanceof MigrationSafetyError);
        assert.match(err.message, /Production\/blocked/i);
        assert.equal(err.message.includes(prodSecret), false);
        return true;
      }
    );
  });

  it('R-01: requires a valid, unambiguous, duplicate-free VERIQ_MIGRATION_BLOCKED_HOSTS list', () => {
    const missingEnv = makeValidEnv();
    delete missingEnv[MIGRATION_BLOCKED_HOSTS_ENV];
    assert.throws(() => validateMigrationTarget(missingEnv), /VERIQ_MIGRATION_BLOCKED_HOSTS/);

    for (const badList of [
      '',
      '   ',
      `${PROD_BLOCKED_HOST},`,
      `,${PROD_BLOCKED_HOST}`,
      `${PROD_BLOCKED_HOST},,${PROD_BLOCKED_POOLER_HOST}`,
      `${PROD_BLOCKED_HOST}, ${PROD_BLOCKED_HOST.toUpperCase()}.`,
      '*.neon.tech',
      `https://${PROD_BLOCKED_HOST}`,
      `${PROD_BLOCKED_HOST}:5432`,
      'CHANGE_ME',
      `user:pw@${PROD_BLOCKED_HOST}`,
    ]) {
      assert.throws(
        () =>
          validateMigrationTarget(
            makeValidEnv({
              [MIGRATION_BLOCKED_HOSTS_ENV]: badList,
            })
          ),
        (err: unknown) => {
          assert.ok(err instanceof MigrationSafetyError);
          assert.match(err.message, /VERIQ_MIGRATION_BLOCKED_HOSTS/);
          assert.equal(err.message.includes('pw@'), false);
          return true;
        },
        `Expected rejection for VERIQ_MIGRATION_BLOCKED_HOSTS="${badList}"`
      );
    }
  });

  it('R-02: requires mandatory Neon project ID and branch ID before connection', () => {
    const missingProject = makeValidEnv();
    delete missingProject[MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV];
    assert.throws(() => validateMigrationTarget(missingProject), /VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID/);

    const missingBranch = makeValidEnv();
    delete missingBranch[MIGRATION_EXPECTED_NEON_BRANCH_ID_ENV];
    assert.throws(() => validateMigrationTarget(missingBranch), /VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID/);

    for (const badId of ['', '   ', 'CHANGE_ME', 'proj bad', 'proj\nid']) {
      assert.throws(
        () => validateMigrationTarget(makeValidEnv({ [MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV]: badId })),
        MigrationSafetyError
      );
      assert.throws(
        () => validateMigrationTarget(makeValidEnv({ [MIGRATION_EXPECTED_NEON_BRANCH_ID_ENV]: badId })),
        MigrationSafetyError
      );
    }
  });

  it('rejects malformed DATABASE_URL values and host-override query parameters without leaking secrets', () => {
    const secret = 'MalformedSecret_4455';
    const badUrls = [
      `not-a-valid-url-${secret}`,
      `mysql://user:${secret}@${TEST_HOST}:3306/neondb`,
      `postgresql://user:${secret}@:5432/neondb`,
      `postgresql://user:${secret}@${TEST_HOST}:5432/`,
      `postgresql://user:${secret}@${TEST_HOST}:5432/neondb?host=evil-prod.neon.tech`,
      `postgresql://user:${secret}@${TEST_HOST}:5432/neondb?hostaddr=203.0.113.10`,
      `postgresql://user:${secret}@${TEST_HOST}:5432/neondb?service=prod_service`,
      `postgresql://user:${secret}@${TEST_HOST}:5432/neondb\n`,
    ];

    for (const badUrl of badUrls) {
      assert.throws(
        () =>
          validateMigrationTarget(
            makeValidEnv({
              DATABASE_URL: badUrl,
            })
          ),
        (err: unknown) => {
          assert.ok(err instanceof MigrationSafetyError);
          assert.equal(err.message.includes(secret), false);
          assert.equal(err.message.includes(badUrl), false);
          return true;
        },
        'Expected malformed DATABASE_URL rejection without secret leakage'
      );
    }

    assert.throws(
      () =>
        validateMigrationTarget(
          makeValidEnv({
            DATABASE_URL: `postgresql://user:CHANGE_ME@${TEST_HOST}:5432/neondb`,
          })
        ),
      /not configured/i
    );
  });

  it('R-03 & R-04: rejects Neon pooler hostnames and enforces explicit sslmode=verify-full without weakening overrides', () => {
    const poolerHosts = [
      'ep-veriq-rm-test-pooler.c-11.us-east-2.aws.neon.tech',
      'ep-veriq-rm-test-pooler.us-east-2.aws.neon.tech',
      'ep-veriq-rm-test.pooler.us-east-2.aws.neon.tech',
    ];
    for (const poolerHost of poolerHosts) {
      const poolerUrl = `postgresql://test_owner:${TEST_SECRET}@${poolerHost}:5432/neondb?sslmode=verify-full`;
      assert.throws(
        () =>
          validateMigrationTarget(
            makeValidEnv({
              DATABASE_URL: poolerUrl,
              [MIGRATION_ALLOWED_HOST_ENV]: poolerHost,
            })
          ),
        (err: unknown) => {
          assert.ok(err instanceof MigrationSafetyError);
          assert.match(err.message, /pooler endpoint/i);
          assert.equal(err.message.includes(TEST_SECRET), false);
          return true;
        },
        `Expected pooler rejection for "${poolerHost}"`
      );
    }

    // Substring / different direct endpoint must fail closed
    assert.throws(
      () =>
        validateMigrationTarget(
          makeValidEnv({
            DATABASE_URL: `postgresql://test_owner:${TEST_SECRET}@ep-unknown-host.c-11.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full`,
          })
        ),
      MigrationSafetyError
    );

    // Missing DATABASE_URL blocks before connection
    assert.throws(
      () =>
        validateMigrationTarget(
          makeValidEnv({
            DATABASE_URL: '',
          })
        ),
      /not configured/i
    );

    // Missing sslmode (neither DATABASE_URL query param nor PGSSLMODE) blocks
    assert.throws(
      () =>
        validateMigrationTarget(
          makeValidEnv({
            DATABASE_URL: `postgresql://test_owner:${TEST_SECRET}@${TEST_HOST}:5432/neondb`,
          })
        ),
      /sslmode=verify-full/i
    );

    // Insecure or weaker sslmode query param or PGSSLMODE blocks
    for (const mode of ['disable', 'allow', 'prefer', 'no-verify']) {
      assert.throws(
        () =>
          validateMigrationTarget(
            makeValidEnv({
              DATABASE_URL: `postgresql://test_owner:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=${mode}`,
            })
          ),
        /insecure sslmode/i
      );
      assert.throws(
        () =>
          validateMigrationTarget(
            makeValidEnv({
              PGSSLMODE: mode,
            })
          ),
        /insecure PGSSLMODE/i
      );
    }
    for (const weakMode of ['require', 'verify-ca', '']) {
      assert.throws(
        () =>
          validateMigrationTarget(
            makeValidEnv({
              DATABASE_URL: `postgresql://test_owner:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=${weakMode}`,
            })
          ),
        /sslmode=verify-full/i
      );
    }
    for (const weakEnvMode of ['require', 'verify-ca']) {
      assert.throws(
        () =>
          validateMigrationTarget(
            makeValidEnv({
              PGSSLMODE: weakEnvMode,
            })
          ),
        /PGSSLMODE=verify-full/i
      );
    }

    // Duplicate sslmode with weaker override blocks
    assert.throws(
      () =>
        validateMigrationTarget(
          makeValidEnv({
            DATABASE_URL: `postgresql://test_owner:${TEST_SECRET}@${TEST_HOST}:5432/neondb?sslmode=verify-full&sslmode=disable`,
          })
        ),
      /insecure sslmode/i
    );

    // ssl=false, uselibpqcompat=true, and DATABASE_SSL_REJECT_UNAUTHORIZED=false block
    for (const overrideQs of ['ssl=false', 'ssl=0', 'ssl=no', 'ssl=off', 'ssl=no-verify', 'uselibpqcompat=true']) {
      assert.throws(
        () =>
          validateMigrationTarget(
            makeValidEnv({
              DATABASE_URL: `${TEST_URL}&${overrideQs}`,
            })
          ),
        MigrationSafetyError,
        `Expected rejection for "${overrideQs}"`
      );
    }
    for (const badReject of ['false', '0', 'no']) {
      assert.throws(
        () =>
          validateMigrationTarget(
            makeValidEnv({
              DATABASE_SSL_REJECT_UNAUTHORIZED: badReject,
            })
          ),
        /DATABASE_SSL_REJECT_UNAUTHORIZED/i
      );
    }
  });

  it('dry-run performs static safety checks on 001..013 with zero database connections or SQL executions', async () => {
    let connectCalled = false;
    let queryCalled = false;
    const adapter = new PostgresNodeAdapter({ connectionString: TEST_URL, nodeEnv: 'test' });
    const pool = adapter.getPool();
    const origConnect = pool.connect;
    const origQuery = pool.query;
    (pool as any).connect = async () => {
      connectCalled = true;
      throw new Error('must never connect during dry-run');
    };
    (pool as any).query = async () => {
      queryCalled = true;
      throw new Error('must never execute SQL during dry-run');
    };

    try {
      const result = await runMigrations({
        dryRun: true,
        adapter,
        env: {} as NodeJS.ProcessEnv,
      });
      assert.equal(result.dryRun, true);
      assert.equal(result.total, 18);
      assert.equal(connectCalled, false);
      assert.equal(queryCalled, false);
      assert.ok(result.staticChecks);
      assert.deepEqual(
        result.staticChecks.map((c) => c.version),
        ['001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011', '012', '013', '015', '016', '017', '018', '019']
      );
      assert.ok(
        result.staticChecks.every((c) => c.passed),
        `Unexpected static check issues: ${JSON.stringify(result.staticChecks)}`
      );
    } finally {
      pool.connect = origConnect;
      pool.query = origQuery;
      await adapter.close();
    }
  });

  it('blocks on database or Neon identity mismatch/unavailability before running any migration SQL', async () => {
    const adapter = new PostgresNodeAdapter({ connectionString: TEST_URL, nodeEnv: 'test' });
    const pool = adapter.getPool();
    const origConnect = pool.connect;
    let executedStatements: string[] = [];
    let mockIdentityMode:
      | 'mismatch_db'
      | 'mismatch_schema'
      | 'missing_schema'
      | 'unavailable'
      | 'throw'
      | 'mismatch_project'
      | 'missing_project'
      | 'mismatch_branch'
      | 'missing_branch' = 'mismatch_db';

    (pool as any).connect = async () => ({
      query: async (sql: string) => {
        executedStatements.push(sql);
        if (sql.includes('current_database()')) {
          if (mockIdentityMode === 'throw') {
            throw new Error(`connection error secret=${TEST_SECRET}`);
          }
          if (mockIdentityMode === 'unavailable') {
            return { rows: [], rowCount: 0 };
          }
          if (mockIdentityMode === 'mismatch_schema') {
            return {
              rows: [{ db_name: 'neondb', schema_name: 'private', db_user: 'test_owner', neon_project_id: TEST_PROJECT_ID, neon_branch_id: TEST_BRANCH_ID }],
              rowCount: 1,
            };
          }
          if (mockIdentityMode === 'missing_schema') {
            return {
              rows: [{ db_name: 'neondb', schema_name: null, db_user: 'test_owner', neon_project_id: TEST_PROJECT_ID, neon_branch_id: TEST_BRANCH_ID }],
              rowCount: 1,
            };
          }
          if (mockIdentityMode === 'mismatch_project') {
            return {
              rows: [{ db_name: 'neondb', schema_name: 'public', db_user: 'test_owner', neon_project_id: 'proj_wrong', neon_branch_id: TEST_BRANCH_ID }],
              rowCount: 1,
            };
          }
          if (mockIdentityMode === 'missing_project') {
            return {
              rows: [{ db_name: 'neondb', schema_name: 'public', db_user: 'test_owner', neon_project_id: null, neon_branch_id: TEST_BRANCH_ID }],
              rowCount: 1,
            };
          }
          if (mockIdentityMode === 'mismatch_branch') {
            return {
              rows: [{ db_name: 'neondb', schema_name: 'public', db_user: 'test_owner', neon_project_id: TEST_PROJECT_ID, neon_branch_id: 'br_wrong' }],
              rowCount: 1,
            };
          }
          if (mockIdentityMode === 'missing_branch') {
            return {
              rows: [{ db_name: 'neondb', schema_name: 'public', db_user: 'test_owner', neon_project_id: TEST_PROJECT_ID, neon_branch_id: null }],
              rowCount: 1,
            };
          }
          return {
            rows: [{ db_name: 'other_prod_db', schema_name: 'public', db_user: 'test_owner', neon_project_id: TEST_PROJECT_ID, neon_branch_id: TEST_BRANCH_ID }],
            rowCount: 1,
          };
        }
        throw new Error(`Unexpected SQL executed after identity failure: ${sql.slice(0, 60)}`);
      },
      release: () => {},
    });

    try {
      for (const mode of [
        'mismatch_db',
        'mismatch_schema',
        'missing_schema',
        'unavailable',
        'throw',
        'mismatch_project',
        'missing_project',
        'mismatch_branch',
        'missing_branch',
      ] as const) {
        mockIdentityMode = mode;
        executedStatements = [];
        await assert.rejects(
          () => runMigrations({ adapter, env: makeValidEnv() }),
          (err: unknown) => {
            assert.ok(err instanceof MigrationSafetyError);
            assert.equal(err.message.includes(TEST_SECRET), false);
            return true;
          },
          `Expected MigrationSafetyError for identity mode="${mode}"`
        );
        assert.equal(executedStatements.length, 1);
      }

      // Direct verifyConnectedDatabaseIdentity call also fails closed if env omits Neon IDs
      const fakeTarget = validateMigrationTarget(makeValidEnv());
      const missingIdEnv = makeValidEnv();
      delete missingIdEnv[MIGRATION_EXPECTED_NEON_PROJECT_ID_ENV];
      await assert.rejects(
        () =>
          verifyConnectedDatabaseIdentity(
            {
              query: async () => ({
                rows: [{ db_name: 'neondb', schema_name: 'public', db_user: 'test_owner', neon_project_id: TEST_PROJECT_ID, neon_branch_id: TEST_BRANCH_ID }],
              }),
            },
            fakeTarget,
            missingIdEnv
          ),
        MigrationSafetyError
      );
    } finally {
      pool.connect = origConnect;
      await adapter.close();
    }
  });

  it('issues ROLLBACK and executes migrations strictly in 001..006 order using mocks', async () => {
    const adapter = new PostgresNodeAdapter({ connectionString: TEST_URL, nodeEnv: 'test' });
    const pool = adapter.getPool();
    const origConnect = pool.connect;
    const queries: string[] = [];
    let releasedWithError: unknown = undefined;

    (pool as any).connect = async () => ({
      query: async (sql: string) => {
        queries.push(sql);
        if (sql.includes('current_database()')) {
          return {
            rows: [{ db_name: 'neondb', schema_name: 'public', db_user: 'test_owner', neon_project_id: 'proj_test', neon_branch_id: 'br_test' }],
            rowCount: 1,
          };
        }
        if (sql.includes("to_regclass('public.schema_migrations')")) {
          return { rows: [{ tbl: null }], rowCount: 1 };
        }
        if (sql.includes('002_phase2_jobs_audit.sql')) {
          throw new Error('simulated migration 002 failure');
        }
        if (sql === 'ROLLBACK;') {
          throw new Error('simulated rollback failure');
        }
        return { rows: [], rowCount: 0 };
      },
      release: (err?: unknown) => {
        releasedWithError = err;
      },
    });

    try {
      await assert.rejects(
        () =>
          runMigrations({
            adapter,
            env: makeValidEnv({
              VERIQ_MIGRATION_EXPECTED_NEON_PROJECT_ID: 'proj_test',
              VERIQ_MIGRATION_EXPECTED_NEON_BRANCH_ID: 'br_test',
            }),
          }),
        /simulated migration 002 failure/
      );
      // Order: identity -> SET lock_timeout -> SET statement_timeout -> to_regclass -> 001 -> 002 (throws) -> ROLLBACK
      assert.ok(queries[0].includes('current_database()'));
      assert.equal(queries[1], `SET lock_timeout = '${TEST_LOCK_TIMEOUT_MS}ms';`);
      assert.equal(queries[2], `SET statement_timeout = '${TEST_STATEMENT_TIMEOUT_MS}ms';`);
      assert.ok(queries[3].includes("to_regclass('public.schema_migrations')"));
      assert.ok(queries[4].includes('001_init_hybrid_schema.sql'));
      assert.ok(queries[5].includes('002_phase2_jobs_audit.sql'));
      assert.equal(queries[6], 'ROLLBACK;');
      // If ROLLBACK itself fails, client must be destroyed (released with error)
      assert.ok(releasedWithError instanceof Error);
    } finally {
      pool.connect = origConnect;
      await adapter.close();
    }
  });

  it('decodes percent-encoded database names to match current_database() and rejects malformed encodings', async () => {
    const cases = [
      { encoded: 'veriq%20test', decoded: 'veriq test' },
      { encoded: 'my%2Ddb', decoded: 'my-db' },
    ];

    for (const tc of cases) {
      const encodedUrl = `postgresql://test_owner:${TEST_SECRET}@${TEST_HOST}:5432/${tc.encoded}?sslmode=verify-full`;
      const target = validateMigrationTarget(makeValidEnv({ DATABASE_URL: encodedUrl }));
      assert.equal(target.databaseName, tc.decoded);

      const adapter = new PostgresNodeAdapter({ connectionString: encodedUrl, nodeEnv: 'test' });
      const pool = adapter.getPool();
      const origConnect = pool.connect;
      const queries: string[] = [];

      (pool as any).connect = async () => ({
        query: async (sql: string) => {
          queries.push(sql);
          if (sql.includes('current_database()')) {
            return {
              rows: [
                {
                  db_name: tc.decoded,
                  schema_name: 'public',
                  db_user: 'test_owner',
                  neon_project_id: TEST_PROJECT_ID,
                  neon_branch_id: TEST_BRANCH_ID,
                },
              ],
              rowCount: 1,
            };
          }
          if (sql.includes("to_regclass('public.schema_migrations')")) {
            return { rows: [{ tbl: 'public.schema_migrations' }], rowCount: 1 };
          }
          if (sql.includes('SELECT version FROM public.schema_migrations')) {
            return {
              rows: ['001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011', '012', '013', '015', '016', '017', '018', '019'].map((version) => ({ version })),
              rowCount: 18,
            };
          }
          return { rows: [], rowCount: 0 };
        },
        release: () => {},
      });

      try {
        const result = await runMigrations({
          adapter,
          env: makeValidEnv({ DATABASE_URL: encodedUrl }),
        });
        assert.equal(result.total, 18);
        assert.equal(result.skipped.length, 18);
        assert.equal(result.applied.length, 0);
        assert.ok(queries[0].includes('current_database()'));
      } finally {
        pool.connect = origConnect;
        await adapter.close();
      }
    }

    for (const badEncodedDb of ['bad%ZZdb', 'veriq%2Fother', 'veriq%5Cother', 'veriq%0Adb', '%20', '%20veriq']) {
      const badUrl = `postgresql://test_owner:${TEST_SECRET}@${TEST_HOST}:5432/${badEncodedDb}?sslmode=verify-full`;
      assert.throws(
        () => validateMigrationTarget(makeValidEnv({ DATABASE_URL: badUrl })),
        (err: unknown) => {
          assert.ok(err instanceof MigrationSafetyError);
          assert.equal(err.message.includes(TEST_SECRET), false);
          assert.equal(err.message.includes(badUrl), false);
          return true;
        },
        `Expected rejection for malformed encoded database name "${badEncodedDb}"`
      );
    }
  });

  it('reports migration version, filename, SQLSTATE, rollback status, and redacts secrets on failure', async () => {
    const adapter = new PostgresNodeAdapter({ connectionString: TEST_URL, nodeEnv: 'test' });
    const pool = adapter.getPool();
    const origConnect = pool.connect;
    let mode: 'mig_ok_rb' | 'mig_fail_rb' | 'outside_mig' | 'bad_sqlstate' = 'mig_ok_rb';
    let releasedErr: unknown = undefined;
    let badCode: unknown = 'TOOLONG';

    (pool as any).connect = async () => ({
      query: async (sql: string) => {
        if (sql.includes('current_database()')) {
          return {
            rows: [
              {
                db_name: 'neondb',
                schema_name: 'public',
                db_user: 'test_owner',
                neon_project_id: TEST_PROJECT_ID,
                neon_branch_id: TEST_BRANCH_ID,
              },
            ],
            rowCount: 1,
          };
        }
        if (sql.includes("to_regclass('public.schema_migrations')")) {
          if (mode === 'outside_mig') {
            const pgErr = new Error(`ledger check failed on ${TEST_URL}`) as Error & { code?: string };
            pgErr.code = '42501';
            throw pgErr;
          }
          return { rows: [{ tbl: null }], rowCount: 1 };
        }
        if (sql.includes('002_phase2_jobs_audit.sql')) {
          const pgErr = new Error(
            `canceling statement due to lock timeout on ${TEST_URL}`
          ) as Error & { code?: unknown };
          pgErr.code = mode === 'bad_sqlstate' ? badCode : '55P03';
          throw pgErr;
        }
        if (sql === 'ROLLBACK;' && mode === 'mig_fail_rb') {
          throw new Error(`rollback connection dropped on ${TEST_URL}`);
        }
        return { rows: [], rowCount: 0 };
      },
      release: (err?: unknown) => {
        releasedErr = err;
      },
    });

    try {
      // Case 1: migration fails, ROLLBACK succeeds
      await assert.rejects(
        () => runMigrations({ adapter, env: makeValidEnv() }),
        (err: unknown) => {
          assert.ok(err instanceof MigrationExecutionError);
          assert.equal(err.version, '002');
          assert.equal(err.filename, '002_phase2_jobs_audit.sql');
          assert.equal(err.rollbackStatus, 'ok');
          assert.equal(err.sqlState, '55P03');
          assert.match(err.message, /002_phase2_jobs_audit\.sql/);
          assert.match(err.message, /rollback=ok/);
          assert.match(err.message, /sqlstate=55P03/);
          assert.equal(err.message.includes(TEST_SECRET), false);
          return true;
        }
      );
      assert.equal(releasedErr, undefined);

      // Case 2: migration fails AND ROLLBACK fails — both error and client.release(err) must be redacted
      mode = 'mig_fail_rb';
      releasedErr = undefined;
      await assert.rejects(
        () => runMigrations({ adapter, env: makeValidEnv() }),
        (err: unknown) => {
          assert.ok(err instanceof MigrationExecutionError);
          assert.equal(err.rollbackStatus, 'failed');
          assert.match(err.message, /rollback=failed/);
          assert.match(err.message, /rollback error:/);
          assert.equal(err.message.includes(TEST_SECRET), false);
          return true;
        }
      );
      assert.ok(releasedErr instanceof Error);
      assert.equal(releasedErr.message.includes(TEST_SECRET), false);

      // Case 3: failure outside active migration (tableCheck) -> rollbackStatus='not_needed', redacted, SQLSTATE kept
      mode = 'outside_mig';
      releasedErr = undefined;
      await assert.rejects(
        () => runMigrations({ adapter, env: makeValidEnv() }),
        (err: unknown) => {
          assert.ok(err instanceof MigrationExecutionError);
          assert.equal(err.version, 'runner');
          assert.equal(err.filename, 'table_check');
          assert.equal(err.rollbackStatus, 'not_needed');
          assert.equal(err.sqlState, '42501');
          assert.equal(err.message.includes(TEST_SECRET), false);
          return true;
        }
      );

      // Case 4: invalid SQLSTATE values must yield sqlState=null (valid 5-char PG SQLSTATEs like '42501' remain preserved)
      mode = 'bad_sqlstate';
      for (const invalidCode of ['TOOLONG', '55p03', 42501, '1234', null]) {
        badCode = invalidCode;
        await assert.rejects(
          () => runMigrations({ adapter, env: makeValidEnv() }),
          (err: unknown) => {
            assert.ok(err instanceof MigrationExecutionError);
            assert.equal(err.sqlState, null, `Expected null sqlState for code=${String(invalidCode)}`);
            return true;
          }
        );
      }
    } finally {
      pool.connect = origConnect;
      await adapter.close();
    }
  });

  it('R-05: requires mandatory lock/statement timeout env vars, validates boundaries, and runs RESET cleanup', async () => {
    // Missing or empty/whitespace lock or statement timeout must fail closed
    assert.throws(() => parseMigrationExecutionTimeouts({} as NodeJS.ProcessEnv), MigrationSafetyError);
    assert.throws(
      () =>
        parseMigrationExecutionTimeouts({
          [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: '60000',
        } as NodeJS.ProcessEnv),
      /VERIQ_MIGRATION_LOCK_TIMEOUT_MS/
    );
    assert.throws(
      () =>
        parseMigrationExecutionTimeouts({
          [MIGRATION_LOCK_TIMEOUT_MS_ENV]: '5000',
        } as NodeJS.ProcessEnv),
      /VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS/
    );
    assert.throws(
      () =>
        parseMigrationExecutionTimeouts({
          [MIGRATION_LOCK_TIMEOUT_MS_ENV]: '   ',
          [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: '60000',
        } as NodeJS.ProcessEnv),
      /VERIQ_MIGRATION_LOCK_TIMEOUT_MS/
    );
    assert.throws(
      () =>
        parseMigrationExecutionTimeouts({
          [MIGRATION_LOCK_TIMEOUT_MS_ENV]: '5000',
          [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: '   ',
        } as NodeJS.ProcessEnv),
      /VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS/
    );

    // Exact valid boundary values
    assert.deepEqual(
      parseMigrationExecutionTimeouts({
        [MIGRATION_LOCK_TIMEOUT_MS_ENV]: '1',
        [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: '1',
      } as NodeJS.ProcessEnv),
      { lockTimeoutMs: 1, statementTimeoutMs: 1 }
    );
    assert.deepEqual(
      parseMigrationExecutionTimeouts({
        [MIGRATION_LOCK_TIMEOUT_MS_ENV]: '300000',
        [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: '3600000',
      } as NodeJS.ProcessEnv),
      { lockTimeoutMs: 300000, statementTimeoutMs: 3600000 }
    );

    // Out-of-range and malformed values
    for (const badVal of ['0', '-5', '500ms', '1.5', '999999999', '9007199254740993', "5000'; DROP TABLE documents;--"]) {
      assert.throws(
        () =>
          parseMigrationExecutionTimeouts({
            [MIGRATION_LOCK_TIMEOUT_MS_ENV]: badVal,
            [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: '60000',
          } as NodeJS.ProcessEnv),
        MigrationSafetyError
      );
      assert.throws(
        () =>
          parseMigrationExecutionTimeouts({
            [MIGRATION_LOCK_TIMEOUT_MS_ENV]: '5000',
            [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: badVal,
          } as NodeJS.ProcessEnv),
        MigrationSafetyError
      );
    }
    assert.throws(
      () =>
        parseMigrationExecutionTimeouts({
          [MIGRATION_LOCK_TIMEOUT_MS_ENV]: '300001',
          [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: '60000',
        } as NodeJS.ProcessEnv),
      MigrationSafetyError
    );
    assert.throws(
      () =>
        parseMigrationExecutionTimeouts({
          [MIGRATION_LOCK_TIMEOUT_MS_ENV]: '5000',
          [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: '3600001',
        } as NodeJS.ProcessEnv),
      MigrationSafetyError
    );

    const adapter = new PostgresNodeAdapter({ connectionString: TEST_URL, nodeEnv: 'test' });
    const pool = adapter.getPool();
    const origConnect = pool.connect;
    let connectCalled = false;
    let queries: string[] = [];
    let failReset = false;
    let releasedErr: unknown = undefined;

    (pool as any).connect = async () => {
      connectCalled = true;
      return {
        query: async (sql: string) => {
          queries.push(sql);
          if (failReset && sql === 'RESET lock_timeout;') {
            throw new Error(`reset failed on ${TEST_URL}`);
          }
          if (sql.includes('current_database()')) {
            return {
              rows: [
                {
                  db_name: 'neondb',
                  schema_name: 'public',
                  db_user: 'test_owner',
                  neon_project_id: TEST_PROJECT_ID,
                  neon_branch_id: TEST_BRANCH_ID,
                },
              ],
              rowCount: 1,
            };
          }
          if (sql.includes("to_regclass('public.schema_migrations')")) {
            return { rows: [{ tbl: 'public.schema_migrations' }], rowCount: 1 };
          }
          if (sql.includes('SELECT version FROM public.schema_migrations')) {
            return {
              rows: ['001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011', '012', '013', '015', '016', '017', '018', '019'].map((version) => ({ version })),
              rowCount: 18,
            };
          }
          return { rows: [], rowCount: 0 };
        },
        release: (err?: unknown) => {
          releasedErr = err;
        },
      };
    };

    try {
      // Missing lock timeout rejects before connect
      const noLockEnv = makeValidEnv();
      delete noLockEnv[MIGRATION_LOCK_TIMEOUT_MS_ENV];
      await assert.rejects(() => runMigrations({ adapter, env: noLockEnv }), /VERIQ_MIGRATION_LOCK_TIMEOUT_MS/);
      assert.equal(connectCalled, false);

      // Missing statement timeout rejects before connect
      const noStmtEnv = makeValidEnv();
      delete noStmtEnv[MIGRATION_STATEMENT_TIMEOUT_MS_ENV];
      await assert.rejects(() => runMigrations({ adapter, env: noStmtEnv }), /VERIQ_MIGRATION_STATEMENT_TIMEOUT_MS/);
      assert.equal(connectCalled, false);

      // Invalid lock timeout rejects before connect
      await assert.rejects(
        () =>
          runMigrations({
            adapter,
            env: makeValidEnv({ [MIGRATION_LOCK_TIMEOUT_MS_ENV]: 'not-a-number' }),
          }),
        MigrationSafetyError
      );
      assert.equal(connectCalled, false);

      // Invalid statement timeout rejects before connect
      await assert.rejects(
        () =>
          runMigrations({
            adapter,
            env: makeValidEnv({ [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: '3600001' }),
          }),
        MigrationSafetyError
      );
      assert.equal(connectCalled, false);

      // Valid timeouts are applied AND reset before client release
      queries = [];
      releasedErr = undefined;
      await runMigrations({
        adapter,
        env: makeValidEnv({
          [MIGRATION_LOCK_TIMEOUT_MS_ENV]: '5000',
          [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: '60000',
        }),
      });
      assert.ok(queries[0].includes('current_database()'));
      assert.equal(queries[1], "SET lock_timeout = '5000ms';");
      assert.equal(queries[2], "SET statement_timeout = '60000ms';");
      assert.ok(queries.includes('RESET lock_timeout;'));
      assert.ok(queries.includes('RESET statement_timeout;'));
      assert.equal(releasedErr, undefined);

      // If RESET fails, client must be destroyed with a redacted error
      failReset = true;
      releasedErr = undefined;
      await runMigrations({
        adapter,
        env: makeValidEnv({
          [MIGRATION_LOCK_TIMEOUT_MS_ENV]: '5000',
          [MIGRATION_STATEMENT_TIMEOUT_MS_ENV]: '60000',
        }),
      });
      assert.ok(releasedErr instanceof Error);
      assert.equal(releasedErr.message.includes(TEST_SECRET), false);
    } finally {
      pool.connect = origConnect;
      await adapter.close();
    }
  });

  it('keeps read-only audit SQL files mutation-free and backup role SQL least-privileged', () => {
    const stripSqlComments = (sql: string): string =>
      sql
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .split('\n')
        .filter((line) => !line.trimStart().startsWith('--'))
        .join('\n');

    const findForbiddenGrant = (sql: string): string | null => {
      const statements = sql.split(/;|\\gexec\b/i);
      for (const stmt of statements) {
        const grantMatch = stmt.match(/\bGRANT\b([\s\S]*?)(?:\bON\b|$)/i);
        if (!grantMatch) continue;
        if (/\b(?:INSERT|UPDATE|DELETE|TRUNCATE|ALL|CREATE|REFERENCES|TRIGGER)\b/i.test(grantMatch[1])) {
          return stmt.trim();
        }
      }
      return null;
    };

    // Self-check conservative GRANT detector catches comma-separated write privileges
    assert.ok(findForbiddenGrant('GRANT SELECT, INSERT ON TABLE public.documents TO veriq_backup_ro;'));
    assert.ok(findForbiddenGrant('GRANT USAGE, CREATE ON SCHEMA public TO veriq_backup_ro;'));
    assert.equal(findForbiddenGrant('GRANT SELECT ON TABLE public.documents TO veriq_backup_ro;'), null);
    assert.equal(
      findForbiddenGrant("SELECT format('GRANT CONNECT ON DATABASE %I TO r', current_database())\n\\gexec\nREVOKE ALL ON SCHEMA public FROM r;"),
      null
    );

    const auditFiles = [
      'db/audit/neon_production_readonly_audit.sql',
      'db/audit/neon_test_branch_readonly_audit.sql',
    ];
    for (const relPath of auditFiles) {
      const content = fs.readFileSync(path.resolve(process.cwd(), relPath), 'utf8');
      const codeOnly = stripSqlComments(content);
      assert.match(codeOnly, /\bBEGIN\s+READ\s+ONLY\s*;/i);
      assert.match(codeOnly, /\bROLLBACK\s*;/i);
      assert.doesNotMatch(codeOnly, /\bCOMMIT\s*;/i);
      assert.doesNotMatch(codeOnly, /\b(?:INSERT|UPDATE|DELETE|TRUNCATE|DROP|ALTER|CREATE|GRANT|REVOKE)\b/i);
      assert.doesNotMatch(codeOnly, /\binet_server_addr\s*\(/i);
      assert.doesNotMatch(codeOnly, /\bpg_authid\b/i);
      assert.doesNotMatch(codeOnly, /\bpg_get_functiondef\s*\(/i);
      assert.doesNotMatch(codeOnly, /::regclass::text/i);
      assert.doesNotMatch(codeOnly, /\binformation_schema\.(?:columns|role_table_grants)\b/i);
      assert.doesNotMatch(codeOnly, /\bFROM\s+public\.schema_migrations\b/i, 'Block B must remain commented out');
      // Missing-ledger-safe LEFT JOIN check
      assert.match(codeOnly, /to_regclass\('public\.schema_migrations'\)\s+IS\s+NOT\s+NULL[\s\S]*LEFT\s+JOIN\s+pg_catalog\.pg_namespace/i);
      assert.match(codeOnly, /pg_catalog\.pg_auth_members/i);
    }

    // Production A5 reconciliation must scope expected/extra tagging to public base/partitioned tables
    const prodAuditCode = stripSqlComments(
      fs.readFileSync(path.resolve(process.cwd(), 'db/audit/neon_production_readonly_audit.sql'), 'utf8')
    );
    assert.match(prodAuditCode, /NON_PUBLIC_SCHEMA_OBJECT/);
    assert.match(prodAuditCode, /NON_TABLE_OBJECT/);

    // Test audit must include function EXECUTE ACL inspection
    const testAuditCode = stripSqlComments(
      fs.readFileSync(path.resolve(process.cwd(), 'db/audit/neon_test_branch_readonly_audit.sql'), 'utf8')
    );
    assert.match(testAuditCode, /pg_catalog\.pg_proc[\s\S]*aclexplode/i);

    const backupRoleSql = fs.readFileSync(
      path.resolve(process.cwd(), 'db/roles/004_backup_readonly_role.sql'),
      'utf8'
    );
    const backupRoleCode = stripSqlComments(backupRoleSql);
    assert.match(backupRoleCode, /\\getenv\s+veriq_backup_ro_verifier\s+VERIQ_BACKUP_RO_PG_VERIFIER/);
    assert.match(backupRoleCode, /\\if\s+:\{\?veriq_backup_ro_verifier\}/);
    assert.match(backupRoleCode, /\\quit\s+1/);
    assert.match(backupRoleCode, /\^SCRAM-SHA-256\\\$\[1-9\]\[0-9\]\*:/);
    assert.doesNotMatch(backupRoleCode, /\^SCRAM-SHA-256\\\$\[0-9\]\+:/);
    assert.match(backupRoleCode, /NOSUPERUSER\s+NOCREATEDB\s+NOCREATEROLE\s+NOREPLICATION\s+NOBYPASSRLS/i);
    assert.match(backupRoleCode, /default_transaction_read_only\s*=\s*on/i);
    assert.equal(findForbiddenGrant(backupRoleCode), null, 'Backup role must not hold write/DDL grants');

    // Verify all 9 canonical tables and both actual sequences are granted
    for (const table of [
      'public.crawl_domains',
      'public.crawl_urls',
      'public.documents',
      'public.crawl_runs',
      'public.crawl_jobs',
      'public.revoked_tokens',
      'public.audit_logs',
      'public.crawler_workers',
      'public.schema_migrations',
    ]) {
      assert.match(backupRoleCode, new RegExp(table.replace('.', '\\.')));
    }
    for (const seq of ['public.crawl_domains_id_seq', 'public.crawl_urls_id_seq']) {
      assert.match(backupRoleCode, new RegExp(seq.replace('.', '\\.')));
    }

    const provisionAll = fs.readFileSync(
      path.resolve(process.cwd(), 'db/roles/provision_all_roles.sql'),
      'utf8'
    );
    assert.doesNotMatch(provisionAll, /004_backup_readonly_role\.sql/);
  });
});

describe('Live Neon server identity schema verification (neonBranchGuard)', () => {
  const baseTarget: ValidatedLiveNeonTarget = {
    normalizedDsn: 'postgresql://veriq_api_history:test@ep-veriq-rm-test.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full',
    hostname: TEST_HOST,
    allowedHostname: TEST_HOST,
    databaseName: 'neondb',
    username: 'veriq_api_history',
    expectedUsername: 'veriq_api_history',
    expectedNeonProjectId: TEST_PROJECT_ID,
    expectedNeonBranchId: TEST_BRANCH_ID,
    blockedHosts: new Set([PROD_BLOCKED_HOST, PROD_BLOCKED_POOLER_HOST]),
  };

  it('(ক) allows default schema "pg_catalog" when databaseUser is "veriq_api_history"', async () => {
    const client = {
      query: async () => ({
        rows: [
          {
            db_name: 'neondb',
            schema_name: 'pg_catalog',
            db_user: 'veriq_api_history',
            neon_project_id: TEST_PROJECT_ID,
            neon_branch_id: TEST_BRANCH_ID,
          },
        ],
      }),
    };

    const identity = await verifyLiveNeonServerIdentity(client, baseTarget);
    assert.equal(identity.schemaName, 'pg_catalog');
    assert.equal(identity.databaseUser, 'veriq_api_history');
    assert.equal(identity.databaseName, 'neondb');
  });

  it('(খ) blocks default schema "pg_catalog" when databaseUser is any other role', async () => {
    const otherRoleTarget: ValidatedLiveNeonTarget = {
      ...baseTarget,
      username: 'test_owner',
      expectedUsername: 'test_owner',
    };

    const client = {
      query: async () => ({
        rows: [
          {
            db_name: 'neondb',
            schema_name: 'pg_catalog',
            db_user: 'test_owner',
            neon_project_id: TEST_PROJECT_ID,
            neon_branch_id: TEST_BRANCH_ID,
          },
        ],
      }),
    };

    await assert.rejects(
      () => verifyLiveNeonServerIdentity(client, otherRoleTarget),
      (err: unknown) => {
        assert.ok(err instanceof NeonBranchGuardError);
        assert.match(err.message, /connected default schema "pg_catalog" is not "public"/);
        return true;
      }
    );
  });
});

