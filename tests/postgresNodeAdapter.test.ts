import test, { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { PostgresNodeAdapter, PostgresConfigurationError } from '../server/postgresAdapter.js';

const require = createRequire(import.meta.url);
const ConnectionParameters = require('pg/lib/connection-parameters.js');

const SYNTHETIC_CA_PEM = [
  '-----BEGIN CERTIFICATE-----',
  'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsyntheticTestCertData',
  '-----END CERTIFICATE-----',
].join('\n');

describe('PostgresNodeAdapter Unit Tests', () => {
  const validDsn = 'postgresql://veriq_admin:secret@127.0.0.1:5432/veriq_hybrid';
  const prodDsn = 'postgresql://veriq_api_ro:secret@db.internal.example.com:5432/veriq_hybrid?sslmode=verify-full';

  it('rejects empty or placeholder DSN configuration', () => {
    assert.throws(() => new PostgresNodeAdapter({ connectionString: '' }), PostgresConfigurationError);
    assert.throws(() => new PostgresNodeAdapter({ connectionString: 'postgresql://user:CHANGE_ME@localhost/db' }), PostgresConfigurationError);
    assert.throws(() => new PostgresNodeAdapter({ connectionString: 'sqlite:///:memory:' }), PostgresConfigurationError);
  });

  it('accepts valid PostgreSQL connection strings and preserves non-TLS local development by default', async () => {
    const adapter = new PostgresNodeAdapter({
      connectionString: validDsn,
      nodeEnv: 'development',
      env: {},
    });
    assert.ok(adapter);
    assert.deepStrictEqual(adapter.getTlsStatus(), {
      tlsEnabled: false,
      rejectUnauthorized: false,
      hasCustomCa: false,
    });
    const pool = adapter.getPool();
    assert.strictEqual((pool as any).options.ssl, undefined);
    await adapter.close();
  });

  it('enforces certificate verification in production and never sets rejectUnauthorized: false', async () => {
    const adapter = new PostgresNodeAdapter({
      connectionString: prodDsn,
      nodeEnv: 'production',
      env: { NODE_ENV: 'production' },
    });
    assert.deepStrictEqual(adapter.getTlsStatus(), {
      tlsEnabled: true,
      rejectUnauthorized: true,
      hasCustomCa: false,
    });
    const pool = adapter.getPool();
    const sslOpts = (pool as any).options.ssl;
    assert.ok(sslOpts && typeof sslOpts === 'object');
    assert.strictEqual(sslOpts.rejectUnauthorized, true);
    const resolvedParams = new ConnectionParameters((pool as any).options);
    assert.deepStrictEqual(resolvedParams.ssl, { rejectUnauthorized: true });
    assert.doesNotMatch(String((pool as any).options.connectionString), /[?&](ssl|sslmode|uselibpqcompat)=/i);
    await adapter.close();
  });

  it('supports explicit trusted CA configuration in production via inline PEM and CA file', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-pg-ca-'));
    const caPath = path.join(tmpDir, 'ca.pem');
    fs.writeFileSync(caPath, SYNTHETIC_CA_PEM, 'utf8');

    try {
      const inlineAdapter = new PostgresNodeAdapter({
        connectionString: prodDsn,
        nodeEnv: 'production',
        env: { NODE_ENV: 'production', DATABASE_SSL_CA: SYNTHETIC_CA_PEM.replace(/\n/g, '\\n') },
      });
      assert.deepStrictEqual(inlineAdapter.getTlsStatus(), {
        tlsEnabled: true,
        rejectUnauthorized: true,
        hasCustomCa: true,
      });
      const inlineSsl = (inlineAdapter.getPool() as any).options.ssl;
      assert.strictEqual(inlineSsl.rejectUnauthorized, true);
      assert.strictEqual(inlineSsl.ca, SYNTHETIC_CA_PEM);
      const inlineResolved = new ConnectionParameters((inlineAdapter.getPool() as any).options);
      assert.deepStrictEqual(inlineResolved.ssl, { rejectUnauthorized: true, ca: SYNTHETIC_CA_PEM });
      await inlineAdapter.close();

      const fileAdapter = new PostgresNodeAdapter({
        connectionString: prodDsn,
        nodeEnv: 'production',
        env: { NODE_ENV: 'production', DATABASE_SSL_CA_FILE: caPath },
      });
      assert.deepStrictEqual(fileAdapter.getTlsStatus(), {
        tlsEnabled: true,
        rejectUnauthorized: true,
        hasCustomCa: true,
      });
      const fileSsl = (fileAdapter.getPool() as any).options.ssl;
      assert.strictEqual(fileSsl.rejectUnauthorized, true);
      assert.strictEqual(fileSsl.ca, SYNTHETIC_CA_PEM);
      const fileResolved = new ConnectionParameters((fileAdapter.getPool() as any).options);
      assert.deepStrictEqual(fileResolved.ssl, { rejectUnauthorized: true, ca: SYNTHETIC_CA_PEM });
      await fileAdapter.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('fails safely in production when sslmode or CA configuration is insecure or invalid', () => {
    for (const mode of ['disable', 'no-verify', 'allow', 'prefer']) {
      assert.throws(
        () =>
          new PostgresNodeAdapter({
            connectionString: `postgresql://veriq_api_ro:secret@db.internal.example.com:5432/veriq_hybrid?sslmode=${mode}`,
            nodeEnv: 'production',
            env: { NODE_ENV: 'production' },
          }),
        PostgresConfigurationError
      );
      assert.throws(
        () =>
          new PostgresNodeAdapter({
            connectionString: prodDsn,
            nodeEnv: 'production',
            env: { NODE_ENV: 'production', PGSSLMODE: mode },
          }),
        PostgresConfigurationError
      );
    }

    assert.throws(
      () =>
        new PostgresNodeAdapter({
          connectionString: prodDsn,
          nodeEnv: 'production',
          env: { NODE_ENV: 'production', DATABASE_SSL_REJECT_UNAUTHORIZED: 'false' },
        }),
      PostgresConfigurationError
    );

    assert.throws(
      () =>
        new PostgresNodeAdapter({
          connectionString: prodDsn,
          nodeEnv: 'production',
          env: { NODE_ENV: 'production', DATABASE_SSL_CA: 'not-a-valid-pem' },
        }),
      PostgresConfigurationError
    );

    assert.throws(
      () =>
        new PostgresNodeAdapter({
          connectionString: prodDsn,
          nodeEnv: 'production',
          env: { NODE_ENV: 'production', DATABASE_SSL_CA_FILE: '/nonexistent/veriq-missing-ca.pem' },
        }),
      PostgresConfigurationError
    );
  });

  it('initializes pool and handles health check with mocked pool', async () => {
    const adapter = new PostgresNodeAdapter({ connectionString: validDsn });
    const pool = adapter.getPool();

    const originalQuery = pool.query;
    (pool as any).query = async (text: string, params?: any[]) => {
      assert.strictEqual(text, 'SELECT 1 AS health;');
      return { rows: [{ health: 1 }], rowCount: 1 };
    };

    try {
      const isHealthy = await adapter.healthCheck();
      assert.strictEqual(isHealthy, true);
    } finally {
      pool.query = originalQuery;
      await adapter.close();
    }
  });

  it('handles transaction commit successfully', async () => {
    const adapter = new PostgresNodeAdapter({ connectionString: validDsn });
    const pool = adapter.getPool();

    const mockQueries: string[] = [];
    const mockClient = {
      query: async (sql: string, params?: any[]) => {
        mockQueries.push(sql);
        return { rows: [] };
      },
      release: () => {}
    };

    const originalConnect = pool.connect;
    (pool as any).connect = async () => mockClient;

    try {
      const result = await adapter.transaction(async (client) => {
        await client.query('INSERT INTO public.crawl_domains (domain) VALUES ($1)', ['who.int']);
        return 'success';
      });

      assert.strictEqual(result, 'success');
      assert.deepStrictEqual(mockQueries, [
        'BEGIN',
        'INSERT INTO public.crawl_domains (domain) VALUES ($1)',
        'COMMIT'
      ]);
    } finally {
      pool.connect = originalConnect;
      await adapter.close();
    }
  });

  it('handles transaction rollback on error', async () => {
    const adapter = new PostgresNodeAdapter({ connectionString: validDsn });
    const pool = adapter.getPool();

    const mockQueries: string[] = [];
    const mockClient = {
      query: async (sql: string, params?: any[]) => {
        mockQueries.push(sql);
        if (sql.includes('INSERT')) {
          throw new Error('Database constraint violation');
        }
        return { rows: [] };
      },
      release: () => {}
    };

    const originalConnect = pool.connect;
    (pool as any).connect = async () => mockClient;

    try {
      await assert.rejects(
        adapter.transaction(async (client) => {
          await client.query('INSERT INTO public.crawl_domains (domain) VALUES ($1)', ['who.int']);
        }),
        /Database constraint violation/
      );

      assert.deepStrictEqual(mockQueries, [
        'BEGIN',
        'INSERT INTO public.crawl_domains (domain) VALUES ($1)',
        'ROLLBACK'
      ]);
    } finally {
      pool.connect = originalConnect;
      await adapter.close();
    }
  });

  it('DEFECT-02: rejects insecure ssl, uselibpqcompat, case-insensitive, and duplicate sslmode overrides in production', () => {
    const rejectedQueryStrings = [
      'ssl=false',
      'ssl=0',
      'ssl=no',
      'ssl=off',
      'ssl=no-verify',
      'SSL=FALSE',
      'Ssl=No-Verify',
      'uselibpqcompat=true&sslmode=require',
      'USELIBPQCOMPAT=TRUE',
      'sslmode=verify-full&sslmode=disable',
      'SSLMODE=VERIFY-FULL&SSLMODE=NO-VERIFY',
    ];

    for (const qs of rejectedQueryStrings) {
      assert.throws(
        () =>
          new PostgresNodeAdapter({
            connectionString: `postgresql://veriq_api_ro:secret@db.internal.example.com:5432/veriq_hybrid?${qs}`,
            nodeEnv: 'production',
            env: { NODE_ENV: 'production' },
          }),
        PostgresConfigurationError,
        `Expected production rejection for query string: ${qs}`
      );
    }
  });

  it('DEFECT-01: readOnlyQuery() safely discards broken clients on rollback/BEGIN failure, preserves primary error, and releases exactly once', async () => {
    // Case 1: query failure + rollback failure -> discards via release(rbErr), preserves query error, exact-once release
    {
      const adapter = new PostgresNodeAdapter({ connectionString: validDsn });
      const pool = adapter.getPool();
      const rbErr = new Error('rollback socket terminated');
      const releases: unknown[] = [];
      const mockQueries: string[] = [];
      const mockClient = {
        query: async (sql: string) => {
          mockQueries.push(sql);
          if (sql.startsWith('SELECT')) throw new Error('primary read failure');
          if (sql === 'ROLLBACK') throw rbErr;
          return { rows: [] };
        },
        release: (err?: unknown) => {
          releases.push(err);
        },
      };
      const originalConnect = pool.connect;
      (pool as any).connect = async () => mockClient;
      try {
        await assert.rejects(adapter.readOnlyQuery('SELECT 1'), /primary read failure/);
        assert.deepStrictEqual(mockQueries, ['BEGIN READ ONLY', 'SELECT 1', 'ROLLBACK']);
        assert.strictEqual(releases.length, 1);
        assert.strictEqual(releases[0], rbErr);
      } finally {
        pool.connect = originalConnect;
        await adapter.close();
      }
    }

    // Case 2: BEGIN READ ONLY failure -> skips ROLLBACK, discards via release(beginErr), preserves BEGIN error
    {
      const adapter = new PostgresNodeAdapter({ connectionString: validDsn });
      const pool = adapter.getPool();
      const beginErr = new Error('cannot start read-only tx');
      const releases: unknown[] = [];
      const mockQueries: string[] = [];
      const mockClient = {
        query: async (sql: string) => {
          mockQueries.push(sql);
          if (sql === 'BEGIN READ ONLY') throw beginErr;
          return { rows: [] };
        },
        release: (err?: unknown) => {
          releases.push(err);
        },
      };
      const originalConnect = pool.connect;
      (pool as any).connect = async () => mockClient;
      try {
        await assert.rejects(adapter.readOnlyQuery('SELECT 1'), /cannot start read-only tx/);
        assert.deepStrictEqual(mockQueries, ['BEGIN READ ONLY']);
        assert.strictEqual(releases.length, 1);
        assert.strictEqual(releases[0], beginErr);
      } finally {
        pool.connect = originalConnect;
        await adapter.close();
      }
    }

    // Case 3: query failure + successful ROLLBACK -> preserves query error, clean release (undefined), exact-once
    {
      const adapter = new PostgresNodeAdapter({ connectionString: validDsn });
      const pool = adapter.getPool();
      const releases: unknown[] = [];
      const mockQueries: string[] = [];
      const mockClient = {
        query: async (sql: string) => {
          mockQueries.push(sql);
          if (sql.startsWith('SELECT')) throw new Error('syntax boom');
          return { rows: [] };
        },
        release: (err?: unknown) => {
          releases.push(err);
        },
      };
      const originalConnect = pool.connect;
      (pool as any).connect = async () => mockClient;
      try {
        await assert.rejects(adapter.readOnlyQuery('SELECT bad'), /syntax boom/);
        assert.deepStrictEqual(mockQueries, ['BEGIN READ ONLY', 'SELECT bad', 'ROLLBACK']);
        assert.strictEqual(releases.length, 1);
        assert.strictEqual(releases[0], undefined);
      } finally {
        pool.connect = originalConnect;
        await adapter.close();
      }
    }
  });

  it('DEFECT-01: transaction() safely discards broken clients on rollback/BEGIN failure, preserves primary error, and releases exactly once', async () => {
    // Case 1: callback failure + rollback failure -> discards via release(rbErr), preserves callback error, exact-once
    {
      const adapter = new PostgresNodeAdapter({ connectionString: validDsn });
      const pool = adapter.getPool();
      const rbErr = new Error('tx rollback dropped');
      const releases: unknown[] = [];
      const mockQueries: string[] = [];
      const mockClient = {
        query: async (sql: string) => {
          mockQueries.push(sql);
          if (sql === 'ROLLBACK') throw rbErr;
          return { rows: [] };
        },
        release: (err?: unknown) => {
          releases.push(err);
        },
      };
      const originalConnect = pool.connect;
      (pool as any).connect = async () => mockClient;
      try {
        await assert.rejects(
          adapter.transaction(async () => {
            throw new Error('original callback error');
          }),
          /original callback error/
        );
        assert.deepStrictEqual(mockQueries, ['BEGIN', 'ROLLBACK']);
        assert.strictEqual(releases.length, 1);
        assert.strictEqual(releases[0], rbErr);
      } finally {
        pool.connect = originalConnect;
        await adapter.close();
      }
    }

    // Case 2: BEGIN failure -> skips ROLLBACK, discards via release(beginErr), preserves BEGIN error
    {
      const adapter = new PostgresNodeAdapter({ connectionString: validDsn });
      const pool = adapter.getPool();
      const beginErr = new Error('tx begin failed');
      const releases: unknown[] = [];
      const mockQueries: string[] = [];
      const mockClient = {
        query: async (sql: string) => {
          mockQueries.push(sql);
          if (sql === 'BEGIN') throw beginErr;
          return { rows: [] };
        },
        release: (err?: unknown) => {
          releases.push(err);
        },
      };
      const originalConnect = pool.connect;
      (pool as any).connect = async () => mockClient;
      try {
        await assert.rejects(
          adapter.transaction(async () => 'never-runs'),
          /tx begin failed/
        );
        assert.deepStrictEqual(mockQueries, ['BEGIN']);
        assert.strictEqual(releases.length, 1);
        assert.strictEqual(releases[0], beginErr);
      } finally {
        pool.connect = originalConnect;
        await adapter.close();
      }
    }

    // Case 3: exact-once clean release on commit and on error with successful ROLLBACK
    {
      const adapter = new PostgresNodeAdapter({ connectionString: validDsn });
      const pool = adapter.getPool();
      const commitReleases: unknown[] = [];
      const errReleases: unknown[] = [];
      let call = 0;
      const originalConnect = pool.connect;
      (pool as any).connect = async () => {
        const target = call++ === 0 ? commitReleases : errReleases;
        return {
          query: async () => ({ rows: [] }),
          release: (err?: unknown) => target.push(err),
        };
      };
      try {
        const val = await adapter.transaction(async () => 'ok');
        assert.strictEqual(val, 'ok');
        await assert.rejects(
          adapter.transaction(async () => {
            throw new Error('handled error');
          }),
          /handled error/
        );
        assert.strictEqual(commitReleases.length, 1);
        assert.strictEqual(commitReleases[0], undefined);
        assert.strictEqual(errReleases.length, 1);
        assert.strictEqual(errReleases[0], undefined);
      } finally {
        pool.connect = originalConnect;
        await adapter.close();
      }
    }
  });

  it('R-05 Finding A (Tests A1-A4): transaction() sanitizes Error stacks & nested causes while preserving diagnostics, SQLSTATE codes, ROLLBACK, and exact-once release', async () => {
    const adapter = new PostgresNodeAdapter({ connectionString: validDsn });
    const pool = adapter.getPool();
    const synKey = ['AIza', 'SyPgTxStackSecret1234567890'].join('');
    const synOpenAi = ['sk-', 'proj-PgTxNestedSecret999999'].join('');
    const originalConnect = pool.connect;

    try {
      // Test A1 + A2 + A3: Error with benign message, sensitive stack, SQLSTATE code, and driver extra property
      const queries1: string[] = [];
      const releases1: unknown[] = [];
      (pool as any).connect = async () => ({
        query: async (sql: string) => {
          queries1.push(sql);
          return { rows: [] };
        },
        release: (err?: unknown) => releases1.push(err),
      });

      const txErr = Object.assign(new Error('Transaction constraint violation'), {
        code: '23505',
        detail: `Key secret=${synKey}`,
      });
      txErr.stack = [
        'Error: Transaction constraint violation',
        `    at runTx (/app/applet/server/postgresAdapter.ts:378:15)`,
        `    at connect (postgresql://tx_stack_u:TxStackPass99@db.example.invalid/veriq?api_key=${synKey})`,
      ].join('\n');

      await assert.rejects(
        adapter.transaction(async () => {
          throw txErr;
        }),
        (err: unknown) => {
          assert.ok(err instanceof Error);
          assert.notStrictEqual(err, txErr);
          assert.match(err.message, /Transaction constraint violation/);
          assert.strictEqual((err as { code?: string }).code, '23505');
          assert.strictEqual((err as { detail?: unknown }).detail, undefined);
          const combined = `${err.message}\n${err.stack ?? ''}`;
          assert.doesNotMatch(combined, /tx_stack_u|TxStackPass99|db\.example\.invalid|postgresAdapter\.ts|\/app\/applet/);
          assert.strictEqual(combined.includes(synKey), false);
          return true;
        }
      );
      assert.deepStrictEqual(queries1, ['BEGIN', 'ROLLBACK']);
      assert.strictEqual(releases1.length, 1);
      assert.strictEqual(releases1[0], undefined);

      // Test A4: Nested Error.cause chain with sensitive values and stacks cannot bypass sanitization
      const queries2: string[] = [];
      const releases2: unknown[] = [];
      (pool as any).connect = async () => ({
        query: async (sql: string) => {
          queries2.push(sql);
          return { rows: [] };
        },
        release: (err?: unknown) => releases2.push(err),
      });

      const deepCause = new Error(
        `Root cause DSN=postgresql://nested_u:NestedPass88@ep-test-1234.us-east-2.aws.neon.tech/veriq token=${synOpenAi}`
      );
      deepCause.stack = `Error: deep\n    at inner (/app/applet/server/phase2Db.ts:10:2)`;
      const outerErr = Object.assign(
        new Error('Outer transaction failure', {
          cause: new Error(`Middle failure x-api-key: ${synKey}`, { cause: deepCause }),
        }),
        { code: '40001' }
      );
      outerErr.stack = `Error: Outer\n    at outer (/app/applet/server/postgresAdapter.ts:390:5)`;

      await assert.rejects(
        adapter.transaction(async () => {
          throw outerErr;
        }),
        (err: unknown) => {
          assert.ok(err instanceof Error);
          assert.match(err.message, /Outer transaction failure/);
          assert.strictEqual((err as { code?: string }).code, '40001');
          assert.strictEqual((err as { cause?: unknown }).cause, undefined);
          const combined = `${err.message}\n${err.stack ?? ''}`;
          assert.doesNotMatch(
            combined,
            /nested_u|NestedPass88|ep-test-1234|neon\.tech|phase2Db\.ts|postgresAdapter\.ts/
          );
          assert.strictEqual(combined.includes(synKey), false);
          assert.strictEqual(combined.includes(synOpenAi), false);
          return true;
        }
      );
      assert.deepStrictEqual(queries2, ['BEGIN', 'ROLLBACK']);
      assert.strictEqual(releases2.length, 1);
      assert.strictEqual(releases2[0], undefined);
    } finally {
      pool.connect = originalConnect;
      await adapter.close();
    }
  });
});
