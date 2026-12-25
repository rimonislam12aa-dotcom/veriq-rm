import test, { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import os from 'os';
import path from 'path';
import { createVeriqApp } from '../server.js';

describe('Operational Database Health Check Endpoint Tests', () => {
  it('defaults to postgres backend and returns 503 degraded when PostgreSQL env vars are unset', async () => {
    const { app, store } = await createVeriqApp({
      skipFrontendMiddleware: true,
      getEnv: () => ({
        NODE_ENV: 'test',
        STRICT_ENV_VALIDATION: 'false',
      }),
    });

    const http = await import('http');
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, resolve));
    const addr = server.address() as import('net').AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const res = await fetch(`${baseUrl}/api/health`);
      assert.strictEqual(res.status, 503);
      assert.strictEqual(res.headers.get('x-content-type-options'), 'nosniff');
      assert.strictEqual(res.headers.get('x-frame-options'), null);

      const json = (await res.json()) as {
        ok: boolean;
        status: string;
        backend: string;
        corpusBackend: string;
        adminStoreBackend: string;
        postgresConfigured: boolean;
        postgresHealthy: boolean | null;
        message: string;
        timestamp: string;
        searchConfigured: boolean;
        adminAuthConfigured: boolean;
        crawlerWorkerRemoteConfigured: boolean;
        provider: string;
        model: string;
        searchModel: string;
        geminiGroundingEnabled: boolean;
      };
      assert.strictEqual(json.ok, false);
      assert.strictEqual(json.status, 'degraded');
      assert.strictEqual(json.backend, 'postgres');
      assert.strictEqual(json.corpusBackend, 'postgres');
      assert.strictEqual(json.adminStoreBackend, 'postgres');
      assert.strictEqual(json.postgresConfigured, false);
      assert.strictEqual(json.postgresHealthy, false);
      assert.strictEqual(typeof json.message, 'string');
      assert.strictEqual(typeof json.timestamp, 'string');
      assert.strictEqual(typeof json.searchConfigured, 'boolean');
      assert.strictEqual(typeof json.adminAuthConfigured, 'boolean');
      assert.strictEqual(typeof json.crawlerWorkerRemoteConfigured, 'boolean');
      assert.strictEqual(typeof json.provider, 'string');
      assert.strictEqual(typeof json.model, 'string');
      assert.strictEqual(typeof json.searchModel, 'string');
      assert.strictEqual(typeof json.geminiGroundingEnabled, 'boolean');

      const corsRejected = await fetch(`${baseUrl}/api/health`, {
        headers: { Origin: 'https://evil.example.com' },
      });
      assert.strictEqual(corsRejected.status, 403);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await store.close();
    }
  });

  it('returns 200 ok with postgres backend when a healthy PostgresNodeAdapter is configured', async () => {
    const { PostgresNodeAdapter } = await import('../server/postgresAdapter.js');
    const adapter = new PostgresNodeAdapter({
      connectionString: 'postgresql://veriq_admin:secret@127.0.0.1:5432/veriq_hybrid',
      nodeEnv: 'test',
      env: { NODE_ENV: 'test' },
    });
    const pool = adapter.getPool();
    (pool as any).query = async (sql: string) => {
      if (sql.includes('SELECT 1')) {
        return { rows: [{ health: 1 }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    };

    const { app, store } = await createVeriqApp({
      skipFrontendMiddleware: true,
      postgresAdapter: adapter,
      getEnv: () => ({
        NODE_ENV: 'test',
        STRICT_ENV_VALIDATION: 'false',
        PGHOST: '127.0.0.1',
        PGPORT: '5432',
        PGDATABASE: 'veriq_hybrid',
        PGUSER: 'veriq_admin',
        PGPASSWORD: 'secret',
      }),
    });

    const http = await import('http');
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, resolve));
    const addr = server.address() as import('net').AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const res = await fetch(`${baseUrl}/api/health`);
      assert.strictEqual(res.status, 200);
      const json = (await res.json()) as {
        ok: boolean;
        status: string;
        backend: string;
        corpusBackend: string;
        corpusHealthy: boolean;
        adminStoreBackend: string;
        adminStoreHealthy: boolean;
        postgresConfigured: boolean;
        postgresHealthy: boolean | null;
      };
      assert.strictEqual(json.ok, true);
      assert.strictEqual(json.status, 'ok');
      assert.strictEqual(json.backend, 'postgres');
      assert.strictEqual(json.corpusBackend, 'postgres');
      assert.strictEqual(json.corpusHealthy, true);
      assert.strictEqual(json.adminStoreBackend, 'postgres');
      assert.strictEqual(json.adminStoreHealthy, true);
      assert.strictEqual(json.postgresConfigured, true);
      assert.strictEqual(json.postgresHealthy, true);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await store.close();
      await adapter.close();
    }
  });

  it('returns 503 degraded without exposing secrets when explicit SQLite database health check fails', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-health-fail-'));
    const dbPath = path.join(tmpDir, 'health_fail.sqlite3');
    const { app, store } = await createVeriqApp({
      sqlitePath: dbPath,
      skipFrontendMiddleware: true,
      getEnv: () => ({
        NODE_ENV: 'test',
        STRICT_ENV_VALIDATION: 'false',
        VERIQ_STORAGE_BACKEND: 'sqlite',
        GEMINI_API_KEY: ['AIza', 'SyDummyHealthTestKey1234567890'].join(''),
      }),
    });
    store.healthCheck = () => false;

    const http = await import('http');
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, resolve));
    const addr = server.address() as import('net').AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const res = await fetch(`${baseUrl}/api/health`);
      assert.strictEqual(res.status, 503);
      const raw = await res.text();
      assert.strictEqual(raw.includes(['AIza', 'SyDummyHealthTestKey'].join('')), false);
      const json = JSON.parse(raw) as { ok: boolean; status: string; backend: string; message: string };
      assert.strictEqual(json.ok, false);
      assert.strictEqual(json.status, 'degraded');
      assert.strictEqual(json.backend, 'sqlite');
      assert.strictEqual(json.message, 'SQLite health check query failed');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('respects explicit VERIQ_STORAGE_BACKEND=sqlite even when DATABASE_URL is present', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-health-sqlite-explicit-'));
    const dbPath = path.join(tmpDir, 'health_sqlite_explicit.sqlite3');
    const { app, store } = await createVeriqApp({
      sqlitePath: dbPath,
      skipFrontendMiddleware: true,
      getEnv: () => ({
        NODE_ENV: 'test',
        STRICT_ENV_VALIDATION: 'false',
        VERIQ_STORAGE_BACKEND: 'sqlite',
        DATABASE_URL: 'postgresql://u:p@127.0.0.1:5432/veriq',
      }),
    });

    const http = await import('http');
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, resolve));
    const addr = server.address() as import('net').AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const res = await fetch(`${baseUrl}/api/health`);
      assert.strictEqual(res.status, 200);
      const json = (await res.json()) as {
        ok: boolean;
        status: string;
        backend: string;
        corpusBackend: string;
        corpusHealthy: boolean;
        adminStoreBackend: string;
        adminStoreHealthy: boolean;
        postgresConfigured: boolean;
        postgresHealthy: boolean | null;
      };
      assert.strictEqual(json.ok, true);
      assert.strictEqual(json.status, 'ok');
      assert.strictEqual(json.backend, 'sqlite');
      assert.strictEqual(json.corpusBackend, 'sqlite');
      assert.strictEqual(json.corpusHealthy, true);
      assert.strictEqual(json.adminStoreBackend, 'sqlite');
      assert.strictEqual(json.adminStoreHealthy, true);
      assert.strictEqual(json.postgresConfigured, true);
      assert.strictEqual(json.postgresHealthy, null);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('returns 503 degraded when VERIQ_STORAGE_BACKEND=postgres has missing or unreachable DSN without leaking secrets', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-health-pg-degraded-'));
    const dbPath = path.join(tmpDir, 'health_pg_degraded.sqlite3');
    let currentEnv: NodeJS.ProcessEnv = {
      NODE_ENV: 'test',
      STRICT_ENV_VALIDATION: 'false',
      VERIQ_STORAGE_BACKEND: 'postgres',
    };
    const { app, store } = await createVeriqApp({
      sqlitePath: dbPath,
      skipFrontendMiddleware: true,
      getEnv: () => currentEnv,
    });

    const http = await import('http');
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, resolve));
    const addr = server.address() as import('net').AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // 1. Missing DSN
      const missingRes = await fetch(`${baseUrl}/api/health`);
      assert.strictEqual(missingRes.status, 503);
      const missingJson = (await missingRes.json()) as {
        ok: boolean;
        status: string;
        backend: string;
        corpusHealthy: boolean;
        adminStoreHealthy: boolean;
        postgresHealthy: boolean | null;
      };
      assert.strictEqual(missingJson.ok, false);
      assert.strictEqual(missingJson.status, 'degraded');
      assert.strictEqual(missingJson.backend, 'postgres');
      assert.strictEqual(missingJson.corpusHealthy, false);
      assert.strictEqual(missingJson.adminStoreHealthy, true);
      assert.strictEqual(missingJson.postgresHealthy, false);

      // 2. Unreachable Postgres DSN (credentials must never leak)
      currentEnv = {
        NODE_ENV: 'test',
        STRICT_ENV_VALIDATION: 'false',
        VERIQ_STORAGE_BACKEND: 'postgres',
        DATABASE_URL: 'postgresql://pg_secret_user:pg_secret_pass@127.0.0.1:1/veriq',
      };
      const connFailRes = await fetch(`${baseUrl}/api/health`);
      assert.strictEqual(connFailRes.status, 503);
      const raw = await connFailRes.text();
      assert.strictEqual(raw.includes('pg_secret_user'), false);
      assert.strictEqual(raw.includes('pg_secret_pass'), false);
      const connFailJson = JSON.parse(raw) as {
        ok: boolean;
        status: string;
        backend: string;
        postgresHealthy: boolean | null;
      };
      assert.strictEqual(connFailJson.ok, false);
      assert.strictEqual(connFailJson.status, 'degraded');
      assert.strictEqual(connFailJson.backend, 'postgres');
      assert.strictEqual(connFailJson.postgresHealthy, false);

      // 3. Invalid VERIQ_STORAGE_BACKEND value
      currentEnv = {
        NODE_ENV: 'test',
        STRICT_ENV_VALIDATION: 'false',
        VERIQ_STORAGE_BACKEND: 'redis',
      };
      const invalidRes = await fetch(`${baseUrl}/api/health`);
      assert.strictEqual(invalidRes.status, 503);
      const invalidJson = (await invalidRes.json()) as {
        ok: boolean;
        status: string;
        corpusHealthy: boolean;
        message: string;
      };
      assert.strictEqual(invalidJson.ok, false);
      assert.strictEqual(invalidJson.status, 'degraded');
      assert.strictEqual(invalidJson.corpusHealthy, false);
      assert.match(invalidJson.message, /Invalid VERIQ_STORAGE_BACKEND/i);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('reports non-secret historyConfigured and historyBackend on /api/health without leaking DSNs or credentials', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-health-history-'));
    const dbPath = path.join(tmpDir, 'health_history.sqlite3');
    const http = await import('http');

    // 1. SQLite backend -> historyConfigured: true, historyBackend: 'sqlite'
    const sqliteApp = await createVeriqApp({
      sqlitePath: dbPath,
      skipFrontendMiddleware: true,
      getEnv: () => ({
        NODE_ENV: 'test',
        STRICT_ENV_VALIDATION: 'false',
        VERIQ_STORAGE_BACKEND: 'sqlite',
      }),
    });
    const sqliteServer = http.createServer(sqliteApp.app);
    await new Promise<void>((resolve) => sqliteServer.listen(0, resolve));
    const sqlitePort = (sqliteServer.address() as import('net').AddressInfo).port;
    try {
      const res = await fetch(`http://127.0.0.1:${sqlitePort}/api/health`);
      assert.strictEqual(res.status, 200);
      const json = (await res.json()) as {
        historyConfigured: boolean;
        historyBackend: string;
      };
      assert.strictEqual(json.historyConfigured, true);
      assert.strictEqual(json.historyBackend, 'sqlite');
    } finally {
      await new Promise<void>((resolve) => sqliteServer.close(() => resolve()));
      await sqliteApp.store.close();
    }

    // 2. Postgres backend with privileged/wrong DSN role -> historyConfigured: false, zero secret leakage
    const pgApp = await createVeriqApp({
      skipFrontendMiddleware: true,
      getEnv: () => ({
        NODE_ENV: 'production',
        STRICT_ENV_VALIDATION: 'false',
        VERIQ_STORAGE_BACKEND: 'postgres',
        DATABASE_URL_HISTORY:
          'postgresql://secret_owner_user:super_secret_pw@ep-secret-pooler.us-east-1.aws.neon.tech/neondb?sslmode=verify-full',
      }),
    });
    const pgServer = http.createServer(pgApp.app);
    await new Promise<void>((resolve) => pgServer.listen(0, resolve));
    const pgPort = (pgServer.address() as import('net').AddressInfo).port;
    try {
      const res = await fetch(`http://127.0.0.1:${pgPort}/api/health`);
      const raw = await res.text();
      assert.strictEqual(raw.includes('secret_owner_user'), false);
      assert.strictEqual(raw.includes('super_secret_pw'), false);
      assert.strictEqual(raw.includes('ep-secret-pooler'), false);
      assert.strictEqual(raw.includes('neon.tech'), false);
      assert.strictEqual(raw.includes('postgresql://'), false);
      const json = JSON.parse(raw) as {
        historyConfigured: boolean;
        historyBackend: string;
      };
      assert.strictEqual(json.historyConfigured, false);
      assert.strictEqual(json.historyBackend, 'postgres');
    } finally {
      await new Promise<void>((resolve) => pgServer.close(() => resolve()));
      await pgApp.store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

