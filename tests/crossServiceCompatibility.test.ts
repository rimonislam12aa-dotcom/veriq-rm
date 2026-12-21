import test, { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'path';
import { PostgresNodeAdapter } from '../server/postgresAdapter.js';

describe('Cross-Service Compatibility & Hybrid Schema Integration Tests', () => {
  const migrationsDir = path.resolve(process.cwd(), 'db/migrations');
  const rolesDir = path.resolve(process.cwd(), 'db/roles');

  it('verifies migration 001 defines shared tables and authority_tier for Python and Node.js', () => {
    const sql = fs.readFileSync(path.join(migrationsDir, '001_init_hybrid_schema.sql'), 'utf8');
    assert.match(sql, /CREATE TABLE IF NOT EXISTS public\.crawl_domains/i);
    assert.match(sql, /CREATE TABLE IF NOT EXISTS public\.crawl_urls/i);
    assert.match(sql, /CREATE TABLE IF NOT EXISTS public\.documents/i);
    assert.match(sql, /CREATE TABLE IF NOT EXISTS public\.crawl_runs/i);
    assert.match(sql, /authority_tier/i);
  });

  it('verifies migration 002 & 003 define phase 2 jobs, audit logs, and search vectors', () => {
    const sql002 = fs.readFileSync(path.join(migrationsDir, '002_phase2_jobs_audit.sql'), 'utf8');
    assert.match(sql002, /CREATE TABLE IF NOT EXISTS public\.crawl_jobs/i);
    assert.match(sql002, /CREATE TABLE IF NOT EXISTS public\.audit_logs/i);
    assert.match(sql002, /CREATE TABLE IF NOT EXISTS public\.revoked_tokens/i);

    const sql003 = fs.readFileSync(path.join(migrationsDir, '003_phase1b_hardening_and_fts.sql'), 'utf8');
    assert.match(sql003, /search_vector_en/i);
  });

  it('verifies least-privilege database roles are correctly provisioned', () => {
    const rolesSql = fs.readFileSync(path.join(rolesDir, '002_provision_roles.sql'), 'utf8');
    assert.match(rolesSql, /veriq_crawler_rw/i);
    assert.match(rolesSql, /veriq_api_ro/i);

    const adminRolesSql = fs.readFileSync(path.join(rolesDir, '003_phase2_admin_roles.sql'), 'utf8');
    assert.match(adminRolesSql, /veriq_api_admin/i);
    assert.match(adminRolesSql, /NOSUPERUSER/i);
  });

  it('verifies Node.js PostgresNodeAdapter uses parameterized queries and connection pooling', async () => {
    const adapter = new PostgresNodeAdapter({ connectionString: 'postgresql://veriq_admin:secret@127.0.0.1:5432/veriq_hybrid' });
    const pool = adapter.getPool();

    const mockQueries: Array<{ text: string; params?: any[] }> = [];
    const mockClient = {
      query: async (text: string, params?: any[]) => {
        mockQueries.push({ text, params });
        return { rows: [{ id: 'doc-uuid-123' }], rowCount: 1 };
      },
      release: () => {}
    };

    const originalConnect = pool.connect;
    (pool as any).connect = async () => mockClient;

    try {
      await adapter.transaction(async (client) => {
        await client.query(
          'INSERT INTO public.documents (canonical_url, title_original, domain) VALUES ($1, $2, $3)',
          ['https://who.int/report', 'WHO Report', 'who.int']
        );
      });

      assert.strictEqual(mockQueries.length, 3); // BEGIN, INSERT, COMMIT
      assert.strictEqual(mockQueries[1].text.includes('$1'), true);
      assert.deepStrictEqual(mockQueries[1].params, ['https://who.int/report', 'WHO Report', 'who.int']);
    } finally {
      pool.connect = originalConnect;
      await adapter.close();
    }
  });
});
