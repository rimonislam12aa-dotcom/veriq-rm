import test, { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { URL } from 'node:url';
import { PostgresNodeAdapter, PostgresConfigurationError } from '../server/postgresAdapter.js';
import { retrieveCorpusCandidates } from '../server/corpusRetrieval.js';

const LIVE_ENABLED = process.env.VERIQ_PG16_LIVE_TESTS === '1';
const RO_DSN = (process.env.VERIQ_PG16_RO_DSN ?? '').trim();
const CRAWLER_DSN = (process.env.VERIQ_PG16_CRAWLER_DSN ?? '').trim();
const TLS_MODE = (process.env.VERIQ_PG16_TLS_MODE ?? '').trim().toLowerCase();
const TLS_CA_FILE = (process.env.VERIQ_PG16_TLS_CA_FILE ?? '').trim();
const TLS_UNTRUSTED_CA_FILE = (process.env.VERIQ_PG16_TLS_UNTRUSTED_CA_FILE ?? '').trim();

function assertLoopbackDsn(dsn: string, label: string): URL {
  const parsed = new URL(dsn);
  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new Error(`${label} must use postgresql:// or postgres://`);
  }
  const host = parsed.hostname.toLowerCase();
  if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') {
    throw new Error(`ABORT: Refusing live Node.js PG test against non-loopback ${label} host ${host}`);
  }
  return parsed;
}

function buildDsnWithQuery(baseDsn: string, params: Record<string, string>): string {
  const parsed = new URL(baseDsn);
  for (const [k, v] of Object.entries(params)) {
    parsed.searchParams.set(k, v);
  }
  return parsed.toString();
}

function buildDsnWithBadPassword(baseDsn: string, badPass: string): string {
  const parsed = new URL(baseDsn);
  parsed.password = badPass;
  return parsed.toString();
}

describe('PostgresNodeAdapter Live PostgreSQL 16 Integration Tests', () => {
  const skipReason = LIVE_ENABLED
    ? false
    : 'Requires live PostgreSQL 16 test database (run via scripts/verify-pg16.sh)';

  it('connects to live PostgreSQL 16, executes parameterized read-only queries, and enforces BEGIN READ ONLY', { skip: skipReason }, async () => {
    assert.ok(RO_DSN, 'VERIQ_PG16_RO_DSN must be set when VERIQ_PG16_LIVE_TESTS=1');
    assert.ok(CRAWLER_DSN, 'VERIQ_PG16_CRAWLER_DSN must be set when VERIQ_PG16_LIVE_TESTS=1');
    assertLoopbackDsn(RO_DSN, 'VERIQ_PG16_RO_DSN');
    assertLoopbackDsn(CRAWLER_DSN, 'VERIQ_PG16_CRAWLER_DSN');

    const roAdapter = new PostgresNodeAdapter({
      connectionString: RO_DSN,
      nodeEnv: 'development',
      env: {},
    });
    const crawlerAdapter = new PostgresNodeAdapter({
      connectionString: CRAWLER_DSN,
      nodeEnv: 'development',
      env: {},
    });

    const ns = `nodelive-${crypto.randomUUID().slice(0, 8)}`;
    const testDomain = `${ns}.example.org`;

    try {
      assert.equal(await roAdapter.healthCheck(), true);
      assert.equal(await crawlerAdapter.healthCheck(), true);

      // Seed test domain + English & Bangla documents using crawler role
      const domRes = await crawlerAdapter.query<{ id: number }>(
        `
        INSERT INTO public.crawl_domains (domain, display_name, base_url, category_hint, primary_language)
        VALUES ($1, $2, $3, 'International Organization', 'bilingual')
        RETURNING id;
        `,
        [testDomain, 'VERIQ Node Live Domain', `https://${testDomain}`]
      );
      const domId = Number(domRes.rows[0]?.id);
      assert.ok(domId > 0);

      const enUrl = `https://${testDomain}/reports/node-en-solar`;
      const enHash = crypto.createHash('sha256').update(enUrl).digest('hex');
      const enBody = 'Distributed solar microgrid storage resilience guidelines for South Asia.';
      await crawlerAdapter.query(
        `
        INSERT INTO public.documents (
          domain_id, canonical_url, url_hash, doi, title_original, title_normalized,
          publisher, domain, category_hint, language, publication_date, publication_date_source,
          excerpt, extracted_text, normalized_text, content_sha256, word_count, authority_tier
        ) VALUES (
          $1, $2, $3, $4, $5, $6,
          'VERIQ Node Lab', $7, 'International Organization', 'en', '2025-05-01', 'meta_tag',
          $8, $9, $10, $11, 9, 88
        );
        `,
        [
          domId,
          enUrl,
          enHash,
          '10.2471/veriq.node.2025',
          'Distributed Solar Microgrid Resilience',
          'distributed solar microgrid resilience',
          testDomain,
          'Summary on distributed solar microgrid resilience.',
          enBody,
          enBody.toLowerCase(),
          crypto.createHash('sha256').update(`${ns}:en`).digest('hex'),
        ]
      );

      const bnUrl = `https://${testDomain}/reports/node-bn-solar`;
      const bnHash = crypto.createHash('sha256').update(bnUrl).digest('hex');
      const bnBody = 'বাংলাদেশ উপকূলীয় অঞ্চলে সৌরবিদ্যুৎ ও নিরাপদ পানীয় জল ব্যবস্থা।';
      await crawlerAdapter.query(
        `
        INSERT INTO public.documents (
          domain_id, canonical_url, url_hash, title_original, title_normalized,
          publisher, domain, category_hint, language,
          excerpt, extracted_text, normalized_text, content_sha256, word_count, authority_tier
        ) VALUES (
          $1, $2, $3, $4, $5,
          'VERIQ Bangla Lab', $6, 'International Organization', 'bn',
          $7, $8, $9, $10, 8, 86
        );
        `,
        [
          domId,
          bnUrl,
          bnHash,
          'উপকূলীয় সৌরবিদ্যুৎ ব্যবস্থা ২০২৫',
          'উপকূলীয় সৌরবিদ্যুৎ ব্যবস্থা 2025',
          testDomain,
          'উপকূলীয় অঞ্চলে সৌরবিদ্যুৎ প্রকল্পের সারসংক্ষেপ।',
          bnBody,
          'বাংলাদেশ উপকূলীয় অঞ্চল সৌরবিদ্যুৎ নিরাপদ পানীয় জল ব্যবস্থা',
          crypto.createHash('sha256').update(`${ns}:bn`).digest('hex'),
        ]
      );

      // Parameterized readOnlyQuery succeeds
      const roRows = await roAdapter.readOnlyQuery<{ canonical_url: string; language: string }>(
        'SELECT canonical_url, language FROM public.documents WHERE domain = $1 ORDER BY language ASC;',
        [testDomain]
      );
      assert.equal(roRows.rows.length, 2);
      assert.equal(roRows.rows[0].language, 'bn');
      assert.equal(roRows.rows[1].language, 'en');

      // BEGIN READ ONLY blocks writes even on crawlerAdapter (which normally has INSERT privileges)
      await assert.rejects(
        crawlerAdapter.readOnlyQuery(
          `INSERT INTO public.crawl_domains (domain, display_name, base_url, category_hint) VALUES ($1, 'Blocked', $2, 'Other Web Source');`,
          [`ro-blocked-${ns}.example.org`, `https://ro-blocked-${ns}.example.org`]
        ),
        (err: any) => err?.code === '25006' || /read-only/i.test(String(err?.message))
      );

      // Read-only role cannot write via query() either
      await assert.rejects(
        roAdapter.query('DELETE FROM public.documents WHERE domain = $1;', [testDomain]),
        (err: any) => err?.code === '25006' || err?.code === '42501' || /read-only|permission denied/i.test(String(err?.message))
      );

      // Real corpusRetrieval.ts integration over live PostgreSQL 16 (EN + BN + SQL injection)
      const enCorpus = await retrieveCorpusCandidates('distributed solar microgrid resilience', {
        backend: 'postgres',
        postgresAdapter: roAdapter,
        languageFilter: 'en',
        limit: 10,
      });
      assert.equal(enCorpus.status.backend, 'postgres');
      assert.equal(enCorpus.status.available, true);
      assert.ok(enCorpus.candidates.some((c) => c.url === enUrl && c.doi === '10.2471/veriq.node.2025'));

      const bnCorpus = await retrieveCorpusCandidates('উপকূলীয় সৌরবিদ্যুৎ ২০২৫', {
        backend: 'postgres',
        postgresAdapter: roAdapter,
        languageFilter: 'bn',
        limit: 10,
      });
      assert.equal(bnCorpus.status.available, true);
      assert.ok(bnCorpus.candidates.some((c) => c.url === bnUrl));

      const injCorpus = await retrieveCorpusCandidates("microgrid'; DROP TABLE public.documents; --", {
        backend: 'postgres',
        env: {
          NODE_ENV: 'development',
          VERIQ_STORAGE_BACKEND: 'postgres',
          DATABASE_URL_READONLY: RO_DSN,
        } as NodeJS.ProcessEnv,
        limit: 5,
      });
      assert.equal(injCorpus.status.available, true);
    } finally {
      await roAdapter.close();
      await crawlerAdapter.close();
    }
  });

  it('enforces production TLS verification, rejects invalid/untrusted CAs, and sanitizes errors without exposing DSNs', { skip: skipReason }, async () => {
    assert.ok(RO_DSN, 'VERIQ_PG16_RO_DSN must be set when VERIQ_PG16_LIVE_TESTS=1');
    const parsed = assertLoopbackDsn(RO_DSN, 'VERIQ_PG16_RO_DSN');
    const secretPass = decodeURIComponent(parsed.password);
    assert.ok(secretPass.length >= 8);

    // 1. Production config rejects insecure sslmode & rejectUnauthorized=false
    for (const mode of ['disable', 'allow', 'prefer', 'no-verify']) {
      assert.throws(
        () =>
          new PostgresNodeAdapter({
            connectionString: buildDsnWithQuery(RO_DSN, { sslmode: mode }),
            nodeEnv: 'production',
            env: { NODE_ENV: 'production' },
          }),
        PostgresConfigurationError
      );
    }

    assert.throws(
      () =>
        new PostgresNodeAdapter({
          connectionString: buildDsnWithQuery(RO_DSN, { sslmode: 'verify-full' }),
          nodeEnv: 'production',
          env: { NODE_ENV: 'production', DATABASE_SSL_REJECT_UNAUTHORIZED: 'false' },
        }),
      PostgresConfigurationError
    );

    assert.throws(
      () =>
        new PostgresNodeAdapter({
          connectionString: buildDsnWithQuery(RO_DSN, { sslmode: 'verify-full' }),
          nodeEnv: 'production',
          env: { NODE_ENV: 'production', PGSSLMODE: 'disable' },
        }),
      PostgresConfigurationError
    );

    assert.throws(
      () =>
        new PostgresNodeAdapter({
          connectionString: buildDsnWithQuery(RO_DSN, { sslmode: 'verify-full' }),
          nodeEnv: 'production',
          env: { NODE_ENV: 'production', DATABASE_SSL_CA: 'invalid-pem-content' },
        }),
      PostgresConfigurationError
    );

    assert.throws(
      () =>
        new PostgresNodeAdapter({
          connectionString: buildDsnWithQuery(RO_DSN, { sslmode: 'verify-full' }),
          nodeEnv: 'production',
          env: { NODE_ENV: 'production', DATABASE_SSL_CA_FILE: '/nonexistent/veriq-ca-missing.pem' },
        }),
      PostgresConfigurationError
    );

    // 2. Database authentication & query failures must never expose DSN or password
    const wrongPass = 'WrongSecret!NotActualPassword999';
    const badAuthAdapter = new PostgresNodeAdapter({
      connectionString: buildDsnWithBadPassword(RO_DSN, wrongPass),
      nodeEnv: 'development',
      env: {},
    });
    try {
      await assert.rejects(
        badAuthAdapter.readOnlyQuery('SELECT 1;'),
        (err: Error) => {
          const full = `${err.message}\n${err.stack ?? ''}`;
          assert.equal(full.includes(wrongPass), false, 'Password leaked in error');
          assert.equal(full.includes('postgresql://'), false, 'DSN leaked in error');
          return true;
        }
      );
    } finally {
      await badAuthAdapter.close();
    }

    const roAdapter = new PostgresNodeAdapter({
      connectionString: RO_DSN,
      nodeEnv: 'development',
      env: {},
    });
    try {
      await assert.rejects(
        roAdapter.readOnlyQuery('SELECT * FROM public.nonexistent_veriq_table_xyz;'),
        (err: Error) => {
          const full = `${err.message}\n${err.stack ?? ''}`;
          assert.equal(full.includes(secretPass), false, 'Password leaked in SQL error');
          assert.equal(full.includes('postgresql://'), false, 'DSN leaked in SQL error');
          return true;
        }
      );
    } finally {
      await roAdapter.close();
    }

    // 3. Real TLS handshake verification against PostgreSQL 16 (mandatory in CI mode)
    if (TLS_MODE === 'required' || TLS_CA_FILE) {
      assert.ok(TLS_CA_FILE && fs.existsSync(TLS_CA_FILE), 'VERIQ_PG16_TLS_CA_FILE must exist for live TLS handshake verification');
      const caPem = fs.readFileSync(TLS_CA_FILE, 'utf8').trim();
      const tlsDsn = buildDsnWithQuery(RO_DSN, { sslmode: 'verify-full' });

      // 3a. Trusted CA file succeeds with active SSL session (pg_stat_ssl.ssl === true)
      const fileTlsAdapter = new PostgresNodeAdapter({
        connectionString: tlsDsn,
        nodeEnv: 'production',
        env: { NODE_ENV: 'production', DATABASE_SSL_CA_FILE: TLS_CA_FILE },
      });
      try {
        assert.deepStrictEqual(fileTlsAdapter.getTlsStatus(), {
          tlsEnabled: true,
          rejectUnauthorized: true,
          hasCustomCa: true,
        });
        const sslRes = await fileTlsAdapter.readOnlyQuery<{ ssl_used: boolean }>(
          'SELECT ssl AS ssl_used FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid();'
        );
        assert.equal(sslRes.rows[0]?.ssl_used, true, 'Expected active PostgreSQL TLS session via pg_catalog.pg_stat_ssl');
      } finally {
        await fileTlsAdapter.close();
      }

      // 3b. Trusted inline CA PEM succeeds with active SSL session
      const inlineTlsAdapter = new PostgresNodeAdapter({
        connectionString: tlsDsn,
        nodeEnv: 'production',
        env: { NODE_ENV: 'production', DATABASE_SSL_CA: caPem.replace(/\n/g, '\\n') },
      });
      try {
        const sslRes = await inlineTlsAdapter.readOnlyQuery<{ ssl_used: boolean }>(
          'SELECT ssl AS ssl_used FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid();'
        );
        assert.equal(sslRes.rows[0]?.ssl_used, true);
      } finally {
        await inlineTlsAdapter.close();
      }

      // 3c. Missing custom CA (system CAs only) rejects self-signed test CA in real TLS handshake
      const noCaAdapter = new PostgresNodeAdapter({
        connectionString: tlsDsn,
        nodeEnv: 'production',
        env: { NODE_ENV: 'production' },
      });
      try {
        await assert.rejects(
          noCaAdapter.readOnlyQuery('SELECT ssl AS ssl_used FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid();'),
          (err: Error) => {
            const full = `${err.message}\n${err.stack ?? ''}`;
            assert.equal(full.includes(secretPass), false);
            assert.match(err.message, /certificate|self-signed|unable to verify|unable to get local issuer/i);
            return true;
          }
        );
      } finally {
        await noCaAdapter.close();
      }

      // 3d. Untrusted CA file rejects real TLS handshake
      if (TLS_UNTRUSTED_CA_FILE) {
        assert.ok(fs.existsSync(TLS_UNTRUSTED_CA_FILE), 'VERIQ_PG16_TLS_UNTRUSTED_CA_FILE must exist');
        const untrustedAdapter = new PostgresNodeAdapter({
          connectionString: tlsDsn,
          nodeEnv: 'production',
          env: { NODE_ENV: 'production', DATABASE_SSL_CA_FILE: TLS_UNTRUSTED_CA_FILE },
        });
        try {
          await assert.rejects(
            untrustedAdapter.readOnlyQuery('SELECT ssl AS ssl_used FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid();'),
            (err: Error) => {
              const full = `${err.message}\n${err.stack ?? ''}`;
              assert.equal(full.includes(secretPass), false);
              assert.match(err.message, /certificate|self-signed|unable to verify|unable to get local issuer/i);
              return true;
            }
          );
        } finally {
          await untrustedAdapter.close();
        }
      }
    }
  });
});
