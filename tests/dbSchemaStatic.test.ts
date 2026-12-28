import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();

function readRepoFile(relPath: string): string {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

function assertBalancedSqlTokens(sql: string, label: string): void {
  // Strip single-line SQL comments and dollar-quoted blocks before checking delimiter balance
  const withoutComments = sql
    .split('\n')
    .filter((line) => !line.trimStart().startsWith('--') && !line.trimStart().startsWith('\\'))
    .join('\n');

  let parenDepth = 0;
  let inSingleQuote = false;

  for (let i = 0; i < withoutComments.length; i++) {
    const ch = withoutComments[i];
    if (ch === "'" && withoutComments[i + 1] === "'") {
      i++;
      continue;
    }
    if (ch === "'") {
      inSingleQuote = !inSingleQuote;
      continue;
    }
    if (inSingleQuote) continue;
    if (ch === '(') parenDepth++;
    if (ch === ')') parenDepth--;
    assert.ok(parenDepth >= 0, `${label}: unexpected closing parenthesis at index ${i}`);
  }

  assert.equal(inSingleQuote, false, `${label}: unclosed single-quoted string literal`);
  assert.equal(parenDepth, 0, `${label}: unbalanced parentheses`);
}

test('Phase 1 SQL migration defines PG16 extensions, 4 core tables, 25k limit, and immutable generated FTS columns', () => {
  const sql = readRepoFile('db/migrations/001_init_hybrid_schema.sql');
  assertBalancedSqlTokens(sql, '001_init_hybrid_schema.sql');

  assert.match(sql, /CREATE EXTENSION IF NOT EXISTS pgcrypto;/i);
  assert.match(sql, /CREATE EXTENSION IF NOT EXISTS pg_trgm;/i);

  for (const table of ['crawl_domains', 'crawl_urls', 'documents', 'crawl_runs']) {
    assert.match(sql, new RegExp(`CREATE TABLE IF NOT EXISTS public\\.${table}\\b`, 'i'));
  }

  // Pilot content bounds and separated excerpt
  assert.match(sql, /excerpt\s+TEXT\s+NOT NULL\s+DEFAULT\s+''\s+CHECK\s*\(char_length\(excerpt\)\s*<=\s*1000\)/i);
  assert.match(sql, /extracted_text\s+TEXT\s+NOT NULL\s+CHECK\s*\(char_length\(extracted_text\)\s+BETWEEN\s+1\s+AND\s+25000\)/i);
  assert.match(sql, /normalized_text\s+TEXT\s+NOT NULL\s+CHECK\s*\(char_length\(normalized_text\)\s+BETWEEN\s+1\s+AND\s+25000\)/i);

  // Publication date metadata provenance check
  assert.match(sql, /publication_date\s+DATE/i);
  assert.match(sql, /chk_documents_pubdate_requires_source/i);

  // Transaction advisory lock and hardened INVOKER trigger function
  assert.match(sql, /BEGIN;\s*[\r\n]+(?:--[^\n]*[\r\n]+)*SELECT\s+pg_advisory_xact_lock\(/i);
  assert.match(
    sql,
    /CREATE OR REPLACE FUNCTION public\.veriq_set_updated_at\(\)\s+RETURNS TRIGGER\s+LANGUAGE plpgsql\s+SECURITY INVOKER\s+SET search_path = pg_catalog,\s*public/is
  );
  assert.doesNotMatch(sql, /SECURITY\s+DEFINER/i);

  // Explicit regconfig casts and A/B/C weights required for PG16 FTS parity with SQLite
  assert.match(sql, /setweight\(to_tsvector\('english'::regconfig,\s*coalesce\(title_original,\s*''\)\),\s*'A'\)/i);
  assert.match(sql, /setweight\(to_tsvector\('english'::regconfig,\s*coalesce\(excerpt,\s*''\)\),\s*'B'\)/i);
  assert.match(sql, /setweight\(to_tsvector\('english'::regconfig,\s*coalesce\(extracted_text,\s*''\)\),\s*'C'\)/i);
  assert.match(sql, /setweight\(to_tsvector\('simple'::regconfig,\s*coalesce\(title_normalized,\s*''\)\),\s*'A'\)/i);
  assert.match(sql, /setweight\(to_tsvector\('simple'::regconfig,\s*coalesce\(excerpt,\s*''\)\),\s*'B'\)/i);
  assert.match(sql, /setweight\(to_tsvector\('simple'::regconfig,\s*coalesce\(normalized_text,\s*''\)\),\s*'C'\)/i);
  assert.match(sql, /GENERATED ALWAYS AS/i);
  assert.match(sql, /\bSTORED\b/i);

  // Uniqueness, GIN indexes, and migration tracking
  assert.match(sql, /canonical_url\s+TEXT\s+NOT NULL\s+UNIQUE/i);
  assert.match(sql, /content_sha256\s+CHAR\(64\)\s+NOT NULL\s+UNIQUE/i);
  assert.match(sql, /USING GIN\s*\(search_vector_en\)/i);
  assert.match(sql, /USING GIN\s*\(search_vector_simple\)/i);
  assert.match(sql, /USING GIN\s*\(title_normalized\s+gin_trgm_ops\)/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS public\.schema_migrations/i);
  assert.match(sql, /VALUES\s*\(\s*'001',\s*'001_init_hybrid_schema\.sql'/i);
});

test('Phase 1B Step 1 migration uses advisory lock, tracks schema versions, hardens trigger, upgrades FTS A/B/C weights, and protects active crawl jobs', () => {
  const mig002 = readRepoFile('db/migrations/002_phase2_jobs_audit.sql');
  assertBalancedSqlTokens(mig002, '002_phase2_jobs_audit.sql');
  assert.match(mig002, /BEGIN;\s*[\r\n]+(?:--[^\n]*[\r\n]+)*SELECT\s+pg_advisory_xact_lock\(/i);
  assert.match(mig002, /CREATE TABLE IF NOT EXISTS public\.schema_migrations/i);
  assert.match(mig002, /VALUES\s*\(\s*'002',\s*'002_phase2_jobs_audit\.sql'/i);

  const mig003 = readRepoFile('db/migrations/003_phase1b_hardening_and_fts.sql');
  assertBalancedSqlTokens(mig003, '003_phase1b_hardening_and_fts.sql');

  // Advisory lock must be acquired after BEGIN and strictly BEFORE schema_migrations creation/check & pg_attrdef inspection
  const lockIdx = mig003.search(/SELECT\s+pg_advisory_xact_lock\(hashtextextended\('veriq_schema_migrations',\s*0\)\);/i);
  const schemaTableIdx = mig003.search(/CREATE TABLE IF NOT EXISTS public\.schema_migrations/i);
  const versionCheckIdx = mig003.search(/IF EXISTS\s*\(\s*SELECT 1 FROM public\.schema_migrations WHERE version = '003'\s*\)/i);
  const attrdefIdx = mig003.search(/FROM pg_attribute a/i);
  assert.ok(lockIdx > 0, '003 must call pg_advisory_xact_lock');
  assert.ok(lockIdx < schemaTableIdx, 'advisory lock must precede schema_migrations creation');
  assert.ok(lockIdx < versionCheckIdx, 'advisory lock must precede version 003 existence check');
  assert.ok(lockIdx < attrdefIdx, 'advisory lock must precede generated-column inspection');

  // Safe migration tracking, prerequisite guards, and trigger hardening
  assert.match(mig003, /REVOKE ALL ON TABLE public\.schema_migrations FROM PUBLIC;/i);
  assert.match(mig003, /to_regclass\('public\.documents'\)\s+IS NULL/i);
  assert.match(mig003, /to_regclass\('public\.crawl_jobs'\)\s+IS NULL/i);
  assert.match(mig003, /to_regprocedure\('public\.veriq_set_updated_at\(\)'\)\s+IS NULL/i);
  assert.match(mig003, /'003',\s*'003_phase1b_hardening_and_fts\.sql'/i);
  assert.match(
    mig003,
    /CREATE OR REPLACE FUNCTION public\.veriq_set_updated_at\(\)\s+RETURNS TRIGGER\s+LANGUAGE plpgsql\s+SECURITY INVOKER\s+SET search_path = pg_catalog,\s*public/is
  );
  assert.doesNotMatch(mig003, /SECURITY\s+DEFINER/i);

  // FTS upgrade preserves rows, checks existing definition first, and applies Title(A), Excerpt(B), Body(C)
  assert.doesNotMatch(mig003, /TRUNCATE|DELETE FROM\s+public\.documents/i);
  assert.match(mig003, /IF coalesce\(v_en_expr,\s*''\)\s+NOT LIKE '%excerpt%'/i);
  assert.match(mig003, /setweight\(to_tsvector\('english'::regconfig,\s*coalesce\(title_original,\s*''\)\),\s*'A'\)/i);
  assert.match(mig003, /setweight\(to_tsvector\('english'::regconfig,\s*coalesce\(excerpt,\s*''\)\),\s*'B'\)/i);
  assert.match(mig003, /setweight\(to_tsvector\('english'::regconfig,\s*coalesce\(extracted_text,\s*''\)\),\s*'C'\)/i);
  assert.match(mig003, /setweight\(to_tsvector\('simple'::regconfig,\s*coalesce\(title_normalized,\s*''\)\),\s*'A'\)/i);
  assert.match(mig003, /setweight\(to_tsvector\('simple'::regconfig,\s*coalesce\(excerpt,\s*''\)\),\s*'B'\)/i);
  assert.match(mig003, /setweight\(to_tsvector\('simple'::regconfig,\s*coalesce\(normalized_text,\s*''\)\),\s*'C'\)/i);

  // Concurrent active-job and duplicate active-URL-hash protection
  assert.match(
    mig003,
    /CREATE UNIQUE INDEX IF NOT EXISTS idx_crawl_jobs_single_active\s+ON public\.crawl_jobs\s*\(\(1\)\)\s+WHERE status IN \('running',\s*'cancel_requested'\)/is
  );
  assert.match(
    mig003,
    /CREATE UNIQUE INDEX IF NOT EXISTS idx_crawl_jobs_unique_active_urls_hash\s+ON public\.crawl_jobs\s*\(urls_hash\)\s+WHERE status IN \('queued',\s*'running',\s*'cancel_requested'\)/is
  );
});

test('Phase 1 and Phase 2 role provisioning scripts enforce order, SCRAM-SHA-256 verifiers, and least privilege', () => {
  const rolesSql = readRepoFile('db/roles/002_provision_roles.sql');
  assertBalancedSqlTokens(rolesSql, '002_provision_roles.sql');

  assert.match(rolesSql, /veriq_crawler_rw/);
  assert.match(rolesSql, /veriq_api_ro/);
  assert.match(rolesSql, /NOSUPERUSER\s+NOCREATEDB\s+NOCREATEROLE\s+NOREPLICATION/);
  assert.doesNotMatch(rolesSql, /\bSUPERUSER\b/i);
  assert.match(rolesSql, /REVOKE CREATE ON SCHEMA public FROM PUBLIC;/i);
  assert.match(rolesSql, /GRANT SELECT, INSERT, UPDATE\s+ON TABLE public\.crawl_domains, public\.crawl_urls, public\.documents, public\.crawl_runs\s+TO veriq_crawler_rw/is);
  assert.match(rolesSql, /REVOKE ALL ON TABLE public\.crawl_urls, public\.crawl_runs FROM veriq_api_ro/i);
  assert.match(rolesSql, /GRANT SELECT\s+ON TABLE public\.documents, public\.crawl_domains\s+TO veriq_api_ro/is);
  assert.match(rolesSql, /ALTER ROLE veriq_api_ro SET default_transaction_read_only = on/i);

  // Verifiers come from env (\getenv) or variables and must be SCRAM-SHA-256 (never plaintext literals)
  assert.match(rolesSql, /\\getenv\s+crawler_verifier\s+VERIQ_CRAWLER_PG_VERIFIER/);
  assert.match(rolesSql, /\\getenv\s+api_verifier\s+VERIQ_API_RO_PG_VERIFIER/);
  assert.match(rolesSql, /:'crawler_verifier'/);
  assert.match(rolesSql, /:'api_verifier'/);
  assert.match(rolesSql, /\^SCRAM-SHA-256\\\$/);
  assert.doesNotMatch(rolesSql, /PASSWORD\s+'[^:]/i);

  // Re-running 002 preserves Phase 2 permissions when Phase 2 tables exist
  assert.match(rolesSql, /IF to_regclass\('public\.crawl_jobs'\) IS NOT NULL THEN\s+GRANT SELECT, UPDATE ON TABLE public\.crawl_jobs TO veriq_crawler_rw;/is);
  assert.match(rolesSql, /IF to_regclass\('public\.audit_logs'\) IS NOT NULL THEN[\s\S]*REVOKE ALL ON TABLE public\.audit_logs FROM veriq_crawler_rw;\s+GRANT INSERT ON TABLE public\.audit_logs TO veriq_crawler_rw;/is);
  assert.match(rolesSql, /IF to_regclass\('public\.revoked_tokens'\) IS NOT NULL THEN\s+REVOKE ALL ON TABLE public\.revoked_tokens FROM veriq_crawler_rw, veriq_api_ro;/is);
  assert.match(rolesSql, /IF to_regclass\('public\.schema_migrations'\) IS NOT NULL THEN\s+REVOKE ALL ON TABLE public\.schema_migrations FROM PUBLIC, veriq_crawler_rw, veriq_api_ro;/is);

  const adminRolesSql = readRepoFile('db/roles/003_phase2_admin_roles.sql');
  assertBalancedSqlTokens(adminRolesSql, '003_phase2_admin_roles.sql');
  assert.doesNotMatch(adminRolesSql, /GRANT CONNECT ON DATABASE\s+current_database\(\)/i);
  assert.match(
    adminRolesSql,
    /SELECT format\('GRANT CONNECT ON DATABASE %I TO veriq_api_admin', current_database\(\)\)\s*\r?\n\\gexec/i
  );
  assert.match(adminRolesSql, /\\getenv\s+admin_api_verifier\s+VERIQ_API_ADMIN_PG_VERIFIER/);
  assert.match(adminRolesSql, /:'admin_api_verifier'/);
  assert.match(adminRolesSql, /\^SCRAM-SHA-256\\\$/);
  assert.match(adminRolesSql, /pg_roles WHERE rolname = 'veriq_crawler_rw'/i);
  assert.match(adminRolesSql, /pg_roles WHERE rolname = 'veriq_api_ro'/i);
  assert.match(adminRolesSql, /REVOKE ALL ON TABLE public\.audit_logs FROM veriq_crawler_rw;/i);
  assert.match(adminRolesSql, /GRANT INSERT\s+ON TABLE public\.audit_logs\s+TO veriq_crawler_rw;/is);
  assert.doesNotMatch(
    adminRolesSql,
    /GRANT[^;]*\b(?:SELECT|UPDATE|DELETE)\b[^;]*ON TABLE[^;]*public\.audit_logs[^;]*TO veriq_crawler_rw/is
  );
  assert.match(adminRolesSql, /MUST execute plain INSERT without RETURNING id/i);
  assert.match(adminRolesSql, /REVOKE ALL ON TABLE public\.revoked_tokens FROM veriq_crawler_rw;/i);
  assert.match(adminRolesSql, /REVOKE ALL ON TABLE public\.schema_migrations FROM PUBLIC, veriq_api_admin, veriq_crawler_rw, veriq_api_ro;/i);

  const provisionAllSql = readRepoFile('db/roles/provision_all_roles.sql');
  assert.match(provisionAllSql, /\\set ON_ERROR_STOP on/);
  assert.match(provisionAllSql, /\\ir 002_provision_roles\.sql\s*[\r\n]+\\ir 003_phase2_admin_roles\.sql/);
});

test('Local docker-compose.yml binds PostgreSQL 16 only to 127.0.0.1 with env credentials, healthcheck, and volume', () => {
  const compose = readRepoFile('docker-compose.yml');
  assert.match(compose, /image:\s*postgres:16-alpine/);
  assert.match(compose, /127\.0\.0\.1:\$\{VERIQ_PG_PORT:-5432\}:5432/);
  assert.match(compose, /\$\{POSTGRES_PASSWORD:\?/);
  assert.match(compose, /pg_isready/);
  assert.match(compose, /veriq_pgdata:/);
  assert.doesNotMatch(compose, /scrapy|python|crawler/i);
});

test('.env.example does not require Phase 1 crawler or PostgreSQL env vars and keeps DB secrets out of VITE_ and src/', () => {
  const envExample = readRepoFile('.env.example');
  const activeKeys = envExample
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#') && line.includes('='))
    .map((line) => line.split('=')[0].trim());
  assert.deepEqual(activeKeys, ['GEMINI_API_KEY', 'APP_URL']);

  assert.doesNotMatch(
    envExample,
    /^(?:POSTGRES_PASSWORD|DATABASE_URL_READONLY|CRAWLER_DATABASE_URL|VERIQ_STORAGE|VERIQ_STORAGE_BACKEND|VERIQ_SQLITE_PATH|CRAWLER_DATA)=/m
  );
  assert.doesNotMatch(envExample, /VITE_DATABASE_URL|VITE_CRAWLER_DATABASE_URL/);

  const srcDir = path.join(ROOT, 'src');
  const stack = [srcDir];
  while (stack.length > 0) {
    const dir = stack.pop()!;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        stack.push(fullPath);
      } else if (entry.isFile()) {
        const content = fs.readFileSync(fullPath, 'utf8');
        assert.doesNotMatch(
          content,
          /DATABASE_URL_READONLY|CRAWLER_DATABASE_URL|POSTGRES_PASSWORD|veriq_crawler_rw|veriq_api_ro/,
          `Frontend file must never reference DB credentials: ${fullPath}`
        );
      }
    }
  }
});

test('GitHub Actions workflows, .gitignore, and PG18 verification script enforce least privilege and secret hygiene', () => {
  const pgWorkflow = readRepoFile('.github/workflows/pg16-verify.yml');
  assert.match(pgWorkflow, /permissions:\s*[\r\n]+\s*contents:\s*read/);
  assert.match(pgWorkflow, /\bpush:/);
  assert.match(pgWorkflow, /\bworkflow_dispatch:/);
  assert.match(pgWorkflow, /\bpull_request:/);
  assert.doesNotMatch(pgWorkflow, /\bpull_request_target:/);
  assert.match(pgWorkflow, /node-version:\s*'22'/);
  assert.match(pgWorkflow, /postgres:18(?:\.\d+)?-alpine/);
  assert.doesNotMatch(pgWorkflow, /postgres:16-alpine/);
  assert.match(pgWorkflow, /127\.0\.0\.1:5432:5432/);
  assert.match(pgWorkflow, /scram-sha-256/);
  assert.match(pgWorkflow, /::add-mask::/);
  assert.match(pgWorkflow, /if:\s*always\(\)/);
  assert.match(pgWorkflow, /pip install -r requirements\.txt/);
  const requirementsTxt = readRepoFile('requirements.txt');
  assert.match(requirementsTxt, /^psycopg\[binary\][><=~!].+/m);
  assert.match(requirementsTxt, /^psycopg-pool[><=~!].+/m);
  assert.match(pgWorkflow, /postgresql-client-18\b/);
  assert.doesNotMatch(pgWorkflow, /postgresql-client-18\.7|postgresql-client-18>/);
  assert.match(pgWorkflow, /veriq-pg18-ci/);
  assert.match(pgWorkflow, /veriq-pg18-tls/);
  assert.doesNotMatch(pgWorkflow, /veriq-pg16-ci|veriq-pg16-tls|--import tsx/);
  assert.match(pgWorkflow, /pg_isready/);
  assert.match(pgWorkflow, /-c ssl=on/);
  assert.match(pgWorkflow, /VERIQ_PG_SSL_CA_FILE/);
  assert.match(pgWorkflow, /bash scripts\/verify-pg16\.sh --mode ci/);
  assert.doesNotMatch(pgWorkflow, /set\s+-x|secrets\./);

  // Only official GitHub-maintained actions used
  const usesLines = [...pgWorkflow.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]);
  assert.ok(usesLines.length >= 3);
  for (const action of usesLines) {
    assert.match(action, /^actions\/(?:checkout|setup-node|setup-python)@v\d+$/);
  }

  const ciWorkflow = readRepoFile('.github/workflows/ci.yml');
  assert.match(ciWorkflow, /permissions:\s*[\r\n]+\s*contents:\s*read/);
  assert.match(ciWorkflow, /node-version:\s*'22'/);
  assert.match(ciWorkflow, /tests\/dbSchemaStatic\.test\.ts/);
  assert.match(ciWorkflow, /tests\/crawlerPhase2Api\.test\.ts/);
  assert.match(ciWorkflow, /tests\/crawler_phase1_test\.py/);
  assert.match(ciWorkflow, /bash -n scripts\/verify-pg16\.sh/);
  assert.match(ciWorkflow, /npm run lint/);
  assert.match(ciWorkflow, /npm run build/);

  const pagesWorkflow = readRepoFile('.github/workflows/deploy-pages.yml');
  assert.match(pagesWorkflow, /node-version:\s*'22'/);
  assert.doesNotMatch(pagesWorkflow, /^\s*push:/m);
  assert.match(pagesWorkflow, /github\.event\.repository\.visibility == 'public'\s*&&\s*vars\.ENABLE_GITHUB_PAGES == 'true'/);

  const gitignore = readRepoFile('.gitignore');
  for (const pattern of ['.env', '.env*', '!.env.example', '.pgpass', '*.pem', '*.key', '*.p12', '*.pfx', '*.dump', 'data/', '*.sqlite3']) {
    assert.ok(gitignore.split('\n').some((line) => line.trim() === pattern), `.gitignore must contain ${pattern}`);
  }

  const verifyScript = readRepoFile('scripts/verify-pg16.sh');
  assert.match(verifyScript, /set -euo pipefail/);
  assert.doesNotMatch(verifyScript, /set\s+-x/);
  assert.match(verifyScript, /--mode/);
  assert.match(verifyScript, /refuses non-loopback PGHOST/);
  assert.match(verifyScript, /\\b18\\\./);
  assert.match(verifyScript, /180000/);
  assert.match(verifyScript, /190000/);
  assert.match(verifyScript, /provision_all_roles\.sql/);
  assert.match(verifyScript, /hash-pg-scram\.ts/);
  assert.match(verifyScript, /RETURNING id/);
  assert.match(verifyScript, /pg_dump -Fc/);
  assert.match(verifyScript, /pg_restore --list/);
  assert.match(verifyScript, /tests\/postgres_live_integration_test\.py/);
  assert.match(verifyScript, /tests\/postgresLiveIntegration\.test\.ts/);
  assert.match(verifyScript, /ALL_PG16_VERIFICATION_CHECKS_PASSED/);

  const pyLiveTest = readRepoFile('tests/postgres_live_integration_test.py');
  assert.match(pyLiveTest, /_assert_loopback_dsn/);
  assert.match(pyLiveTest, /FOR UPDATE SKIP LOCKED/);

  const nodeLiveTest = readRepoFile('tests/postgresLiveIntegration.test.ts');
  assert.match(nodeLiveTest, /assertLoopbackDsn/);
  assert.match(nodeLiveTest, /pg_catalog\.pg_stat_ssl/);
  assert.match(nodeLiveTest, /pg_catalog\.pg_backend_pid\(\)/);
  assert.doesNotMatch(nodeLiveTest, /ssl_is_used\(\)/);
  assert.match(verifyScript, /pg_catalog\.pg_stat_ssl/);
  assert.doesNotMatch(verifyScript, /ssl_is_used\(\)/);

  assert.match(ciWorkflow, /timeout-minutes:\s*\d+/);
  assert.match(ciWorkflow, /npm run release:check/);
  assert.match(ciWorkflow, /\bnpm ci\b/);
  assert.match(pgWorkflow, /timeout-minutes:\s*\d+/);
  assert.match(pgWorkflow, /\bnpm ci\b/);
  assert.match(pagesWorkflow, /timeout-minutes:\s*\d+/);
  assert.match(pagesWorkflow, /\bnpm ci\b/);
  assert.equal(fs.existsSync(path.join(ROOT, 'package-lock.json')), true, 'package-lock.json must exist');

  const pkg = JSON.parse(readRepoFile('package.json')) as { scripts?: Record<string, string> };
  assert.equal(pkg.scripts?.['release:check'], 'tsx scripts/check-release-readiness.ts');
});

test('Automated release-readiness check passes cleanly on repository source and config', async () => {
  const { runReleaseReadinessChecks } = await import('../scripts/check-release-readiness.ts');
  const result = runReleaseReadinessChecks({ requireDist: false });
  assert.equal(result.passed, true, `Release readiness findings: ${result.findings.join('; ')}`);
  assert.ok(result.checksPassed >= 6);
});

test('Phase 2.3A migration defines persistent frontier columns, crawler_workers table, indexes, and least-privilege grants', () => {
  const mig004 = readRepoFile('db/migrations/004_phase23a_persistent_frontier.sql');
  assertBalancedSqlTokens(mig004, '004_phase23a_persistent_frontier.sql');

  const lockIdx = mig004.search(/SELECT\s+pg_advisory_xact_lock\(hashtextextended\('veriq_schema_migrations',\s*0\)\);/i);
  const schemaTableIdx = mig004.search(/CREATE TABLE IF NOT EXISTS public\.schema_migrations/i);
  const versionCheckIdx = mig004.search(/IF EXISTS\s*\(\s*SELECT 1 FROM public\.schema_migrations WHERE version = '004'\s*\)/i);
  assert.ok(lockIdx > 0, '004 must acquire advisory lock');
  assert.ok(lockIdx < schemaTableIdx, 'advisory lock must precede schema_migrations creation');
  assert.ok(lockIdx < versionCheckIdx, 'advisory lock must precede version 004 existence check');

  assert.doesNotMatch(mig004, /SECURITY\s+DEFINER/i);
  assert.match(mig004, /to_regclass\('public\.crawl_urls'\)\s+IS NULL/i);
  assert.match(mig004, /chk_crawl_urls_status/i);
  assert.match(mig004, /'retry_scheduled'/i);
  assert.match(mig004, /'processing'/i);
  assert.match(mig004, /attempt_count/i);
  assert.match(mig004, /lease_owner/i);
  assert.match(mig004, /lease_expires_at/i);
  assert.match(mig004, /next_retry_at/i);
  assert.match(mig004, /CREATE TABLE IF NOT EXISTS public\.crawler_workers/i);
  assert.match(mig004, /idx_crawl_urls_frontier_eligible/i);
  assert.match(mig004, /idx_crawl_urls_processing_lease/i);
  assert.match(
    mig004,
    /CREATE OR REPLACE FUNCTION public\.veriq_set_updated_at\(\)\s+RETURNS TRIGGER\s+LANGUAGE plpgsql\s+SECURITY INVOKER\s+SET search_path = pg_catalog,\s*public/is
  );
  assert.match(
    mig004,
    /CREATE OR REPLACE TRIGGER trg_crawler_workers_updated_at\s+BEFORE UPDATE ON public\.crawler_workers\s+FOR EACH ROW EXECUTE FUNCTION public\.veriq_set_updated_at\(\);/is
  );
  assert.match(mig004, /GRANT SELECT, INSERT, UPDATE ON TABLE public\.crawler_workers TO veriq_crawler_rw/i);
  assert.match(mig004, /REVOKE ALL ON TABLE public\.crawler_workers FROM veriq_api_ro/i);
  assert.match(mig004, /GRANT SELECT ON TABLE public\.crawler_workers TO veriq_api_admin/i);
  assert.match(mig004, /'004',\s*'004_phase23a_persistent_frontier\.sql'/i);

  const verifyScript = readRepoFile('scripts/verify-pg16.sh');
  assert.match(verifyScript, /004_phase23a_persistent_frontier\.sql/);
  assert.match(verifyScript, /crawler_workers[\s\S]*veriq_api_ro/);
  assert.match(verifyScript, /veriq_api_admin[\s\S]*crawler_workers/);
  assert.match(verifyScript, /trg_crawler_workers_updated_at/);
});

test('Phase 2.3B migration defines fetched_url, authors_json, metadata_json, constraints, and verification wiring', () => {
  const mig005 = readRepoFile('db/migrations/005_phase23b_metadata_enrichment.sql');
  assertBalancedSqlTokens(mig005, '005_phase23b_metadata_enrichment.sql');

  const lockIdx = mig005.search(/SELECT\s+pg_advisory_xact_lock\(hashtextextended\('veriq_schema_migrations',\s*0\)\);/i);
  const schemaTableIdx = mig005.search(/CREATE TABLE IF NOT EXISTS public\.schema_migrations/i);
  const versionCheckIdx = mig005.search(/IF EXISTS\s*\(\s*SELECT 1 FROM public\.schema_migrations WHERE version = '005'\s*\)/i);
  assert.ok(lockIdx > 0, '005 must acquire advisory lock');
  assert.ok(lockIdx < schemaTableIdx, 'advisory lock must precede schema_migrations creation');
  assert.ok(lockIdx < versionCheckIdx, 'advisory lock must precede version 005 existence check');

  assert.doesNotMatch(mig005, /SECURITY\s+DEFINER/i);
  assert.match(mig005, /to_regclass\('public\.documents'\)\s+IS NULL/i);
  assert.match(
    mig005,
    /CREATE OR REPLACE FUNCTION public\.veriq_set_updated_at\(\)\s+RETURNS TRIGGER\s+LANGUAGE plpgsql\s+SECURITY INVOKER\s+SET search_path = pg_catalog,\s*public/is
  );
  assert.match(
    mig005,
    /CREATE OR REPLACE TRIGGER trg_crawler_workers_updated_at\s+BEFORE UPDATE ON public\.crawler_workers\s+FOR EACH ROW EXECUTE FUNCTION public\.veriq_set_updated_at\(\);/is
  );
  assert.match(mig005, /fetched_url\s+TEXT/i);
  assert.match(mig005, /authors_json\s+JSONB\s+NOT NULL\s+DEFAULT\s+'\[\]'::jsonb/i);
  assert.match(mig005, /metadata_json\s+JSONB/i);
  assert.match(mig005, /chk_documents_fetched_url_http/i);
  assert.match(mig005, /chk_documents_authors_json_array/i);
  assert.match(mig005, /chk_documents_metadata_json_object/i);
  assert.match(mig005, /'005',\s*'005_phase23b_metadata_enrichment\.sql'/i);

  const verifyScript = readRepoFile('scripts/verify-pg16.sh');
  assert.match(verifyScript, /005_phase23b_metadata_enrichment\.sql/);
  assert.match(verifyScript, /006_anonymous_investigation_history\.sql/);
  assert.match(verifyScript, /007_background_jobs\.sql/);
  assert.match(verifyScript, /008_durable_event_outbox\.sql/);
  assert.match(verifyScript, /001,002,003,004,005,006,007,008/);
  assert.match(verifyScript, /RESTORED_MIGS="\s*=\s*"\$\{#MIGRATION_FILES\[@\]\}"|\[ "\$RESTORED_MIGS" = "\$\{#MIGRATION_FILES\[@\]\}" \]/);
});

test('Phase 4 migration 007 defines background_jobs schema, constraints, indexes, least privilege, and rollback docs', () => {
  const mig007 = readRepoFile('db/migrations/007_background_jobs.sql');
  assertBalancedSqlTokens(mig007, '007_background_jobs.sql');

  const lockIdx = mig007.search(/SELECT\s+pg_advisory_xact_lock\(hashtextextended\('veriq_schema_migrations',\s*0\)\);/i);
  const versionCheckIdx = mig007.search(/IF EXISTS\s*\(\s*SELECT 1 FROM public\.schema_migrations WHERE version = '007'\s*\)/i);
  assert.ok(lockIdx > 0, '007 must acquire advisory lock');
  assert.ok(lockIdx < versionCheckIdx, 'advisory lock must precede version 007 check');
  assert.doesNotMatch(mig007, /SECURITY\s+DEFINER/i);

  assert.match(mig007, /CREATE TABLE IF NOT EXISTS public\.background_jobs/i);
  assert.match(mig007, /ROLLBACK DOCUMENTATION:/i);
  assert.match(mig007, /idx_background_jobs_idempotency_unique/i);
  assert.match(mig007, /idx_background_jobs_active_dedup/i);
  assert.match(mig007, /idx_background_jobs_claimable/i);
  assert.match(mig007, /idx_background_jobs_stale_leases/i);
  assert.match(mig007, /trg_background_jobs_updated_at/i);
  assert.match(mig007, /'007',\s*'007_background_jobs\.sql'/i);
});

test('Phase 5 migration 008 defines domain_events outbox without assuming 007', () => {
  const mig008 = readRepoFile('db/migrations/008_durable_event_outbox.sql');
  assertBalancedSqlTokens(mig008, '008_durable_event_outbox.sql');

  const lockIdx = mig008.search(/SELECT\s+pg_advisory_xact_lock\(hashtextextended\('veriq_schema_migrations',\s*0\)\);/i);
  const versionCheckIdx = mig008.search(/IF EXISTS\s*\(\s*SELECT 1 FROM public\.schema_migrations WHERE version = '008'\s*\)/i);
  assert.ok(lockIdx > 0, '008 must acquire advisory lock');
  assert.ok(lockIdx < versionCheckIdx, 'advisory lock must precede version 008 check');
  assert.doesNotMatch(mig008, /SECURITY\s+DEFINER/i);
  assert.doesNotMatch(mig008, /REFERENCES\s+public\.background_jobs/i);
  assert.doesNotMatch(mig008, /VALUES\s*\([^)]*'007'/i);

  assert.match(mig008, /CREATE TABLE IF NOT EXISTS public\.domain_events/i);
  assert.match(mig008, /ROLLBACK DOCUMENTATION:/i);
  assert.match(mig008, /idx_domain_events_idempotency_unique/i);
  assert.match(mig008, /idx_domain_events_claimable/i);
  assert.match(mig008, /idx_domain_events_stale_leases/i);
  assert.match(mig008, /idx_domain_events_correlation/i);
  assert.match(mig008, /trg_domain_events_updated_at/i);
  assert.match(mig008, /'008',\s*'008_durable_event_outbox\.sql'/i);
});

test('Phase 2 Batch 3 migration 010 defines api_idempotency_keys, least-privilege grants, and verify-pg16 wiring', () => {
  const mig010 = readRepoFile('db/migrations/010_api_idempotency_keys.sql');
  assertBalancedSqlTokens(mig010, '010_api_idempotency_keys.sql');

  const lockIdx = mig010.search(/SELECT\s+pg_advisory_xact_lock\(hashtextextended\('veriq_schema_migrations',\s*0\)\);/i);
  const versionCheckIdx = mig010.search(/IF EXISTS\s*\(\s*SELECT 1 FROM public\.schema_migrations WHERE version = '010'\s*\)/i);
  assert.ok(lockIdx > 0, '010 must acquire advisory lock');
  assert.ok(lockIdx < versionCheckIdx, 'advisory lock must precede version 010 check');
  assert.doesNotMatch(mig010, /SECURITY\s+DEFINER/i);

  assert.match(mig010, /CREATE TABLE IF NOT EXISTS public\.api_idempotency_keys/i);
  assert.match(mig010, /owner_session_id\s+UUID\s+NOT NULL\s+REFERENCES\s+public\.client_sessions\(id\)\s+ON DELETE CASCADE/i);
  assert.match(mig010, /idx_api_idempotency_keys_scope_unique/i);
  assert.match(mig010, /idx_api_idempotency_keys_expires_at/i);
  assert.match(mig010, /idx_api_idempotency_keys_status_updated/i);
  assert.match(mig010, /trg_api_idempotency_keys_updated_at/i);
  assert.match(mig010, /ROLLBACK DOCUMENTATION:/i);
  assert.match(mig010, /REVOKE ALL ON TABLE public\.api_idempotency_keys FROM PUBLIC;/i);
  assert.match(mig010, /GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public\.api_idempotency_keys TO veriq_api_history/i);
  assert.match(mig010, /'010',\s*'010_api_idempotency_keys\.sql'/i);

  const historyGrants = readRepoFile('db/roles/005_history_role_grants.sql');
  assert.match(historyGrants, /to_regclass\('public\.api_idempotency_keys'\)\s+IS NOT NULL/i);
  assert.match(historyGrants, /GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public\.api_idempotency_keys TO veriq_api_history/i);

  const verifyScript = readRepoFile('scripts/verify-pg16.sh');
  assert.match(verifyScript, /010_api_idempotency_keys\.sql/);
  assert.match(verifyScript, /001,002,003,004,005,006,007,008,009,010/);
  assert.match(verifyScript, /TABLE public api_idempotency_keys/);
});




