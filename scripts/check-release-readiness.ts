import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export interface ReleaseCheckResult {
  passed: boolean;
  checksPassed: number;
  checksFailed: number;
  findings: string[];
  distChecked: boolean;
}

const SKIP_DIRS = new Set(['node_modules', '.git', '.venv', '__pycache__', '.pytest_cache']);
const TEXT_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.mjs',
  '.cjs',
  '.json',
  '.py',
  '.sql',
  '.sh',
  '.yml',
  '.yaml',
  '.md',
  '.html',
  '.css',
  '.svg',
  '.txt',
  '.example',
]);

function walkFiles(dir: string, ignoreRelDirs: Set<string>, root: string): string[] {
  const results: string[] = [];
  if (!fs.existsSync(dir)) return results;

  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    const relPath = path.relative(root, fullPath).replace(/\\/g, '/');
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name) || ignoreRelDirs.has(relPath)) continue;
      results.push(...walkFiles(fullPath, ignoreRelDirs, root));
    } else if (entry.isFile()) {
      results.push(fullPath);
    }
  }
  return results;
}

function isTextFile(filePath: string): boolean {
  const base = path.basename(filePath);
  if (base === '.gitignore' || base === '.env.example' || base === 'Dockerfile') return true;
  return TEXT_EXTENSIONS.has(path.extname(filePath).toLowerCase());
}

export function runReleaseReadinessChecks(options?: { rootDir?: string; requireDist?: boolean }): ReleaseCheckResult {
  const root = options?.rootDir ?? process.cwd();
  const requireDist = options?.requireDist === true;
  const findings: string[] = [];
  let checksPassed = 0;

  const pass = () => {
    checksPassed += 1;
  };
  const fail = (message: string) => {
    findings.push(message);
  };

  // 1. Required release files & docs must exist
  const requiredFiles = [
    'README.md',
    '.env.example',
    '.gitignore',
    'package.json',
    'package-lock.json',
    'metadata.json',
    'index.html',
    'db/migrations/001_init_hybrid_schema.sql',
    'db/migrations/002_phase2_jobs_audit.sql',
    'db/migrations/003_phase1b_hardening_and_fts.sql',
    'db/migrations/004_phase23a_persistent_frontier.sql',
    'db/migrations/005_phase23b_metadata_enrichment.sql',
    'db/migrations/006_anonymous_investigation_history.sql',
    'db/migrations/007_background_jobs.sql',
    'db/migrations/008_durable_event_outbox.sql',
    'db/migrations/009_conversational_chat_threads.sql',
    'db/migrations/010_api_idempotency_keys.sql',
    'db/migrations/011_external_api_tenants_credentials.sql',
    'db/migrations/012_tenant_scoped_evidence_idempotency_jobs.sql',
    'db/roles/002_provision_roles.sql',
    'db/roles/003_phase2_admin_roles.sql',
    'db/roles/005_history_role_grants.sql',
    'db/roles/006_api_consumer_role_grants.sql',
    'db/roles/provision_all_roles.sql',
    'scripts/hash-pg-scram.ts',
    'scripts/verify-pg16.sh',
    'scripts/check-release-readiness.ts',
    'tests/postgres_live_integration_test.py',
    'tests/postgresLiveIntegration.test.ts',
    'requirements.txt',
    '.github/workflows/ci.yml',
    '.github/workflows/pg16-verify.yml',
    '.github/workflows/deploy-pages.yml',
  ];

  let missingRequired = false;
  for (const relPath of requiredFiles) {
    if (!fs.existsSync(path.join(root, relPath))) {
      fail(`Missing required release file: ${relPath}`);
      missingRequired = true;
    }
  }
  const reqPath = path.join(root, 'requirements.txt');
  if (fs.existsSync(reqPath)) {
    const reqText = fs.readFileSync(reqPath, 'utf8');
    if (!/^psycopg\[binary\][><=~!].+/m.test(reqText) || !/^psycopg-pool[><=~!].+/m.test(reqText)) {
      fail('requirements.txt must declare versioned psycopg[binary] and psycopg-pool dependencies');
      missingRequired = true;
    }
  }
  if (!missingRequired) pass();

  // 2. .gitignore mandatory exclusions
  const gitignorePath = path.join(root, '.gitignore');
  if (fs.existsSync(gitignorePath)) {
    const gitignoreLines = fs
      .readFileSync(gitignorePath, 'utf8')
      .split('\n')
      .map((l) => l.trim());
    const requiredIgnores = [
      'node_modules/',
      'bun.lock',
      'dist/',
      '.env',
      '.env*',
      '!.env.example',
      '.pgpass',
      '*.pem',
      '*.key',
      '*.p12',
      '*.pfx',
      '*.dump',
      'data/',
      '*.sqlite',
      '*.sqlite3',
      '*.sqlite3-wal',
      '*.sqlite3-shm',
      '__pycache__/',
      '*.secret*',
    ];
    let gitignoreOk = true;
    for (const pattern of requiredIgnores) {
      if (!gitignoreLines.includes(pattern)) {
        fail(`.gitignore missing required ignore rule: ${pattern}`);
        gitignoreOk = false;
      }
    }
    if (gitignoreOk) pass();
  }

  // 3. No unignored secret/env/dump files or unignored SQLite files on disk
  const allDiskFiles = walkFiles(root, new Set(['dist']), root);
  let artifactHygieneOk = true;
  for (const fullPath of allDiskFiles) {
    const rel = path.relative(root, fullPath).replace(/\\/g, '/');
    const base = path.basename(fullPath);

    if (base.startsWith('.env') && rel !== '.env.example') {
      fail(`Forbidden local environment file present on disk: ${rel}`);
      artifactHygieneOk = false;
    }
    if (
      base === '.pgpass' ||
      /\.(pem|key|p12|pfx|dump)$/i.test(base) ||
      /\.sql\.bak$/i.test(base) ||
      /\.secret/i.test(base)
    ) {
      fail(`Sensitive artifact present in workspace: ${rel}`);
      artifactHygieneOk = false;
    }
    if (/\.sqlite/i.test(base) && !rel.startsWith('data/')) {
      fail(`SQLite artifact outside gitignored data/ directory: ${rel}`);
      artifactHygieneOk = false;
    }
  }
  if (artifactHygieneOk) pass();

  // 4. .env.example placeholder & schema safety
  const envExamplePath = path.join(root, '.env.example');
  if (fs.existsSync(envExamplePath)) {
    const envText = fs.readFileSync(envExamplePath, 'utf8');
    const activeKeys = envText
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith('#') && l.includes('='))
      .map((l) => l.split('=')[0].trim());

    let envOk = true;
    if (JSON.stringify(activeKeys) !== JSON.stringify(['GEMINI_API_KEY', 'APP_URL'])) {
      fail(`.env.example active keys mismatch: expected GEMINI_API_KEY and APP_URL only`);
      envOk = false;
    }
    if (/AIza[0-9A-Za-z_-]{20,}|SCRAM-SHA-256\$\d+:|scrypt\$[0-9a-f]{16,}/i.test(envText)) {
      fail(`.env.example contains credential-like literal`);
      envOk = false;
    }
    if (envOk) pass();
  }

  // 5. Source/docs/config secret & local workspace path scan (never prints secret values)
  const sourceFiles = walkFiles(root, new Set(['dist', 'data']), root).filter(isTextFile);
  const rules: Array<{ name: string; regex: RegExp; allowInTests?: boolean; skipSelf?: boolean }> = [
    { name: 'Google API key literal', regex: /AIza[0-9A-Za-z_-]{20,}/ },
    { name: 'Private key block', regex: /-----BEGIN (?:RSA |OPENSSH |EC |PGP )?PRIVATE KEY-----/ },
    { name: 'GitHub token literal', regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}/ },
    { name: 'API secret token literal', regex: /\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})/ },
    { name: 'Hardcoded SCRAM-SHA-256 verifier', regex: /SCRAM-SHA-256\$\d+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+/ },
    { name: 'Hardcoded scrypt password hash', regex: /scrypt\$[0-9a-f]{16,}\$[0-9a-f]{32,}/, allowInTests: true },
    { name: 'Hardcoded PostgreSQL credential URI', regex: /postgres(?:ql)?:\/\/[^:\s"']+:(?!PASSWORD\b)[^@\s"']+@(?!127\.0\.0\.1|localhost)/i, allowInTests: true },
    { name: 'Local container path reference', regex: /\/app\/applet\b/, allowInTests: true, skipSelf: true },
  ];

  let sourceScanOk = true;
  for (const fullPath of sourceFiles) {
    const rel = path.relative(root, fullPath).replace(/\\/g, '/');
    const isTestFile = rel.startsWith('tests/');
    const isSelf = rel === 'scripts/check-release-readiness.ts';
    const lines = fs.readFileSync(fullPath, 'utf8').split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      for (const rule of rules) {
        if (rule.skipSelf && isSelf) continue;
        if (rule.allowInTests && isTestFile) continue;
        if (rule.regex.test(line)) {
          fail(`${rule.name} detected in ${rel}:${i + 1}`);
          sourceScanOk = false;
        }
      }
    }
  }
  if (sourceScanOk) pass();

  // 6. GitHub Actions workflow security hygiene
  const ciPath = path.join(root, '.github/workflows/ci.yml');
  const pgPath = path.join(root, '.github/workflows/pg16-verify.yml');
  const pagesPath = path.join(root, '.github/workflows/deploy-pages.yml');
  if (fs.existsSync(ciPath) && fs.existsSync(pgPath) && fs.existsSync(pagesPath)) {
    const ci = fs.readFileSync(ciPath, 'utf8');
    const pg = fs.readFileSync(pgPath, 'utf8');
    const pages = fs.readFileSync(pagesPath, 'utf8');
    let workflowOk = true;

    if (!/permissions:\s*[\r\n]+\s*contents:\s*read/.test(ci) || !/timeout-minutes:\s*\d+/.test(ci) || !/\bnpm ci\b/.test(ci)) {
      fail('ci.yml must enforce permissions: contents: read, timeout-minutes, and npm ci');
      workflowOk = false;
    }
    if (!/npm run release:check/.test(ci)) {
      fail('ci.yml must execute npm run release:check');
      workflowOk = false;
    }
    if (
      !/permissions:\s*[\r\n]+\s*contents:\s*read/.test(pg) ||
      !/timeout-minutes:\s*\d+/.test(pg) ||
      !/\bnpm ci\b/.test(pg) ||
      !/\bpip install -r requirements\.txt\b/.test(pg) ||
      !/127\.0\.0\.1:5432:5432/.test(pg) ||
      !/scram-sha-256/.test(pg) ||
      !/::add-mask::/.test(pg) ||
      !/if:\s*always\(\)/.test(pg) ||
      /set\s+-x|secrets\./.test(pg)
    ) {
      fail('pg16-verify.yml failed security/timeout/isolation/npm-ci/requirements validation');
      workflowOk = false;
    }
    if (
      /^\s*push:/m.test(pages) ||
      !/github\.event\.repository\.visibility == 'public'\s*&&\s*vars\.ENABLE_GITHUB_PAGES == 'true'/.test(pages) ||
      !/timeout-minutes:\s*\d+/.test(pages) ||
      !/\bnpm ci\b/.test(pages)
    ) {
      fail('deploy-pages.yml must disable auto-push, enforce public+ENABLE_GITHUB_PAGES guard, set timeout-minutes, and use npm ci');
      workflowOk = false;
    }
    const bunLockPath = path.join(root, 'bun.lock');
    if (fs.existsSync(bunLockPath) && fs.readFileSync(bunLockPath, 'utf8').includes('"esbuild": "^0.25.0"')) {
      fail('Stale bun.lock contains conflicting esbuild ^0.25.0 dependency');
      workflowOk = false;
    }
    if (workflowOk) pass();
  }

  // 7. Production dist/ bundle scan
  const distDir = path.join(root, 'dist');
  let distChecked = false;
  if (fs.existsSync(distDir)) {
    distChecked = true;
    const distFiles = walkFiles(distDir, new Set(), root);
    let distOk = true;
    const forbiddenDistPatterns: Array<{ name: string; regex: RegExp }> = [
      { name: 'Google API key literal', regex: /AIza[0-9A-Za-z_-]{20,}/ },
      { name: 'Private key block', regex: /-----BEGIN (?:RSA |OPENSSH |EC |PGP )?PRIVATE KEY-----/ },
      { name: 'SCRAM-SHA-256 verifier', regex: /SCRAM-SHA-256\$/ },
      { name: 'scrypt hash literal', regex: /scrypt\$[0-9a-f]{16,}/ },
      {
        name: 'Database role/credential identifier',
        regex: /POSTGRES_PASSWORD|DATABASE_URL_READONLY|DATABASE_URL_HISTORY|CRAWLER_DATABASE_URL|VITE_DATABASE_URL|VERIQ_API_KEY_PEPPER|VERIQ_API_CONTROL_PLANE_DATABASE_URL|VERIQ_API_GATEWAY_DATABASE_URL|VERIQ_CRAWLER_PG_VERIFIER|VERIQ_API_RO_PG_VERIFIER|VERIQ_API_ADMIN_PG_VERIFIER|VERIQ_API_HISTORY_PG_VERIFIER|VERIQ_API_GATEWAY_PG_VERIFIER|VERIQ_API_CONTROL_PLANE_PG_VERIFIER|ADMIN_PASSWORD_HASH|CRAWLER_WORKER_HMAC_SECRET|SMTP_PASS|JWT_SECRET|veriq_crawler_rw|veriq_api_ro|veriq_api_admin|veriq_api_history|veriq_api_gateway|veriq_api_control_plane|veriq_(?:live|test)_[A-Za-z0-9_-]{12,}/,
      },
      { name: 'Local container path', regex: /\/app\/applet\b/ },
    ];

    for (const fullPath of distFiles) {
      const rel = path.relative(root, fullPath).replace(/\\/g, '/');
      if (rel.endsWith('.map')) {
        fail(`Source map must not exist in production dist bundle: ${rel}`);
        distOk = false;
        continue;
      }
      if (!isTextFile(fullPath)) continue;
      const content = fs.readFileSync(fullPath, 'utf8');
      for (const rule of forbiddenDistPatterns) {
        if (rule.regex.test(content)) {
          fail(`${rule.name} detected in production bundle ${rel}`);
          distOk = false;
        }
      }
    }
    if (distOk) pass();
  } else if (requireDist) {
    fail('dist/ directory is missing (--require-dist enabled); run npm run build first');
  }

  return {
    passed: findings.length === 0,
    checksPassed,
    checksFailed: findings.length,
    findings,
    distChecked,
  };
}

const isEntryPoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntryPoint) {
  const requireDist = process.argv.includes('--require-dist');
  const result = runReleaseReadinessChecks({ requireDist });
  if (!result.passed) {
    console.error(`VERIQ release readiness check FAILED (${result.checksFailed} issue(s)):`);
    for (const finding of result.findings) {
      console.error(` - ${finding}`);
    }
    process.exit(1);
  }
  console.log(
    `VERIQ release readiness check PASSED (${result.checksPassed} checks passed, distScanned=${result.distChecked}).`
  );
}
