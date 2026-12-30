import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { runStaticMigrationChecks } from '../scripts/run-migrations.js';

const ROOT = process.cwd();

function readRepoFile(relPath: string): string {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

function assertBalancedSqlTokens(sql: string, label: string): void {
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

describe('VERIQ Phase 2 Batch 4A.1 — Migration 011 External Tenants & API Credentials', () => {
  it('passes static migration safety checks and defines hardened multi-tenant credential schema', () => {
    const relPath = 'db/migrations/011_external_api_tenants_credentials.sql';
    const sql = readRepoFile(relPath);
    assertBalancedSqlTokens(sql, '011_external_api_tenants_credentials.sql');

    const [staticRes] = runStaticMigrationChecks([
      { version: '011', filename: '011_external_api_tenants_credentials.sql', fullPath: path.join(ROOT, relPath) },
    ]);
    assert.equal(staticRes.passed, true, `Static issues: ${staticRes.issues.join('; ')}`);

    const lockIdx = sql.search(/SELECT\s+pg_advisory_xact_lock\(hashtextextended\('veriq_schema_migrations',\s*0\)\);/i);
    const versionCheckIdx = sql.search(/IF EXISTS\s*\(\s*SELECT 1 FROM public\.schema_migrations WHERE version = '011'\s*\)/i);
    assert.ok(lockIdx > 0, '011 must acquire advisory lock');
    assert.ok(lockIdx < versionCheckIdx, 'advisory lock must precede version 011 check');
    assert.doesNotMatch(sql, /SECURITY\s+DEFINER/i);
    assert.match(sql, /ROLLBACK DOCUMENTATION:/i);
    assert.match(sql, /skipping duplicate execution/i);

    for (const table of ['organizations', 'organization_members', 'api_consumers', 'api_credentials']) {
      assert.match(sql, new RegExp(`CREATE TABLE IF NOT EXISTS public\\.${table}\\b`, 'i'));
      assert.match(sql, new RegExp(`REVOKE ALL ON TABLE public\\.${table} FROM PUBLIC;`, 'i'));
    }

    // Reconciled policy fields, status enums, membership external identity, and credential rotation constraints
    assert.match(sql, /status\s+TEXT\s+NOT NULL\s+DEFAULT\s+'active'\s+CHECK\s*\(\s*status\s+IN\s*\('active',\s*'suspended',\s*'offboarded'\)/is);
    assert.match(sql, /burst_limit\s+INTEGER\s+NOT NULL/i);
    assert.match(sql, /concurrency_limit\s+INTEGER\s+NOT NULL/i);
    assert.match(sql, /monthly_unit_quota\s+INTEGER\s+NOT NULL/i);
    assert.match(sql, /auth_provider\s+TEXT/i);
    assert.match(sql, /external_subject\s+TEXT/i);
    assert.match(sql, /chk_organization_members_external_identity_pair/i);
    assert.match(sql, /chk_organization_members_identity_present/i);
    assert.match(sql, /idx_organization_members_org_user/i);
    assert.match(sql, /idx_organization_members_org_external_subject/i);
    assert.match(sql, /idx_organization_members_org_email_hash/i);
    assert.match(sql, /status\s+TEXT\s+NOT NULL\s+DEFAULT\s+'active'\s+CHECK\s*\(\s*status\s+IN\s*\('active',\s*'disabled'\)/is);

    // Composite FK binding credentials to both owning organization_id, consumer_id, and environment
    assert.match(sql, /CONSTRAINT uq_api_credentials_org_id\s+UNIQUE\s*\(organization_id,\s*id\)/is);
    assert.match(sql, /CONSTRAINT fk_api_credentials_org_consumer\s+FOREIGN KEY \(organization_id, consumer_id\)\s+REFERENCES public\.api_consumers\(organization_id, id\)/is);
    assert.match(sql, /CONSTRAINT fk_api_credentials_org_consumer_env\s+FOREIGN KEY \(organization_id, consumer_id, environment\)\s+REFERENCES public\.api_consumers\(organization_id, id, environment\)/is);
    assert.match(sql, /secret_hmac_sha256\s+CHAR\(64\)\s+NOT NULL\s+UNIQUE/i);
    assert.match(sql, /pepper_version\s+INTEGER/i);
    assert.match(sql, /rotated_from_id\s+UUID/i);
    assert.match(sql, /grace_expires_at\s+TIMESTAMPTZ/i);
    assert.match(sql, /chk_api_credentials_grace_window/i);
    assert.match(sql, /revoked_at\s+TIMESTAMPTZ/i);
    assert.match(sql, /revocation_reason\s+TEXT/i);
    assert.match(sql, /chk_api_credentials_prefix_matches_env/i);
    assert.match(sql, /chk_api_credentials_revoked_state/i);

    // Must never seed sample orgs, consumers, or raw API credentials
    assert.doesNotMatch(sql, /INSERT INTO public\.(?:organizations|organization_members|api_consumers|api_credentials)/i);
    assert.doesNotMatch(sql, /veriq_(?:live|test)_[A-Za-z0-9_-]{12,}/);
    assert.match(sql, /'011',\s*'011_external_api_tenants_credentials\.sql'/i);
  });

  it('enforces organization/consumer ownership, policy bounds, member external identity, composite FKs, and credential rotation in SQLite relational model', () => {
    const db = new DatabaseSync(':memory:', { enableForeignKeyConstraints: true });
    try {
      db.exec(`
        CREATE TABLE organizations (
          id TEXT PRIMARY KEY,
          slug TEXT NOT NULL UNIQUE,
          name TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'offboarded')),
          rate_limit_rpm INTEGER NOT NULL DEFAULT 60 CHECK (rate_limit_rpm BETWEEN 1 AND 100000),
          burst_limit INTEGER NOT NULL DEFAULT 15 CHECK (burst_limit BETWEEN 1 AND 100000),
          concurrency_limit INTEGER NOT NULL DEFAULT 5 CHECK (concurrency_limit BETWEEN 1 AND 10000),
          daily_quota INTEGER NOT NULL DEFAULT 1000 CHECK (daily_quota BETWEEN 1 AND 10000000),
          monthly_unit_quota INTEGER NOT NULL DEFAULT 30000 CHECK (monthly_unit_quota BETWEEN 1 AND 1000000000)
        );

        CREATE TABLE organization_members (
          id TEXT PRIMARY KEY,
          organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
          user_id TEXT,
          auth_provider TEXT,
          external_subject TEXT,
          member_email_sha256 TEXT,
          display_name TEXT NOT NULL,
          role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'developer', 'analyst', 'member', 'viewer')),
          status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('invited', 'active', 'suspended', 'removed')),
          CHECK ((auth_provider IS NULL AND external_subject IS NULL) OR (auth_provider IS NOT NULL AND external_subject IS NOT NULL)),
          CHECK (user_id IS NOT NULL OR external_subject IS NOT NULL OR member_email_sha256 IS NOT NULL)
        );
        CREATE UNIQUE INDEX idx_org_members_user ON organization_members (organization_id, user_id) WHERE user_id IS NOT NULL;
        CREATE UNIQUE INDEX idx_org_members_ext ON organization_members (organization_id, auth_provider, external_subject) WHERE auth_provider IS NOT NULL AND external_subject IS NOT NULL;
        CREATE UNIQUE INDEX idx_org_members_email ON organization_members (organization_id, member_email_sha256) WHERE member_email_sha256 IS NOT NULL;

        CREATE TABLE api_consumers (
          id TEXT PRIMARY KEY,
          organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
          name TEXT NOT NULL,
          environment TEXT NOT NULL CHECK (environment IN ('live', 'test')),
          status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
          UNIQUE (organization_id, id),
          UNIQUE (organization_id, id, environment),
          UNIQUE (organization_id, environment, name)
        );

        CREATE TABLE api_credentials (
          id TEXT PRIMARY KEY,
          organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
          consumer_id TEXT NOT NULL,
          environment TEXT NOT NULL CHECK (environment IN ('live', 'test')),
          public_key_id TEXT NOT NULL UNIQUE,
          key_prefix TEXT NOT NULL UNIQUE,
          secret_hmac_sha256 TEXT NOT NULL UNIQUE CHECK (length(secret_hmac_sha256) = 64),
          pepper_version INTEGER NOT NULL DEFAULT 1 CHECK (pepper_version >= 1),
          status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotating', 'revoked', 'expired')),
          rotated_from_id TEXT REFERENCES api_credentials(id) ON DELETE SET NULL,
          grace_expires_at TEXT,
          revoked_at TEXT,
          created_at TEXT NOT NULL DEFAULT '2026-01-01T00:00:00Z',
          UNIQUE (organization_id, id),
          FOREIGN KEY (organization_id, consumer_id) REFERENCES api_consumers(organization_id, id) ON DELETE CASCADE,
          FOREIGN KEY (organization_id, consumer_id, environment) REFERENCES api_consumers(organization_id, id, environment) ON DELETE CASCADE,
          CHECK ((environment = 'live' AND key_prefix LIKE 'veriq_live_%') OR (environment = 'test' AND key_prefix LIKE 'veriq_test_%')),
          CHECK (rotated_from_id IS NULL OR rotated_from_id <> id),
          CHECK (grace_expires_at IS NULL OR grace_expires_at > created_at),
          CHECK ((status <> 'revoked' AND revoked_at IS NULL) OR (status = 'revoked' AND revoked_at IS NOT NULL))
        );
      `);

      const orgA = '11111111-1111-7111-8111-111111111111';
      const orgB = '22222222-2222-7222-8222-222222222222';
      const consumerA = 'aaaa1111-1111-7111-8111-111111111111';
      const consumerB = 'bbbb2222-2222-7222-8222-222222222222';

      db.prepare('INSERT INTO organizations (id, slug, name) VALUES (?, ?, ?)').run(orgA, 'newsroom-a', 'Newsroom A');
      db.prepare('INSERT INTO organizations (id, slug, name) VALUES (?, ?, ?)').run(orgB, 'newsroom-b', 'Newsroom B');
      db.prepare('INSERT INTO api_consumers (id, organization_id, name, environment) VALUES (?, ?, ?, ?)').run(
        consumerA,
        orgA,
        'prod-ingestor',
        'live'
      );
      db.prepare('INSERT INTO api_consumers (id, organization_id, name, environment) VALUES (?, ?, ?, ?)').run(
        consumerB,
        orgB,
        'sandbox-client',
        'test'
      );

      // Valid credential succeeds
      const cred1 = 'cccc1111-1111-7111-8111-111111111111';
      const digest1 = 'a'.repeat(64);
      db.prepare(
        `INSERT INTO api_credentials (id, organization_id, consumer_id, environment, public_key_id, key_prefix, secret_hmac_sha256)
         VALUES (?, ?, ?, 'live', ?, ?, ?)`
      ).run(cred1, orgA, consumerA, 'pk_live_0001', 'veriq_live_pk000001', digest1);

      // Cross-org consumer mismatch fails composite FK
      assert.throws(() => {
        db.prepare(
          `INSERT INTO api_credentials (id, organization_id, consumer_id, environment, public_key_id, key_prefix, secret_hmac_sha256)
           VALUES (?, ?, ?, 'test', ?, ?, ?)`
        ).run('cccc2222-2222-7222-8222-222222222222', orgA, consumerB, 'pk_test_0002', 'veriq_test_pk000002', 'b'.repeat(64));
      }, /FOREIGN KEY constraint failed/i);

      // Environment mismatch between credential and consumer fails composite FK
      assert.throws(() => {
        db.prepare(
          `INSERT INTO api_credentials (id, organization_id, consumer_id, environment, public_key_id, key_prefix, secret_hmac_sha256)
           VALUES (?, ?, ?, 'test', ?, ?, ?)`
        ).run('cccc3333-3333-7333-8333-333333333333', orgA, consumerA, 'pk_test_0003', 'veriq_test_pk000003', 'c'.repeat(64));
      }, /FOREIGN KEY constraint failed/i);

      // Prefix/environment mismatch fails CHECK
      assert.throws(() => {
        db.prepare(
          `INSERT INTO api_credentials (id, organization_id, consumer_id, environment, public_key_id, key_prefix, secret_hmac_sha256)
           VALUES (?, ?, ?, 'live', ?, ?, ?)`
        ).run('cccc4444-4444-7444-8444-444444444444', orgA, consumerA, 'pk_live_0004', 'veriq_test_pk000004', 'd'.repeat(64));
      }, /CHECK constraint failed/i);

      // Duplicate secret_hmac_sha256 fails UNIQUE
      assert.throws(() => {
        db.prepare(
          `INSERT INTO api_credentials (id, organization_id, consumer_id, environment, public_key_id, key_prefix, secret_hmac_sha256)
           VALUES (?, ?, ?, 'live', ?, ?, ?)`
        ).run('cccc5555-5555-7555-8555-555555555555', orgA, consumerA, 'pk_live_0005', 'veriq_live_pk000005', digest1);
      }, /UNIQUE constraint failed/i);

      // Revoked status without revoked_at fails CHECK
      assert.throws(() => {
        db.prepare(
          `INSERT INTO api_credentials (id, organization_id, consumer_id, environment, public_key_id, key_prefix, secret_hmac_sha256, status)
           VALUES (?, ?, ?, 'live', ?, ?, ?, 'revoked')`
        ).run('cccc6666-6666-7666-8666-666666666666', orgA, consumerA, 'pk_live_0006', 'veriq_live_pk000006', 'e'.repeat(64));
      }, /CHECK constraint failed/i);

      // Rotating original credential with grace_expires_at (rotated_from_id IS NULL) succeeds
      db.prepare(
        `UPDATE api_credentials SET status = 'rotating', grace_expires_at = '2026-02-01T00:00:00Z' WHERE id = ?`
      ).run(cred1);

      // Offboarded org status & disabled consumer status work; legacy 'closed' or 'revoked' on consumer fail CHECK
      db.prepare(`UPDATE organizations SET status = 'offboarded' WHERE id = ?`).run(orgB);
      db.prepare(`UPDATE api_consumers SET status = 'disabled' WHERE id = ?`).run(consumerB);
      assert.throws(() => {
        db.prepare(`UPDATE organizations SET status = 'closed' WHERE id = ?`).run(orgB);
      }, /CHECK constraint failed/i);
      assert.throws(() => {
        db.prepare(`UPDATE api_consumers SET status = 'revoked' WHERE id = ?`).run(consumerB);
      }, /CHECK constraint failed/i);

      // External SSO/subject member without email hash succeeds; unpaired provider or empty anchors fail
      db.prepare(
        `INSERT INTO organization_members (id, organization_id, auth_provider, external_subject, display_name, role)
         VALUES ('mmmm1111-1111-7111-8111-111111111111', ?, 'oidc', 'sub-sso-001', 'Desk Editor', 'analyst')`
      ).run(orgA);
      assert.throws(() => {
        db.prepare(
          `INSERT INTO organization_members (id, organization_id, display_name, role)
           VALUES ('mmmm2222-2222-7222-8222-222222222222', ?, 'No Identity', 'viewer')`
        ).run(orgA);
      }, /CHECK constraint failed/i);
      assert.throws(() => {
        db.prepare(
          `INSERT INTO organization_members (id, organization_id, auth_provider, display_name, role)
           VALUES ('mmmm3333-3333-7333-8333-333333333333', ?, 'oidc', 'Missing Subject', 'viewer')`
        ).run(orgA);
      }, /CHECK constraint failed/i);
    } finally {
      db.close();
    }
  });
});

describe('VERIQ Phase 2 Batch 4A.2 — Migration 012 Tenant-Scoped Idempotency, Jobs & Evidence Records', () => {
  it('passes static migration safety checks and enforces XOR ownership, safe constraint discovery, and isolated tenant records', () => {
    const relPath = 'db/migrations/012_tenant_scoped_evidence_idempotency_jobs.sql';
    const sql = readRepoFile(relPath);
    assertBalancedSqlTokens(sql, '012_tenant_scoped_evidence_idempotency_jobs.sql');

    const [staticRes] = runStaticMigrationChecks([
      { version: '012', filename: '012_tenant_scoped_evidence_idempotency_jobs.sql', fullPath: path.join(ROOT, relPath) },
    ]);
    assert.equal(staticRes.passed, true, `Static issues: ${staticRes.issues.join('; ')}`);

    const codeOnly = sql
      .split('\n')
      .filter((line) => !line.trimStart().startsWith('--'))
      .join('\n');

    const lockIdx = sql.search(/SELECT\s+pg_advisory_xact_lock\(hashtextextended\('veriq_schema_migrations',\s*0\)\);/i);
    const versionCheckIdx = sql.search(/IF EXISTS\s*\(\s*SELECT 1 FROM public\.schema_migrations WHERE version = '012'\s*\)/i);
    assert.ok(lockIdx > 0, '012 must acquire advisory lock');
    assert.ok(lockIdx < versionCheckIdx, 'advisory lock must precede version 012 check');
    assert.doesNotMatch(codeOnly, /SECURITY\s+DEFINER/i);
    assert.doesNotMatch(codeOnly, /DROP\s+(?:TABLE|COLUMN)|TRUNCATE/i);
    assert.match(sql, /ROLLBACK DOCUMENTATION:/i);
    assert.match(sql, /skipping duplicate execution/i);

    // Checks 001..011 prerequisites before altering tables
    for (const ver of ['001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011']) {
      assert.match(sql, new RegExp(`'${ver}'`), `012 must verify prerequisite version ${ver}`);
    }

    // Safely discovers unnamed 007 identity_kind CHECK constraint via pg_catalog.pg_constraint
    assert.match(sql, /FROM pg_catalog\.pg_constraint c/i);
    assert.match(sql, /pg_catalog\.pg_get_constraintdef\(c\.oid\)\s+ILIKE\s+'%identity_kind%'/i);
    assert.match(sql, /chk_background_jobs_identity_kind/i);
    assert.match(sql, /'api_consumer'/i);

    // Enforces XOR ownership, composite credential FKs, and tenant indexes on api_idempotency_keys and background_jobs
    assert.match(sql, /fk_api_idempotency_keys_org_credential/i);
    assert.match(sql, /chk_api_idempotency_keys_owner_xor/i);
    assert.match(sql, /idx_api_idempotency_keys_org_scope_unique/i);
    assert.match(sql, /fk_background_jobs_org_credential/i);
    assert.match(sql, /chk_background_jobs_owner_xor/i);
    assert.match(sql, /idx_background_jobs_org_idempotency_unique/i);
    assert.match(sql, /idx_background_jobs_org_active_dedup/i);

    // Isolated tenant_evidence_records table with composite PK & (organization_id, consumer_id/credential_id) FKs
    assert.match(sql, /CREATE TABLE IF NOT EXISTS public\.tenant_evidence_records/i);
    assert.match(sql, /PRIMARY KEY\s*\(\s*organization_id,\s*entry_id\s*\)/i);
    assert.match(
      sql,
      /CONSTRAINT fk_tenant_evidence_records_org_consumer\s+FOREIGN KEY\s*\(\s*organization_id,\s*consumer_id\s*\)\s+REFERENCES public\.api_consumers\s*\(\s*organization_id,\s*id\s*\)/is
    );
    assert.match(
      sql,
      /CONSTRAINT fk_tenant_evidence_records_org_credential\s+FOREIGN KEY\s*\(\s*organization_id,\s*credential_id\s*\)\s+REFERENCES public\.api_credentials\s*\(\s*organization_id,\s*id\s*\)\s+ON DELETE SET NULL \(credential_id\)/is
    );
    for (const outcome of [
      'Supported',
      'Refuted',
      'Mixed Evidence',
      'Insufficient Evidence',
      'Unverifiable',
      'Strongly Supported',
      'Partially Supported',
      'Not Sufficiently Supported',
      'Contradicted by Available Evidence',
    ]) {
      assert.match(sql, new RegExp(`'${outcome}'`), `tenant_evidence_records must accept outcome "${outcome}"`);
    }

    assert.match(sql, /trg_tenant_evidence_records_updated_at/i);
    assert.match(sql, /REVOKE ALL ON TABLE public\.tenant_evidence_records FROM PUBLIC;/i);
    assert.match(sql, /'012',\s*'012_tenant_scoped_evidence_idempotency_jobs\.sql'/i);

    // Must not modify or drop 010/007 session unique indexes or query investigation_history
    assert.doesNotMatch(codeOnly, /DROP INDEX[^;]*idx_(?:api_idempotency_keys_scope_unique|background_jobs_idempotency_unique|background_jobs_active_dedup)/i);
    assert.doesNotMatch(codeOnly, /investigation_history/i);
  });

  it('enforces session-vs-organization XOR constraints and per-tenant evidence isolation in SQLite relational model', () => {
    const db = new DatabaseSync(':memory:', { enableForeignKeyConstraints: true });
    try {
      db.exec(`
        CREATE TABLE client_sessions (id TEXT PRIMARY KEY);
        CREATE TABLE organizations (id TEXT PRIMARY KEY);
        CREATE TABLE api_consumers (
          id TEXT PRIMARY KEY,
          organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
          UNIQUE (organization_id, id)
        );
        CREATE TABLE api_credentials (
          id TEXT PRIMARY KEY,
          organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE
        );

        CREATE TABLE api_idempotency_keys (
          id TEXT PRIMARY KEY,
          owner_session_id TEXT REFERENCES client_sessions(id) ON DELETE CASCADE,
          owner_organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
          credential_id TEXT REFERENCES api_credentials(id) ON DELETE SET NULL,
          http_method TEXT NOT NULL,
          endpoint TEXT NOT NULL,
          idempotency_key TEXT NOT NULL,
          CHECK (
            (owner_session_id IS NOT NULL AND owner_organization_id IS NULL AND credential_id IS NULL)
            OR (owner_session_id IS NULL AND owner_organization_id IS NOT NULL)
          )
        );
        CREATE UNIQUE INDEX idx_api_idempotency_keys_scope_unique
          ON api_idempotency_keys (owner_session_id, http_method, endpoint, idempotency_key)
          WHERE owner_session_id IS NOT NULL;
        CREATE UNIQUE INDEX idx_api_idempotency_keys_org_scope_unique
          ON api_idempotency_keys (owner_organization_id, http_method, endpoint, idempotency_key)
          WHERE owner_organization_id IS NOT NULL;

        CREATE TABLE background_jobs (
          id TEXT PRIMARY KEY,
          owner_session_id TEXT REFERENCES client_sessions(id) ON DELETE CASCADE,
          owner_organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
          credential_id TEXT REFERENCES api_credentials(id) ON DELETE SET NULL,
          identity_kind TEXT NOT NULL CHECK (identity_kind IN ('anonymous_session', 'registered_user', 'api_consumer')),
          job_type TEXT NOT NULL,
          idempotency_key TEXT,
          request_hash TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'queued',
          CHECK (
            (
              owner_session_id IS NOT NULL
              AND owner_organization_id IS NULL
              AND credential_id IS NULL
              AND identity_kind IN ('anonymous_session', 'registered_user')
            )
            OR (
              owner_session_id IS NULL
              AND owner_organization_id IS NOT NULL
              AND identity_kind = 'api_consumer'
            )
          )
        );

        CREATE TABLE tenant_evidence_records (
          organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
          entry_id TEXT NOT NULL,
          consumer_id TEXT,
          credential_id TEXT REFERENCES api_credentials(id) ON DELETE SET NULL,
          language TEXT NOT NULL CHECK (language IN ('bn', 'en')),
          PRIMARY KEY (organization_id, entry_id),
          FOREIGN KEY (organization_id, consumer_id) REFERENCES api_consumers(organization_id, id)
        );
      `);

      const sess1 = 'sess-1';
      const orgA = 'org-a';
      const orgB = 'org-b';
      const consA = 'cons-a';
      const consB = 'cons-b';
      const credA = 'cred-a';

      db.prepare('INSERT INTO client_sessions (id) VALUES (?)').run(sess1);
      db.prepare('INSERT INTO organizations (id) VALUES (?)').run(orgA);
      db.prepare('INSERT INTO organizations (id) VALUES (?)').run(orgB);
      db.prepare('INSERT INTO api_consumers (id, organization_id) VALUES (?, ?)').run(consA, orgA);
      db.prepare('INSERT INTO api_consumers (id, organization_id) VALUES (?, ?)').run(consB, orgB);
      db.prepare('INSERT INTO api_credentials (id, organization_id) VALUES (?, ?)').run(credA, orgA);

      // Same idempotency key succeeds independently for session, orgA, and orgB
      db.prepare(
        `INSERT INTO api_idempotency_keys (id, owner_session_id, http_method, endpoint, idempotency_key)
         VALUES (?, ?, 'POST', '/api/evidence/verify', 'key-1')`
      ).run('idem-sess', sess1);
      db.prepare(
        `INSERT INTO api_idempotency_keys (id, owner_organization_id, credential_id, http_method, endpoint, idempotency_key)
         VALUES (?, ?, ?, 'POST', '/api/v1/evidence/verify', 'key-1')`
      ).run('idem-org-a', orgA, credA);
      db.prepare(
        `INSERT INTO api_idempotency_keys (id, owner_organization_id, http_method, endpoint, idempotency_key)
         VALUES (?, ?, 'POST', '/api/v1/evidence/verify', 'key-1')`
      ).run('idem-org-b', orgB);

      // Duplicate key within orgA fails
      assert.throws(() => {
        db.prepare(
          `INSERT INTO api_idempotency_keys (id, owner_organization_id, http_method, endpoint, idempotency_key)
           VALUES (?, ?, 'POST', '/api/v1/evidence/verify', 'key-1')`
        ).run('idem-org-a-dup', orgA);
      }, /UNIQUE constraint failed/i);

      // XOR violation: both NULL or both populated or session+credential_id rejected
      assert.throws(() => {
        db.prepare(
          `INSERT INTO api_idempotency_keys (id, http_method, endpoint, idempotency_key)
           VALUES ('bad-1', 'POST', '/api/v1/evidence/verify', 'key-2')`
        ).run();
      }, /CHECK constraint failed/i);
      assert.throws(() => {
        db.prepare(
          `INSERT INTO api_idempotency_keys (id, owner_session_id, owner_organization_id, http_method, endpoint, idempotency_key)
           VALUES ('bad-2', ?, ?, 'POST', '/api/v1/evidence/verify', 'key-2')`
        ).run(sess1, orgA);
      }, /CHECK constraint failed/i);
      assert.throws(() => {
        db.prepare(
          `INSERT INTO api_idempotency_keys (id, owner_session_id, credential_id, http_method, endpoint, idempotency_key)
           VALUES ('bad-3', ?, ?, 'POST', '/api/evidence/verify', 'key-2')`
        ).run(sess1, credA);
      }, /CHECK constraint failed/i);

      // background_jobs accepts session ('anonymous_session') and org ('api_consumer'), rejects mismatched identity_kind
      db.prepare(
        `INSERT INTO background_jobs (id, owner_session_id, identity_kind, job_type, request_hash)
         VALUES ('job-sess', ?, 'anonymous_session', 'evidence.verify', 'hash-1')`
      ).run(sess1);
      db.prepare(
        `INSERT INTO background_jobs (id, owner_organization_id, credential_id, identity_kind, job_type, request_hash)
         VALUES ('job-org', ?, ?, 'api_consumer', 'evidence.verify', 'hash-1')`
      ).run(orgA, credA);

      assert.throws(() => {
        db.prepare(
          `INSERT INTO background_jobs (id, owner_session_id, identity_kind, job_type, request_hash)
           VALUES ('job-bad-kind-1', ?, 'api_consumer', 'evidence.verify', 'hash-2')`
        ).run(sess1);
      }, /CHECK constraint failed/i);
      assert.throws(() => {
        db.prepare(
          `INSERT INTO background_jobs (id, owner_organization_id, identity_kind, job_type, request_hash)
           VALUES ('job-bad-kind-2', ?, 'anonymous_session', 'evidence.verify', 'hash-2')`
        ).run(orgA);
      }, /CHECK constraint failed/i);

      // tenant_evidence_records allows same entry_id in orgA & orgB, blocks duplicate within orgA and cross-org consumer_id
      db.prepare(
        `INSERT INTO tenant_evidence_records (organization_id, entry_id, consumer_id, credential_id, language)
         VALUES (?, 'ev_123', ?, ?, 'en')`
      ).run(orgA, consA, credA);
      db.prepare(
        `INSERT INTO tenant_evidence_records (organization_id, entry_id, consumer_id, language)
         VALUES (?, 'ev_123', ?, 'bn')`
      ).run(orgB, consB);

      assert.throws(() => {
        db.prepare(
          `INSERT INTO tenant_evidence_records (organization_id, entry_id, consumer_id, language)
           VALUES (?, 'ev_123', ?, 'en')`
        ).run(orgA, consA);
      }, /UNIQUE constraint failed|PRIMARY KEY/i);

      assert.throws(() => {
        db.prepare(
          `INSERT INTO tenant_evidence_records (organization_id, entry_id, consumer_id, language)
           VALUES (?, 'ev_cross_tenant', ?, 'en')`
        ).run(orgA, consB);
      }, /FOREIGN KEY constraint failed/i);
    } finally {
      db.close();
    }
  });
});

describe('VERIQ Phase 2 Batch 4A.3 — Dedicated API Gateway Role Grants (006_api_consumer_role_grants.sql)', () => {
  it('enforces SCRAM-SHA-256 verifier, NOINHERIT, strict table/column least privilege, and negative privilege assertions', () => {
    const roleSql = readRepoFile('db/roles/006_api_consumer_role_grants.sql');
    assertBalancedSqlTokens(roleSql, '006_api_consumer_role_grants.sql');

    const codeOnly = roleSql
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .split('\n')
      .filter((line) => !line.trimStart().startsWith('--'))
      .join('\n');

    // SCRAM verifier enforcement and non-zero iteration check
    assert.match(codeOnly, /\\set ON_ERROR_STOP on/);
    assert.match(codeOnly, /\\set ECHO none/);
    assert.match(codeOnly, /\\getenv\s+veriq_api_gateway_verifier\s+VERIQ_API_GATEWAY_PG_VERIFIER/);
    assert.match(codeOnly, /\\if\s+:\{\?veriq_api_gateway_verifier\}/);
    assert.match(codeOnly, /\\quit\s+1/);
    assert.match(codeOnly, /\^SCRAM-SHA-256\\\$\[1-9\]\[0-9\]\*:/);
    assert.doesNotMatch(codeOnly, /\^SCRAM-SHA-256\\\$\[0-9\]\+:/);
    assert.doesNotMatch(codeOnly, /PASSWORD\s+'[^:]/i);

    // Role isolation & hardened defaults
    assert.match(codeOnly, /NOINHERIT\s+NOSUPERUSER\s+NOCREATEDB\s+NOCREATEROLE\s+NOREPLICATION\s+NOBYPASSRLS/i);
    assert.match(codeOnly, /pg_catalog\.pg_auth_members/i);
    assert.match(codeOnly, /ALTER ROLE veriq_api_gateway SET search_path = pg_catalog;/i);
    assert.match(codeOnly, /SELECT format\('GRANT CONNECT ON DATABASE %I TO veriq_api_gateway', current_database\(\)\)\s*\r?\n\\gexec/i);
    assert.match(codeOnly, /REVOKE CREATE ON SCHEMA public FROM PUBLIC;/i);

    // Least-privilege grants: SELECT only on orgs/consumers, SELECT + UPDATE(last_used_at) only on api_credentials
    assert.match(
      codeOnly,
      /GRANT SELECT ON TABLE\s+public\.organizations,\s+public\.api_consumers,\s+public\.api_credentials\s+TO veriq_api_gateway;/is
    );
    assert.match(codeOnly, /GRANT UPDATE \(last_used_at\) ON TABLE public\.api_credentials TO veriq_api_gateway;/i);
    assert.match(
      codeOnly,
      /GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE\s+public\.api_idempotency_keys,\s+public\.background_jobs,\s+public\.tenant_evidence_records\s+TO veriq_api_gateway;/is
    );

    // Negative checks on secret_hmac_sha256 update, org_members, browser history, crawler internals, and non-gateway roles
    assert.match(codeOnly, /has_column_privilege\('veriq_api_gateway',\s*'public\.api_credentials',\s*'secret_hmac_sha256',\s*'UPDATE'\)/i);
    for (const deniedTable of [
      'public.organization_members',
      'public.client_sessions',
      'public.investigation_history',
      'public.audit_logs',
      'public.revoked_tokens',
      'public.crawl_domains',
      'public.crawl_urls',
      'public.documents',
      'public.schema_migrations',
    ]) {
      assert.match(codeOnly, new RegExp(deniedTable.replace('.', '\\.')), `006 must verify ${deniedTable} is denied`);
    }

    // Must not modify or execute GRANTS to PUBLIC/veriq_backup_ro or reference TRUNCATE/SECURITY DEFINER
    assert.doesNotMatch(codeOnly, /SECURITY\s+DEFINER/i);
    assert.doesNotMatch(codeOnly, /\bGRANT\b[^;]*\b(?:INSERT|UPDATE|DELETE|TRUNCATE|ALL)\b[^;]*\bTO\s+(?:PUBLIC|veriq_backup_ro)\b/is);
    assert.doesNotMatch(codeOnly, /\bGRANT\b[^;]*\b(?:INSERT|DELETE)\b[^;]*public\.api_credentials\b[^;]*TO\s+veriq_api_gateway\b/is);
    assert.doesNotMatch(codeOnly, /\bGRANT\b[^;]*public\.(?:organization_members|investigation_history|client_sessions|audit_logs|revoked_tokens)\b[^;]*TO\s+veriq_api_gateway\b/is);

    // Existing legacy role files remain standalone and untouched by 006
    const provisionAll = readRepoFile('db/roles/provision_all_roles.sql');
    assert.doesNotMatch(provisionAll, /006_api_consumer_role_grants/);
  });
});


