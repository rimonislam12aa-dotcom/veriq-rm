import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { discoverMigrations, runStaticMigrationChecks } from '../scripts/run-migrations.js';

const ROOT = process.cwd();

function readRepoFile(relPath: string): string {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

function stripSqlComments(sql: string): string {
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .split('\n')
    .filter((line) => !line.trimStart().startsWith('--'))
    .join('\n');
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

describe('VERIQ Batch 4C.3.9 — Migration Ordering & Preservation', () => {
  it('preserves migrations 001..013, keeps 014 reserved (no fake 014 SQL), and orders 015..019 safely', () => {
    const migrations = discoverMigrations();
    const versions = migrations.map((m) => m.version);

    assert.deepEqual(versions, [
      '001', '002', '003', '004', '005', '006', '007',
      '008', '009', '010', '011', '012', '013', '015', '016', '017', '018', '019',
    ]);
    assert.equal(versions.includes('014'), false, 'No fake/empty 014 SQL file may exist');

    const spec = readRepoFile('docs/MIGRATION_014_IDEMPOTENCY_ENVIRONMENT_SPEC.md');
    assert.match(spec, /Migration 014 Engineering Specification: Environment-Scoped API Idempotency Ledger/);
    assert.match(spec, /Documentation Only — Migration SQL Intentionally Deferred/);
    assert.match(spec, /014_api_idempotency_environment_isolation\.sql/);

    const checks = runStaticMigrationChecks(migrations);
    assert.equal(checks.length, 18);
    for (const check of checks) {
      assert.equal(check.passed, true, `${check.filename} failed static checks: ${check.issues.join('; ')}`);
    }
  });

  it('keeps role files 002..007 and provision_all_roles.sql decoupled from 008', () => {
    const provisionAll = readRepoFile('db/roles/provision_all_roles.sql');
    assert.doesNotMatch(provisionAll, /008_user_auth_and_control_plane_grants/);

    const adminRole = readRepoFile('db/roles/003_phase2_admin_roles.sql');
    assert.match(adminRole, /veriq_api_admin/);
    assert.doesNotMatch(adminRole, /veriq_api_control_plane|public\.users|public\.user_sessions/i);

    const gatewayRole = readRepoFile('db/roles/006_api_consumer_role_grants.sql');
    assert.doesNotMatch(gatewayRole, /veriq_api_control_plane|public\.users|public\.user_sessions/i);
    assert.match(gatewayRole, /GRANT UPDATE \(last_used_at\) ON TABLE public\.api_credentials TO veriq_api_gateway;/i);

    const runtimeRole = readRepoFile('db/roles/007_api_distributed_runtime_grants.sql');
    assert.doesNotMatch(runtimeRole, /veriq_api_control_plane|public\.users|public\.user_sessions/i);
  });
});

describe('VERIQ Batch 4C.3.9 — Migration 015 Static & Safety Validation', () => {
  it('defines transactional additive identity, session, membership preflight, and ownership/label schema with no destructive SQL', () => {
    const relPath = 'db/migrations/015_end_user_identity_and_api_key_ownership.sql';
    const sql = readRepoFile(relPath);
    const codeOnly = stripSqlComments(sql);
    assertBalancedSqlTokens(sql, relPath);

    // Transaction wrapper, advisory lock before ledger check, and bounded timeouts
    const beginIdx = codeOnly.search(/^\s*BEGIN\s*;/im);
    const lockIdx = codeOnly.search(/SELECT\s+pg_advisory_xact_lock\(hashtextextended\('veriq_schema_migrations',\s*0\)\);/i);
    const lockTimeoutIdx = codeOnly.search(/SET\s+LOCAL\s+lock_timeout\s*=\s*'5s';/i);
    const stmtTimeoutIdx = codeOnly.search(/SET\s+LOCAL\s+statement_timeout\s*=\s*'60s';/i);
    const versionCheckIdx = codeOnly.search(/IF EXISTS\s*\(\s*SELECT 1 FROM public\.schema_migrations WHERE version = '015'\s*\)/i);
    assert.ok(beginIdx >= 0 && lockIdx > beginIdx, 'Advisory lock must follow BEGIN');
    assert.ok(lockTimeoutIdx > lockIdx && stmtTimeoutIdx > lockIdx, 'Bounded timeouts must be set after lock');
    assert.ok(versionCheckIdx > lockIdx, 'Version 015 check must follow advisory lock');

    // Prerequisites must require 001..013 ONLY (never fake 014)
    for (const ver of ['001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011', '012', '013']) {
      assert.match(codeOnly, new RegExp(`'${ver}'`), `015 must check prerequisite ${ver}`);
    }
    assert.doesNotMatch(
      codeOnly.slice(0, versionCheckIdx),
      /'014'/,
      '015 must NOT list reserved/deferred 014 as a prerequisite'
    );

    // Zero destructive DDL, DML, CONCURRENTLY, or SECURITY DEFINER
    assert.doesNotMatch(codeOnly, /\bDROP\s+(?:TABLE|COLUMN|INDEX|CONSTRAINT)\b/i);
    assert.doesNotMatch(codeOnly, /\bTRUNCATE\b/i);
    assert.doesNotMatch(codeOnly, /\bDELETE\s+FROM\b/i);
    assert.doesNotMatch(codeOnly, /\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\b/i);
    assert.doesNotMatch(codeOnly, /\bSECURITY\s+DEFINER\b/i);
    assert.match(sql, /ROLLBACK DOCUMENTATION/i);

    // Table A: public.users
    assert.match(codeOnly, /CREATE TABLE IF NOT EXISTS public\.users\b/i);
    assert.match(codeOnly, /email_normalized\s+TEXT\s+NOT NULL\s+UNIQUE/i);
    assert.match(codeOnly, /password_hash\s+TEXT\s+NOT NULL/i);
    assert.match(codeOnly, /email_verified_at\s+TIMESTAMPTZ/i);
    assert.match(codeOnly, /display_name\s+TEXT\s+NOT NULL/i);
    assert.match(codeOnly, /status\s+TEXT\s+NOT NULL\s+DEFAULT\s+'active'\s+CHECK\s*\(\s*status\s+IN\s*\('active',\s*'suspended',\s*'disabled'\)/is);
    assert.match(codeOnly, /trg_users_updated_at/i);

    // Table B: public.user_sessions (separate from public.client_sessions)
    assert.match(codeOnly, /CREATE TABLE IF NOT EXISTS public\.user_sessions\b/i);
    assert.doesNotMatch(codeOnly, /ALTER TABLE\s+public\.client_sessions/i);
    assert.match(codeOnly, /token_sha256\s+CHAR\(64\)\s+NOT NULL\s+UNIQUE/i);
    assert.match(codeOnly, /idx_user_sessions_user_active/i);
    assert.match(codeOnly, /idx_user_sessions_expires_at/i);

    // Table C: organization_members preflight + RESTRICT FK (no silent deletion/rewrite)
    assert.match(codeOnly, /v_orphan_member_users/i);
    assert.match(codeOnly, /v_dup_member_users/i);
    assert.match(codeOnly, /fk_organization_members_user_id/i);
    assert.match(codeOnly, /FOREIGN KEY\s*\(user_id\)\s+REFERENCES\s+public\.users\(id\)\s+ON DELETE RESTRICT/is);
    assert.match(codeOnly, /idx_organization_members_user_status/i);

    // Table D: api_credentials additive nullable columns & provenance rules (no cascade delete)
    assert.match(codeOnly, /ADD COLUMN IF NOT EXISTS owner_user_id\s+UUID/i);
    assert.match(codeOnly, /ADD COLUMN IF NOT EXISTS created_by_user_id\s+UUID/i);
    assert.match(codeOnly, /ADD COLUMN IF NOT EXISTS created_by_actor_kind\s+TEXT\s+NOT NULL\s+DEFAULT\s+'crawler_admin'/i);
    assert.match(codeOnly, /ADD COLUMN IF NOT EXISTS label\s+TEXT/i);
    assert.match(codeOnly, /fk_api_credentials_owner_user[\s\S]*ON DELETE RESTRICT/i);
    assert.match(codeOnly, /fk_api_credentials_created_by_user[\s\S]*ON DELETE RESTRICT/i);
    assert.match(codeOnly, /chk_api_credentials_actor_kind/i);
    assert.match(codeOnly, /chk_api_credentials_owner_provenance/i);
    assert.match(codeOnly, /chk_api_credentials_label_valid/i);
    assert.match(codeOnly, /idx_api_credentials_owner_org_status/i);
    assert.match(codeOnly, /idx_api_credentials_org_owner_label_active_unique/i);
    assert.doesNotMatch(
      codeOnly,
      /fk_api_credentials_owner_user[\s\S]{0,160}ON DELETE CASCADE/i,
      'Must never cascade-delete credentials when a user is removed'
    );

    // New identity tables must revoke ALL from PUBLIC and all existing roles (including veriq_api_gateway)
    assert.match(codeOnly, /REVOKE ALL ON TABLE public\.users FROM PUBLIC;/i);
    assert.match(codeOnly, /REVOKE ALL ON TABLE public\.user_sessions FROM PUBLIC;/i);
    assert.doesNotMatch(codeOnly, /\bGRANT\b[\s\S]*veriq_api_gateway/i);
    assert.match(codeOnly, /'015',\s*'015_end_user_identity_and_api_key_ownership\.sql'/i);
  });

  it('enforces user provenance, admin backward compatibility, label uniqueness, and RESTRICT deletes in SQLite relational model', () => {
    const db = new DatabaseSync(':memory:', { enableForeignKeyConstraints: true });
    try {
      db.exec(`
        CREATE TABLE users (
          id TEXT PRIMARY KEY,
          email_normalized TEXT NOT NULL UNIQUE CHECK (email_normalized = lower(email_normalized)),
          password_hash TEXT NOT NULL CHECK (length(password_hash) >= 32),
          display_name TEXT NOT NULL CHECK (length(trim(display_name)) BETWEEN 1 AND 120),
          status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'disabled'))
        );

        CREATE TABLE user_sessions (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          token_sha256 TEXT NOT NULL UNIQUE CHECK (length(token_sha256) = 64),
          created_at TEXT NOT NULL,
          expires_at TEXT NOT NULL,
          revoked_at TEXT,
          CHECK (expires_at > created_at)
        );

        CREATE TABLE organizations (
          id TEXT PRIMARY KEY,
          slug TEXT NOT NULL UNIQUE
        );

        CREATE TABLE organization_members (
          id TEXT PRIMARY KEY,
          organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
          user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
          role TEXT NOT NULL,
          status TEXT NOT NULL
        );

        CREATE TABLE api_consumers (
          id TEXT PRIMARY KEY,
          organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
          environment TEXT NOT NULL CHECK (environment IN ('live', 'test')),
          UNIQUE (organization_id, id, environment)
        );

        CREATE TABLE api_credentials (
          id TEXT PRIMARY KEY,
          organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
          consumer_id TEXT NOT NULL,
          environment TEXT NOT NULL CHECK (environment IN ('live', 'test')),
          status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'rotating', 'revoked', 'expired')),
          revoked_at TEXT,
          owner_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
          created_by_user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
          created_by_actor_kind TEXT NOT NULL DEFAULT 'crawler_admin' CHECK (created_by_actor_kind IN ('crawler_admin', 'registered_user')),
          label TEXT CHECK (label IS NULL OR length(trim(label)) BETWEEN 1 AND 80),
          FOREIGN KEY (organization_id, consumer_id, environment) REFERENCES api_consumers(organization_id, id, environment) ON DELETE CASCADE,
          CHECK (
            (created_by_actor_kind = 'crawler_admin' AND created_by_user_id IS NULL)
            OR (created_by_actor_kind = 'registered_user' AND owner_user_id IS NOT NULL AND created_by_user_id IS NOT NULL)
          )
        );

        CREATE UNIQUE INDEX idx_cred_owner_label_active
          ON api_credentials (organization_id, owner_user_id, lower(trim(label)))
          WHERE owner_user_id IS NOT NULL AND label IS NOT NULL AND status IN ('active', 'rotating');
      `);

      const orgId = 'org-1';
      const consumerId = 'cons-1';
      const userId = 'user-1';
      db.prepare('INSERT INTO organizations (id, slug) VALUES (?, ?)').run(orgId, 'alpha');
      db.prepare('INSERT INTO api_consumers (id, organization_id, environment) VALUES (?, ?, ?)').run(consumerId, orgId, 'test');
      db.prepare('INSERT INTO users (id, email_normalized, password_hash, display_name) VALUES (?, ?, ?, ?)').run(
        userId,
        'dev@example.com',
        'scrypt$' + 'a'.repeat(32) + '$' + 'b'.repeat(64),
        'Dev User'
      );
      db.prepare('INSERT INTO organization_members (id, organization_id, user_id, role, status) VALUES (?, ?, ?, ?, ?)').run(
        'mem-1', orgId, userId, 'developer', 'active'
      );

      // Legacy crawler_admin credential (owner_user_id NULL, created_by_user_id NULL, label NULL) stays valid
      db.prepare(
        `INSERT INTO api_credentials (id, organization_id, consumer_id, environment) VALUES ('cred-admin', ?, ?, 'test')`
      ).run(orgId, consumerId);

      // Registered-user credential with owner + creator + label succeeds
      db.prepare(
        `INSERT INTO api_credentials (id, organization_id, consumer_id, environment, owner_user_id, created_by_user_id, created_by_actor_kind, label)
         VALUES ('cred-user-1', ?, ?, 'test', ?, ?, 'registered_user', 'CI Runner')`
      ).run(orgId, consumerId, userId, userId);

      // Registered-user credential missing owner_user_id fails provenance CHECK
      assert.throws(() => {
        db.prepare(
          `INSERT INTO api_credentials (id, organization_id, consumer_id, environment, owner_user_id, created_by_user_id, created_by_actor_kind)
           VALUES ('cred-bad-1', ?, ?, 'test', NULL, ?, 'registered_user')`
        ).run(orgId, consumerId, userId);
      }, /CHECK constraint failed/i);

      // crawler_admin credential with non-null created_by_user_id fails provenance CHECK
      assert.throws(() => {
        db.prepare(
          `INSERT INTO api_credentials (id, organization_id, consumer_id, environment, created_by_user_id, created_by_actor_kind)
           VALUES ('cred-bad-2', ?, ?, 'test', ?, 'crawler_admin')`
        ).run(orgId, consumerId, userId);
      }, /CHECK constraint failed/i);

      // Duplicate active label for same (org, owner) fails case-insensitively
      assert.throws(() => {
        db.prepare(
          `INSERT INTO api_credentials (id, organization_id, consumer_id, environment, owner_user_id, created_by_user_id, created_by_actor_kind, label)
           VALUES ('cred-dup-label', ?, ?, 'test', ?, ?, 'registered_user', '  ci runner  ')`
        ).run(orgId, consumerId, userId, userId);
      }, /UNIQUE constraint failed/i);

      // Deleting user with active owned credential fails RESTRICT (no cascade delete)
      assert.throws(() => {
        db.prepare('DELETE FROM users WHERE id = ?').run(userId);
      }, /FOREIGN KEY constraint failed/i);

      // After revoking old key, reusing label for a new key succeeds
      db.prepare(`UPDATE api_credentials SET status = 'revoked', revoked_at = '2026-12-30T00:00:00Z' WHERE id = 'cred-user-1'`).run();
      db.prepare(
        `INSERT INTO api_credentials (id, organization_id, consumer_id, environment, owner_user_id, created_by_user_id, created_by_actor_kind, label)
         VALUES ('cred-user-2', ?, ?, 'test', ?, ?, 'registered_user', 'CI Runner')`
      ).run(orgId, consumerId, userId, userId);

      // Session uniqueness & expiry check
      db.prepare(
        `INSERT INTO user_sessions (id, user_id, token_sha256, created_at, expires_at)
         VALUES ('sess-1', ?, ?, '2026-12-30T00:00:00Z', '2026-12-31T00:00:00Z')`
      ).run(userId, 'c'.repeat(64));
      assert.throws(() => {
        db.prepare(
          `INSERT INTO user_sessions (id, user_id, token_sha256, created_at, expires_at)
           VALUES ('sess-bad', ?, ?, '2026-12-30T00:00:00Z', '2026-12-29T00:00:00Z')`
        ).run(userId, 'd'.repeat(64));
      }, /CHECK constraint failed/i);
    } finally {
      db.close();
    }
  });
});

describe('VERIQ Batch 4C.3.9 — Dedicated Control-Plane Role (008_user_auth_and_control_plane_grants.sql)', () => {
  it('enforces SCRAM-SHA-256 verifier, NOINHERIT, strictly justified column-scoped grants, and negative checks', () => {
    const relPath = 'db/roles/008_user_auth_and_control_plane_grants.sql';
    const sql = readRepoFile(relPath);
    const codeOnly = stripSqlComments(sql);
    assertBalancedSqlTokens(sql, relPath);

    // SCRAM verifier enforcement and hardened psql directives
    assert.match(codeOnly, /\\set ON_ERROR_STOP on/);
    assert.match(codeOnly, /\\set ECHO none/);
    assert.match(codeOnly, /\\getenv\s+veriq_api_control_plane_verifier\s+VERIQ_API_CONTROL_PLANE_PG_VERIFIER/);
    assert.match(codeOnly, /\\if\s+:\{\?veriq_api_control_plane_verifier\}/);
    assert.match(codeOnly, /\\quit\s+1/);
    assert.match(codeOnly, /\^SCRAM-SHA-256\\\$\[1-9\]\[0-9\]\*:/);
    assert.doesNotMatch(codeOnly, /PASSWORD\s+'[^:]/i);

    // Least privilege role attributes & isolation checks
    assert.match(codeOnly, /NOINHERIT\s+NOSUPERUSER\s+NOCREATEDB\s+NOCREATEROLE\s+NOREPLICATION\s+NOBYPASSRLS/i);
    assert.match(codeOnly, /pg_catalog\.pg_auth_members/i);
    assert.match(codeOnly, /ALTER ROLE veriq_api_control_plane SET search_path = pg_catalog;/i);
    assert.match(codeOnly, /REVOKE CREATE ON SCHEMA public FROM PUBLIC;/i);
    assert.doesNotMatch(codeOnly, /SECURITY\s+DEFINER/i);

    // Strictly scoped grants
    assert.match(codeOnly, /GRANT SELECT, INSERT, UPDATE ON TABLE public\.users TO veriq_api_control_plane;/i);
    assert.match(codeOnly, /GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public\.user_sessions TO veriq_api_control_plane;/i);
    assert.match(codeOnly, /GRANT SELECT, INSERT ON TABLE public\.organizations TO veriq_api_control_plane;/i);
    assert.match(codeOnly, /GRANT SELECT, INSERT, UPDATE ON TABLE public\.organization_members TO veriq_api_control_plane;/i);
    assert.match(codeOnly, /GRANT SELECT, INSERT ON TABLE public\.api_consumers TO veriq_api_control_plane;/i);
    assert.match(codeOnly, /GRANT SELECT, INSERT ON TABLE public\.api_credentials TO veriq_api_control_plane;/i);
    assert.match(
      codeOnly,
      /GRANT UPDATE \(\s*status,\s*grace_expires_at,\s*revoked_at,\s*revocation_reason,\s*label,\s*updated_at\s*\) ON TABLE public\.api_credentials TO veriq_api_control_plane;/is
    );

    // Must never grant DELETE/TRUNCATE on durable tables or UPDATE on organizations/api_consumers
    assert.doesNotMatch(codeOnly, /\bGRANT\b[^;]*\b(?:DELETE|TRUNCATE)\b[^;]*public\.(?:users|organizations|organization_members|api_consumers|api_credentials)\b/is);
    assert.doesNotMatch(codeOnly, /\bGRANT\b[^;]*\bUPDATE\b[^;]*public\.(?:organizations|api_consumers)\b/is);

    // Must never expand veriq_api_gateway permissions or touch unrelated tables
    assert.doesNotMatch(codeOnly, /\bGRANT\b[^;]*\bTO\s+(?:PUBLIC|veriq_api_gateway|veriq_backup_ro|veriq_api_ro|veriq_crawler_rw|veriq_api_admin|veriq_api_history)\b/is);

    for (const deniedTable of [
      'public.client_sessions',
      'public.investigation_history',
      'public.tenant_evidence_records',
      'public.api_idempotency_keys',
      'public.api_rate_limit_buckets',
      'public.api_concurrency_leases',
      'public.api_usage_events',
      'public.background_jobs',
      'public.domain_events',
      'public.documents',
      'public.crawl_jobs',
      'public.revoked_tokens',
      'public.audit_logs',
      'public.schema_migrations',
    ]) {
      assert.match(codeOnly, new RegExp(deniedTable.replace('.', '\\.')), `008 must verify ${deniedTable} is denied`);
    }
  });
});
