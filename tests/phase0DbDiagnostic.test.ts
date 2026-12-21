import test, { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { PoolClient } from 'pg';
import {
  PostgresNodeAdapter,
  redactPostgresErrorText,
  sanitizePostgresError,
} from '../server/postgresAdapter.js';
import {
  DIAG_CONFIRM_NON_PROD_ENV,
  DIAG_CONFIRM_TARGET_ENV,
  DIAG_DSN_ENV,
  redactDiagnosticText,
  resolveDiagnosticTarget,
  runPhase0Diagnostic,
  runReadOnlyBlock,
  sanitizeDiagnosticError,
} from '../scripts/phase0-db-diagnostic.js';

interface RecordedQuery {
  sql: string;
  params?: unknown[];
}

function createMockClient(
  handler: (sql: string, params?: unknown[]) => { rows: any[] },
  recorded: RecordedQuery[],
  released: { count: number; errors: unknown[] }
): PoolClient {
  return {
    async query(sql: string, params?: unknown[]) {
      recorded.push({ sql, params });
      const trimmed = sql.trim().toUpperCase();
      if (
        trimmed === 'BEGIN READ ONLY' ||
        trimmed.startsWith('SET LOCAL ') ||
        trimmed === 'ROLLBACK'
      ) {
        return { rows: [] };
      }
      return handler(sql, params);
    },
    release(err?: unknown) {
      released.count++;
      released.errors.push(err);
    },
  } as unknown as PoolClient;
}

function createMockAdapter(
  handler: (sql: string, params?: unknown[]) => { rows: any[] },
  options?: {
    failBegin?: Error;
    failRollback?: boolean | ((callIndex: number, sqlHistory: string[]) => Error | undefined);
    rollbackError?: Error;
  }
) {
  const recorded: RecordedQuery[] = [];
  const released = { count: 0, errors: [] as unknown[] };
  const closed = { count: 0 };
  let connects = 0;

  const adapter = {
    getPool() {
      return {
        async connect() {
          connects++;
          const callIdx = connects;
          const base = createMockClient(handler, recorded, released);
          const localSqls: string[] = [];
          if (!options?.failRollback && !options?.failBegin) return base;
          return {
            ...base,
            async query(sql: string, params?: unknown[]) {
              const trimmed = sql.trim().toUpperCase();
              localSqls.push(sql);
              if (trimmed === 'BEGIN READ ONLY' && options?.failBegin) {
                recorded.push({ sql, params });
                throw options.failBegin;
              }
              if (trimmed === 'ROLLBACK' && options?.failRollback) {
                recorded.push({ sql, params });
                const err =
                  typeof options.failRollback === 'function'
                    ? options.failRollback(callIdx, localSqls)
                    : (options.rollbackError ?? new Error('connection terminated unexpectedly'));
                if (err) throw err;
                return { rows: [] };
              }
              return base.query(sql, params);
            },
          } as unknown as PoolClient;
        },
      } as any;
    },
    async close() {
      closed.count++;
    },
  };

  return { adapter, recorded, released, closed, getConnects: () => connects };
}

function buildBaselineHandler(overrides?: (sql: string) => { rows: any[] } | undefined) {
  return (sql: string): { rows: any[] } => {
    const custom = overrides?.(sql);
    if (custom) return custom;

    if (sql.includes("current_setting('server_version')")) {
      return {
        rows: [
          {
            db: 'neondb',
            exec_user: 'diag_owner',
            session_user: 'diag_owner',
            server_version: '18.7',
            server_version_num: 180007,
            search_path: '"$user", public',
            active_schemas: ['public'],
            is_recovery: false,
            tx_read_only: 'on',
            default_tx_read_only: 'off',
            is_superuser: 'f',
          },
        ],
      };
    }

    if (sql.includes('FROM pg_catalog.pg_database d')) {
      return {
        rows: [
          {
            database_name: 'neondb',
            owner_role: 'synthetic_db_owner',
            owner_role_lookup: 'synthetic_db_owner',
            owner_can_login: true,
            owner_is_super: false,
            owner_createrole: true,
            owner_createdb: true,
            owner_replication: false,
            owner_inherit: true,
            owner_bypassrls: false,
          },
        ],
      };
    }

    if (sql.includes('nspowner') && sql.includes('schema_owner')) {
      return { rows: [{ schema_name: 'public', schema_owner: 'synthetic_db_owner' }] };
    }

    if (sql.includes('approx_live_tuples')) {
      const names = [
        'crawl_domains',
        'crawl_urls',
        'documents',
        'crawl_runs',
        'crawl_jobs',
        'revoked_tokens',
        'audit_logs',
        'crawler_workers',
        'schema_migrations',
      ];
      return {
        rows: names.map((table_name) => ({
          schema_name: 'public',
          table_name,
          relkind: 'r',
          owner_role: 'synthetic_db_owner',
          rls_enabled: false,
          approx_live_tuples: 0,
        })),
      };
    }

    if (sql.includes('column_count')) return { rows: [] };
    if (sql.includes('constraint_type')) return { rows: [] };
    if (sql.includes('fk_name')) return { rows: [] };
    if (sql.includes('crawl_workers') && sql.includes('metadata_enrichment_workers')) return { rows: [] };
    if (sql.includes('pg_get_indexdef')) return { rows: [] };
    if (sql.includes('pg_trigger')) return { rows: [] };
    if (sql.includes('pg_get_function_identity_arguments')) {
      return {
        rows: [
          {
            schema_name: 'public',
            function_name: 'veriq_set_updated_at',
            identity_args: '',
            owner_role: 'synthetic_db_owner',
            is_security_definer: false,
            proconfig: ['search_path=pg_catalog, public'],
            language_name: 'plpgsql',
            public_has_execute: false,
            execute_acls: ['synthetic_db_owner:EXECUTE'],
          },
        ],
      };
    }
    if (sql.includes('pg_extension')) {
      return {
        rows: [
          { extname: 'pgcrypto', extversion: '1.3', schema_name: 'public' },
          { extname: 'pg_trgm', extversion: '1.6', schema_name: 'public' },
        ],
      };
    }

    if (sql.includes('FROM pg_catalog.pg_sequence s')) {
      return {
        rows: [
          {
            schema_name: 'public',
            sequence_name: 'crawl_domains_id_seq',
            owner_role: 'synthetic_db_owner',
            data_type: 'bigint',
            start_value: '1',
            min_value: '1',
            max_value: '9223372036854775807',
            increment_by: '1',
            is_cycle: false,
            cache_size: '1',
          },
          {
            schema_name: 'public',
            sequence_name: 'crawl_urls_id_seq',
            owner_role: 'synthetic_db_owner',
            data_type: 'bigint',
            start_value: '1',
            min_value: '1',
            max_value: '9223372036854775807',
            increment_by: '1',
            is_cycle: false,
            cache_size: '1',
          },
        ],
      };
    }

    if (sql.includes('FROM pg_catalog.pg_roles r')) {
      return {
        rows: [
          {
            rolname: 'synthetic_db_owner',
            rolcanlogin: true,
            rolsuper: false,
            rolinherit: true,
            rolcreaterole: true,
            rolcreatedb: true,
            rolreplication: false,
            rolbypassrls: false,
            rolconfig: null,
          },
          {
            rolname: 'veriq_api_ro',
            rolcanlogin: true,
            rolsuper: false,
            rolinherit: true,
            rolcreaterole: false,
            rolcreatedb: false,
            rolreplication: false,
            rolbypassrls: false,
            rolconfig: ['default_transaction_read_only=on'],
          },
          {
            rolname: 'veriq_crawler_rw',
            rolcanlogin: true,
            rolsuper: false,
            rolinherit: true,
            rolcreaterole: false,
            rolcreatedb: false,
            rolreplication: false,
            rolbypassrls: false,
            rolconfig: null,
          },
          {
            rolname: 'veriq_api_admin',
            rolcanlogin: true,
            rolsuper: false,
            rolinherit: true,
            rolcreaterole: false,
            rolcreatedb: false,
            rolreplication: false,
            rolbypassrls: false,
            rolconfig: null,
          },
        ],
      };
    }

    if (sql.includes('FROM pg_catalog.pg_auth_members am')) {
      return {
        rows: [
          {
            granted_role: 'synthetic_parent_group',
            member_role: 'synthetic_db_owner',
            admin_option: true,
            inherit_option: true,
            set_option: true,
          },
        ],
      };
    }

    if (sql.includes("'SCHEMA'::text AS object_type")) {
      return {
        rows: [
          {
            object_type: 'SCHEMA',
            schema_name: 'public',
            object_name: 'public',
            owner_role: 'synthetic_db_owner',
            grantee: 'PUBLIC',
            grantor: 'synthetic_db_owner',
            privilege_type: 'USAGE',
            is_grantable: false,
            grant_source: 'direct',
          },
        ],
      };
    }

    if (sql.includes("WHEN 'r' THEN 'TABLE'") && sql.includes('c.relacl')) {
      return {
        rows: [
          {
            object_type: 'TABLE',
            schema_name: 'public',
            object_name: 'documents',
            owner_role: 'synthetic_db_owner',
            grantee: 'veriq_api_ro',
            grantor: 'synthetic_db_owner',
            privilege_type: 'SELECT',
            is_grantable: false,
            grant_source: 'direct',
          },
          {
            object_type: 'TABLE',
            schema_name: 'public',
            object_name: 'schema_migrations',
            owner_role: 'synthetic_db_owner',
            grantee: '(EMPTY_ACL_OWNER_ONLY)',
            grantor: '(NONE)',
            privilege_type: '(NONE)',
            is_grantable: false,
            grant_source: 'empty_acl_owner_only',
          },
        ],
      };
    }

    if (sql.includes("'SEQUENCE'::text AS object_type")) {
      return {
        rows: [
          {
            object_type: 'SEQUENCE',
            schema_name: 'public',
            object_name: 'crawl_domains_id_seq',
            owner_role: 'synthetic_db_owner',
            grantee: 'veriq_crawler_rw',
            grantor: 'synthetic_db_owner',
            privilege_type: 'USAGE',
            is_grantable: false,
            grant_source: 'direct',
          },
          {
            object_type: 'SEQUENCE',
            schema_name: 'public',
            object_name: 'crawl_urls_id_seq',
            owner_role: 'synthetic_db_owner',
            grantee: 'synthetic_db_owner',
            grantor: 'synthetic_db_owner',
            privilege_type: 'SELECT',
            is_grantable: false,
            grant_source: 'owner_default',
          },
        ],
      };
    }

    if (sql.includes('FROM pg_catalog.pg_default_acl d')) {
      return {
        rows: [
          {
            owner_role: 'synthetic_db_owner',
            schema_name: 'public',
            object_type: 'TABLE',
            grantee: 'veriq_backup_ro_candidate',
            grantor: 'synthetic_db_owner',
            privilege_type: 'SELECT',
            is_grantable: false,
          },
        ],
      };
    }

    if (sql.includes("c.relname = 'schema_migrations'")) {
      return {
        rows: [
          { column_name: 'version' },
          { column_name: 'filename' },
          { column_name: 'applied_by' },
        ],
      };
    }

    if (sql.includes('FROM public.schema_migrations ORDER BY version')) {
      return {
        rows: ['001', '002', '003', '004', '005'].map((v) => ({
          version: v,
          filename: `${v}.sql`,
          applied_by: 'synthetic_db_owner',
        })),
      };
    }

    return { rows: [] };
  };
}

describe('Phase 0 Read-Only Diagnostic Enhancements (Isolated Mocks)', () => {
  it('reports DB owner, all 7 role attributes, memberships, sequence inventory, ACL matrices, and default privileges without mutating state', async () => {
    const mock = createMockAdapter(buildBaselineHandler());
    const { markdown, goDecision } = await runPhase0Diagnostic({
      adapter: mock.adapter,
      env: {},
    });

    assert.equal(goDecision, 'NO-GO'); // Expected because Migration 006 & branch confirmation are pending

    // Section 2.1 Database Ownership
    assert.match(markdown, /### 2\.1 Database Ownership/);
    assert.match(markdown, /\| DB-OWN \| Database Ownership & Owner Attributes \| \*\*PASS\*\*/);
    assert.match(markdown, /synthetic_db_owner/);
    assert.match(markdown, /rolcreaterole=true/);
    assert.match(markdown, /rolcreatedb=true/);

    // Section 2.2 Role Attributes (all 7 flags + separation note)
    assert.match(markdown, /### 2\.2 Non-System Role Attributes/);
    assert.match(markdown, /Role \| rolsuper \| rolcreaterole \| rolcreatedb \| rolreplication \| rolinherit \| rolcanlogin \| rolbypassrls/);
    assert.match(markdown, /\| veriq_api_ro \| false \| false \| false \| false \| true \| true \| false \|/);
    assert.match(markdown, /No password hashes or verifiers are queried/);

    // Section 2.3 Role Memberships (including set_option)
    assert.match(markdown, /### 2\.3 Role Memberships/);
    assert.match(markdown, /Granted Role \| Member Role \| admin_option \| inherit_option \| set_option/);
    assert.match(markdown, /\| synthetic_parent_group \| synthetic_db_owner \| true \| true \| true \|/);

    // Section 2.4 Sequence Inventory (no state-changing sequence functions)
    assert.match(markdown, /### 2\.4 Sequence Inventory/);
    assert.match(markdown, /\| DB-SEQ \| Sequence Inventory \| \*\*PASS\*\*/);
    assert.match(markdown, /\| public \| crawl_domains_id_seq \| synthetic_db_owner \| bigint \| 1 \| 1 \| 9223372036854775807 \| 1 \| false \| 1 \|/);
    assert.match(markdown, /\| public \| crawl_urls_id_seq \|/);

    // Section 2.5 Individual ACL Matrix (schema, table, sequence + grant_source + grantor)
    assert.match(markdown, /### 2\.5 Individual ACL Matrix/);
    assert.match(markdown, /\| DB-ACL \| Individual ACL Matrix & Default Privileges \| \*\*PASS\*\*/);
    assert.match(markdown, /\| SCHEMA \| public \| public \| synthetic_db_owner \| PUBLIC \| synthetic_db_owner \| USAGE \| false \| direct \|/);
    assert.match(markdown, /\| TABLE \| public \| documents \| synthetic_db_owner \| veriq_api_ro \| synthetic_db_owner \| SELECT \| false \| direct \|/);
    assert.match(markdown, /\| TABLE \| public \| schema_migrations \| synthetic_db_owner \| \(EMPTY_ACL_OWNER_ONLY\) \| \(NONE\) \| \(NONE\) \| false \| empty_acl_owner_only \|/);
    assert.match(markdown, /\| SEQUENCE \| public \| crawl_domains_id_seq \| synthetic_db_owner \| veriq_crawler_rw \| synthetic_db_owner \| USAGE \| false \| direct \|/);
    assert.match(markdown, /owner_default/);

    // Section 2.6 Default Privileges (clearly separated future objects section)
    assert.match(markdown, /### 2\.6 Default Privileges \(Future Objects Only\)/);
    assert.match(markdown, /\| synthetic_db_owner \| public \| TABLE \| veriq_backup_ro_candidate \| synthetic_db_owner \| SELECT \| false \|/);

    // Safety verification: NO mutating SQL, NO sequence functions, NO password/authid queries, NO sslinfo
    const allSql = mock.recorded.map((q) => q.sql).join('\n');
    assert.doesNotMatch(
      allSql,
      /\b(INSERT|UPDATE|DELETE|MERGE|CREATE|ALTER|DROP|TRUNCATE|GRANT|REVOKE|COPY|CALL|DO)\b/i
    );
    assert.doesNotMatch(allSql, /\b(nextval|setval|currval|lastval)\s*\(/i);
    assert.doesNotMatch(allSql, /\b(pg_authid|rolpassword|ssl_is_used|sslinfo)\b/i);
    assert.match(allSql, /acldefault\('s',\s*c\.relowner\)/);
    assert.match(allSql, /pa\.grantee\s*=\s*0\s+AND\s+pa\.privilege_type\s*=\s*'EXECUTE'/);

    // Every checkout rolled back and released cleanly (no error arg), adapter closed
    assert.equal(mock.released.count, mock.getConnects());
    assert.ok(mock.released.errors.every((e) => e === undefined));
    assert.equal(mock.closed.count, 1);
    assert.ok(mock.recorded.some((q) => q.sql.trim() === 'BEGIN READ ONLY'));
    assert.ok(mock.recorded.some((q) => q.sql.trim() === 'ROLLBACK'));

    // Section 5 emits clean-security statement ONLY when all required security checks verified clean
    assert.match(markdown, /\| DB-09 \| Roles, Ownership & PUBLIC Lockdown \| \*\*PASS\*\*/);
    assert.match(
      markdown,
      /No live privilege escalation, PUBLIC grant leak, or runtime ownership violations detected across verified checks\./
    );
  });

  it('flags PUBLIC table grants as security findings and distinguishes owner_default vs NOT_VISIBLE', async () => {
    const mock = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes('FROM pg_catalog.pg_database d')) {
          return {
            rows: [
              {
                database_name: 'neondb',
                owner_role: 'opaque_owner',
                owner_role_lookup: null,
                owner_can_login: null,
                owner_is_super: null,
                owner_createrole: null,
                owner_createdb: null,
                owner_replication: null,
                owner_inherit: null,
                owner_bypassrls: null,
              },
            ],
          };
        }
        if (sql.includes("WHEN 'r' THEN 'TABLE'") && sql.includes('c.relacl')) {
          return {
            rows: [
              {
                object_type: 'TABLE',
                schema_name: 'public',
                object_name: 'documents',
                owner_role: 'opaque_owner',
                grantee: 'PUBLIC',
                grantor: 'opaque_owner',
                privilege_type: 'SELECT',
                is_grantable: false,
                grant_source: 'direct',
              },
            ],
          };
        }
        return undefined;
      })
    );

    const { markdown, goDecision } = await runPhase0Diagnostic({ adapter: mock.adapter, env: {} });
    assert.equal(goDecision, 'NO-GO');
    assert.match(markdown, /owner_attrs_visible=false/);
    assert.match(markdown, /Owner Role Attributes\*\*: `NOT_VISIBLE`/);
    assert.match(markdown, /\| DB-09 \| Roles, Ownership & PUBLIC Lockdown \| \*\*FAIL\*\*/);
    assert.match(markdown, /PUBLIC holds table grants on: public\.documents \(SELECT\)/);
    assert.match(markdown, /## 5\. Security Findings[\s\S]*- \*\*FAIL\*\*: PUBLIC holds table grants/);
    assert.match(markdown, /## 5\. Security Findings[\s\S]*- \*\*BLOCKED\*\*: Security posture cannot be declared clean/);
    assert.doesNotMatch(markdown, /No live privilege escalation/);
    assert.equal(mock.released.count, mock.getConnects());
  });

  it('degrades gracefully to BLOCKED on 42501 permission denials without crashing the whole diagnostic', async () => {
    const deniedErr = () => {
      const e = new Error('permission denied for table pg_default_acl') as Error & { code: string };
      e.code = '42501';
      return e;
    };

    const mock = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (
          sql.includes('FROM pg_catalog.pg_database d') ||
          sql.includes('FROM pg_catalog.pg_sequence s') ||
          sql.includes('FROM pg_catalog.pg_roles r') ||
          sql.includes('FROM pg_catalog.pg_auth_members am') ||
          sql.includes("'SEQUENCE'::text AS object_type") ||
          sql.includes('FROM pg_catalog.pg_default_acl d') ||
          sql.includes('FROM public.schema_migrations ORDER BY version')
        ) {
          throw deniedErr();
        }
        return undefined;
      })
    );

    const { markdown, goDecision } = await runPhase0Diagnostic({ adapter: mock.adapter, env: {} });
    assert.equal(goDecision, 'NO-GO');
    assert.match(markdown, /\| DB-OWN \| Database Ownership & Owner Attributes \| \*\*BLOCKED\*\*/);
    assert.match(markdown, /\| DB-SEQ \| Sequence Inventory \| \*\*BLOCKED\*\*/);
    assert.match(markdown, /\| DB-ACL \| Individual ACL Matrix & Default Privileges \| \*\*BLOCKED\*\*/);
    assert.match(markdown, /\| DB-09 \| Roles, Ownership & PUBLIC Lockdown \| \*\*BLOCKED\*\*/);
    assert.match(markdown, /incomplete=\[roles, role_memberships, sequence_acls, default_acls\]/);
    assert.match(markdown, /\| DB-10 \| schema_migrations Ledger & History \| \*\*BLOCKED\*\*/);
    assert.match(markdown, /\[42501\]/);
    assert.match(markdown, /### 2\.2 Non-System Role Attributes\n.*\n- \*\*BLOCKED\*\*/);
    assert.match(markdown, /### 2\.3 Role Memberships\n- \*\*BLOCKED\*\*/);
    assert.match(markdown, /## 5\. Security Findings[\s\S]*- \*\*BLOCKED\*\*: Security posture cannot be declared clean/);
    assert.doesNotMatch(markdown, /No live privilege escalation/);
    assert.equal(mock.released.count, mock.getConnects());
    assert.equal(mock.closed.count, 1);
  });

  it('aborts safely when transaction_read_only is not active', async () => {
    const mock = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes("current_setting('server_version')")) {
          return {
            rows: [
              {
                db: 'neondb',
                exec_user: 'synthetic_user',
                session_user: 'synthetic_user',
                server_version: '18.7',
                server_version_num: 180007,
                search_path: 'public',
                active_schemas: ['public'],
                is_recovery: false,
                tx_read_only: 'off',
                default_tx_read_only: 'off',
                is_superuser: 'f',
              },
            ],
          };
        }
        return undefined;
      })
    );

    const { markdown, goDecision } = await runPhase0Diagnostic({ adapter: mock.adapter, env: {} });
    assert.equal(goDecision, 'NO-GO');
    assert.match(markdown, /transaction_read_only is not active/);
    assert.equal(mock.released.count, mock.getConnects());
    assert.equal(mock.closed.count, 1);
  });

  it('runReadOnlyBlock guarantees timeouts, ROLLBACK, original error preservation, callback isolation, and client.release(err)', async () => {
    // Case 1: query fails + rollback fails + onRollbackError throws
    const rbErr = new Error('connection terminated unexpectedly');
    const seenRollback: unknown[] = [];
    const mockFailBoth = createMockAdapter(
      () => {
        throw new Error('simulated query failure');
      },
      { failRollback: true, rollbackError: rbErr }
    );

    await assert.rejects(
      runReadOnlyBlock(
        mockFailBoth.adapter,
        async (client) => client.query('SELECT 1;'),
        (err) => {
          seenRollback.push(err);
          throw new Error('callback exploded');
        }
      ),
      /simulated query failure/
    );

    const sqls = mockFailBoth.recorded.map((q) => q.sql.trim());
    assert.equal(sqls[0], 'BEGIN READ ONLY');
    assert.ok(sqls.includes("SET LOCAL statement_timeout = '10000ms'"));
    assert.ok(sqls.includes("SET LOCAL lock_timeout = '2000ms'"));
    assert.ok(sqls.includes("SET LOCAL idle_in_transaction_session_timeout = '15000ms'"));
    assert.ok(sqls.includes('ROLLBACK'));
    assert.deepEqual(seenRollback, [rbErr]);
    assert.equal(mockFailBoth.released.count, 1);
    assert.equal(mockFailBoth.released.errors[0], rbErr);

    // Case 2: query succeeds + rollback fails -> client discarded via release(err) and callback invoked
    const rbErr2 = new Error('socket closed during rollback');
    const seenRb2: unknown[] = [];
    const mockRbOnly = createMockAdapter(
      () => ({ rows: [{ ok: true }] }),
      { failRollback: true, rollbackError: rbErr2 }
    );
    const val = await runReadOnlyBlock(
      mockRbOnly.adapter,
      async (client) => client.query('SELECT 1;'),
      (err) => seenRb2.push(err)
    );
    assert.deepEqual(val, { rows: [{ ok: true }] });
    assert.deepEqual(seenRb2, [rbErr2]);
    assert.equal(mockRbOnly.released.count, 1);
    assert.equal(mockRbOnly.released.errors[0], rbErr2);

    // Case 3: query fails + rollback succeeds -> preserves original error and releases client cleanly (no err arg)
    const seenRb3: unknown[] = [];
    const mockQueryOnly = createMockAdapter(() => {
      throw new Error('permission denied');
    });
    await assert.rejects(
      runReadOnlyBlock(
        mockQueryOnly.adapter,
        async (client) => client.query('SELECT 1;'),
        (err) => seenRb3.push(err)
      ),
      /permission denied/
    );
    assert.equal(seenRb3.length, 0);
    assert.equal(mockQueryOnly.released.count, 1);
    assert.equal(mockQueryOnly.released.errors[0], undefined);

    // Case 4: BEGIN READ ONLY fails -> skips ROLLBACK and discards client with begin error
    const beginErr = new Error('cannot begin read only');
    const mockBeginFail = createMockAdapter(
      () => ({ rows: [] }),
      { failBegin: beginErr }
    );
    await assert.rejects(
      runReadOnlyBlock(mockBeginFail.adapter, async (client) => client.query('SELECT 1;')),
      /cannot begin read only/
    );
    assert.equal(
      mockBeginFail.recorded.some((q) => q.sql.trim() === 'ROLLBACK'),
      false
    );
    assert.equal(mockBeginFail.released.count, 1);
    assert.equal(mockBeginFail.released.errors[0], beginErr);
  });

  it('flags PUBLIC sequence grants (USAGE, SELECT, UPDATE) in DB-09 and Section 5 even when table ACLs are clean', async () => {
    const mock = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes("'SEQUENCE'::text AS object_type")) {
          return {
            rows: ['USAGE', 'SELECT', 'UPDATE'].map((privilege_type) => ({
              object_type: 'SEQUENCE',
              schema_name: 'public',
              object_name: 'crawl_domains_id_seq',
              owner_role: 'synthetic_db_owner',
              grantee: 'PUBLIC',
              grantor: 'synthetic_db_owner',
              privilege_type,
              is_grantable: false,
              grant_source: 'direct',
            })),
          };
        }
        return undefined;
      })
    );

    const { markdown, goDecision } = await runPhase0Diagnostic({ adapter: mock.adapter, env: {} });
    assert.equal(goDecision, 'NO-GO');
    assert.match(markdown, /\| DB-09 \| Roles, Ownership & PUBLIC Lockdown \| \*\*FAIL\*\*/);
    assert.match(markdown, /PUBLIC sequence grants=1/);
    assert.match(
      markdown,
      /PUBLIC holds sequence grants on: public\.crawl_domains_id_seq \(SELECT, UPDATE, USAGE\)/
    );
    assert.doesNotMatch(markdown, /No live privilege escalation/);
    assert.equal(mock.released.count, mock.getConnects());
  });

  it('prevents false clean-security message when any required security check is BLOCKED', async () => {
    const denied = (msg: string) => {
      const e = new Error(msg) as Error & { code: string };
      e.code = '42501';
      return e;
    };
    const cases: Array<{ label: string; match: (sql: string) => boolean; reason: RegExp }> = [
      {
        label: 'roles',
        match: (s) => s.includes('FROM pg_catalog.pg_roles r'),
        reason: /DB-09 evidence blocked\/missing \(roles\)/,
      },
      {
        label: 'sequence_acls',
        match: (s) => s.includes("'SEQUENCE'::text AS object_type"),
        reason: /DB-09 evidence blocked\/missing \(sequence_acls\)/,
      },
      {
        label: 'functions',
        match: (s) => s.includes('pg_get_function_identity_arguments'),
        reason: /custom function \/ SECURITY DEFINER inspection blocked/,
      },
      {
        label: 'default_acl',
        match: (s) => s.includes('FROM pg_catalog.pg_default_acl d'),
        reason: /pg_default_acl inspection blocked/,
      },
      {
        label: 'db_owner',
        match: (s) => s.includes('FROM pg_catalog.pg_database d'),
        reason: /database ownership\/attributes check BLOCKED/,
      },
      {
        label: 'sequences',
        match: (s) => s.includes('FROM pg_catalog.pg_sequence s'),
        reason: /sequence inventory inspection blocked/,
      },
    ];

    for (const c of cases) {
      const mock = createMockAdapter(
        buildBaselineHandler((sql) => {
          if (c.match(sql)) throw denied(`permission denied reading ${c.label}`);
          return undefined;
        })
      );
      const { markdown, goDecision } = await runPhase0Diagnostic({ adapter: mock.adapter, env: {} });
      assert.equal(goDecision, 'NO-GO', `Expected NO-GO when ${c.label} is blocked`);
      assert.match(markdown, c.reason, `Expected incomplete reason for ${c.label}`);
      assert.doesNotMatch(
        markdown,
        /No live privilege escalation/,
        `Must not emit clean-security statement when ${c.label} is blocked`
      );
      if (c.label === 'roles' || c.label === 'sequence_acls' || c.label === 'default_acl') {
        assert.match(markdown, /\| DB-09 \| Roles, Ownership & PUBLIC Lockdown \| \*\*BLOCKED\*\*/);
      }
      assert.equal(mock.released.count, mock.getConnects());
    }
  });

  it('isolates Block 2, Block 3, and Block 5A failures so unrelated checks execute and errors are redacted', async () => {
    const secretHost = 'ep-hidden-pine-445566-pooler.us-east-2.aws.neon.tech';
    const secretPass = ['s3cr3t', 'Pass', 'Word!'].join('');
    const secretDsn = `postgresql://diag_secret:${secretPass}@${secretHost}/neondb?token=tok999`;
    const makeErr = (msg: string) => {
      const e = new Error(`${msg} (${secretDsn})`) as Error & { code: string };
      e.code = '42501';
      return e;
    };

    const mock = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes('constraint_type')) throw makeErr('pg_constraint denied');
        if (sql.includes('pg_get_indexdef')) throw makeErr('pg_index denied');
        if (sql.includes("c.relname = 'schema_migrations'")) throw makeErr('pg_attribute denied');
        return undefined;
      })
    );

    const { markdown, goDecision } = await runPhase0Diagnostic({ adapter: mock.adapter, env: {} });
    assert.equal(goDecision, 'NO-GO');

    // Affected checks accurately marked BLOCKED
    assert.match(markdown, /\| DB-05 \| Columns, Constraints & Foreign Keys \| \*\*BLOCKED\*\*/);
    assert.match(markdown, /\| DB-06 \| Indexes Validity & Readiness \| \*\*BLOCKED\*\*/);
    assert.match(markdown, /\| DB-10 \| schema_migrations Ledger & History \| \*\*BLOCKED\*\*/);

    // Unrelated checks still executed and passed
    assert.match(markdown, /\| DB-OWN \| Database Ownership & Owner Attributes \| \*\*PASS\*\*/);
    assert.match(markdown, /\| DB-03 \| Public Tables & 13-vs-9 Discrepancy \| \*\*PASS\*\*/);
    assert.match(markdown, /\| DB-04 \| crawl_workers vs crawler_workers \| \*\*PASS\*\*/);
    assert.match(markdown, /\| DB-07 \| Triggers & PostgreSQL Functions \| \*\*PASS\*\*/);
    assert.match(markdown, /\| DB-08 \| PostgreSQL Extensions \| \*\*PASS\*\*/);
    assert.match(markdown, /\| DB-SEQ \| Sequence Inventory \| \*\*PASS\*\*/);
    assert.match(markdown, /\| DB-ACL \| Individual ACL Matrix & Default Privileges \| \*\*PASS\*\*/);
    assert.match(markdown, /\| DB-09 \| Roles, Ownership & PUBLIC Lockdown \| \*\*PASS\*\*/);

    // Error details redacted
    assert.equal(markdown.includes(secretHost), false);
    assert.equal(markdown.includes(secretPass), false);
    assert.equal(markdown.includes('tok999'), false);
    assert.equal(mock.released.count, mock.getConnects());
  });

  it('records and redacts rollback failures in runPhase0Diagnostic across Block 1 and Block 4 and discards broken clients', async () => {
    const secretHost = 'ep-amber-ridge-778899.us-west-2.aws.neon.tech';
    const secretTok = ['rb', 'Tok', 'Secret88'].join('');
    const rbErr = new Error(`rollback lost on ${secretHost} token=${secretTok}`);

    const mock = createMockAdapter(buildBaselineHandler(), {
      failRollback: (_callIdx, sqls) => {
        const joined = sqls.join('\n');
        if (
          joined.includes("current_setting('server_version')") ||
          joined.includes('FROM pg_catalog.pg_roles r')
        ) {
          return rbErr;
        }
        return undefined;
      },
    });

    const { markdown, goDecision } = await runPhase0Diagnostic({ adapter: mock.adapter, env: {} });
    assert.equal(goDecision, 'NO-GO');
    assert.match(markdown, /\| DB-RB \| Transaction Rollback & Connection Hygiene \| \*\*BLOCKED\*\*/);
    assert.match(markdown, /BLOCKED \(Connection Hygiene\)\*\*: Block 1 \(identity\)/);
    assert.match(markdown, /BLOCKED \(Connection Hygiene\)\*\*: Block 4 \(roles\)/);
    assert.match(markdown, /Transaction rollback failure\(s\) observed:/);
    assert.doesNotMatch(markdown, /No live privilege escalation/);
    assert.equal(markdown.includes(secretHost), false);
    assert.equal(markdown.includes(secretTok), false);
    assert.equal(mock.released.count, mock.getConnects());
    assert.equal(mock.released.errors.filter((e) => e === rbErr).length, 2);
  });

  it('Fix A: suppresses Section 5 clean-security statement on rollback warnings and keeps FAIL + BLOCKED reasons visible', async () => {
    const rbErr = new Error('rollback socket lost');

    // Case 1: security finding + rollback warning -> both FAIL and Connection Hygiene BLOCKED shown
    const mockFindingAndRb = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes("'SEQUENCE'::text AS object_type")) {
          return {
            rows: [
              {
                object_type: 'SEQUENCE',
                schema_name: 'public',
                object_name: 'crawl_domains_id_seq',
                owner_role: 'synthetic_db_owner',
                grantee: 'PUBLIC',
                grantor: 'synthetic_db_owner',
                privilege_type: 'USAGE',
                is_grantable: false,
                grant_source: 'direct',
              },
            ],
          };
        }
        return undefined;
      }),
      {
        failRollback: (_idx, sqls) =>
          sqls.join('\n').includes('FROM pg_catalog.pg_roles r') ? rbErr : undefined,
      }
    );
    const res1 = await runPhase0Diagnostic({ adapter: mockFindingAndRb.adapter, env: {} });
    assert.equal(res1.goDecision, 'NO-GO');
    assert.doesNotMatch(res1.markdown, /No live privilege escalation/);
    assert.match(res1.markdown, /## 5\. Security Findings[\s\S]*- \*\*FAIL\*\*: PUBLIC holds sequence grants/);
    assert.match(res1.markdown, /## 5\. Security Findings[\s\S]*- \*\*BLOCKED \(Connection Hygiene\)\*\*: Block 4 \(roles\)/);
    assert.match(res1.markdown, /\| DB-RB \| Transaction Rollback & Connection Hygiene \| \*\*BLOCKED\*\*/);

    // Case 2: missing catalog evidence + rollback warning -> both BLOCKED reasons visible
    const mockMissingAndRb = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes('FROM pg_catalog.pg_default_acl d')) {
          const e = new Error('permission denied') as Error & { code: string };
          e.code = '42501';
          throw e;
        }
        return undefined;
      }),
      {
        failRollback: (_idx, sqls) =>
          sqls.join('\n').includes('FROM pg_catalog.pg_roles r') ? rbErr : undefined,
      }
    );
    const res2 = await runPhase0Diagnostic({ adapter: mockMissingAndRb.adapter, env: {} });
    assert.equal(res2.goDecision, 'NO-GO');
    assert.doesNotMatch(res2.markdown, /No live privilege escalation/);
    assert.match(res2.markdown, /## 5\. Security Findings[\s\S]*- \*\*BLOCKED\*\*: Security posture cannot be declared clean/);
    assert.match(res2.markdown, /## 5\. Security Findings[\s\S]*- \*\*BLOCKED \(Connection Hygiene\)\*\*: Block 4 \(roles\)/);
    assert.match(res2.markdown, /\| DB-RB \| Transaction Rollback & Connection Hygiene \| \*\*BLOCKED\*\*/);
  });

  it('Fix B: DB-04 requires worker FK dependency evidence for PASS and distinguishes FAIL vs BLOCKED', async () => {
    // Case 1: worker FK deps BLOCKED while tables look compliant -> DB-04 BLOCKED
    const mockFkBlocked = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes('crawl_workers') && sql.includes('metadata_enrichment_workers')) {
          const e = new Error('permission denied reading pg_constraint') as Error & { code: string };
          e.code = '42501';
          throw e;
        }
        return undefined;
      })
    );
    const resBlocked = await runPhase0Diagnostic({ adapter: mockFkBlocked.adapter, env: {} });
    assert.equal(resBlocked.goDecision, 'NO-GO');
    assert.match(resBlocked.markdown, /\| DB-04 \| crawl_workers vs crawler_workers \| \*\*BLOCKED\*\*/);
    assert.match(resBlocked.markdown, /incomplete=\[worker_fks\]/);

    // Case 2: proven stale crawl_workers FK dependency -> DB-04 FAIL
    const mockStaleFk = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes('crawl_workers') && sql.includes('metadata_enrichment_workers')) {
          return {
            rows: [
              {
                source_table: 'public.crawl_jobs',
                conname: 'fk_stale_crawl_workers',
                referenced_table: 'public.crawl_workers',
                definition: 'FOREIGN KEY (worker_id) REFERENCES crawl_workers(id)',
              },
            ],
          };
        }
        return undefined;
      })
    );
    const resFail = await runPhase0Diagnostic({ adapter: mockStaleFk.adapter, env: {} });
    assert.equal(resFail.goDecision, 'NO-GO');
    assert.match(resFail.markdown, /\| DB-04 \| crawl_workers vs crawler_workers \| \*\*FAIL\*\*/);
    assert.match(resFail.markdown, /stale crawl_workers refs=1/);

    // Case 3: table inventory BLOCKED -> DB-04 BLOCKED
    const mockTablesBlocked = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes('approx_live_tuples')) {
          const e = new Error('permission denied reading pg_class') as Error & { code: string };
          e.code = '42501';
          throw e;
        }
        return undefined;
      })
    );
    const resTblBlocked = await runPhase0Diagnostic({ adapter: mockTablesBlocked.adapter, env: {} });
    assert.equal(resTblBlocked.goDecision, 'NO-GO');
    assert.match(resTblBlocked.markdown, /\| DB-04 \| crawl_workers vs crawler_workers \| \*\*BLOCKED\*\*/);
    assert.match(resTblBlocked.markdown, /incomplete=\[tables\]/);
  });

  it('Fix C: detects PUBLIC default sequence grants (USAGE, SELECT, UPDATE) distinctly without false positives', async () => {
    // Case 1: each of USAGE, SELECT, UPDATE on PUBLIC default sequence ACL is detected
    for (const priv of ['USAGE', 'SELECT', 'UPDATE']) {
      const mock = createMockAdapter(
        buildBaselineHandler((sql) => {
          if (sql.includes('FROM pg_catalog.pg_default_acl d')) {
            return {
              rows: [
                {
                  owner_role: 'synthetic_db_owner',
                  schema_name: 'public',
                  object_type: 'SEQUENCE',
                  grantee: 'PUBLIC',
                  grantor: 'synthetic_db_owner',
                  privilege_type: priv,
                  is_grantable: false,
                },
              ],
            };
          }
          return undefined;
        })
      );
      const { markdown, goDecision } = await runPhase0Diagnostic({ adapter: mock.adapter, env: {} });
      assert.equal(goDecision, 'NO-GO');
      assert.match(markdown, /\| DB-09 \| Roles, Ownership & PUBLIC Lockdown \| \*\*FAIL\*\*/);
      assert.match(markdown, /PUBLIC sequence grants=0; PUBLIC default sequence grants=1/);
      assert.match(
        markdown,
        new RegExp(`PUBLIC holds default \\(future-object\\) sequence grants in pg_default_acl: synthetic_db_owner @ public \\(${priv}\\)`)
      );
      assert.doesNotMatch(markdown, /No live privilege escalation/);
    }

    // Case 2: non-PUBLIC default sequence/table grants do NOT trigger false positives
    const mockCleanDefaults = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes('FROM pg_catalog.pg_default_acl d')) {
          return {
            rows: [
              {
                owner_role: 'synthetic_db_owner',
                schema_name: 'public',
                object_type: 'SEQUENCE',
                grantee: 'veriq_crawler_rw',
                grantor: 'synthetic_db_owner',
                privilege_type: 'USAGE',
                is_grantable: false,
              },
              {
                owner_role: 'synthetic_db_owner',
                schema_name: 'public',
                object_type: 'TABLE',
                grantee: 'veriq_backup_ro_candidate',
                grantor: 'synthetic_db_owner',
                privilege_type: 'SELECT',
                is_grantable: false,
              },
              {
                owner_role: 'synthetic_db_owner',
                schema_name: 'ALL_SCHEMAS',
                object_type: 'FUNCTION',
                grantee: 'veriq_api_admin',
                grantor: 'synthetic_db_owner',
                privilege_type: 'EXECUTE',
                is_grantable: false,
              },
            ],
          };
        }
        return undefined;
      })
    );
    const resClean = await runPhase0Diagnostic({ adapter: mockCleanDefaults.adapter, env: {} });
    assert.match(resClean.markdown, /\| DB-09 \| Roles, Ownership & PUBLIC Lockdown \| \*\*PASS\*\*/);
    assert.match(resClean.markdown, /PUBLIC default sequence grants=0; PUBLIC default non-sequence grants=0/);
    assert.match(resClean.markdown, /No live privilege escalation/);

    // Case 3: direct PUBLIC sequence grant and default PUBLIC sequence grant reported distinctly without duplication
    const mockBoth = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes("'SEQUENCE'::text AS object_type")) {
          return {
            rows: [
              {
                object_type: 'SEQUENCE',
                schema_name: 'public',
                object_name: 'crawl_domains_id_seq',
                owner_role: 'synthetic_db_owner',
                grantee: 'PUBLIC',
                grantor: 'synthetic_db_owner',
                privilege_type: 'USAGE',
                is_grantable: false,
                grant_source: 'direct',
              },
            ],
          };
        }
        if (sql.includes('FROM pg_catalog.pg_default_acl d')) {
          return {
            rows: [
              {
                owner_role: 'synthetic_db_owner',
                schema_name: 'public',
                object_type: 'SEQUENCE',
                grantee: 'PUBLIC',
                grantor: 'synthetic_db_owner',
                privilege_type: 'SELECT',
                is_grantable: false,
              },
            ],
          };
        }
        return undefined;
      })
    );
    const resBoth = await runPhase0Diagnostic({ adapter: mockBoth.adapter, env: {} });
    assert.match(resBoth.markdown, /PUBLIC sequence grants=1; PUBLIC default sequence grants=1/);
    assert.match(resBoth.markdown, /PUBLIC holds sequence grants on: public\.crawl_domains_id_seq \(USAGE\)/);
    assert.match(resBoth.markdown, /PUBLIC holds default \(future-object\) sequence grants in pg_default_acl: synthetic_db_owner @ public \(SELECT\)/);

    // Case 4: ambiguous pg_default_acl row -> BLOCKED, never clean PASS
    const mockAmbiguous = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes('FROM pg_catalog.pg_default_acl d')) {
          return {
            rows: [
              {
                owner_role: 'synthetic_db_owner',
                schema_name: 'public',
                object_type: '',
                grantee: 'PUBLIC',
                grantor: 'synthetic_db_owner',
                privilege_type: 'USAGE',
                is_grantable: false,
              },
            ],
          };
        }
        return undefined;
      })
    );
    const resAmb = await runPhase0Diagnostic({ adapter: mockAmbiguous.adapter, env: {} });
    assert.equal(resAmb.goDecision, 'NO-GO');
    assert.match(resAmb.markdown, /\| DB-09 \| Roles, Ownership & PUBLIC Lockdown \| \*\*BLOCKED\*\*/);
    assert.match(resAmb.markdown, /incomplete=\[default_acls\]/);
    assert.doesNotMatch(resAmb.markdown, /No live privilege escalation/);
  });

  it('redacts DSNs, URL-encoded credentials, Neon direct/pooler hosts, endpoint IDs, IPv4/IPv6, tokens, verifiers, emails, paths, and nested causes while preserving safe context', () => {
    const syntheticKey = ['AIza', 'SyDummySyntheticKey0000000000000000'].join('');
    const syntheticScram = ['SCRAM-SHA-256$', '4096:YWJjZA==$ZWZnaA==:aWprbA=='].join('');
    const sample = [
      'dsn=postgresql://syn_user:p%40ss%2Fword%3A123@ep-cool-forest-998877-pooler.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full&password=url%20secret&options=endpoint%3Dep-cool-forest-998877',
      'direct=ep-cool-forest-998877.us-east-2.aws.neon.tech',
      'render=veriq-demo.onrender.com',
      'err1=getaddrinfo ENOTFOUND db.internal.example.org',
      'err2=connect ECONNREFUSED 203.0.113.42:5432',
      'err3=connect ECONNREFUSED [2001:db8::1]:5432',
      'err4=dial tcp 2001:db8:85a3::8a2e:370:7334 failed',
      `key=${syntheticKey}`,
      'bearer=Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sigValue123',
      `scram=${syntheticScram}`,
      'scrypt=scrypt$11223344$55667788',
      'mail=operator.test@example.org',
      'path=/home/alice/veriq/server.ts',
      'safe=PostgreSQL 18.7 SQLSTATE 42501 on public.schema_migrations at 2026-12-18T20:45:40.000Z',
    ].join('\n');

    const cleaned = redactDiagnosticText(sample);
    for (const secret of [
      'syn_user',
      'p%40ss%2Fword%3A123',
      'url%20secret',
      'ep-cool-forest-998877',
      'neon.tech',
      'onrender.com',
      'db.internal.example.org',
      '203.0.113.42',
      '2001:db8::1',
      '2001:db8:85a3::8a2e:370:7334',
      syntheticKey.slice(0, 23),
      'eyJhbGciOiJIUzI1NiJ9',
      'YWJjZA==',
      '11223344',
      'operator.test@example.org',
      '/home/alice',
    ]) {
      assert.equal(cleaned.includes(secret), false, `Expected redaction of synthetic token: ${secret}`);
    }

    // Preserve useful non-sensitive diagnostic info
    assert.ok(cleaned.includes('PostgreSQL 18.7'));
    assert.ok(cleaned.includes('SQLSTATE 42501'));
    assert.ok(cleaned.includes('public.schema_migrations'));
    assert.ok(cleaned.includes('2026-12-18T20:45:40.000Z'));

    // Nested & circular error cause handling
    const rootCause = Object.assign(
      new Error('getaddrinfo ENOTFOUND ep-tiny-lake-112233.eu-central-1.aws.neon.tech'),
      { code: 'ENOTFOUND', name: 'Error' }
    );
    const outerErr = Object.assign(
      new Error('Failed connecting to postgresql://u:p%21w@ep-tiny-lake-112233-pooler.eu-central-1.aws.neon.tech/neondb?token=secretTok'),
      { code: 'ECONNFAILED', name: 'DatabaseError', cause: rootCause }
    );
    (rootCause as any).cause = outerErr; // Circular reference guard test

    const errClean = sanitizeDiagnosticError(outerErr);
    assert.match(errClean, /DatabaseError/);
    assert.match(errClean, /\[ECONNFAILED\]/);
    assert.match(errClean, /\[ENOTFOUND\]/);
    assert.match(errClean, /\[circular cause omitted\]/);
    assert.equal(errClean.includes('ep-tiny-lake-112233'), false);
    assert.equal(errClean.includes('p%21w'), false);
    assert.equal(errClean.includes('secretTok'), false);
  });

  it('Phase 2H.2 FIX-02: rejects missing diagnostic DSN (no DATABASE_URL fallback), placeholder DSNs, missing confirmations, and -pooler endpoints', async () => {
    const directSyntheticDsn = 'postgresql://syn_diag:syn_pass@ep-synthetic-direct-1234.us-east-2.aws.neon.tech/neondb?sslmode=verify-full';
    const pooledSyntheticDsn = 'postgresql://syn_diag:syn_pass@ep-synthetic-direct-1234-pooler.us-east-2.aws.neon.tech/neondb?sslmode=verify-full';

    // 1. Missing VERIQ_PHASE0_DIAG_DATABASE_URL even when DATABASE_URL is populated -> BLOCKED (no silent fallback)
    const missingRes = await runPhase0Diagnostic({
      env: {
        DATABASE_URL: directSyntheticDsn,
        [DIAG_CONFIRM_TARGET_ENV]: 'migration-test',
        [DIAG_CONFIRM_NON_PROD_ENV]: 'true',
      },
    });
    assert.equal(missingRes.goDecision, 'NO-GO');
    assert.match(missingRes.markdown, /\| DB-CONN \| Live PostgreSQL Connection & Inspection \| \*\*BLOCKED\*\*/);
    assert.match(missingRes.markdown, /Silent fallback to DATABASE_URL is disabled/);
    assert.equal(missingRes.markdown.includes('syn_pass'), false);
    assert.equal(missingRes.markdown.includes('ep-synthetic-direct-1234'), false);

    // 2. Placeholder diagnostic DSN rejected
    assert.throws(
      () =>
        resolveDiagnosticTarget({
          [DIAG_DSN_ENV]: 'postgresql://user:CHANGE_ME@ep-synthetic-1234.us-east-2.aws.neon.tech/neondb',
          [DIAG_CONFIRM_TARGET_ENV]: 'migration-test',
          [DIAG_CONFIRM_NON_PROD_ENV]: 'true',
        }),
      /placeholder/i
    );

    // 3. Missing explicit target confirmation rejected
    assert.throws(
      () =>
        resolveDiagnosticTarget({
          [DIAG_DSN_ENV]: directSyntheticDsn,
          [DIAG_CONFIRM_NON_PROD_ENV]: 'true',
        }),
      /target confirmation/i
    );

    // 4. Non-migration-test target (e.g. main / production) rejected
    for (const badTarget of ['main', 'production', 'prod', 'master']) {
      assert.throws(
        () =>
          resolveDiagnosticTarget({
            [DIAG_DSN_ENV]: directSyntheticDsn,
            [DIAG_CONFIRM_TARGET_ENV]: badTarget,
            [DIAG_CONFIRM_NON_PROD_ENV]: 'true',
          }),
        /only explicit "migration-test" is permitted/i
      );
    }

    // 5. Missing explicit non-production confirmation rejected
    assert.throws(
      () =>
        resolveDiagnosticTarget({
          [DIAG_DSN_ENV]: directSyntheticDsn,
          [DIAG_CONFIRM_TARGET_ENV]: 'migration-test',
        }),
      /non-production confirmation/i
    );

    // 6. Pooled Neon endpoint (-pooler) rejected without leaking host or credentials
    const pooledRes = await runPhase0Diagnostic({
      env: {
        [DIAG_DSN_ENV]: pooledSyntheticDsn,
        [DIAG_CONFIRM_TARGET_ENV]: 'migration-test',
        [DIAG_CONFIRM_NON_PROD_ENV]: 'true',
      },
    });
    assert.equal(pooledRes.goDecision, 'NO-GO');
    assert.match(pooledRes.markdown, /pooled \(-pooler\) endpoint/);
    assert.equal(pooledRes.markdown.includes('ep-synthetic-direct-1234'), false);
    assert.equal(pooledRes.markdown.includes('syn_pass'), false);

    // 7. Valid explicit target strips DATABASE_URL from downstream adapterEnv
    const valid = resolveDiagnosticTarget(
      {
        DATABASE_URL: 'postgresql://should:not-leak@ep-wrong-9999.us-east-2.aws.neon.tech/neondb',
        [DIAG_DSN_ENV]: directSyntheticDsn,
        [DIAG_CONFIRM_TARGET_ENV]: 'migration-test',
        [DIAG_CONFIRM_NON_PROD_ENV]: 'true',
      },
      []
    );
    assert.equal(valid.dsn, directSyntheticDsn);
    assert.equal(valid.confirmedTarget, 'migration-test');
    assert.equal('DATABASE_URL' in valid.adapterEnv, false);

    // 8. CLI confirmation flags also accepted strictly
    const validCli = resolveDiagnosticTarget(
      { [DIAG_DSN_ENV]: directSyntheticDsn },
      ['--confirm-target=migration-test', '--confirm-non-prod']
    );
    assert.equal(validCli.confirmedTarget, 'migration-test');
  });

  it('Phase 2H.2 FIX-01: importing scripts/phase0-db-diagnostic.ts has zero dotenv/.env side effects', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-nodotenv-'));
    try {
      fs.writeFileSync(
        path.join(tmpDir, '.env'),
        'SYNTHETIC_DOTENV_SENTINEL=should_not_load\nDATABASE_URL=postgresql://bad:bad@ep-should-never-load-1234.neon.tech/neondb\n',
        'utf8'
      );
      const scriptAbs = path.resolve('scripts/phase0-db-diagnostic.ts');
      const tsxBin = path.resolve('node_modules/.bin/tsx');
      const out = execFileSync(
        tsxBin,
        [
          '-e',
          `import(${JSON.stringify(scriptAbs)}).then(() => { console.log(JSON.stringify({ sentinel: process.env.SYNTHETIC_DOTENV_SENTINEL ?? null, dbUrl: process.env.DATABASE_URL ?? null })); });`,
        ],
        {
          cwd: tmpDir,
          env: {
            PATH: process.env.PATH ?? '',
            HOME: process.env.HOME ?? tmpDir,
            NODE_NO_WARNINGS: '1',
          },
          encoding: 'utf8',
          timeout: 15000,
        }
      ).trim();
      const parsed = JSON.parse(out) as { sentinel: string | null; dbUrl: string | null };
      assert.equal(parsed.sentinel, null);
      assert.equal(parsed.dbUrl, null);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Phase 2H.2 FIX-04: flags PUBLIC default TABLE, FUNCTION, SCHEMA, TYPE grants including ALL_SCHEMAS and blocks ambiguous/unresolved schema OIDs', async () => {
    const cases: Array<{ object_type: string; schema_name: string; privilege_type: string }> = [
      { object_type: 'TABLE', schema_name: 'public', privilege_type: 'SELECT' },
      { object_type: 'TABLE', schema_name: 'ALL_SCHEMAS', privilege_type: 'INSERT' },
      { object_type: 'FUNCTION', schema_name: 'ALL_SCHEMAS', privilege_type: 'EXECUTE' },
      { object_type: 'SCHEMA', schema_name: 'ALL_SCHEMAS', privilege_type: 'CREATE' },
      { object_type: 'SCHEMA', schema_name: 'public', privilege_type: 'USAGE' },
      { object_type: 'TYPE', schema_name: 'public', privilege_type: 'USAGE' },
    ];

    for (const c of cases) {
      const mock = createMockAdapter(
        buildBaselineHandler((sql) => {
          if (sql.includes('FROM pg_catalog.pg_default_acl d')) {
            return {
              rows: [
                {
                  owner_role: 'synthetic_db_owner',
                  schema_name: c.schema_name,
                  object_type: c.object_type,
                  grantee: 'PUBLIC',
                  grantor: 'synthetic_db_owner',
                  privilege_type: c.privilege_type,
                  is_grantable: false,
                },
              ],
            };
          }
          return undefined;
        })
      );
      const { markdown, goDecision } = await runPhase0Diagnostic({ adapter: mock.adapter, env: {} });
      assert.equal(goDecision, 'NO-GO');
      assert.match(markdown, /\| DB-09 \| Roles, Ownership & PUBLIC Lockdown \| \*\*FAIL\*\*/);
      assert.match(markdown, /PUBLIC default sequence grants=0; PUBLIC default non-sequence grants=1/);
      assert.match(
        markdown,
        new RegExp(
          `PUBLIC holds default \\(future-object\\) non-sequence grants in pg_default_acl: ${c.object_type} synthetic_db_owner @ ${c.schema_name} \\(${c.privilege_type}\\)`
        )
      );
      assert.doesNotMatch(markdown, /No live privilege escalation/);
    }

    // Ambiguous unknown object_type or unresolved numeric schema OID -> BLOCKED
    for (const badRow of [
      { object_type: 'UNKNOWN_TYPE', schema_name: 'public' },
      { object_type: 'TABLE', schema_name: '16384' },
    ]) {
      const mockBad = createMockAdapter(
        buildBaselineHandler((sql) => {
          if (sql.includes('FROM pg_catalog.pg_default_acl d')) {
            return {
              rows: [
                {
                  owner_role: 'synthetic_db_owner',
                  schema_name: badRow.schema_name,
                  object_type: badRow.object_type,
                  grantee: 'PUBLIC',
                  grantor: 'synthetic_db_owner',
                  privilege_type: 'USAGE',
                  is_grantable: false,
                },
              ],
            };
          }
          return undefined;
        })
      );
      const resBad = await runPhase0Diagnostic({ adapter: mockBad.adapter, env: {} });
      assert.equal(resBad.goDecision, 'NO-GO');
      assert.match(resBad.markdown, /\| DB-09 \| Roles, Ownership & PUBLIC Lockdown \| \*\*BLOCKED\*\*/);
      assert.doesNotMatch(resBad.markdown, /No live privilege escalation/);
    }
  });

  it('Phase 2H.2 FIX-05: handles triggersStatus BLOCKED, pool.connect() rejection, and per-client exact-once release', async () => {
    // 1. triggersStatus BLOCKED suppresses clean-security statement even when functions & DB-09 pass
    const mockTrigBlocked = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes('pg_trigger')) {
          const e = new Error('permission denied reading pg_trigger') as Error & { code: string };
          e.code = '42501';
          throw e;
        }
        return undefined;
      })
    );
    const trigRes = await runPhase0Diagnostic({ adapter: mockTrigBlocked.adapter, env: {} });
    assert.equal(trigRes.goDecision, 'NO-GO');
    assert.match(trigRes.markdown, /\| DB-07 \| Triggers & PostgreSQL Functions \| \*\*BLOCKED\*\*/);
    assert.match(trigRes.markdown, /trigger inspection blocked/);
    assert.doesNotMatch(trigRes.markdown, /No live privilege escalation/);

    // 2. pool.connect() rejection preserves original error and performs no rollback or release
    const connectErr = new Error('pool exhausted on synthetic host');
    const mockConnectFail = {
      getPool() {
        return {
          async connect() {
            throw connectErr;
          },
        } as any;
      },
    };
    await assert.rejects(
      runReadOnlyBlock(mockConnectFail, async (client) => client.query('SELECT 1;')),
      /pool exhausted/
    );

    // 3. Per-client exact-once release verification across mixed success, query failure, and rollback failure
    const clientReleases: number[] = [];
    const baseHandler = buildBaselineHandler();
    let idx = 0;
    const perClientAdapter = {
      getPool() {
        return {
          async connect() {
            const id = idx++;
            clientReleases.push(0);
            return {
              async query(sql: string) {
                const trimmed = sql.trim().toUpperCase();
                if (trimmed === 'BEGIN READ ONLY' || trimmed.startsWith('SET LOCAL ')) {
                  return { rows: [] };
                }
                if (trimmed === 'ROLLBACK') {
                  if (id === 2) throw new Error('synthetic rollback failure');
                  return { rows: [] };
                }
                if (sql.includes('pg_extension')) {
                  throw new Error('synthetic query failure');
                }
                return baseHandler(sql);
              },
              release() {
                clientReleases[id]++;
              },
            } as unknown as PoolClient;
          },
        } as any;
      },
      async close() {},
    };
    await runPhase0Diagnostic({ adapter: perClientAdapter, env: {} });
    assert.ok(clientReleases.length > 0);
    assert.ok(
      clientReleases.every((count) => count === 1),
      `Expected every client to be released exactly once, got: ${JSON.stringify(clientReleases)}`
    );
  });

  it('Phase 2H.2 FIX-03: redacts idle pool errors, conninfo keys, Basic auth, and AggregateError while preserving codes', async () => {
    // 1. Sensitive conninfo parameters (incl. start-of-string and quoted values) + Basic auth header
    const conninfoSamples = [
      "host=ep-secret-pine-998877.us-east-2.aws.neon.tech dbname=neondb_secret user=diag_op pass='my secret pass' pwd=\"otherPwd!\" options='-c endpoint=ep-secret-pine-998877' auth=tok123 username=op_name",
      'pass=StartOfStringPass1',
      'Authorization: Basic dXNlcjpwYXNzMTIz',
    ].join('\n');
    const cleanedConninfo = redactDiagnosticText(conninfoSamples);
    for (const secret of [
      'ep-secret-pine-998877',
      'neondb_secret',
      'diag_op',
      'my secret pass',
      'otherPwd!',
      'tok123',
      'op_name',
      'StartOfStringPass1',
      'dXNlcjpwYXNzMTIz',
    ]) {
      assert.equal(cleanedConninfo.includes(secret), false, `Expected redaction of: ${secret}`);
    }

    // 2. AggregateError handling preserves codes while redacting nested errors
    const agg = new AggregateError(
      [
        Object.assign(new Error('connect ECONNREFUSED 203.0.113.10:5432'), { code: 'ECONNREFUSED' }),
        Object.assign(
          new Error('getaddrinfo ENOTFOUND ep-agg-node-554433.us-east-2.aws.neon.tech password=aggSecret'),
          { code: 'ENOTFOUND' }
        ),
      ],
      'All connection attempts failed'
    );
    const aggClean = sanitizePostgresError(agg);
    assert.match(aggClean, /AggregateError/);
    assert.match(aggClean, /\[ECONNREFUSED\]/);
    assert.match(aggClean, /\[ENOTFOUND\]/);
    assert.equal(aggClean.includes('203.0.113.10'), false);
    assert.equal(aggClean.includes('ep-agg-node-554433'), false);
    assert.equal(aggClean.includes('aggSecret'), false);

    // 3. PostgresNodeAdapter pool.on('error') routes idle errors through full redaction
    const adapter = new PostgresNodeAdapter({
      connectionString: 'postgresql://syn_idle_u:syn_idle_p@127.0.0.1:5432/veriq_test',
      nodeEnv: 'development',
      env: {},
    });
    const capturedLogs: string[] = [];
    const origConsoleError = console.error;
    console.error = (...args: unknown[]) => {
      capturedLogs.push(args.map((a) => String(a)).join(' '));
    };
    try {
      const pool = adapter.getPool();
      const idleErr = Object.assign(
        new Error(
          'idle drop on ep-idle-leak-667788-pooler.us-west-2.aws.neon.tech 198.51.100.7:5432 token=idleTok99 op@example.org /home/alice/secret.ts'
        ),
        { code: '57P01' }
      );
      pool.emit('error', idleErr, {} as PoolClient);
      assert.equal(capturedLogs.length, 1);
      const line = capturedLogs[0];
      assert.match(line, /\[57P01\]/);
      for (const secret of [
        'ep-idle-leak-667788',
        'neon.tech',
        '198.51.100.7',
        'idleTok99',
        'op@example.org',
        '/home/alice',
      ]) {
        assert.equal(line.includes(secret), false, `Idle pool error leaked: ${secret}`);
      }
    } finally {
      console.error = origConsoleError;
      await adapter.close();
    }
  });

  it('DEFECT-03: flags SECURITY DEFINER missing search_path, runtime-role EXECUTE, and blocks incomplete function ACL evidence', async () => {
    // Case 1: SECURITY DEFINER with public_has_execute=false and proconfig=null (missing search_path) -> FAIL
    const mockMissingPath = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes('pg_get_function_identity_arguments')) {
          return {
            rows: [
              {
                schema_name: 'public',
                function_name: 'veriq_set_updated_at',
                identity_args: '',
                owner_role: 'synthetic_db_owner',
                is_security_definer: false,
                proconfig: ['search_path=pg_catalog, public'],
                language_name: 'plpgsql',
                public_has_execute: false,
                execute_acls: ['synthetic_db_owner:EXECUTE'],
              },
              {
                schema_name: 'public',
                function_name: 'veriq_admin_helper',
                identity_args: 'p_id uuid',
                owner_role: 'synthetic_db_owner',
                is_security_definer: true,
                proconfig: null,
                language_name: 'plpgsql',
                public_has_execute: false,
                execute_acls: ['synthetic_db_owner:EXECUTE'],
              },
            ],
          };
        }
        return undefined;
      })
    );
    const resMissingPath = await runPhase0Diagnostic({ adapter: mockMissingPath.adapter, env: {} });
    assert.equal(resMissingPath.goDecision, 'NO-GO');
    assert.match(resMissingPath.markdown, /\| DB-07 \| Triggers & PostgreSQL Functions \| \*\*FAIL\*\*/);
    assert.match(resMissingPath.markdown, /missing search_path=1/);
    assert.match(
      resMissingPath.markdown,
      /## 5\. Security Findings[\s\S]*- \*\*FAIL\*\*: SECURITY DEFINER function\(s\) missing pinned search_path: public\.veriq_admin_helper/
    );
    assert.match(resMissingPath.markdown, /search_path_pinned=false/);
    assert.doesNotMatch(resMissingPath.markdown, /No live privilege escalation/);
    assert.equal(mockMissingPath.released.count, mockMissingPath.getConnects());

    // Case 2: SECURITY DEFINER with pinned search_path but EXECUTE granted to runtime role -> FAIL
    const mockRuntimeExec = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes('pg_get_function_identity_arguments')) {
          return {
            rows: [
              {
                schema_name: 'public',
                function_name: 'veriq_set_updated_at',
                identity_args: '',
                owner_role: 'synthetic_db_owner',
                is_security_definer: false,
                proconfig: ['search_path=pg_catalog, public'],
                language_name: 'plpgsql',
                public_has_execute: false,
                execute_acls: ['synthetic_db_owner:EXECUTE'],
              },
              {
                schema_name: 'public',
                function_name: 'veriq_priv_exec',
                identity_args: '',
                owner_role: 'synthetic_db_owner',
                is_security_definer: true,
                proconfig: ['search_path=pg_catalog'],
                language_name: 'plpgsql',
                public_has_execute: false,
                execute_acls: ['veriq_api_ro:EXECUTE', 'synthetic_db_owner:EXECUTE'],
              },
            ],
          };
        }
        return undefined;
      })
    );
    const resRuntimeExec = await runPhase0Diagnostic({ adapter: mockRuntimeExec.adapter, env: {} });
    assert.equal(resRuntimeExec.goDecision, 'NO-GO');
    assert.match(resRuntimeExec.markdown, /\| DB-07 \| Triggers & PostgreSQL Functions \| \*\*FAIL\*\*/);
    assert.match(resRuntimeExec.markdown, /runtime-role EXECUTE=1/);
    assert.match(
      resRuntimeExec.markdown,
      /## 5\. Security Findings[\s\S]*- \*\*FAIL\*\*: SECURITY DEFINER function\(s\) granting EXECUTE to runtime role\(s\): public\.veriq_priv_exec \(veriq_api_ro\)/
    );
    assert.match(
      resRuntimeExec.markdown,
      /veriq_priv_exec\(\) \[secdef=true, public_exec=false, search_path_pinned=true, execute_acls=\[veriq_api_ro:EXECUTE, synthetic_db_owner:EXECUTE\]\]/
    );
    assert.doesNotMatch(resRuntimeExec.markdown, /No live privilege escalation/);
    assert.equal(mockRuntimeExec.released.count, mockRuntimeExec.getConnects());

    // Case 3: SECURITY DEFINER with missing/null execute_acls -> BLOCKED (never false PASS)
    const mockMissingAcls = createMockAdapter(
      buildBaselineHandler((sql) => {
        if (sql.includes('pg_get_function_identity_arguments')) {
          return {
            rows: [
              {
                schema_name: 'public',
                function_name: 'veriq_set_updated_at',
                identity_args: '',
                owner_role: 'synthetic_db_owner',
                is_security_definer: false,
                proconfig: ['search_path=pg_catalog, public'],
                language_name: 'plpgsql',
                public_has_execute: false,
                execute_acls: ['synthetic_db_owner:EXECUTE'],
              },
              {
                schema_name: 'public',
                function_name: 'veriq_opaque_secdef',
                identity_args: '',
                owner_role: 'synthetic_db_owner',
                is_security_definer: true,
                proconfig: ['search_path=""'],
                language_name: 'plpgsql',
                public_has_execute: false,
                execute_acls: null,
              },
            ],
          };
        }
        return undefined;
      })
    );
    const resMissingAcls = await runPhase0Diagnostic({ adapter: mockMissingAcls.adapter, env: {} });
    assert.equal(resMissingAcls.goDecision, 'NO-GO');
    assert.match(resMissingAcls.markdown, /\| DB-07 \| Triggers & PostgreSQL Functions \| \*\*BLOCKED\*\*/);
    assert.match(resMissingAcls.markdown, /incomplete=\[function_acl_evidence\]/);
    assert.match(resMissingAcls.markdown, /runtime-role EXECUTE=BLOCKED/);
    assert.match(resMissingAcls.markdown, /custom function \/ SECURITY DEFINER ACL evidence incomplete/);
    assert.match(resMissingAcls.markdown, /execute_acls=\[NOT_VISIBLE\]/);
    assert.doesNotMatch(resMissingAcls.markdown, /No live privilege escalation/);
    assert.equal(mockMissingAcls.released.count, mockMissingAcls.getConnects());

    // Case 4: Verify Block 3 SQL enforces pa.privilege_type = 'EXECUTE'
    const block3FnQuery = mockMissingPath.recorded.find((q) =>
      q.sql.includes('pg_get_function_identity_arguments')
    );
    assert.ok(block3FnQuery, 'Expected Block 3 function inspection query');
    assert.match(block3FnQuery.sql, /pa\.grantee\s*=\s*0\s+AND\s+pa\.privilege_type\s*=\s*'EXECUTE'/);
  });

  it('Step 4.2: PostgresNodeAdapter delegates redaction, sanitizes non-Error transaction throws, and preserves safe codes', async () => {
    // 1. Direct export delegation parity
    const synKey = ['AIza', 'SyPgDelegationSecret123456'].join('');
    const rawPgText = [
      `x-api-key: ${synKey}`,
      'url=https://site.example.org/?next=https%253A%252F%252Fu%253Ap%2540int.example.invalid%252Fp&q=sql',
      'SQLSTATE 42501 permission denied at 2026-12-19 06:00:00',
      '    at PostgresNodeAdapter.query (/app/applet/server/postgresAdapter.ts:296:1)',
    ].join('\n');
    const cleanText = redactPostgresErrorText(rawPgText);
    assert.equal(cleanText.includes(synKey), false);
    assert.equal(cleanText.includes('u:p@int.example.invalid'), false);
    assert.equal(cleanText.includes('postgresAdapter.ts'), false);
    assert.match(cleanText, /SQLSTATE 42501/);
    assert.match(cleanText, /q=sql/);

    // 2. 600-char cap and throwing element safety in AggregateError
    const longErr = new Error(`postgresql://pg_u:pg_p@db.example.invalid/app ${'details '.repeat(120)}`);
    const longClean = sanitizePostgresError(longErr);
    assert.ok(longClean.length <= 600, `Expected <= 600 chars, got ${longClean.length}`);
    assert.equal(longClean.includes('pg_u'), false);
    assert.equal(longClean.includes('pg_p'), false);

    // 3. query() & readOnlyQuery() preserve safe SQLSTATE code and ignore throwing .code getter
    const adapter = new PostgresNodeAdapter({
      connectionString: 'postgresql://syn_pg_u:syn_pg_p@127.0.0.1:5432/veriq_test',
      nodeEnv: 'development',
      env: {},
    });
    const pool = adapter.getPool();
    const origQuery = pool.query;
    const origConnect = pool.connect;

    try {
      (pool as any).query = async () => {
        throw Object.assign(
          new Error(`query boom x-api-key: ${synKey}\n    at query (/app/applet/server/postgresAdapter.ts:296:1)`),
          { code: '42501' }
        );
      };
      await assert.rejects(
        adapter.query('SELECT 1'),
        (err: unknown) =>
          err instanceof Error &&
          (err as { code?: string }).code === '42501' &&
          !err.message.includes(synKey) &&
          !err.message.includes('postgresAdapter.ts') &&
          err.message.startsWith('PostgreSQL Query Error: ')
      );

      // readOnlyQuery throwing .code getter does not break error sanitization
      (pool as any).connect = async () => ({
        query: async (sql: string) => {
          if (sql === 'SELECT bad_getter') {
            const e = new Error(`readonly boom postgresql://ro_u:ro_p@db.example.invalid/app`);
            Object.defineProperty(e, 'code', {
              get() {
                throw new Error('broken code getter');
              },
            });
            throw e;
          }
          return { rows: [] };
        },
        release: () => {},
      });
      await assert.rejects(
        adapter.readOnlyQuery('SELECT bad_getter'),
        (err: unknown) =>
          err instanceof Error &&
          (err as { code?: string }).code === undefined &&
          !err.message.includes('ro_u') &&
          !err.message.includes('ro_p') &&
          err.message.startsWith('PostgreSQL Read-Only Query Error: ')
      );

      // 4. transaction() sanitizes non-Error throws, preserves safe string code, drops arbitrary secret properties
      (pool as any).connect = async () => ({
        query: async () => ({ rows: [] }),
        release: () => {},
      });
      await assert.rejects(
        adapter.transaction(async () => {
          throw {
            message: `tx object fail postgresql://tx_u:tx_p@db.example.invalid/app`,
            code: '23505',
            extraSecret: synKey,
          };
        }),
        (err: unknown) =>
          err instanceof Error &&
          (err as { code?: string }).code === '23505' &&
          (err as { extraSecret?: unknown }).extraSecret === undefined &&
          !err.message.includes('tx_u') &&
          !err.message.includes('tx_p')
      );

      // 5. transaction() drops unsafe non-SQLSTATE code values on non-Error throw and sanitizes Error cause
      await assert.rejects(
        adapter.transaction(async () => {
          throw {
            message: 'unsafe code throw',
            code: 'secret\ninjected code with spaces',
          };
        }),
        (err: unknown) =>
          err instanceof Error &&
          (err as { code?: string }).code === undefined &&
          err.message.includes('unsafe code throw')
      );

      await assert.rejects(
        adapter.transaction(async () => {
          throw Object.assign(
            new Error('outer tx failure', { cause: new Error(`cause token=${synKey}`) }),
            { code: '22P02' }
          );
        }),
        (err: unknown) =>
          err instanceof Error &&
          (err as { code?: string }).code === '22P02' &&
          !err.message.includes(synKey) &&
          err.message.includes('outer tx failure')
      );
    } finally {
      pool.query = origQuery;
      pool.connect = origConnect;
      await adapter.close();
    }
  });
});

