/**
 * VERIQ — Offline Static SQL Contract & Reconciliation Logic Tests
 * Target: db/maintenance/reconcile_011_012_tenant_constraints.sql
 *
 * IMPORTANT:
 *   All tests in this file are STRICTLY OFFLINE (static SQL assertions,
 *   in-memory catalog decision simulations, and an ephemeral in-memory SQLite
 *   relational check). ZERO PostgreSQL/Neon connections are opened.
 *   Live PostgreSQL 15+/18.7 execution remains PENDING separate authorization.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { discoverMigrations } from '../scripts/run-migrations.js';

const ROOT = process.cwd();
const RECONCILE_SQL_REL = 'db/maintenance/reconcile_011_012_tenant_constraints.sql';
const RECONCILE_README_REL = 'db/maintenance/README_RECONCILE_011_012.md';

function readRepoFile(relPath: string): string {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

function stripSqlCommentsAndPsql(sql: string): string {
  return sql
    .split('\n')
    .filter((line) => {
      const trimmed = line.trimStart();
      return !trimmed.startsWith('--') && !trimmed.startsWith('\\');
    })
    .join('\n');
}

function assertBalancedSqlTokens(sql: string, label: string): void {
  const cleaned = stripSqlCommentsAndPsql(sql);
  let parenDepth = 0;
  let inSingleQuote = false;

  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    if (ch === "'" && cleaned[i + 1] === "'") {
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

function extractTransactions(sql: string): string[] {
  const cleaned = stripSqlCommentsAndPsql(sql);
  const matches = [...cleaned.matchAll(/\bBEGIN\s*;([\s\S]*?)\bCOMMIT\s*;/gi)];
  return matches.map((m) => m[1]);
}

// ---------------------------------------------------------------------------
// Pure in-memory simulation mirroring the exact catalog & integrity decisions
// in reconcile_011_012_tenant_constraints.sql (NOT a live PostgreSQL test).
// ---------------------------------------------------------------------------
interface SimConstraint {
  table: string;
  name: string;
  type: 'p' | 'u' | 'f';
  columns: string[];
  validated: boolean;
  deferrable?: boolean;
  refTable?: string;
  refColumns?: string[];
  onDelete?: 'n' | 'c' | 'a' | 'r';
  onDeleteSetCols?: string[];
  backingIndexValid?: boolean;
}

interface SimIndex {
  table: string;
  name: string;
  columns: string[];
  isUnique: boolean;
  isValid: boolean;
  isReady: boolean;
  isLive: boolean;
  isPartial: boolean;
  isExpression: boolean;
  amname: string;
  totalAtts: number;
  keyAtts: number;
  ownedByConstraint: boolean;
  defaultOptions: boolean;
}

interface SimState {
  constraints: SimConstraint[];
  indexes: SimIndex[];
  rows: {
    api_credentials: Array<{ id: string | null; organization_id: string | null }>;
    api_idempotency_keys: Array<{ id: string; owner_organization_id: string | null; credential_id: string | null }>;
    background_jobs: Array<{ id: string; owner_organization_id: string | null; credential_id: string | null }>;
    tenant_evidence_records: Array<{ entry_id: string; organization_id: string; credential_id: string | null }>;
  };
}

function arraysEqual(a: string[] | undefined, b: string[]): boolean {
  if (!a || a.length !== b.length) return false;
  return a.every((v, i) => v === b[i]);
}

function findMatchingUnique(state: SimState, table: string, cols: string[]): SimConstraint | undefined {
  return state.constraints.find(
    (c) =>
      c.table === table &&
      (c.type === 'p' || c.type === 'u') &&
      !c.deferrable &&
      arraysEqual(c.columns, cols)
  );
}

function findReusableUniqueIndex(state: SimState, table: string, cols: string[]): SimIndex | undefined {
  return state.indexes.find(
    (idx) =>
      idx.table === table &&
      idx.isUnique &&
      idx.isValid &&
      idx.isReady &&
      idx.isLive &&
      !idx.isPartial &&
      !idx.isExpression &&
      idx.amname === 'btree' &&
      idx.totalAtts === cols.length &&
      idx.keyAtts === cols.length &&
      idx.defaultOptions &&
      !idx.ownedByConstraint &&
      arraysEqual(idx.columns, cols)
  );
}

function findMatchingCompositeFk(
  state: SimState,
  table: string,
  orgCol: string
): SimConstraint | undefined {
  return state.constraints.find(
    (c) =>
      c.table === table &&
      c.type === 'f' &&
      c.refTable === 'api_credentials' &&
      c.onDelete === 'n' &&
      arraysEqual(c.columns, [orgCol, 'credential_id']) &&
      arraysEqual(c.refColumns, ['organization_id', 'id']) &&
      arraysEqual(c.onDeleteSetCols, ['credential_id'])
  );
}

function simulateReconciliation(state: SimState): { actions: string[] } {
  const actions: string[] = [];

  // Verify PK(id) on api_credentials
  const credPk = state.constraints.find(
    (c) => c.table === 'api_credentials' && c.type === 'p' && arraysEqual(c.columns, ['id']) && c.validated
  );
  if (!credPk) throw new Error('Prerequisite failed: api_credentials PK(id) missing');

  // Verify UNIQUE(organization_id, id) on api_consumers (fail closed, no implicit mutation)
  const consUq = findMatchingUnique(state, 'api_consumers', ['organization_id', 'id']);
  if (!consUq || !consUq.validated || consUq.backingIndexValid === false) {
    throw new Error('Prerequisite failed: api_consumers UNIQUE(organization_id, id) missing or invalid');
  }

  // Reconcile api_credentials UNIQUE(organization_id, id)
  const credUq = findMatchingUnique(state, 'api_credentials', ['organization_id', 'id']);
  if (credUq) {
    if (!credUq.validated || credUq.backingIndexValid === false) {
      throw new Error('Existing api_credentials UNIQUE(organization_id, id) is invalid');
    }
    actions.push(`noop:cred_uq:${credUq.name}`);
  } else {
    const conflict = state.constraints.find(
      (c) => c.table === 'api_credentials' && c.name === 'uq_api_credentials_org_id'
    );
    if (conflict) throw new Error('Constraint name conflict: uq_api_credentials_org_id');
    // Explicit row-level NULL & duplicate (organization_id, id) preflight
    for (const row of state.rows.api_credentials) {
      if (row.organization_id === null || row.id === null) {
        throw new Error('null_credential_key:api_credentials');
      }
    }
    const seenPairs = new Set<string>();
    for (const row of state.rows.api_credentials) {
      const pairKey = `${row.organization_id}\u0000${row.id}`;
      if (seenPairs.has(pairKey)) {
        throw new Error('duplicate_credential_pair:api_credentials');
      }
      seenPairs.add(pairKey);
    }
    const reusable = findReusableUniqueIndex(state, 'api_credentials', ['organization_id', 'id']);
    if (reusable) {
      reusable.ownedByConstraint = true;
      state.constraints.push({
        table: 'api_credentials',
        name: 'uq_api_credentials_org_id',
        type: 'u',
        columns: ['organization_id', 'id'],
        validated: true,
        backingIndexValid: true,
      });
      actions.push(`promote_index:${reusable.name}->uq_api_credentials_org_id`);
    } else {
      state.constraints.push({
        table: 'api_credentials',
        name: 'uq_api_credentials_org_id',
        type: 'u',
        columns: ['organization_id', 'id'],
        validated: true,
        backingIndexValid: true,
      });
      actions.push('add_uq:uq_api_credentials_org_id');
    }
  }

  const credMap = new Map<string, string>();
  for (const c of state.rows.api_credentials) {
    if (c.id !== null && c.organization_id !== null) {
      credMap.set(c.id, c.organization_id);
    }
  }
  const specs: Array<{
    table: 'api_idempotency_keys' | 'background_jobs' | 'tenant_evidence_records';
    orgCol: 'owner_organization_id' | 'organization_id';
    fkName: string;
  }> = [
    { table: 'api_idempotency_keys', orgCol: 'owner_organization_id', fkName: 'fk_api_idempotency_keys_org_credential' },
    { table: 'background_jobs', orgCol: 'owner_organization_id', fkName: 'fk_background_jobs_org_credential' },
    { table: 'tenant_evidence_records', orgCol: 'organization_id', fkName: 'fk_tenant_evidence_records_org_credential' },
  ];

  // Phase 1: data preflight + ADD CONSTRAINT ... NOT VALID
  for (const spec of specs) {
    for (const row of state.rows[spec.table]) {
      if (row.credential_id === null) continue;
      const orgId = (row as Record<string, string | null>)[spec.orgCol];
      const credOrg = credMap.get(row.credential_id);
      if (credOrg === undefined) {
        throw new Error(`orphan_credential:${spec.table}`);
      }
      if (orgId === null) {
        throw new Error(`null_org_with_credential:${spec.table}`);
      }
      if (credOrg !== orgId) {
        throw new Error(`cross_org_mismatch:${spec.table}`);
      }
    }

    const existingFk = findMatchingCompositeFk(state, spec.table, spec.orgCol);
    if (!existingFk) {
      state.constraints.push({
        table: spec.table,
        name: spec.fkName,
        type: 'f',
        columns: [spec.orgCol, 'credential_id'],
        refTable: 'api_credentials',
        refColumns: ['organization_id', 'id'],
        onDelete: 'n',
        onDeleteSetCols: ['credential_id'],
        validated: false,
      });
      actions.push(`add_fk_not_valid:${spec.table}.${spec.fkName}`);
    } else {
      actions.push(`noop_phase1:${spec.table}.${existingFk.name}`);
    }
  }

  // Phase 2: VALIDATE CONSTRAINT
  for (const spec of specs) {
    const fk = findMatchingCompositeFk(state, spec.table, spec.orgCol);
    assert.ok(fk, `Phase 2 missing FK on ${spec.table}`);
    if (!fk.validated) {
      fk.validated = true;
      actions.push(`validate_fk:${spec.table}.${fk.name}`);
    }
  }

  return { actions };
}

function makeBaseDriftedState(): SimState {
  return {
    constraints: [
      { table: 'api_credentials', name: 'api_credentials_pkey', type: 'p', columns: ['id'], validated: true, backingIndexValid: true },
      { table: 'api_consumers', name: 'api_consumers_pkey', type: 'p', columns: ['id'], validated: true, backingIndexValid: true },
      { table: 'api_consumers', name: 'uq_api_consumers_org_id', type: 'u', columns: ['organization_id', 'id'], validated: true, backingIndexValid: true },
      // Legacy single-column FKs from 012
      { table: 'api_idempotency_keys', name: 'api_idempotency_keys_credential_id_fkey', type: 'f', columns: ['credential_id'], refTable: 'api_credentials', refColumns: ['id'], onDelete: 'n', validated: true },
      { table: 'background_jobs', name: 'background_jobs_credential_id_fkey', type: 'f', columns: ['credential_id'], refTable: 'api_credentials', refColumns: ['id'], onDelete: 'n', validated: true },
      { table: 'tenant_evidence_records', name: 'tenant_evidence_records_credential_id_fkey', type: 'f', columns: ['credential_id'], refTable: 'api_credentials', refColumns: ['id'], onDelete: 'n', validated: true },
    ],
    indexes: [],
    rows: {
      api_credentials: [{ id: 'cred-a', organization_id: 'org-a' }],
      api_idempotency_keys: [{ id: 'idem-1', owner_organization_id: 'org-a', credential_id: 'cred-a' }],
      background_jobs: [{ id: 'job-1', owner_organization_id: 'org-a', credential_id: 'cred-a' }],
      tenant_evidence_records: [{ entry_id: 'ev-1', organization_id: 'org-a', credential_id: 'cred-a' }],
    },
  };
}

describe('VERIQ Batch 4C.3.11-R3 — Offline SQL Contract: reconcile_011_012_tenant_constraints.sql', () => {
  it('exists alongside its operator runbook, has balanced tokens, and requires explicit target guards', () => {
    const sql = readRepoFile(RECONCILE_SQL_REL);
    const readme = readRepoFile(RECONCILE_README_REL);

    assertBalancedSqlTokens(sql, RECONCILE_SQL_REL);
    assert.match(sql, /^\\set ON_ERROR_STOP on$/m);
    assert.match(sql, /^\\set ECHO none$/m);
    assert.match(sql, /expected_db/);
    assert.match(sql, /expected_neon_branch_id/);
    assert.match(sql, /confirm_reconcile/);
    assert.match(sql, /RECONCILE_011_012_TENANT_CONSTRAINTS/);
    assert.match(sql, /transaction_read_only/);
    assert.match(sql, /\(prod\|production\)/i);
    assert.match(sql, /server_version_num/i);
    assert.match(sql, /150000/);

    assert.match(readme, /NOT VALID/);
    assert.match(readme, /VALIDATE CONSTRAINT/);
    assert.match(readme, /convalidated = true/i);
    assert.match(readme, /DOES NOT.*permanently|does \*\*not\*\* permanently bypass/i);
    assert.match(readme, /sslmode=verify-full/);
  });

  it('uses two separate bounded transactions with advisory lock and NOT VALID -> VALIDATE CONSTRAINT', () => {
    const sql = readRepoFile(RECONCILE_SQL_REL);
    const txs = extractTransactions(sql);
    assert.equal(txs.length, 2, 'Must separate Phase 1 (ADD NOT VALID) and Phase 2 (VALIDATE CONSTRAINT) into two transactions');

    const [phase1, phase2] = txs;
    assert.match(phase1, /pg_advisory_xact_lock\(pg_catalog\.hashtextextended\('veriq_schema_migrations',\s*0\)\)/i);
    assert.match(phase1, /SET LOCAL lock_timeout\s*=\s*'5s'/i);
    assert.match(phase1, /SET LOCAL statement_timeout\s*=\s*'60s'/i);
    assert.match(phase1, /NOT VALID/i);
    assert.doesNotMatch(phase1, /VALIDATE CONSTRAINT/i);

    assert.match(phase2, /pg_advisory_xact_lock\(pg_catalog\.hashtextextended\('veriq_schema_migrations',\s*0\)\)/i);
    assert.match(phase2, /SET LOCAL lock_timeout\s*=\s*'5s'/i);
    assert.match(phase2, /SET LOCAL statement_timeout\s*=\s*'120s'/i);
    assert.match(phase2, /VALIDATE CONSTRAINT/i);
    assert.match(phase2, /convalidated\s*=\s*true/i);
  });

  it('checks ordered pg_constraint columns, promotes only eligible unique btree indexes, and verifies api_consumers', () => {
    const sql = readRepoFile(RECONCILE_SQL_REL);
    assert.match(sql, /pg_catalog\.unnest\(con\.conkey\)\s+WITH ORDINALITY/i);
    assert.match(sql, /pg_catalog\.unnest\(con\.confkey\)\s+WITH ORDINALITY/i);
    assert.match(sql, /confdelsetcols/i);
    assert.match(sql, /ARRAY\['organization_id',\s*'id'\]::NAME\[\]/i);
    assert.match(sql, /ARRAY\['id'\]::NAME\[\]/i);
    assert.match(sql, /indisunique\s*=\s*true/i);
    assert.match(sql, /indisvalid\s*=\s*true/i);
    assert.match(sql, /indisready\s*=\s*true/i);
    assert.match(sql, /indislive\s*=\s*true/i);
    assert.match(sql, /indpred IS NULL/i);
    assert.match(sql, /indexprs IS NULL/i);
    assert.match(sql, /am\.amname\s*=\s*'btree'/i);
    assert.match(sql, /UNIQUE USING INDEX/i);
    assert.match(sql, /rel\.relname\s*=\s*'api_consumers'/i);
    assert.match(sql, /fk_api_usage_events_org_consumer/i);
  });

  it('declares all three Migration 012 composite FKs with ON DELETE SET NULL (credential_id) and orphan/cross-org checks', () => {
    const sql = readRepoFile(RECONCILE_SQL_REL);
    assert.match(sql, /fk_api_idempotency_keys_org_credential/);
    assert.match(sql, /fk_background_jobs_org_credential/);
    assert.match(sql, /fk_tenant_evidence_records_org_credential/);
    assert.match(sql, /ON DELETE SET NULL \(credential_id\)/i);
    assert.match(sql, /c\.organization_id IS DISTINCT FROM t\.%I/i);
    assert.match(sql, /t\.credential_id IS NOT NULL AND c\.id IS NULL/i);
    assert.match(sql, /t\.credential_id IS NOT NULL AND t\.%I IS NULL/i);
  });

  it('contains zero destructive SQL, zero ledger writes, zero grant/role changes, and zero secret/.env reads', () => {
    const cleaned = stripSqlCommentsAndPsql(readRepoFile(RECONCILE_SQL_REL));
    assert.doesNotMatch(cleaned, /\bDELETE\s+FROM\b/i);
    assert.doesNotMatch(cleaned, /\bUPDATE\s+public\./i);
    assert.doesNotMatch(cleaned, /\bDROP\s+(?:TABLE|CONSTRAINT|INDEX|COLUMN|SCHEMA)\b/i);
    assert.doesNotMatch(cleaned, /\bTRUNCATE\b/i);
    assert.doesNotMatch(cleaned, /\bINSERT\s+INTO\b/i);
    assert.doesNotMatch(cleaned, /\bCREATE\s+(?:TABLE|INDEX|UNIQUE\s+INDEX)\b/i);
    assert.doesNotMatch(cleaned, /\bCREATE\s+INDEX\s+CONCURRENTLY\b/i);
    assert.doesNotMatch(cleaned, /\bSECURITY\s+DEFINER\b/i);
    assert.doesNotMatch(cleaned, /\b(?:GRANT|REVOKE)\b/i);
    assert.doesNotMatch(cleaned, /DATABASE_URL|\.env\b/i);
    assert.doesNotMatch(cleaned, /veriq_api_gateway|veriq_api_control_plane/i);
  });

  it('is never imported or auto-executed by server.ts or run-migrations.ts', () => {
    const serverSrc = readRepoFile('server.ts');
    const runnerSrc = readRepoFile('scripts/run-migrations.ts');
    assert.doesNotMatch(serverSrc, /reconcile_011_012_tenant_constraints/i);
    assert.doesNotMatch(runnerSrc, /reconcile_011_012_tenant_constraints/i);
    assert.doesNotMatch(serverSrc, /db\/maintenance/i);
  });
});

describe('VERIQ Batch 4C.3.11-R3 — Offline Reconciliation Decision Simulation', () => {
  it('detects missing composite UNIQUE and missing 012 composite FKs, preserves legacy FKs, and is idempotent on run 2', () => {
    const state = makeBaseDriftedState();
    const run1 = simulateReconciliation(state);

    assert.ok(run1.actions.includes('add_uq:uq_api_credentials_org_id'));
    assert.ok(run1.actions.includes('add_fk_not_valid:api_idempotency_keys.fk_api_idempotency_keys_org_credential'));
    assert.ok(run1.actions.includes('add_fk_not_valid:background_jobs.fk_background_jobs_org_credential'));
    assert.ok(run1.actions.includes('add_fk_not_valid:tenant_evidence_records.fk_tenant_evidence_records_org_credential'));
    assert.ok(run1.actions.includes('validate_fk:api_idempotency_keys.fk_api_idempotency_keys_org_credential'));
    assert.ok(run1.actions.includes('validate_fk:background_jobs.fk_background_jobs_org_credential'));
    assert.ok(run1.actions.includes('validate_fk:tenant_evidence_records.fk_tenant_evidence_records_org_credential'));

    // Legacy single-column FKs preserved
    for (const legacyName of [
      'api_idempotency_keys_credential_id_fkey',
      'background_jobs_credential_id_fkey',
      'tenant_evidence_records_credential_id_fkey',
    ]) {
      assert.ok(state.constraints.some((c) => c.name === legacyName), `Legacy FK ${legacyName} must be preserved`);
    }

    // All new constraints validated
    assert.equal(state.constraints.filter((c) => c.name.startsWith('fk_') && c.validated).length, 3);

    // Idempotent second run
    const countBefore = state.constraints.length;
    const run2 = simulateReconciliation(state);
    assert.equal(state.constraints.length, countBefore, 'Second run must not duplicate constraints');
    assert.ok(run2.actions.every((a) => a.startsWith('noop')), `Expected no-ops only, got: ${run2.actions.join(', ')}`);
  });

  it('recognizes an equivalent UNIQUE constraint under a different name without duplicating it', () => {
    const state = makeBaseDriftedState();
    state.constraints.push({
      table: 'api_credentials',
      name: 'custom_alt_cred_org_id_uq',
      type: 'u',
      columns: ['organization_id', 'id'],
      validated: true,
      backingIndexValid: true,
    });

    const res = simulateReconciliation(state);
    assert.ok(res.actions.includes('noop:cred_uq:custom_alt_cred_org_id_uq'));
    assert.equal(
      state.constraints.filter((c) => c.table === 'api_credentials' && c.name === 'uq_api_credentials_org_id').length,
      0
    );
  });

  it('promotes an eligible standalone valid non-partial unique index and rejects partial or expression indexes', () => {
    // Eligible index -> promoted via USING INDEX
    const eligibleState = makeBaseDriftedState();
    eligibleState.indexes.push({
      table: 'api_credentials',
      name: 'idx_existing_valid_org_id',
      columns: ['organization_id', 'id'],
      isUnique: true,
      isValid: true,
      isReady: true,
      isLive: true,
      isPartial: false,
      isExpression: false,
      amname: 'btree',
      totalAtts: 2,
      keyAtts: 2,
      ownedByConstraint: false,
      defaultOptions: true,
    });
    const res1 = simulateReconciliation(eligibleState);
    assert.ok(res1.actions.includes('promote_index:idx_existing_valid_org_id->uq_api_credentials_org_id'));
    assert.equal(eligibleState.indexes[0].ownedByConstraint, true);

    // Partial or expression indexes -> never promoted
    for (const bad of [{ isPartial: true }, { isExpression: true }]) {
      const badState = makeBaseDriftedState();
      badState.indexes.push({
        table: 'api_credentials',
        name: 'idx_ineligible_org_id',
        columns: ['organization_id', 'id'],
        isUnique: true,
        isValid: true,
        isReady: true,
        isLive: true,
        isPartial: Boolean(bad.isPartial),
        isExpression: Boolean(bad.isExpression),
        amname: 'btree',
        totalAtts: 2,
        keyAtts: 2,
        ownedByConstraint: false,
        defaultOptions: true,
      });
      const resBad = simulateReconciliation(badState);
      assert.ok(resBad.actions.includes('add_uq:uq_api_credentials_org_id'));
      assert.equal(badState.indexes[0].ownedByConstraint, false);
    }
  });

  it('aborts fail-closed on orphaned credentials, cross-org mismatches, and missing api_consumers UNIQUE', () => {
    const orphanState = makeBaseDriftedState();
    orphanState.rows.api_idempotency_keys.push({
      id: 'idem-orphan',
      owner_organization_id: 'org-a',
      credential_id: 'cred-missing',
    });
    assert.throws(() => simulateReconciliation(orphanState), /orphan_credential:api_idempotency_keys/);

    const crossOrgState = makeBaseDriftedState();
    crossOrgState.rows.tenant_evidence_records.push({
      entry_id: 'ev-cross',
      organization_id: 'org-b',
      credential_id: 'cred-a',
    });
    assert.throws(() => simulateReconciliation(crossOrgState), /cross_org_mismatch:tenant_evidence_records/);

    const missingConsUqState = makeBaseDriftedState();
    missingConsUqState.constraints = missingConsUqState.constraints.filter(
      (c) => !(c.table === 'api_consumers' && c.name === 'uq_api_consumers_org_id')
    );
    assert.throws(() => simulateReconciliation(missingConsUqState), /api_consumers UNIQUE\(organization_id, id\) missing/);
  });

  it('verifies ON DELETE SET NULL semantics preserve organization ownership (offline SQLite relational check)', () => {
    const db = new DatabaseSync(':memory:');
    db.exec('PRAGMA foreign_keys = ON;');
    db.exec(`
      CREATE TABLE organizations (id TEXT PRIMARY KEY);
      CREATE TABLE api_credentials (id TEXT PRIMARY KEY, organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE);
      CREATE TABLE tenant_evidence_records (
        organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        entry_id TEXT NOT NULL,
        credential_id TEXT REFERENCES api_credentials(id) ON DELETE SET NULL,
        PRIMARY KEY (organization_id, entry_id)
      );
      INSERT INTO organizations VALUES ('org-a');
      INSERT INTO api_credentials VALUES ('cred-a', 'org-a');
      INSERT INTO tenant_evidence_records VALUES ('org-a', 'ev-1', 'cred-a');
      DELETE FROM api_credentials WHERE id = 'cred-a';
    `);
    const row = db.prepare('SELECT organization_id, credential_id FROM tenant_evidence_records WHERE entry_id = ?').get('ev-1') as {
      organization_id: string;
      credential_id: string | null;
    };
    assert.equal(row.organization_id, 'org-a');
    assert.equal(row.credential_id, null);
    db.close();
  });
});

describe('VERIQ Batch 4C.3.11-R3 — Migration 013/014/015 Compatibility', () => {
  it('preserves migration discovery order (001..013, 015..019) with 014 remaining reserved', () => {
    const discovered = discoverMigrations();
    assert.deepEqual(
      discovered.map((m) => m.version),
      ['001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011', '012', '013', '015', '016', '017', '018', '019']
    );
    assert.equal(discovered.some((m) => m.version === '014'), false);
    assert.ok(fs.existsSync(path.join(ROOT, 'docs/MIGRATION_014_IDEMPOTENCY_ENVIRONMENT_SPEC.md')));
  });

  it('satisfies Migration 013 composite FK targets and remains compatible with Migration 015 ownership schema', () => {
    const sql013 = readRepoFile('db/migrations/013_distributed_api_runtime_storage.sql');
    const sql015 = readRepoFile('db/migrations/015_end_user_identity_and_api_key_ownership.sql');
    const sqlReconcile = readRepoFile(RECONCILE_SQL_REL);

    assert.match(sql013, /REFERENCES public\.api_credentials\(organization_id,\s*id\)/i);
    assert.match(sql013, /REFERENCES public\.api_consumers\(organization_id,\s*id\)/i);
    assert.match(sqlReconcile, /uq_api_credentials_org_id/);
    assert.match(sqlReconcile, /organization_id IS NULL OR id IS NULL/i);
    assert.match(sqlReconcile, /GROUP BY organization_id,\s*id\s+HAVING COUNT\(\*\)\s*>\s*1/i);
    assert.match(sqlReconcile, /api_consumers/);
    assert.doesNotMatch(sqlReconcile, /owner_user_id|created_by_user_id|created_by_actor_kind|user_sessions/);
    assert.match(sql015, /'013'/);
    assert.doesNotMatch(sql015, /VALUES[\s\S]*'014'[\s\S]*AS v\(ver\)/i);
  });

  it('rejects duplicate (organization_id, id) pairs, NULL organization_id, reversed column order, and incompatible schemas', () => {
    const dupState = makeBaseDriftedState();
    dupState.rows.api_credentials.push({ id: 'cred-a', organization_id: 'org-a' });
    assert.throws(() => simulateReconciliation(dupState), /duplicate_credential_pair:api_credentials/);

    const nullOrgState = makeBaseDriftedState();
    nullOrgState.rows.api_credentials.push({ id: 'cred-null-org', organization_id: null });
    assert.throws(() => simulateReconciliation(nullOrgState), /null_credential_key:api_credentials/);

    const nullIdState = makeBaseDriftedState();
    nullIdState.rows.api_credentials.push({ id: null, organization_id: 'org-a' });
    assert.throws(() => simulateReconciliation(nullIdState), /null_credential_key:api_credentials/);

    // Reversed column order (id, organization_id) must NOT satisfy (organization_id, id)
    const reversedOrderState = makeBaseDriftedState();
    reversedOrderState.constraints.push({
      table: 'api_credentials',
      name: 'uq_wrong_order_id_org',
      type: 'u',
      columns: ['id', 'organization_id'],
      validated: true,
      backingIndexValid: true,
    });
    reversedOrderState.indexes.push({
      table: 'api_credentials',
      name: 'idx_wrong_order_id_org',
      columns: ['id', 'organization_id'],
      isUnique: true,
      isValid: true,
      isReady: true,
      isLive: true,
      isPartial: false,
      isExpression: false,
      amname: 'btree',
      totalAtts: 2,
      keyAtts: 2,
      ownedByConstraint: false,
      defaultOptions: true,
    });
    const revRes = simulateReconciliation(reversedOrderState);
    assert.ok(revRes.actions.includes('add_uq:uq_api_credentials_org_id'));
    assert.equal(reversedOrderState.indexes[0].ownedByConstraint, false);

    // Missing PK(id) fails closed
    const missingPkState = makeBaseDriftedState();
    missingPkState.constraints = missingPkState.constraints.filter(
      (c) => !(c.table === 'api_credentials' && c.type === 'p')
    );
    assert.throws(() => simulateReconciliation(missingPkState), /api_credentials PK\(id\) missing/);

    // Invalid existing UNIQUE constraint fails closed
    const invalidUqState = makeBaseDriftedState();
    invalidUqState.constraints.push({
      table: 'api_credentials',
      name: 'uq_api_credentials_org_id',
      type: 'u',
      columns: ['organization_id', 'id'],
      validated: false,
      backingIndexValid: false,
    });
    assert.throws(() => simulateReconciliation(invalidUqState), /Existing api_credentials UNIQUE\(organization_id, id\) is invalid/);

    // Name collision with incompatible constraint fails closed
    const conflictState = makeBaseDriftedState();
    conflictState.constraints.push({
      table: 'api_credentials',
      name: 'uq_api_credentials_org_id',
      type: 'u',
      columns: ['id', 'organization_id'],
      validated: true,
      backingIndexValid: true,
    });
    assert.throws(() => simulateReconciliation(conflictState), /Constraint name conflict: uq_api_credentials_org_id/);
  });

  it('models Migration 013 composite FK enforcement once (organization_id, id) exists (offline SQLite check)', () => {
    const db = new DatabaseSync(':memory:');
    db.exec('PRAGMA foreign_keys = ON;');
    db.exec(`
      CREATE TABLE organizations (id TEXT PRIMARY KEY);
      CREATE TABLE api_consumers (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        UNIQUE (organization_id, id)
      );
      CREATE TABLE api_credentials (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        UNIQUE (organization_id, id)
      );
      CREATE TABLE api_concurrency_leases (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        credential_id TEXT NOT NULL,
        FOREIGN KEY (organization_id, credential_id)
          REFERENCES api_credentials(organization_id, id) ON DELETE CASCADE
      );
      CREATE TABLE api_usage_events (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        consumer_id TEXT,
        credential_id TEXT,
        FOREIGN KEY (organization_id, consumer_id)
          REFERENCES api_consumers(organization_id, id) ON DELETE NO ACTION,
        FOREIGN KEY (organization_id, credential_id)
          REFERENCES api_credentials(organization_id, id) ON DELETE NO ACTION
      );
      INSERT INTO organizations VALUES ('org-a'), ('org-b');
      INSERT INTO api_consumers VALUES ('cons-a', 'org-a');
      INSERT INTO api_credentials VALUES ('cred-a', 'org-a');
    `);
    db.prepare('INSERT INTO api_concurrency_leases VALUES (?, ?, ?)').run('lease-1', 'org-a', 'cred-a');
    db.prepare('INSERT INTO api_usage_events VALUES (?, ?, ?, ?)').run('evt-1', 'org-a', 'cons-a', 'cred-a');
    assert.throws(() => {
      db.prepare('INSERT INTO api_concurrency_leases VALUES (?, ?, ?)').run('lease-cross', 'org-b', 'cred-a');
    });
    assert.throws(() => {
      db.prepare('INSERT INTO api_usage_events VALUES (?, ?, ?, ?)').run('evt-cross', 'org-b', 'cons-a', 'cred-a');
    });
    // SQLite lacks PG 15+ column-list ON DELETE SET NULL (credential_id); confirm 013 SQL enforces it directly
    const sql013 = readRepoFile('db/migrations/013_distributed_api_runtime_storage.sql');
    assert.match(sql013, /ON DELETE SET NULL\s*\(\s*credential_id\s*\)/i);
    assert.match(sql013, /ON DELETE SET NULL\s*\(\s*consumer_id\s*\)/i);
    // Clear usage event before deleting credential to exercise api_concurrency_leases ON DELETE CASCADE
    db.prepare('DELETE FROM api_usage_events WHERE id = ?').run('evt-1');
    db.prepare('DELETE FROM api_credentials WHERE id = ?').run('cred-a');
    const leaseCount = (db.prepare('SELECT COUNT(*) AS n FROM api_concurrency_leases').get() as { n: number }).n;
    assert.equal(leaseCount, 0);
    db.close();
  });
});
