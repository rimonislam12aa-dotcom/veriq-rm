/**
 * OFFLINE / MOCKED POSTGRESQL TESTS FOR BATCH 4C.1.
 *
 * Strictly zero live database connections. All PostgreSQL interactions run
 * against deterministic in-memory mocked adapters that verify exact SQL
 * structure, transactional rollback semantics, role boundaries, timeouts,
 * and fail-closed error handling.
 *
 * Live PostgreSQL 18 execution remains PENDING until migration 013 and
 * role grants 007 are approved and applied in an authorized environment.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import type { QueryResultRow } from 'pg';
import { createVeriqApp } from '../server.js';
import { runStaticMigrationChecks } from '../scripts/run-migrations.js';
import {
  classifyPgRuntimeError,
  createPostgresApiUsageMeterBackend,
  createPostgresTenantRateLimitBackend,
  createTenantRateLimiter,
  ServiceUnavailableError,
  SQL_ADVISORY_LOCK_RATE_LIMIT,
  SQL_CLEANUP_EXPIRED_LEASES,
  SQL_COUNT_ACTIVE_LEASES,
  SQL_INSERT_CONCURRENCY_LEASE,
  SQL_INSERT_USAGE_EVENT,
  SQL_RELEASE_CONCURRENCY_LEASE,
  SQL_UPSERT_RATE_LIMIT_BUCKET,
  type ApiUsageEvent,
  type PostgresQueryExecutor,
} from '../server/services/api/index.js';
import { generateUuidV7 } from '../server/services/idGenerator.js';

const ROOT = process.cwd();
const SECRET_PW = 'UltraSecretB4C1Pw!42';
const GENERIC_DSN = `postgresql://neondb_owner:${encodeURIComponent(SECRET_PW)}@owner.internal:5432/veriq?sslmode=verify-full`;
const CP_DSN = `postgresql://veriq_api_control_plane:${encodeURIComponent(SECRET_PW)}@cp.internal:5432/veriq?sslmode=verify-full`;
const GW_DSN = `postgresql://veriq_api_gateway:${encodeURIComponent(SECRET_PW)}@gw.internal:5432/veriq?sslmode=verify-full`;

interface BucketRow {
  organization_id: string;
  environment: string;
  bucket_key: string;
  window_kind: string;
  window_start: string;
  window_end: string;
  request_count: number;
}

interface LeaseRow {
  id: string;
  organization_id: string;
  environment: string;
  credential_id: string;
  lease_owner: string | null;
  expires_at: string;
  created_at: string;
}

interface UsageRow {
  id: string;
  organization_id: string;
  environment: string;
  consumer_id: string | null;
  credential_id: string | null;
  event_idempotency_key: string;
  endpoint: string;
  http_method: string;
  status_code: number;
  duration_ms: number;
  units: number;
  request_metadata: Record<string, unknown>;
  created_at: string;
}

/**
 * Stateful mocked PostgreSQL adapter supporting real transaction rollback,
 * advisory serialization, bounded expired-lease cleanup, conditional upsert,
 * and idempotent usage inserts.
 */
function createMockPostgresRuntimeAdapter(options?: {
  currentUser?: string;
  sessionUser?: string;
  queryDelayMs?: number;
  failWith?: unknown;
  failReleaseWith?: unknown;
}): PostgresQueryExecutor & {
  buckets: BucketRow[];
  leases: LeaseRow[];
  usageEvents: UsageRow[];
  executedSql: Array<{ sql: string; params: unknown[] }>;
  rolledBackCount: number;
  committedCount: number;
} {
  let buckets: BucketRow[] = [];
  let leases: LeaseRow[] = [];
  let usageEvents: UsageRow[] = [];
  const executedSql: Array<{ sql: string; params: unknown[] }> = [];
  let rolledBackCount = 0;
  let committedCount = 0;

  const liveState = {
    get buckets() {
      return buckets;
    },
    set buckets(val: BucketRow[]) {
      buckets = val;
    },
    get leases() {
      return leases;
    },
    set leases(val: LeaseRow[]) {
      leases = val;
    },
    get usageEvents() {
      return usageEvents;
    },
    set usageEvents(val: UsageRow[]) {
      usageEvents = val;
    },
  };

  // Serialize mock transactions to mirror pg_advisory_xact_lock per-tenant ordering
  let txQueue: Promise<void> = Promise.resolve();

  const runQuery = async <T extends QueryResultRow = Record<string, unknown>>(
    sql: string,
    params: unknown[] = [],
    state: { buckets: BucketRow[]; leases: LeaseRow[]; usageEvents: UsageRow[] }
  ): Promise<{ rows: T[]; rowCount: number }> => {
    executedSql.push({ sql, params });
    if (options?.queryDelayMs) {
      await new Promise((r) => setTimeout(r, options.queryDelayMs));
    }
    if (
      options?.failReleaseWith &&
      sql.includes('DELETE FROM public.api_concurrency_leases') &&
      sql.includes('WHERE id = $1::uuid')
    ) {
      throw options.failReleaseWith;
    }
    if (options?.failWith && !sql.includes('current_user')) {
      throw options.failWith;
    }

    if (sql.includes('SELECT current_user AS current_user')) {
      const cu = options?.currentUser ?? 'veriq_api_gateway';
      const su = options?.sessionUser ?? cu;
      return { rows: [{ current_user: cu, session_user: su } as unknown as T], rowCount: 1 };
    }

    if (sql.trim() === 'SELECT 1 AS ok;') {
      return { rows: [{ ok: 1 } as unknown as T], rowCount: 1 };
    }

    if (/^SET LOCAL\s+(?:statement_timeout|lock_timeout)\s*=\s*\d+;$/i.test(sql.trim())) {
      return { rows: [], rowCount: 0 };
    }

    if (sql.includes('pg_advisory_xact_lock')) {
      return { rows: [], rowCount: 0 };
    }

    if (sql === SQL_CLEANUP_EXPIRED_LEASES) {
      const [orgId, env, limit] = params as [string, string, number];
      const nowMs = Date.now();
      const expired = state.leases
        .filter(
          (l) =>
            l.organization_id === orgId &&
            l.environment === env &&
            Date.parse(l.expires_at) <= nowMs
        )
        .sort((a, b) => Date.parse(a.expires_at) - Date.parse(b.expires_at))
        .slice(0, limit);
      const removeIds = new Set(expired.map((l) => l.id));
      state.leases = state.leases.filter((l) => !removeIds.has(l.id));
      return { rows: [], rowCount: removeIds.size };
    }

    if (sql === SQL_COUNT_ACTIVE_LEASES) {
      const [orgId, env] = params as [string, string];
      const nowMs = Date.now();
      const active = state.leases.filter(
        (l) =>
          l.organization_id === orgId &&
          l.environment === env &&
          Date.parse(l.expires_at) > nowMs
      ).length;
      return { rows: [{ active_count: active } as unknown as T], rowCount: 1 };
    }

    if (sql === SQL_UPSERT_RATE_LIMIT_BUCKET) {
      const [orgId, env, bucketKey, windowKind, startIso, endIso, _nowIso, limit] = params as [
        string,
        string,
        string,
        string,
        string,
        string,
        string,
        number,
      ];
      const existing = state.buckets.find(
        (b) =>
          b.organization_id === orgId &&
          b.environment === env &&
          b.bucket_key === bucketKey &&
          b.window_start === startIso
      );
      if (!existing) {
        const created: BucketRow = {
          organization_id: orgId,
          environment: env,
          bucket_key: bucketKey,
          window_kind: windowKind,
          window_start: startIso,
          window_end: endIso,
          request_count: 1,
        };
        state.buckets.push(created);
        return {
          rows: [
            {
              request_count: 1,
              window_start: startIso,
              window_end: endIso,
            } as unknown as T,
          ],
          rowCount: 1,
        };
      }
      if (existing.request_count >= limit) {
        return { rows: [], rowCount: 0 };
      }
      existing.request_count += 1;
      return {
        rows: [
          {
            request_count: existing.request_count,
            window_start: existing.window_start,
            window_end: existing.window_end,
          } as unknown as T,
        ],
        rowCount: 1,
      };
    }

    if (sql === SQL_INSERT_CONCURRENCY_LEASE) {
      const [id, orgId, env, credId, leaseOwner, leaseTtlMs] = params as [
        string,
        string,
        string,
        string,
        string | null,
        number,
      ];
      const nowMs = Date.now();
      state.leases.push({
        id,
        organization_id: orgId,
        environment: env,
        credential_id: credId,
        lease_owner: leaseOwner,
        expires_at: new Date(nowMs + leaseTtlMs).toISOString(),
        created_at: new Date(nowMs).toISOString(),
      });
      return { rows: [], rowCount: 1 };
    }

    if (sql === SQL_RELEASE_CONCURRENCY_LEASE) {
      const [id, orgId, env] = params as [string, string, string];
      const before = state.leases.length;
      state.leases = state.leases.filter(
        (l) => !(l.id === id && l.organization_id === orgId && l.environment === env)
      );
      return { rows: [], rowCount: before - state.leases.length };
    }

    if (sql === SQL_INSERT_USAGE_EVENT) {
      const [
        id,
        orgId,
        env,
        consumerId,
        credId,
        idemKey,
        endpoint,
        method,
        statusCode,
        durationMs,
        units,
        metaJson,
        createdAt,
      ] = params as [
        string,
        string,
        string,
        string | null,
        string | null,
        string,
        string,
        string,
        number,
        number,
        number,
        string,
        string,
      ];
      const dup = state.usageEvents.some(
        (u) =>
          u.organization_id === orgId &&
          u.environment === env &&
          u.event_idempotency_key === idemKey
      );
      if (dup) {
        return { rows: [], rowCount: 0 };
      }
      state.usageEvents.push({
        id,
        organization_id: orgId,
        environment: env,
        consumer_id: consumerId,
        credential_id: credId,
        event_idempotency_key: idemKey,
        endpoint,
        http_method: method,
        status_code: statusCode,
        duration_ms: durationMs,
        units,
        request_metadata: JSON.parse(metaJson) as Record<string, unknown>,
        created_at: createdAt,
      });
      return { rows: [{ id } as unknown as T], rowCount: 1 };
    }

    if (sql.includes('FROM public.api_usage_events') && sql.includes('GROUP BY endpoint')) {
      const [orgId, env] = params as [string, string | undefined];
      const filtered = state.usageEvents.filter(
        (u) => u.organization_id === orgId && (!env || u.environment === env)
      );
      const map = new Map<
        string,
        { requests: number; units: number; errors: number; last: string }
      >();
      for (const u of filtered) {
        const cur = map.get(u.endpoint) ?? {
          requests: 0,
          units: 0,
          errors: 0,
          last: u.created_at,
        };
        cur.requests += 1;
        cur.units += u.units;
        if (u.status_code >= 400) cur.errors += 1;
        if (u.created_at > cur.last) cur.last = u.created_at;
        map.set(u.endpoint, cur);
      }
      const rows = [...map.entries()].map(([endpoint, v]) => ({
        endpoint,
        requests: v.requests,
        units: v.units,
        errors: v.errors,
        last_request_at: v.last,
      }));
      return { rows: rows as unknown as T[], rowCount: rows.length };
    }

    if (sql.includes('FROM public.api_usage_events') && sql.includes('GROUP BY credential_id')) {
      const [orgId, env] = params as [string, string | undefined];
      const filtered = state.usageEvents.filter(
        (u) =>
          u.organization_id === orgId &&
          (!env || u.environment === env) &&
          u.credential_id !== null
      );
      const map = new Map<string, { requests: number; units: number; errors: number }>();
      for (const u of filtered) {
        const cid = u.credential_id!;
        const cur = map.get(cid) ?? { requests: 0, units: 0, errors: 0 };
        cur.requests += 1;
        cur.units += u.units;
        if (u.status_code >= 400) cur.errors += 1;
        map.set(cid, cur);
      }
      const rows = [...map.entries()].map(([credential_id, v]) => ({
        credential_id,
        ...v,
      }));
      return { rows: rows as unknown as T[], rowCount: rows.length };
    }

    if (sql.includes('DELETE FROM public.api_rate_limit_buckets')) {
      const nowMs = Date.now();
      if (params.length === 1) {
        const [limit] = params as [number];
        const expired = state.buckets
          .filter((b) => Date.parse(b.window_end) <= nowMs)
          .slice(0, limit);
        const dropSet = new Set(expired);
        state.buckets = state.buckets.filter((b) => !dropSet.has(b));
        return { rows: [], rowCount: expired.length };
      }
      const [orgId, env, limit] = params as [string, string, number];
      const expired = state.buckets
        .filter(
          (b) =>
            b.organization_id === orgId &&
            b.environment === env &&
            Date.parse(b.window_end) <= nowMs
        )
        .slice(0, limit);
      const dropSet = new Set(expired);
      state.buckets = state.buckets.filter((b) => !dropSet.has(b));
      return { rows: [], rowCount: expired.length };
    }

    throw new Error(`Unexpected SQL in mock adapter: ${sql}`);
  };

  return {
    get buckets() {
      return buckets;
    },
    get leases() {
      return leases;
    },
    get usageEvents() {
      return usageEvents;
    },
    executedSql,
    get rolledBackCount() {
      return rolledBackCount;
    },
    get committedCount() {
      return committedCount;
    },
    query(sql, params) {
      return runQuery(sql, params, liveState);
    },
    async transaction(callback) {
      let releaseLock!: () => void;
      const prev = txQueue;
      txQueue = new Promise<void>((resolve) => {
        releaseLock = resolve;
      });
      await prev;
      const snapshot = {
        buckets: buckets.map((b) => ({ ...b })),
        leases: leases.map((l) => ({ ...l })),
        usageEvents: usageEvents.map((u) => ({ ...u })),
      };
      try {
        const result = await callback({
          query: (sql, params) => runQuery(sql, params, snapshot),
        });
        buckets = snapshot.buckets;
        leases = snapshot.leases;
        usageEvents = snapshot.usageEvents;
        committedCount += 1;
        return result;
      } catch (err) {
        rolledBackCount += 1;
        throw err;
      } finally {
        releaseLock();
      }
    },
  };
}

test('static validation: migration 013 passes all structural, prerequisite, FK, and least-privilege checks', () => {
  const relPath = 'db/migrations/013_distributed_api_runtime_storage.sql';
  const fullPath = path.join(ROOT, relPath);
  const sql = fs.readFileSync(fullPath, 'utf8');

  const [check] = runStaticMigrationChecks([
    { version: '013', filename: '013_distributed_api_runtime_storage.sql', fullPath },
  ]);
  assert.equal(check.passed, true, `Static issues: ${check.issues.join('; ')}`);

  // Advisory lock must precede version check
  const lockIdx = sql.indexOf("pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0))");
  const versionIdx = sql.indexOf("IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '013')");
  assert.ok(lockIdx > 0 && versionIdx > lockIdx);

  // Prerequisites 001..012
  for (let i = 1; i <= 12; i += 1) {
    const v = String(i).padStart(3, '0');
    assert.match(sql, new RegExp(`'${v}'`), `013 must verify prerequisite ${v}`);
  }

  // Exact three required tables and constraints
  assert.match(sql, /CREATE TABLE IF NOT EXISTS public\.api_rate_limit_buckets/i);
  assert.match(sql, /UNIQUE\s*\(\s*organization_id,\s*environment,\s*bucket_key,\s*window_start\s*\)/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS public\.api_concurrency_leases/i);
  assert.match(sql, /REFERENCES public\.api_credentials\s*\(\s*organization_id,\s*id\s*\)\s*ON DELETE CASCADE/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS public\.api_usage_events/i);
  assert.match(sql, /UNIQUE\s*\(\s*organization_id,\s*environment,\s*event_idempotency_key\s*\)/i);
  assert.match(sql, /ON DELETE SET NULL\s*\(\s*consumer_id\s*\)/i);
  assert.match(sql, /ON DELETE SET NULL\s*\(\s*credential_id\s*\)/i);

  // Usage events must be append-only for veriq_api_gateway
  assert.match(
    sql,
    /GRANT SELECT, INSERT ON TABLE public\.api_usage_events TO veriq_api_gateway/i
  );
  assert.doesNotMatch(
    sql,
    /GRANT[^;]*(?:UPDATE|DELETE|TRUNCATE)[^;]*public\.api_usage_events/i
  );
  assert.doesNotMatch(sql, /GRANT[^;]*TRUNCATE/i);
  assert.match(sql, /REVOKE ALL ON TABLE %s FROM PUBLIC/i);
});

test('static validation: role grant 007 enforces additive least-privilege boundaries with zero escalation', () => {
  const sql = fs.readFileSync(
    path.join(ROOT, 'db/roles/007_api_distributed_runtime_grants.sql'),
    'utf8'
  );

  // Strip SQL comments before checking for forbidden DDL/grant statements
  const nonCommentSql = sql.replace(/--.*$/gm, '');
  assert.doesNotMatch(nonCommentSql, /\b(?:CREATE|ALTER)\s+ROLE\b/i);
  assert.doesNotMatch(nonCommentSql, /\bPASSWORD\b/i);
  assert.doesNotMatch(nonCommentSql, /^\s*GRANT\s+[^;]*\bTRUNCATE\b/im);
  assert.doesNotMatch(nonCommentSql, /^\s*TRUNCATE\b/im);

  // Must prevent PUBLIC escalation and verify gateway role flags + membership + ownership
  assert.match(sql, /REVOKE CREATE ON SCHEMA public FROM PUBLIC;/i);
  assert.match(sql, /pg_auth_members/i);
  assert.match(sql, /rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit/i);

  // Exact granted scope
  assert.match(
    sql,
    /GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE\s+public\.api_rate_limit_buckets,\s+public\.api_concurrency_leases\s+TO veriq_api_gateway;/is
  );
  assert.match(
    sql,
    /GRANT SELECT, INSERT ON TABLE\s+public\.api_usage_events\s+TO veriq_api_gateway;/is
  );
  assert.doesNotMatch(
    nonCommentSql,
    /^\s*GRANT\s+[^;]*(?:UPDATE|DELETE|TRUNCATE)[^;]*public\.api_usage_events/im
  );
  assert.doesNotMatch(
    nonCommentSql,
    /^\s*GRANT\s+[^;]*public\.(?:organizations|api_consumers|api_credentials)/im
  );
  assert.match(sql, /control-plane privilege expansion detected/i);
});

test('atomic rate-limit SQL, concurrency serialization, rollback on burst rejection, and idempotent lease release', async () => {
  const mock = createMockPostgresRuntimeAdapter();
  const backendA = createPostgresTenantRateLimitBackend({
    adapter: mock,
    leaseOwner: 'instance-a',
  });
  const backendB = createPostgresTenantRateLimitBackend({
    adapter: mock,
    leaseOwner: 'instance-b',
  });

  const orgId = generateUuidV7();
  const cred1 = generateUuidV7();
  const cred2 = generateUuidV7();
  const now = Date.UTC(2026, 6, 1, 10, 0, 15);
  const limits = { rpm: 10, burst: 2, concurrency: 2, dailyQuota: 50 };

  // 4 concurrent acquisitions across 2 instances -> concurrency cap of 2 enforced atomically
  const concurrent = await Promise.all([
    backendA.checkAndAcquire(`${orgId}:live`, limits, now, {
      organizationId: orgId,
      environment: 'live',
      credentialId: cred1,
      credentialRpmLimit: 5,
    }),
    backendB.checkAndAcquire(`${orgId}:live`, limits, now, {
      organizationId: orgId,
      environment: 'live',
      credentialId: cred1,
      credentialRpmLimit: 5,
    }),
    backendA.checkAndAcquire(`${orgId}:live`, limits, now, {
      organizationId: orgId,
      environment: 'live',
      credentialId: cred2,
      credentialRpmLimit: 5,
    }),
    backendB.checkAndAcquire(`${orgId}:live`, limits, now, {
      organizationId: orgId,
      environment: 'live',
      credentialId: cred2,
      credentialRpmLimit: 5,
    }),
  ]);

  const allowed = concurrent.filter((d) => d.allowed);
  const rejected = concurrent.filter((d) => !d.allowed);
  assert.equal(allowed.length, 2);
  assert.equal(rejected.length, 2);
  assert.ok(rejected.every((d) => d.reason === 'concurrency_exceeded'));
  assert.equal(mock.leases.length, 2);
  assert.equal(mock.committedCount, 2);
  assert.equal(mock.rolledBackCount, 2);

  // Verify SQL advisory lock, bounded lease cleanup, and atomic upsert were issued
  assert.ok(mock.executedSql.some((q) => q.sql === SQL_ADVISORY_LOCK_RATE_LIMIT));
  assert.ok(mock.executedSql.some((q) => q.sql === SQL_CLEANUP_EXPIRED_LEASES));
  assert.ok(mock.executedSql.some((q) => q.sql === SQL_UPSERT_RATE_LIMIT_BUCKET));

  // Idempotent double release issues only one tenant-scoped DELETE
  const releaseDeletesBefore = mock.executedSql.filter(
    (q) => q.sql === SQL_RELEASE_CONCURRENCY_LEASE
  ).length;
  allowed[0].release();
  allowed[0].release();
  await new Promise((r) => setTimeout(r, 10));
  const releaseDeletesAfter = mock.executedSql.filter(
    (q) => q.sql === SQL_RELEASE_CONCURRENCY_LEASE
  ).length;
  assert.equal(releaseDeletesAfter - releaseDeletesBefore, 1);
  assert.equal(mock.leases.length, 1);

  // Third request hits burst=2 and rolls back daily/rpm increments atomically (no phantom burn!)
  const rpmBefore = mock.buckets.find((b) => b.window_kind === 'rpm')?.request_count ?? 0;
  const dailyBefore = mock.buckets.find((b) => b.window_kind === 'daily')?.request_count ?? 0;
  const burstRejected = await backendA.checkAndAcquire(`${orgId}:live`, limits, now, {
    organizationId: orgId,
    environment: 'live',
    credentialId: cred2,
  });
  assert.equal(burstRejected.allowed, false);
  assert.equal(burstRejected.reason, 'burst_exceeded');
  assert.equal(mock.buckets.find((b) => b.window_kind === 'rpm')?.request_count, rpmBefore);
  assert.equal(mock.buckets.find((b) => b.window_kind === 'daily')?.request_count, dailyBefore);

  // Release remaining lease cleanly
  allowed[1].release();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(mock.leases.length, 0);
});

test('expired lease cleanup is bounded and strictly isolated per tenant and environment', async () => {
  const mock = createMockPostgresRuntimeAdapter();
  const backend = createPostgresTenantRateLimitBackend({
    adapter: mock,
    expiredLeaseCleanupLimit: 2,
  });

  const orgA = generateUuidV7();
  const orgB = generateUuidV7();
  const credA = generateUuidV7();
  const credB = generateUuidV7();
  const now = Date.UTC(2026, 6, 1, 12, 0, 0);

  // Seed 2 expired leases for orgA:live, 1 expired lease for orgA:test, 1 expired lease for orgB:live
  mock.leases.push(
    {
      id: generateUuidV7(),
      organization_id: orgA,
      environment: 'live',
      credential_id: credA,
      lease_owner: 'old-a1',
      expires_at: new Date(now - 5_000).toISOString(),
      created_at: new Date(now - 35_000).toISOString(),
    },
    {
      id: generateUuidV7(),
      organization_id: orgA,
      environment: 'live',
      credential_id: credA,
      lease_owner: 'old-a2',
      expires_at: new Date(now - 4_000).toISOString(),
      created_at: new Date(now - 34_000).toISOString(),
    },
    {
      id: generateUuidV7(),
      organization_id: orgA,
      environment: 'test',
      credential_id: credA,
      lease_owner: 'old-at',
      expires_at: new Date(now - 4_000).toISOString(),
      created_at: new Date(now - 34_000).toISOString(),
    },
    {
      id: generateUuidV7(),
      organization_id: orgB,
      environment: 'live',
      credential_id: credB,
      lease_owner: 'old-b1',
      expires_at: new Date(now - 4_000).toISOString(),
      created_at: new Date(now - 34_000).toISOString(),
    }
  );

  // orgA:live concurrency=1 succeeds because its 2 expired leases were cleaned up
  const decision = await backend.checkAndAcquire(
    `${orgA}:live`,
    { rpm: 5, burst: 5, concurrency: 1, dailyQuota: 10 },
    now,
    { organizationId: orgA, environment: 'live', credentialId: credA }
  );
  assert.equal(decision.allowed, true);
  // orgA:test and orgB:live expired leases MUST remain untouched by orgA:live cleanup
  assert.equal(
    mock.leases.filter((l) => l.organization_id === orgA && l.environment === 'test').length,
    1
  );
  assert.equal(
    mock.leases.filter((l) => l.organization_id === orgB && l.environment === 'live').length,
    1
  );
  decision.release();
});

test('usage events deduplicate idempotently, isolate tenants/envs, attribute credentials, and sanitize metadata', async () => {
  const mock = createMockPostgresRuntimeAdapter();
  const usageBackend = createPostgresApiUsageMeterBackend({ adapter: mock });

  const orgA = generateUuidV7();
  const orgB = generateUuidV7();
  const conA = generateUuidV7();
  const cred1 = generateUuidV7();
  const cred2 = generateUuidV7();
  const ts = new Date(Date.UTC(2026, 6, 1, 13, 0, 0)).toISOString();

  const evBase: ApiUsageEvent = {
    eventIdempotencyKey: 'idem-evt-001',
    organizationId: orgA,
    consumerId: conA,
    credentialId: cred1,
    environment: 'live',
    endpoint: `/api/v1/evidence/${generateUuidV7()}?token=should-be-stripped`,
    method: 'post',
    statusCode: 200,
    units: 2,
    durationMs: 55,
    timestamp: ts,
  };

  await usageBackend.record(evBase);
  // Duplicate retry must be suppressed by ON CONFLICT DO NOTHING
  await usageBackend.record(evBase);
  // Second credential in same org:live
  await usageBackend.record({
    ...evBase,
    eventIdempotencyKey: 'idem-evt-002',
    credentialId: cred2,
    endpoint: '/api/v1/workflow/investigate',
    statusCode: 502,
    units: 1,
  });
  // Different environment (orgA:test) & different org (orgB:live)
  await usageBackend.record({
    ...evBase,
    eventIdempotencyKey: 'idem-evt-001', // same key allowed in test env!
    environment: 'test',
    units: 5,
  });
  await usageBackend.record({
    ...evBase,
    organizationId: orgB,
    eventIdempotencyKey: 'idem-evt-001', // same key allowed in orgB!
    units: 9,
  });

  assert.equal(mock.usageEvents.length, 4);
  const storedJson = JSON.stringify(mock.usageEvents);
  assert.ok(!storedJson.includes('should-be-stripped'), 'Query string tokens must be stripped');

  const orgALiveSummary = await usageBackend.getSummary(orgA, 'live');
  assert.equal(orgALiveSummary.totalRequests, 2);
  assert.equal(orgALiveSummary.totalUnits, 3);
  assert.equal(orgALiveSummary.errorCount, 1);
  assert.equal(orgALiveSummary.billingStatus, 'PENDING');
  assert.equal(orgALiveSummary.byEndpoint['/api/v1/evidence/:id']?.units, 2);
  assert.equal(orgALiveSummary.byCredential?.[cred1]?.units, 2);
  assert.equal(orgALiveSummary.byCredential?.[cred2]?.errors, 1);

  const orgBSummary = await usageBackend.getSummary(orgB, 'live');
  assert.equal(orgBSummary.totalRequests, 1);
  assert.equal(orgBSummary.totalUnits, 9);
});

test('query timeout, database unavailable, permission denied, and role mismatch fail closed with safe health reports', async () => {
  const orgId = generateUuidV7();
  const credId = generateUuidV7();
  const limits = { rpm: 5, burst: 5, concurrency: 2, dailyQuota: 10 };
  const ctx = { organizationId: orgId, environment: 'live' as const, credentialId: credId };

  // 1. Query timeout
  const slowBackend = createPostgresTenantRateLimitBackend({
    adapter: createMockPostgresRuntimeAdapter({ queryDelayMs: 120 }),
    queryTimeoutMs: 30,
  });
  await assert.rejects(
    () => slowBackend.checkAndAcquire(`${orgId}:live`, limits, Date.now(), ctx),
    (err: unknown) => {
      assert.ok(err instanceof ServiceUnavailableError);
      assert.equal(err.code, 'API_RATE_LIMIT_BACKEND_TIMEOUT');
      return true;
    }
  );
  const timeoutHealth = await slowBackend.getDetailedHealth();
  assert.equal(timeoutHealth.healthy, false);
  assert.equal(timeoutHealth.dbStatus, 'timeout');
  assert.equal(timeoutHealth.errorCategory, 'timeout');

  // 2. Database unavailable (must never leak DSN/password)
  const downErr = Object.assign(new Error(`connect ECONNREFUSED ${GW_DSN}`), {
    code: 'ECONNREFUSED',
  });
  const downBackend = createPostgresTenantRateLimitBackend({
    adapter: createMockPostgresRuntimeAdapter({ failWith: downErr }),
  });
  await assert.rejects(
    () => downBackend.checkAndAcquire(`${orgId}:live`, limits, Date.now(), ctx),
    (err: unknown) => {
      assert.ok(err instanceof ServiceUnavailableError);
      assert.equal(err.code, 'API_RATE_LIMIT_BACKEND_UNAVAILABLE');
      assert.ok(!err.message.includes(SECRET_PW));
      return true;
    }
  );
  const downHealth = await downBackend.getDetailedHealth();
  assert.equal(downHealth.healthy, false);
  assert.equal(downHealth.errorCategory, 'connection_unavailable');
  assert.ok(!JSON.stringify(downHealth).includes(SECRET_PW));

  // 3. Forbidden database role rejected by gateway role verification
  const badRoleBackend = createPostgresTenantRateLimitBackend({
    adapter: createMockPostgresRuntimeAdapter({ currentUser: 'neondb_owner' }),
    enforceGatewayRoleVerification: true,
  });
  const badRoleHealth = await badRoleBackend.getDetailedHealth();
  assert.equal(badRoleHealth.healthy, false);
  assert.equal(badRoleHealth.dbStatus, 'role_mismatch');
  assert.equal(badRoleHealth.errorCategory, 'role_mismatch');

  // 4. Error classifier maps SQLSTATEs safely
  assert.equal(classifyPgRuntimeError({ code: '42501' }).category, 'permission_denied');
  assert.equal(classifyPgRuntimeError({ code: '42P01' }).category, 'schema_missing');
  assert.equal(classifyPgRuntimeError({ code: '57014' }).category, 'timeout');
  assert.equal(classifyPgRuntimeError({ code: '08006' }).category, 'connection_unavailable');
});

test('strict role separation: DATABASE_URL and control-plane DSN never satisfy gateway backend, and production fails closed', async () => {
  const envWithoutGateway = (): NodeJS.ProcessEnv => ({
    NODE_ENV: 'production',
    VERIQ_STORAGE_BACKEND: 'postgres',
    DATABASE_URL: GENERIC_DSN,
    VERIQ_API_CONTROL_PLANE_DATABASE_URL: CP_DSN,
    JWT_SECRET: 'b4c1-jwt-secret-must-be-at-least-32-chars-long!!',
    ADMIN_USERNAME: 'veriq-admin',
    ADMIN_PASSWORD_HASH: `scrypt$${'aa'.repeat(16)}$${'bb'.repeat(32)}`,
    VERIQ_API_KEY_PEPPER: 'b4c1-pepper-must-be-at-least-32-characters-long!',
  });

  const pgBackend = createPostgresTenantRateLimitBackend({ getEnv: envWithoutGateway });
  assert.equal(pgBackend.isConfigured(), false);
  assert.equal(pgBackend.getBackendInfo().distributed, false);
  assert.equal(pgBackend.getBackendInfo().distributedEnforcementStatus, 'PENDING_SHARED_BACKEND');

  const health = await pgBackend.getDetailedHealth();
  assert.equal(health.configured, false);
  assert.equal(health.healthy, false);
  assert.equal(health.dbStatus, 'unconfigured');
  assert.equal(health.errorCategory, 'not_configured');

  const limiter = createTenantRateLimiter({ backend: pgBackend, getEnv: envWithoutGateway });
  await assert.rejects(
    () =>
      limiter.checkAndAcquireAsync({
        organizationId: generateUuidV7(),
        organizationSlug: 'prod-org',
        organizationName: 'Prod Org',
        planTier: 'enterprise',
        consumerId: generateUuidV7(),
        consumerName: 'prod-consumer',
        credentialId: generateUuidV7(),
        environment: 'live',
        publicKeyId: 'PRODKEY12345',
        keyPrefix: 'veriq_live_PRODKEY12345',
        scopes: ['evidence:verify'],
        rateLimitRpm: 60,
        burstLimit: 15,
        concurrencyLimit: 5,
        dailyQuota: 1000,
        monthlyUnitQuota: 30000,
      }),
    (err: unknown) => {
      assert.ok(err instanceof ServiceUnavailableError);
      assert.equal(err.statusCode, 503);
      assert.equal(err.code, 'API_RATE_LIMIT_BACKEND_UNAVAILABLE');
      return true;
    }
  );

  // createVeriqApp with only generic postgresAdapter / controlPlaneAdapter must NOT bind them to rate limiter / usage meter
  const fakeGenericAdapter = createMockPostgresRuntimeAdapter() as never;
  const { tenantRateLimiter, usageMeter } = await createVeriqApp({
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    postgresAdapter: fakeGenericAdapter,
    apiControlPlanePostgresAdapter: fakeGenericAdapter,
    getEnv: () => ({
      ...envWithoutGateway(),
      NODE_ENV: 'test',
      VERIQ_STORAGE_BACKEND: 'postgres',
    }),
  });
  assert.equal(tenantRateLimiter.getBackendInfo().kind, 'memory');
  assert.equal(tenantRateLimiter.getBackendInfo().distributed, false);
  assert.equal(usageMeter.getBackendInfo().kind, 'memory');
});

test('throwing release error is safely swallowed and never crashes response cleanup', async () => {
  const mock = createMockPostgresRuntimeAdapter({
    failReleaseWith: new Error(`release failed ${GW_DSN}`),
  });
  const backend = createPostgresTenantRateLimitBackend({ adapter: mock });
  const decision = await backend.checkAndAcquire(
    `${generateUuidV7()}:live`,
    { rpm: 5, burst: 5, concurrency: 2, dailyQuota: 10 },
    Date.UTC(2026, 6, 1, 16, 0, 0),
    { organizationId: generateUuidV7(), environment: 'live', credentialId: generateUuidV7() }
  );
  assert.equal(decision.allowed, true);
  assert.doesNotThrow(() => decision.release());
  await new Promise((r) => setTimeout(r, 10));
});
