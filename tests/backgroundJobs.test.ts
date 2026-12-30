import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';
import { createVeriqApp } from '../server.js';
import { HistoryPostgresStore, HistorySqliteStore } from '../server/historyStore.js';
import type { PostgresNodeAdapter } from '../server/postgresAdapter.js';
import { generateUuidV7, isValidUuid } from '../server/services/idGenerator.js';
import {
  assertValidJobTransition,
  computeJobRequestHash,
  computeRetryBackoffMs,
  isValidJobTransition,
  JobLifecycleError,
  normalizeIdempotencyKey,
  normalizeMaxAttempts,
  sanitizeJobError,
  validateJobPayload,
} from '../server/services/jobLifecycle.js';
import {
  InProcessBackgroundJobQueue,
  PostgresBackgroundJobStore,
  SqliteBackgroundJobStore,
} from '../server/services/jobQueue.js';
import {
  createBackgroundJobService,
  type JobAuditEvent,
} from '../server/services/jobService.js';
import {
  createSessionLifecycleService,
  HISTORY_SESSION_COOKIE_NAME,
} from '../server/services/sessionLifecycle.js';
import type { InvestigationReport, WebSearchResponse } from '../src/types/veriq.js';

function makeEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'test',
    VERIQ_STORAGE_BACKEND: 'sqlite',
    VERIQ_SQLITE_PATH: ':memory:',
    HISTORY_SESSION_TTL_HOURS: '24',
    HISTORY_SESSION_MAX_LIFETIME_DAYS: '30',
    ...overrides,
  };
}

function isUuidV7(val: unknown): boolean {
  return (
    isValidUuid(val) &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(String(val))
  );
}

function extractCookieToken(setCookieHeaders: string[]): string | null {
  for (const header of setCookieHeaders) {
    const match = header.match(new RegExp(`^${HISTORY_SESSION_COOKIE_NAME}=([^;]+)`));
    if (match && !header.includes('Max-Age=0')) {
      return decodeURIComponent(match[1]);
    }
  }
  return null;
}

async function startTestServer(app: unknown) {
  const server = http.createServer(app as http.RequestListener);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as { port: number };
  return { server, baseUrl: `http://127.0.0.1:${address.port}` };
}

async function httpRequest(
  baseUrl: string,
  method: string,
  routePath: string,
  options?: {
    cookieToken?: string | null;
    body?: unknown;
    includeCsrf?: boolean;
    contentType?: string | null;
    extraHeaders?: Record<string, string>;
  }
): Promise<{
  status: number;
  headers: http.IncomingHttpHeaders;
  setCookies: string[];
  body: Record<string, unknown>;
}> {
  const headers: Record<string, string> = {
    Origin: baseUrl,
    ...(options?.extraHeaders ?? {}),
  };
  if (options?.includeCsrf ?? (method === 'POST' || method === 'DELETE')) {
    headers['X-Requested-With'] = 'VERIQ-Client';
  }
  if (options?.cookieToken) {
    headers.Cookie = `${HISTORY_SESSION_COOKIE_NAME}=${encodeURIComponent(options.cookieToken)}`;
  }
  const hasBody = options?.body !== undefined;
  const payload =
    typeof options?.body === 'string'
      ? options.body
      : hasBody
        ? JSON.stringify(options.body)
        : undefined;
  if (options?.contentType !== null && hasBody) {
    headers['Content-Type'] = options?.contentType ?? 'application/json';
  }

  const res = await fetch(`${baseUrl}${routePath}`, {
    method,
    headers,
    body: payload,
  });

  const setCookies =
    typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
  const rawText = await res.text();
  let parsed: Record<string, unknown> = {};
  try {
    parsed = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {};
  } catch {
    parsed = { rawText };
  }

  return {
    status: res.status,
    headers: Object.fromEntries(res.headers.entries()),
    setCookies,
    body: parsed,
  };
}

function makeSearchResponse(query: string, id = generateUuidV7()): WebSearchResponse {
  return {
    id,
    query,
    detectedLanguage: 'en',
    responseLanguage: 'en',
    createdAt: new Date().toISOString(),
    searchQueriesExecuted: [query],
    overview: 'Empirically verified overview.',
    keyTakeaways: ['Primary institutional source supports baseline measurements.'],
    sources: [
      {
        id: 'S1',
        originalTitle: 'Primary Institutional Release',
        url: 'https://www.worldbank.org/en/topic/energy',
        domain: 'worldbank.org',
        category: 'International Organization',
        publicationDate: '2026',
        snippet: 'Verified measurement summary.',
        relevanceNote: 'Official indicator data',
      },
    ],
  };
}

function makeInvestigationReport(query: string, id = generateUuidV7()): InvestigationReport {
  return {
    id,
    query,
    detectedLanguage: 'en',
    reportLanguage: 'en',
    createdAt: new Date().toISOString(),
    searchQueriesExecuted: [query],
    questionAnalysis: {
      mainClaim: query,
      context: 'Fact verification test case',
      subtopics: ['primary evidence'],
    },
    assessment: 'Strongly Supported',
    assessmentRationale: 'Corroborated by independent authoritative sources.',
    sections: {
      directAnswer: 'Available evidence strongly supports the claim.',
      supportingEvidence: [],
      contradictingEvidence: [],
      sourceAnalysis: [
        {
          id: 'S1',
          originalTitle: 'Official Assessment Report',
          url: 'https://www.ipcc.ch/report/ar6/wg3/',
          domain: 'ipcc.ch',
          category: 'International Organization',
          publicationDate: '2026',
          relevantFinding: 'Verified empirical consistency.',
          authorityAssessment: 'Authoritative primary source.',
          methodologyNote: 'Consensus review',
          evidenceRole: 'supporting',
        },
      ],
      evidenceAssessment: {
        strength: 'Strong',
        limitations: 'None material for baseline verification.',
        sourceIndependence: 'Independent primary series.',
        agreementAndDisagreement: 'Strong consensus.',
        unresolvedQuestions: [],
      },
      finalAssessment: 'Claim verified.',
    },
    evidenceMap: {
      nodes: [
        { id: 'c1', label: 'Claim', type: 'main_claim', summary: 'Primary claim', sourceIds: ['S1'] },
        { id: 'e1', label: 'IPCC', type: 'supporting', summary: 'Official report', sourceIds: ['S1'] },
      ],
      edges: [{ from: 'e1', to: 'c1', relation: 'supports', label: 'supports' }],
    },
    processTrace: [{ step: 1, title: 'Verification', summary: 'Checked primary evidence.' }],
  };
}

interface PgMockJobRow {
  id: string;
  job_type: string;
  status: string;
  owner_session_id: string | null;
  owner_organization_id: string | null;
  credential_id: string | null;
  identity_id: string;
  identity_kind: string;
  idempotency_key: string | null;
  request_hash: string;
  payload_json: Record<string, unknown>;
  result_json: Record<string, unknown> | null;
  attempt_count: number;
  max_attempts: number;
  next_run_at: string;
  lease_owner: string | null;
  lease_token: string | null;
  lease_expires_at: string | null;
  error_code: string | null;
  error_message: string | null;
  cancel_reason: string | null;
  started_at: string | null;
  finished_at: string | null;
  cancelled_at: string | null;
  expires_at: string;
  created_at: string;
  updated_at: string;
}

/**
 * In-memory PostgreSQL adapter mock validating exact SQL semantics for:
 * - client_sessions & investigation_history (for full createVeriqApp integration)
 * - public.background_jobs (idempotency unique index, active dedup, FOR UPDATE SKIP LOCKED, lease_token CAS fencing)
 */
function createMockPostgresBackgroundAdapter() {
  const sessions = new Map<string, Record<string, unknown>>();
  const history = new Map<string, Record<string, unknown>>();
  const jobs = new Map<string, PgMockJobRow>();
  const lockedIds = new Set<string>();
  const executedSql: string[] = [];

  const runSql = async (
    sql: string,
    params: unknown[] = [],
    txLocks?: Set<string>
  ): Promise<{ rows: Record<string, unknown>[]; rowCount: number }> => {
    const cleanSql = sql.replace(/\s+/g, ' ').trim();
    executedSql.push(cleanSql);

    if (/^SELECT 1 AS health/i.test(cleanSql)) {
      return { rows: [{ health: 1 }], rowCount: 1 };
    }
    if (/FROM pg_catalog\.pg_roles/i.test(cleanSql)) {
      return {
        rows: [
          {
            role_name: 'veriq_api_history',
            rolsuper: false,
            rolcreaterole: false,
            rolcreatedb: false,
            rolbypassrls: false,
            rolinherit: false,
          },
        ],
        rowCount: 1,
      };
    }
    if (/pg_advisory_xact_lock/i.test(cleanSql)) {
      return { rows: [{ pg_advisory_xact_lock: '' }], rowCount: 1 };
    }

    // client_sessions minimal support
    if (/INSERT INTO public\.client_sessions/i.test(cleanSql)) {
      const [id, tokenSha, nowIso, expiresAt] = params as string[];
      const row = {
        id,
        token_sha256: tokenSha,
        created_at: nowIso,
        last_seen_at: nowIso,
        expires_at: expiresAt,
      };
      sessions.set(id, row);
      return { rows: [row], rowCount: 1 };
    }
    if (/FROM public\.client_sessions WHERE token_sha256 = \$1/i.test(cleanSql)) {
      const tokenSha = String(params[0]);
      const match = Array.from(sessions.values()).filter((s) => s.token_sha256 === tokenSha);
      return { rows: match, rowCount: match.length };
    }
    if (/UPDATE public\.client_sessions SET last_seen_at/i.test(cleanSql)) {
      const id = String(params[0]);
      const ttlSec = Number(params[1] ?? 86400);
      const row = sessions.get(id);
      if (!row) return { rows: [], rowCount: 0 };
      row.last_seen_at = new Date().toISOString();
      row.expires_at = new Date(Date.now() + ttlSec * 1000).toISOString();
      return { rows: [row], rowCount: 1 };
    }
    if (/DELETE FROM public\.client_sessions WHERE id = \$1/i.test(cleanSql)) {
      const id = String(params[0]);
      const deleted = sessions.delete(id);
      if (deleted) {
        // Simulates ON DELETE CASCADE on background_jobs
        for (const [jid, job] of jobs.entries()) {
          if (job.owner_session_id === id) jobs.delete(jid);
        }
      }
      return { rows: deleted ? [{ id }] : [], rowCount: deleted ? 1 : 0 };
    }

    // background_jobs queries
    if (
      /FROM public\.background_jobs WHERE owner_session_id = \$1(?:::uuid)?(?: AND owner_organization_id IS NULL)? AND job_type = \$2 AND idempotency_key = \$3/i.test(
        cleanSql
      )
    ) {
      const [ownerId, jobType, idemKey] = params as string[];
      const found = Array.from(jobs.values()).find(
        (j) =>
          j.owner_session_id === ownerId &&
          j.owner_organization_id === null &&
          j.job_type === jobType &&
          j.idempotency_key === idemKey
      );
      return { rows: found ? [{ ...found }] : [], rowCount: found ? 1 : 0 };
    }

    if (
      /FROM public\.background_jobs WHERE owner_session_id = \$1(?:::uuid)?(?: AND owner_organization_id IS NULL)? AND job_type = \$2 AND request_hash = \$3 AND status IN \('queued', 'running'\)/i.test(
        cleanSql
      )
    ) {
      const [ownerId, jobType, reqHash] = params as string[];
      const found = Array.from(jobs.values()).find(
        (j) =>
          j.owner_session_id === ownerId &&
          j.owner_organization_id === null &&
          j.job_type === jobType &&
          j.request_hash === reqHash &&
          (j.status === 'queued' || j.status === 'running')
      );
      return { rows: found ? [{ ...found }] : [], rowCount: found ? 1 : 0 };
    }

    if (/INSERT INTO public\.background_jobs/i.test(cleanSql)) {
      const [
        id,
        jobType,
        ownerSessionId,
        ownerOrganizationId,
        credentialId,
        identityId,
        identityKind,
        idempotencyKey,
        requestHash,
        payloadJson,
        maxAttempts,
        nowIso,
        expiresIso,
      ] = params as [
        string,
        string,
        string | null,
        string | null,
        string | null,
        string,
        string,
        string | null,
        string,
        string,
        number,
        string,
        string,
      ];
      const row: PgMockJobRow = {
        id,
        job_type: jobType,
        status: 'queued',
        owner_session_id: ownerSessionId,
        owner_organization_id: ownerOrganizationId,
        credential_id: credentialId,
        identity_id: identityId,
        identity_kind: identityKind,
        idempotency_key: idempotencyKey,
        request_hash: requestHash,
        payload_json: JSON.parse(payloadJson) as Record<string, unknown>,
        result_json: null,
        attempt_count: 0,
        max_attempts: Number(maxAttempts),
        next_run_at: nowIso,
        lease_owner: null,
        lease_token: null,
        lease_expires_at: null,
        error_code: null,
        error_message: null,
        cancel_reason: null,
        started_at: null,
        finished_at: null,
        cancelled_at: null,
        expires_at: expiresIso,
        created_at: nowIso,
        updated_at: nowIso,
      };
      jobs.set(id, row);
      return { rows: [{ ...row }], rowCount: 1 };
    }

    if (/FROM public\.background_jobs WHERE id = \$1/i.test(cleanSql)) {
      const id = String(params[0]);
      const found = jobs.get(id);
      return { rows: found ? [{ ...found }] : [], rowCount: found ? 1 : 0 };
    }

    if (/FROM public\.background_jobs WHERE owner_session_id = \$1(?: AND owner_organization_id IS NULL)? AND status = \$2/i.test(cleanSql)) {
      const [ownerId, status, limit] = params as [string, string, number];
      const list = Array.from(jobs.values())
        .filter((j) => j.owner_session_id === ownerId && j.owner_organization_id === null && j.status === status)
        .sort((a, b) => b.created_at.localeCompare(a.created_at))
        .slice(0, Number(limit));
      return { rows: list.map((r) => ({ ...r })), rowCount: list.length };
    }

    if (/FROM public\.background_jobs WHERE owner_session_id = \$1(?: AND owner_organization_id IS NULL)? ORDER BY/i.test(cleanSql)) {
      const [ownerId, limit] = params as [string, number];
      const list = Array.from(jobs.values())
        .filter((j) => j.owner_session_id === ownerId && j.owner_organization_id === null)
        .sort((a, b) => b.created_at.localeCompare(a.created_at))
        .slice(0, Number(limit));
      return { rows: list.map((r) => ({ ...r })), rowCount: list.length };
    }

    // SELECT ... FOR UPDATE SKIP LOCKED (claimNextJob)
    if (
      /FROM public\.background_jobs WHERE status = 'queued' AND next_run_at <= \$1::timestamptz/i.test(
        cleanSql
      )
    ) {
      const nowIso = String(params[0]);
      const filterTypes = Array.isArray(params[1]) ? (params[1] as string[]) : null;
      const candidates = Array.from(jobs.values())
        .filter(
          (j) =>
            j.status === 'queued' &&
            !lockedIds.has(j.id) &&
            Date.parse(j.next_run_at) <= Date.parse(nowIso) &&
            Date.parse(j.expires_at) > Date.parse(nowIso) &&
            j.attempt_count < j.max_attempts &&
            (!filterTypes || filterTypes.includes(j.job_type))
        )
        .sort(
          (a, b) =>
            a.next_run_at.localeCompare(b.next_run_at) || a.created_at.localeCompare(b.created_at)
        );
      const picked = candidates[0];
      if (!picked) return { rows: [], rowCount: 0 };
      lockedIds.add(picked.id);
      txLocks?.add(picked.id);
      return { rows: [{ ...picked }], rowCount: 1 };
    }

    // UPDATE claim
    if (
      /UPDATE public\.background_jobs SET status = 'running', attempt_count = attempt_count \+ 1/i.test(
        cleanSql
      )
    ) {
      const [id, workerId, leaseTokenHash, leaseExpiresIso, startedAt, nowIso] = params as string[];
      const row = jobs.get(id);
      if (!row || row.status !== 'queued') return { rows: [], rowCount: 0 };
      row.status = 'running';
      row.attempt_count += 1;
      row.lease_owner = workerId;
      row.lease_token = leaseTokenHash;
      row.lease_expires_at = leaseExpiresIso;
      row.started_at = startedAt;
      row.updated_at = nowIso;
      return { rows: [{ ...row }], rowCount: 1 };
    }

    // UPDATE renew lease
    if (/UPDATE public\.background_jobs SET lease_expires_at = \$2::timestamptz/i.test(cleanSql)) {
      const [id, nextLeaseIso, nowIso, leaseHash] = params as string[];
      const row = jobs.get(id);
      if (!row || row.status !== 'running' || row.lease_token !== leaseHash) {
        return { rows: [], rowCount: 0 };
      }
      row.lease_expires_at = nextLeaseIso;
      row.updated_at = nowIso;
      return { rows: [{ ...row }], rowCount: 1 };
    }

    // UPDATE completeJob
    if (/UPDATE public\.background_jobs SET status = 'completed'/i.test(cleanSql)) {
      const [id, resultJson, nowIso, expectedHash] = params as string[];
      const row = jobs.get(id);
      if (!row || row.status !== 'running' || row.lease_token !== expectedHash) {
        return { rows: [], rowCount: 0 };
      }
      row.status = 'completed';
      row.result_json = JSON.parse(resultJson) as Record<string, unknown>;
      row.lease_owner = null;
      row.lease_token = null;
      row.lease_expires_at = null;
      row.error_code = null;
      row.error_message = null;
      row.finished_at = nowIso;
      row.updated_at = nowIso;
      return { rows: [{ ...row }], rowCount: 1 };
    }

    // UPDATE failOrRetry -> queued (retry)
    if (
      /UPDATE public\.background_jobs SET status = 'queued', lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, next_run_at = \$2::timestamptz/i.test(
        cleanSql
      )
    ) {
      const [id, nextRunAt, errorCode, errorMessage, nowIso, expectedHash] = params as string[];
      const row = jobs.get(id);
      if (!row || row.status !== 'running' || row.lease_token !== expectedHash) {
        return { rows: [], rowCount: 0 };
      }
      row.status = 'queued';
      row.lease_owner = null;
      row.lease_token = null;
      row.lease_expires_at = null;
      row.next_run_at = nextRunAt;
      row.error_code = errorCode;
      row.error_message = errorMessage;
      row.updated_at = nowIso;
      return { rows: [{ ...row }], rowCount: 1 };
    }

    // UPDATE failOrRetry -> failed
    if (/UPDATE public\.background_jobs SET status = 'failed'/i.test(cleanSql)) {
      const rowId = String(params[0]);
      const row = jobs.get(rowId);
      if (!row) return { rows: [], rowCount: 0 };
      if (params.length === 2) {
        // recoverAbandonedJobs -> failed
        const [, nowIso] = params as string[];
        if (row.status !== 'running') return { rows: [], rowCount: 0 };
        row.status = 'failed';
        row.lease_owner = null;
        row.lease_token = null;
        row.lease_expires_at = null;
        row.error_code = 'WORKER_ABANDONED_MAX_ATTEMPTS';
        row.error_message = 'Worker lease expired after reaching maximum retry attempts.';
        row.finished_at = nowIso;
        row.updated_at = nowIso;
        return { rows: [{ ...row }], rowCount: 1 };
      }
      const [, errorCode, errorMessage, nowIso, expectedHash] = params as string[];
      if (row.status !== 'running' || row.lease_token !== expectedHash) {
        return { rows: [], rowCount: 0 };
      }
      row.status = 'failed';
      row.lease_owner = null;
      row.lease_token = null;
      row.lease_expires_at = null;
      row.error_code = errorCode;
      row.error_message = errorMessage;
      row.finished_at = nowIso;
      row.updated_at = nowIso;
      return { rows: [{ ...row }], rowCount: 1 };
    }

    // UPDATE cancelJob
    if (/UPDATE public\.background_jobs SET status = 'cancelled'/i.test(cleanSql)) {
      const [id, reason, nowIso] = params as string[];
      const row = jobs.get(id);
      if (!row || (row.status !== 'queued' && row.status !== 'running')) {
        return { rows: [], rowCount: 0 };
      }
      row.status = 'cancelled';
      row.lease_owner = null;
      row.lease_token = null;
      row.lease_expires_at = null;
      row.cancel_reason = reason;
      row.cancelled_at = nowIso;
      row.finished_at = nowIso;
      row.updated_at = nowIso;
      return { rows: [{ ...row }], rowCount: 1 };
    }

    // SELECT expired leases (recoverAbandonedJobs)
    if (
      /FROM public\.background_jobs WHERE status = 'running' AND lease_expires_at <= \$1::timestamptz/i.test(
        cleanSql
      )
    ) {
      const nowIso = String(params[0]);
      const expired = Array.from(jobs.values()).filter(
        (j) =>
          j.status === 'running' &&
          j.lease_expires_at !== null &&
          Date.parse(j.lease_expires_at) <= Date.parse(nowIso)
      );
      return { rows: expired.map((r) => ({ ...r })), rowCount: expired.length };
    }

    // UPDATE recoverAbandonedJobs -> requeue
    if (
      /UPDATE public\.background_jobs SET status = 'queued', lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, next_run_at = \$2::timestamptz, error_code = 'WORKER_LEASE_EXPIRED'/i.test(
        cleanSql
      )
    ) {
      const [id, nextRunAt, nowIso] = params as string[];
      const row = jobs.get(id);
      if (!row || row.status !== 'running') return { rows: [], rowCount: 0 };
      row.status = 'queued';
      row.lease_owner = null;
      row.lease_token = null;
      row.lease_expires_at = null;
      row.next_run_at = nextRunAt;
      row.error_code = 'WORKER_LEASE_EXPIRED';
      row.error_message = 'Worker lease expired; job automatically re-queued for recovery.';
      row.updated_at = nowIso;
      return { rows: [{ ...row }], rowCount: 1 };
    }

    // DELETE expired jobs
    if (/DELETE FROM public\.background_jobs WHERE id IN/i.test(cleanSql)) {
      const [nowIso, limit] = params as [string, number];
      let removed = 0;
      for (const [id, row] of jobs.entries()) {
        if (removed >= Number(limit)) break;
        if (
          row.status !== 'running' &&
          Date.parse(row.expires_at) <= Date.parse(nowIso)
        ) {
          jobs.delete(id);
          removed += 1;
        }
      }
      return { rows: [], rowCount: removed };
    }

    if (/DELETE FROM public\.background_jobs WHERE owner_session_id = \$1/i.test(cleanSql)) {
      const ownerId = String(params[0]);
      let removed = 0;
      for (const [id, row] of jobs.entries()) {
        if (row.owner_session_id === ownerId) {
          jobs.delete(id);
          removed += 1;
        }
      }
      return { rows: [], rowCount: removed };
    }

    // Minimal investigation_history support if hit
    if (/FROM public\.investigation_history/i.test(cleanSql)) {
      return { rows: Array.from(history.values()), rowCount: history.size };
    }

    return { rows: [], rowCount: 0 };
  };

  let txChain = Promise.resolve();

  const adapter = {
    query: (sql: string, params?: unknown[]) => runSql(sql, params),
    transaction: async <T>(fn: (client: { query: (sql: string, params?: unknown[]) => Promise<unknown> }) => Promise<T>): Promise<T> => {
      const releaseQueue = txChain;
      let resolveQueue!: () => void;
      txChain = new Promise<void>((res) => {
        resolveQueue = res;
      });
      await releaseQueue;
      const txLocks = new Set<string>();
      try {
        return await fn({
          query: (sql: string, params?: unknown[]) => runSql(sql, params, txLocks),
        });
      } finally {
        for (const id of txLocks) lockedIds.delete(id);
        resolveQueue();
      }
    },
    close: async () => undefined,
  } as unknown as PostgresNodeAdapter;

  return { adapter, jobs, sessions, executedSql };
}

describe('VERIQ Background Job Management Service', () => {
  it('1. validates state transitions, exponential backoff, payload hashing & error sanitization', () => {
    // Valid transitions
    assert.equal(isValidJobTransition('queued', 'running'), true);
    assert.equal(isValidJobTransition('queued', 'cancelled'), true);
    assert.equal(isValidJobTransition('queued', 'failed'), true);
    assert.equal(isValidJobTransition('running', 'completed'), true);
    assert.equal(isValidJobTransition('running', 'failed'), true);
    assert.equal(isValidJobTransition('running', 'queued'), true);
    assert.equal(isValidJobTransition('running', 'cancelled'), true);

    // Invalid / terminal-to-active transitions
    for (const from of ['completed', 'failed', 'cancelled'] as const) {
      for (const to of ['queued', 'running', 'completed', 'failed', 'cancelled'] as const) {
        assert.equal(isValidJobTransition(from, to), false);
        assert.throws(
          () => assertValidJobTransition(from, to),
          (err: unknown) =>
            err instanceof JobLifecycleError &&
            err.status === 409 &&
            err.code === 'INVALID_JOB_TRANSITION'
        );
      }
    }

    // Deterministic canonical request hashing
    const hash1 = computeJobRequestHash('search', { b: 2, a: 1, nested: { z: true, a: 'ok' } });
    const hash2 = computeJobRequestHash('search', { a: 1, nested: { a: 'ok', z: true }, b: 2 });
    assert.equal(hash1, hash2);

    // Bounded exponential backoff (attempt 1=2000ms, attempt 2=4000ms, capped at 5000ms)
    const d1 = computeRetryBackoffMs(1, { baseDelayMs: 2000, maxDelayMs: 5000, jitterRatio: 0 }, 0.5);
    const d2 = computeRetryBackoffMs(2, { baseDelayMs: 2000, maxDelayMs: 5000, jitterRatio: 0 }, 0.5);
    const d3 = computeRetryBackoffMs(4, { baseDelayMs: 2000, maxDelayMs: 5000, jitterRatio: 0 }, 0.5);
    assert.equal(d1, 2000);
    assert.equal(d2, 4000);
    assert.equal(d3, 5000);

    // Payload & input validation
    assert.deepEqual(
      validateJobPayload('search', { query: '  World Bank GDP 2025  ', language: 'en', extraIgnored: true }),
      { query: 'World Bank GDP 2025', forceRefresh: false, language: 'en' }
    );
    assert.throws(
      () => validateJobPayload('investigation', { query: '   ' }),
      (err: unknown) => err instanceof JobLifecycleError && err.code === 'INVALID_JOB_QUERY'
    );
    assert.throws(
      () => normalizeIdempotencyKey('bad key with spaces!'),
      (err: unknown) => err instanceof JobLifecycleError && err.code === 'INVALID_IDEMPOTENCY_KEY'
    );
    assert.throws(
      () => normalizeMaxAttempts(99),
      (err: unknown) => err instanceof JobLifecycleError && err.code === 'INVALID_MAX_ATTEMPTS'
    );

    // Secret redaction on errors
    const sanitized = sanitizeJobError({
      code: 'ECONNRESET',
      status: 503,
      message:
        'Failed postgres://neondb_owner:SuperSecret99@ep-db.neon.tech/veriq Authorization: Bearer sk-live-99999999',
    });
    assert.equal(sanitized.retryable, true);
    assert.equal(sanitized.errorCode, 'ECONNRESET');
    assert.equal(sanitized.errorMessage.includes('SuperSecret99'), false);
    assert.equal(sanitized.errorMessage.includes('sk-live-99999999'), false);
  });

  it('2. executes atomic claiming across concurrent workers with ZERO duplicate executions (SQLite)', async () => {
    const store = new SqliteBackgroundJobStore(':memory:');
    const sessionId = generateUuidV7();
    const jobIds: string[] = [];

    for (let i = 0; i < 6; i++) {
      const { job } = await store.enqueueJob({
        jobType: 'maintenance',
        ownerSessionId: sessionId,
        identityId: sessionId,
        identityKind: 'anonymous_session',
        payload: { taskIndex: i },
        idempotencyKey: `concurrent-${i}`,
      });
      assert.ok(isUuidV7(job.id));
      jobIds.push(job.id);
    }

    const executedByWorker = new Map<string, string[]>();
    const makeWorker = (workerId: string) => {
      const q = new InProcessBackgroundJobQueue(store, {
        workerId,
        concurrency: 2,
        leaseDurationMs: 5000,
      });
      q.registerHandler('maintenance', async (job) => {
        await new Promise((r) => setTimeout(r, 15));
        const list = executedByWorker.get(job.id) ?? [];
        list.push(workerId);
        executedByWorker.set(job.id, list);
        return { handledBy: workerId, index: job.payload.taskIndex };
      });
      return q;
    };

    const workers = [
      makeWorker('worker-alpha'),
      makeWorker('worker-beta'),
      makeWorker('worker-gamma'),
    ];

    // Pump all 3 workers concurrently until empty
    for (let round = 0; round < 5; round++) {
      await Promise.all(workers.map((w) => w.tick()));
      await Promise.all(workers.map((w) => w.drain()));
    }

    assert.equal(executedByWorker.size, 6);
    for (const id of jobIds) {
      assert.equal(executedByWorker.get(id)?.length, 1, `Job ${id} executed multiple times!`);
      const stored = await store.getJobById(id);
      assert.equal(stored?.status, 'completed');
      assert.equal(stored?.attemptCount, 1);
      assert.equal(stored?.leaseOwner, null);
      assert.equal(stored?.leaseTokenHash, null);
    }
  });

  it('3. handles retry with exponential backoff, transient recovery, maxAttempts bounds, and worker crash/stale fencing', async () => {
    const historyStore = new HistorySqliteStore(':memory:');
    const jobStore = new SqliteBackgroundJobStore(historyStore.getDatabase());
    const audits: JobAuditEvent[] = [];
    const jobService = createBackgroundJobService(jobStore, {
      historyStore,
      retryPolicy: { baseDelayMs: 60, maxDelayMs: 250, jitterRatio: 0 },
      onAuditEvent: (evt) => {
        audits.push(evt);
      },
    });

    const ownerSession = generateUuidV7();

    // Case A: transient failure on attempt 1 -> scheduled retry -> succeeds on attempt 2
    let transientCalls = 0;
    let nonRetryableCalls = 0;
    jobService.getQueue().registerHandler('maintenance', async (job) => {
      if (job.payload.mode === 'transient') {
        transientCalls += 1;
        if (transientCalls === 1) {
          const err = new Error('Temporary upstream timeout with token=secret_abc123') as Error & {
            code?: string;
            status?: number;
          };
          err.code = 'UPSTREAM_TIMEOUT';
          err.status = 504;
          throw err;
        }
        return { recoveredOnAttempt: job.attemptCount };
      }
      if (job.payload.mode === 'fatal') {
        nonRetryableCalls += 1;
        const err = new Error('Invalid schema payload') as Error & {
          code?: string;
          retryable?: boolean;
        };
        err.code = 'SCHEMA_REJECTED';
        err.retryable = false;
        throw err;
      }
      throw new Error('Always failing postgres://user:secret@host/db');
    });

    const { job: retryJob } = await jobStore.enqueueJob({
      jobType: 'maintenance',
      ownerSessionId: ownerSession,
      identityId: ownerSession,
      identityKind: 'anonymous_session',
      payload: { mode: 'transient' },
      maxAttempts: 3,
    });

    await jobService.runWorkerTick();
    await jobService.drainWorker();

    const afterAttempt1 = await jobStore.getJobById(retryJob.id);
    assert.equal(afterAttempt1?.status, 'queued');
    assert.equal(afterAttempt1?.attemptCount, 1);
    assert.equal(afterAttempt1?.errorCode, 'UPSTREAM_TIMEOUT');
    assert.equal(afterAttempt1?.errorMessage?.includes('secret_abc123'), false);
    assert.ok(Date.parse(afterAttempt1!.nextRunAt) > Date.parse(afterAttempt1!.createdAt));

    // Wait past backoff window and run attempt 2
    await new Promise((r) => setTimeout(r, 90));
    await jobService.runWorkerTick();
    await jobService.drainWorker();

    const afterAttempt2 = await jobStore.getJobById(retryJob.id);
    assert.equal(afterAttempt2?.status, 'completed');
    assert.equal(afterAttempt2?.attemptCount, 2);
    assert.deepEqual(afterAttempt2?.result, { recoveredOnAttempt: 2 });
    assert.equal(afterAttempt2?.errorCode, null);

    // Case B: non-retryable error immediately transitions to terminal failed without consuming remaining attempts
    const { job: fatalJob } = await jobStore.enqueueJob({
      jobType: 'maintenance',
      ownerSessionId: ownerSession,
      identityId: ownerSession,
      identityKind: 'anonymous_session',
      payload: { mode: 'fatal' },
      maxAttempts: 3,
    });
    await jobService.runWorkerTick();
    await jobService.drainWorker();
    const fatalStored = await jobStore.getJobById(fatalJob.id);
    assert.equal(fatalStored?.status, 'failed');
    assert.equal(fatalStored?.attemptCount, 1);
    assert.equal(fatalStored?.errorCode, 'SCHEMA_REJECTED');
    assert.equal(nonRetryableCalls, 1);

    // Case C: simulated worker crash + abandoned lease recovery + stale-worker fencing
    const { job: crashJob } = await jobStore.enqueueJob({
      jobType: 'maintenance',
      ownerSessionId: ownerSession,
      identityId: ownerSession,
      identityKind: 'anonymous_session',
      payload: { mode: 'always-fail' },
      maxAttempts: 2,
    });

    const staleClaim = await jobStore.claimNextJob({
      workerId: 'crashed-worker-1',
      leaseDurationMs: 120,
    });
    assert.ok(staleClaim);
    assert.equal(staleClaim.job.id, crashJob.id);
    assert.equal(staleClaim.job.status, 'running');

    // Expire lease past 120ms and recover abandoned job
    await new Promise((r) => setTimeout(r, 150));
    const recovery = await jobService.recoverAbandonedJobs({
      baseDelayMs: 10,
      maxDelayMs: 20,
      jitterRatio: 0,
    });
    assert.deepEqual(recovery.requeuedIds, [crashJob.id]);
    assert.ok(audits.some((a) => a.eventType === 'job_recovered' && a.jobId === crashJob.id));

    await new Promise((r) => setTimeout(r, 85));
    const freshClaim = await jobStore.claimNextJob({
      workerId: 'healthy-worker-2',
      leaseDurationMs: 5000,
    });
    assert.ok(freshClaim);
    assert.equal(freshClaim.job.id, crashJob.id);
    assert.equal(freshClaim.job.attemptCount, 2);

    // Stale crashed worker tries to overwrite with stale leaseTokenHash -> MUST BE FENCED OUT!
    const staleComplete = await jobStore.completeJob(
      crashJob.id,
      staleClaim.leaseTokenHash,
      { bogus: true }
    );
    assert.equal(staleComplete.applied, false);
    assert.equal(staleComplete.reason, 'stale_worker_or_invalid_state');

    const staleFail = await jobStore.failOrRetryJob({
      jobId: crashJob.id,
      expectedLeaseTokenHash: staleClaim.leaseTokenHash,
      errorCode: 'STALE',
      errorMessage: 'Should never apply',
    });
    assert.equal(staleFail.applied, false);
    assert.equal(staleFail.reason, 'stale_worker_or_invalid_state');

    // Fresh worker finishes cleanly
    const freshComplete = await jobStore.completeJob(
      crashJob.id,
      freshClaim.leaseTokenHash,
      { clean: true }
    );
    assert.equal(freshComplete.applied, true);
    assert.equal(freshComplete.job?.status, 'completed');

    // Exhausted attempt abandonment marks failed directly
    const { job: maxCrashJob } = await jobStore.enqueueJob({
      jobType: 'maintenance',
      ownerSessionId: ownerSession,
      identityId: ownerSession,
      identityKind: 'anonymous_session',
      payload: { mode: 'max-crash' },
      maxAttempts: 1,
    });
    const maxClaim = await jobStore.claimNextJob({
      workerId: 'crashed-worker-max',
      leaseDurationMs: 100,
    });
    assert.ok(maxClaim);
    await new Promise((r) => setTimeout(r, 130));
    const maxRecovery = await jobService.recoverAbandonedJobs();
    assert.deepEqual(maxRecovery.failedIds, [maxCrashJob.id]);
    const finalMax = await jobStore.getJobById(maxCrashJob.id);
    assert.equal(finalMax?.status, 'failed');
    assert.equal(finalMax?.errorCode, 'WORKER_ABANDONED_MAX_ATTEMPTS');
  });

  it('4. enforces idempotency, ownership isolation, cancellation, expired cleanup, Search/Investigation integration & synchronous contracts', async () => {
    const env = makeEnv();
    const audits: JobAuditEvent[] = [];
    const historyStore = new HistorySqliteStore(':memory:');
    const db = historyStore.getDatabase();
    const jobStore = new SqliteBackgroundJobStore(db);
    const sessionLifecycle = createSessionLifecycleService(historyStore, { getEnv: () => env });
    const jobService = createBackgroundJobService(jobStore, {
      getEnv: () => env,
      sessionLifecycle,
      historyStore,
      onAuditEvent: (evt) => {
        audits.push(evt);
      },
    });

    const searchQueries: string[] = [];
    const investQueries: string[] = [];

    const { app } = await createVeriqApp({
      sqlitePath: ':memory:',
      historyStore,
      sessionLifecycle,
      jobStore,
      jobService,
      skipFrontendMiddleware: true,
      getEnv: () => env,
      runSearch: async (query) => {
        searchQueries.push(query);
        const data = makeSearchResponse(query);
        return {
          data,
          cacheHit: false,
          ageSeconds: 0,
          ttlRemainingSeconds: 600,
          modelUsed: 'mock-search-model',
          usedFallback: false,
        };
      },
      runInvestigate: async (query) => {
        investQueries.push(query);
        const data = makeInvestigationReport(query);
        return {
          data,
          cacheHit: false,
          ageSeconds: 0,
          ttlRemainingSeconds: 600,
          modelUsed: 'mock-invest-model',
          usedFallback: false,
        };
      },
    });

    const { server, baseUrl } = await startTestServer(app);
    try {
      // Unauthenticated GET /api/jobs returns empty list; GET /:id returns 401
      const anonList = await httpRequest(baseUrl, 'GET', '/api/jobs');
      assert.equal(anonList.status, 200);
      assert.deepEqual(anonList.body.jobs, []);

      const anonGet = await httpRequest(baseUrl, 'GET', `/api/jobs/${generateUuidV7()}`);
      assert.equal(anonGet.status, 401);
      assert.equal(anonGet.body.code, 'UNVERIFIED_IDENTITY');

      // CSRF & Content-Type enforcement
      const noCsrf = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        includeCsrf: false,
        body: { type: 'search', payload: { query: 'test' } },
      });
      assert.equal(noCsrf.status, 403);
      assert.equal(noCsrf.body.code, 'CSRF_CHECK_FAILED');

      const badMedia = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        contentType: 'text/plain',
        body: 'plain text',
      });
      assert.equal(badMedia.status, 415);
      assert.equal(badMedia.body.code, 'UNSUPPORTED_MEDIA_TYPE');

      // Client A submits Search job with idempotencyKey + forged ownerSessionId (must be ignored!)
      const forgedOwner = generateUuidV7();
      const createA1 = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        body: {
          type: 'search',
          idempotencyKey: 'search-idem-1',
          ownerSessionId: forgedOwner,
          identityId: forgedOwner,
          payload: { query: 'Global renewable share 2025', language: 'en' },
        },
      });
      assert.equal(createA1.status, 201);
      assert.equal(createA1.body.created, true);
      assert.equal(createA1.body.deduplicated, false);
      const tokenA = extractCookieToken(createA1.setCookies)!;
      assert.ok(tokenA);
      const jobA1 = createA1.body.job as Record<string, unknown>;
      assert.ok(isUuidV7(jobA1.jobId));
      assert.notEqual(jobA1.identityId, forgedOwner);
      assert.equal(jobA1.status, 'queued');

      // Repeating same idempotencyKey + identical payload -> 200 deduplicated with identical jobId
      const dupKeyA = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        cookieToken: tokenA,
        body: {
          type: 'search',
          idempotencyKey: 'search-idem-1',
          payload: { language: 'en', query: 'Global renewable share 2025' },
        },
      });
      assert.equal(dupKeyA.status, 200);
      assert.equal(dupKeyA.body.created, false);
      assert.equal(dupKeyA.body.deduplicated, true);
      assert.equal((dupKeyA.body.job as Record<string, unknown>).jobId, jobA1.jobId);

      // Repeating same idempotencyKey + different payload -> 409 IDEMPOTENCY_KEY_CONFLICT
      const conflictKeyA = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        cookieToken: tokenA,
        body: {
          type: 'search',
          idempotencyKey: 'search-idem-1',
          payload: { query: 'Different text must trigger 409 conflict', language: 'en' },
        },
      });
      assert.equal(conflictKeyA.status, 409);
      assert.equal(conflictKeyA.body.code, 'IDEMPOTENCY_KEY_CONFLICT');

      // Active request-hash dedup without idempotencyKey
      const invA1 = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        cookieToken: tokenA,
        body: {
          type: 'investigation',
          payload: { query: 'Grid battery lifecycle cost claim', language: 'en' },
        },
      });
      assert.equal(invA1.status, 201);
      const invJobA1 = invA1.body.job as Record<string, unknown>;

      const invDupNoKey = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        cookieToken: tokenA,
        body: {
          type: 'investigation',
          payload: { language: 'en', query: 'Grid battery lifecycle cost claim' },
        },
      });
      assert.equal(invDupNoKey.status, 200);
      assert.equal(invDupNoKey.body.deduplicated, true);
      assert.equal((invDupNoKey.body.job as Record<string, unknown>).jobId, invJobA1.jobId);

      // Client B submits with IDENTICAL idempotencyKey -> isolated new job under Client B!
      const createB = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        body: {
          type: 'search',
          idempotencyKey: 'search-idem-1',
          payload: { query: 'Global renewable share 2025', language: 'en' },
        },
      });
      assert.equal(createB.status, 201);
      const tokenB = extractCookieToken(createB.setCookies)!;
      const jobB = createB.body.job as Record<string, unknown>;
      assert.notEqual(jobB.jobId, jobA1.jobId);

      // Ownership isolation: Client B CANNOT read or cancel Client A's job (even with spoof header)
      const crossGet = await httpRequest(baseUrl, 'GET', `/api/jobs/${jobA1.jobId}`, {
        cookieToken: tokenB,
        extraHeaders: { 'X-Verified-Identity': String(jobA1.identityId) },
      });
      assert.equal(crossGet.status, 403);
      assert.equal(crossGet.body.code, 'JOB_OWNERSHIP_DENIED');

      const crossCancel = await httpRequest(baseUrl, 'POST', `/api/jobs/${jobA1.jobId}/cancel`, {
        cookieToken: tokenB,
        body: { reason: 'Hijack attempt' },
      });
      assert.equal(crossCancel.status, 403);
      assert.equal(crossCancel.body.code, 'JOB_OWNERSHIP_DENIED');
      assert.ok(audits.some((a) => a.eventType === 'job_ownership_denied' && a.status === 'blocked'));

      // Client B cancels its own queued job -> 200 cancelled
      const cancelB = await httpRequest(baseUrl, 'POST', `/api/jobs/${jobB.jobId}/cancel`, {
        cookieToken: tokenB,
        body: { reason: 'No longer needed' },
      });
      assert.equal(cancelB.status, 200);
      assert.equal(cancelB.body.cancelled, true);
      assert.equal((cancelB.body.job as Record<string, unknown>).status, 'cancelled');

      // Cancelling an already-cancelled job returns 409 JOB_ALREADY_TERMINAL
      const doubleCancelB = await httpRequest(baseUrl, 'POST', `/api/jobs/${jobB.jobId}/cancel`, {
        cookieToken: tokenB,
      });
      assert.equal(doubleCancelB.status, 409);
      assert.equal(doubleCancelB.body.code, 'JOB_ALREADY_TERMINAL');

      // Run worker to complete Client A's Search + Investigation jobs (Client B's cancelled job must NOT execute)
      await jobService.runWorkerTick();
      await jobService.drainWorker();
      await jobService.runWorkerTick();
      await jobService.drainWorker();

      const getSearchA = await httpRequest(baseUrl, 'GET', `/api/jobs/${jobA1.jobId}`, {
        cookieToken: tokenA,
      });
      assert.equal(getSearchA.status, 200);
      const completedSearchJob = getSearchA.body.job as Record<string, unknown>;
      assert.equal(completedSearchJob.status, 'completed');
      assert.equal((completedSearchJob.result as Record<string, unknown>).kind, 'search');
      assert.equal((completedSearchJob.result as Record<string, unknown>).persistedToHistory, true);

      const getInvA = await httpRequest(baseUrl, 'GET', `/api/jobs/${invJobA1.jobId}`, {
        cookieToken: tokenA,
      });
      assert.equal(getInvA.status, 200);
      const completedInvJob = getInvA.body.job as Record<string, unknown>;
      assert.equal(completedInvJob.status, 'completed');
      assert.equal((completedInvJob.result as Record<string, unknown>).kind, 'investigation');
      assert.equal((completedInvJob.result as Record<string, unknown>).persistedToHistory, true);

      // Verify both completed background jobs persisted directly into Client A's /api/history!
      const historyA = await httpRequest(baseUrl, 'GET', '/api/history', { cookieToken: tokenA });
      assert.equal(historyA.status, 200);
      assert.equal((historyA.body.entries as unknown[]).length, 2);
      assert.deepEqual(searchQueries, ['Global renewable share 2025']);
      assert.deepEqual(investQueries, ['Grid battery lifecycle cost claim']);

      // Verify synchronous POST /api/search & POST /api/investigate contracts remain 100% preserved!
      const syncSearch = await httpRequest(baseUrl, 'POST', '/api/search', {
        cookieToken: tokenA,
        body: { query: 'Synchronous search test', language: 'en' },
      });
      assert.equal(syncSearch.status, 200);
      assert.equal(syncSearch.body.query, 'Synchronous search test');
      assert.ok(syncSearch.headers['x-veriq-model-used']);

      const syncInv = await httpRequest(baseUrl, 'POST', '/api/investigate', {
        cookieToken: tokenA,
        body: { query: 'Synchronous investigation test', language: 'en' },
      });
      assert.equal(syncInv.status, 200);
      assert.equal(syncInv.body.assessment, 'Strongly Supported');

      // Cancelling an actively running job fences the completing worker
      const { job: activeJob } = await jobStore.enqueueJob({
        jobType: 'maintenance',
        ownerSessionId: String((await jobStore.getJobById(String(jobA1.jobId)))!.ownerSessionId),
        identityId: String(jobA1.identityId),
        identityKind: 'anonymous_session',
        payload: { cancelDuringRun: true },
      });
      const activeClaim = await jobStore.claimNextJob({ workerId: 'worker-cancel-race' });
      assert.ok(activeClaim);
      const cancelRunningRes = await httpRequest(
        baseUrl,
        'POST',
        `/api/jobs/${activeJob.id}/cancel`,
        { cookieToken: tokenA, body: { reason: 'User aborted' } }
      );
      assert.equal(cancelRunningRes.status, 200);
      assert.equal((cancelRunningRes.body.job as Record<string, unknown>).status, 'cancelled');
      const lateComplete = await jobStore.completeJob(
        activeJob.id,
        activeClaim.leaseTokenHash,
        { shouldNotApply: true }
      );
      assert.equal(lateComplete.applied, false);
      assert.equal((await jobStore.getJobById(activeJob.id))?.status, 'cancelled');

      // Safe cleanup of expired jobs spares running/unexpired jobs
      const pastIso = new Date(Date.now() - 60_000).toISOString();
      db.prepare('UPDATE background_jobs SET expires_at = ? WHERE id = ?').run(pastIso, String(jobB.jobId));
      const deletedCount = await jobService.cleanupExpiredJobs(50);
      assert.equal(deletedCount, 1);
      assert.equal(await jobStore.getJobById(String(jobB.jobId)), null);
      assert.ok(await jobStore.getJobById(String(jobA1.jobId)));
    } finally {
      await jobService.stopWorker();
      server.close();
    }
  });

  it('5. exercises PostgreSQL store (FOR UPDATE SKIP LOCKED, CAS fencing, cascade purge) and explicit DB error handling', async () => {
    const pgMock = createMockPostgresBackgroundAdapter();
    const pgEnv = makeEnv({ VERIQ_STORAGE_BACKEND: 'postgres' });
    const pgHistoryStore = new HistoryPostgresStore({ adapter: pgMock.adapter, getEnv: () => pgEnv });
    const pgJobStore = new PostgresBackgroundJobStore({ adapter: pgMock.adapter, getEnv: () => pgEnv });

    const { app, jobService } = await createVeriqApp({
      postgresAdapter: pgMock.adapter,
      historyStore: pgHistoryStore,
      jobStore: pgJobStore,
      skipFrontendMiddleware: true,
      getEnv: () => pgEnv,
      runSearch: async (query) => ({
        data: makeSearchResponse(query),
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 600,
        modelUsed: 'pg-search-model',
        usedFallback: false,
      }),
    });

    const { server, baseUrl } = await startTestServer(app);
    try {
      const submit1 = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        body: {
          type: 'search',
          idempotencyKey: 'pg-idem-1',
          payload: { query: 'PostgreSQL atomic skip locked claim', language: 'en' },
        },
      });
      assert.equal(submit1.status, 201);
      assert.equal(submit1.body.backend, 'postgres');
      const token = extractCookieToken(submit1.setCookies)!;
      const jobId = (submit1.body.job as Record<string, unknown>).jobId as string;

      // Second identical submission deduplicates on PG store
      const submitDup = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        cookieToken: token,
        body: {
          type: 'search',
          idempotencyKey: 'pg-idem-1',
          payload: { query: 'PostgreSQL atomic skip locked claim', language: 'en' },
        },
      });
      assert.equal(submitDup.status, 200);
      assert.equal(submitDup.body.deduplicated, true);

      // Mismatched payload with same PG idempotency key returns 409 conflict
      const submitConflict = await httpRequest(baseUrl, 'POST', '/api/jobs', {
        cookieToken: token,
        body: {
          type: 'search',
          idempotencyKey: 'pg-idem-1',
          payload: { query: 'Conflicting PG payload', language: 'en' },
        },
      });
      assert.equal(submitConflict.status, 409);
      assert.equal(submitConflict.body.code, 'IDEMPOTENCY_KEY_CONFLICT');

      // Concurrent worker claims against PG mock -> only 1 worker acquires lock & claim
      const [c1, c2] = await Promise.all([
        pgJobStore.claimNextJob({ workerId: 'pg-worker-1', leaseDurationMs: 5000 }),
        pgJobStore.claimNextJob({ workerId: 'pg-worker-2', leaseDurationMs: 5000 }),
      ]);
      const claims = [c1, c2].filter((c) => c !== null);
      assert.equal(claims.length, 1);
      assert.ok(
        pgMock.executedSql.some((s) => /FOR UPDATE SKIP LOCKED/i.test(s)),
        'PostgreSQL claimNextJob must execute FOR UPDATE SKIP LOCKED'
      );

      // Complete PG job & inspect over HTTP
      const done = await pgJobStore.completeJob(jobId, claims[0]!.leaseTokenHash, { ok: true });
      assert.equal(done.applied, true);

      const getPg = await httpRequest(baseUrl, 'GET', `/api/jobs/${jobId}`, { cookieToken: token });
      assert.equal(getPg.status, 200);
      assert.equal((getPg.body.job as Record<string, unknown>).status, 'completed');
    } finally {
      await jobService.stopWorker();
      server.close();
    }

    // Unconfigured Postgres backend MUST fail explicitly (503 DATABASE_NOT_CONFIGURED), never fallback to SQLite
    const unconfiguredEnv = makeEnv({ VERIQ_STORAGE_BACKEND: 'postgres' });
    const { app: unconfApp } = await createVeriqApp({
      skipFrontendMiddleware: true,
      getEnv: () => unconfiguredEnv,
    });
    const unconfSrv = await startTestServer(unconfApp);
    try {
      const res = await httpRequest(unconfSrv.baseUrl, 'POST', '/api/jobs', {
        body: { type: 'search', payload: { query: 'test' } },
      });
      assert.equal(res.status, 503);
      assert.equal(res.body.code, 'DATABASE_NOT_CONFIGURED');
    } finally {
      unconfSrv.server.close();
    }

    // Failing Postgres adapter MUST return sanitized 503 JOB_STORAGE_UNAVAILABLE without leaking DSN/stack
    const failingAdapter = {
      query: async () => {
        throw new Error('PG failure postgres://admin:SecretPass@db.internal/veriq');
      },
      transaction: async () => {
        throw new Error('PG tx failure SecretPass');
      },
      close: async () => undefined,
    } as unknown as PostgresNodeAdapter;
    const { app: failApp } = await createVeriqApp({
      postgresAdapter: failingAdapter,
      historyStore: new HistoryPostgresStore({ adapter: failingAdapter, getEnv: () => pgEnv }),
      jobStore: new PostgresBackgroundJobStore({ adapter: failingAdapter, getEnv: () => pgEnv }),
      skipFrontendMiddleware: true,
      getEnv: () => pgEnv,
    });
    const failSrv = await startTestServer(failApp);
    try {
      const postRes = await httpRequest(failSrv.baseUrl, 'POST', '/api/jobs', {
        body: { type: 'search', payload: { query: 'test' } },
      });
      assert.equal(postRes.status, 503);
      assert.equal(postRes.body.code, 'JOB_STORAGE_UNAVAILABLE');
      assert.equal(JSON.stringify(postRes.body).includes('SecretPass'), false);

      const getRes = await httpRequest(failSrv.baseUrl, 'GET', `/api/jobs/${generateUuidV7()}`, {
        cookieToken: 'a'.repeat(43),
      });
      assert.equal(getRes.status, 503);
      assert.equal(getRes.body.code, 'JOB_STORAGE_UNAVAILABLE');
      assert.equal(JSON.stringify(getRes.body).includes('SecretPass'), false);
    } finally {
      failSrv.server.close();
    }
  });

  it('keeps background worker polling alive without unhandled rejections when store queries fail (e.g. 42P01)', async () => {
    const missingTableStore = new PostgresBackgroundJobStore({
      adapter: {
        query: async () => {
          const err = new Error('relation "public.background_jobs" does not exist');
          (err as Error & { code?: string }).code = '42P01';
          throw err;
        },
        transaction: async () => {
          const err = new Error('relation "public.background_jobs" does not exist');
          (err as Error & { code?: string }).code = '42P01';
          throw err;
        },
        close: async () => undefined,
      } as unknown as PostgresNodeAdapter,
    });

    const queue = new InProcessBackgroundJobQueue(missingTableStore, {
      pollIntervalMs: 50,
    });

    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on('unhandledRejection', onUnhandled);
    try {
      queue.start();
      queue.nudge();
      await new Promise((resolve) => setTimeout(resolve, 180));
      assert.equal(unhandled.length, 0);
    } finally {
      await queue.stop();
      process.off('unhandledRejection', onUnhandled);
    }
  });

  it('recovers from concurrent PostgreSQL 23505 unique-constraint races safely outside rolled-back transactions', async () => {
    const ownerSessionId = generateUuidV7();
    const requestHash = computeJobRequestHash('search', { query: 'Concurrent claim', language: 'en' });
    const winningRow: PgMockJobRow = {
      id: generateUuidV7(),
      job_type: 'search',
      status: 'queued',
      owner_session_id: ownerSessionId,
      owner_organization_id: null,
      credential_id: null,
      identity_id: ownerSessionId,
      identity_kind: 'anonymous_session',
      idempotency_key: 'race-key-1',
      request_hash: requestHash,
      payload_json: { query: 'Concurrent claim', language: 'en' },
      result_json: null,
      attempt_count: 0,
      max_attempts: 3,
      next_run_at: new Date().toISOString(),
      lease_owner: null,
      lease_token: null,
      lease_expires_at: null,
      error_code: null,
      error_message: null,
      cancel_reason: null,
      started_at: null,
      finished_at: null,
      cancelled_at: null,
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };

    const raceAdapter = {
      transaction: async () => {
        const err = new Error('duplicate key value violates unique constraint');
        (err as Error & { code?: string }).code = '23505';
        throw err;
      },
      query: async (sql: string, params: unknown[] = []) => {
        if (/idempotency_key = \$3/i.test(sql) && params[2] === 'race-key-1') {
          return { rows: [winningRow], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      },
      close: async () => undefined,
    } as unknown as PostgresNodeAdapter;

    const store = new PostgresBackgroundJobStore({ adapter: raceAdapter });

    // Same payload resolves deduplicated winner cleanly
    const dedup = await store.enqueueJob({
      jobType: 'search',
      ownerSessionId,
      identityId: ownerSessionId,
      identityKind: 'anonymous_session',
      idempotencyKey: 'race-key-1',
      payload: { query: 'Concurrent claim', language: 'en' },
    });
    assert.equal(dedup.deduplicated, true);
    assert.equal(dedup.job.id, winningRow.id);

    // Different payload with winning key raises explicit 409 conflict
    await assert.rejects(
      () =>
        store.enqueueJob({
          jobType: 'search',
          ownerSessionId,
          identityId: ownerSessionId,
          identityKind: 'anonymous_session',
          idempotencyKey: 'race-key-1',
          payload: { query: 'Conflicting concurrent payload', language: 'en' },
        }),
      (err: unknown) =>
        err instanceof JobLifecycleError &&
        err.status === 409 &&
        err.code === 'IDEMPOTENCY_KEY_CONFLICT'
    );
  });
});
