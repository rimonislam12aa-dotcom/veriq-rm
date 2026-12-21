import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import type { CrawlJobRecord, Phase2Store } from './phase2Db.js';
import { resolvePostgresConnectionString } from './postgresAdapter.js';
import { isPrivateOrUnsafeHost, isValidPublicHttpUrl } from './searchQuality.js';
import { validateSecurityEnvironment } from './security.js';

export type DnsLookupFn = (
  hostname: string
) => Promise<Array<{ address: string; family: number }>>;

export interface UrlValidationResult {
  valid: boolean;
  hostname?: string;
  normalizedUrl?: string;
  reason?: string;
}

const defaultLookupAll: DnsLookupFn = async (hostname: string) => {
  return dns.lookup(hostname, { all: true, verbatim: true });
};

export async function validatePublicTargetUrlWithDns(
  rawUrl: string,
  lookupFn: DnsLookupFn = defaultLookupAll
): Promise<UrlValidationResult> {
  if (!isValidPublicHttpUrl(rawUrl)) {
    return { valid: false, reason: 'URL must be a public http/https URL without credentials or private hostnames.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, reason: 'Malformed URL.' };
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  // Literal IPs (e.g. 1.1.1.1) do not need DNS lookup, though already checked by isValidPublicHttpUrl
  const isLiteralIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(':');
  if (!isLiteralIp) {
    try {
      const records = await lookupFn(host);
      if (!records || records.length === 0) {
        return { valid: false, reason: 'Target domain did not resolve to any public IP address.' };
      }
      for (const rec of records) {
        if (isPrivateOrUnsafeHost(rec.address)) {
          return {
            valid: false,
            reason: `Target domain resolved to a restricted/private IP (${rec.address}).`,
          };
        }
      }
    } catch {
      return { valid: false, reason: 'DNS resolution failed for target domain.' };
    }
  }

  return {
    valid: true,
    hostname: host.replace(/^www\./, ''),
    normalizedUrl: parsed.toString(),
  };
}

export function buildWorkerHmacHeaders(secret: string, rawBody: string, timestampSec?: number): {
  'X-VERIQ-Timestamp': string;
  'X-VERIQ-Signature': string;
} {
  const ts = String(timestampSec ?? Math.floor(Date.now() / 1000));
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`${ts}.${rawBody}`)
    .digest('hex');
  return {
    'X-VERIQ-Timestamp': ts,
    'X-VERIQ-Signature': sig,
  };
}

export interface DispatchResult {
  ok: boolean;
  statusCode: number;
  code: string;
  message: string;
  job?: CrawlJobRecord;
}

export interface WorkerDispatchOptions {
  getEnv?: () => NodeJS.ProcessEnv;
  spawnChild?: typeof spawn;
  fetchFn?: typeof fetch;
  pollTimeoutMs?: number;
  pythonExecutable?: string;
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function dispatchCrawlJob(
  jobId: string,
  store: Phase2Store,
  options?: WorkerDispatchOptions
): Promise<DispatchResult> {
  const getEnv = options?.getEnv ?? (() => process.env);
  const env = getEnv();
  const job = await store.getJobById(jobId);

  if (!job) {
    return {
      ok: false,
      statusCode: 404,
      code: 'JOB_NOT_FOUND',
      message: 'Crawl job not found.',
    };
  }

  if (job.status !== 'queued') {
    return {
      ok: false,
      statusCode: 409,
      code: 'JOB_NOT_QUEUED',
      message: `Job cannot be started because its current status is "${job.status}".`,
      job,
    };
  }

  if ((await store.countRunningJobs(jobId)) > 0) {
    return {
      ok: false,
      statusCode: 409,
      code: 'CONCURRENT_JOB_ACTIVE',
      message: 'Another crawl job is already running. Wait for it to finish or stop it first.',
      job,
    };
  }

  const secEnv = validateSecurityEnvironment({ ...env, STRICT_ENV_VALIDATION: 'false' });
  const workerUrl = (env.CRAWLER_WORKER_URL ?? '').trim();

  if (workerUrl) {
    if (!secEnv.workerRemoteConfigured) {
      return {
        ok: false,
        statusCode: 503,
        code: 'WORKER_MISCONFIGURED',
        message: 'CRAWLER_WORKER_URL is configured without a valid HTTPS URL or CRAWLER_WORKER_HMAC_SECRET.',
        job,
      };
    }

    const fetchImpl = options?.fetchFn ?? fetch;
    const rawBody = JSON.stringify({ jobId });
    const hmacHeaders = buildWorkerHmacHeaders(env.CRAWLER_WORKER_HMAC_SECRET!.trim(), rawBody);
    const endpoint = `${workerUrl.replace(/\/$/, '')}/worker/jobs/start`;

    try {
      const resp = await fetchImpl(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...hmacHeaders,
        },
        body: rawBody,
        signal: AbortSignal.timeout(8000),
      });
      if (!resp.ok) {
        return {
          ok: false,
          statusCode: 502,
          code: 'REMOTE_WORKER_REJECTED',
          message: `Remote crawler worker returned HTTP ${resp.status}.`,
          job: (await store.getJobById(jobId)) ?? job,
        };
      }
      const updated = (await store.getJobById(jobId)) ?? job;
      return {
        ok: true,
        statusCode: updated.status === 'running' || updated.status === 'completed' ? 200 : 202,
        code: updated.status === 'queued' ? 'WORKER_ACCEPTED' : 'WORKER_CONFIRMED',
        message:
          updated.status === 'queued'
            ? 'Remote worker accepted the job dispatch request.'
            : `Worker confirmed job status "${updated.status}".`,
        job: updated,
      };
    } catch {
      return {
        ok: false,
        statusCode: 502,
        code: 'REMOTE_WORKER_UNREACHABLE',
        message: 'Failed to contact the configured remote Python crawler worker.',
        job,
      };
    }
  }

  if (env.VERCEL === '1' || env.VERCEL === 'true') {
    return {
      ok: false,
      statusCode: 503,
      code: 'WORKER_UNAVAILABLE_ON_SERVERLESS',
      message:
        'Python crawler jobs cannot execute locally in Vercel serverless functions. Configure CRAWLER_WORKER_URL and CRAWLER_WORKER_HMAC_SECRET.',
      job,
    };
  }

  if (store.backend === 'sqlite' && store.dbPath === ':memory:') {
    return {
      ok: false,
      statusCode: 503,
      code: 'IN_MEMORY_WORKER_UNSUPPORTED',
      message: 'Subprocess Python worker requires a file-backed database or PostgreSQL connection.',
      job,
    };
  }

  const spawnImpl = options?.spawnChild ?? spawn;
  const pythonBin = options?.pythonExecutable ?? 'python3';
  const childEnv: NodeJS.ProcessEnv = {
    PATH: env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
    PYTHONUNBUFFERED: '1',
    PYTHONPATH: process.cwd(),
  };
  let workerArgs: string[];

  if (store.backend === 'postgres') {
    const pgDsn = resolvePostgresConnectionString(env);
    if (!pgDsn) {
      return {
        ok: false,
        statusCode: 503,
        code: 'DATABASE_NOT_CONFIGURED',
        message: 'PostgreSQL connection parameters are required to dispatch a crawler job.',
        job,
      };
    }
    childEnv.VERIQ_STORAGE_BACKEND = 'postgres';
    childEnv.DATABASE_URL = pgDsn;
    for (const pgKey of ['PGHOST', 'PGPORT', 'PGUSER', 'PGPASSWORD', 'PGDATABASE', 'PGSSLMODE', 'PGSSLROOTCERT', 'PGSSLCERT', 'PGSSLKEY']) {
      if (env[pgKey] !== undefined) {
        childEnv[pgKey] = env[pgKey];
      }
    }
    workerArgs = ['-m', 'crawler.cli', 'run-job', '--job-id', jobId];
  } else {
    childEnv.VERIQ_STORAGE_BACKEND = 'sqlite';
    childEnv.VERIQ_SQLITE_PATH = store.dbPath;
    workerArgs = ['-m', 'crawler.cli', 'run-job', '--job-id', jobId, '--sqlite-path', store.dbPath];
  }

  let exited = false;
  let exitCode: number | null = null;
  let spawnError = false;

  const child = spawnImpl(
    pythonBin,
    workerArgs,
    {
      cwd: process.cwd(),
      env: childEnv,
      shell: false,
      detached: false,
      stdio: 'ignore',
    }
  );

  child.on('error', () => {
    spawnError = true;
    exited = true;
  });
  child.on('exit', (code) => {
    exited = true;
    exitCode = code;
  });

  const pollDeadline = Date.now() + (options?.pollTimeoutMs ?? 1500);
  while (Date.now() < pollDeadline) {
    const latest = await store.getJobById(jobId);
    if (latest && latest.status !== 'queued') {
      child.unref();
      return {
        ok: latest.status !== 'failed',
        statusCode: 200,
        code: 'WORKER_CONFIRMED',
        message: `Worker confirmed job state "${latest.status}".`,
        job: latest,
      };
    }
    if (spawnError || (exited && exitCode !== 0)) {
      break;
    }
    await sleepMs(40);
  }

  const finalCheck = (await store.getJobById(jobId)) ?? job;
  if (finalCheck.status !== 'queued') {
    child.unref();
    return {
      ok: finalCheck.status !== 'failed',
      statusCode: 200,
      code: 'WORKER_CONFIRMED',
      message: `Worker confirmed job state "${finalCheck.status}".`,
      job: finalCheck,
    };
  }

  if (spawnError || exited) {
    return {
      ok: false,
      statusCode: 502,
      code: 'WORKER_EXECUTION_FAILED',
      message: 'Python crawler worker exited before confirming job start.',
      job: finalCheck,
    };
  }

  // Child is alive but hasn't flushed SQLite state yet; never pretend 'running'
  child.unref();
  return {
    ok: false,
    statusCode: 503,
    code: 'WORKER_START_UNCONFIRMED',
    message: 'Worker process spawned but did not confirm job transition within the startup window.',
    job: finalCheck,
  };
}
