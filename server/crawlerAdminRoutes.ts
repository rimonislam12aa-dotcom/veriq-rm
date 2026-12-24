import express from 'express';
import { z } from 'zod';
import { createAuthMiddleware, getClientIp } from './adminAuth.js';
import {
  dispatchCrawlJob,
  validatePublicTargetUrlWithDns,
  type DnsLookupFn,
  type WorkerDispatchOptions,
} from './crawlerWorkerClient.js';
import {
  DatabaseNotConfiguredError,
  JobConflictError,
  type Phase2Store,
} from './phase2Db.js';
import { redactSensitiveText } from './redaction.js';
import { createRateLimiter } from './security.js';
import {
  AuditService,
  createAuditService,
} from './services/auditService.js';
import type { EventService } from './services/eventService.js';

const CreateJobSchema = z
  .object({
    runLabel: z
      .string()
      .trim()
      .min(1)
      .max(80)
      .regex(/^[a-zA-Z0-9._ -]+$/, 'runLabel contains unsupported characters')
      .optional()
      .default('admin-crawl'),
    seedUrls: z.array(z.string().trim().min(8).max(500)).min(1).max(20),
    maxDocuments: z.number().int().min(1).max(1000).optional().default(25),
    maxDepth: z.number().int().min(0).max(2).optional().default(0),
    followLinks: z.boolean().optional().default(false),
    timeoutSec: z.number().int().min(10).max(600).optional().default(120),
  })
  .strict();

const UuidParamSchema = z.string().uuid();

const PaginationQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).optional().default(20),
  offset: z.coerce.number().int().min(0).max(10000).optional().default(0),
});

export interface CrawlerAdminRoutesOptions {
  getEnv?: () => NodeJS.ProcessEnv;
  dnsLookupFn?: DnsLookupFn;
  workerOptions?: WorkerDispatchOptions;
  maxPendingJobs?: number;
  adminRateLimitMax?: number;
  auditService?: AuditService;
  eventService?: EventService;
}

function sendDbError(res: express.Response, err: unknown, fallbackCode: string, fallbackMsg: string): void {
  if (err instanceof DatabaseNotConfiguredError) {
    res.status(503).json({
      code: 'DATABASE_NOT_CONFIGURED',
      message: 'PostgreSQL database is not configured.',
    });
    return;
  }
  if (err instanceof JobConflictError) {
    const status = err.code === 'JOB_NOT_FOUND' ? 404 : 409;
    res.status(status).json({
      code: err.code,
      message: redactSensitiveText(err.message),
    });
    return;
  }
  res.status(500).json({
    code: fallbackCode,
    message: fallbackMsg,
  });
}

export function createCrawlerAdminRouter(
  store: Phase2Store,
  options?: CrawlerAdminRoutesOptions
) {
  const router = express.Router();
  const getEnv = options?.getEnv ?? (() => process.env);
  const auditService = options?.auditService ?? createAuditService({ auditStore: store });
  const eventService = options?.eventService ?? null;
  const { authenticateAdmin, requireRole } = createAuthMiddleware(store, getEnv, {
    auditService,
    eventService: eventService ?? undefined,
  });
  const adminLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: options?.adminRateLimitMax ?? 40,
  });

  router.use(
    (req, res, next) => adminLimiter.middleware(req, res, next),
    authenticateAdmin,
    requireRole('crawler_admin')
  );

  router.post('/jobs', async (req, res) => {
    const parsed = CreateJobSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        code: 'INVALID_JOB_PAYLOAD',
        message: 'Invalid crawl job request parameters.',
        issues: parsed.error.issues.map((i) => i.message),
      });
      return;
    }

    const admin = req.admin!;
    const ip = getClientIp(req);
    const correlationId = eventService?.getCorrelationIdFromRequest(req, res) ?? null;
    const validatedUrls: string[] = [];

    for (const rawUrl of parsed.data.seedUrls) {
      const check = await validatePublicTargetUrlWithDns(rawUrl, options?.dnsLookupFn);
      if (!check.valid || !check.hostname || !check.normalizedUrl) {
        await auditService.recordAuditEvent({
          eventType: 'job_create_blocked',
          actor: admin.username,
          role: admin.role,
          ipAddress: ip,
          status: 'blocked',
          detail: `SSRF/URL check failed: ${check.reason ?? 'invalid_url'}`,
          correlationId,
        });
        if (eventService) {
          await eventService.emitSafe(
            {
              eventType: 'admin.crawl_job_blocked',
              correlationId,
              actor: {
                actorId: admin.username,
                actorKind: 'admin',
                role: admin.role,
                verified: true,
                ipAddress: ip,
              },
              resource: { type: 'crawl_job', id: null },
              metadata: { reason: check.reason ?? 'invalid_url' },
            },
            { audit: false }
          );
        }
        res.status(400).json({
          code: 'SSRF_OR_INVALID_URL',
          message: check.reason ?? 'Target URL failed SSRF safety validation.',
        });
        return;
      }

      let allowed = false;
      try {
        allowed = await store.isDomainAllowed(check.hostname);
      } catch (err) {
        sendDbError(res, err, 'DOMAIN_CHECK_FAILED', 'Failed to verify crawl domain allowlist.');
        return;
      }

      if (!allowed) {
        await auditService.recordAuditEvent({
          eventType: 'job_create_blocked',
          actor: admin.username,
          role: admin.role,
          ipAddress: ip,
          status: 'blocked',
          detail: `Domain not allowlisted or disabled: ${check.hostname}`,
          correlationId,
        });
        if (eventService) {
          await eventService.emitSafe(
            {
              eventType: 'admin.crawl_job_blocked',
              correlationId,
              actor: {
                actorId: admin.username,
                actorKind: 'admin',
                role: admin.role,
                verified: true,
                ipAddress: ip,
              },
              resource: { type: 'domain', id: check.hostname },
              metadata: { reason: 'disallowed_crawl_domain' },
            },
            { audit: false }
          );
        }
        res.status(400).json({
          code: 'DISALLOWED_CRAWL_DOMAIN',
          message: `Domain "${check.hostname}" is not enabled in the approved crawl allowlist.`,
        });
        return;
      }

      validatedUrls.push(check.normalizedUrl);
    }

    try {
      const job = await store.createJob({
        runLabel: parsed.data.runLabel,
        seedUrls: validatedUrls,
        maxDocuments: parsed.data.maxDocuments,
        maxDepth: parsed.data.maxDepth,
        followLinks: parsed.data.followLinks,
        timeoutSec: parsed.data.timeoutSec,
        requestedBy: admin.username,
        maxPendingJobs: options?.maxPendingJobs ?? 5,
      });

      await auditService.recordAuditEvent({
        eventType: 'job_created',
        actor: admin.username,
        role: admin.role,
        ipAddress: ip,
        targetType: 'crawl_job',
        targetId: job.id,
        status: 'success',
        detail: `urls=${validatedUrls.length},maxDocs=${job.maxDocuments}`,
        correlationId,
        strict: true,
      });
      if (eventService) {
        await eventService.emitSafe(
          {
            eventType: 'admin.crawl_job_created',
            correlationId,
            actor: {
              actorId: admin.username,
              actorKind: 'admin',
              role: admin.role,
              verified: true,
              ipAddress: ip,
            },
            resource: { type: 'crawl_job', id: job.id },
            metadata: {
              seedCount: validatedUrls.length,
              maxDocuments: job.maxDocuments,
            },
          },
          { audit: false }
        );
      }

      res.status(201).json({ job });
    } catch (err) {
      sendDbError(res, err, 'JOB_CREATION_FAILED', 'Failed to create crawl job safely.');
    }
  });

  router.get('/jobs', async (req, res) => {
    const parsedQuery = PaginationQuerySchema.safeParse(req.query);
    if (!parsedQuery.success) {
      res.status(400).json({
        code: 'INVALID_PAGINATION',
        message: 'Pagination query parameters limit/offset are invalid.',
      });
      return;
    }

    try {
      const jobs = await store.listJobs(
        Math.min(parsedQuery.data.limit, 50),
        parsedQuery.data.offset
      );
      res.json({
        jobs,
        activeRunningCount: await store.countRunningJobs(),
        frontier: await store.getFrontierObservability(),
      });
    } catch (err) {
      sendDbError(res, err, 'JOB_LIST_FAILED', 'Failed to list crawl jobs.');
    }
  });

  router.get('/frontier/status', async (_req, res) => {
    try {
      res.json({
        frontier: await store.getFrontierObservability(),
      });
    } catch (err) {
      sendDbError(res, err, 'FRONTIER_STATUS_FAILED', 'Failed to load frontier status.');
    }
  });

  router.get('/jobs/:id', async (req, res) => {
    const idCheck = UuidParamSchema.safeParse(req.params.id);
    if (!idCheck.success) {
      res.status(400).json({
        code: 'INVALID_JOB_ID',
        message: 'Job ID must be a valid UUID.',
      });
      return;
    }

    try {
      const job = await store.getJobById(idCheck.data);
      if (!job) {
        res.status(404).json({
          code: 'JOB_NOT_FOUND',
          message: 'Crawl job not found.',
        });
        return;
      }
      res.json({ job });
    } catch (err) {
      sendDbError(res, err, 'JOB_FETCH_FAILED', 'Failed to load crawl job.');
    }
  });

  router.post('/jobs/:id/start', async (req, res) => {
    const idCheck = UuidParamSchema.safeParse(req.params.id);
    if (!idCheck.success) {
      res.status(400).json({
        code: 'INVALID_JOB_ID',
        message: 'Job ID must be a valid UUID.',
      });
      return;
    }

    const admin = req.admin!;
    const ip = getClientIp(req);
    const correlationId = eventService?.getCorrelationIdFromRequest(req, res) ?? null;
    let result;
    try {
      result = await dispatchCrawlJob(idCheck.data, store, {
        getEnv,
        ...options?.workerOptions,
      });
    } catch (err) {
      sendDbError(res, err, 'JOB_START_FAILED', 'Failed to dispatch crawl job.');
      return;
    }

    await auditService.recordAuditEvent({
      eventType: result.ok ? 'job_start_dispatched' : 'job_start_failed',
      actor: admin.username,
      role: admin.role,
      ipAddress: ip,
      targetType: 'crawl_job',
      targetId: idCheck.data,
      status: result.ok ? 'success' : result.statusCode === 409 ? 'blocked' : 'failure',
      detail: `${result.code}: ${result.message}`,
      correlationId,
    });
    if (eventService) {
      await eventService.emitSafe(
        {
          eventType: result.ok ? 'admin.crawl_job_dispatched' : 'admin.crawl_job_start_failed',
          correlationId,
          actor: {
            actorId: admin.username,
            actorKind: 'admin',
            role: admin.role,
            verified: true,
            ipAddress: ip,
          },
          resource: { type: 'crawl_job', id: idCheck.data },
          metadata: result.ok
            ? { workerPid: result.job?.workerPid ?? null }
            : { errorCode: result.code },
        },
        { audit: false }
      );
    }

    res.status(result.statusCode).json({
      ok: result.ok,
      code: result.code,
      message: result.message,
      job: result.job ?? null,
    });
  });

  router.post('/jobs/:id/stop', async (req, res) => {
    const idCheck = UuidParamSchema.safeParse(req.params.id);
    if (!idCheck.success) {
      res.status(400).json({
        code: 'INVALID_JOB_ID',
        message: 'Job ID must be a valid UUID.',
      });
      return;
    }

    const admin = req.admin!;
    const ip = getClientIp(req);
    const correlationId = eventService?.getCorrelationIdFromRequest(req, res) ?? null;
    try {
      const result = await store.requestStopJob(idCheck.data, admin.username, ip);
      if (eventService) {
        await eventService.emitSafe(
          {
            eventType:
              result.outcome === 'cancelled_immediately'
                ? 'admin.crawl_job_cancelled'
                : 'admin.crawl_job_stop_requested',
            correlationId,
            actor: {
              actorId: admin.username,
              actorKind: 'admin',
              role: admin.role,
              verified: true,
              ipAddress: ip,
            },
            resource: { type: 'crawl_job', id: idCheck.data },
            metadata: { outcome: result.outcome },
          },
          { audit: false }
        );
      }
      res.json({
        ok: true,
        outcome: result.outcome,
        job: result.job,
      });
    } catch (err) {
      sendDbError(res, err, 'JOB_STOP_FAILED', 'Failed to update job stop state.');
    }
  });

  router.get('/jobs/:id/status', async (req, res) => {
    const idCheck = UuidParamSchema.safeParse(req.params.id);
    if (!idCheck.success) {
      res.status(400).json({
        code: 'INVALID_JOB_ID',
        message: 'Job ID must be a valid UUID.',
      });
      return;
    }

    try {
      const job = await store.getJobById(idCheck.data);
      if (!job) {
        res.status(404).json({
          code: 'JOB_NOT_FOUND',
          message: 'Crawl job not found.',
        });
        return;
      }

      res.json({
        id: job.id,
        status: job.status,
        crawlRunId: job.crawlRunId,
        workerPid: job.workerPid,
        errorCode: job.errorCode,
        stats: job.stats,
        startedAt: job.startedAt,
        finishedAt: job.finishedAt,
        updatedAt: job.updatedAt,
      });
    } catch (err) {
      sendDbError(res, err, 'JOB_STATUS_FAILED', 'Failed to load job status.');
    }
  });

  router.get('/audit-logs', async (req, res) => {
    const parsedQuery = PaginationQuerySchema.safeParse(req.query);
    if (!parsedQuery.success) {
      res.status(400).json({
        code: 'INVALID_PAGINATION',
        message: 'Pagination query parameters limit/offset are invalid.',
      });
      return;
    }

    try {
      const logs = await store.listAuditLogs(
        parsedQuery.data.limit,
        parsedQuery.data.offset
      );
      res.json({ logs });
    } catch (err) {
      sendDbError(res, err, 'AUDIT_LOG_FETCH_FAILED', 'Failed to retrieve audit logs.');
    }
  });

  return router;
}
