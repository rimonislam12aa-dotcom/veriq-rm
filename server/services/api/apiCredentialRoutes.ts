import express, { type Request, type Response, type Router } from 'express';
import { z } from 'zod';
import { createAuthMiddleware } from '../../adminAuth.js';
import type { Phase2Store } from '../../phase2Db.js';
import { redactSensitiveText } from '../../redaction.js';
import type { AuditService } from '../auditService.js';
import type { EventService } from '../eventService.js';
import { isValidUuid } from '../idGenerator.js';
import { API_SCOPES } from './apiAuth.js';
import { ValidationError } from './apiError.js';
import { sendError, sendSuccess } from './apiResponse.js';
import type { ApiUsageMeter } from './apiRateLimit.js';
import {
  MAX_ROTATION_GRACE_SEC,
  type ApiCredentialStore,
} from './apiTenantStore.js';
import { getRequestContext } from './requestContext.js';

const UuidParamSchema = z.string().uuid();

const CreateOrganizationSchema = z.object({
  slug: z.string().trim().min(3).max(64),
  name: z.string().trim().min(2).max(160),
  planTier: z.enum(['pilot', 'newsroom', 'research', 'enterprise']).optional(),
  rateLimitRpm: z.number().int().positive().max(100_000).optional(),
  burstLimit: z.number().int().positive().max(10_000).optional(),
  concurrencyLimit: z.number().int().positive().max(1_000).optional(),
  dailyQuota: z.number().int().positive().max(10_000_000).optional(),
  monthlyUnitQuota: z.number().int().positive().max(1_000_000_000).optional(),
}).strict();

const CreateConsumerSchema = z.object({
  name: z.string().trim().min(2).max(120),
  environment: z.enum(['live', 'test']),
  description: z.string().trim().max(300).optional(),
}).strict();

const IssueCredentialSchema = z.object({
  consumerId: z.string().uuid(),
  scopes: z.array(z.enum(API_SCOPES)).min(1).max(API_SCOPES.length).optional(),
  expiresAt: z.string().datetime().optional(),
}).strict();

const RotateCredentialSchema = z.object({
  gracePeriodSec: z.number().int().min(0).max(MAX_ROTATION_GRACE_SEC).optional(),
  scopes: z.array(z.enum(API_SCOPES)).min(1).max(API_SCOPES.length).optional(),
  expiresAt: z.string().datetime().optional(),
}).strict();

const RevokeCredentialSchema = z.object({
  reason: z.string().trim().min(1).max(240).optional(),
}).strict();

export interface CreateApiCredentialRoutesOptions {
  adminStore: Phase2Store;
  credentialStore: ApiCredentialStore;
  usageMeter?: ApiUsageMeter | null;
  auditService?: AuditService | null;
  eventService?: EventService | null;
  getEnv?: () => NodeJS.ProcessEnv;
}

/**
 * Administrative control-plane routes for external API tenant and credential lifecycle:
 * - Organization creation
 * - Consumer creation (live / test)
 * - Credential issuance (returns plaintext secret ONCE with Cache-Control: no-store)
 * - Credential rotation (with bounded grace window, returns new plaintext secret ONCE)
 * - Credential revocation (immediate invalidation)
 * - Credential metadata listing (NEVER returns secret digests or plaintext secrets)
 * - Sanitized tenant usage summary (billing integration marked PENDING)
 *
 * Protected by existing VERIQ crawler_admin JWT authentication and revocation checks.
 */
export function createApiCredentialAdminRouter(
  options: CreateApiCredentialRoutesOptions
): Router {
  const router = express.Router();
  const getEnv = options.getEnv ?? (() => process.env);
  const { authenticateAdmin, requireRole } = createAuthMiddleware(
    options.adminStore,
    getEnv,
    {
      auditService: options.auditService ?? undefined,
      eventService: options.eventService ?? undefined,
    }
  );

  const auditLifecycle = async (
    req: Request,
    params: {
      eventType: string;
      targetType: string;
      targetId: string | null;
      status: 'success' | 'blocked' | 'failure';
      detail: string;
    }
  ) => {
    if (!options.auditService) return;
    try {
      const ctx = getRequestContext(req);
      await options.auditService.recordAuditEvent({
        eventType: params.eventType,
        actor: req.admin?.username ?? 'admin',
        role: req.admin?.role ?? 'crawler_admin',
        ipAddress: ctx?.clientIp ?? null,
        targetType: params.targetType,
        targetId: params.targetId,
        status: params.status,
        detail: redactSensitiveText(params.detail, { maxLength: 300 }),
        correlationId: ctx?.correlationId ?? null,
      });
    } catch {
      // Non-fatal audit write failure
    }
  };

  router.use((_req, res, next) => {
    res.locals.veriqApiVersion = 'v1';
    next();
  });
  router.use(authenticateAdmin, requireRole('crawler_admin'));

  router.post('/organizations', async (req: Request, res: Response) => {
    const ctx = getRequestContext(req);
    const parsed = CreateOrganizationSchema.safeParse(req.body);
    if (!parsed.success) {
      return sendError(
        res,
        new ValidationError('Invalid organization payload.', {
          code: 'INVALID_ORGANIZATION_PAYLOAD',
        }),
        { ctx }
      );
    }
    try {
      const org = await options.credentialStore.createOrganization(parsed.data);
      await auditLifecycle(req, {
        eventType: 'api_organization_created',
        targetType: 'organization',
        targetId: org.id,
        status: 'success',
        detail: `Created API organization slug=${org.slug} plan=${org.planTier}.`,
      });
      return sendSuccess(res, org, { ctx, statusCode: 201 });
    } catch (err) {
      return sendError(res, err, { ctx });
    }
  });

  router.post('/organizations/:organizationId/consumers', async (req: Request, res: Response) => {
    const ctx = getRequestContext(req);
    if (!UuidParamSchema.safeParse(req.params.organizationId).success) {
      return sendError(
        res,
        new ValidationError('Invalid organizationId.', { code: 'INVALID_ORGANIZATION_ID' }),
        { ctx }
      );
    }
    const parsed = CreateConsumerSchema.safeParse(req.body);
    if (!parsed.success) {
      return sendError(
        res,
        new ValidationError('Invalid consumer payload.', { code: 'INVALID_CONSUMER_PAYLOAD' }),
        { ctx }
      );
    }
    try {
      const consumer = await options.credentialStore.createConsumer({
        organizationId: req.params.organizationId,
        ...parsed.data,
      });
      await auditLifecycle(req, {
        eventType: 'api_consumer_created',
        targetType: 'api_consumer',
        targetId: consumer.id,
        status: 'success',
        detail: `Created API consumer env=${consumer.environment} for org=${consumer.organizationId}.`,
      });
      return sendSuccess(res, consumer, { ctx, statusCode: 201 });
    } catch (err) {
      return sendError(res, err, { ctx });
    }
  });

  router.get('/organizations/:organizationId/credentials', async (req: Request, res: Response) => {
    const ctx = getRequestContext(req);
    if (!UuidParamSchema.safeParse(req.params.organizationId).success) {
      return sendError(
        res,
        new ValidationError('Invalid organizationId.', { code: 'INVALID_ORGANIZATION_ID' }),
        { ctx }
      );
    }
    try {
      const consumerId =
        typeof req.query.consumerId === 'string' && isValidUuid(req.query.consumerId)
          ? req.query.consumerId
          : undefined;
      const environment =
        req.query.environment === 'live' || req.query.environment === 'test'
          ? req.query.environment
          : undefined;
      const credentials = await options.credentialStore.listCredentials(
        req.params.organizationId,
        { consumerId, environment }
      );
      return sendSuccess(res, { credentials }, { ctx });
    } catch (err) {
      return sendError(res, err, { ctx });
    }
  });

  router.post('/organizations/:organizationId/credentials', async (req: Request, res: Response) => {
    const ctx = getRequestContext(req);
    if (!UuidParamSchema.safeParse(req.params.organizationId).success) {
      return sendError(
        res,
        new ValidationError('Invalid organizationId.', { code: 'INVALID_ORGANIZATION_ID' }),
        { ctx }
      );
    }
    const parsed = IssueCredentialSchema.safeParse(req.body);
    if (!parsed.success) {
      return sendError(
        res,
        new ValidationError('Invalid credential issuance payload.', {
          code: 'INVALID_CREDENTIAL_PAYLOAD',
        }),
        { ctx }
      );
    }
    try {
      const issued = await options.credentialStore.issueCredential({
        organizationId: req.params.organizationId,
        consumerId: parsed.data.consumerId,
        scopes: parsed.data.scopes,
        expiresAt: parsed.data.expiresAt,
        env: getEnv(),
      });
      await auditLifecycle(req, {
        eventType: 'api_credential_issued',
        targetType: 'api_credential',
        targetId: issued.credential.id,
        status: 'success',
        detail: `Issued API credential prefix=${issued.credential.keyPrefix} env=${issued.credential.environment} org=${issued.credential.organizationId}.`,
      });
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');
      return sendSuccess(
        res,
        {
          apiKey: issued.apiKey,
          credential: issued.credential,
          warning: 'Store this API key securely now. It will not be shown again.',
        },
        { ctx, statusCode: 201 }
      );
    } catch (err) {
      return sendError(res, err, { ctx });
    }
  });

  router.post(
    '/organizations/:organizationId/credentials/:credentialId/rotate',
    async (req: Request, res: Response) => {
      const ctx = getRequestContext(req);
      if (
        !UuidParamSchema.safeParse(req.params.organizationId).success ||
        !UuidParamSchema.safeParse(req.params.credentialId).success
      ) {
        return sendError(
          res,
          new ValidationError('Invalid organizationId or credentialId.', {
            code: 'INVALID_IDENTIFIER',
          }),
          { ctx }
        );
      }
      const parsed = RotateCredentialSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        return sendError(
          res,
          new ValidationError('Invalid rotation payload.', { code: 'INVALID_ROTATION_PAYLOAD' }),
          { ctx }
        );
      }
      try {
        const rotated = await options.credentialStore.rotateCredential({
          organizationId: req.params.organizationId,
          credentialId: req.params.credentialId,
          gracePeriodSec: parsed.data.gracePeriodSec,
          scopes: parsed.data.scopes,
          expiresAt: parsed.data.expiresAt,
          env: getEnv(),
        });
        await auditLifecycle(req, {
          eventType: 'api_credential_rotated',
          targetType: 'api_credential',
          targetId: rotated.issued.credential.id,
          status: 'success',
          detail: `Rotated API credential old=${rotated.previous.id} new=${rotated.issued.credential.id} org=${rotated.issued.credential.organizationId}.`,
        });
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Pragma', 'no-cache');
        return sendSuccess(
          res,
          {
            previous: rotated.previous,
            apiKey: rotated.issued.apiKey,
            credential: rotated.issued.credential,
            warning: 'Store the rotated API key securely now. It will not be shown again.',
          },
          { ctx, statusCode: 201 }
        );
      } catch (err) {
        return sendError(res, err, { ctx });
      }
    }
  );

  router.post(
    '/organizations/:organizationId/credentials/:credentialId/revoke',
    async (req: Request, res: Response) => {
      const ctx = getRequestContext(req);
      if (
        !UuidParamSchema.safeParse(req.params.organizationId).success ||
        !UuidParamSchema.safeParse(req.params.credentialId).success
      ) {
        return sendError(
          res,
          new ValidationError('Invalid organizationId or credentialId.', {
            code: 'INVALID_IDENTIFIER',
          }),
          { ctx }
        );
      }
      const parsed = RevokeCredentialSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        return sendError(
          res,
          new ValidationError('Invalid revocation payload.', { code: 'INVALID_REVOCATION_PAYLOAD' }),
          { ctx }
        );
      }
      try {
        const revoked = await options.credentialStore.revokeCredential({
          organizationId: req.params.organizationId,
          credentialId: req.params.credentialId,
          reason: parsed.data.reason,
        });
        await auditLifecycle(req, {
          eventType: 'api_credential_revoked',
          targetType: 'api_credential',
          targetId: revoked.id,
          status: 'success',
          detail: `Revoked API credential id=${revoked.id} org=${revoked.organizationId} reason=${revoked.revocationReason ?? 'unspecified'}.`,
        });
        return sendSuccess(res, { credential: revoked }, { ctx });
      } catch (err) {
        return sendError(res, err, { ctx });
      }
    }
  );

  router.get('/organizations/:organizationId/usage', async (req: Request, res: Response) => {
    const ctx = getRequestContext(req);
    if (!UuidParamSchema.safeParse(req.params.organizationId).success) {
      return sendError(
        res,
        new ValidationError('Invalid organizationId.', { code: 'INVALID_ORGANIZATION_ID' }),
        { ctx }
      );
    }
    const environment =
      req.query.environment === 'live' || req.query.environment === 'test'
        ? req.query.environment
        : undefined;
    const summary = options.usageMeter
      ? options.usageMeter.getSummary(req.params.organizationId, environment)
      : {
          organizationId: req.params.organizationId.toLowerCase(),
          environment: environment ?? 'all',
          totalRequests: 0,
          totalUnits: 0,
          errorCount: 0,
          byEndpoint: {},
          lastRequestAt: null,
          billingStatus: 'PENDING' as const,
        };
    return sendSuccess(res, summary, { ctx });
  });

  return router;
}
