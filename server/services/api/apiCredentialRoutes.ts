import express, { type Request, type Response, type Router } from 'express';
import { z } from 'zod';
import { createAuthMiddleware } from '../../adminAuth.js';
import type { Phase2Store } from '../../phase2Db.js';
import { redactSensitiveText } from '../../redaction.js';
import type { AuditService } from '../auditService.js';
import type { EventService } from '../eventService.js';
import { isValidUuid } from '../idGenerator.js';
import { API_SCOPES } from './apiAuth.js';
import { ForbiddenError, NotFoundError, ServiceUnavailableError, ValidationError } from './apiError.js';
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

/**
 * Granular permission identifiers for the external API control plane.
 *
 * RBAC NOTE: VERIQ's existing JWT auth (`server/adminAuth.ts`) currently defines
 * a single `AdminRole` (`'crawler_admin'`). Until a dedicated `api_admin` role
 * and backing auth schema/claim migration are approved and implemented, these
 * permissions act as an additive authorization boundary layered on top of
 * `authenticateAdmin + requireRole('crawler_admin')` (status: PENDING dedicated role).
 */
export type ApiControlPlanePermission =
  | 'api:organizations:read'
  | 'api:organizations:create'
  | 'api:consumers:read'
  | 'api:consumers:create'
  | 'api:credentials:read'
  | 'api:credentials:issue'
  | 'api:credentials:rotate'
  | 'api:credentials:revoke'
  | 'api:usage:read';

export const API_CONTROL_PLANE_RBAC_STATUS = 'PENDING_DEDICATED_API_ADMIN_ROLE' as const;

export interface CreateApiCredentialRoutesOptions {
  adminStore: Phase2Store;
  credentialStore: ApiCredentialStore;
  usageMeter?: ApiUsageMeter | null;
  auditService?: AuditService | null;
  eventService?: EventService | null;
  /**
   * Optional fine-grained authorization hook evaluated AFTER `authenticateAdmin`
   * and `requireRole('crawler_admin')` pass. Return `false` to fail closed with 403.
   */
  authorizePermission?: (
    req: Request,
    permission: ApiControlPlanePermission
  ) => boolean | Promise<boolean>;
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

  const requireControlPlanePermission = (permission: ApiControlPlanePermission) => {
    return async (req: Request, res: Response, next: express.NextFunction): Promise<void> => {
      const ctx = getRequestContext(req);
      if (!options.authorizePermission) {
        next();
        return;
      }
      try {
        const allowed = await options.authorizePermission(req, permission);
        if (!allowed) {
          await auditLifecycle(req, {
            eventType: 'api_control_plane_forbidden',
            targetType: 'route',
            targetId: req.originalUrl,
            status: 'blocked',
            detail: `Control-plane permission denied: ${permission}.`,
          });
          sendError(
            res,
            new ForbiddenError(`Insufficient control-plane permission: ${permission}.`, {
              code: 'API_CONTROL_PLANE_PERMISSION_DENIED',
            }),
            { ctx }
          );
          return;
        }
        next();
      } catch (err) {
        sendError(res, err, { ctx });
      }
    };
  };

  router.get(
    '/organizations',
    requireControlPlanePermission('api:organizations:read'),
    async (req: Request, res: Response) => {
      const ctx = getRequestContext(req);
      if (typeof options.credentialStore.listOrganizations !== 'function') {
        return sendError(
          res,
          new ServiceUnavailableError('Listing organizations is not supported by this store.', {
            code: 'ORGANIZATION_LIST_UNSUPPORTED',
          }),
          { ctx }
        );
      }
      const rawLimit = typeof req.query.limit === 'string' ? Number(req.query.limit) : undefined;
      const limit =
        rawLimit !== undefined && Number.isFinite(rawLimit)
          ? Math.max(1, Math.min(Math.floor(rawLimit), 200))
          : 100;
      try {
        const organizations = await options.credentialStore.listOrganizations({ limit });
        res.setHeader('Cache-Control', 'no-store');
        return sendSuccess(res, { organizations }, { ctx });
      } catch (err) {
        return sendError(res, err, { ctx });
      }
    }
  );

  router.post(
    '/organizations',
    requireControlPlanePermission('api:organizations:create'),
    async (req: Request, res: Response) => {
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

  router.get(
    '/organizations/:organizationId/consumers',
    requireControlPlanePermission('api:consumers:read'),
    async (req: Request, res: Response) => {
      const ctx = getRequestContext(req);
      if (!UuidParamSchema.safeParse(req.params.organizationId).success) {
        return sendError(
          res,
          new ValidationError('Invalid organizationId.', { code: 'INVALID_ORGANIZATION_ID' }),
          { ctx }
        );
      }
      if (typeof options.credentialStore.listConsumers !== 'function') {
        return sendError(
          res,
          new ServiceUnavailableError('Listing consumers is not supported by this store.', {
            code: 'CONSUMER_LIST_UNSUPPORTED',
          }),
          { ctx }
        );
      }
      const environment =
        req.query.environment === 'live' || req.query.environment === 'test'
          ? req.query.environment
          : undefined;
      const rawLimit = typeof req.query.limit === 'string' ? Number(req.query.limit) : undefined;
      const limit =
        rawLimit !== undefined && Number.isFinite(rawLimit)
          ? Math.max(1, Math.min(Math.floor(rawLimit), 200))
          : 100;
      try {
        const consumers = await options.credentialStore.listConsumers(req.params.organizationId, {
          environment,
          limit,
        });
        res.setHeader('Cache-Control', 'no-store');
        return sendSuccess(res, { consumers }, { ctx });
      } catch (err) {
        return sendError(res, err, { ctx });
      }
    }
  );

  router.post(
    '/organizations/:organizationId/consumers',
    requireControlPlanePermission('api:consumers:create'),
    async (req: Request, res: Response) => {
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

  router.get(
    '/organizations/:organizationId/credentials',
    requireControlPlanePermission('api:credentials:read'),
    async (req: Request, res: Response) => {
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
      res.setHeader('Cache-Control', 'no-store');
      return sendSuccess(res, { credentials }, { ctx });
    } catch (err) {
      return sendError(res, err, { ctx });
    }
  });

  router.get(
    '/organizations/:organizationId/credentials/:credentialId',
    requireControlPlanePermission('api:credentials:read'),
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
      try {
        const credential = await options.credentialStore.getCredentialById(
          req.params.organizationId,
          req.params.credentialId
        );
        if (!credential) {
          return sendError(
            res,
            new NotFoundError('API credential not found for this organization.', {
              code: 'CREDENTIAL_NOT_FOUND',
            }),
            { ctx }
          );
        }
        res.setHeader('Cache-Control', 'no-store');
        return sendSuccess(res, { credential }, { ctx });
      } catch (err) {
        return sendError(res, err, { ctx });
      }
    }
  );

  router.post(
    '/organizations/:organizationId/credentials',
    requireControlPlanePermission('api:credentials:issue'),
    async (req: Request, res: Response) => {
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
    requireControlPlanePermission('api:credentials:rotate'),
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
    requireControlPlanePermission('api:credentials:revoke'),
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

  router.get(
    '/organizations/:organizationId/usage',
    requireControlPlanePermission('api:usage:read'),
    async (req: Request, res: Response) => {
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
    try {
      const summary = options.usageMeter
        ? await options.usageMeter.getSummaryAsync(req.params.organizationId, environment)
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
      res.setHeader('Cache-Control', 'no-store');
      return sendSuccess(res, summary, { ctx });
    } catch (err) {
      return sendError(res, err, { ctx });
    }
  });

  return router;
}
