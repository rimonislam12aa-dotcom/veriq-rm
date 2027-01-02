import express, { type NextFunction, type Request, type Response, type Router } from 'express';
import { z } from 'zod';
import { logStructured } from '../../logger.js';
import { getSanitizedPgDiagnostics } from '../../postgresAdapter.js';
import {
  API_SCOPES,
  assertApiScope,
  type ApiEnvironment,
  type ApiKeyAuthService,
} from './apiAuth.js';
import {
  AuthenticationError,
  classifyError,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from './apiError.js';
import type { ApiUsageMeter, ApiUsageSummary, TenantRateLimiter } from './apiRateLimit.js';
import { sendError, sendSuccess } from './apiResponse.js';
import { MAX_ROTATION_GRACE_SEC } from './apiTenantStore.js';
import { getRequestContext } from './requestContext.js';
import {
  createUnifiedAuthService,
  type UnifiedAuthService,
} from './unifiedAuth.js';
import {
  assertNoUntrustedOwnershipClaims,
  type OrganizationMembershipService,
  type RolePermissionEntry,
} from '../organizationMembershipService.js';
import type { UserAuthService } from '../userAuthService.js';
import {
  toPublicUserSummary,
  type ApiOrganizationRecord,
  type OrganizationMemberRecord,
  type PublicOwnedApiCredentialSummary,
  type UserIdentityStore,
  type UserRecord,
} from '../userIdentityStore.js';

const UuidSchema = z.string().uuid();

const CreateDeveloperKeySchema = z
  .object({
    organizationId: z.string().uuid().optional(),
    consumerId: z.string().uuid().optional(),
    environment: z.enum(['live', 'test']).optional(),
    label: z.string().trim().min(1).max(80).nullable().optional(),
    scopes: z.array(z.enum(API_SCOPES)).min(1).max(API_SCOPES.length).optional(),
    expiresAt: z.string().datetime().optional(),
  })
  .strict();

const RenameDeveloperKeySchema = z
  .object({
    label: z.string().trim().min(1).max(80).nullable(),
  })
  .strict();

const RotateDeveloperKeySchema = z
  .object({
    gracePeriodSec: z.number().int().min(0).max(MAX_ROTATION_GRACE_SEC).optional(),
    label: z.string().trim().min(1).max(80).nullable().optional(),
    scopes: z.array(z.enum(API_SCOPES)).min(1).max(API_SCOPES.length).optional(),
    expiresAt: z.string().datetime().optional(),
  })
  .strict();

const RevokeDeveloperKeySchema = z
  .object({
    reason: z.string().trim().min(1).max(240).optional(),
  })
  .strict();

export interface CreateDeveloperApiRouterOptions {
  authService: UserAuthService;
  membershipService: OrganizationMembershipService;
  store: UserIdentityStore;
  apiAuthService?: ApiKeyAuthService | null;
  unifiedAuth?: UnifiedAuthService;
  tenantRateLimiter?: TenantRateLimiter | null;
  usageMeter?: ApiUsageMeter | null;
  dashboardLimiter?: {
    middleware: (req: Request, res: Response, next: NextFunction) => void;
  };
  getEnv?: () => NodeJS.ProcessEnv;
}

const DEVELOPER_ENDPOINT_CATALOG = [
  {
    method: 'POST',
    path: '/api/v1/evidence/claims/extract',
    scope: 'evidence:extract',
    requiresAiKey: false,
    description: 'Extract structured verification claims deterministically from text or query.',
  },
  {
    method: 'POST',
    path: '/api/v1/evidence/verify',
    scope: 'evidence:verify',
    requiresAiKey: false,
    description:
      'Execute independent multi-provider evidence retrieval, credibility scoring, and stance verification.',
  },
  {
    method: 'POST',
    path: '/api/v1/workflow/investigate',
    scope: 'evidence:verify',
    requiresAiKey: false,
    description:
      'Run the full end-to-end verification pipeline with optional AI synthesis and deterministic fallback.',
  },
  {
    method: 'GET',
    path: '/api/v1/evidence/verify/:id',
    scope: 'evidence:read',
    requiresAiKey: false,
    description: 'Retrieve a previously persisted verification report by identifier.',
  },
  {
    method: 'GET',
    path: '/api/v1/evidence/health',
    scope: null,
    requiresAiKey: false,
    description: 'Inspect Evidence Intelligence Engine readiness and dependency status.',
  },
  {
    method: 'GET',
    path: '/api/v1/developer',
    scope: null,
    requiresAiKey: false,
    description: 'Inspect authenticated workspace limits, supported scopes, and endpoint catalog.',
  },
  {
    method: 'GET',
    path: '/api/v1/developer/usage',
    scope: 'evidence:read',
    requiresAiKey: false,
    description: 'Inspect metered API usage counters for your workspace or credential.',
  },
] as const;

function setV1NoStoreHeaders(res: Response): void {
  res.locals = res.locals || {};
  res.locals.veriqApiVersion = 'v1';
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
}

function parseUuidValue(raw: unknown, label: string): string {
  const parsed = UuidSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ValidationError(`Invalid ${label} parameter.`, {
      code: 'INVALID_IDENTIFIER',
    });
  }
  return parsed.data.toLowerCase();
}

function parseOptionalEnvQuery(raw: unknown): ApiEnvironment | undefined {
  if (raw === undefined || raw === null || raw === '') return undefined;
  if (raw === 'live' || raw === 'test') return raw;
  throw new ValidationError('Invalid environment filter. Expected "live" or "test".', {
    code: 'INVALID_ENVIRONMENT',
  });
}

function assertNoUntrustedCreateKeyClaims(body: unknown): void {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return;
  const copy = { ...(body as Record<string, unknown>) };
  // organizationId is validated server-side against user membership; reject all other ownership fields
  delete copy.organizationId;
  assertNoUntrustedOwnershipClaims(copy);
}

function logDeveloperRouteFailure(
  endpoint: string,
  req: Request,
  res: Response,
  err: unknown,
  storageBackend: string,
  stage: string
): void {
  const apiError = classifyError(err);
  const pgDiag = getSanitizedPgDiagnostics(err);
  const correlationId =
    getRequestContext(req)?.correlationId ??
    (typeof res.locals?.veriqCorrelationId === 'string'
      ? res.locals.veriqCorrelationId
      : undefined);

  logStructured(
    apiError.statusCode >= 500 ? 'error' : 'warn',
    'developer.api.failed',
    'Developer API request failed.',
    {
      context: {
        endpoint,
        method: req.method,
        stage,
        errorCode: apiError.code,
        statusCode: apiError.statusCode,
        ...(pgDiag.code ? { pgCode: pgDiag.code } : {}),
        ...(pgDiag.constraint ? { constraint: pgDiag.constraint } : {}),
        ...(pgDiag.table ? { table: pgDiag.table } : {}),
        storageBackend,
        ...(correlationId ? { correlationId } : {}),
      },
    }
  );
}

function filterUsageForRole(
  usage: ApiUsageSummary,
  user: UserRecord,
  role: OrganizationMemberRecord['role'],
  permissions: RolePermissionEntry,
  visibleCredentials: PublicOwnedApiCredentialSummary[]
): ApiUsageSummary {
  const filteredByCredential: NonNullable<ApiUsageSummary['byCredential']> = {};
  if (usage.byCredential) {
    if (permissions.listKeysScope === 'org_user_owned' || permissions.listKeysScope === 'own') {
      const allowedIds = new Set(
        visibleCredentials
          .filter((c) => {
            if (permissions.listKeysScope === 'own') {
              return c.ownerUserId === user.id && c.createdByActorKind === 'registered_user';
            }
            return c.createdByActorKind === 'registered_user';
          })
          .map((c) => c.id)
      );
      for (const [credId, stats] of Object.entries(usage.byCredential)) {
        if (allowedIds.has(credId)) {
          filteredByCredential[credId] = stats;
        }
      }
    }
  }
  return {
    ...usage,
    byCredential: filteredByCredential,
  };
}

/**
 * Self-service Developer & API Key Management Router mounted under `/api/v1`.
 *
 * Exposes `/api/v1/keys*` (cookie session + CSRF) and `/api/v1/developer*`
 * (dual auth: `X-API-Key` / `Bearer veriq_...` OR registered-user session cookie).
 * Unmatched paths pass straight through to `createOrchestratedApiRouter`.
 */
export function createDeveloperApiRouter(options: CreateDeveloperApiRouterOptions): Router {
  const router = express.Router();
  const {
    authService,
    membershipService,
    store,
    apiAuthService,
    tenantRateLimiter,
    usageMeter,
    dashboardLimiter,
  } = options;
  const getEnv = options.getEnv ?? (() => process.env);

  const keysRouter = express.Router();
  keysRouter.use((_req, res, next) => {
    setV1NoStoreHeaders(res);
    next();
  });
  if (dashboardLimiter) {
    keysRouter.use((req, res, next) => dashboardLimiter.middleware(req, res, next));
  }
  keysRouter.use(express.json({ limit: '64kb' }));
  keysRouter.use(authService.requireUserAuth);

  keysRouter.get('/', async (req: Request, res: Response) => {
    try {
      const user = req.userAuth!.user;
      const orgIdFilter =
        typeof req.query.organizationId === 'string' && req.query.organizationId.trim()
          ? parseUuidValue(req.query.organizationId, 'organizationId')
          : undefined;
      const consumerIdFilter =
        typeof req.query.consumerId === 'string' && req.query.consumerId.trim()
          ? parseUuidValue(req.query.consumerId, 'consumerId')
          : undefined;
      const environmentFilter = parseOptionalEnvQuery(req.query.environment);

      let targetEntries: Array<{
        organization: ApiOrganizationRecord;
        membership: OrganizationMemberRecord;
        permissions: RolePermissionEntry;
      }> = [];

      if (orgIdFilter) {
        const ctx = await membershipService.authorizeOrgAccess(user, orgIdFilter, 'keys:list');
        targetEntries = [ctx];
      } else {
        const activeOrgs = await membershipService.listActiveOrganizationsForUser(user);
        targetEntries = activeOrgs
          .map((item) => ({
            organization: item.organization,
            membership: item.membership,
            permissions: membershipService.getRolePermissions(item.membership.role),
          }))
          .filter((entry) => entry.permissions.listKeysScope !== 'none');
      }

      const keyResults = await Promise.all(
        targetEntries.map(async (entry) => {
          const rawCreds = await store.listCredentialsForOrganization(entry.organization.id, {
            ...(entry.permissions.listKeysScope === 'own' ? { ownerUserId: user.id } : {}),
            ...(consumerIdFilter ? { consumerId: consumerIdFilter } : {}),
            ...(environmentFilter ? { environment: environmentFilter } : {}),
          });
          return membershipService.filterCredentialsForRole(
            entry.membership.role,
            user.id,
            rawCreds
          );
        })
      );

      const apiKeys = keyResults.flat().sort((a, b) => b.createdAt.localeCompare(a.createdAt));

      sendSuccess(
        res,
        {
          apiKeys,
          total: apiKeys.length,
          organizations: targetEntries.map((entry) => ({
            organization: entry.organization,
            membership: entry.membership,
            permissions: entry.permissions,
          })),
        },
        { req, statusCode: 200 }
      );
    } catch (err) {
      logDeveloperRouteFailure('/api/v1/keys', req, res, err, store.backend, 'list_keys');
      sendError(res, err, { req });
    }
  });

  keysRouter.post('/', authService.requireCsrf, async (req: Request, res: Response) => {
    try {
      assertNoUntrustedCreateKeyClaims(req.body);
      const parsed = CreateDeveloperKeySchema.parse(req.body ?? {});
      const user = req.userAuth!.user;
      const environment: ApiEnvironment = parsed.environment ?? 'test';

      let targetOrgId = parsed.organizationId?.toLowerCase();
      if (targetOrgId) {
        await membershipService.authorizeOrgAccess(user, targetOrgId, 'keys:create');
      } else {
        const activeOrgs = await membershipService.listActiveOrganizationsForUser(user);
        if (activeOrgs.length === 0) {
          const provisioned = await store.provisionPersonalDeveloperWorkspace({
            userId: user.id,
            displayName: user.displayName,
          });
          targetOrgId = provisioned.organization.id;
        } else {
          const writable = activeOrgs.find(
            (item) => membershipService.getRolePermissions(item.membership.role).canCreateKeys
          );
          if (!writable) {
            throw new ForbiddenError('Insufficient role permissions to create API keys.', {
              code: 'INSUFFICIENT_ROLE',
            });
          }
          targetOrgId = writable.organization.id;
        }
      }

      const consumer = parsed.consumerId
        ? await membershipService.requireConsumerInOrganization(
            targetOrgId,
            parsed.consumerId.toLowerCase(),
            parsed.environment
          )
        : await store.ensureDefaultConsumerForOrganization({
            organizationId: targetOrgId,
            environment,
          });

      const issued = await store.issueOwnedCredential({
        organizationId: targetOrgId,
        consumerId: consumer.id,
        actorUserId: user.id,
        ownerUserId: user.id,
        scopes: parsed.scopes,
        label: parsed.label,
        expiresAt: parsed.expiresAt,
        env: getEnv(),
      });

      sendSuccess(
        res,
        {
          apiKey: issued.apiKey,
          credential: issued.credential,
          organizationId: targetOrgId,
          consumerId: consumer.id,
          warning: 'Store this API key securely now. It will not be shown again.',
        },
        { req, statusCode: 201 }
      );
    } catch (err) {
      logDeveloperRouteFailure('/api/v1/keys', req, res, err, store.backend, 'create_key');
      sendError(res, err, { req });
    }
  });

  keysRouter.patch('/:id', authService.requireCsrf, async (req: Request, res: Response) => {
    try {
      assertNoUntrustedOwnershipClaims(req.body);
      const user = req.userAuth!.user;
      const credentialId = parseUuidValue(req.params.id, 'id');
      const parsed = RenameDeveloperKeySchema.parse(req.body ?? {});

      const found = await store.findCredentialForUserAcrossOrganizations({
        userId: user.id,
        credentialId,
      });
      if (!found) {
        throw new NotFoundError('API credential not found.', {
          code: 'API_CREDENTIAL_NOT_FOUND',
        });
      }

      const authz = await membershipService.authorizeCredentialAccess(
        user,
        found.organization.id,
        found.credential.id,
        'keys:rename'
      );

      const credential = await store.renameOwnedCredential({
        organizationId: found.organization.id,
        credentialId: found.credential.id,
        actorUserId: user.id,
        label: parsed.label,
        allowAdminCredentialManagement: authz.allowAdminCredentialManagement,
      });

      sendSuccess(res, { credential }, { req, statusCode: 200 });
    } catch (err) {
      logDeveloperRouteFailure('/api/v1/keys/:id', req, res, err, store.backend, 'rename_key');
      sendError(res, err, { req });
    }
  });

  keysRouter.post('/:id/rotate', authService.requireCsrf, async (req: Request, res: Response) => {
    try {
      assertNoUntrustedOwnershipClaims(req.body);
      const user = req.userAuth!.user;
      const credentialId = parseUuidValue(req.params.id, 'id');
      const parsed = RotateDeveloperKeySchema.parse(req.body ?? {});

      const found = await store.findCredentialForUserAcrossOrganizations({
        userId: user.id,
        credentialId,
      });
      if (!found) {
        throw new NotFoundError('API credential not found.', {
          code: 'API_CREDENTIAL_NOT_FOUND',
        });
      }

      const authz = await membershipService.authorizeCredentialAccess(
        user,
        found.organization.id,
        found.credential.id,
        'keys:rotate'
      );

      const rotated = await store.rotateOwnedCredential({
        organizationId: found.organization.id,
        credentialId: found.credential.id,
        actorUserId: user.id,
        gracePeriodSec: parsed.gracePeriodSec,
        scopes: parsed.scopes,
        label: parsed.label,
        expiresAt: parsed.expiresAt,
        allowAdminCredentialManagement: authz.allowAdminCredentialManagement,
        env: getEnv(),
      });

      sendSuccess(
        res,
        {
          previous: rotated.previous,
          apiKey: rotated.issued.apiKey,
          credential: rotated.issued.credential,
          warning: 'Store the rotated API key securely now. It will not be shown again.',
        },
        { req, statusCode: 201 }
      );
    } catch (err) {
      logDeveloperRouteFailure('/api/v1/keys/:id/rotate', req, res, err, store.backend, 'rotate_key');
      sendError(res, err, { req });
    }
  });

  keysRouter.delete('/:id', authService.requireCsrf, async (req: Request, res: Response) => {
    try {
      assertNoUntrustedOwnershipClaims(req.body);
      const user = req.userAuth!.user;
      const credentialId = parseUuidValue(req.params.id, 'id');
      const parsed = RevokeDeveloperKeySchema.parse(req.body ?? {});

      const found = await store.findCredentialForUserAcrossOrganizations({
        userId: user.id,
        credentialId,
      });
      if (!found) {
        throw new NotFoundError('API credential not found.', {
          code: 'API_CREDENTIAL_NOT_FOUND',
        });
      }

      const authz = await membershipService.authorizeCredentialAccess(
        user,
        found.organization.id,
        found.credential.id,
        'keys:revoke'
      );

      const credential = await store.revokeOwnedCredential({
        organizationId: found.organization.id,
        credentialId: found.credential.id,
        actorUserId: user.id,
        reason: parsed.reason,
        allowAdminCredentialManagement: authz.allowAdminCredentialManagement,
      });

      sendSuccess(res, { credential }, { req, statusCode: 200 });
    } catch (err) {
      logDeveloperRouteFailure('/api/v1/keys/:id', req, res, err, store.backend, 'revoke_key');
      sendError(res, err, { req });
    }
  });

  const devRouter = express.Router();
  devRouter.use((_req, res, next) => {
    setV1NoStoreHeaders(res);
    next();
  });
  const unifiedAuth =
    options.unifiedAuth ??
    createUnifiedAuthService({
      apiAuthService: apiAuthService ?? null,
      getEnv,
    });
  devRouter.use(unifiedAuth.middleware({ policy: 'external_api_or_session' }));
  if (tenantRateLimiter) {
    devRouter.use(
      tenantRateLimiter.middleware(
        dashboardLimiter
          ? (req, res, next) => dashboardLimiter.middleware(req, res, next)
          : undefined
      )
    );
  } else if (dashboardLimiter) {
    devRouter.use((req, res, next) => dashboardLimiter.middleware(req, res, next));
  }
  if (usageMeter) {
    devRouter.use((req, res, next) => {
      const startedMs = Date.now();
      res.once('finish', () => {
        const ctx = getRequestContext(req);
        const principal = ctx?.apiPrincipal;
        if (!principal) return;
        usageMeter.record({
          principal,
          endpoint: `/api/v1/developer${req.path === '/' ? '' : req.path}`,
          method: req.method,
          statusCode: res.statusCode,
          units: 1,
          durationMs: Math.max(0, Date.now() - startedMs),
          timestamp: new Date().toISOString(),
        });
      });
      next();
    });
  }

  const resolvePortalActor = async (req: Request, res: Response) => {
    const ctx = getRequestContext(req);
    const apiPrincipal =
      ctx?.apiPrincipal ??
      (res.locals?.veriqApiPrincipal as NonNullable<typeof ctx>['apiPrincipal'] | undefined);
    if (apiPrincipal) {
      return { kind: 'api_key' as const, principal: apiPrincipal };
    }
    const sessionCheck = await authService.validateRequestSession(req);
    if (!sessionCheck.valid || !sessionCheck.user || !sessionCheck.session) {
      if (sessionCheck.status === 'account_inactive') {
        authService.clearSessionCookie(req, res);
        throw new ForbiddenError('This user account is not active.', {
          code: 'ACCOUNT_INACTIVE',
        });
      }
      throw new AuthenticationError(
        'Provide an API key (X-API-Key / Bearer token) or active account session.',
        { code: 'UNAUTHENTICATED' }
      );
    }
    return { kind: 'user_session' as const, user: sessionCheck.user };
  };

  devRouter.get('/', async (req: Request, res: Response) => {
    try {
      const actor = await resolvePortalActor(req, res);
      if (actor.kind === 'api_key') {
        const p = actor.principal;
        sendSuccess(
          res,
          {
            authMode: 'api_key',
            platform: 'VERIQ Developer Platform',
            version: '1.0',
            evidenceEngine: {
              independentExecution: true,
              aiSynthesisOptional: true,
              geminiRequired: false,
            },
            principal: {
              organizationId: p.organizationId,
              organizationSlug: p.organizationSlug,
              organizationName: p.organizationName,
              planTier: p.planTier,
              consumerId: p.consumerId,
              consumerName: p.consumerName,
              credentialId: p.credentialId,
              keyPrefix: p.keyPrefix,
              environment: p.environment,
              scopes: [...p.scopes],
              limits: {
                rateLimitRpm: p.rateLimitRpm,
                burstLimit: p.burstLimit,
                concurrencyLimit: p.concurrencyLimit,
                dailyQuota: p.dailyQuota,
                monthlyUnitQuota: p.monthlyUnitQuota,
              },
            },
            supportedScopes: API_SCOPES,
            endpoints: DEVELOPER_ENDPOINT_CATALOG,
          },
          { req, statusCode: 200 }
        );
        return;
      }

      const memberships = await membershipService.listActiveOrganizationsForUser(actor.user);
      sendSuccess(
        res,
        {
          authMode: 'user_session',
          platform: 'VERIQ Developer Platform',
          version: '1.0',
          evidenceEngine: {
            independentExecution: true,
            aiSynthesisOptional: true,
            geminiRequired: false,
          },
          user: toPublicUserSummary(actor.user),
          organizations: memberships.map((item) => ({
            organization: item.organization,
            membership: item.membership,
            permissions: membershipService.getRolePermissions(item.membership.role),
          })),
          supportedScopes: API_SCOPES,
          endpoints: DEVELOPER_ENDPOINT_CATALOG,
        },
        { req, statusCode: 200 }
      );
    } catch (err) {
      logDeveloperRouteFailure('/api/v1/developer', req, res, err, store.backend, 'portal_overview');
      sendError(res, err, { req });
    }
  });

  devRouter.get('/usage', async (req: Request, res: Response) => {
    try {
      const actor = await resolvePortalActor(req, res);
      const envFilter = parseOptionalEnvQuery(req.query.environment);

      if (actor.kind === 'api_key') {
        const p = actor.principal;
        assertApiScope(p, 'evidence:read');
        const targetEnv = envFilter ?? p.environment;
        const summary: ApiUsageSummary = usageMeter
          ? await usageMeter.getSummaryAsync(p.organizationId, targetEnv)
          : {
              organizationId: p.organizationId,
              environment: targetEnv,
              totalRequests: 0,
              totalUnits: 0,
              errorCount: 0,
              byEndpoint: {},
              byCredential: {},
              lastRequestAt: null,
              billingStatus: 'PENDING',
            };
        const ownStats = summary.byCredential?.[p.credentialId];
        sendSuccess(
          res,
          {
            authMode: 'api_key',
            usage: {
              ...summary,
              byCredential: ownStats ? { [p.credentialId]: ownStats } : {},
            },
          },
          { req, statusCode: 200 }
        );
        return;
      }

      const orgIdParam =
        typeof req.query.organizationId === 'string' && req.query.organizationId.trim()
          ? parseUuidValue(req.query.organizationId, 'organizationId')
          : undefined;

      let targetOrgId = orgIdParam;
      let authCtx: Awaited<ReturnType<OrganizationMembershipService['authorizeOrgAccess']>> | null =
        null;

      if (targetOrgId) {
        authCtx = await membershipService.authorizeOrgAccess(actor.user, targetOrgId, 'org:read');
      } else {
        const activeOrgs = await membershipService.listActiveOrganizationsForUser(actor.user);
        if (activeOrgs.length > 0) {
          targetOrgId = activeOrgs[0].organization.id;
          authCtx = {
            organization: activeOrgs[0].organization,
            membership: activeOrgs[0].membership,
            permissions: membershipService.getRolePermissions(activeOrgs[0].membership.role),
          };
        }
      }

      if (!targetOrgId || !authCtx) {
        sendSuccess(
          res,
          {
            authMode: 'user_session',
            usage: null,
          },
          { req, statusCode: 200 }
        );
        return;
      }

      const rawSummary: ApiUsageSummary = usageMeter
        ? await usageMeter.getSummaryAsync(targetOrgId, envFilter)
        : {
            organizationId: targetOrgId,
            environment: envFilter ?? 'all',
            totalRequests: 0,
            totalUnits: 0,
            errorCount: 0,
            byEndpoint: {},
            byCredential: {},
            lastRequestAt: null,
            billingStatus: 'PENDING',
          };

      const visibleCreds =
        authCtx.permissions.listKeysScope === 'own' ||
        authCtx.permissions.listKeysScope === 'org_user_owned'
          ? await store.listCredentialsForOrganization(targetOrgId, {
              ...(authCtx.permissions.listKeysScope === 'own' ? { ownerUserId: actor.user.id } : {}),
              ...(envFilter ? { environment: envFilter } : {}),
            })
          : [];

      const usage = filterUsageForRole(
        rawSummary,
        actor.user,
        authCtx.membership.role,
        authCtx.permissions,
        visibleCreds
      );

      sendSuccess(
        res,
        {
          authMode: 'user_session',
          usage,
        },
        { req, statusCode: 200 }
      );
    } catch (err) {
      logDeveloperRouteFailure('/api/v1/developer/usage', req, res, err, store.backend, 'portal_usage');
      sendError(res, err, { req });
    }
  });

  router.use('/keys', keysRouter);
  router.use('/developer', devRouter);

  return router;
}
