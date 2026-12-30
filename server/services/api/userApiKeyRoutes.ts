import express, { type Request, type Response, type Router } from 'express';
import { z } from 'zod';
import { API_SCOPES, type ApiEnvironment } from './apiAuth.js';
import { ValidationError } from './apiError.js';
import { sendError, sendSuccess } from './apiResponse.js';
import { MAX_ROTATION_GRACE_SEC } from './apiTenantStore.js';
import {
  assertNoUntrustedOwnershipClaims,
  type OrganizationMembershipService,
} from '../organizationMembershipService.js';
import {
  resolveClientIp,
  type UserAuthService,
} from '../userAuthService.js';
import {
  toPublicUserSessionSummary,
  toPublicUserSummary,
  type UserIdentityStore,
} from '../userIdentityStore.js';

const UuidSchema = z.string().uuid();

const RegisterUserSchema = z
  .object({
    email: z.string().trim().min(3).max(254),
    password: z.string().min(10).max(256),
    displayName: z.string().trim().min(1).max(120),
  })
  .strict();

const LoginUserSchema = z
  .object({
    email: z.string().trim().min(3).max(254),
    password: z.string().min(1).max(256),
  })
  .strict();

const CreateOwnedApiKeySchema = z
  .object({
    consumerId: z.string().uuid(),
    environment: z.enum(['live', 'test']).optional(),
    label: z.string().trim().min(1).max(80).nullable().optional(),
    scopes: z.array(z.enum(API_SCOPES)).min(1).max(API_SCOPES.length).optional(),
    expiresAt: z.string().datetime().optional(),
  })
  .strict();

const RenameOwnedApiKeySchema = z
  .object({
    label: z.string().trim().min(1).max(80).nullable(),
  })
  .strict();

const RotateOwnedApiKeySchema = z
  .object({
    gracePeriodSec: z.number().int().min(0).max(MAX_ROTATION_GRACE_SEC).optional(),
    label: z.string().trim().min(1).max(80).nullable().optional(),
    scopes: z.array(z.enum(API_SCOPES)).min(1).max(API_SCOPES.length).optional(),
    expiresAt: z.string().datetime().optional(),
  })
  .strict();

const RevokeOwnedApiKeySchema = z
  .object({
    reason: z.string().trim().min(1).max(240).optional(),
  })
  .strict();

function setNoStoreHeaders(res: Response): void {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
}

function parseUuidParam(raw: string | undefined, label: string): string {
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

export interface CreateUserAuthRouterOptions {
  authService: UserAuthService;
}

/**
 * End-user authentication router (`/api/auth/*`).
 * Strictly separate from `/api/admin/auth/*` (crawler_admin JWT) and anonymous `/api/sessions/*`.
 */
export function createUserAuthRouter(options: CreateUserAuthRouterOptions): Router {
  const router = express.Router();
  const { authService } = options;

  router.use((_req, res, next) => {
    setNoStoreHeaders(res);
    next();
  });

  router.post('/register', authService.requireCsrf, async (req: Request, res: Response) => {
    try {
      assertNoUntrustedOwnershipClaims(req.body);
      const parsed = RegisterUserSchema.parse(req.body ?? {});
      const result = await authService.registerUser({
        email: parsed.email,
        password: parsed.password,
        displayName: parsed.displayName,
        clientIp: resolveClientIp(req),
      });
      authService.setSessionCookie(req, res, result.rawToken, result.maxAgeSec);
      sendSuccess(
        res,
        {
          user: result.user,
          session: result.session,
        },
        { req, statusCode: 201 }
      );
    } catch (err) {
      sendError(res, err, { req });
    }
  });

  router.post('/login', authService.requireCsrf, async (req: Request, res: Response) => {
    try {
      assertNoUntrustedOwnershipClaims(req.body);
      const parsed = LoginUserSchema.parse(req.body ?? {});
      const result = await authService.loginUser({
        email: parsed.email,
        password: parsed.password,
        clientIp: resolveClientIp(req),
      });
      authService.setSessionCookie(req, res, result.rawToken, result.maxAgeSec);
      sendSuccess(
        res,
        {
          user: result.user,
          session: result.session,
        },
        { req, statusCode: 200 }
      );
    } catch (err) {
      sendError(res, err, { req });
    }
  });

  router.post('/logout', authService.requireCsrf, async (req: Request, res: Response) => {
    try {
      const outcome = await authService.logoutUser(req);
      authService.clearSessionCookie(req, res);
      sendSuccess(res, { loggedOut: true, revoked: outcome.revoked }, { req, statusCode: 200 });
    } catch (err) {
      authService.clearSessionCookie(req, res);
      sendError(res, err, { req });
    }
  });

  router.get('/session', authService.requireUserAuth, (req: Request, res: Response) => {
    const auth = req.userAuth!;
    sendSuccess(
      res,
      {
        authenticated: true,
        user: toPublicUserSummary(auth.user),
        session: toPublicUserSessionSummary(auth.session),
      },
      { req, statusCode: 200 }
    );
  });

  return router;
}

export interface CreateUserApiKeysRouterOptions {
  authService: UserAuthService;
  membershipService: OrganizationMembershipService;
  store: UserIdentityStore;
  getEnv?: () => NodeJS.ProcessEnv;
}

/**
 * Self-service end-user organization & API key management router (`/api/me/*`).
 * Enforces registered-user session auth, CSRF protection on mutations, active org
 * membership RBAC, cross-org isolation, credential ownership checks, and strict
 * separation from `crawler_admin`-managed credentials.
 */
export function createUserApiKeysRouter(options: CreateUserApiKeysRouterOptions): Router {
  const router = express.Router();
  const { authService, membershipService, store } = options;
  const getEnv = options.getEnv ?? (() => process.env);

  router.use((_req, res, next) => {
    setNoStoreHeaders(res);
    next();
  });

  router.use(authService.requireUserAuth);

  router.get('/organizations', async (req: Request, res: Response) => {
    try {
      const user = req.userAuth!.user;
      const memberships = await membershipService.listActiveOrganizationsForUser(user);
      sendSuccess(
        res,
        {
          organizations: memberships.map((item) => ({
            organization: item.organization,
            membership: item.membership,
            permissions: membershipService.getRolePermissions(item.membership.role),
          })),
        },
        { req, statusCode: 200 }
      );
    } catch (err) {
      sendError(res, err, { req });
    }
  });

  router.get('/organizations/:organizationId/consumers', async (req: Request, res: Response) => {
    try {
      const user = req.userAuth!.user;
      const organizationId = parseUuidParam(req.params.organizationId, 'organizationId');
      const environment = parseOptionalEnvQuery(req.query.environment);
      await membershipService.authorizeOrgAccess(user, organizationId, 'consumers:read');
      const consumers = await store.listConsumersForOrganization(organizationId, {
        ...(environment ? { environment } : {}),
      });
      sendSuccess(res, { consumers }, { req, statusCode: 200 });
    } catch (err) {
      sendError(res, err, { req });
    }
  });

  router.get('/organizations/:organizationId/api-keys', async (req: Request, res: Response) => {
    try {
      const user = req.userAuth!.user;
      const organizationId = parseUuidParam(req.params.organizationId, 'organizationId');
      const environment = parseOptionalEnvQuery(req.query.environment);
      const consumerId =
        typeof req.query.consumerId === 'string' && req.query.consumerId.trim()
          ? parseUuidParam(req.query.consumerId, 'consumerId')
          : undefined;
      const ctx = await membershipService.authorizeOrgAccess(user, organizationId, 'keys:list');
      const allCredentials = await store.listCredentialsForOrganization(organizationId, {
        ...(ctx.permissions.listKeysScope === 'own' ? { ownerUserId: user.id } : {}),
        ...(consumerId ? { consumerId } : {}),
        ...(environment ? { environment } : {}),
      });
      const apiKeys = membershipService.filterCredentialsForRole(
        ctx.membership.role,
        user.id,
        allCredentials
      );
      sendSuccess(res, { apiKeys }, { req, statusCode: 200 });
    } catch (err) {
      sendError(res, err, { req });
    }
  });

  router.post(
    '/organizations/:organizationId/api-keys',
    authService.requireCsrf,
    async (req: Request, res: Response) => {
      try {
        assertNoUntrustedOwnershipClaims(req.body);
        const user = req.userAuth!.user;
        const organizationId = parseUuidParam(req.params.organizationId, 'organizationId');
        const parsed = CreateOwnedApiKeySchema.parse(req.body ?? {});
        await membershipService.authorizeOrgAccess(user, organizationId, 'keys:create');
        await membershipService.requireConsumerInOrganization(
          organizationId,
          parsed.consumerId,
          parsed.environment
        );
        const issued = await store.issueOwnedCredential({
          organizationId,
          consumerId: parsed.consumerId,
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
          },
          { req, statusCode: 201 }
        );
      } catch (err) {
        sendError(res, err, { req });
      }
    }
  );

  router.patch(
    '/organizations/:organizationId/api-keys/:credentialId',
    authService.requireCsrf,
    async (req: Request, res: Response) => {
      try {
        assertNoUntrustedOwnershipClaims(req.body);
        const user = req.userAuth!.user;
        const organizationId = parseUuidParam(req.params.organizationId, 'organizationId');
        const credentialId = parseUuidParam(req.params.credentialId, 'credentialId');
        const parsed = RenameOwnedApiKeySchema.parse(req.body ?? {});
        const authz = await membershipService.authorizeCredentialAccess(
          user,
          organizationId,
          credentialId,
          'keys:rename'
        );
        const credential = await store.renameOwnedCredential({
          organizationId,
          credentialId,
          actorUserId: user.id,
          label: parsed.label,
          allowAdminCredentialManagement: authz.allowAdminCredentialManagement,
        });
        sendSuccess(res, { credential }, { req, statusCode: 200 });
      } catch (err) {
        sendError(res, err, { req });
      }
    }
  );

  router.post(
    '/organizations/:organizationId/api-keys/:credentialId/rotate',
    authService.requireCsrf,
    async (req: Request, res: Response) => {
      try {
        assertNoUntrustedOwnershipClaims(req.body);
        const user = req.userAuth!.user;
        const organizationId = parseUuidParam(req.params.organizationId, 'organizationId');
        const credentialId = parseUuidParam(req.params.credentialId, 'credentialId');
        const parsed = RotateOwnedApiKeySchema.parse(req.body ?? {});
        const authz = await membershipService.authorizeCredentialAccess(
          user,
          organizationId,
          credentialId,
          'keys:rotate'
        );
        const rotated = await store.rotateOwnedCredential({
          organizationId,
          credentialId,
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
          },
          { req, statusCode: 201 }
        );
      } catch (err) {
        sendError(res, err, { req });
      }
    }
  );

  router.post(
    '/organizations/:organizationId/api-keys/:credentialId/revoke',
    authService.requireCsrf,
    async (req: Request, res: Response) => {
      try {
        assertNoUntrustedOwnershipClaims(req.body);
        const user = req.userAuth!.user;
        const organizationId = parseUuidParam(req.params.organizationId, 'organizationId');
        const credentialId = parseUuidParam(req.params.credentialId, 'credentialId');
        const parsed = RevokeOwnedApiKeySchema.parse(req.body ?? {});
        const authz = await membershipService.authorizeCredentialAccess(
          user,
          organizationId,
          credentialId,
          'keys:revoke'
        );
        const credential = await store.revokeOwnedCredential({
          organizationId,
          credentialId,
          actorUserId: user.id,
          reason: parsed.reason,
          allowAdminCredentialManagement: authz.allowAdminCredentialManagement,
        });
        sendSuccess(res, { credential }, { req, statusCode: 200 });
      } catch (err) {
        sendError(res, err, { req });
      }
    }
  );

  return router;
}
