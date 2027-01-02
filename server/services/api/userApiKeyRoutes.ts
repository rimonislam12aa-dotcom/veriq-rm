import express, { type Request, type Response, type Router } from 'express';
import { z } from 'zod';
import { logStructured } from '../../logger.js';
import { DatabaseNotConfiguredError } from '../../phase2Db.js';
import { getSanitizedPgDiagnostics } from '../../postgresAdapter.js';
import { API_SCOPES, type ApiEnvironment } from './apiAuth.js';
import {
  AuthenticationError,
  classifyError,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from './apiError.js';
import { sendError, sendSuccess } from './apiResponse.js';
import type { ApiUsageMeter, ApiUsageSummary } from './apiRateLimit.js';
import { MAX_ROTATION_GRACE_SEC } from './apiTenantStore.js';
import { getRequestContext } from './requestContext.js';
import {
  assertNoUntrustedOwnershipClaims,
  type OrganizationMembershipService,
} from '../organizationMembershipService.js';
import {
  getAuthFailureStage,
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

const UpdateUserProfileSchema = z
  .object({
    displayName: z.string().trim().min(1).max(120),
  })
  .strict();

const RequestEmailSchema = z
  .object({
    email: z.string().trim().min(3).max(254),
  })
  .strict();

const ConfirmEmailVerificationSchema = z
  .object({
    token: z.string().trim().min(32).max(128),
  })
  .strict();

const ConfirmPasswordResetSchema = z
  .object({
    token: z.string().trim().min(32).max(128),
    newPassword: z.string().min(10).max(256),
  })
  .strict();

const ProvisionDeveloperWorkspaceSchema = z
  .object({
    name: z.string().trim().min(2).max(160).optional(),
  })
  .strict();

const EnsureDefaultConsumerSchema = z
  .object({
    environment: z.enum(['live', 'test']),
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

const SAFE_PG_OR_NET_CODE_RE =
  /^(?:[0-9A-Z]{5}|ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|EHOSTUNREACH|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE|CERT_HAS_EXPIRED)$/;

function extractSafeDiagnosticCode(err: unknown): string | undefined {
  if (!err || typeof err !== 'object') return undefined;
  const rawCode = (err as { code?: unknown }).code;
  if (typeof rawCode !== 'string') return undefined;
  const trimmed = rawCode.trim();
  return SAFE_PG_OR_NET_CODE_RE.test(trimmed) ? trimmed : undefined;
}

function classifySqlStateCategory(pgCode: string | undefined): string | undefined {
  if (!pgCode) return undefined;
  switch (pgCode) {
    case '2201B':
      return 'invalid_regular_expression';
    case '23514':
      return 'check_violation';
    case '23505':
      return 'unique_violation';
    case '23503':
      return 'foreign_key_violation';
    case '23502':
      return 'not_null_violation';
    case '42501':
      return 'insufficient_privilege';
    default:
      return undefined;
  }
}

function resolveSafeAuthFailureStage(err: unknown, fallbackStage: string): string {
  if (err instanceof DatabaseNotConfiguredError) {
    return 'db_connect';
  }
  if (
    err instanceof Error &&
    err.name === 'ControlPlaneRoleError' &&
    (err as { code?: unknown }).code === 'CONTROL_PLANE_ROLE_INVALID'
  ) {
    return 'role_check';
  }
  return getAuthFailureStage(err) ?? fallbackStage;
}

function logAuthFailure(
  event: 'auth.register.failed' | 'auth.login.failed',
  req: Request,
  err: unknown,
  authService: UserAuthService,
  fallbackStage: string
): void {
  const apiError = classifyError(err);
  const stage = resolveSafeAuthFailureStage(err, fallbackStage);
  const pgDiag = getSanitizedPgDiagnostics(err);
  const pgCode = extractSafeDiagnosticCode({ code: pgDiag.code ?? (err as { code?: unknown })?.code });
  const sqlStateCategory = classifySqlStateCategory(pgCode);
  const constraint = pgDiag.constraint;
  const table = pgDiag.table;
  const pgDetail = pgDiag.detail;
  const reqCtx = getRequestContext(req);
  const correlationId = reqCtx?.correlationId;
  const storageBackend = authService.store?.backend ?? 'unknown';
  const level = apiError.statusCode >= 500 ? 'error' : 'warn';
  const message =
    event === 'auth.register.failed'
      ? 'User registration failed.'
      : 'User login failed.';

  logStructured(level, event, message, {
    context: {
      stage,
      errorCode: apiError.code,
      statusCode: apiError.statusCode,
      ...(pgCode ? { pgCode } : {}),
      ...(sqlStateCategory ? { sqlStateCategory } : {}),
      ...(constraint ? { constraint } : {}),
      ...(table ? { table } : {}),
      ...(pgDetail ? { pgDetail } : {}),
      storageBackend,
      ...(correlationId ? { correlationId } : {}),
    },
  });
}

function logAccountApiFailure(
  endpoint: string,
  req: Request,
  res: Response,
  err: unknown,
  storageBackend: string,
  stage: string
): void {
  const apiError = classifyError(err);
  const pgDiag = getSanitizedPgDiagnostics(err);
  const pgCode = extractSafeDiagnosticCode({ code: pgDiag.code ?? (err as { code?: unknown })?.code });
  const sqlStateCategory = classifySqlStateCategory(pgCode);
  const correlationId =
    getRequestContext(req)?.correlationId ??
    (typeof res.locals?.veriqCorrelationId === 'string' ? res.locals.veriqCorrelationId : undefined);
  const level = apiError.statusCode >= 500 ? 'error' : 'warn';

  logStructured(level, 'account.api.failed', 'Account API request failed.', {
    context: {
      endpoint,
      method: req.method,
      stage,
      errorCode: apiError.code,
      statusCode: apiError.statusCode,
      ...(pgCode ? { pgCode } : {}),
      ...(sqlStateCategory ? { sqlStateCategory } : {}),
      ...(pgDiag.constraint ? { constraint: pgDiag.constraint } : {}),
      ...(pgDiag.table ? { table: pgDiag.table } : {}),
      ...(pgDiag.detail ? { pgDetail: pgDiag.detail } : {}),
      storageBackend,
      ...(correlationId ? { correlationId } : {}),
    },
  });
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

  const requireAuthCsrfWithLogging =
    (event: 'auth.register.failed' | 'auth.login.failed') =>
    (req: Request, res: Response, next: express.NextFunction): void => {
      if (!authService.verifyCsrfRequest(req)) {
        const csrfError = new ForbiddenError('Request failed CSRF origin validation.', {
          code: 'CSRF_VALIDATION_FAILED',
        });
        logAuthFailure(event, req, csrfError, authService, 'csrf');
        sendError(res, csrfError, { req });
        return;
      }
      next();
    };

  router.post(
    '/register',
    requireAuthCsrfWithLogging('auth.register.failed'),
    async (req: Request, res: Response) => {
      let currentStage = 'validation';
      try {
        assertNoUntrustedOwnershipClaims(req.body);
        const parsed = RegisterUserSchema.parse(req.body ?? {});
        currentStage = 'unknown';
        const result = await authService.registerUser({
          email: parsed.email,
          password: parsed.password,
          displayName: parsed.displayName,
          clientIp: resolveClientIp(req),
        });
        currentStage = 'cookie';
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
        logAuthFailure('auth.register.failed', req, err, authService, currentStage);
        sendError(res, err, { req });
      }
    }
  );

  router.post(
    '/login',
    requireAuthCsrfWithLogging('auth.login.failed'),
    async (req: Request, res: Response) => {
      let currentStage = 'validation';
      try {
        assertNoUntrustedOwnershipClaims(req.body);
        const parsed = LoginUserSchema.parse(req.body ?? {});
        currentStage = 'unknown';
        const result = await authService.loginUser({
          email: parsed.email,
          password: parsed.password,
          clientIp: resolveClientIp(req),
        });
        currentStage = 'cookie';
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
        logAuthFailure('auth.login.failed', req, err, authService, currentStage);
        sendError(res, err, { req });
      }
    }
  );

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

  const sendCurrentAuthSession = (req: Request, res: Response): void => {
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
  };

  router.get('/session', authService.requireUserAuth, sendCurrentAuthSession);
  router.get('/me', authService.requireUserAuth, sendCurrentAuthSession);

  router.get('/status', async (req: Request, res: Response) => {
    try {
      res.setHeader('Cache-Control', 'no-store');
      const result = await authService.validateRequestSession(req);
      if (!result.valid || !result.user || !result.session) {
        if (result.status === 'account_inactive') {
          authService.clearSessionCookie(req, res);
        }
        sendSuccess(
          res,
          {
            authenticated: false,
            user: null,
            session: null,
          },
          { req, statusCode: 200 }
        );
        return;
      }

      sendSuccess(
        res,
        {
          authenticated: true,
          user: toPublicUserSummary(result.user),
          session: toPublicUserSessionSummary(result.session),
        },
        { req, statusCode: 200 }
      );
    } catch (err) {
      sendError(res, err, { req });
    }
  });

  router.post(
    '/verify-email/request',
    authService.requireCsrf,
    async (req: Request, res: Response) => {
      try {
        assertNoUntrustedOwnershipClaims(req.body);
        const parsed = RequestEmailSchema.parse(req.body ?? {});
        const result = await authService.requestEmailVerification({
          email: parsed.email,
          clientIp: resolveClientIp(req),
        });
        sendSuccess(res, result, { req, statusCode: 200 });
      } catch (err) {
        sendError(res, err, { req });
      }
    }
  );

  router.post(
    '/verify-email/confirm',
    authService.requireCsrf,
    async (req: Request, res: Response) => {
      try {
        assertNoUntrustedOwnershipClaims(req.body);
        const parsed = ConfirmEmailVerificationSchema.parse(req.body ?? {});
        const result = await authService.confirmEmailVerification({
          token: parsed.token,
          clientIp: resolveClientIp(req),
        });
        sendSuccess(res, result, { req, statusCode: 200 });
      } catch (err) {
        sendError(res, err, { req });
      }
    }
  );

  router.post(
    '/password-reset/request',
    authService.requireCsrf,
    async (req: Request, res: Response) => {
      try {
        assertNoUntrustedOwnershipClaims(req.body);
        const parsed = RequestEmailSchema.parse(req.body ?? {});
        const result = await authService.requestPasswordReset({
          email: parsed.email,
          clientIp: resolveClientIp(req),
        });
        sendSuccess(res, result, { req, statusCode: 200 });
      } catch (err) {
        sendError(res, err, { req });
      }
    }
  );

  router.post(
    '/password-reset/confirm',
    authService.requireCsrf,
    async (req: Request, res: Response) => {
      try {
        assertNoUntrustedOwnershipClaims(req.body);
        const parsed = ConfirmPasswordResetSchema.parse(req.body ?? {});
        const result = await authService.confirmPasswordReset({
          token: parsed.token,
          newPassword: parsed.newPassword,
          clientIp: resolveClientIp(req),
        });
        authService.clearSessionCookie(req, res);
        sendSuccess(res, result, { req, statusCode: 200 });
      } catch (err) {
        sendError(res, err, { req });
      }
    }
  );

  return router;
}

export interface CreateUserApiKeysRouterOptions {
  authService: UserAuthService;
  membershipService: OrganizationMembershipService;
  store: UserIdentityStore;
  usageMeter?: ApiUsageMeter | null;
  getEnv?: () => NodeJS.ProcessEnv;
  /** Optional resolver returning the server-verified anonymous history session ID from cookies. */
  resolveVerifiedHistorySessionId?: (req: Request, res: Response) => Promise<string | null>;
}

/**
 * Self-service end-user organization & API key management router (`/api/me/*`).
 * Enforces registered-user session auth, CSRF protection on mutations, active org
 * membership RBAC, cross-org isolation, credential ownership checks, and strict
 * separation from `crawler_admin`-managed credentials.
 */
export function createUserApiKeysRouter(options: CreateUserApiKeysRouterOptions): Router {
  const router = express.Router();
  const { authService, membershipService, store, usageMeter, resolveVerifiedHistorySessionId } = options;
  const getEnv = options.getEnv ?? (() => process.env);

  router.use((_req, res, next) => {
    setNoStoreHeaders(res);
    next();
  });

  router.use(authService.requireUserAuth);

  const sendProfile = (endpoint: '/api/me' | '/api/me/profile') => (req: Request, res: Response): void => {
    try {
      const auth = req.userAuth!;
      sendSuccess(
        res,
        {
          user: toPublicUserSummary(auth.user),
          session: toPublicUserSessionSummary(auth.session),
        },
        { req, statusCode: 200 }
      );
    } catch (err) {
      logAccountApiFailure(endpoint, req, res, err, store.backend, 'serialize_profile');
      sendError(res, err, { req });
    }
  };

  router.get('/', sendProfile('/api/me'));
  router.get('/profile', sendProfile('/api/me/profile'));

  router.patch('/profile', authService.requireCsrf, async (req: Request, res: Response) => {
    try {
      assertNoUntrustedOwnershipClaims(req.body);
      const parsed = UpdateUserProfileSchema.parse(req.body ?? {});
      const user = await authService.updateProfileDisplayName(
        req.userAuth!.user.id,
        parsed.displayName
      );
      sendSuccess(res, { user }, { req, statusCode: 200 });
    } catch (err) {
      logAccountApiFailure('/api/me/profile', req, res, err, store.backend, 'update_profile');
      sendError(res, err, { req });
    }
  });

  router.get('/sessions', async (req: Request, res: Response) => {
    try {
      const auth = req.userAuth!;
      const sessions = await authService.listActiveSessionsForUser(
        auth.user.id,
        auth.session.id
      );
      sendSuccess(res, { sessions }, { req, statusCode: 200 });
    } catch (err) {
      logAccountApiFailure('/api/me/sessions', req, res, err, store.backend, 'list_sessions');
      sendError(res, err, { req });
    }
  });

  router.post('/sessions/rotate', authService.requireCsrf, async (req: Request, res: Response) => {
    try {
      const auth = req.userAuth!;
      const rotated = await authService.rotateUserSession(auth.session);
      authService.setSessionCookie(req, res, rotated.rawToken, rotated.maxAgeSec);
      sendSuccess(res, { session: rotated.session }, { req, statusCode: 200 });
    } catch (err) {
      logAccountApiFailure('/api/me/sessions/rotate', req, res, err, store.backend, 'rotate_session');
      sendError(res, err, { req });
    }
  });

  router.post(
    '/sessions/revoke-others',
    authService.requireCsrf,
    async (req: Request, res: Response) => {
      try {
        const auth = req.userAuth!;
        const outcome = await authService.revokeOtherUserSessions(
          auth.user.id,
          auth.session.id
        );
        sendSuccess(res, outcome, { req, statusCode: 200 });
      } catch (err) {
        logAccountApiFailure('/api/me/sessions/revoke-others', req, res, err, store.backend, 'revoke_other_sessions');
        sendError(res, err, { req });
      }
    }
  );

  const handleRevokeSessionById = async (req: Request, res: Response): Promise<void> => {
    try {
      const auth = req.userAuth!;
      const sessionId = parseUuidParam(req.params.sessionId, 'sessionId');
      const revoked = await authService.revokeUserSessionForUser(auth.user.id, sessionId);
      if (!revoked) {
        throw new NotFoundError('User session not found.', {
          code: 'USER_SESSION_NOT_FOUND',
        });
      }
      const loggedOutCurrent = sessionId === auth.session.id;
      if (loggedOutCurrent) {
        authService.clearSessionCookie(req, res);
      }
      sendSuccess(
        res,
        {
          revoked: true,
          sessionId,
          loggedOutCurrent,
        },
        { req, statusCode: 200 }
      );
    } catch (err) {
      logAccountApiFailure('/api/me/sessions/:sessionId/revoke', req, res, err, store.backend, 'revoke_session');
      sendError(res, err, { req });
    }
  };

  router.post('/sessions/:sessionId/revoke', authService.requireCsrf, handleRevokeSessionById);
  router.delete('/sessions/:sessionId', authService.requireCsrf, handleRevokeSessionById);

  router.get('/history/sessions', async (req: Request, res: Response) => {
    try {
      const auth = req.userAuth!;
      const sessions = await authService.listHistorySessionsForUser(auth.user.id);
      sendSuccess(res, { sessions }, { req, statusCode: 200 });
    } catch (err) {
      logAccountApiFailure('/api/me/history/sessions', req, res, err, store.backend, 'list_history_sessions');
      sendError(res, err, { req });
    }
  });

  router.post(
    '/history/claim-session',
    authService.requireCsrf,
    async (req: Request, res: Response) => {
      try {
        assertNoUntrustedOwnershipClaims(req.body);
        if (
          req.body &&
          typeof req.body === 'object' &&
          ('sessionId' in req.body ||
            'session_id' in req.body ||
            'anonymousSessionId' in req.body)
        ) {
          throw new ValidationError(
            'Client-supplied session identifiers are not allowed; use the active verified session cookie.',
            { code: 'UNTRUSTED_SESSION_CLAIM' }
          );
        }
        if (!resolveVerifiedHistorySessionId) {
          throw new ValidationError('History session claiming is not enabled on this server.', {
            code: 'HISTORY_CLAIM_UNAVAILABLE',
          });
        }
        // Only link the server-verified cookie session — never trust client-supplied sessionId
        const verifiedSessionId = await resolveVerifiedHistorySessionId(req, res);
        if (!verifiedSessionId) {
          throw new AuthenticationError('An active verified history session cookie is required.', {
            code: 'HISTORY_SESSION_REQUIRED',
          });
        }
        const link = await authService.claimHistorySessionForUser(
          req.userAuth!.user.id,
          verifiedSessionId
        );
        sendSuccess(res, { linked: true, link }, { req, statusCode: 200 });
      } catch (err) {
        logAccountApiFailure('/api/me/history/claim-session', req, res, err, store.backend, 'claim_history_session');
        sendError(res, err, { req });
      }
    }
  );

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
      logAccountApiFailure('/api/me/organizations', req, res, err, store.backend, 'list_organizations');
      sendError(res, err, { req });
    }
  });

  router.post(
    '/developer-workspace',
    authService.requireCsrf,
    async (req: Request, res: Response) => {
      try {
        assertNoUntrustedOwnershipClaims(req.body);
        const parsed = ProvisionDeveloperWorkspaceSchema.parse(req.body ?? {});
        const user = req.userAuth!.user;
        const provisioned = await store.provisionPersonalDeveloperWorkspace({
          userId: user.id,
          displayName: user.displayName,
          name: parsed.name,
        });
        sendSuccess(
          res,
          {
            created: provisioned.created,
            organization: provisioned.organization,
            membership: provisioned.membership,
            permissions: membershipService.getRolePermissions(provisioned.membership.role),
            consumers: provisioned.consumers,
          },
          { req, statusCode: provisioned.created ? 201 : 200 }
        );
      } catch (err) {
        logAccountApiFailure(
          '/api/me/developer-workspace',
          req,
          res,
          err,
          store.backend,
          'provision_developer_workspace'
        );
        sendError(res, err, { req });
      }
    }
  );

  router.get('/organizations/:organizationId/usage', async (req: Request, res: Response) => {
    try {
      const user = req.userAuth!.user;
      const organizationId = parseUuidParam(req.params.organizationId, 'organizationId');
      const environment = parseOptionalEnvQuery(req.query.environment);
      const authCtx = await membershipService.authorizeOrgAccess(user, organizationId, 'org:read');

      const emptySummary: ApiUsageSummary = {
        organizationId,
        environment: environment ?? 'all',
        totalRequests: 0,
        totalUnits: 0,
        errorCount: 0,
        byEndpoint: {},
        byCredential: {},
        lastRequestAt: null,
        billingStatus: 'PENDING',
      };
      const rawSummary = usageMeter
        ? await usageMeter.getSummaryAsync(organizationId, environment)
        : emptySummary;

      let filteredByCredential: ApiUsageSummary['byCredential'] = {};
      if (
        rawSummary.byCredential &&
        (authCtx.permissions.listKeysScope === 'org_user_owned' ||
          authCtx.permissions.listKeysScope === 'own')
      ) {
        const creds = await store.listCredentialsForOrganization(organizationId, {
          ...(authCtx.permissions.listKeysScope === 'own' ? { ownerUserId: user.id } : {}),
          ...(environment ? { environment } : {}),
        });
        const allowedIds = new Set(
          membershipService
            .filterCredentialsForRole(authCtx.membership.role, user.id, creds)
            .map((c) => c.id)
        );
        for (const [credId, stats] of Object.entries(rawSummary.byCredential)) {
          if (allowedIds.has(credId)) {
            filteredByCredential[credId] = stats;
          }
        }
      }

      sendSuccess(
        res,
        {
          usage: {
            ...rawSummary,
            byCredential: filteredByCredential,
          },
        },
        { req, statusCode: 200 }
      );
    } catch (err) {
      logAccountApiFailure(
        '/api/me/organizations/:organizationId/usage',
        req,
        res,
        err,
        store.backend,
        'get_org_usage'
      );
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
      logAccountApiFailure('/api/me/organizations/:organizationId/consumers', req, res, err, store.backend, 'list_consumers');
      sendError(res, err, { req });
    }
  });

  router.post(
    '/organizations/:organizationId/consumers/default',
    authService.requireCsrf,
    async (req: Request, res: Response) => {
      try {
        assertNoUntrustedOwnershipClaims(req.body);
        const user = req.userAuth!.user;
        const organizationId = parseUuidParam(req.params.organizationId, 'organizationId');
        const parsed = EnsureDefaultConsumerSchema.parse(req.body ?? {});
        await membershipService.authorizeOrgAccess(user, organizationId, 'keys:create');
        const consumer = await store.ensureDefaultConsumerForOrganization({
          organizationId,
          environment: parsed.environment,
        });
        sendSuccess(res, { consumer }, { req, statusCode: 200 });
      } catch (err) {
        logAccountApiFailure(
          '/api/me/organizations/:organizationId/consumers/default',
          req,
          res,
          err,
          store.backend,
          'ensure_default_consumer'
        );
        sendError(res, err, { req });
      }
    }
  );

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
      logAccountApiFailure('/api/me/organizations/:organizationId/api-keys', req, res, err, store.backend, 'list_api_keys');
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
        logAccountApiFailure('/api/me/organizations/:organizationId/api-keys', req, res, err, store.backend, 'create_api_key');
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
        logAccountApiFailure('/api/me/organizations/:organizationId/api-keys/:credentialId', req, res, err, store.backend, 'rename_api_key');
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
        logAccountApiFailure('/api/me/organizations/:organizationId/api-keys/:credentialId/rotate', req, res, err, store.backend, 'rotate_api_key');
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
        logAccountApiFailure('/api/me/organizations/:organizationId/api-keys/:credentialId/revoke', req, res, err, store.backend, 'revoke_api_key');
        sendError(res, err, { req });
      }
    }
  );

  return router;
}
