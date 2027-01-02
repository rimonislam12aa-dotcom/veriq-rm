import type { NextFunction, Request, Response } from 'express';
import {
  hasInternalAlertTokenHeader,
  matchesConfiguredInternalAlertToken,
} from '../errorEmailAlert.js';
import {
  extractPresentedApiKey,
  type ApiCredentialPrincipal,
  type ApiEnvironment,
  type ApiKeyAuthService,
  type ApiScope,
} from './apiAuth.js';
import { AuthenticationError, ServiceUnavailableError } from './apiError.js';
import { sendError } from './apiResponse.js';
import { logApiAuthFailed, resolveRequestId } from './apiTrafficLogger.js';
import { getRequestContext } from './requestContext.js';

export type UnifiedAuthPolicy = 'external_api_only' | 'external_api_or_session';

export interface ExternalApiPrincipal {
  readonly kind: 'api_key';
  readonly environment: ApiEnvironment;
  readonly scopes: readonly string[];
  readonly credential: ApiCredentialPrincipal;
}

export interface InternalAlertPrincipal {
  readonly kind: 'internal_alert';
  readonly scopes: readonly ['internal:alerts:test'];
}

export interface SessionBackedPrincipal {
  readonly kind: 'user_session' | 'anonymous_session';
}

export interface UnauthenticatedPrincipal {
  readonly kind: 'none';
}

export type UnifiedAuthPrincipal =
  | ExternalApiPrincipal
  | InternalAlertPrincipal
  | SessionBackedPrincipal
  | UnauthenticatedPrincipal;

/**
 * Resolves deployment-level external API environment restriction ('live' | 'test').
 * - Reads `VERIQ_API_ENVIRONMENT` and `VERIQ_EXPECTED_ENV`.
 * - Fails closed if either value is invalid or if both are set and disagree.
 * - Returns `null` when neither is configured (per-key vs consumer env match still enforced).
 */
export function resolveDeploymentApiEnvironment(
  env: NodeJS.ProcessEnv = process.env
): ApiEnvironment | null {
  const rawApiEnv = (env.VERIQ_API_ENVIRONMENT ?? '').trim().toLowerCase();
  const rawExpectedEnv = (env.VERIQ_EXPECTED_ENV ?? '').trim().toLowerCase();

  const validateOne = (raw: string, name: string): ApiEnvironment | null => {
    if (!raw) return null;
    if (raw === 'live' || raw === 'test') return raw;
    throw new ServiceUnavailableError(
      `Invalid ${name} configuration. Expected "live" or "test".`,
      { code: 'API_ENVIRONMENT_CONFIG_INVALID' }
    );
  };

  const apiEnv = validateOne(rawApiEnv, 'VERIQ_API_ENVIRONMENT');
  const expectedEnv = validateOne(rawExpectedEnv, 'VERIQ_EXPECTED_ENV');

  if (apiEnv && expectedEnv && apiEnv !== expectedEnv) {
    throw new ServiceUnavailableError(
      'Conflicting API environment configuration detected.',
      { code: 'API_ENVIRONMENT_CONFIG_INVALID' }
    );
  }

  return apiEnv ?? expectedEnv ?? null;
}

function isInternalAlertEndpoint(req: Request): boolean {
  const raw = `${req.baseUrl || ''}${req.path || ''}`.split(/[?#]/, 1)[0];
  const normalized = raw.replace(/\/+$/, '') || '/';
  return req.method === 'POST' && normalized === '/api/internal/alerts/test';
}

function extractRawBearerToken(req: Request): string | null {
  const rawAuth = req.headers.authorization;
  if (typeof rawAuth !== 'string') return null;
  const trimmed = rawAuth.trim();
  const match = /^Bearer\s+(\S+)$/i.exec(trimmed);
  if (!match) return null;
  return match[1];
}

function isInternalAlertTokenAttempt(req: Request, env: NodeJS.ProcessEnv): boolean {
  if (hasInternalAlertTokenHeader(req)) {
    return true;
  }
  const bearer = extractRawBearerToken(req);
  if (!bearer || /^veriq_(?:live|test)_/i.test(bearer)) {
    return false;
  }
  return matchesConfiguredInternalAlertToken(bearer, env);
}

function hasConflictingAuthCredentials(req: Request): boolean {
  const hasInternalHeader = hasInternalAlertTokenHeader(req);
  const rawAuth = req.headers.authorization;
  const apiKeyExtracted = extractPresentedApiKey(req);

  // Duplicate/conflicting X-API-Key vs Authorization: Bearer/ApiKey veriq_...
  if (
    apiKeyExtracted.kind === 'invalid' &&
    (apiKeyExtracted.reason === 'conflicting_api_key_headers' ||
      apiKeyExtracted.reason === 'duplicate_api_key_header' ||
      apiKeyExtracted.reason === 'duplicate_auth_header')
  ) {
    return true;
  }

  // Mixing internal alert header with any external API key header or Authorization header
  if (hasInternalHeader) {
    if (apiKeyExtracted.kind !== 'none') {
      return true;
    }
    if (rawAuth !== undefined) {
      return true;
    }
  }

  return false;
}

function rejectAuth(
  req: Request,
  res: Response,
  code: string,
  message: string,
  reason: string
): void {
  const ctx = getRequestContext(req);
  const reqId = ctx?.correlationId ?? resolveRequestId(req, res);
  logApiAuthFailed({
    requestId: reqId,
    reason,
    organizationId: null,
  });
  sendError(res, new AuthenticationError(message, { code }), { req, ctx });
}

export interface UnifiedAuthServiceOptions {
  apiAuthService: ApiKeyAuthService | null;
  getEnv?: () => NodeJS.ProcessEnv;
  overrideEnvironment?: ApiEnvironment | null;
}

export interface UnifiedAuthMiddlewareOptions {
  policy: UnifiedAuthPolicy;
  scope?: ApiScope;
  expectedEnvironment?: ApiEnvironment | null;
}

export interface UnifiedAuthService {
  /**
   * Global `/api/*` isolation guard that blocks internal SMTP alert credentials
   * from reaching any endpoint other than `POST /api/internal/alerts/test`.
   */
  rejectInternalAlertCredentials: () => (
    req: Request,
    res: Response,
    next: NextFunction
  ) => void;

  /**
   * Unified authentication entry point enforcing credential isolation, conflict rejection,
   * deployment environment checks, external API-key verification, and scope checks
   * BEFORE route handlers or caches execute.
   */
  middleware: (options: UnifiedAuthMiddlewareOptions) => (
    req: Request,
    res: Response,
    next: NextFunction
  ) => Promise<void>;
}

export function createUnifiedAuthService(
  options: UnifiedAuthServiceOptions
): UnifiedAuthService {
  const getEnv = options.getEnv ?? (() => process.env);

  const resolveEffectiveEnvironment = (
    explicitEnv?: ApiEnvironment | null
  ): ApiEnvironment | null => {
    if (explicitEnv !== undefined) {
      return explicitEnv;
    }
    if (options.overrideEnvironment !== undefined) {
      return options.overrideEnvironment;
    }
    return resolveDeploymentApiEnvironment(getEnv());
  };

  const rejectInternalAlertCredentials = () => {
    return (req: Request, res: Response, next: NextFunction): void => {
      if (isInternalAlertEndpoint(req)) {
        next();
        return;
      }
      const env = getEnv();
      if (hasConflictingAuthCredentials(req)) {
        rejectAuth(
          req,
          res,
          'CONFLICTING_AUTH_CREDENTIALS',
          'Conflicting authentication credentials were provided.',
          'conflicting_auth_credentials'
        );
        return;
      }
      if (isInternalAlertTokenAttempt(req, env)) {
        rejectAuth(
          req,
          res,
          'INTERNAL_TOKEN_FORBIDDEN',
          'Internal alert credentials are not authorized for this endpoint.',
          'internal_token_rejected'
        );
        return;
      }
      next();
    };
  };

  const attachUnifiedPrincipal = (
    req: Request,
    res: Response,
    principal: UnifiedAuthPrincipal
  ): void => {
    res.locals = res.locals || {};
    res.locals.veriqUnifiedPrincipal = principal;
    const ctx = getRequestContext(req);
    if (ctx) {
      ctx.metadata.authKind = principal.kind;
    }
  };

  const middleware = (mwOptions: UnifiedAuthMiddlewareOptions) => {
    return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      const env = getEnv();

      // 1. Reject conflicting headers before any credential verification or cache access
      if (hasConflictingAuthCredentials(req)) {
        rejectAuth(
          req,
          res,
          'CONFLICTING_AUTH_CREDENTIALS',
          'Conflicting authentication credentials were provided.',
          'conflicting_auth_credentials'
        );
        return;
      }

      // 2. Strictly isolate internal SMTP alert token to POST /api/internal/alerts/test
      if (isInternalAlertTokenAttempt(req, env)) {
        rejectAuth(
          req,
          res,
          'INTERNAL_TOKEN_FORBIDDEN',
          'Internal alert credentials are not authorized for this endpoint.',
          'internal_token_rejected'
        );
        return;
      }

      // 3. Resolve deployment-level API environment restriction fail-closed
      let expectedEnvironment: ApiEnvironment | null;
      try {
        expectedEnvironment = resolveEffectiveEnvironment(mwOptions.expectedEnvironment);
      } catch (envErr) {
        const ctx = getRequestContext(req);
        sendError(res, envErr, { req, ctx });
        return;
      }

      // 4. External API-key-only policy (strict, fail-closed)
      if (mwOptions.policy === 'external_api_only') {
        if (!options.apiAuthService) {
          const ctx = getRequestContext(req);
          sendError(
            res,
            new ServiceUnavailableError('External API authentication is unavailable.', {
              code: 'API_AUTH_UNAVAILABLE',
            }),
            { req, ctx }
          );
          return;
        }
        const strictMw = options.apiAuthService.requireApiCredential({
          scope: mwOptions.scope,
          expectedEnvironment,
        });
        await strictMw(req, res, () => {
          const ctx = getRequestContext(req);
          if (ctx?.apiPrincipal) {
            attachUnifiedPrincipal(req, res, {
              kind: 'api_key',
              environment: ctx.apiPrincipal.environment,
              scopes: ctx.apiPrincipal.scopes,
              credential: ctx.apiPrincipal,
            });
          }
          next();
        });
        return;
      }

      // 5. External API-key OR legitimate session/anonymous policy
      //    If an API key IS presented (valid or invalid), authenticate strictly and NEVER fall back.
      const extracted = extractPresentedApiKey(req);
      if (extracted.kind !== 'none') {
        if (!options.apiAuthService) {
          const ctx = getRequestContext(req);
          sendError(
            res,
            new ServiceUnavailableError('External API authentication is unavailable.', {
              code: 'API_AUTH_UNAVAILABLE',
            }),
            { req, ctx }
          );
          return;
        }
        const optionalMw = options.apiAuthService.createOptionalAuthMiddleware({
          expectedEnvironment,
        });
        await optionalMw(req, res, () => {
          const ctx = getRequestContext(req);
          if (!ctx?.apiPrincipal) {
            // Optional middleware already responded on error; guard defensively
            if (!res.headersSent) {
              rejectAuth(
                req,
                res,
                'INVALID_API_KEY',
                'Invalid API credential.',
                'api_key_auth_failed'
              );
            }
            return;
          }
          if (mwOptions.scope) {
            options.apiAuthService!.requireScopeForApiConsumer(mwOptions.scope)(
              req,
              res,
              () => {
                attachUnifiedPrincipal(req, res, {
                  kind: 'api_key',
                  environment: ctx.apiPrincipal!.environment,
                  scopes: ctx.apiPrincipal!.scopes,
                  credential: ctx.apiPrincipal!,
                });
                next();
              }
            );
            return;
          }
          attachUnifiedPrincipal(req, res, {
            kind: 'api_key',
            environment: ctx.apiPrincipal.environment,
            scopes: ctx.apiPrincipal.scopes,
            credential: ctx.apiPrincipal,
          });
          next();
        });
        return;
      }

      // No external API key presented: preserve existing session/anonymous workflows cleanly
      attachUnifiedPrincipal(req, res, { kind: 'none' });
      next();
    };
  };

  return {
    rejectInternalAlertCredentials,
    middleware,
  };
}
