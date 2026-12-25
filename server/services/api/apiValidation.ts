import type { NextFunction, Request, Response } from 'express';
import { z } from 'zod';
import {
  PayloadTooLargeError,
  UnsupportedMediaTypeError,
  ValidationError,
} from './apiError.js';

export interface ValidationTargetSchemas<TBody = unknown, TQuery = unknown, TParams = unknown> {
  body?: z.ZodType<TBody>;
  query?: z.ZodType<TQuery>;
  params?: z.ZodType<TParams>;
  requireJsonContentType?: boolean;
  maxBodyBytes?: number;
}

/**
 * Validates Content-Type header on requests with a payload.
 */
export function checkJsonContentType(req: Request): void {
  const method = (req.method || '').toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'DELETE' || method === 'OPTIONS') {
    return;
  }
  const contentType = req.headers['content-type'];
  if (!contentType) {
    throw new UnsupportedMediaTypeError('Content-Type header is required; expected application/json.');
  }
  const mediaType = contentType.split(';')[0].trim().toLowerCase();
  if (mediaType !== 'application/json') {
    throw new UnsupportedMediaTypeError(
      `Unsupported Content-Type "${mediaType}"; expected application/json.`
    );
  }
}

/**
 * Validates request payload size against a maximum byte threshold.
 */
export function checkPayloadSize(req: Request, maxBodyBytes: number): void {
  const contentLength = Number(req.headers['content-length'] ?? 0);
  if (Number.isFinite(contentLength) && contentLength > maxBodyBytes) {
    throw new PayloadTooLargeError(
      `Request payload exceeds limit of ${maxBodyBytes} bytes.`
    );
  }
}

/**
 * Creates reusable Express validation middleware for body, query, and path params.
 * Enforces Content-Type on mutating requests, bounds body size, and coerces valid types.
 */
export function validateRequest<TBody = unknown, TQuery = unknown, TParams = unknown>(
  schemas: ValidationTargetSchemas<TBody, TQuery, TParams>
) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    try {
      if (schemas.requireJsonContentType || (schemas.body && ['POST', 'PUT', 'PATCH'].includes(req.method))) {
        checkJsonContentType(req);
      }

      if (schemas.maxBodyBytes) {
        checkPayloadSize(req, schemas.maxBodyBytes);
      }

      if (schemas.params) {
        const parsedParams = schemas.params.safeParse(req.params);
        if (!parsedParams.success) {
          throw parsedParams.error;
        }
        req.params = parsedParams.data as Record<string, string>;
      }

      if (schemas.query) {
        const parsedQuery = schemas.query.safeParse(req.query);
        if (!parsedQuery.success) {
          throw parsedQuery.error;
        }
        req.query = parsedQuery.data as Request['query'];
      }

      if (schemas.body) {
        const parsedBody = schemas.body.safeParse(req.body);
        if (!parsedBody.success) {
          throw parsedBody.error;
        }
        req.body = parsedBody.data;
      }

      next();
    } catch (err) {
      if (err instanceof z.ZodError) {
        const issues = err.issues.map((i) => ({
          field: i.path.join('.') || 'root',
          message: i.message,
          code: i.code,
        }));
        next(new ValidationError('Request validation failed.', { details: issues }));
        return;
      }
      next(err);
    }
  };
}

// ── Shared Standard Zod Schemas ───────────────────────────────────────────────

export const LanguageEnum = z.enum(['bn', 'en']);

export const SearchRequestSchema = z
  .object({
    query: z.string().trim().min(1, 'Query cannot be empty').max(1000, 'Query exceeds 1000 characters'),
    language: LanguageEnum.optional(),
    uiLanguage: LanguageEnum.optional(),
    forceRefresh: z.boolean().optional(),
  })
  .strict();

export type ValidatedSearchRequest = z.infer<typeof SearchRequestSchema>;

export const InvestigationRequestSchema = z
  .object({
    query: z.string().trim().min(1, 'Query or claim cannot be empty').max(1000, 'Query exceeds 1000 characters'),
    language: LanguageEnum.optional(),
    uiLanguage: LanguageEnum.optional(),
    forceRefresh: z.boolean().optional(),
  })
  .strict();

export type ValidatedInvestigationRequest = z.infer<typeof InvestigationRequestSchema>;

export const TranslateRequestSchema = z
  .object({
    report: z.record(z.string(), z.unknown()),
    targetLanguage: LanguageEnum,
    uiLanguage: LanguageEnum.optional(),
  })
  .strict();

export type ValidatedTranslateRequest = z.infer<typeof TranslateRequestSchema>;

export const AssistantMessageSchema = z.object({
  role: z.enum(['user', 'assistant']),
  content: z.string().max(4000),
});

export const AssistantRequestSchema = z
  .object({
    report: z.record(z.string(), z.unknown()),
    question: z.string().trim().min(1, 'Question cannot be empty').max(1000, 'Question exceeds 1000 characters'),
    history: z.array(AssistantMessageSchema).max(20).optional(),
    language: LanguageEnum.optional(),
  })
  .strict();

export type ValidatedAssistantRequest = z.infer<typeof AssistantRequestSchema>;

export const BackgroundJobSubmitSchema = z
  .object({
    type: z.enum(['search', 'investigation', 'maintenance']).optional(),
    jobType: z.enum(['search', 'investigation', 'maintenance']).optional(),
    idempotencyKey: z
      .string()
      .trim()
      .min(1)
      .max(128)
      .regex(/^[A-Za-z0-9._:-]+$/, 'Invalid idempotencyKey format')
      .optional(),
    ownerSessionId: z.string().optional(), // Silently stripped/ignored in service layer to prevent forgery
    identityId: z.string().optional(),
    payload: z.record(z.string(), z.unknown()).optional(),
  })
  .refine((data) => Boolean(data.type || data.jobType), {
    message: 'Either type or jobType must be provided',
    path: ['type'],
  });

export type ValidatedJobSubmitRequest = z.infer<typeof BackgroundJobSubmitSchema>;

export const DomainResolveInputSchema = z
  .object({
    input: z.string().trim().min(1).max(2000),
    stripWww: z.boolean().optional(),
    allowIpLiteral: z.boolean().optional(),
  })
  .strict();

export const PaginationQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});

export function buildUuidParamSchema(paramName: string) {
  return z.object({
    [paramName]: z.string().trim().uuid(`Invalid ${paramName} parameter; expected canonical UUID`),
  });
}

export const EvidenceProviderIdEnum = z.enum([
  'openalex',
  'crossref',
  'world_bank',
  'pubmed',
  'doaj',
  'government_rss',
  'google_news',
  'wikipedia',
  'crawler_corpus',
]);

export const EvidenceExtractClaimRequestSchema = z
  .object({
    claim: z.string().trim().min(1, 'Claim cannot be empty').max(2000, 'Claim exceeds 2000 characters'),
    language: LanguageEnum.optional(),
  })
  .strict();

export type ValidatedEvidenceExtractClaimRequest = z.infer<
  typeof EvidenceExtractClaimRequestSchema
>;

export const EvidenceVerifyRequestSchema = z
  .object({
    claim: z.string().trim().min(1, 'Claim cannot be empty').max(2000, 'Claim exceeds 2000 characters'),
    language: LanguageEnum.optional(),
    uiLanguage: LanguageEnum.optional(),
    providers: z.array(EvidenceProviderIdEnum).max(9).optional(),
    includeCorpus: z.boolean().optional(),
    verifyDois: z.boolean().optional(),
    maxResultsPerProvider: z.coerce.number().int().min(1).max(10).optional(),
    maxTotalCandidates: z.coerce.number().int().min(1).max(40).optional(),
    persistHistory: z.boolean().optional(),
    enableSemanticReasoning: z.boolean().optional(),
  })
  .strict();

export type ValidatedEvidenceVerifyRequest = z.infer<typeof EvidenceVerifyRequestSchema>;

export const UnifiedWorkflowModeEnum = z.enum([
  'unified',
  'evidence_intelligence',
  'gemini_preferred',
]);

export const UnifiedWorkflowRequestSchema = z
  .object({
    query: z.string().trim().min(1, 'Query or claim cannot be empty').max(1000, 'Query exceeds 1000 characters'),
    language: LanguageEnum.optional(),
    uiLanguage: LanguageEnum.optional(),
    mode: UnifiedWorkflowModeEnum.optional(),
    forceRefresh: z.boolean().optional(),
    providers: z.array(EvidenceProviderIdEnum).max(9).optional(),
    includeCorpus: z.boolean().optional(),
    verifyDois: z.boolean().optional(),
    maxResultsPerProvider: z.coerce.number().int().min(1).max(10).optional(),
    maxTotalCandidates: z.coerce.number().int().min(1).max(40).optional(),
    enableSemanticReasoning: z.boolean().optional(),
    persistHistory: z.boolean().optional(),
    timeoutMs: z.coerce.number().int().min(100).max(90000).optional(),
  })
  .strict();

export type ValidatedUnifiedWorkflowRequest = z.infer<typeof UnifiedWorkflowRequestSchema>;

export const InvestigationIdParamSchema = z.object({
  investigationId: z
    .string()
    .trim()
    .regex(/^[A-Za-z0-9._:-]{1,128}$/, 'Invalid investigationId parameter'),
});
