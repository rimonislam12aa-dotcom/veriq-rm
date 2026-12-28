import type { NextFunction, Request, Response } from 'express';
import { z } from 'zod';
import { redactSensitiveText } from '../../redaction.js';
import type {
  EvidenceVerificationErrorIssue,
  NormalizedEvidenceVerificationRequest,
} from './apiContracts.js';
import { isValidEntryIdentifier, isValidUuid } from '../idGenerator.js';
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

// ── Phase 2 Dedicated Evidence Verification API Contract & Validation ─────────

export const EVIDENCE_API_CLAIM_MAX_LENGTH = 2000;
export const EVIDENCE_API_MAX_RESULTS_PER_PROVIDER_LIMIT = 10;
export const EVIDENCE_API_MAX_TOTAL_CANDIDATES_LIMIT = 40;
export const EVIDENCE_API_DEFAULT_EXECUTION_MODE = 'sync' as const;
export const EVIDENCE_API_DEFAULT_INCLUDE_CORPUS = false;
export const EVIDENCE_API_DEFAULT_VERIFY_DOIS = true;
export const EVIDENCE_API_DEFAULT_ENABLE_SEMANTIC_REASONING = false;
export const EVIDENCE_API_DEFAULT_MAX_RESULTS_PER_PROVIDER = 5;
export const EVIDENCE_API_DEFAULT_MAX_TOTAL_CANDIDATES = 24;
export const EVIDENCE_API_DEFAULT_PERSIST_HISTORY = true;

export const EvidenceExecutionModeEnum = z.enum(['sync', 'async', 'auto']);

const EVIDENCE_API_ALLOWED_FIELDS = new Set([
  'claim',
  'language',
  'uiLanguage',
  'executionMode',
  'providers',
  'includeCorpus',
  'verifyDois',
  'enableSemanticReasoning',
  'maxResultsPerProvider',
  'maxTotalCandidates',
  'persistHistory',
]);

export const EvidenceProviderAllowlistSchema = z
  .array(EvidenceProviderIdEnum)
  .min(1, 'At least one provider is required when providers is specified.')
  .max(9, 'At most 9 providers may be specified.')
  .superRefine((providers, ctx) => {
    const seen = new Set<string>();
    for (let i = 0; i < providers.length; i += 1) {
      const provider = providers[i];
      if (seen.has(provider)) {
        ctx.addIssue({
          code: 'custom',
          path: [i],
          message: 'Duplicate provider values are not allowed.',
        });
      } else {
        seen.add(provider);
      }
    }
  });

/**
 * Strict, non-coercing request schema for the Dedicated Evidence Verification API.
 * Preserves Bengali and English claim text verbatim (no destructive normalization).
 * Does not include callbackUrl or external API-key fields.
 */
export const EvidenceVerificationRequestSchema = z
  .object({
    claim: z
      .string({ error: 'Claim must be a string.' })
      .max(EVIDENCE_API_CLAIM_MAX_LENGTH, `Claim exceeds ${EVIDENCE_API_CLAIM_MAX_LENGTH} characters.`)
      .refine((value) => value.trim().length >= 1, {
        message: 'Claim cannot be empty.',
      }),
    language: LanguageEnum.optional(),
    uiLanguage: LanguageEnum.optional(),
    executionMode: EvidenceExecutionModeEnum.default(EVIDENCE_API_DEFAULT_EXECUTION_MODE),
    providers: EvidenceProviderAllowlistSchema.optional(),
    includeCorpus: z
      .boolean({ error: 'includeCorpus must be a boolean.' })
      .default(EVIDENCE_API_DEFAULT_INCLUDE_CORPUS),
    verifyDois: z
      .boolean({ error: 'verifyDois must be a boolean.' })
      .default(EVIDENCE_API_DEFAULT_VERIFY_DOIS),
    enableSemanticReasoning: z
      .boolean({ error: 'enableSemanticReasoning must be a boolean.' })
      .default(EVIDENCE_API_DEFAULT_ENABLE_SEMANTIC_REASONING),
    maxResultsPerProvider: z
      .number({ error: 'maxResultsPerProvider must be an integer.' })
      .int('maxResultsPerProvider must be an integer.')
      .min(1, 'maxResultsPerProvider must be at least 1.')
      .max(
        EVIDENCE_API_MAX_RESULTS_PER_PROVIDER_LIMIT,
        `maxResultsPerProvider cannot exceed ${EVIDENCE_API_MAX_RESULTS_PER_PROVIDER_LIMIT}.`
      )
      .default(EVIDENCE_API_DEFAULT_MAX_RESULTS_PER_PROVIDER),
    maxTotalCandidates: z
      .number({ error: 'maxTotalCandidates must be an integer.' })
      .int('maxTotalCandidates must be an integer.')
      .min(1, 'maxTotalCandidates must be at least 1.')
      .max(
        EVIDENCE_API_MAX_TOTAL_CANDIDATES_LIMIT,
        `maxTotalCandidates cannot exceed ${EVIDENCE_API_MAX_TOTAL_CANDIDATES_LIMIT}.`
      )
      .default(EVIDENCE_API_DEFAULT_MAX_TOTAL_CANDIDATES),
    persistHistory: z
      .boolean({ error: 'persistHistory must be a boolean.' })
      .default(EVIDENCE_API_DEFAULT_PERSIST_HISTORY),
  })
  .strict();

export type ValidatedEvidenceVerificationRequest = z.infer<
  typeof EvidenceVerificationRequestSchema
>;

function formatSafeIssueField(path: ReadonlyArray<PropertyKey>): string {
  if (path.length === 0) return 'root';
  const safeSegments: string[] = [];
  for (let i = 0; i < path.length; i += 1) {
    const seg = path[i];
    if (i === 0 && typeof seg === 'string' && EVIDENCE_API_ALLOWED_FIELDS.has(seg)) {
      safeSegments.push(seg);
      continue;
    }
    if (i > 0 && typeof seg === 'number' && Number.isInteger(seg) && seg >= 0 && seg <= 100) {
      safeSegments.push(String(seg));
      continue;
    }
    return 'root';
  }
  return safeSegments.join('.') || 'root';
}

/**
 * Formats Zod validation issues without echoing raw user input, unknown property names,
 * credentials, tokens, DSNs, or raw claim text.
 */
export function formatSafeEvidenceValidationIssues(
  error: z.ZodError
): EvidenceVerificationErrorIssue[] {
  return error.issues.slice(0, 20).map((issue) => {
    if (issue.code === 'unrecognized_keys') {
      return {
        field: 'root',
        message: 'Request contains unsupported fields.',
        code: 'unrecognized_keys',
      };
    }

    const field = formatSafeIssueField(issue.path);
    let safeMessage: string;
    if (issue.code === 'invalid_value') {
      if (field === 'language' || field === 'uiLanguage') {
        safeMessage = `${field} must be "bn" or "en".`;
      } else if (field === 'executionMode') {
        safeMessage = 'executionMode must be "sync", "async", or "auto".';
      } else if (field === 'providers' || field.startsWith('providers.')) {
        safeMessage = 'Unsupported provider identifier.';
      } else {
        safeMessage = 'Invalid field value.';
      }
    } else if (issue.code === 'invalid_type') {
      safeMessage = field === 'root' ? 'Request body must be a JSON object.' : `Invalid type for ${field}.`;
    } else {
      safeMessage = redactSensitiveText(issue.message, { maxLength: 140 }) || 'Invalid field value.';
    }

    return {
      field,
      message: safeMessage,
      code: issue.code,
    };
  });
}

export type ParseEvidenceVerificationRequestResult =
  | { success: true; data: NormalizedEvidenceVerificationRequest }
  | {
      success: false;
      error: {
        code: 'VALIDATION_FAILED';
        message: string;
        details: EvidenceVerificationErrorIssue[];
      };
    };

/**
 * Strictly validates an untrusted Dedicated Evidence Verification API request payload
 * without unsafe coercion or sensitive data echoing.
 */
export function parseEvidenceVerificationRequest(
  rawInput: unknown
): ParseEvidenceVerificationRequestResult {
  const parsed = EvidenceVerificationRequestSchema.safeParse(rawInput);
  if (parsed.success) {
    return { success: true, data: parsed.data };
  }
  return {
    success: false,
    error: {
      code: 'VALIDATION_FAILED',
      message: 'Evidence verification request validation failed.',
      details: formatSafeEvidenceValidationIssues(parsed.error),
    },
  };
}

const UUID_SHAPED_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Checks whether an identifier is a valid canonical non-sentinel UUID or legacy
 * VERIQ investigation entry ID (1-128 chars, `[A-Za-z0-9._:-]`).
 */
export function isValidEvidenceId(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 128) return false;
  if (UUID_SHAPED_RE.test(trimmed)) {
    return isValidUuid(trimmed);
  }
  return isValidEntryIdentifier(trimmed);
}

/**
 * Strict path parameter schema for `GET /api/v1/evidence/verify/:id`.
 * Uses a static error message so malformed values are never echoed back.
 */
export const EvidenceIdParamSchema = z
  .object({
    id: z
      .string({ error: 'Invalid evidence ID format.' })
      .trim()
      .min(1, 'Invalid evidence ID format.')
      .max(128, 'Invalid evidence ID format.')
      .refine((value) => isValidEvidenceId(value), {
        message: 'Invalid evidence ID format.',
      }),
  })
  .strict();

export type ValidatedEvidenceIdParam = z.infer<typeof EvidenceIdParamSchema>;

