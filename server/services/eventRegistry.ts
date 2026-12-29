import crypto from 'node:crypto';
import { z } from 'zod';
import { redactSensitiveText, redactUrlForLog } from '../redaction.js';
import { generateUuidV7, isUuidV7, isValidUuid } from './idGenerator.js';
import { isValidSessionTokenFormat } from './sessionToken.js';

export const EVENT_CATEGORIES = [
  'identity',
  'session',
  'search',
  'investigation',
  'jobs',
  'history',
  'domain',
  'admin',
] as const;

export type EventCategory = (typeof EVENT_CATEGORIES)[number];

export const CORRELATION_HEADER = 'x-veriq-correlation-id';

const SAFE_CORRELATION_ID_RE = /^[A-Za-z0-9._:-]{8,128}$/;
const SAFE_IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const HEX_64_RE = /^[0-9a-f]{64}$/i;
const SESSION_TOKEN_LIKE_RE = /^[A-Za-z0-9_-]{43,64}$/;
const VERIQ_API_KEY_RE =
  /\bveriq_(?:live|test)_(?:[A-Za-z0-9_-]{12,}|[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,})(?:\.[A-Za-z0-9_-]{4,})?\b/g;

const FORBIDDEN_METADATA_KEYS = new Set([
  'token',
  'rawtoken',
  'sessiontoken',
  'tokenhash',
  'token_sha256',
  'leasetoken',
  'lease_token',
  'leasetokenhash',
  'lease_token_hash',
  'authorization',
  'auth',
  'cookie',
  'cookies',
  'setcookie',
  'password',
  'passwd',
  'pwd',
  'secret',
  'apikey',
  'api_key',
  'x_api_key',
  'x-api-key',
  'xapikey',
  'secret_hmac_sha256',
  'secrethmacsha256',
  'consumersecret',
  'consumer_secret',
  'hmacsecret',
  'hmac_secret',
  'signingsecret',
  'signing_secret',
  'pepper',
  'clientsecret',
  'client_secret',
  'dsn',
  'connectionstring',
  'databaseurl',
  'database_url',
  'verifier',
  'scramverifier',
  'email',
  'username',
  'rawquery',
  'rawurl',
  'requestbody',
  'headers',
]);

const ALLOWED_HASH_KEYS = new Set([
  'querysha256',
  'requesthash',
  'urlshash',
  'digest',
]);

export class EventValidationError extends Error {
  public readonly code: string;
  public readonly status: number;

  constructor(code: string, message: string, status = 400) {
    super(message);
    this.name = 'EventValidationError';
    this.code = code;
    this.status = status;
  }
}

export function sanitizeUrlReference(rawUrl: unknown): string | null {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;

  // Strip query strings, fragments, and embedded credentials
  const stripped = trimmed.split(/[?#]/)[0] ?? '';
  if (!stripped) return '/';

  if (/^(?:postgresql|postgres)(?:\+[a-z0-9_.-]+)?:\/\//i.test(stripped)) {
    return '[REDACTED_DSN]';
  }

  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(stripped)) {
      const parsed = new URL(stripped);
      if (parsed.username || parsed.password) {
        parsed.username = '';
        parsed.password = '';
      }
      parsed.search = '';
      parsed.hash = '';
      return redactUrlForLog(parsed.toString()).slice(0, 256) || null;
    }
  } catch {
    // Fall through to path-based redaction
  }

  const redacted = redactUrlForLog(stripped);
  return redacted ? redacted.slice(0, 256) : null;
}

function scrubStringValue(key: string, value: string): string {
  const normalizedKey = key.trim().toLowerCase().replace(/[^a-z0-9_]/g, '');
  if (normalizedKey.includes('url') || normalizedKey === 'route' || normalizedKey === 'path') {
    return sanitizeUrlReference(value) ?? '[REDACTED_URL]';
  }

  const trimmed = value.trim();
  if (HEX_64_RE.test(trimmed)) {
    return ALLOWED_HASH_KEYS.has(normalizedKey) ? trimmed : '[REDACTED_DIGEST]';
  }

  if (
    isValidSessionTokenFormat(trimmed) ||
    /^veriq_(?:live|test)_(?:[A-Za-z0-9_-]{12,}|[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,})/i.test(trimmed) ||
    (SESSION_TOKEN_LIKE_RE.test(trimmed) && /[A-Z]/.test(trimmed) && /[a-z0-9_-]/.test(trimmed) && !isValidUuid(trimmed))
  ) {
    return '[REDACTED_TOKEN]';
  }

  let redacted = redactSensitiveText(value, { maxLength: 512 });
  redacted = redacted.replace(VERIQ_API_KEY_RE, '[REDACTED_KEY]');
  // Ensure 43+ base64url-like tokens embedded inside prose are redacted
  redacted = redacted.replace(/\b(?=[A-Za-z0-9_-]{43,64}\b)(?=.*[A-Z])(?=.*[a-z])(?=.*\d)[A-Za-z0-9_-]{43,64}\b/g, '[REDACTED_TOKEN]');
  // Ensure 64-hex digests embedded in prose (e.g. tokenHash=...) are redacted unless key explicitly allows hashes
  if (!ALLOWED_HASH_KEYS.has(normalizedKey)) {
    redacted = redacted.replace(/\b[0-9a-f]{64}\b/gi, '[REDACTED_DIGEST]');
  }
  return redacted;
}

export function sanitizeEventMetadata(
  input: Record<string, unknown>,
  depth = 0
): Record<string, unknown> {
  if (!input || typeof input !== 'object' || Array.isArray(input) || depth > 5) {
    return {};
  }

  const out: Record<string, unknown> = {};
  const entries = Object.entries(input).slice(0, 64);
  for (const [rawKey, rawVal] of entries) {
    const cleanKey = rawKey.trim().slice(0, 80);
    if (!cleanKey) continue;
    const keyLower = cleanKey.toLowerCase();
    const keyCompact = keyLower.replace(/[^a-z0-9_]/g, '');

    if (
      FORBIDDEN_METADATA_KEYS.has(keyLower) ||
      FORBIDDEN_METADATA_KEYS.has(keyCompact) ||
      /(?:password|secret|token|cookie|authorization|credential|apikey)/i.test(cleanKey)
    ) {
      out[cleanKey] = '[REDACTED]';
      continue;
    }

    if (rawVal === undefined) continue;
    if (rawVal === null || typeof rawVal === 'boolean' || typeof rawVal === 'number') {
      out[cleanKey] = rawVal;
      continue;
    }
    if (typeof rawVal === 'string') {
      out[cleanKey] = scrubStringValue(cleanKey, rawVal);
      continue;
    }
    if (Array.isArray(rawVal)) {
      out[cleanKey] = rawVal.slice(0, 25).map((item) => {
        if (item === null || typeof item === 'boolean' || typeof item === 'number') {
          return item;
        }
        if (typeof item === 'string') {
          return scrubStringValue(cleanKey, item);
        }
        if (item && typeof item === 'object' && !Array.isArray(item)) {
          return sanitizeEventMetadata(item as Record<string, unknown>, depth + 1);
        }
        return '[OMITTED]';
      });
      continue;
    }
    if (typeof rawVal === 'object') {
      out[cleanKey] = sanitizeEventMetadata(rawVal as Record<string, unknown>, depth + 1);
    }
  }
  return out;
}

export function hashForTelemetry(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 24);
}

/**
 * Validates and normalizes an external or internal correlation ID.
 * Rejects session tokens, 64-hex digests, and secret-like inputs.
 */
export function sanitizeCorrelationId(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || !SAFE_CORRELATION_ID_RE.test(trimmed)) {
    return null;
  }
  const tokenProbe: unknown = trimmed;
  if (
    isValidSessionTokenFormat(tokenProbe) ||
    HEX_64_RE.test(trimmed) ||
    /^veriq_(?:live|test)_/i.test(trimmed)
  ) {
    return null;
  }
  const uuidProbe: unknown = trimmed;
  if (isValidUuid(uuidProbe)) {
    return trimmed.toLowerCase();
  }
  // Reject 43+ base64url strings lacking safe prefix to avoid echoing opaque credentials
  if (SESSION_TOKEN_LIKE_RE.test(trimmed) && !trimmed.startsWith('corr_') && !trimmed.startsWith('req_')) {
    return null;
  }
  return trimmed;
}

export function generateCorrelationId(): string {
  return generateUuidV7();
}

export function normalizeEventIdempotencyKey(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'string') {
    throw new EventValidationError(
      'INVALID_IDEMPOTENCY_KEY',
      'Event idempotencyKey must be a string.'
    );
  }
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (!SAFE_IDEMPOTENCY_KEY_RE.test(trimmed)) {
    throw new EventValidationError(
      'INVALID_IDEMPOTENCY_KEY',
      'Event idempotencyKey must be 1-128 safe characters.'
    );
  }
  return trimmed;
}

// ── Typed Event Schemas across all 8 VERIQ domains ────────────────────────────

const QuerySummaryMetadata = z
  .object({
    queryLength: z.number().int().min(0).max(10_000),
    querySha256: z.string().regex(/^[0-9a-f]{16,64}$/).optional(),
    language: z.enum(['bn', 'en']).optional(),
    uiLanguage: z.enum(['bn', 'en']).optional(),
    forceRefresh: z.boolean().optional(),
    modelUsed: z.string().max(120).optional(),
    cacheHit: z.boolean().optional(),
    sourceCount: z.number().int().min(0).max(1000).optional(),
    durationMs: z.number().int().min(0).max(3_600_000).optional(),
    errorCode: z.string().max(80).optional(),
  })
  .strict();

export const EVENT_REGISTRY = {
  // 1. Identity Service
  'identity.verified': {
    category: 'identity' as const,
    auditByDefault: false,
    schema: z
      .object({
        identityKind: z.enum(['anonymous_session', 'registered_user']),
        userId: z.string().uuid().nullable().optional(),
        source: z.enum(['cookie', 'issued', 'registered']),
      })
      .strict(),
  },
  'identity.association_changed': {
    category: 'identity' as const,
    auditByDefault: true,
    schema: z
      .object({
        previousKind: z.enum(['anonymous_session', 'registered_user']),
        nextKind: z.enum(['anonymous_session', 'registered_user']),
        linkedSessionCount: z.number().int().min(1).max(1000).optional(),
      })
      .strict(),
  },
  'identity.claim_rejected': {
    category: 'identity' as const,
    auditByDefault: true,
    schema: z
      .object({
        reason: z.string().min(1).max(120),
        claimedField: z.string().min(1).max(64).optional(),
      })
      .strict(),
  },

  // 2. Session Lifecycle
  'session.created': {
    category: 'session' as const,
    auditByDefault: false,
    schema: z
      .object({
        backend: z.enum(['postgres', 'sqlite']),
        ttlDays: z.number().int().min(1).max(365),
      })
      .strict(),
  },
  'session.reused': {
    category: 'session' as const,
    auditByDefault: false,
    schema: z
      .object({
        backend: z.enum(['postgres', 'sqlite']),
        touched: z.boolean().optional(),
      })
      .strict(),
  },
  'session.rotated': {
    category: 'session' as const,
    auditByDefault: true,
    schema: z
      .object({
        backend: z.enum(['postgres', 'sqlite']),
        reason: z.string().min(1).max(120),
      })
      .strict(),
  },
  'session.revoked': {
    category: 'session' as const,
    auditByDefault: true,
    schema: z
      .object({
        backend: z.enum(['postgres', 'sqlite']).optional(),
        reason: z.string().min(1).max(160),
      })
      .strict(),
  },
  'session.expired': {
    category: 'session' as const,
    auditByDefault: true,
    schema: z
      .object({
        backend: z.enum(['postgres', 'sqlite']).optional(),
        reason: z.string().min(1).max(120),
      })
      .strict(),
  },
  'session.invalid_rejected': {
    category: 'session' as const,
    auditByDefault: true,
    schema: z
      .object({
        reason: z.string().min(1).max(120),
        cookieCleared: z.boolean(),
      })
      .strict(),
  },
  'session.rate_limited': {
    category: 'session' as const,
    auditByDefault: true,
    schema: z
      .object({
        retryAfterSec: z.number().int().min(1).max(86_400),
        scope: z.string().min(1).max(64),
      })
      .strict(),
  },

  // 3. Search
  'search.requested': {
    category: 'search' as const,
    auditByDefault: false,
    schema: QuerySummaryMetadata,
  },
  'search.completed': {
    category: 'search' as const,
    auditByDefault: true,
    schema: QuerySummaryMetadata,
  },
  'search.failed': {
    category: 'search' as const,
    auditByDefault: true,
    schema: QuerySummaryMetadata,
  },

  // 4. Investigation
  'investigation.requested': {
    category: 'investigation' as const,
    auditByDefault: false,
    schema: QuerySummaryMetadata,
  },
  'investigation.completed': {
    category: 'investigation' as const,
    auditByDefault: true,
    schema: QuerySummaryMetadata.extend({
      assessment: z.string().max(80).optional(),
    }).strict(),
  },
  'investigation.failed': {
    category: 'investigation' as const,
    auditByDefault: true,
    schema: QuerySummaryMetadata,
  },
  'investigation.translated': {
    category: 'investigation' as const,
    auditByDefault: false,
    schema: z
      .object({
        targetLanguage: z.enum(['bn', 'en']),
        modelUsed: z.string().max(120).optional(),
      })
      .strict(),
  },
  'investigation.assistant_replied': {
    category: 'investigation' as const,
    auditByDefault: false,
    schema: z
      .object({
        uiLanguage: z.enum(['bn', 'en']),
        messageLength: z.number().int().min(0).max(20_000),
        historyTurns: z.number().int().min(0).max(100),
        modelUsed: z.string().max(120).optional(),
      })
      .strict(),
  },

  // 5. Background Jobs
  'job.created': {
    category: 'jobs' as const,
    auditByDefault: true,
    schema: z
      .object({
        jobType: z.enum(['search', 'investigation', 'maintenance']),
        maxAttempts: z.number().int().min(1).max(20),
        deduplicated: z.literal(false).optional(),
      })
      .strict(),
  },
  'job.deduplicated': {
    category: 'jobs' as const,
    auditByDefault: true,
    schema: z
      .object({
        jobType: z.enum(['search', 'investigation', 'maintenance']),
        existingStatus: z.enum(['queued', 'running', 'completed', 'failed', 'cancelled']).optional(),
      })
      .strict(),
  },
  'job.claimed': {
    category: 'jobs' as const,
    auditByDefault: true,
    schema: z
      .object({
        jobType: z.enum(['search', 'investigation', 'maintenance']),
        attemptCount: z.number().int().min(1).max(20),
        maxAttempts: z.number().int().min(1).max(20),
        workerId: z.string().min(1).max(128).optional(),
      })
      .strict(),
  },
  'job.completed': {
    category: 'jobs' as const,
    auditByDefault: true,
    schema: z
      .object({
        jobType: z.enum(['search', 'investigation', 'maintenance']),
        attemptCount: z.number().int().min(1).max(20),
        workerId: z.string().min(1).max(128).optional(),
      })
      .strict(),
  },
  'job.retry_scheduled': {
    category: 'jobs' as const,
    auditByDefault: true,
    schema: z
      .object({
        jobType: z.enum(['search', 'investigation', 'maintenance']),
        attemptCount: z.number().int().min(1).max(20),
        maxAttempts: z.number().int().min(1).max(20),
        errorCode: z.string().max(80).optional(),
      })
      .strict(),
  },
  'job.failed': {
    category: 'jobs' as const,
    auditByDefault: true,
    schema: z
      .object({
        jobType: z.enum(['search', 'investigation', 'maintenance']),
        attemptCount: z.number().int().min(0).max(20),
        maxAttempts: z.number().int().min(1).max(20),
        errorCode: z.string().max(80).optional(),
      })
      .strict(),
  },
  'job.cancelled': {
    category: 'jobs' as const,
    auditByDefault: true,
    schema: z
      .object({
        jobType: z.enum(['search', 'investigation', 'maintenance']),
        reason: z.string().max(300).optional(),
      })
      .strict(),
  },
  'job.recovered': {
    category: 'jobs' as const,
    auditByDefault: true,
    schema: z
      .object({
        jobType: z.enum(['search', 'investigation', 'maintenance']).optional(),
        attemptCount: z.number().int().min(0).max(20).optional(),
      })
      .strict(),
  },
  'job.ownership_denied': {
    category: 'jobs' as const,
    auditByDefault: true,
    schema: z
      .object({
        action: z.enum(['read', 'cancel']),
        reason: z.string().min(1).max(120),
      })
      .strict(),
  },
  'job.cleanup_completed': {
    category: 'jobs' as const,
    auditByDefault: true,
    schema: z
      .object({
        deletedCount: z.number().int().min(0).max(1_000_000),
      })
      .strict(),
  },

  // 6. History Persistence
  'history.entry_saved': {
    category: 'history' as const,
    auditByDefault: false,
    schema: z
      .object({
        entryType: z.enum(['search', 'investigation']),
        backend: z.enum(['postgres', 'sqlite']),
        sourceCount: z.number().int().min(0).max(500).optional(),
      })
      .strict(),
  },
  'history.entries_imported': {
    category: 'history' as const,
    auditByDefault: true,
    schema: z
      .object({
        backend: z.enum(['postgres', 'sqlite']),
        importedCount: z.number().int().min(0).max(500),
      })
      .strict(),
  },
  'history.entry_deleted': {
    category: 'history' as const,
    auditByDefault: true,
    schema: z
      .object({
        backend: z.enum(['postgres', 'sqlite']),
        deleted: z.boolean(),
      })
      .strict(),
  },
  'history.cleared': {
    category: 'history' as const,
    auditByDefault: true,
    schema: z
      .object({
        backend: z.enum(['postgres', 'sqlite']),
        deletedCount: z.number().int().min(0).max(10_000),
      })
      .strict(),
  },
  'history.ownership_denied': {
    category: 'history' as const,
    auditByDefault: true,
    schema: z
      .object({
        reason: z.string().min(1).max(120),
        operation: z.string().min(1).max(64),
      })
      .strict(),
  },
  'history.persistence_degraded': {
    category: 'history' as const,
    auditByDefault: true,
    schema: z
      .object({
        operation: z.string().min(1).max(64),
        errorCode: z.string().max(80).optional(),
      })
      .strict(),
  },

  // 7. Domain Resolution
  'domain.resolved': {
    category: 'domain' as const,
    auditByDefault: false,
    schema: z
      .object({
        domain: z.string().min(1).max(255),
        tier: z.string().min(1).max(40),
        verified: z.boolean(),
        sourceKind: z.enum(['url', 'name']).optional(),
      })
      .strict(),
  },
  'domain.blocked': {
    category: 'domain' as const,
    auditByDefault: true,
    schema: z
      .object({
        domain: z.string().min(1).max(255).optional(),
        reason: z.string().min(1).max(120),
      })
      .strict(),
  },
  'domain.validation_failed': {
    category: 'domain' as const,
    auditByDefault: true,
    schema: z
      .object({
        reason: z.string().min(1).max(120),
        urlPreview: z.string().max(256).optional(),
      })
      .strict(),
  },

  // 8. Administrative Operations
  'admin.login_failed': {
    category: 'admin' as const,
    auditByDefault: true,
    schema: z
      .object({
        reason: z.string().max(120),
        failureCount: z.number().int().min(0).max(10_000).optional(),
      })
      .strict(),
  },
  'admin.login_locked': {
    category: 'admin' as const,
    auditByDefault: true,
    schema: z
      .object({
        lockSeconds: z.number().int().min(1).max(86_400).optional(),
        failureCount: z.number().int().min(1).max(10_000).optional(),
      })
      .strict(),
  },
  'admin.login_success': {
    category: 'admin' as const,
    auditByDefault: true,
    schema: z
      .object({
        role: z.string().min(1).max(64),
      })
      .strict(),
  },
  'admin.logout': {
    category: 'admin' as const,
    auditByDefault: true,
    schema: z
      .object({
        revoked: z.boolean().optional(),
      })
      .strict(),
  },
  'admin.unauthorized_access': {
    category: 'admin' as const,
    auditByDefault: true,
    schema: z
      .object({
        reason: z.string().min(1).max(120),
        method: z.string().max(16).optional(),
      })
      .strict(),
  },
  'admin.revoked_token_attempt': {
    category: 'admin' as const,
    auditByDefault: true,
    schema: z
      .object({
        method: z.string().max(16).optional(),
      })
      .strict(),
  },
  'admin.forbidden_role': {
    category: 'admin' as const,
    auditByDefault: true,
    schema: z
      .object({
        requiredRole: z.string().min(1).max(64),
        actualRole: z.string().max(64).optional(),
      })
      .strict(),
  },
  'admin.crawl_job_blocked': {
    category: 'admin' as const,
    auditByDefault: true,
    schema: z
      .object({
        reason: z.string().min(1).max(200),
      })
      .strict(),
  },
  'admin.crawl_job_created': {
    category: 'admin' as const,
    auditByDefault: true,
    schema: z
      .object({
        seedCount: z.number().int().min(0).max(500).optional(),
        maxDocuments: z.number().int().min(1).max(10_000).optional(),
      })
      .strict(),
  },
  'admin.crawl_job_dispatched': {
    category: 'admin' as const,
    auditByDefault: true,
    schema: z
      .object({
        workerPid: z.number().int().positive().nullable().optional(),
      })
      .strict(),
  },
  'admin.crawl_job_start_failed': {
    category: 'admin' as const,
    auditByDefault: true,
    schema: z
      .object({
        errorCode: z.string().max(80).optional(),
      })
      .strict(),
  },
  'admin.crawl_job_cancelled': {
    category: 'admin' as const,
    auditByDefault: true,
    schema: z
      .object({
        outcome: z.string().max(64),
      })
      .strict(),
  },
  'admin.crawl_job_stop_requested': {
    category: 'admin' as const,
    auditByDefault: true,
    schema: z
      .object({
        outcome: z.string().max(64),
      })
      .strict(),
  },
} as const;

export type VeriqEventType = keyof typeof EVENT_REGISTRY;
export type VeriqEventMetadataMap = {
  [K in VeriqEventType]: z.infer<(typeof EVENT_REGISTRY)[K]['schema']>;
};

export interface EventActorContext {
  actorId: string;
  actorKind: 'anonymous_session' | 'registered_user' | 'api_consumer' | 'admin' | 'system' | 'worker';
  identityId: string | null;
  sessionId: string | null;
  role: string | null;
  verified: boolean;
  ipAddress: string | null;
}

export interface EventResourceReference {
  type: string;
  id: string | null;
  label?: string | null;
}

export interface VeriqDomainEvent<T extends VeriqEventType = VeriqEventType> {
  eventId: string;
  eventType: T;
  category: (typeof EVENT_REGISTRY)[T]['category'];
  timestamp: string;
  correlationId: string | null;
  idempotencyKey: string | null;
  actor: EventActorContext;
  resource: EventResourceReference;
  metadata: VeriqEventMetadataMap[T];
}

export interface EmitEventInput<T extends VeriqEventType = VeriqEventType> {
  eventId?: string;
  eventType: T;
  timestamp?: string;
  correlationId?: string | null;
  idempotencyKey?: string | null;
  actor?: Partial<EventActorContext>;
  resource: EventResourceReference;
  metadata: VeriqEventMetadataMap[T];
}

const BaseActorSchema = z
  .object({
    actorId: z.string().trim().min(1).max(64),
    actorKind: z.enum(['anonymous_session', 'registered_user', 'api_consumer', 'admin', 'system', 'worker']),
    identityId: z.string().uuid().nullable(),
    sessionId: z.string().uuid().nullable(),
    role: z.string().trim().min(1).max(64).nullable(),
    verified: z.boolean(),
    ipAddress: z.string().max(64).nullable(),
  })
  .strict();

const BaseResourceSchema = z
  .object({
    type: z.string().trim().min(1).max(64),
    id: z.string().trim().min(1).max(256).nullable(),
    label: z.string().trim().max(160).nullable().optional(),
  })
  .strict();

export function isRegisteredEventType(value: unknown): value is VeriqEventType {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(EVENT_REGISTRY, value);
}

export function getRegisteredEventTypes(): VeriqEventType[] {
  return Object.keys(EVENT_REGISTRY) as VeriqEventType[];
}

export function getEventDefinition<T extends VeriqEventType>(eventType: T) {
  return EVENT_REGISTRY[eventType];
}

function normalizeActorContext(partial?: Partial<EventActorContext>): EventActorContext {
  const actorKind = partial?.actorKind ?? 'system';
  const identityId =
    partial?.identityId && isValidUuid(partial.identityId)
      ? partial.identityId.toLowerCase()
      : null;
  const sessionId =
    partial?.sessionId && isValidUuid(partial.sessionId)
      ? partial.sessionId.toLowerCase()
      : null;

  let rawActorId = partial?.actorId ?? '';
  if (!rawActorId) {
    if (identityId) {
      rawActorId = `ident_${identityId.slice(0, 8)}`;
    } else if (actorKind === 'api_consumer') {
      rawActorId = 'api_consumer';
    } else if (actorKind === 'worker') {
      rawActorId = 'worker';
    } else if (actorKind === 'system') {
      rawActorId = 'system';
    } else {
      rawActorId = 'anonymous';
    }
  }
  const safeActorId = redactSensitiveText(rawActorId, { maxLength: 64 }).replace(/[^A-Za-z0-9._-]/g, '') || 'anonymous';
  const safeIp =
    partial?.ipAddress === '[REDACTED_IP]'
      ? '[REDACTED_IP]'
      : typeof partial?.ipAddress === 'string' && partial.ipAddress.trim()
        ? '[REDACTED_IP]'
        : null;
  const safeRole =
    typeof partial?.role === 'string' && partial.role.trim()
      ? partial.role.trim().replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 64) || null
      : null;

  return BaseActorSchema.parse({
    actorId: safeActorId,
    actorKind,
    identityId,
    sessionId,
    role: safeRole,
    verified: Boolean(partial?.verified),
    ipAddress: safeIp,
  });
}

function normalizeResourceReference(resource: EventResourceReference): EventResourceReference {
  if (!resource || typeof resource !== 'object') {
    throw new EventValidationError('INVALID_EVENT_RESOURCE', 'Event resource reference is required.');
  }
  const cleanType = String(resource.type ?? '').trim().slice(0, 64);
  if (!cleanType) {
    throw new EventValidationError('INVALID_EVENT_RESOURCE', 'Event resource type is required.');
  }

  let safeId: string | null = null;
  if (typeof resource.id === 'string' && resource.id.trim()) {
    const rawId = resource.id.trim();
    if (cleanType === 'route' || cleanType === 'url' || /^[a-z][a-z0-9+.-]*:\/\//i.test(rawId) || rawId.startsWith('/')) {
      safeId = sanitizeUrlReference(rawId);
    } else {
      safeId = scrubStringValue(cleanType, rawId).slice(0, 256);
    }
  }

  let safeLabel: string | null | undefined;
  if (typeof resource.label === 'string') {
    safeLabel = scrubStringValue('label', resource.label).slice(0, 160);
  } else if (resource.label === null) {
    safeLabel = null;
  }

  return BaseResourceSchema.parse({
    type: cleanType,
    id: safeId,
    ...(safeLabel !== undefined ? { label: safeLabel } : {}),
  });
}

/**
 * Validates any incoming event against the typed registry, auto-generates a
 * UUIDv7 `eventId` when omitted, normalizes correlation/actor/resource fields,
 * and deep-redacts metadata prior to dispatch or outbox persistence.
 */
export function validateAndBuildEvent<T extends VeriqEventType>(
  input: EmitEventInput<T>
): VeriqDomainEvent<T> {
  if (!input || typeof input !== 'object') {
    throw new EventValidationError('INVALID_EVENT', 'Event payload must be an object.');
  }
  if (!isRegisteredEventType(input.eventType)) {
    throw new EventValidationError(
      'UNREGISTERED_EVENT_TYPE',
      `Event type "${String((input as { eventType?: unknown }).eventType)}" is not registered.`
    );
  }

  const def = EVENT_REGISTRY[input.eventType];

  let eventId: string;
  if (input.eventId !== undefined) {
    if (!isUuidV7(input.eventId)) {
      throw new EventValidationError(
        'INVALID_EVENT_ID',
        'eventId must be a valid RFC 9562 UUIDv7 identifier.'
      );
    }
    eventId = input.eventId.toLowerCase();
  } else {
    eventId = generateUuidV7();
  }

  let timestamp: string;
  if (input.timestamp !== undefined) {
    const parsed = Date.parse(input.timestamp);
    if (!Number.isFinite(parsed)) {
      throw new EventValidationError('INVALID_EVENT_TIMESTAMP', 'Event timestamp must be valid ISO-8601.');
    }
    timestamp = new Date(parsed).toISOString();
  } else {
    timestamp = new Date().toISOString();
  }

  const correlationId = sanitizeCorrelationId(input.correlationId ?? null);
  const idempotencyKey = normalizeEventIdempotencyKey(input.idempotencyKey ?? null);
  const actor = normalizeActorContext(input.actor);
  const resource = normalizeResourceReference(input.resource);

  const sanitizedMeta = sanitizeEventMetadata(
    (input.metadata && typeof input.metadata === 'object' ? input.metadata : {}) as Record<
      string,
      unknown
    >
  );
  const parsedMetaResult = def.schema.safeParse(sanitizedMeta);
  if (!parsedMetaResult.success) {
    const detail = parsedMetaResult.error.issues
      .map((i) => `${i.path.join('.') || 'metadata'}: ${i.message}`)
      .slice(0, 4)
      .join('; ');
    throw new EventValidationError(
      'INVALID_EVENT_METADATA',
      `Invalid metadata for "${input.eventType}": ${redactSensitiveText(detail, { maxLength: 300 })}`
    );
  }

  return {
    eventId,
    eventType: input.eventType,
    category: def.category,
    timestamp,
    correlationId,
    idempotencyKey,
    actor,
    resource,
    metadata: parsedMetaResult.data as VeriqEventMetadataMap[T],
  };
}
