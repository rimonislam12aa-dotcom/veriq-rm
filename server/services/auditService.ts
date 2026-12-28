import type { Request } from 'express';
import {
  sanitizeAuditActor,
  sanitizeAuditIpAddress,
  sanitizeAuditTargetId,
  type AuditLogRecord,
  type Phase2Store,
} from '../phase2Db.js';
import { redactSensitiveText, redactUrlForLog } from '../redaction.js';
import {
  sanitizeCorrelationId,
  sanitizeUrlReference,
  type VeriqDomainEvent,
  type VeriqEventType,
} from './eventRegistry.js';
import { generateUuidV7 } from './idGenerator.js';

export type AuditStatus = 'success' | 'failure' | 'blocked';

export interface RecordAuditInput {
  eventType: string;
  actor?: string | null;
  role?: string | null;
  ipAddress?: string | null;
  req?: Request | null;
  targetType?: string | null;
  targetId?: string | null;
  status: AuditStatus;
  detail?: string | null;
  correlationId?: string | null;
  strict?: boolean;
}

export interface SanitizedAuditEntry {
  id: string;
  eventType: string;
  actor: string;
  role: string | null;
  ipAddress: string | null;
  targetType: string | null;
  targetId: string | null;
  status: AuditStatus;
  detail: string | null;
  correlationId: string | null;
  createdAt: string;
}

export interface AuditRecordResult {
  persisted: boolean;
  record: SanitizedAuditEntry;
  error?: string;
}

export interface AuditServiceOptions {
  auditStore?: Phase2Store | null;
  onAuditRecord?: (record: SanitizedAuditEntry) => void | Promise<void>;
}

const EVENT_TYPE_TO_AUDIT_LEGACY_MAP: Partial<Record<VeriqEventType, string>> = {
  'admin.login_failed': 'admin_login_failed',
  'admin.login_locked': 'admin_login_locked',
  'admin.login_success': 'admin_login_success',
  'admin.logout': 'admin_logout',
  'admin.unauthorized_access': 'unauthorized_access_attempt',
  'admin.revoked_token_attempt': 'revoked_token_attempt',
  'admin.forbidden_role': 'forbidden_role_attempt',
  'admin.crawl_job_blocked': 'job_create_blocked',
  'admin.crawl_job_created': 'job_created',
  'admin.crawl_job_dispatched': 'job_start_dispatched',
  'admin.crawl_job_start_failed': 'job_start_failed',
  'admin.crawl_job_cancelled': 'job_cancelled',
  'admin.crawl_job_stop_requested': 'job_stop_requested',
  'job.created': 'job_created',
  'job.deduplicated': 'job_deduplicated',
  'job.claimed': 'job_claimed',
  'job.completed': 'job_completed',
  'job.retry_scheduled': 'job_retry_scheduled',
  'job.failed': 'job_failed',
  'job.cancelled': 'job_cancelled',
  'job.recovered': 'job_recovered',
  'job.ownership_denied': 'job_ownership_denied',
  'job.cleanup_completed': 'jobs_cleaned_up',
};

const URL_IN_TEXT_RE = /\bhttps?:\/\/[^\s"'<>)]+/gi;
const SESSION_TOKEN_SEGMENT_RE =
  /\b(?=[A-Za-z0-9_-]{43,64}\b)(?=.*[A-Z])(?=.*[a-z])(?=.*\d)[A-Za-z0-9_-]{43,64}\b/g;
const VERIQ_API_KEY_RE =
  /\bveriq_(?:live|test)_(?:[A-Za-z0-9_-]{12,}|[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,})(?:\.[A-Za-z0-9_-]{4,})?\b/g;
const HEX_64_DIGEST_RE = /\b[0-9a-f]{64}\b/gi;

/**
 * Scrubs tokens, 64-hex token digests, credentials, emails, IPs, and URL query/fragment
 * strings from arbitrary audit detail text before durable append-only persistence.
 */
export function sanitizeAuditDetail(rawDetail: string | null | undefined, maxLength = 300): string | null {
  if (typeof rawDetail !== 'string') return null;
  const cleaned = rawDetail.replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ').trim();
  if (!cleaned) return null;

  // Strip query strings / fragments / credentials from embedded URLs before text redaction
  let out = cleaned.replace(URL_IN_TEXT_RE, (matchedUrl) => {
    const safeUrl = sanitizeUrlReference(matchedUrl);
    return safeUrl ?? redactUrlForLog(matchedUrl);
  });

  out = out.replace(VERIQ_API_KEY_RE, '[REDACTED_KEY]');
  out = out.replace(SESSION_TOKEN_SEGMENT_RE, '[REDACTED_TOKEN]');
  out = out.replace(HEX_64_DIGEST_RE, '[REDACTED_DIGEST]');
  out = redactSensitiveText(out, { maxLength });
  return out.trim() || null;
}

export function sanitizeAuditEventType(rawEventType: string): string {
  const cleaned = String(rawEventType ?? '')
    .trim()
    .replace(/[^A-Za-z0-9._-]/g, '_')
    .slice(0, 80);
  return cleaned || 'unknown_event';
}

export function sanitizeAuditRole(rawRole: string | null | undefined): string | null {
  if (typeof rawRole !== 'string') return null;
  const cleaned = rawRole.trim().replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 64);
  return cleaned || null;
}

/**
 * Maps a registered VERIQ domain event type to canonical audit_logs.event_type
 * while preserving legacy admin/job audit names for backward compatibility.
 */
export function toAuditLogEventType(eventType: VeriqEventType): string {
  return EVENT_TYPE_TO_AUDIT_LEGACY_MAP[eventType] ?? eventType.replace(/\./g, '_');
}

/**
 * Central append-only Audit Service backed by VERIQ's existing audit_logs store.
 * Guarantees deep redaction, privacy-safe field normalization, and zero duplicate
 * logging tables.
 */
export class AuditService {
  private readonly auditStore: Phase2Store | null;
  private readonly onAuditRecord?: (record: SanitizedAuditEntry) => void | Promise<void>;

  constructor(options?: AuditServiceOptions) {
    this.auditStore = options?.auditStore ?? null;
    this.onAuditRecord = options?.onAuditRecord;
  }

  public isConfigured(): boolean {
    return Boolean(this.auditStore && this.auditStore.isConfigured());
  }

  public buildSanitizedRecord(input: RecordAuditInput): SanitizedAuditEntry {
    const safeEventType = sanitizeAuditEventType(input.eventType);
    const safeActor = sanitizeAuditActor(input.actor);
    const safeRole = sanitizeAuditRole(input.role);
    const rawIp =
      input.ipAddress !== undefined
        ? input.ipAddress
        : input.req
          ? input.req.ip || input.req.socket?.remoteAddress || null
          : null;
    const safeIp = sanitizeAuditIpAddress(rawIp);
    const safeTargetType =
      typeof input.targetType === 'string' && input.targetType.trim()
        ? input.targetType.trim().replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 64)
        : null;
    const safeTargetId = sanitizeAuditTargetId(input.targetId ?? null, safeTargetType);
    const safeCorrelationId = sanitizeCorrelationId(input.correlationId ?? null);

    let safeDetail = sanitizeAuditDetail(input.detail ?? null, 300);
    if (safeCorrelationId) {
      const corrTag = `[corr:${safeCorrelationId}]`;
      if (!safeDetail) {
        safeDetail = corrTag.slice(0, 300);
      } else if (!safeDetail.includes(corrTag)) {
        const prefixBudget = Math.max(0, 300 - corrTag.length - 1);
        safeDetail = `${safeDetail.slice(0, prefixBudget)} ${corrTag}`.trim();
      }
    }

    return {
      id: generateUuidV7(),
      eventType: safeEventType,
      actor: safeActor,
      role: safeRole,
      ipAddress: safeIp,
      targetType: safeTargetType,
      targetId: safeTargetId,
      status: input.status,
      detail: safeDetail,
      correlationId: safeCorrelationId,
      createdAt: new Date().toISOString(),
    };
  }

  public async recordAuditEvent(input: RecordAuditInput): Promise<AuditRecordResult> {
    const record = this.buildSanitizedRecord(input);

    if (this.onAuditRecord) {
      try {
        await this.onAuditRecord(record);
      } catch {
        // Non-storage audit hooks must never interrupt audit recording
      }
    }

    if (!this.auditStore || !this.auditStore.isConfigured()) {
      if (input.strict) {
        throw new Error('Audit store is not configured.');
      }
      return { persisted: false, record };
    }

    try {
      await this.auditStore.appendAuditLog({
        eventType: record.eventType,
        actor: record.actor,
        role: record.role,
        ipAddress: record.ipAddress,
        targetType: record.targetType,
        targetId: record.targetId,
        status: record.status,
        detail: record.detail,
      });
      return { persisted: true, record };
    } catch (err) {
      if (input.strict) {
        throw err;
      }
      const message = redactSensitiveText(
        err instanceof Error ? err.message : 'Audit persistence failed',
        { maxLength: 200 }
      );
      return { persisted: false, record, error: message };
    }
  }

  public async recordFromVeriqEvent(
    event: VeriqDomainEvent,
    options?: {
      eventTypeOverride?: string;
      status?: AuditStatus;
      detail?: string | null;
      strict?: boolean;
    }
  ): Promise<AuditRecordResult> {
    const auditEventType = options?.eventTypeOverride ?? toAuditLogEventType(event.eventType);
    const derivedStatus: AuditStatus =
      options?.status ??
      (/denied|blocked|rejected|locked|unauthorized|revoked|forbidden|rate_limited/i.test(event.eventType)
        ? 'blocked'
        : /failed|degraded|expired/i.test(event.eventType)
          ? 'failure'
          : 'success');

    const metaSummary = Object.entries(event.metadata ?? {})
      .slice(0, 6)
      .map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`)
      .join(', ');

    const detailText =
      options?.detail ??
      (`${event.eventType}${metaSummary ? ` (${metaSummary})` : ''}`);

    return this.recordAuditEvent({
      eventType: auditEventType,
      actor: event.actor.actorId,
      role: event.actor.role ?? event.actor.actorKind,
      ipAddress: event.actor.ipAddress,
      targetType: event.resource.type,
      targetId: event.resource.id,
      status: derivedStatus,
      detail: detailText,
      correlationId: event.correlationId,
      strict: options?.strict,
    });
  }

  public async listAuditLogs(limit = 50, offset = 0): Promise<AuditLogRecord[]> {
    if (!this.auditStore || !this.auditStore.isConfigured()) {
      return [];
    }
    return this.auditStore.listAuditLogs(limit, offset);
  }
}

export function createAuditService(options?: AuditServiceOptions): AuditService {
  return new AuditService(options);
}
