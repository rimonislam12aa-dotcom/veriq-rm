import crypto from 'node:crypto';
import type express from 'express';
import nodemailer, { type SendMailOptions, type Transporter } from 'nodemailer';
import { logStructured, type LogLevel } from '../logger.js';
import { redactSensitiveText, sanitizeError } from '../redaction.js';

export type ErrorAlertEventType =
  | 'http.unhandled_error'
  | 'process.uncaught_exception'
  | 'process.unhandled_rejection'
  | 'server.shutdown_error'
  | 'server.shutdown_incomplete'
  | 'smtp.delivery_test';

export type ErrorAlertSeverity = 'CRITICAL' | 'HIGH' | 'WARNING';

export interface ErrorAlertHttpContext {
  method?: string;
  route?: string;
  statusCode?: number;
  requestId?: string | null;
}

export interface ErrorAlertInput {
  eventType: ErrorAlertEventType;
  severity?: ErrorAlertSeverity;
  error?: unknown;
  message?: string;
  requestId?: string | null;
  http?: ErrorAlertHttpContext;
  context?: Record<string, unknown>;
  timestamp?: string;
}

export type ErrorAlertDeliveryStatus =
  | 'sent'
  | 'queued'
  | 'disabled'
  | 'not_configured'
  | 'suppressed_duplicate'
  | 'suppressed_rate_limit'
  | 'dropped_queue_full'
  | 'ignored_client_error'
  | 'failed'
  | 'timeout'
  | 'reentrant_blocked';

export interface ErrorAlertDeliveryResult {
  status: ErrorAlertDeliveryStatus;
  fingerprint?: string;
  reason?: string;
  suppressedCount?: number;
}

export interface ResolvedSmtpAlertConfig {
  enabled: boolean;
  configured: boolean;
  reason: string | null;
  serviceName: string;
  environment: string;
  host: string;
  port: number;
  secure: boolean;
  user: string;
  pass: string;
  from: string;
  to: string[];
  connectionTimeoutMs: number;
  sendTimeoutMs: number;
  cooldownMs: number;
  rateLimitMax: number;
  rateLimitWindowMs: number;
  maxQueueSize: number;
}

export interface ErrorEmailAlertStatus {
  enabled: boolean;
  configured: boolean;
  reason: string | null;
  serviceName: string;
  environment: string;
  queueSize: number;
  sentCount: number;
  suppressedCount: number;
  droppedCount: number;
  failedCount: number;
}

export interface MailTransportLike {
  sendMail: (mailOptions: SendMailOptions) => Promise<unknown>;
  close?: () => void;
}

export type MailTransportFactory = (options: {
  host: string;
  port: number;
  secure: boolean;
  auth?: { user: string; pass: string };
  connectionTimeout: number;
  greetingTimeout: number;
  socketTimeout: number;
}) => MailTransportLike;

export interface ErrorEmailAlertServiceOptions {
  getEnv?: () => NodeJS.ProcessEnv;
  createTransport?: MailTransportFactory;
  now?: () => number;
  logger?: (
    level: LogLevel,
    event: string,
    message: string,
    options?: { context?: Record<string, unknown>; error?: unknown }
  ) => unknown;
  cooldownMs?: number;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
  maxQueueSize?: number;
  connectionTimeoutMs?: number;
  sendTimeoutMs?: number;
  fatalTimeoutMs?: number;
}

export interface ErrorEmailAlertService {
  /** Non-blocking alert enqueue for HTTP and runtime errors. Never throws. */
  notify: (input: ErrorAlertInput) => ErrorAlertDeliveryResult;
  /** Attempts at most one bounded alert delivery before process termination. Never throws. */
  notifyFatal: (input: ErrorAlertInput, timeoutMs?: number) => Promise<ErrorAlertDeliveryResult>;
  /** Waits for currently queued alerts to finish (useful in tests / clean shutdown). */
  flush: (timeoutMs?: number) => Promise<void>;
  /** Safe non-secret operational status (never exposes SMTP host, creds, or emails). */
  getStatus: () => ErrorEmailAlertStatus;
  /** Closes the reusable Nodemailer transporter cleanly. */
  close: () => void;
}

const DEFAULT_SMTP_PORT = 587;
const DEFAULT_COOLDOWN_MS = 300_000; // 5 minutes per fingerprint
const DEFAULT_RATE_LIMIT_MAX = 10; // max 10 emails per window
const DEFAULT_RATE_LIMIT_WINDOW_MS = 60_000; // 1 minute window
const DEFAULT_MAX_QUEUE_SIZE = 25;
const DEFAULT_CONNECTION_TIMEOUT_MS = 5_000;
const DEFAULT_SEND_TIMEOUT_MS = 5_000;
const DEFAULT_FATAL_TIMEOUT_MS = 3_000;
const MAX_FINGERPRINT_ENTRIES = 500;
const MAX_RECIPIENTS = 10;

const HEADER_CONTROL_RE = /[\r\n\0\x01-\x1F\x7F]/;
const HEADER_CONTROL_GLOBAL_RE = /[\r\n\0\x01-\x1F\x7F]+/g;
const SIMPLE_EMAIL_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/;
const DISPLAY_EMAIL_RE = /^[^<>\r\n\0]{1,80}<([A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)>$/;
const SAFE_HOSTNAME_RE =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$/;
const SAFE_REQUEST_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

const SENSITIVE_CONTEXT_KEY_RE =
  /api[_-]?key|secret|token|password|pass|pwd|auth|authorization|cookie|credential|dsn|pepper|private[_-]?key|signature|email|user|username|smtp|body|payload|headers?|query|session|database[_-]?url|connection[_-]?string|pgpass|url/i;

const EVENT_TITLES: Record<ErrorAlertEventType, string> = {
  'http.unhandled_error': 'Unhandled HTTP Error',
  'process.uncaught_exception': 'Uncaught Exception',
  'process.unhandled_rejection': 'Unhandled Rejection',
  'server.shutdown_error': 'Shutdown Error',
  'server.shutdown_incomplete': 'Shutdown Incomplete',
  'smtp.delivery_test': 'SMTP Delivery Test',
};

const EVENT_DEFAULT_SEVERITY: Record<ErrorAlertEventType, ErrorAlertSeverity> = {
  'http.unhandled_error': 'HIGH',
  'process.uncaught_exception': 'CRITICAL',
  'process.unhandled_rejection': 'CRITICAL',
  'server.shutdown_error': 'HIGH',
  'server.shutdown_incomplete': 'HIGH',
  'smtp.delivery_test': 'WARNING',
};

function parseBooleanFlag(raw: string | undefined): boolean | null {
  if (raw === undefined) return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;
  if (trimmed === 'true' || trimmed === '1' || trimmed === 'yes') return true;
  if (trimmed === 'false' || trimmed === '0' || trimmed === 'no') return false;
  return null;
}

function parseClampedInt(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number
): number {
  if (raw === undefined || !raw.trim()) return fallback;
  const parsed = Number(raw.trim());
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed)) return fallback;
  return Math.max(min, Math.min(max, parsed));
}

function isValidFromAddress(raw: string): boolean {
  if (!raw || HEADER_CONTROL_RE.test(raw)) return false;
  if (SIMPLE_EMAIL_RE.test(raw)) return true;
  const displayMatch = DISPLAY_EMAIL_RE.exec(raw);
  return Boolean(displayMatch && SIMPLE_EMAIL_RE.test(displayMatch[1]));
}

function parseRecipientList(raw: string): string[] | null {
  if (!raw || HEADER_CONTROL_RE.test(raw)) return null;
  const parts = raw
    .split(',')
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  if (parts.length === 0 || parts.length > MAX_RECIPIENTS) return null;
  const unique = new Set<string>();
  for (const addr of parts) {
    if (HEADER_CONTROL_RE.test(addr) || !SIMPLE_EMAIL_RE.test(addr)) {
      return null;
    }
    unique.add(addr);
  }
  return Array.from(unique);
}

/**
 * Safely parses and validates SMTP alert configuration from environment variables.
 * Never logs, prints, or returns raw credential values in diagnostic reasons.
 */
export function resolveErrorEmailAlertConfig(
  env: NodeJS.ProcessEnv = process.env,
  overrides?: Pick<
    ErrorEmailAlertServiceOptions,
    | 'cooldownMs'
    | 'rateLimitMax'
    | 'rateLimitWindowMs'
    | 'maxQueueSize'
    | 'connectionTimeoutMs'
    | 'sendTimeoutMs'
  >
): ResolvedSmtpAlertConfig {
  const serviceName = (env.VERIQ_SERVICE_NAME ?? 'VERIQ')
    .replace(HEADER_CONTROL_GLOBAL_RE, '')
    .trim()
    .slice(0, 48) || 'VERIQ';
  const environment = (env.NODE_ENV ?? 'development')
    .replace(HEADER_CONTROL_GLOBAL_RE, '')
    .trim()
    .slice(0, 32) || 'development';

  const connectionTimeoutMs =
    overrides?.connectionTimeoutMs ??
    parseClampedInt(env.SMTP_CONNECTION_TIMEOUT_MS, DEFAULT_CONNECTION_TIMEOUT_MS, 500, 30_000);
  const sendTimeoutMs =
    overrides?.sendTimeoutMs ??
    parseClampedInt(env.SMTP_SEND_TIMEOUT_MS, DEFAULT_SEND_TIMEOUT_MS, 500, 30_000);
  const cooldownMs =
    overrides?.cooldownMs ??
    parseClampedInt(env.VERIQ_ERROR_ALERT_COOLDOWN_MS, DEFAULT_COOLDOWN_MS, 1_000, 86_400_000);
  const rateLimitMax =
    overrides?.rateLimitMax ??
    parseClampedInt(env.VERIQ_ERROR_ALERT_RATE_LIMIT_MAX, DEFAULT_RATE_LIMIT_MAX, 1, 100);
  const rateLimitWindowMs =
    overrides?.rateLimitWindowMs ??
    parseClampedInt(env.VERIQ_ERROR_ALERT_RATE_LIMIT_WINDOW_MS, DEFAULT_RATE_LIMIT_WINDOW_MS, 1_000, 3_600_000);
  const maxQueueSize =
    overrides?.maxQueueSize ??
    parseClampedInt(env.VERIQ_ERROR_ALERT_MAX_QUEUE, DEFAULT_MAX_QUEUE_SIZE, 1, 200);

  const base: ResolvedSmtpAlertConfig = {
    enabled: false,
    configured: false,
    reason: null,
    serviceName,
    environment,
    host: '',
    port: DEFAULT_SMTP_PORT,
    secure: false,
    user: '',
    pass: '',
    from: '',
    to: [],
    connectionTimeoutMs,
    sendTimeoutMs,
    cooldownMs,
    rateLimitMax,
    rateLimitWindowMs,
    maxQueueSize,
  };

  const enabledFlag = parseBooleanFlag(env.VERIQ_ERROR_ALERT_ENABLED);
  if (enabledFlag !== true) {
    return {
      ...base,
      enabled: false,
      configured: false,
      reason: enabledFlag === false ? 'disabled_by_env' : 'not_enabled',
    };
  }

  const hostRaw = (env.SMTP_HOST ?? '').trim();
  if (!hostRaw) {
    return { ...base, enabled: true, reason: 'missing_smtp_host' };
  }
  if (HEADER_CONTROL_RE.test(hostRaw) || hostRaw.includes('://') || !SAFE_HOSTNAME_RE.test(hostRaw)) {
    return { ...base, enabled: true, reason: 'invalid_smtp_host' };
  }

  const portRaw = (env.SMTP_PORT ?? '').trim();
  let port = DEFAULT_SMTP_PORT;
  if (portRaw) {
    const parsedPort = Number(portRaw);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      return { ...base, enabled: true, reason: 'invalid_smtp_port' };
    }
    port = parsedPort;
  }

  const secureFlag = parseBooleanFlag(env.SMTP_SECURE);
  if (env.SMTP_SECURE !== undefined && env.SMTP_SECURE.trim() !== '' && secureFlag === null) {
    return { ...base, enabled: true, reason: 'invalid_smtp_secure' };
  }
  const secure = secureFlag ?? port === 465;

  const userRaw = env.SMTP_USER ?? '';
  const passRaw = env.SMTP_PASS ?? '';
  if (HEADER_CONTROL_RE.test(userRaw) || HEADER_CONTROL_RE.test(passRaw)) {
    return { ...base, enabled: true, reason: 'invalid_smtp_credentials' };
  }
  const hasUser = userRaw.trim().length > 0;
  const hasPass = passRaw.length > 0;
  if (hasUser !== hasPass) {
    return { ...base, enabled: true, reason: 'incomplete_smtp_auth' };
  }

  const fromRaw = (env.VERIQ_ALERT_EMAIL_FROM ?? '').trim();
  if (!fromRaw) {
    return { ...base, enabled: true, reason: 'missing_alert_from' };
  }
  if (!isValidFromAddress(fromRaw)) {
    return { ...base, enabled: true, reason: 'invalid_alert_from' };
  }

  const toRaw = (env.VERIQ_ALERT_EMAIL_TO ?? '').trim();
  if (!toRaw) {
    return { ...base, enabled: true, reason: 'missing_alert_to' };
  }
  const toList = parseRecipientList(toRaw);
  if (!toList) {
    return { ...base, enabled: true, reason: 'invalid_alert_to' };
  }

  return {
    ...base,
    enabled: true,
    configured: true,
    reason: null,
    host: hostRaw,
    port,
    secure,
    user: hasUser ? userRaw.trim() : '',
    pass: hasPass ? passRaw : '',
    from: fromRaw,
    to: toList,
  };
}

function scrubKnownConfigSecrets(text: string, config: ResolvedSmtpAlertConfig): string {
  let out = text;
  const candidates = [config.pass, config.user, config.host, config.from, ...config.to];
  for (const raw of candidates) {
    if (!raw || raw.length < 4) continue;
    if (out.includes(raw)) {
      out = out.split(raw).join('[REDACTED]');
    }
  }
  return out;
}

function sanitizeAlertText(
  input: string,
  config: ResolvedSmtpAlertConfig,
  maxLength = 600
): string {
  const scrubbed = scrubKnownConfigSecrets(input, config);
  return redactSensitiveText(scrubbed, { maxLength, stripStacks: true });
}

function sanitizeAlertErrorText(err: unknown, config: ResolvedSmtpAlertConfig): string {
  const raw = sanitizeError(err, { maxLength: 800, includeStack: false });
  return scrubKnownConfigSecrets(raw, config).slice(0, 600);
}

function sanitizeRequestId(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || !SAFE_REQUEST_ID_RE.test(trimmed)) return null;
  return trimmed;
}

function sanitizeSafeRoute(rawPath: string, config: ResolvedSmtpAlertConfig): string {
  const withoutQuery = rawPath.split('?')[0]?.split('#')[0] ?? '/';
  const cleaned = withoutQuery.replace(HEADER_CONTROL_GLOBAL_RE, '').slice(0, 160);
  return sanitizeAlertText(cleaned || '/', config, 160);
}

function sanitizeDiagnosticContext(
  ctx: Record<string, unknown> | undefined,
  config: ResolvedSmtpAlertConfig
): Record<string, string | number | boolean> {
  const out: Record<string, string | number | boolean> = {};
  if (!ctx || typeof ctx !== 'object') return out;
  for (const [key, value] of Object.entries(ctx).slice(0, 16)) {
    if (SENSITIVE_CONTEXT_KEY_RE.test(key)) continue;
    const safeKey = key.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 48);
    if (!safeKey) continue;
    if (typeof value === 'boolean') {
      out[safeKey] = value;
    } else if (typeof value === 'number' && Number.isFinite(value)) {
      out[safeKey] = value;
    } else if (typeof value === 'string') {
      out[safeKey] = sanitizeAlertText(value, config, 200);
    }
  }
  return out;
}

/**
 * Extracts only non-sensitive HTTP metadata from an Express request.
 * Never accesses request bodies, cookies, authorization headers, or query parameters.
 */
export function extractSafeHttpAlertContext(
  req: express.Request | undefined,
  statusCode?: number
): ErrorAlertHttpContext {
  if (!req) return statusCode !== undefined ? { statusCode } : {};
  const rawMethod = typeof req.method === 'string' ? req.method.toUpperCase().replace(/[^A-Z]/g, '') : '';
  const routePattern =
    typeof req.route?.path === 'string'
      ? `${req.baseUrl ?? ''}${req.route.path}`
      : typeof req.path === 'string' && req.path
        ? `${req.baseUrl ?? ''}${req.path}`
        : typeof req.originalUrl === 'string'
          ? req.originalUrl
          : '/';
  const safePath = (routePattern.split('?')[0]?.split('#')[0] ?? '/').slice(0, 160);

  const reqCtx = (req as { requestContext?: { correlationId?: unknown } }).requestContext;
  const headerCorrelation =
    typeof req.headers?.['x-correlation-id'] === 'string'
      ? req.headers['x-correlation-id']
      : typeof req.headers?.['x-request-id'] === 'string'
        ? req.headers['x-request-id']
        : undefined;
  const requestId = sanitizeRequestId(reqCtx?.correlationId) ?? sanitizeRequestId(headerCorrelation);

  return {
    ...(rawMethod ? { method: rawMethod.slice(0, 12) } : {}),
    route: safePath || '/',
    ...(statusCode !== undefined ? { statusCode } : {}),
    ...(requestId ? { requestId } : {}),
  };
}

/**
 * Determines whether an HTTP middleware error warrants an operator email alert.
 * Ordinary client 4xx errors never generate alert emails.
 */
export function shouldAlertForHttpError(err: unknown, fallbackStatus = 500): boolean {
  if (err && typeof err === 'object') {
    const obj = err as { status?: unknown; statusCode?: unknown };
    const code =
      typeof obj.statusCode === 'number' && Number.isFinite(obj.statusCode)
        ? obj.statusCode
        : typeof obj.status === 'number' && Number.isFinite(obj.status)
          ? obj.status
          : fallbackStatus;
    if (code >= 400 && code < 500) {
      return false;
    }
    return code >= 500;
  }
  return fallbackStatus >= 500;
}

function buildAlertFingerprint(
  eventType: ErrorAlertEventType,
  severity: ErrorAlertSeverity,
  sanitizedMessage: string,
  http?: ErrorAlertHttpContext
): string {
  // Collapse volatile UUIDs and long hex/numeric IDs so repeated identical bugs deduplicate reliably
  const normalizedMsg = sanitizedMessage
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '<uuid>')
    .replace(/\b\d{4,}\b/g, '<num>')
    .slice(0, 180);
  const key = [
    eventType,
    severity,
    http?.method ?? '',
    http?.route ?? '',
    normalizedMsg,
  ].join('|');
  return crypto.createHash('sha256').update(key).digest('hex').slice(0, 16);
}

function formatAlertEmail(params: {
  config: ResolvedSmtpAlertConfig;
  input: ErrorAlertInput;
  severity: ErrorAlertSeverity;
  fingerprint: string;
  sanitizedErrorMessage: string;
  sanitizedHttp: ErrorAlertHttpContext | undefined;
  sanitizedContext: Record<string, string | number | boolean>;
  safeRequestId: string | null;
  suppressedCount: number;
  timestampUtc: string;
}): { subject: string; text: string } {
  const title = EVENT_TITLES[params.input.eventType] ?? params.input.eventType;
  const rawSubject = `[${params.config.serviceName.toUpperCase()} ALERT] ${params.severity} — ${title}`;
  const subject = rawSubject.replace(HEADER_CONTROL_GLOBAL_RE, ' ').trim().slice(0, 160);

  const lines: string[] = [
    `${params.config.serviceName.toUpperCase()} Operational Error Alert`,
    '========================================',
    `Service: ${params.config.serviceName}`,
    `Environment: ${params.config.environment}`,
    `Severity: ${params.severity}`,
    `Event Type: ${params.input.eventType}`,
    `Timestamp (UTC): ${params.timestampUtc}`,
    `Fingerprint: ${params.fingerprint}`,
  ];

  if (params.safeRequestId) {
    lines.push(`Request ID: ${params.safeRequestId}`);
  }
  if (params.suppressedCount > 0) {
    lines.push(`Suppressed Duplicates Since Last Alert: ${params.suppressedCount}`);
  }

  lines.push('', 'Error Summary:', params.sanitizedErrorMessage || 'Unexpected server error.');

  if (params.sanitizedHttp && (params.sanitizedHttp.method || params.sanitizedHttp.route || params.sanitizedHttp.statusCode)) {
    lines.push('', 'HTTP Context (Sanitized):');
    if (params.sanitizedHttp.method) lines.push(`- Method: ${params.sanitizedHttp.method}`);
    if (params.sanitizedHttp.route) lines.push(`- Route: ${params.sanitizedHttp.route}`);
    if (params.sanitizedHttp.statusCode !== undefined) {
      lines.push(`- Status Code: ${params.sanitizedHttp.statusCode}`);
    }
  }

  const ctxEntries = Object.entries(params.sanitizedContext);
  if (ctxEntries.length > 0) {
    lines.push('', 'Diagnostic Context (Sanitized):');
    for (const [k, v] of ctxEntries) {
      lines.push(`- ${k}: ${String(v)}`);
    }
  }

  return { subject, text: lines.join('\n') };
}

function classifySafeSmtpFailureReason(err: unknown): string {
  if (!err || typeof err !== 'object') return 'smtp_send_failed';
  const obj = err as { code?: unknown; responseCode?: unknown; message?: unknown };
  const code = typeof obj.code === 'string' ? obj.code.toUpperCase() : '';
  const responseCode = typeof obj.responseCode === 'number' ? obj.responseCode : 0;
  if (code === 'EAUTH' || responseCode === 535 || responseCode === 534 || responseCode === 530) {
    return 'smtp_auth_failed';
  }
  if (code === 'ETIMEDOUT' || code === 'ESOCKETTIMEDOUT' || code === 'TIMEOUT') {
    return 'smtp_timeout';
  }
  if (code === 'ECONNECTION' || code === 'ECONNREFUSED' || code === 'ECONNRESET' || code === 'ENOTFOUND' || code === 'EDNS') {
    return 'smtp_connection_failed';
  }
  if (code === 'ETLS' || code === 'EPROTOCOL') {
    return 'smtp_tls_failed';
  }
  return 'smtp_send_failed';
}

function defaultCreateTransport(options: Parameters<MailTransportFactory>[0]): Transporter {
  return nodemailer.createTransport({
    host: options.host,
    port: options.port,
    secure: options.secure,
    ...(options.auth ? { auth: options.auth } : {}),
    connectionTimeout: options.connectionTimeout,
    greetingTimeout: options.greetingTimeout,
    socketTimeout: options.socketTimeout,
    pool: false,
  });
}

interface QueuedAlertJob {
  config: ResolvedSmtpAlertConfig;
  mailOptions: SendMailOptions;
  fingerprint: string;
  eventType: ErrorAlertEventType;
  suppressedCount: number;
  sendTimeoutMs: number;
}

export function createErrorEmailAlertService(
  options?: ErrorEmailAlertServiceOptions
): ErrorEmailAlertService {
  const getEnv = options?.getEnv ?? (() => process.env);
  const createTransport = options?.createTransport ?? defaultCreateTransport;
  const now = options?.now ?? (() => Date.now());
  const logger = options?.logger ?? logStructured;
  const fatalTimeoutDefault = options?.fatalTimeoutMs ?? DEFAULT_FATAL_TIMEOUT_MS;

  const fingerprintMap = new Map<string, { lastSentAt: number; suppressedCount: number }>();
  const sentTimestamps: number[] = [];
  const queue: QueuedAlertJob[] = [];

  let transporter: MailTransportLike | null = null;
  let transporterConfigKey = '';
  let draining = false;
  let drainPromise: Promise<void> | null = null;
  let inInternalLog = false;
  let closed = false;

  let sentCount = 0;
  let suppressedCount = 0;
  let droppedCount = 0;
  let failedCount = 0;

  const safeLog = (
    level: LogLevel,
    event: string,
    message: string,
    context?: Record<string, unknown>
  ): void => {
    if (inInternalLog) return;
    inInternalLog = true;
    try {
      logger(level, event, message, context ? { context } : undefined);
    } catch {
      // Never throw from internal alert logger
    } finally {
      inInternalLog = false;
    }
  };

  const resolveConfig = (): ResolvedSmtpAlertConfig =>
    resolveErrorEmailAlertConfig(getEnv(), {
      cooldownMs: options?.cooldownMs,
      rateLimitMax: options?.rateLimitMax,
      rateLimitWindowMs: options?.rateLimitWindowMs,
      maxQueueSize: options?.maxQueueSize,
      connectionTimeoutMs: options?.connectionTimeoutMs,
      sendTimeoutMs: options?.sendTimeoutMs,
    });

  const getOrCreateTransporter = (config: ResolvedSmtpAlertConfig): MailTransportLike => {
    const key = crypto
      .createHash('sha256')
      .update(`${config.host}:${config.port}:${config.secure}:${config.user}:${config.pass}:${config.connectionTimeoutMs}:${config.sendTimeoutMs}`)
      .digest('hex');
    if (transporter && transporterConfigKey === key) {
      return transporter;
    }
    if (transporter) {
      try {
        transporter.close?.();
      } catch {
        // Ignore close errors while rotating transporter
      }
    }
    transporter = createTransport({
      host: config.host,
      port: config.port,
      secure: config.secure,
      ...(config.user && config.pass ? { auth: { user: config.user, pass: config.pass } } : {}),
      connectionTimeout: config.connectionTimeoutMs,
      greetingTimeout: config.connectionTimeoutMs,
      socketTimeout: config.sendTimeoutMs,
    });
    transporterConfigKey = key;
    return transporter;
  };

  const pruneRateWindow = (currentMs: number, windowMs: number): void => {
    while (sentTimestamps.length > 0 && currentMs - sentTimestamps[0] >= windowMs) {
      sentTimestamps.shift();
    }
  };

  const pruneFingerprints = (currentMs: number, cooldownMs: number): void => {
    for (const [fp, entry] of fingerprintMap.entries()) {
      if (currentMs - entry.lastSentAt >= cooldownMs && entry.suppressedCount === 0) {
        fingerprintMap.delete(fp);
      }
    }
    while (fingerprintMap.size >= MAX_FINGERPRINT_ENTRIES) {
      const oldestKey = fingerprintMap.keys().next().value;
      if (oldestKey === undefined) break;
      fingerprintMap.delete(oldestKey);
    }
  };

  const prepareJob = (
    input: ErrorAlertInput,
    optionsForJob?: { overrideTimeoutMs?: number; enforceQueueLimit?: boolean }
  ): { job?: QueuedAlertJob; earlyResult?: ErrorAlertDeliveryResult } => {
    if (inInternalLog) {
      return { earlyResult: { status: 'reentrant_blocked' } };
    }
    if (closed) {
      return { earlyResult: { status: 'disabled', reason: 'service_closed' } };
    }

    if (input.eventType === 'http.unhandled_error') {
      const explicitStatus = input.http?.statusCode;
      if (explicitStatus !== undefined && explicitStatus >= 400 && explicitStatus < 500) {
        return { earlyResult: { status: 'ignored_client_error' } };
      }
      if (explicitStatus === undefined && input.error !== undefined && !shouldAlertForHttpError(input.error)) {
        return { earlyResult: { status: 'ignored_client_error' } };
      }
    }

    const config = resolveConfig();
    if (!config.enabled) {
      return { earlyResult: { status: 'disabled', reason: config.reason ?? 'not_enabled' } };
    }
    if (!config.configured) {
      return { earlyResult: { status: 'not_configured', reason: config.reason ?? 'incomplete_smtp_config' } };
    }

    const severity = input.severity ?? EVENT_DEFAULT_SEVERITY[input.eventType] ?? 'HIGH';
    const sanitizedErrorMessage =
      input.error !== undefined
        ? sanitizeAlertErrorText(input.error, config)
        : sanitizeAlertText(input.message ?? 'Unexpected server error.', config, 600);

    const sanitizedHttp: ErrorAlertHttpContext | undefined = input.http
      ? {
          ...(input.http.method ? { method: input.http.method.toUpperCase().replace(/[^A-Z]/g, '').slice(0, 12) } : {}),
          ...(input.http.route ? { route: sanitizeSafeRoute(input.http.route, config) } : {}),
          ...(input.http.statusCode !== undefined ? { statusCode: input.http.statusCode } : {}),
          ...(sanitizeRequestId(input.http.requestId) ? { requestId: sanitizeRequestId(input.http.requestId) } : {}),
        }
      : undefined;

    const safeRequestId =
      sanitizeRequestId(input.requestId) ?? sanitizedHttp?.requestId ?? null;
    const sanitizedContext = sanitizeDiagnosticContext(input.context, config);

    const fingerprint = buildAlertFingerprint(
      input.eventType,
      severity,
      sanitizedErrorMessage,
      sanitizedHttp
    );

    const currentMs = now();
    pruneRateWindow(currentMs, config.rateLimitWindowMs);

    const existing = fingerprintMap.get(fingerprint);
    if (
      input.eventType !== 'smtp.delivery_test' &&
      existing &&
      currentMs - existing.lastSentAt < config.cooldownMs
    ) {
      existing.suppressedCount += 1;
      suppressedCount += 1;
      return {
        earlyResult: {
          status: 'suppressed_duplicate',
          fingerprint,
          suppressedCount: existing.suppressedCount,
        },
      };
    }

    if (sentTimestamps.length >= config.rateLimitMax) {
      suppressedCount += 1;
      return {
        earlyResult: {
          status: 'suppressed_rate_limit',
          fingerprint,
        },
      };
    }

    if (optionsForJob?.enforceQueueLimit && queue.length >= config.maxQueueSize) {
      droppedCount += 1;
      safeLog('warn', 'alert.email_queue_full', 'Error alert queue is full; dropping alert.', {
        eventType: input.eventType,
        maxQueueSize: config.maxQueueSize,
      });
      return {
        earlyResult: {
          status: 'dropped_queue_full',
          fingerprint,
        },
      };
    }

    const priorSuppressed = existing?.suppressedCount ?? 0;
    pruneFingerprints(currentMs, config.cooldownMs);
    fingerprintMap.set(fingerprint, { lastSentAt: currentMs, suppressedCount: 0 });
    sentTimestamps.push(currentMs);

    const timestampUtc = input.timestamp && /^\d{4}-\d{2}-\d{2}T/.test(input.timestamp)
      ? input.timestamp
      : new Date(currentMs).toISOString();

    const { subject, text } = formatAlertEmail({
      config,
      input,
      severity,
      fingerprint,
      sanitizedErrorMessage,
      sanitizedHttp,
      sanitizedContext,
      safeRequestId,
      suppressedCount: priorSuppressed,
      timestampUtc,
    });

    const mailOptions: SendMailOptions = {
      from: config.from,
      to: config.to.join(', '),
      subject,
      text,
    };

    const overrideTimeoutMs = optionsForJob?.overrideTimeoutMs;
    const effectiveTimeout =
      overrideTimeoutMs !== undefined && Number.isFinite(overrideTimeoutMs) && overrideTimeoutMs > 0
        ? Math.min(config.sendTimeoutMs, Math.floor(overrideTimeoutMs))
        : config.sendTimeoutMs;

    return {
      job: {
        config,
        mailOptions,
        fingerprint,
        eventType: input.eventType,
        suppressedCount: priorSuppressed,
        sendTimeoutMs: effectiveTimeout,
      },
    };
  };

  const sendJobWithTimeout = async (
    job: QueuedAlertJob,
    unrefTimer = true
  ): Promise<ErrorAlertDeliveryResult> => {
    let timer: NodeJS.Timeout | undefined;
    try {
      const transport = getOrCreateTransporter(job.config);
      let timedOut = false;
      const sendPromise = Promise.resolve()
        .then(() => transport.sendMail(job.mailOptions))
        .then(() => ({ ok: true as const }))
        .catch((sendErr: unknown) => {
          if (timedOut) {
            return { ok: false as const, err: undefined };
          }
          throw sendErr;
        });
      const outcome = await Promise.race<'sent' | 'timeout'>([
        sendPromise.then(() => 'sent' as const),
        new Promise<'timeout'>((resolve) => {
          timer = setTimeout(() => {
            timedOut = true;
            resolve('timeout');
          }, job.sendTimeoutMs);
          if (unrefTimer) {
            timer.unref?.();
          }
        }),
      ]);

      if (outcome === 'timeout') {
        failedCount += 1;
        safeLog('warn', 'alert.email_delivery_failed', 'Error alert email delivery timed out.', {
          eventType: job.eventType,
          reason: 'smtp_timeout',
          timeoutMs: job.sendTimeoutMs,
        });
        return { status: 'timeout', fingerprint: job.fingerprint, reason: 'smtp_timeout' };
      }

      sentCount += 1;
      return {
        status: 'sent',
        fingerprint: job.fingerprint,
        suppressedCount: job.suppressedCount,
      };
    } catch (err) {
      failedCount += 1;
      const reason = classifySafeSmtpFailureReason(err);
      safeLog('warn', 'alert.email_delivery_failed', 'Error alert email delivery failed.', {
        eventType: job.eventType,
        reason,
      });
      return { status: 'failed', fingerprint: job.fingerprint, reason };
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  const scheduleDrain = (): void => {
    if (draining) return;
    draining = true;
    drainPromise = new Promise<void>((resolve) => {
      const run = async () => {
        try {
          while (queue.length > 0) {
            const job = queue.shift();
            if (!job) break;
            await sendJobWithTimeout(job);
          }
        } finally {
          draining = false;
          if (queue.length > 0) {
            scheduleDrain();
          }
          resolve();
        }
      };
      setImmediate(() => {
        void run();
      });
    });
  };

  return {
    notify(input: ErrorAlertInput): ErrorAlertDeliveryResult {
      try {
        const { job, earlyResult } = prepareJob(input, { enforceQueueLimit: true });
        if (earlyResult) return earlyResult;
        if (!job) return { status: 'failed', reason: 'prepare_failed' };

        queue.push(job);
        scheduleDrain();
        return {
          status: 'queued',
          fingerprint: job.fingerprint,
          suppressedCount: job.suppressedCount,
        };
      } catch {
        failedCount += 1;
        return { status: 'failed', reason: 'unexpected_alert_error' };
      }
    },

    async notifyFatal(
      input: ErrorAlertInput,
      timeoutMs?: number
    ): Promise<ErrorAlertDeliveryResult> {
      try {
        const boundedTimeout = Math.max(
          250,
          Math.min(Math.floor(timeoutMs ?? fatalTimeoutDefault), 10_000)
        );
        const { job, earlyResult } = prepareJob(input, { overrideTimeoutMs: boundedTimeout });
        if (earlyResult) return earlyResult;
        if (!job) return { status: 'failed', reason: 'prepare_failed' };
        return await sendJobWithTimeout(job, false);
      } catch {
        failedCount += 1;
        return { status: 'failed', reason: 'unexpected_alert_error' };
      }
    },

    async flush(timeoutMs = 10_000): Promise<void> {
      const deadline = Date.now() + Math.max(100, timeoutMs);
      while ((draining || queue.length > 0) && Date.now() < deadline) {
        if (drainPromise) {
          let timer: NodeJS.Timeout | undefined;
          await Promise.race([
            drainPromise,
            new Promise<void>((resolve) => {
              timer = setTimeout(resolve, Math.max(50, deadline - Date.now()));
              timer.unref?.();
            }),
          ]);
          if (timer) clearTimeout(timer);
        } else {
          break;
        }
      }
    },

    getStatus(): ErrorEmailAlertStatus {
      const config = resolveConfig();
      return {
        enabled: config.enabled,
        configured: config.configured,
        reason: config.reason,
        serviceName: config.serviceName,
        environment: config.environment,
        queueSize: queue.length,
        sentCount,
        suppressedCount,
        droppedCount,
        failedCount,
      };
    },

    close(): void {
      closed = true;
      queue.length = 0;
      if (transporter) {
        try {
          transporter.close?.();
        } catch {
          // Ignore transporter close error
        }
        transporter = null;
        transporterConfigKey = '';
      }
    },
  };
}

let singletonAlertService: ErrorEmailAlertService | null = null;

export function getErrorEmailAlertService(): ErrorEmailAlertService {
  if (!singletonAlertService) {
    singletonAlertService = createErrorEmailAlertService();
  }
  return singletonAlertService;
}

export function resetErrorEmailAlertServiceForTests(): void {
  if (singletonAlertService) {
    singletonAlertService.close();
    singletonAlertService = null;
  }
}

export const SMTP_DELIVERY_TEST_FIXED_MESSAGE =
  'Controlled SMTP delivery test triggered via authenticated internal test endpoint.';
export const SMTP_DELIVERY_TEST_RATE_LIMIT_MS = 60_000;
const SMTP_DELIVERY_TEST_MIN_TOKEN_LENGTH = 16;

export type SmtpDeliveryTestResponseStatus =
  | 'sent'
  | 'failed'
  | 'timeout'
  | 'not_configured'
  | 'disabled'
  | 'unauthorized'
  | 'rate_limited';

export interface SmtpDeliveryTestHandlerOptions {
  alertService: ErrorEmailAlertService;
  getEnv?: () => NodeJS.ProcessEnv;
  now?: () => number;
  timeoutMs?: number;
}

/**
 * Temporary SMTP test endpoint is enabled strictly when BOTH
 * NODE_ENV=production AND VERIQ_ERROR_ALERT_TEST_ENABLED=true.
 */
export function isSmtpDeliveryTestEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const nodeEnv = (env.NODE_ENV ?? '').trim().toLowerCase();
  const testFlag = (env.VERIQ_ERROR_ALERT_TEST_ENABLED ?? '').trim().toLowerCase();
  return nodeEnv === 'production' && testFlag === 'true';
}

function timingSafeTokenEqual(candidate: string, expected: string): boolean {
  const candidateDigest = crypto.createHash('sha256').update(candidate, 'utf8').digest();
  const expectedDigest = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(candidateDigest, expectedDigest);
}

export function hasInternalAlertTokenHeader(req: express.Request): boolean {
  return req.headers['x-veriq-alert-test-token'] !== undefined;
}

export function matchesConfiguredInternalAlertToken(
  candidate: string,
  env: NodeJS.ProcessEnv = process.env
): boolean {
  const expectedToken = (env.VERIQ_ALERT_TEST_TOKEN ?? '').trim();
  if (
    !expectedToken ||
    expectedToken.length < SMTP_DELIVERY_TEST_MIN_TOKEN_LENGTH ||
    HEADER_CONTROL_RE.test(expectedToken)
  ) {
    return false;
  }
  const trimmedCandidate = candidate.trim();
  if (!trimmedCandidate || HEADER_CONTROL_RE.test(trimmedCandidate)) {
    return false;
  }
  return timingSafeTokenEqual(trimmedCandidate, expectedToken);
}

function hasExternalApiKeyCredentialOnRequest(req: express.Request): boolean {
  if (req.headers['x-api-key'] !== undefined) {
    return true;
  }
  const rawAuth = req.headers.authorization;
  if (Array.isArray(rawAuth)) {
    return true;
  }
  if (typeof rawAuth === 'string') {
    const trimmed = rawAuth.trim();
    if (/^ApiKey\s+/i.test(trimmed)) {
      return true;
    }
    const bearerMatch = /^Bearer\s+(\S+)$/i.exec(trimmed);
    if (bearerMatch && /^veriq_(?:live|test)_/i.test(bearerMatch[1])) {
      return true;
    }
  }
  return false;
}

function extractAlertTestTokenFromRequest(req: express.Request): string | null {
  // Never accept external API credentials or duplicate headers on internal alert endpoint
  if (hasExternalApiKeyCredentialOnRequest(req)) {
    return null;
  }
  if (Array.isArray(req.headers.authorization) || Array.isArray(req.headers['x-veriq-alert-test-token'])) {
    return null;
  }

  const authHeader =
    typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';
  const customHeader =
    typeof req.headers['x-veriq-alert-test-token'] === 'string'
      ? req.headers['x-veriq-alert-test-token'].trim()
      : '';

  let bearerToken = '';
  if (authHeader) {
    const match = /^Bearer\s+(\S+)$/i.exec(authHeader);
    if (!match) return null;
    bearerToken = match[1];
  }

  // Reject conflicting dual headers to prevent authentication ambiguity
  if (bearerToken && customHeader && !timingSafeTokenEqual(bearerToken, customHeader)) {
    return null;
  }

  const token = bearerToken || customHeader;
  if (!token || HEADER_CONTROL_RE.test(token)) return null;
  return token;
}

export type InternalAlertTokenVerification =
  | { ok: true }
  | { ok: false; reason: 'external_key_rejected' | 'not_configured' | 'missing_or_invalid' };

/**
 * Reuses the internal SMTP alert token verifier with constant-time SHA-256 comparison.
 * Explicitly rejects external API keys (`X-API-Key`, `ApiKey`, `Bearer veriq_...`).
 */
export function verifyInternalAlertToken(
  req: express.Request,
  env: NodeJS.ProcessEnv = process.env
): InternalAlertTokenVerification {
  if (hasExternalApiKeyCredentialOnRequest(req)) {
    return { ok: false, reason: 'external_key_rejected' };
  }
  const expectedToken = (env.VERIQ_ALERT_TEST_TOKEN ?? '').trim();
  if (
    !expectedToken ||
    expectedToken.length < SMTP_DELIVERY_TEST_MIN_TOKEN_LENGTH ||
    HEADER_CONTROL_RE.test(expectedToken)
  ) {
    return { ok: false, reason: 'not_configured' };
  }
  const candidateToken = extractAlertTestTokenFromRequest(req);
  if (!candidateToken || !timingSafeTokenEqual(candidateToken, expectedToken)) {
    return { ok: false, reason: 'missing_or_invalid' };
  }
  return { ok: true };
}

function mapDeliveryResultToSafeTestResponse(
  status: ErrorAlertDeliveryStatus
): { httpStatus: number; status: SmtpDeliveryTestResponseStatus } {
  switch (status) {
    case 'sent':
      return { httpStatus: 200, status: 'sent' };
    case 'timeout':
      return { httpStatus: 504, status: 'timeout' };
    case 'not_configured':
      return { httpStatus: 503, status: 'not_configured' };
    case 'disabled':
      return { httpStatus: 503, status: 'disabled' };
    case 'suppressed_rate_limit':
    case 'suppressed_duplicate':
      return { httpStatus: 429, status: 'rate_limited' };
    default:
      return { httpStatus: 502, status: 'failed' };
  }
}

/**
 * Express handler for temporary `POST /api/internal/alerts/test`.
 * Never reads arbitrary message, recipient, or SMTP settings from the request.
 * Never exposes secrets, SMTP errors, credentials, or recipients in responses.
 */
export function createSmtpDeliveryTestHandler(
  options: SmtpDeliveryTestHandlerOptions
): express.RequestHandler {
  const getEnv = options.getEnv ?? (() => process.env);
  const now = options.now ?? (() => Date.now());
  let lastAttemptMs: number | null = null;

  return async (req: express.Request, res: express.Response): Promise<void> => {
    res.setHeader('Cache-Control', 'no-store');
    const env = getEnv();

    if (!isSmtpDeliveryTestEnabled(env)) {
      res.status(404).json({ ok: false, status: 'disabled' });
      return;
    }

    const verification = verifyInternalAlertToken(req, env);
    if (!verification.ok) {
      res.status(401).json({ ok: false, status: 'unauthorized' });
      return;
    }

    const currentMs = now();
    if (
      lastAttemptMs !== null &&
      currentMs - lastAttemptMs < SMTP_DELIVERY_TEST_RATE_LIMIT_MS
    ) {
      const retryAfterSec = Math.max(
        1,
        Math.ceil((SMTP_DELIVERY_TEST_RATE_LIMIT_MS - (currentMs - lastAttemptMs)) / 1000)
      );
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({ ok: false, status: 'rate_limited' });
      return;
    }
    lastAttemptMs = currentMs;

    const delivery = await options.alertService.notifyFatal(
      {
        eventType: 'smtp.delivery_test',
        severity: 'WARNING',
        message: SMTP_DELIVERY_TEST_FIXED_MESSAGE,
      },
      options.timeoutMs
    );

    const mapped = mapDeliveryResultToSafeTestResponse(delivery.status);
    res.status(mapped.httpStatus).json({
      ok: mapped.status === 'sent',
      status: mapped.status,
    });
  };
}
