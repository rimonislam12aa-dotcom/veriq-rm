import { redactSensitiveText, sanitizeError } from './redaction.js';

export type LogLevel = 'info' | 'warn' | 'error';

export interface StructuredLogEntry {
  timestamp: string;
  level: LogLevel;
  event: string;
  message: string;
  context?: Record<string, unknown>;
  error?: string;
}

const SENSITIVE_FIELD_RE =
  /api[_-]?key|secret|token|password|authorization|cookie|credential|dsn|pepper|private[_-]?key|signature|email|session/i;

function sanitizeLogValue(value: unknown, depth = 0): unknown {
  if (depth >= 3) return '[TRUNCATED]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'boolean' || typeof value === 'number') return value;
  if (typeof value === 'string') {
    return redactSensitiveText(value, { maxLength: 300 });
  }
  if (Array.isArray(value)) {
    return value.slice(0, 12).map((item) => sanitizeLogValue(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, 20)) {
      if (SENSITIVE_FIELD_RE.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeLogValue(v, depth + 1);
      }
    }
    return out;
  }
  return redactSensitiveText(String(value), { maxLength: 120 });
}

export function formatStructuredLog(
  level: LogLevel,
  event: string,
  message: string,
  options?: {
    context?: Record<string, unknown>;
    error?: unknown;
  }
): StructuredLogEntry {
  const entry: StructuredLogEntry = {
    timestamp: new Date().toISOString(),
    level,
    event: redactSensitiveText(event, { maxLength: 80 }).replace(/[^a-zA-Z0-9._:-]/g, '_'),
    message: redactSensitiveText(message, { maxLength: 400 }),
  };
  if (options?.context && Object.keys(options.context).length > 0) {
    entry.context = sanitizeLogValue(options.context) as Record<string, unknown>;
  }
  if (options?.error !== undefined) {
    entry.error = sanitizeError(options.error, { maxLength: 400 });
  }
  return entry;
}

export function logStructured(
  level: LogLevel,
  event: string,
  message: string,
  options?: {
    context?: Record<string, unknown>;
    error?: unknown;
  }
): StructuredLogEntry {
  const entry = formatStructuredLog(level, event, message, options);
  const line = JSON.stringify(entry);
  if (level === 'error') {
    console.error(line);
  } else if (level === 'warn') {
    console.warn(line);
  } else {
    console.log(line);
  }
  return entry;
}
