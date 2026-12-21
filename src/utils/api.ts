import type { Language } from '../types/veriq';

export const API_BASE_URL =
  (typeof import.meta !== 'undefined' && import.meta.env?.VITE_API_BASE_URL
    ? (import.meta.env.VITE_API_BASE_URL as string).trim().replace(/\/+$/, '')
    : typeof process !== 'undefined' && process.env?.VITE_API_BASE_URL
      ? (process.env.VITE_API_BASE_URL as string).trim().replace(/\/+$/, '')
      : '') || '';

const RAW_API_BASE = API_BASE_URL;

const PLACEHOLDER_HOST_RE =
  /^(?:your-backend|your-api|your-app|placeholder|replace-me|backend-url)\b|\.(?:example|invalid|test|localhost\.localdomain)$|^example\.(?:com|org|net)$/i;

export function sanitizeApiBase(raw: string | undefined | null): string {
  const trimmed = (raw ?? '').trim();
  if (!trimmed || /^MY_/i.test(trimmed)) return '';
  // Reject whitespace or non-ASCII characters (e.g. accidental copied prose or Bangla punctuation)
  if (/[\s\u0080-\uFFFF]/.test(trimmed)) return '';

  try {
    const parsed = new URL(trimmed.replace(/\/+$/, ''));
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '';
    if (parsed.username || parsed.password || !parsed.hostname) return '';
    if (PLACEHOLDER_HOST_RE.test(parsed.hostname)) return '';
    return parsed.origin;
  } catch {
    return '';
  }
}

export function resolveApiBase(
  rawEnvBase: string | undefined | null,
  currentHostname?: string
): string {
  const host = (currentHostname ?? '').trim().toLowerCase();
  // Unified Google AI Studio Dev/Preview servers always host /api/* on the same origin.
  if (host && /^ais-(?:dev|pre)-[a-z0-9.-]+$/i.test(host)) {
    return '';
  }
  return sanitizeApiBase(rawEnvBase);
}

/**
 * Resolves backend API URLs cleanly:
 * - Passes configured VITE_API_BASE_URL through resolveApiBase() and sanitizeApiBase().
 * - Enforces same-origin relative paths (/api/...) in AI Studio preview hosts and when unset/invalid.
 */
export function apiUrl(path: string): string {
  const normalized = path.startsWith('/') ? path : `/${path}`;
  const envBase =
    (typeof import.meta !== 'undefined' && import.meta.env?.VITE_API_BASE_URL
      ? (import.meta.env.VITE_API_BASE_URL as string).trim().replace(/\/+$/, '')
      : typeof process !== 'undefined' && process.env?.VITE_API_BASE_URL
        ? process.env.VITE_API_BASE_URL.trim().replace(/\/+$/, '')
        : '') || '';

  const currentHost =
    typeof window !== 'undefined' && window.location ? window.location.hostname : '';
  const apiBase = resolveApiBase(envBase, currentHost);
  return `${apiBase}${normalized}`;
}

export class ApiClientError extends Error {
  code: string;
  status: number;

  constructor(code: string, message: string, status = 500) {
    super(message);
    this.name = 'ApiClientError';
    this.code = code;
    this.status = status;
  }
}

/**
 * Safely parses backend API responses without crashing on HTML/plain-text error pages
 * (for example, when a static frontend host returns a 404/502 page for `/api/*`).
 */
export async function parseJsonResponse<T>(
  res: Pick<Response, 'ok' | 'status' | 'headers' | 'text'>,
  uiLanguage: Language = 'bn'
): Promise<T> {
  const rawText = await res.text();
  const trimmed = rawText.trim();
  const contentType = (res.headers.get('content-type') || '').toLowerCase();
  const looksLikeJson =
    contentType.includes('application/json') ||
    trimmed.startsWith('{') ||
    trimmed.startsWith('[');

  if (looksLikeJson && trimmed.length > 0) {
    try {
      const parsed = JSON.parse(trimmed) as { code?: string; message?: string } & T;
      if (!res.ok) {
        throw new ApiClientError(
          parsed?.code || 'API_ERROR',
          parsed?.message ||
            (uiLanguage === 'bn'
              ? `সার্ভার থেকে ত্রুটি উত্তর এসেছে (HTTP ${res.status})।`
              : `Server returned an error response (HTTP ${res.status}).`),
          res.status
        );
      }
      return parsed;
    } catch (err) {
      if (err instanceof ApiClientError) {
        throw err;
      }
      // Fall through to structured non-JSON handler if body was truncated/invalid JSON
    }
  }

  const isMissingRoute =
    res.status === 404 ||
    /the page could not be found|not_found|cannot (get|post)\s+\/api/i.test(trimmed);

  if (isMissingRoute) {
    throw new ApiClientError(
      'BACKEND_UNREACHABLE',
      uiLanguage === 'bn'
        ? 'সার্চ ব্যাকএন্ড এন্ডপয়েন্ট (/api) পাওয়া যায়নি। আলাদা ফ্রন্টএন্ড হোস্টিং ব্যবহার করলে VITE_API_BASE_URL-এ আপনার ডিপ্লয় করা Express ব্যাকএন্ড URL সেট করুন।'
        : 'Search backend endpoint (/api) was not found. If hosting the frontend separately, configure VITE_API_BASE_URL with your deployed Express backend URL.',
      res.status || 404
    );
  }

  throw new ApiClientError(
    'INVALID_API_RESPONSE',
    uiLanguage === 'bn'
      ? `ব্যাকএন্ড সার্ভার থেকে JSON-এর বদলে অপ্রত্যাশিত উত্তর পাওয়া গেছে (HTTP ${res.status || 502})। অনুগ্রহ করে ব্যাকএন্ড সার্ভার চালু আছে কি না ও VITE_API_BASE_URL সঠিক আছে কি না যাচাই করুন।`
      : `Received an unexpected non-JSON response from the backend (HTTP ${res.status || 502}). Please verify the Express backend is running and VITE_API_BASE_URL is configured properly.`,
    res.status || 502
  );
}
