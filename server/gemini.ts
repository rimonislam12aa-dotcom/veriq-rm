import {
  GoogleGenAI,
  type GenerateContentParameters,
  type GenerateContentResponse,
} from '@google/genai';
import { geminiRequestQueue } from './cache.js';
import { redactSensitiveText, sanitizeError } from './redaction.js';
import type { Language } from '../src/types/veriq.js';

export const GEMINI_INVESTIGATION_MODEL = 'gemini-4-hydrogen';
export const GEMINI_SEARCH_MODEL = 'gemini-3.5-flash-lite';
export const GEMINI_MODEL = GEMINI_INVESTIGATION_MODEL;

// Tracks models that hit daily/zero quota so subsequent calls skip wasted retries
const modelCooldownUntil = new Map<string, number>();

export function isGeminiConfigured(): boolean {
  const key = process.env.GEMINI_API_KEY;
  return Boolean(key && key.trim().length > 0 && key !== 'MY_GEMINI_API_KEY');
}

export function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey.trim().length === 0 || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error('MISSING_GEMINI_API_KEY');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

const GEMINI_FALLBACK_ERROR_TEXT = 'Unknown error';
const MAX_GEMINI_ERROR_TEXT_LEN = 2000;

function safeReadScalarString(obj: object, key: string): string | undefined {
  try {
    const val = (obj as Record<string, unknown>)[key];
    if (typeof val === 'string') {
      const trimmed = val.trim();
      return trimmed.length > 0 ? trimmed : undefined;
    }
  } catch {
    // Ignore throwing getters or proxies
  }
  return undefined;
}

function safeReadFiniteNumber(obj: object, key: string): number | undefined {
  try {
    const val = (obj as Record<string, unknown>)[key];
    if (typeof val === 'number' && Number.isFinite(val)) {
      return val;
    }
  } catch {
    // Ignore throwing getters or proxies
  }
  return undefined;
}

function safeReadErrorCode(obj: object): string | undefined {
  try {
    const val = (obj as Record<string, unknown>).code;
    if (typeof val === 'string') {
      const trimmed = val.trim();
      return trimmed.length > 0 ? trimmed : undefined;
    }
    if (typeof val === 'number' && Number.isFinite(val)) {
      return String(val);
    }
  } catch {
    // Ignore throwing getters or proxies
  }
  return undefined;
}

export function getErrorText(err: unknown): string {
  try {
    if (err === null || err === undefined) {
      return GEMINI_FALLBACK_ERROR_TEXT;
    }

    if (typeof err === 'string') {
      const cleaned = redactSensitiveText(err.trim(), {
        stripStacks: true,
        maxLength: MAX_GEMINI_ERROR_TEXT_LEN,
      }).trim();
      return cleaned || GEMINI_FALLBACK_ERROR_TEXT;
    }

    if (typeof err === 'number' || typeof err === 'boolean' || typeof err === 'bigint') {
      const cleaned = redactSensitiveText(String(err), {
        stripStacks: true,
        maxLength: MAX_GEMINI_ERROR_TEXT_LEN,
      }).trim();
      return cleaned || GEMINI_FALLBACK_ERROR_TEXT;
    }

    if (typeof err !== 'object') {
      return GEMINI_FALLBACK_ERROR_TEXT;
    }

    const parts: string[] = [];
    const status =
      safeReadFiniteNumber(err, 'status') ?? safeReadFiniteNumber(err, 'statusCode');
    if (status !== undefined) {
      parts.push(String(status));
    }

    if (err instanceof Error) {
      const sanitized = sanitizeError(err, { maxLength: MAX_GEMINI_ERROR_TEXT_LEN }).trim();
      if (sanitized && sanitized !== GEMINI_FALLBACK_ERROR_TEXT) {
        if (status !== undefined && !sanitized.includes(String(status))) {
          return redactSensitiveText(`${status} ${sanitized}`, {
            stripStacks: true,
            maxLength: MAX_GEMINI_ERROR_TEXT_LEN,
          }).trim() || GEMINI_FALLBACK_ERROR_TEXT;
        }
        return sanitized;
      }
      if (parts.length > 0) {
        return parts.join(' ');
      }
      return GEMINI_FALLBACK_ERROR_TEXT;
    }

    const name = safeReadScalarString(err, 'name');
    const code = safeReadErrorCode(err);
    const message = safeReadScalarString(err, 'message');

    if (name && name !== 'Object' && name !== 'Error') {
      parts.push(name);
    }
    if (code && !parts.includes(code)) {
      parts.push(`[${code}]`);
    }
    if (message) {
      parts.push(message);
    }

    try {
      const nestedErr = (err as { error?: unknown }).error;
      if (typeof nestedErr === 'object' && nestedErr !== null) {
        const nestedStatus =
          safeReadFiniteNumber(nestedErr, 'status') ??
          safeReadFiniteNumber(nestedErr, 'statusCode');
        const nestedCode = safeReadErrorCode(nestedErr);
        const nestedMsg = safeReadScalarString(nestedErr, 'message');
        if (nestedStatus !== undefined && !parts.includes(String(nestedStatus))) {
          parts.push(String(nestedStatus));
        }
        if (nestedCode && !parts.includes(`[${nestedCode}]`)) {
          parts.push(`[${nestedCode}]`);
        }
        if (nestedMsg && nestedMsg !== message) {
          parts.push(nestedMsg);
        }
      }
    } catch {
      // Ignore throwing nested .error getter
    }

    if (parts.length === 0) {
      return GEMINI_FALLBACK_ERROR_TEXT;
    }

    const redacted = redactSensitiveText(parts.join(' '), {
      stripStacks: true,
      maxLength: MAX_GEMINI_ERROR_TEXT_LEN,
    }).trim();
    return redacted || GEMINI_FALLBACK_ERROR_TEXT;
  } catch {
    return GEMINI_FALLBACK_ERROR_TEXT;
  }
}

export function isRateLimitError(err: unknown): boolean {
  const msg = getErrorText(err);
  return (
    msg.includes('429') ||
    msg.includes('RESOURCE_EXHAUSTED') ||
    /rate limit|quota exceeded|too many requests/i.test(msg)
  );
}

export function isTimeoutError(err: unknown): boolean {
  const msg = getErrorText(err);
  return (
    msg.includes('MODEL_REQUEST_TIMEOUT') ||
    msg.includes('AbortError') ||
    /aborted|timed out|ETIMEDOUT|timeout/i.test(msg)
  );
}

export function isServiceUnavailableError(err: unknown): boolean {
  const msg = getErrorText(err);
  return (
    isTimeoutError(err) ||
    msg.includes('503') ||
    msg.includes('UNAVAILABLE') ||
    /high demand|overloaded|temporarily unavailable/i.test(msg)
  );
}

function parseRetrySeconds(err: unknown): number | null {
  const msg = getErrorText(err);
  // Matches `"retryDelay": "9972s"` or `retry in 2h46m12s` or `retry in 14.5s`
  const delayField = msg.match(/"retryDelay"\s*:\s*"(\d+(?:\.\d+)?)s"/i);
  if (delayField) {
    const sec = Number(delayField[1]);
    if (Number.isFinite(sec)) return sec;
  }
  if (/retry in\s+\d+h/i.test(msg)) {
    return 3600;
  }
  const secMatch = msg.match(/retry in\s+(\d+(?:\.\d+)?)s/i);
  if (secMatch) {
    const sec = Number(secMatch[1]);
    if (Number.isFinite(sec)) return sec;
  }
  return null;
}

/**
 * Zero quota (`limit: 0`) and Daily quota exhaustion (`PerDay`, `RequestsPerDay`, or retryDelay > 60s)
 * cannot recover within seconds, so exponential backoff retries must be skipped immediately.
 */
export function isNonRetryableQuotaError(err: unknown): boolean {
  const msg = getErrorText(err);
  if (!isRateLimitError(err)) return false;
  if (
    /limit:\s*0\b/i.test(msg) ||
    /PerDay|RequestsPerDay|requests per day/i.test(msg)
  ) {
    return true;
  }
  const retrySec = parseRetrySeconds(err);
  if (retrySec !== null && retrySec > 60) {
    return true;
  }
  return false;
}

function isRetryableTransientError(err: unknown): boolean {
  if (isNonRetryableQuotaError(err)) {
    return false;
  }
  return isRateLimitError(err) || isServiceUnavailableError(err);
}

function stripThinkingConfig(
  config: GenerateContentParameters['config']
): GenerateContentParameters['config'] {
  if (!config) return undefined;
  const cloned = { ...config };
  if ('thinkingConfig' in cloned) {
    delete cloned.thinkingConfig;
  }
  return cloned;
}

async function runSingleAttempt(
  ai: GoogleGenAI,
  params: Omit<GenerateContentParameters, 'model'>,
  model: string,
  timeoutMs: number
): Promise<GenerateContentResponse> {
  const baseConfig =
    model === GEMINI_SEARCH_MODEL ? stripThinkingConfig(params.config) : params.config;

  return geminiRequestQueue.enqueue(async () => {
    const controller = new AbortController();
    const config: GenerateContentParameters['config'] = {
      ...(baseConfig ?? {}),
      abortSignal: controller.signal,
    };

    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeoutPromise = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new Error(`MODEL_REQUEST_TIMEOUT:${model}:${timeoutMs}ms`));
      }, timeoutMs);
    });

    try {
      return await Promise.race([
        ai.models.generateContent({
          ...params,
          model,
          config,
        }),
        timeoutPromise,
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  });
}

function isModelInCooldown(model: string): boolean {
  const until = modelCooldownUntil.get(model);
  if (!until) return false;
  if (Date.now() >= until) {
    modelCooldownUntil.delete(model);
    return false;
  }
  return true;
}

function markModelCooldown(model: string, err: unknown, fallbackMs = 5 * 60 * 1000): void {
  const retrySec = parseRetrySeconds(err);
  // Cap local process cooldown at 10 minutes (or exact retrySec if smaller)
  const cooldownMs =
    retrySec !== null && retrySec > 0
      ? Math.min(retrySec * 1000, 10 * 60 * 1000)
      : fallbackMs;
  modelCooldownUntil.set(model, Date.now() + cooldownMs);
}

export interface GeminiExecutionResult {
  response: GenerateContentResponse;
  modelUsed: string;
  usedFallback: boolean;
  retriesPerformed: number;
}

export async function generateContentWithRetryMeta(
  params: Omit<GenerateContentParameters, 'model'> & { model?: string }
): Promise<GeminiExecutionResult> {
  const ai = getGeminiClient();
  const primaryModel = params.model ?? GEMINI_INVESTIGATION_MODEL;
  const alternateModel =
    primaryModel === GEMINI_INVESTIGATION_MODEL
      ? GEMINI_SEARCH_MODEL
      : GEMINI_INVESTIGATION_MODEL;

  const primaryTimeoutMs =
    primaryModel === GEMINI_INVESTIGATION_MODEL ? 12_000 : 18_000;
  const alternateTimeoutMs =
    alternateModel === GEMINI_SEARCH_MODEL ? 28_000 : 14_000;

  let lastError: unknown;
  let retriesPerformed = 0;

  // Skip primary immediately if already known to be in quota or transient overload cooldown
  if (!isModelInCooldown(primaryModel)) {
    const isInvestigationPrimary = primaryModel === GEMINI_INVESTIGATION_MODEL;
    const maxAttempts = isInvestigationPrimary ? 3 : 5;
    const rateBackoffMs = [900, 2000, 3200, 4000];
    const unavailableBackoffMs = isInvestigationPrimary ? [700] : [900, 1800, 3000, 4200];

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      try {
        const response = await runSingleAttempt(ai, params, primaryModel, primaryTimeoutMs);
        return {
          response,
          modelUsed: primaryModel,
          usedFallback: false,
          retriesPerformed,
        };
      } catch (err) {
        lastError = err;

        // Zero quota or daily quota exhausted: do NOT waste time retrying primary
        if (isNonRetryableQuotaError(err)) {
          markModelCooldown(primaryModel, err, 5 * 60 * 1000);
          break;
        }

        if (!isRetryableTransientError(err)) {
          throw err;
        }

        // Timed-out calls indicate stalled upstream capacity: cool primary briefly only if investigation model stalled
        if (isTimeoutError(err)) {
          if (isInvestigationPrimary) {
            markModelCooldown(primaryModel, err, 30_000);
          }
          break;
        }

        // 503 UNAVAILABLE handling: fast fallback for investigation model, resilient quick retries for flash-lite
        if (isServiceUnavailableError(err) && !isRateLimitError(err)) {
          if (attempt >= unavailableBackoffMs.length) {
            if (isInvestigationPrimary) {
              markModelCooldown(primaryModel, err, 30_000);
            }
            break;
          }
          retriesPerformed++;
          const waitMs = unavailableBackoffMs[attempt] + Math.floor(Math.random() * 250);
          await new Promise((r) => setTimeout(r, waitMs));
          continue;
        }

        if (attempt + 1 < maxAttempts) {
          retriesPerformed++;
          const hintedSec = parseRetrySeconds(err);
          const hintedMs = hintedSec !== null ? hintedSec * 1000 : null;
          const jitter = Math.floor(Math.random() * 250);
          const waitMs = Math.min(hintedMs ?? rateBackoffMs[attempt] ?? 2200, 5000) + jitter;
          await new Promise((r) => setTimeout(r, waitMs));
        }
      }
    }
  }

  // Try alternate model (bounded retry on fast 503/RPM; immediate exit on timeout or daily/zero quota)
  if (!isModelInCooldown(alternateModel)) {
    const altBackoff =
      alternateModel === GEMINI_SEARCH_MODEL ? [900, 1800, 3000] : [900];
    for (let attempt = 0; attempt <= altBackoff.length; attempt++) {
      try {
        const response = await runSingleAttempt(ai, params, alternateModel, alternateTimeoutMs);
        return {
          response,
          modelUsed: alternateModel,
          usedFallback: true,
          retriesPerformed,
        };
      } catch (altErr) {
        lastError = altErr;
        if (isNonRetryableQuotaError(altErr)) {
          markModelCooldown(alternateModel, altErr, 5 * 60 * 1000);
          throw altErr;
        }
        if (isTimeoutError(altErr) || !isRetryableTransientError(altErr) || attempt === altBackoff.length) {
          throw altErr;
        }
        retriesPerformed++;
        await new Promise((r) => setTimeout(r, altBackoff[attempt]));
      }
    }
  }

  throw lastError ?? new Error('ALL_MODELS_QUOTA_EXHAUSTED');
}

export async function generateContentWithRetry(
  params: Omit<GenerateContentParameters, 'model'> & { model?: string }
): Promise<GenerateContentResponse> {
  const result = await generateContentWithRetryMeta(params);
  return result.response;
}

export function classifyGeminiError(
  err: unknown,
  uiLanguage: Language = 'bn'
): { status: number; code: string; message: string } {
  const rawMsg = getErrorText(err);

  if (rawMsg.includes('MISSING_GEMINI_API_KEY')) {
    return {
      status: 503,
      code: 'SEARCH_NOT_CONFIGURED',
      message:
        uiLanguage === 'bn'
          ? 'সার্ভারে GEMINI_API_KEY কনফিগার করা নেই। দয়া করে AI Studio-এর Settings > Secrets প্যানেলে সঠিক API Key যুক্ত করুন।'
          : 'GEMINI_API_KEY is not configured on the server. Please add a valid key in Settings > Secrets.',
    };
  }

  if (rawMsg.includes('API_KEY_INVALID') || rawMsg.includes('PERMISSION_DENIED') || rawMsg.includes('403')) {
    return {
      status: 403,
      code: 'API_KEY_INVALID',
      message:
        uiLanguage === 'bn'
          ? 'কনফিগার করা Gemini API Key-টি অবৈধ বা অনুমোদিত নয়। অনুগ্রহ করে Settings > Secrets থেকে আপনার API Key যাচাই করুন।'
          : 'The configured Gemini API key was rejected or lacks permission. Please verify the key in Settings > Secrets.',
    };
  }

  if (isRateLimitError(err) || rawMsg.includes('ALL_MODELS_QUOTA_EXHAUSTED')) {
    const isZeroQuota = /limit:\s*0\b/i.test(rawMsg);
    const isDailyQuota = /PerDay|RequestsPerDay|requests per day/i.test(rawMsg);
    return {
      status: 429,
      code: 'QUOTA_EXCEEDED',
      message:
        uiLanguage === 'bn'
          ? isZeroQuota
            ? 'বর্তমান API Key-তে সংশ্লিষ্ট Gemini মডেল বা ফিচারের ফ্রি কোটা সীমা ০। অনুগ্রহ করে Settings > Secrets-এ সক্রিয় কোটাসম্পন্ন API Key ব্যবহার করুন।'
            : isDailyQuota
              ? 'আজকের জন্য ফ্রি-টিয়ার Gemini API-এর দৈনিক অনুরোধ সীমা (Daily RPD Quota) শেষ হয়ে গেছে। কোটা রিসেট হওয়ার পর চেষ্টা করুন অথবা Settings > Secrets-এ বিলিং-সক্রিয় API Key যুক্ত করুন।'
              : 'Gemini API-এর প্রতি মিনিটের অনুরোধ সীমা (RPM Rate Limit) সাময়িকভাবে পূর্ণ হয়েছে। স্বয়ংক্রিয় Retry ও Fallback চেষ্টা করার পরও সীমা অতিক্রম করেছে—অনুগ্রহ করে ৩০–৬০ সেকেন্ড অপেক্ষা করে আবার চেষ্টা করুন।'
          : isZeroQuota
            ? 'The current API key has zero quota (limit: 0) for the requested Gemini model/feature. Please configure an eligible key in Settings > Secrets.'
            : isDailyQuota
              ? 'The Free Tier daily request limit (RPD) has been exhausted for the available Gemini models. Please try again after quota reset or attach a billing-enabled key in Settings > Secrets.'
              : 'Gemini API per-minute rate limit (RPM) was exceeded after automatic backoff and model fallback. Please wait 30–60 seconds and try again.',
    };
  }

  if (isServiceUnavailableError(err)) {
    return {
      status: 503,
      code: 'MODEL_UNAVAILABLE',
      message:
        uiLanguage === 'bn'
          ? 'Gemini বিশ্লেষণ সার্ভার এখন অতিরিক্ত চাপে সাময়িকভাবে ব্যস্ত রয়েছে। অনুগ্রহ করে কয়েক মুহূর্ত পর আবার চেষ্টা করুন।'
          : 'The Gemini analysis service is temporarily busy due to high demand. Please try again in a few moments.',
    };
  }

  if (rawMsg.includes('MALFORMED_MODEL_RESPONSE')) {
    return {
      status: 502,
      code: 'MALFORMED_MODEL_RESPONSE',
      message:
        uiLanguage === 'bn'
          ? 'বিশ্লেষণ মডেল থেকে অসম্পূর্ণ বা অপ্রত্যাশিত JSON উত্তর এসেছে। অনুগ্রহ করে আবার চেষ্টা করুন।'
          : 'The analysis model returned an unexpected or incomplete response. Please try again.',
    };
  }

  const safeMsg = sanitizeError(err, { maxLength: 180 });
  return {
    status: 500,
    code: 'INVESTIGATION_ERROR',
    message:
      uiLanguage === 'bn'
        ? `অনুসন্ধান প্রক্রিয়ায় একটি সার্ভার ত্রুটি ঘটেছে: ${safeMsg.slice(0, 140)}`
        : safeMsg.slice(0, 180) || 'An unexpected server error occurred while processing the request.',
  };
}

export function parseGeminiJson<T>(rawText: string | undefined | null): T {
  const trimmed = (rawText ?? '').trim();
  if (!trimmed) {
    throw new Error('MALFORMED_MODEL_RESPONSE: Empty response text');
  }
  const unfenced = trimmed
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/i, '')
    .trim();
  try {
    return JSON.parse(unfenced) as T;
  } catch {
    const start = unfenced.indexOf('{');
    const end = unfenced.lastIndexOf('}');
    if (start !== -1 && end > start) {
      try {
        return JSON.parse(unfenced.slice(start, end + 1)) as T;
      } catch {
        // Fall through
      }
    }
    throw new Error('MALFORMED_MODEL_RESPONSE: Invalid JSON payload');
  }
}

export function detectLanguage(text: string): 'bn' | 'en' {
  const bengaliMatches = text.match(/[\u0980-\u09FF]/g);
  return bengaliMatches && bengaliMatches.length >= 2 ? 'bn' : 'en';
}
