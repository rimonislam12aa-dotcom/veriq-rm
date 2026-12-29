import type {
  ChatMessage,
  ChatThread,
  ChatThreadWithMessages,
  InvestigationReport,
  Language,
  WebSearchResponse,
} from '../types/veriq';
import { ApiClientError, apiUrl, parseJsonResponse } from './api';
import {
  createAbortableRequestSignal,
  DEFAULT_INVESTIGATE_TIMEOUT_MS,
  DEFAULT_METADATA_TIMEOUT_MS,
  DEFAULT_SEARCH_TIMEOUT_MS,
  validateThreadSendResponse,
  type ValidatedThreadSendResult,
} from './veriqAdapter';

export const ACTIVE_THREAD_ID_KEY = 'veriq_active_thread_id_v1';
export const LOCAL_THREADS_KEY = 'veriq_local_threads_v1';
const MAX_LOCAL_THREADS = 20;

const THREAD_HEADERS: Record<string, string> = {
  'Content-Type': 'application/json',
  'X-Requested-With': 'VERIQ-Client',
};

export interface ThreadListResponse {
  threads: ChatThread[];
  hasSession: boolean;
  backend: 'postgres' | 'sqlite';
}

export interface ThreadCreateResponse {
  thread: ChatThread;
  hasSession: boolean;
  backend: 'postgres' | 'sqlite';
}

export interface ThreadDetailResponse extends ChatThreadWithMessages {
  hasSession: boolean;
  backend: 'postgres' | 'sqlite';
}

export type SendThreadMessageResponse = ValidatedThreadSendResult;

export interface DeleteThreadResponse {
  deleted: boolean;
  threads: ChatThread[];
  backend: 'postgres' | 'sqlite';
}

async function threadFetch(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  uiLanguage: Language
): Promise<Response> {
  const ctrl = createAbortableRequestSignal(timeoutMs, init.signal ?? undefined);
  try {
    return await fetch(url, { ...init, signal: ctrl.signal });
  } catch (err) {
    if (ctrl.didTimeout()) {
      throw new ApiClientError(
        'REQUEST_TIMEOUT',
        uiLanguage === 'bn'
          ? 'সার্ভার থেকে উত্তর আসতে বেশি সময় লাগছে। দয়া করে আবার চেষ্টা করুন।'
          : 'The server took too long to respond. Please try again.',
        504
      );
    }
    throw err;
  } finally {
    ctrl.cleanup();
  }
}

export async function fetchThreads(uiLanguage: Language = 'bn'): Promise<ThreadListResponse> {
  const res = await threadFetch(
    apiUrl('/api/threads'),
    {
      method: 'GET',
      credentials: 'include',
      headers: { Accept: 'application/json' },
    },
    DEFAULT_METADATA_TIMEOUT_MS,
    uiLanguage
  );
  return parseJsonResponse<ThreadListResponse>(res, uiLanguage);
}

export async function createThreadOnServer(
  title?: string,
  uiLanguage: Language = 'bn'
): Promise<ThreadCreateResponse> {
  const res = await threadFetch(
    apiUrl('/api/threads'),
    {
      method: 'POST',
      credentials: 'include',
      headers: THREAD_HEADERS,
      body: JSON.stringify(title ? { title } : {}),
    },
    DEFAULT_METADATA_TIMEOUT_MS,
    uiLanguage
  );
  return parseJsonResponse<ThreadCreateResponse>(res, uiLanguage);
}

export async function fetchThreadDetail(
  threadId: string,
  uiLanguage: Language = 'bn'
): Promise<ThreadDetailResponse> {
  const res = await threadFetch(
    apiUrl(`/api/threads/${encodeURIComponent(threadId)}`),
    {
      method: 'GET',
      credentials: 'include',
      headers: { Accept: 'application/json' },
    },
    DEFAULT_METADATA_TIMEOUT_MS,
    uiLanguage
  );
  return parseJsonResponse<ThreadDetailResponse>(res, uiLanguage);
}

export async function sendThreadMessage(
  threadId: string,
  payload: {
    content: string;
    messageType: 'search' | 'investigation';
    uiLanguage: Language;
    language?: Language;
    clientRequestId: string;
    forceRefresh?: boolean;
  },
  signal?: AbortSignal
): Promise<SendThreadMessageResponse> {
  const timeoutMs =
    payload.messageType === 'search'
      ? DEFAULT_SEARCH_TIMEOUT_MS
      : DEFAULT_INVESTIGATE_TIMEOUT_MS;
  const res = await threadFetch(
    apiUrl(`/api/threads/${encodeURIComponent(threadId)}/messages`),
    {
      method: 'POST',
      credentials: 'include',
      signal,
      headers: THREAD_HEADERS,
      body: JSON.stringify(payload),
    },
    timeoutMs,
    payload.uiLanguage
  );
  const raw = await parseJsonResponse<unknown>(res, payload.uiLanguage);
  return validateThreadSendResponse(raw, res.headers, payload.uiLanguage);
}

export async function deleteThreadOnServer(
  threadId: string,
  uiLanguage: Language = 'bn'
): Promise<DeleteThreadResponse> {
  const res = await fetch(apiUrl(`/api/threads/${encodeURIComponent(threadId)}`), {
    method: 'DELETE',
    credentials: 'include',
    headers: {
      Accept: 'application/json',
      'X-Requested-With': 'VERIQ-Client',
    },
  });
  return parseJsonResponse<DeleteThreadResponse>(res, uiLanguage);
}

export function loadActiveThreadId(): string | null {
  try {
    const val = localStorage.getItem(ACTIVE_THREAD_ID_KEY);
    return val && val.trim() ? val.trim() : null;
  } catch {
    return null;
  }
}

export function saveActiveThreadId(threadId: string | null): void {
  try {
    if (threadId && threadId.trim()) {
      localStorage.setItem(ACTIVE_THREAD_ID_KEY, threadId.trim());
    } else {
      localStorage.removeItem(ACTIVE_THREAD_ID_KEY);
    }
  } catch {
    // ignore storage errors
  }
}

interface LocalThreadCacheEntry {
  thread: ChatThread;
  messages: ChatMessage[];
}

function loadLocalThreadMap(): Record<string, LocalThreadCacheEntry> {
  try {
    const raw = localStorage.getItem(LOCAL_THREADS_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, LocalThreadCacheEntry>) : {};
  } catch {
    return {};
  }
}

function saveLocalThreadMap(map: Record<string, LocalThreadCacheEntry>): void {
  const entries = Object.values(map).sort((a, b) => {
    const ta = Date.parse(a.thread.lastMessageAt || a.thread.updatedAt || a.thread.createdAt);
    const tb = Date.parse(b.thread.lastMessageAt || b.thread.updatedAt || b.thread.createdAt);
    return tb - ta;
  });
  const trimmed: Record<string, LocalThreadCacheEntry> = {};
  for (const item of entries.slice(0, MAX_LOCAL_THREADS)) {
    trimmed[item.thread.id] = item;
  }
  try {
    localStorage.setItem(LOCAL_THREADS_KEY, JSON.stringify(trimmed));
  } catch {
    try {
      const tiny: Record<string, LocalThreadCacheEntry> = {};
      for (const item of entries.slice(0, 5)) {
        tiny[item.thread.id] = item;
      }
      localStorage.setItem(LOCAL_THREADS_KEY, JSON.stringify(tiny));
    } catch {
      // ignore storage errors
    }
  }
}

export function loadLocalThreads(): ChatThread[] {
  const map = loadLocalThreadMap();
  return Object.values(map)
    .map((entry) => entry.thread)
    .sort((a, b) => {
      const ta = Date.parse(a.lastMessageAt || a.updatedAt || a.createdAt);
      const tb = Date.parse(b.lastMessageAt || b.updatedAt || b.createdAt);
      return tb - ta;
    });
}

export function loadLocalThreadDetail(threadId: string): ChatThreadWithMessages | null {
  const map = loadLocalThreadMap();
  const entry = map[threadId];
  if (!entry) return null;
  return {
    thread: entry.thread,
    messages: [...entry.messages].sort((a, b) => a.seq - b.seq),
  };
}

export function saveLocalThreadDetail(thread: ChatThread, messages: ChatMessage[]): void {
  const map = loadLocalThreadMap();
  map[thread.id] = { thread, messages };
  saveLocalThreadMap(map);
}

export function removeLocalThread(threadId: string): void {
  const map = loadLocalThreadMap();
  if (threadId in map) {
    delete map[threadId];
    saveLocalThreadMap(map);
  }
}
