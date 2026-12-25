import type {
  HistoryEntry,
  InvestigationReport,
  Language,
  WebSearchResponse,
} from '../types/veriq';
import { apiUrl, parseJsonResponse } from './api';

export interface HistoryListResponse {
  entries: HistoryEntry[];
  hasSession: boolean;
  persisted: boolean;
  backend: 'postgres' | 'sqlite';
  maxEntries: number;
}

export interface HistorySaveResponse extends HistoryListResponse {
  entry: HistoryEntry;
}

export interface HistoryImportResponse extends HistoryListResponse {
  importedCount: number;
  skippedCount: number;
}

export interface HistoryDeleteResponse {
  deleted: boolean;
  entries: HistoryEntry[];
  hasSession: boolean;
  backend: 'postgres' | 'sqlite';
}

export interface HistoryClearResponse {
  cleared: boolean;
  entries: HistoryEntry[];
  hasSession: boolean;
  backend: 'postgres' | 'sqlite';
}

const HISTORY_HEADERS: Record<string, string> = {
  'Content-Type': 'application/json',
  'X-Requested-With': 'VERIQ-Client',
};

export type HistorySyncState =
  | 'checking'
  | 'server_synced'
  | 'local_only'
  | 'not_configured'
  | 'sync_pending'
  | 'syncing'
  | 'sync_error';

export type HistoryBackendKind = 'postgres' | 'sqlite';

export type HistoryPersistenceStatusHeader =
  | 'persisted'
  | 'not_configured'
  | 'database_error'
  | 'rate_limited'
  | 'skipped_csrf'
  | 'validation_error';

export interface ParsedHistoryResponseHeaders {
  persisted: boolean;
  status: HistoryPersistenceStatusHeader | null;
  backend: HistoryBackendKind | null;
}

const VALID_HISTORY_STATUS_HEADERS = new Set<HistoryPersistenceStatusHeader>([
  'persisted',
  'not_configured',
  'database_error',
  'rate_limited',
  'skipped_csrf',
  'validation_error',
]);

export function parseHistoryResponseHeaders(
  persistedHeader: string | null,
  statusHeader: string | null,
  backendHeader: string | null
): ParsedHistoryResponseHeaders {
  const normalizedPersisted = (persistedHeader ?? '').trim().toLowerCase();
  const normalizedStatus = (statusHeader ?? '').trim().toLowerCase();
  const normalizedBackend = (backendHeader ?? '').trim().toLowerCase();

  const status = VALID_HISTORY_STATUS_HEADERS.has(
    normalizedStatus as HistoryPersistenceStatusHeader
  )
    ? (normalizedStatus as HistoryPersistenceStatusHeader)
    : null;
  const backend: HistoryBackendKind | null =
    normalizedBackend === 'postgres' || normalizedBackend === 'sqlite'
      ? normalizedBackend
      : null;

  return {
    persisted: normalizedPersisted === 'true',
    status,
    backend,
  };
}

export function resolveHistorySyncStateFromError(err: unknown): HistorySyncState {
  const record = err as { code?: unknown; status?: unknown } | null | undefined;
  const code = typeof record?.code === 'string' ? record.code.trim().toUpperCase() : '';
  const status = typeof record?.status === 'number' ? record.status : 0;

  if (code === 'DATABASE_NOT_CONFIGURED') {
    return 'not_configured';
  }
  if (code === 'HISTORY_STORAGE_UNAVAILABLE' || status >= 500) {
    return 'sync_error';
  }
  return 'local_only';
}

export type HistoryStatusTextKey =
  | 'checking'
  | 'serverSyncedPostgres'
  | 'serverSyncedSqlite'
  | 'syncing'
  | 'syncPending'
  | 'localOnly'
  | 'notConfigured'
  | 'syncError';

export function resolveHistoryStatusDisplay(
  syncState: HistorySyncState,
  backend: HistoryBackendKind | null
): { textKey: HistoryStatusTextKey; tone: 'ok' | 'pending' | 'warn' } {
  switch (syncState) {
    case 'server_synced':
      if (backend === 'postgres') {
        return { textKey: 'serverSyncedPostgres', tone: 'ok' };
      }
      if (backend === 'sqlite') {
        return { textKey: 'serverSyncedSqlite', tone: 'pending' };
      }
      // Never claim PostgreSQL or SQLite persistence when the backend is unknown
      return { textKey: 'localOnly', tone: 'warn' };
    case 'syncing':
      return { textKey: 'syncing', tone: 'pending' };
    case 'sync_pending':
      return { textKey: 'syncPending', tone: 'pending' };
    case 'not_configured':
      return { textKey: 'notConfigured', tone: 'warn' };
    case 'local_only':
      return { textKey: 'localOnly', tone: 'warn' };
    case 'sync_error':
      return { textKey: 'syncError', tone: 'warn' };
    case 'checking':
    default:
      return { textKey: 'checking', tone: 'pending' };
  }
}

export function buildInvestigationHistoryEntry(report: InvestigationReport): HistoryEntry {
  return {
    id: report.id,
    type: 'investigation',
    query: report.query,
    language: report.reportLanguage,
    createdAt: report.createdAt,
    assessment: report.assessment,
    sourceCount: report.sections.sourceAnalysis.length,
    report,
  };
}

export function buildSearchHistoryEntry(searchResult: WebSearchResponse): HistoryEntry {
  return {
    id: searchResult.id,
    type: 'search',
    query: searchResult.query,
    language: searchResult.responseLanguage,
    createdAt: searchResult.createdAt,
    sourceCount: searchResult.sources.length,
    searchResult,
  };
}

export async function fetchPersistedHistory(
  uiLanguage: Language = 'bn'
): Promise<HistoryListResponse> {
  const res = await fetch(apiUrl('/api/history'), {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
  });
  return parseJsonResponse<HistoryListResponse>(res, uiLanguage);
}

export async function saveHistoryEntryToServer(
  entry: HistoryEntry,
  uiLanguage: Language = 'bn'
): Promise<HistorySaveResponse> {
  const res = await fetch(apiUrl('/api/history'), {
    method: 'POST',
    credentials: 'include',
    headers: HISTORY_HEADERS,
    body: JSON.stringify({ entry }),
  });
  return parseJsonResponse<HistorySaveResponse>(res, uiLanguage);
}

export async function importHistoryEntriesToServer(
  entries: HistoryEntry[],
  uiLanguage: Language = 'bn'
): Promise<HistoryImportResponse> {
  const res = await fetch(apiUrl('/api/history/import'), {
    method: 'POST',
    credentials: 'include',
    headers: HISTORY_HEADERS,
    body: JSON.stringify({ entries }),
  });
  return parseJsonResponse<HistoryImportResponse>(res, uiLanguage);
}

export async function deleteHistoryEntryFromServer(
  entryId: string,
  uiLanguage: Language = 'bn'
): Promise<HistoryDeleteResponse> {
  const res = await fetch(apiUrl(`/api/history/${encodeURIComponent(entryId)}`), {
    method: 'DELETE',
    credentials: 'include',
    headers: {
      Accept: 'application/json',
      'X-Requested-With': 'VERIQ-Client',
    },
  });
  return parseJsonResponse<HistoryDeleteResponse>(res, uiLanguage);
}

export async function clearHistoryOnServer(
  uiLanguage: Language = 'bn'
): Promise<HistoryClearResponse> {
  const res = await fetch(apiUrl('/api/history'), {
    method: 'DELETE',
    credentials: 'include',
    headers: {
      Accept: 'application/json',
      'X-Requested-With': 'VERIQ-Client',
    },
  });
  return parseJsonResponse<HistoryClearResponse>(res, uiLanguage);
}
