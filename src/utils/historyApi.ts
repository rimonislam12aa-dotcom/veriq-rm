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
