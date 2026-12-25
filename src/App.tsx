import { useEffect, useState } from 'react';
import { Header, type AppView } from './components/Header';
import { InvestigationReportView } from './components/InvestigationReportView';
import { LoadingProgressView } from './components/LoadingProgressView';
import { MethodologyView } from './components/MethodologyView';
import { SearchResultsView } from './components/SearchResultsView';
import { SearchWorkspace } from './components/SearchWorkspace';
import { TRANSLATIONS } from './i18n/translations';
import { apiUrl, parseJsonResponse } from './utils/api';
import {
  buildInvestigationHistoryEntry,
  buildSearchHistoryEntry,
  clearHistoryOnServer,
  deleteHistoryEntryFromServer,
  fetchPersistedHistory,
  importHistoryEntriesToServer,
  parseHistoryResponseHeaders,
  resolveHistoryStatusDisplay,
  resolveHistorySyncStateFromError,
  saveHistoryEntryToServer,
  type HistoryBackendKind,
  type HistorySyncState,
} from './utils/historyApi';
import {
  addPendingHistoryId,
  clearAllHistory,
  clearPendingHistoryIds,
  decodeShareableReportFromHash,
  loadHistory,
  loadLegacyMigrationDone,
  loadPendingHistoryIds,
  loadSavedLanguage,
  markLegacyMigrationDone,
  removeHistoryItem,
  removePendingHistoryId,
  replaceLocalHistory,
  resetLegacyMigrationFlag,
  saveInvestigationToHistory,
  saveSearchToHistory,
  saveUiLanguage,
} from './utils/storage';
import type {
  HealthStatus,
  HistoryEntry,
  InvestigationReport,
  Language,
  WebSearchResponse,
} from './types/veriq';


function mergeHistoryLists(
  primary: HistoryEntry[],
  fallback: HistoryEntry[]
): HistoryEntry[] {
  const seen = new Set<string>();
  const merged: HistoryEntry[] = [];
  for (const item of [...primary, ...fallback]) {
    if (seen.has(item.id)) continue;
    seen.add(item.id);
    merged.push(item);
  }
  return merged.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
}

export function resolvePostExecutionHistoryAction(
  persistedHeader: string | null,
  statusHeader: string | null
): 'synced' | 'local_only' | 'skip_retry' | 'retry_upload' {
  if (persistedHeader === 'true') return 'synced';
  if (statusHeader === 'not_configured') return 'local_only';
  if (
    statusHeader === 'database_error' ||
    statusHeader === 'rate_limited' ||
    statusHeader === 'skipped_csrf' ||
    statusHeader === 'validation_error'
  ) {
    return 'skip_retry';
  }
  return 'retry_upload';
}

export default function App() {
  const [uiLanguage, setUiLanguage] = useState<Language>(() => loadSavedLanguage());
  const [activeView, setActiveView] = useState<AppView>('home');
  const [query, setQuery] = useState('');
  const [isLoading, setIsLoading] = useState<'investigate' | 'search' | null>(null);
  const [loadingQuery, setLoadingQuery] = useState('');
  const [activeReport, setActiveReport] = useState<InvestigationReport | null>(null);
  const [activeSearchResult, setActiveSearchResult] = useState<WebSearchResponse | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>(() => loadHistory());
  const [canSyncLocalHistory, setCanSyncLocalHistory] = useState(false);
  const [isSyncingHistory, setIsSyncingHistory] = useState(false);
  const [historySyncState, setHistorySyncState] = useState<HistorySyncState>('checking');
  const [historyBackend, setHistoryBackend] = useState<HistoryBackendKind | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [errorState, setErrorState] = useState<{ code: string; message: string } | null>(null);

  const t = TRANSLATIONS[uiLanguage];

  useEffect(() => {
    // Sync HTML lang attribute
    document.documentElement.lang = uiLanguage;
  }, [uiLanguage]);

  useEffect(() => {
    // Load backend search configuration health
    fetch(apiUrl('/api/health'))
      .then(async (res) => {
        const ct = (res.headers.get('content-type') || '').toLowerCase();
        if (!res.ok || !ct.includes('application/json')) return null;
        return (await res.json()) as HealthStatus;
      })
      .then((data) => {
        if (data) setHealth(data);
      })
      .catch(() => {
        // Ignore transient health fetch error
      });

    // Load persisted search/investigation history from backend session and safely migrate legacy entries once
    let cancelled = false;
    fetchPersistedHistory(uiLanguage)
      .then(async (res) => {
        if (cancelled) return;
        setHistoryBackend(res.backend);
        const localEntries = loadHistory();
        const pendingIdSet = new Set(loadPendingHistoryIds());
        const serverIds = new Set(res.entries.map((entry) => entry.id));
        const migrationDone = loadLegacyMigrationDone();

        const unsynced = localEntries.filter((entry) => {
          if (pendingIdSet.has(entry.id)) return true;
          if (!migrationDone && !serverIds.has(entry.id)) return true;
          return false;
        });

        if (unsynced.length > 0) {
          setHistory(mergeHistoryLists(res.entries, localEntries));
          setCanSyncLocalHistory(true);
          setHistorySyncState('syncing');
          setIsSyncingHistory(true);
          try {
            const imported = await importHistoryEntriesToServer(unsynced, uiLanguage);
            if (cancelled) return;
            setHistoryBackend(imported.backend);
            if (imported.skippedCount === 0) {
              for (const item of unsynced) {
                removePendingHistoryId(item.id);
              }
              markLegacyMigrationDone();
              const remainingPending = loadPendingHistoryIds();
              if (remainingPending.length === 0) {
                setHistory(imported.entries);
                replaceLocalHistory(imported.entries);
                setCanSyncLocalHistory(false);
                setHistorySyncState('server_synced');
              } else {
                setHistory(mergeHistoryLists(imported.entries, localEntries));
                setCanSyncLocalHistory(true);
                setHistorySyncState('sync_pending');
              }
            } else {
              // Keep skipped legacy entries intact in localStorage for safety
              const confirmedIds = new Set(imported.entries.map((entry) => entry.id));
              for (const item of unsynced) {
                if (confirmedIds.has(item.id)) removePendingHistoryId(item.id);
              }
              setHistory(mergeHistoryLists(imported.entries, localEntries));
              setCanSyncLocalHistory(true);
              setHistorySyncState('sync_pending');
            }
          } catch {
            if (cancelled) return;
            // Never remove local data or mark migration done on failure
            setHistory(mergeHistoryLists(res.entries, localEntries));
            setCanSyncLocalHistory(true);
            setHistorySyncState('sync_error');
          } finally {
            if (!cancelled) setIsSyncingHistory(false);
          }
          return;
        }

        if (!migrationDone) {
          markLegacyMigrationDone();
        }
        setHistory(res.entries);
        replaceLocalHistory(res.entries);
        setCanSyncLocalHistory(false);
        setHistorySyncState('server_synced');
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        const localEntries = loadHistory();
        setHistoryBackend(null);
        setHistory(localEntries);
        setCanSyncLocalHistory(localEntries.length > 0);
        setHistorySyncState(resolveHistorySyncStateFromError(err));
      });

    // Check for shareable report in URL hash
    const shared = decodeShareableReportFromHash();
    if (shared) {
      setActiveReport(shared);
      setQuery(shared.query);
      setActiveView('report');
    }

    return () => {
      cancelled = true;
    };
  }, []);

  const handleLanguageChange = (lang: Language) => {
    setUiLanguage(lang);
    saveUiLanguage(lang);
  };

  const handleRunInvestigate = async (customQuery?: string) => {
    const targetQuery = (customQuery ?? query).trim();
    if (!targetQuery || isLoading) return;

    setErrorState(null);
    setLoadingQuery(targetQuery);
    setIsLoading('investigate');
    window.scrollTo({ top: 0, behavior: 'smooth' });

    try {
      const res = await fetch(apiUrl('/api/investigate'), {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ query: targetQuery, uiLanguage }),
      });

      const persistedHeader = res.headers.get('X-VERIQ-History-Persisted');
      const statusHeader = res.headers.get('X-VERIQ-History-Status');
      const backendHeader = res.headers.get('X-VERIQ-History-Backend');

      const report = await parseJsonResponse<InvestigationReport>(res, uiLanguage);
      const entry = buildInvestigationHistoryEntry(report);
      setActiveReport(report);
      const localUpdated = saveInvestigationToHistory(report);
      setHistory((prev) => mergeHistoryLists(localUpdated, prev));
      setActiveView('report');

      const historyAction = resolvePostExecutionHistoryAction(persistedHeader, statusHeader);
      const parsedHeaders = parseHistoryResponseHeaders(
        persistedHeader,
        statusHeader,
        backendHeader
      );
      if (historyAction === 'synced') {
        if (parsedHeaders.backend) {
          setHistoryBackend(parsedHeaders.backend);
          removePendingHistoryId(entry.id);
          const remainingPending = loadPendingHistoryIds();
          setCanSyncLocalHistory(remainingPending.length > 0);
          setHistorySyncState(remainingPending.length > 0 ? 'sync_pending' : 'server_synced');
        } else {
          // Do not claim PostgreSQL/SQLite persistence without an explicit backend header
          setHistoryBackend(null);
          addPendingHistoryId(entry.id);
          setCanSyncLocalHistory(true);
          setHistorySyncState('sync_pending');
        }
      } else if (historyAction === 'local_only') {
        setHistoryBackend(null);
        addPendingHistoryId(entry.id);
        setCanSyncLocalHistory(true);
        setHistorySyncState('not_configured');
      } else if (historyAction === 'skip_retry') {
        if (parsedHeaders.status === 'database_error') {
          setHistoryBackend(null);
        }
        addPendingHistoryId(entry.id);
        setCanSyncLocalHistory(true);
        setHistorySyncState('sync_error');
      } else {
        addPendingHistoryId(entry.id);
        setHistorySyncState('syncing');
        void saveHistoryEntryToServer(entry, uiLanguage)
          .then((saved) => {
            setHistoryBackend(saved.backend);
            removePendingHistoryId(entry.id);
            const remainingPending = new Set(loadPendingHistoryIds());
            if (remainingPending.size === 0) {
              setHistory(saved.entries);
              replaceLocalHistory(saved.entries);
              setCanSyncLocalHistory(false);
              setHistorySyncState('server_synced');
            } else {
              const pendingLocal = loadHistory().filter((item) => remainingPending.has(item.id));
              setHistory(mergeHistoryLists(saved.entries, pendingLocal));
              setCanSyncLocalHistory(true);
              setHistorySyncState('sync_pending');
            }
          })
          .catch((err: unknown) => {
            // Local entry and pending marker remain intact for retry
            const errState = resolveHistorySyncStateFromError(err);
            if (errState === 'not_configured' || errState === 'sync_error') {
              setHistoryBackend(null);
            }
            setCanSyncLocalHistory(true);
            setHistorySyncState(errState === 'not_configured' ? 'not_configured' : 'sync_error');
          });
      }
    } catch (err: unknown) {
      const e = err as { code?: string; message?: string };
      setErrorState({
        code: e?.code || 'INVESTIGATION_ERROR',
        message:
          e?.message ||
          (uiLanguage === 'bn'
            ? 'অনুসন্ধান সম্পন্ন করা যায়নি। দয়া করে আবার চেষ্টা করুন।'
            : 'Unable to complete the investigation. Please try again.'),
      });
      setActiveView('home');
    } finally {
      setIsLoading(null);
    }
  };

  const handleRunSearch = async (customQuery?: string) => {
    const targetQuery = (customQuery ?? query).trim();
    if (!targetQuery || isLoading) return;

    setErrorState(null);
    setLoadingQuery(targetQuery);
    setIsLoading('search');
    window.scrollTo({ top: 0, behavior: 'smooth' });

    try {
      const res = await fetch(apiUrl('/api/search'), {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ query: targetQuery, uiLanguage }),
      });

      const persistedHeader = res.headers.get('X-VERIQ-History-Persisted');
      const statusHeader = res.headers.get('X-VERIQ-History-Status');
      const backendHeader = res.headers.get('X-VERIQ-History-Backend');

      const result = await parseJsonResponse<WebSearchResponse>(res, uiLanguage);
      const entry = buildSearchHistoryEntry(result);
      setActiveSearchResult(result);
      const localUpdated = saveSearchToHistory(result);
      setHistory((prev) => mergeHistoryLists(localUpdated, prev));
      setActiveView('search');

      const historyAction = resolvePostExecutionHistoryAction(persistedHeader, statusHeader);
      const parsedHeaders = parseHistoryResponseHeaders(
        persistedHeader,
        statusHeader,
        backendHeader
      );
      if (historyAction === 'synced') {
        if (parsedHeaders.backend) {
          setHistoryBackend(parsedHeaders.backend);
          removePendingHistoryId(entry.id);
          const remainingPending = loadPendingHistoryIds();
          setCanSyncLocalHistory(remainingPending.length > 0);
          setHistorySyncState(remainingPending.length > 0 ? 'sync_pending' : 'server_synced');
        } else {
          // Do not claim PostgreSQL/SQLite persistence without an explicit backend header
          setHistoryBackend(null);
          addPendingHistoryId(entry.id);
          setCanSyncLocalHistory(true);
          setHistorySyncState('sync_pending');
        }
      } else if (historyAction === 'local_only') {
        setHistoryBackend(null);
        addPendingHistoryId(entry.id);
        setCanSyncLocalHistory(true);
        setHistorySyncState('not_configured');
      } else if (historyAction === 'skip_retry') {
        if (parsedHeaders.status === 'database_error') {
          setHistoryBackend(null);
        }
        addPendingHistoryId(entry.id);
        setCanSyncLocalHistory(true);
        setHistorySyncState('sync_error');
      } else {
        addPendingHistoryId(entry.id);
        setHistorySyncState('syncing');
        void saveHistoryEntryToServer(entry, uiLanguage)
          .then((saved) => {
            setHistoryBackend(saved.backend);
            removePendingHistoryId(entry.id);
            const remainingPending = new Set(loadPendingHistoryIds());
            if (remainingPending.size === 0) {
              setHistory(saved.entries);
              replaceLocalHistory(saved.entries);
              setCanSyncLocalHistory(false);
              setHistorySyncState('server_synced');
            } else {
              const pendingLocal = loadHistory().filter((item) => remainingPending.has(item.id));
              setHistory(mergeHistoryLists(saved.entries, pendingLocal));
              setCanSyncLocalHistory(true);
              setHistorySyncState('sync_pending');
            }
          })
          .catch((err: unknown) => {
            // Local entry and pending marker remain intact for retry
            const errState = resolveHistorySyncStateFromError(err);
            if (errState === 'not_configured' || errState === 'sync_error') {
              setHistoryBackend(null);
            }
            setCanSyncLocalHistory(true);
            setHistorySyncState(errState === 'not_configured' ? 'not_configured' : 'sync_error');
          });
      }
    } catch (err: unknown) {
      const e = err as { code?: string; message?: string };
      setErrorState({
        code: e?.code || 'SEARCH_ERROR',
        message:
          e?.message ||
          (uiLanguage === 'bn'
            ? 'ওয়েব সার্চ সম্পন্ন করা যায়নি। দয়া করে আবার চেষ্টা করুন।'
            : 'Unable to complete the web search. Please try again.'),
      });
      setActiveView('home');
    } finally {
      setIsLoading(null);
    }
  };

  const handleOpenHistoryItem = (entry: HistoryEntry) => {
    setQuery(entry.query);
    setErrorState(null);
    if (entry.type === 'investigation' && entry.report) {
      setActiveReport(entry.report);
      setActiveView('report');
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } else if (entry.type === 'search' && entry.searchResult) {
      setActiveSearchResult(entry.searchResult);
      setActiveView('search');
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  };

  const handleClearHistory = () => {
    void clearHistoryOnServer(uiLanguage)
      .then((res) => {
        clearAllHistory();
        clearPendingHistoryIds();
        resetLegacyMigrationFlag();
        setHistory([]);
        setCanSyncLocalHistory(false);
        setHistoryBackend(res.backend);
        setHistorySyncState('server_synced');
      })
      .catch(() => {
        if (historySyncState === 'local_only' || historySyncState === 'not_configured') {
          clearAllHistory();
          clearPendingHistoryIds();
          resetLegacyMigrationFlag();
          setHistory([]);
          setCanSyncLocalHistory(false);
          setHistorySyncState(historySyncState);
        } else {
          // Do not claim server history was cleared when the server call fails
          setHistorySyncState('sync_error');
        }
      });
  };

  const handleDeleteHistoryItem = (entryId: string) => {
    void deleteHistoryEntryFromServer(entryId, uiLanguage)
      .then((res) => {
        removePendingHistoryId(entryId);
        removeHistoryItem(entryId);
        setHistoryBackend(res.backend);
        if (res.hasSession) {
          const remainingPending = new Set(loadPendingHistoryIds());
          if (remainingPending.size === 0) {
            setHistory(res.entries);
            replaceLocalHistory(res.entries);
            setCanSyncLocalHistory(false);
            setHistorySyncState('server_synced');
          } else {
            const pendingLocal = loadHistory().filter((item) => remainingPending.has(item.id));
            setHistory(mergeHistoryLists(res.entries, pendingLocal));
            setCanSyncLocalHistory(true);
            setHistorySyncState('sync_pending');
          }
        } else {
          setHistory((prev) => prev.filter((item) => item.id !== entryId));
          const remainingPending = loadPendingHistoryIds();
          setCanSyncLocalHistory(remainingPending.length > 0);
          setHistorySyncState(remainingPending.length > 0 ? 'sync_pending' : 'server_synced');
        }
      })
      .catch(() => {
        if (historySyncState === 'local_only' || historySyncState === 'not_configured') {
          removePendingHistoryId(entryId);
          setHistory(removeHistoryItem(entryId));
          setHistorySyncState(historySyncState);
        } else {
          // Keep entry visible and report failure truthfully when server deletion fails
          setHistorySyncState('sync_error');
        }
      });
  };

  const handleSyncLocalHistory = async () => {
    if (isSyncingHistory) return;
    const localEntries = loadHistory();
    if (localEntries.length === 0) {
      clearPendingHistoryIds();
      markLegacyMigrationDone();
      setCanSyncLocalHistory(false);
      return;
    }
    const pendingIdSet = new Set(loadPendingHistoryIds());
    const migrationDone = loadLegacyMigrationDone();
    const candidates =
      pendingIdSet.size > 0 && migrationDone
        ? localEntries.filter((entry) => pendingIdSet.has(entry.id))
        : localEntries;
    const toSync = candidates.length > 0 ? candidates : localEntries;

    setIsSyncingHistory(true);
    setHistorySyncState('syncing');
    try {
      const res = await importHistoryEntriesToServer(toSync, uiLanguage);
      setHistoryBackend(res.backend);
      if (res.skippedCount === 0) {
        for (const item of toSync) {
          removePendingHistoryId(item.id);
        }
        markLegacyMigrationDone();
        const remainingPending = loadPendingHistoryIds();
        if (remainingPending.length === 0) {
          setHistory(res.entries);
          replaceLocalHistory(res.entries);
          setCanSyncLocalHistory(false);
          setHistorySyncState('server_synced');
        } else {
          setHistory(mergeHistoryLists(res.entries, localEntries));
          setCanSyncLocalHistory(true);
          setHistorySyncState('sync_pending');
        }
      } else {
        const confirmedIds = new Set(res.entries.map((entry) => entry.id));
        for (const item of toSync) {
          if (confirmedIds.has(item.id)) removePendingHistoryId(item.id);
        }
        setHistory(mergeHistoryLists(res.entries, localEntries));
        setCanSyncLocalHistory(true);
        setHistorySyncState('sync_pending');
      }
    } catch (err: unknown) {
      // Leave local entries and migration marker intact if sync fails
      const errState = resolveHistorySyncStateFromError(err);
      if (errState === 'not_configured' || errState === 'sync_error') {
        setHistoryBackend(null);
      }
      setCanSyncLocalHistory(true);
      setHistorySyncState(errState === 'not_configured' ? 'not_configured' : 'sync_error');
    } finally {
      setIsSyncingHistory(false);
    }
  };

  const handleReportUpdated = (updated: InvestigationReport) => {
    const entry = buildInvestigationHistoryEntry(updated);
    setActiveReport(updated);
    addPendingHistoryId(entry.id);
    const localUpdated = saveInvestigationToHistory(updated);
    setHistory((prev) => mergeHistoryLists(localUpdated, prev));
    setHistorySyncState('syncing');
    void saveHistoryEntryToServer(entry, uiLanguage)
      .then((saved) => {
        setHistoryBackend(saved.backend);
        removePendingHistoryId(entry.id);
        const remainingPending = new Set(loadPendingHistoryIds());
        if (remainingPending.size === 0) {
          setHistory(saved.entries);
          replaceLocalHistory(saved.entries);
          setCanSyncLocalHistory(false);
          setHistorySyncState('server_synced');
        } else {
          const pendingLocal = loadHistory().filter((item) => remainingPending.has(item.id));
          setHistory(mergeHistoryLists(saved.entries, pendingLocal));
          setCanSyncLocalHistory(true);
          setHistorySyncState('sync_pending');
        }
      })
      .catch(() => {
        setCanSyncLocalHistory(true);
        setHistorySyncState('sync_error');
      });
  };

  const statusDisplay = resolveHistoryStatusDisplay(historySyncState, historyBackend);
  const historyStatusMeta: { text: string; tone: 'ok' | 'pending' | 'warn' } = {
    text: t.hero.historyStatus[statusDisplay.textKey],
    tone: statusDisplay.tone,
  };

  return (
    <div className="min-h-screen flex flex-col bg-white text-[#101B33]">
      <Header
        uiLanguage={uiLanguage}
        onChangeLanguage={handleLanguageChange}
        activeView={activeView}
        onNavigate={(view) => {
          setErrorState(null);
          setActiveView(view);
          window.scrollTo({ top: 0, behavior: 'smooth' });
        }}
        hasActiveReport={Boolean(activeReport)}
        hasActiveSearch={Boolean(activeSearchResult)}
      />

      <main className="flex-1">
        {isLoading ? (
          <LoadingProgressView
            uiLanguage={uiLanguage}
            mode={isLoading}
            query={loadingQuery}
          />
        ) : activeView === 'report' && activeReport ? (
          <InvestigationReportView
            uiLanguage={uiLanguage}
            report={activeReport}
            onBack={() => setActiveView('home')}
            onReportUpdated={handleReportUpdated}
          />
        ) : activeView === 'search' && activeSearchResult ? (
          <SearchResultsView
            uiLanguage={uiLanguage}
            result={activeSearchResult}
            onBack={() => setActiveView('home')}
            onUpgradeToInvestigation={(q) => {
              setQuery(q);
              handleRunInvestigate(q);
            }}
          />
        ) : activeView === 'methodology' ? (
          <MethodologyView
            uiLanguage={uiLanguage}
            onStartInvestigation={() => setActiveView('home')}
          />
        ) : activeView === 'history' ? (
          <SearchWorkspace
            uiLanguage={uiLanguage}
            query={query}
            onQueryChange={setQuery}
            onRunInvestigate={handleRunInvestigate}
            onRunSearch={handleRunSearch}
            history={history}
            onOpenHistoryItem={handleOpenHistoryItem}
            onClearHistory={handleClearHistory}
            onDeleteHistoryItem={handleDeleteHistoryItem}
            canSyncLocalHistory={canSyncLocalHistory}
            onSyncLocalHistory={handleSyncLocalHistory}
            isSyncingHistory={isSyncingHistory}
            historyStatusText={historyStatusMeta.text}
            historyStatusTone={historyStatusMeta.tone}
            health={health}
            errorState={errorState}
            onDismissError={() => setErrorState(null)}
            showHistoryOnly
          />
        ) : (
          <SearchWorkspace
            uiLanguage={uiLanguage}
            query={query}
            onQueryChange={setQuery}
            onRunInvestigate={handleRunInvestigate}
            onRunSearch={handleRunSearch}
            history={history}
            onOpenHistoryItem={handleOpenHistoryItem}
            onClearHistory={handleClearHistory}
            onDeleteHistoryItem={handleDeleteHistoryItem}
            canSyncLocalHistory={canSyncLocalHistory}
            onSyncLocalHistory={handleSyncLocalHistory}
            isSyncingHistory={isSyncingHistory}
            historyStatusText={historyStatusMeta.text}
            historyStatusTone={historyStatusMeta.tone}
            health={health}
            errorState={errorState}
            onDismissError={() => setErrorState(null)}
          />
        )}
      </main>

      <footer className="border-t border-slate-200 bg-[#F2F5F9]">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 py-6 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-slate-600">
          <p>{t.footer.text}</p>
          <p className="font-mono tracking-wider text-[#101B33] font-semibold">
            VERIQ · SEARCH. INVESTIGATE. VERIFY.
          </p>
        </div>
      </footer>
    </div>
  );
}
