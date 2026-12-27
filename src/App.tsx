import { useEffect, useRef, useState } from 'react';
import { ChatFooter, type ChatAttachment } from './components/ChatFooter';
import { Header, type AppView } from './components/Header';
import { HistoryDrawer } from './components/HistoryDrawer';
import { InvestigationReportView } from './components/InvestigationReportView';
import { LoadingProgressView } from './components/LoadingProgressView';
import { MethodologyView } from './components/MethodologyView';
import { ProfileSheet, type VeriqUserPrefs } from './components/ProfileSheet';
import { SearchResultsView } from './components/SearchResultsView';
import { SearchWorkspace } from './components/SearchWorkspace';
import { TRANSLATIONS } from './i18n/translations';
import { apiUrl, parseJsonResponse } from './utils/api';
import { detectQueryLanguage } from './utils/language';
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

const PREFS_KEY = 'veriq.settings';
const AVATAR_KEY = 'veriq.avatar';
const DRAFT_KEY = 'veriq.chats.v1.draft';

const DEFAULT_PREFS: VeriqUserPrefs = {
  name: '',
  defaultMode: 'investigate',
  followups: true,
  size: '1',
  calm: false,
};

function loadUserPrefs(): VeriqUserPrefs {
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    if (!raw) return DEFAULT_PREFS;
    const parsed = JSON.parse(raw) as Partial<VeriqUserPrefs>;
    return {
      name: typeof parsed.name === 'string' ? parsed.name.slice(0, 40) : '',
      defaultMode: parsed.defaultMode === 'search' ? 'search' : 'investigate',
      followups: typeof parsed.followups === 'boolean' ? parsed.followups : true,
      size:
        parsed.size === '0.92' ||
        parsed.size === '1' ||
        parsed.size === '1.12' ||
        parsed.size === '1.25'
          ? parsed.size
          : '1',
      calm: Boolean(parsed.calm),
    };
  } catch {
    return DEFAULT_PREFS;
  }
}

function loadAvatar(): string {
  try {
    return localStorage.getItem(AVATAR_KEY) || '';
  } catch {
    return '';
  }
}

function loadDraft(): string {
  try {
    return localStorage.getItem(DRAFT_KEY) || '';
  } catch {
    return '';
  }
}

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

function buildQueryWithAttachment(baseText: string, attachment: ChatAttachment | null): string {
  if (!attachment) return baseText.trim().slice(0, 1000);
  if (attachment.link) {
    return `${baseText.trim()}\n${attachment.link}`.slice(0, 1000);
  }
  if (attachment.text) {
    return `${baseText.trim()}\n[${attachment.name}]: ${attachment.text}`.slice(0, 1000);
  }
  return baseText.trim().slice(0, 1000);
}

export default function App() {
  const [uiLanguage, setUiLanguage] = useState<Language>(() => loadSavedLanguage());
  const [prefs, setPrefs] = useState<VeriqUserPrefs>(() => loadUserPrefs());
  const [avatarSrc, setAvatarSrc] = useState<string>(() => loadAvatar());
  const [activeView, setActiveView] = useState<AppView>('home');
  const [query, setQuery] = useState<string>(() => loadDraft());
  const [mode, setMode] = useState<'investigate' | 'search'>(() => loadUserPrefs().defaultMode);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const chatRef = useRef<HTMLElement | null>(null);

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

  const showToast = (msg: string) => {
    setToastMsg(msg);
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToastMsg(null);
      toastTimerRef.current = null;
    }, 3500);
  };

  useEffect(() => {
    document.documentElement.lang = uiLanguage;
  }, [uiLanguage]);

  useEffect(() => {
    try {
      localStorage.setItem(DRAFT_KEY, query);
    } catch {
      // ignore storage errors
    }
  }, [query]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setDrawerOpen(false);
        setProfileOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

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
      setQuery('');
      setActiveView('report');
    }

    return () => {
      cancelled = true;
    };
  }, []);

  const applyDetectedLanguage = (lang: Language) => {
    setUiLanguage(lang);
    saveUiLanguage(lang);
  };

  const handleUpdatePrefs = (patch: Partial<VeriqUserPrefs>) => {
    setPrefs((prev) => {
      const next = { ...prev, ...patch };
      try {
        localStorage.setItem(PREFS_KEY, JSON.stringify(next));
      } catch {
        showToast(uiLanguage === 'bn' ? 'সেটিংটি সেভ করা যায়নি।' : 'This setting could not be saved.');
      }
      if (patch.defaultMode) {
        setMode(patch.defaultMode);
      }
      return next;
    });
  };

  const handleChangeAvatar = (dataUrl: string) => {
    setAvatarSrc(dataUrl);
    try {
      if (dataUrl) localStorage.setItem(AVATAR_KEY, dataUrl);
      else localStorage.removeItem(AVATAR_KEY);
    } catch {
      showToast(
        uiLanguage === 'bn'
          ? 'ছবি বসেছে, কিন্তু এই ডিভাইসে সেভ করা যায়নি।'
          : 'Photo set, but it could not be saved on this device.'
      );
    }
  };

  const scrollChatTop = () => {
    chatRef.current?.scrollTo({ top: 0, behavior: prefs.calm ? 'auto' : 'smooth' });
  };

  const handleStopRequest = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    setIsLoading(null);
    showToast(uiLanguage === 'bn' ? 'বন্ধ করা হয়েছে।' : 'Stopped.');
  };

  const handleRunInvestigate = async (customQuery?: string) => {
    const targetQuery = (customQuery ?? query).trim().slice(0, 1000);
    if (!targetQuery || isLoading) return;

    const resolvedLang = detectQueryLanguage(targetQuery, uiLanguage);
    const controller = new AbortController();
    abortRef.current = controller;

    setErrorState(null);
    setLoadingQuery(targetQuery);
    setIsLoading('investigate');
    setQuery('');
    scrollChatTop();

    try {
      const res = await fetch(apiUrl('/api/investigate'), {
        method: 'POST',
        credentials: 'include',
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ query: targetQuery, uiLanguage: resolvedLang }),
      });

      const persistedHeader = res.headers.get('X-VERIQ-History-Persisted');
      const statusHeader = res.headers.get('X-VERIQ-History-Status');
      const backendHeader = res.headers.get('X-VERIQ-History-Backend');

      const report = await parseJsonResponse<InvestigationReport>(res, resolvedLang);
      const entry = buildInvestigationHistoryEntry(report);
      setActiveReport(report);
      const localUpdated = saveInvestigationToHistory(report);
      setHistory((prev) => mergeHistoryLists(localUpdated, prev));
      setActiveView('report');
      scrollChatTop();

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
        void saveHistoryEntryToServer(entry, resolvedLang)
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
      if (controller.signal.aborted) return;
      const e = err as { code?: string; message?: string };
      setErrorState({
        code: e?.code || 'INVESTIGATION_ERROR',
        message:
          e?.message ||
          (resolvedLang === 'bn'
            ? 'অনুসন্ধান সম্পন্ন করা যায়নি। দয়া করে আবার চেষ্টা করুন।'
            : 'Unable to complete the investigation. Please try again.'),
      });
      setActiveView('home');
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
      }
      setIsLoading(null);
    }
  };

  const handleRunSearch = async (customQuery?: string) => {
    const targetQuery = (customQuery ?? query).trim().slice(0, 1000);
    if (!targetQuery || isLoading) return;

    const resolvedLang = detectQueryLanguage(targetQuery, uiLanguage);
    const controller = new AbortController();
    abortRef.current = controller;

    setErrorState(null);
    setLoadingQuery(targetQuery);
    setIsLoading('search');
    setQuery('');
    scrollChatTop();

    try {
      const res = await fetch(apiUrl('/api/search'), {
        method: 'POST',
        credentials: 'include',
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
        },
        body: JSON.stringify({ query: targetQuery, uiLanguage: resolvedLang }),
      });

      const persistedHeader = res.headers.get('X-VERIQ-History-Persisted');
      const statusHeader = res.headers.get('X-VERIQ-History-Status');
      const backendHeader = res.headers.get('X-VERIQ-History-Backend');

      const result = await parseJsonResponse<WebSearchResponse>(res, resolvedLang);
      const entry = buildSearchHistoryEntry(result);
      setActiveSearchResult(result);
      const localUpdated = saveSearchToHistory(result);
      setHistory((prev) => mergeHistoryLists(localUpdated, prev));
      setActiveView('search');
      scrollChatTop();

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
        void saveHistoryEntryToServer(entry, resolvedLang)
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
      if (controller.signal.aborted) return;
      const e = err as { code?: string; message?: string };
      setErrorState({
        code: e?.code || 'SEARCH_ERROR',
        message:
          e?.message ||
          (resolvedLang === 'bn'
            ? 'ওয়েব সার্চ সম্পন্ন করা যায়নি। দয়া করে আবার চেষ্টা করুন।'
            : 'Unable to complete the web search. Please try again.'),
      });
      setActiveView('home');
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
      }
      setIsLoading(null);
    }
  };

  const handleFooterSend = (text: string, attachment: ChatAttachment | null) => {
    const finalQuery = buildQueryWithAttachment(text, attachment);
    if (mode === 'search') {
      void handleRunSearch(finalQuery);
    } else {
      void handleRunInvestigate(finalQuery);
    }
  };

  const handleOpenHistoryItem = (entry: HistoryEntry) => {
    setErrorState(null);
    if (entry.type === 'investigation' && entry.report) {
      setActiveReport(entry.report);
      setActiveView('report');
      scrollChatTop();
    } else if (entry.type === 'search' && entry.searchResult) {
      setActiveSearchResult(entry.searchResult);
      setActiveView('search');
      scrollChatTop();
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
        setActiveView('home');
        setActiveReport(null);
        setActiveSearchResult(null);
      })
      .catch(() => {
        if (historySyncState === 'local_only' || historySyncState === 'not_configured') {
          clearAllHistory();
          clearPendingHistoryIds();
          resetLegacyMigrationFlag();
          setHistory([]);
          setCanSyncLocalHistory(false);
          setHistorySyncState(historySyncState);
          setActiveView('home');
          setActiveReport(null);
          setActiveSearchResult(null);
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
        if (activeReport?.id === entryId) {
          setActiveReport(null);
          setActiveView('home');
        }
        if (activeSearchResult?.id === entryId) {
          setActiveSearchResult(null);
          setActiveView('home');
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

  const activeId =
    activeView === 'report' && activeReport
      ? activeReport.id
      : activeView === 'search' && activeSearchResult
        ? activeSearchResult.id
        : null;

  const showBack = activeView !== 'home' || Boolean(isLoading);

  return (
    <div id="veriq-app" className={prefs.calm ? 'calm' : undefined}>
      <Header
        uiLanguage={uiLanguage}
        showBack={showBack}
        avatarSrc={avatarSrc}
        onOpenDrawer={() => {
          setProfileOpen(false);
          setDrawerOpen(true);
        }}
        onBack={() => {
          setDrawerOpen(false);
          setProfileOpen(false);
          setErrorState(null);
          if (isLoading) {
            handleStopRequest();
          }
          setActiveView('home');
          scrollChatTop();
        }}
        onOpenProfile={() => {
          setDrawerOpen(false);
          setProfileOpen(true);
        }}
      />

      <main
        id="veriq-chat"
        ref={chatRef}
        aria-live="polite"
        style={{ zoom: prefs.size }}
      >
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
            showFollowups={prefs.followups}
            onBack={() => setActiveView('home')}
            onReportUpdated={handleReportUpdated}
            onFollowupQuery={(q) => void handleRunInvestigate(q)}
          />
        ) : activeView === 'search' && activeSearchResult ? (
          <SearchResultsView
            uiLanguage={uiLanguage}
            result={activeSearchResult}
            onBack={() => setActiveView('home')}
            onUpgradeToInvestigation={(q) => {
              void handleRunInvestigate(q);
            }}
          />
        ) : activeView === 'methodology' ? (
          <MethodologyView
            uiLanguage={uiLanguage}
            onStartInvestigation={() => setActiveView('home')}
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
            defaultMode={mode}
          />
        )}
      </main>

      <ChatFooter
        uiLanguage={uiLanguage}
        value={query}
        mode={mode}
        busy={Boolean(isLoading)}
        onChangeValue={setQuery}
        onChangeMode={setMode}
        onSend={handleFooterSend}
        onStop={handleStopRequest}
        onToast={showToast}
      />

      <HistoryDrawer
        open={drawerOpen}
        uiLanguage={uiLanguage}
        history={history}
        activeId={activeId}
        historyStatusText={historyStatusMeta.text}
        historyStatusTone={historyStatusMeta.tone}
        canSyncLocalHistory={canSyncLocalHistory}
        isSyncingHistory={isSyncingHistory}
        onClose={() => setDrawerOpen(false)}
        onNewChat={() => {
          if (isLoading) handleStopRequest();
          setErrorState(null);
          setActiveReport(null);
          setActiveSearchResult(null);
          setActiveView('home');
          setDrawerOpen(false);
          scrollChatTop();
        }}
        onOpenHistoryItem={handleOpenHistoryItem}
        onDeleteHistoryItem={handleDeleteHistoryItem}
        onSyncLocalHistory={() => void handleSyncLocalHistory()}
        onOpenMethodology={() => {
          setErrorState(null);
          setActiveView('methodology');
          scrollChatTop();
        }}
      />

      <ProfileSheet
        open={profileOpen}
        uiLanguage={uiLanguage}
        prefs={prefs}
        avatarSrc={avatarSrc}
        history={history}
        onClose={() => setProfileOpen(false)}
        onChangeLanguage={applyDetectedLanguage}
        onUpdatePrefs={handleUpdatePrefs}
        onChangeAvatar={handleChangeAvatar}
        onClearHistory={handleClearHistory}
        onOpenMethodology={() => {
          setErrorState(null);
          setActiveView('methodology');
          scrollChatTop();
        }}
        onToast={showToast}
      />

      {toastMsg && (
        <div id="veriq-toast" role="status">
          {toastMsg}
        </div>
      )}
    </div>
  );
}
