import { useCallback, useEffect, useRef, useState } from 'react';
import { AccountDashboardView } from './components/AccountDashboardView';
import { AuthView } from './components/AuthView';
import { ChatFooter, type ChatAttachment } from './components/ChatFooter';
import { Header, type AppView } from './components/Header';
import { HistoryDrawer } from './components/HistoryDrawer';
import { InvestigationReportView } from './components/InvestigationReportView';
import { LoadingProgressView } from './components/LoadingProgressView';
import { MethodologyView } from './components/MethodologyView';
import { EvaluationDashboardView } from './components/EvaluationDashboardView';
import { ProfileSheet, type VeriqUserPrefs } from './components/ProfileSheet';
import { SearchResultsView } from './components/SearchResultsView';
import { SearchWorkspace } from './components/SearchWorkspace';
import { SourcesBottomSheet } from './components/SourcesBottomSheet';
import { TRANSLATIONS } from './i18n/translations';
import { apiUrl, parseJsonResponse } from './utils/api';
import {
  getEndUserAuthStatus,
  type PublicUserSessionSummary,
  type PublicUserSummary,
} from './utils/userApiKeysApi';
import {
  resolveAccountRouteAccess,
  type AuthFormMode,
  type AuthStatus,
} from './utils/userAuthState';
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
import { generateClientUuidV7 } from './utils/id';
import { reconcileThreadMessages } from './utils/answerPresentation';
import {
  createThreadOnServer,
  deleteThreadOnServer,
  fetchThreadDetail,
  fetchThreads,
  loadActiveThreadId,
  loadLocalThreadDetail,
  loadLocalThreads,
  removeLocalThread,
  saveActiveThreadId,
  saveLocalThreadDetail,
  sendThreadMessage,
} from './utils/threadApi';
import {
  createStaleResponseGuard,
  fetchBackendHealth,
  fetchCurrentSessionInfo,
  renewCurrentSessionOnServer,
  revokeCurrentSessionOnServer,
  rotateCurrentSessionOnServer,
  type CurrentSessionInfoResponse,
  type SourceSheetItem,
} from './utils/veriqAdapter';
import type {
  ChatMessage,
  ChatThread,
  HealthStatus,
  HistoryEntry,
  InvestigationReport,
  Language,
  WebSearchResponse,
} from './types/veriq';

type ExtendedAppView = AppView | 'thread';

const PREFS_KEY = 'veriq.settings';
const AVATAR_KEY = 'veriq.avatar';
const DRAFT_KEY = 'veriq.chats.v1.draft';

const DEFAULT_PREFS: VeriqUserPrefs = {
  name: '',
  email: '',
  job: '',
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
      email: typeof parsed.email === 'string' ? parsed.email.slice(0, 80) : '',
      job: typeof parsed.job === 'string' ? parsed.job.slice(0, 60) : '',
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
  const [activeView, setActiveView] = useState<ExtendedAppView>(() => {
    const savedId = loadActiveThreadId();
    return savedId ? 'thread' : 'home';
  });
  const [query, setQuery] = useState<string>(() => loadDraft());
  const [mode, setMode] = useState<'investigate' | 'search'>(() => loadUserPrefs().defaultMode);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const [focusCounter, setFocusCounter] = useState(0);
  const toastTimerRef = useRef<number | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const abortByThreadRef = useRef<Map<string, AbortController>>(new Map());
  const submittingRef = useRef<boolean>(false);
  const submittingThreadsRef = useRef<Set<string>>(new Set());
  const staleGuardRef = useRef(createStaleResponseGuard());
  const detailGuardRef = useRef(createStaleResponseGuard());
  const chatRef = useRef<HTMLElement | null>(null);
  const messagesByThreadRef = useRef<Map<string, ChatMessage[]>>(new Map());
  const pendingRetryByThreadRef = useRef<
    Map<
      string,
      {
        content: string;
        messageType: 'search' | 'investigation';
        clientRequestId: string;
        threadId: string | null;
        forceRefresh?: boolean;
      }
    >
  >(new Map());
  const pendingRetryRef = useRef<{
    content: string;
    messageType: 'search' | 'investigation';
    clientRequestId: string;
    threadId: string | null;
    forceRefresh?: boolean;
  } | null>(null);

  const [threads, setThreads] = useState<ChatThread[]>(() => loadLocalThreads());
  const [activeThreadId, setActiveThreadId] = useState<string | null>(() => loadActiveThreadId());
  const activeThreadIdRef = useRef<string | null>(activeThreadId);
  const [threadMessages, setThreadMessages] = useState<ChatMessage[]>(() => {
    const savedId = loadActiveThreadId();
    const initial = savedId
      ? reconcileThreadMessages([], loadLocalThreadDetail(savedId)?.messages ?? [])
      : [];
    if (savedId) {
      messagesByThreadRef.current.set(savedId, initial);
    }
    return initial;
  });

  const [loadingByThread, setLoadingByThread] = useState<
    Record<string, { mode: 'investigate' | 'search'; query: string; startedAt: number }>
  >({});
  const [errorByThread, setErrorByThread] = useState<
    Record<string, { code: string; message: string } | null>
  >({});
  const [isLoading, setIsLoading] = useState<'investigate' | 'search' | null>(null);
  const [loadingQuery, setLoadingQuery] = useState('');
  const [loadingElapsedSec, setLoadingElapsedSec] = useState(0);
  const [showScrollDown, setShowScrollDown] = useState(false);
  const [srcSheet, setSrcSheet] = useState<{
    open: boolean;
    cited: SourceSheetItem[];
    more: SourceSheetItem[];
  }>({ open: false, cited: [], more: [] });
  // Registered end-user account state (strictly separate from anonymous sessionInfo & history)
  const [authStatus, setAuthStatus] = useState<AuthStatus>('checking');
  const [authUser, setAuthUser] = useState<PublicUserSummary | null>(null);
  const [authSession, setAuthSession] = useState<PublicUserSessionSummary | null>(null);
  const [authMode, setAuthMode] = useState<AuthFormMode>('login');
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [sessionInfo, setSessionInfo] = useState<CurrentSessionInfoResponse | null>(null);
  const [sessionBusy, setSessionBusy] = useState(false);
  const [activeReport, setActiveReport] = useState<InvestigationReport | null>(null);
  const [activeSearchResult, setActiveSearchResult] = useState<WebSearchResponse | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>(() => loadHistory());
  const [canSyncLocalHistory, setCanSyncLocalHistory] = useState(false);
  const [isSyncingHistory, setIsSyncingHistory] = useState(false);
  const [historySyncState, setHistorySyncState] = useState<HistorySyncState>('checking');
  const [historyBackend, setHistoryBackend] = useState<HistoryBackendKind | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [errorState, setErrorState] = useState<{ code: string; message: string } | null>(null);

  const uiLanguageRef = useRef<Language>(uiLanguage);
  uiLanguageRef.current = uiLanguage;
  const prefsCalmRef = useRef<boolean>(prefs.calm);
  prefsCalmRef.current = prefs.calm;

  const t = TRANSLATIONS[uiLanguage];
  const currentThreadKey = activeThreadId ?? '__new__';
  const currentThreadLoading = loadingByThread[currentThreadKey] ?? null;
  const effectiveIsLoading =
    activeView === 'thread'
      ? currentThreadLoading?.mode ?? null
      : activeView === 'home' && activeThreadId === null
        ? loadingByThread['__new__']?.mode ?? isLoading
        : isLoading;
  const effectiveLoadingQuery =
    activeView === 'thread'
      ? currentThreadLoading?.query ?? ''
      : activeView === 'home' && activeThreadId === null
        ? loadingByThread['__new__']?.query ?? loadingQuery
        : loadingQuery;
  const effectiveErrorState =
    activeView === 'thread'
      ? errorByThread[currentThreadKey] ?? null
      : errorState;

  useEffect(() => {
    activeThreadIdRef.current = activeThreadId;
  }, [activeThreadId]);

  const showToast = useCallback((msg: string) => {
    setToastMsg(msg);
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToastMsg(null);
      toastTimerRef.current = null;
    }, 3500);
  }, []);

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
    if (!effectiveIsLoading) {
      setLoadingElapsedSec(0);
      return;
    }
    const startedAt = currentThreadLoading?.startedAt ?? Date.now();
    setLoadingElapsedSec(Math.max(0, Math.floor((Date.now() - startedAt) / 1000)));
    const id = window.setInterval(() => {
      setLoadingElapsedSec(Math.max(0, Math.floor((Date.now() - startedAt) / 1000)));
    }, 1000);
    return () => window.clearInterval(id);
  }, [effectiveIsLoading, currentThreadLoading?.startedAt]);

  useEffect(() => {
    const el = chatRef.current;
    if (!el) return;
    const updateDown = () => {
      setShowScrollDown(el.scrollHeight - el.scrollTop - el.clientHeight > 320);
    };
    updateDown();
    el.addEventListener('scroll', updateDown, { passive: true });
    const observer = new MutationObserver(updateDown);
    observer.observe(el, { childList: true, subtree: true });
    return () => {
      el.removeEventListener('scroll', updateDown);
      observer.disconnect();
    };
  }, [activeView, threadMessages.length]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setDrawerOpen(false);
        setProfileOpen(false);
        setSrcSheet((prev) => (prev.open ? { ...prev, open: false } : prev));
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    // Load backend search configuration health via canonical adapter
    void fetchBackendHealth().then((data) => {
      if (data) setHealth(data);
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

    // Load persisted conversation threads and restore active thread on browser reload
    const savedActiveThreadId = loadActiveThreadId();
    fetchThreads(uiLanguage)
      .then(async (res) => {
        if (cancelled) return;
        setThreads(res.threads);
        if (savedActiveThreadId) {
          try {
            const detail = await fetchThreadDetail(savedActiveThreadId, uiLanguage);
            if (cancelled) return;
            if (activeThreadIdRef.current !== null && activeThreadIdRef.current !== savedActiveThreadId) {
              return;
            }
            setActiveThreadId(detail.thread.id);
            activeThreadIdRef.current = detail.thread.id;
            saveActiveThreadId(detail.thread.id);
            const reconciled = reconcileThreadMessages([], detail.messages);
            messagesByThreadRef.current.set(detail.thread.id, reconciled);
            setThreadMessages(reconciled);
            saveLocalThreadDetail(detail.thread, reconciled);
            setActiveView('thread');
          } catch {
            if (cancelled) return;
            const localDetail = loadLocalThreadDetail(savedActiveThreadId);
            if (localDetail) {
              messagesByThreadRef.current.set(savedActiveThreadId, localDetail.messages);
              setThreadMessages(localDetail.messages);
              setActiveView('thread');
            } else {
              saveActiveThreadId(null);
              setActiveThreadId(null);
              activeThreadIdRef.current = null;
              setThreadMessages([]);
              setActiveView('home');
            }
          }
        }
      })
      .catch(() => {
        if (cancelled) return;
        const localThreads = loadLocalThreads();
        setThreads(localThreads);
        if (savedActiveThreadId) {
          const localDetail = loadLocalThreadDetail(savedActiveThreadId);
          if (localDetail) {
            setThreadMessages(localDetail.messages);
            setActiveView('thread');
          }
        }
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

  // Restore registered end-user session via HttpOnly cookie independently of anonymous history.
  useEffect(() => {
    let cancelled = false;
    getEndUserAuthStatus()
      .then((res) => {
        if (cancelled) return;
        if (res.authenticated && res.user) {
          setAuthUser(res.user);
          setAuthSession(res.session);
          setAuthStatus('authenticated');
        } else {
          setAuthUser(null);
          setAuthSession(null);
          setAuthStatus('unauthenticated');
        }
      })
      .catch(() => {
        if (cancelled) return;
        setAuthUser(null);
        setAuthSession(null);
        setAuthStatus('unauthenticated');
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Enforce protected dashboard access and authenticated redirect away from login/register.
  useEffect(() => {
    const decision = resolveAccountRouteAccess(authStatus, activeView);
    if (decision === 'redirect_login') {
      setAuthMode('login');
      setAuthNotice(
        uiLanguage === 'bn'
          ? 'অ্যাকাউন্ট ড্যাশবোর্ড দেখতে সাইন ইন করুন।'
          : 'Please sign in to access your account dashboard.'
      );
      setActiveView('auth');
    } else if (decision === 'redirect_account') {
      setAuthNotice(null);
      setActiveView('account');
    }
  }, [authStatus, activeView, uiLanguage]);

  const handleOpenAuthView = (targetMode: AuthFormMode) => {
    setErrorState(null);
    setAuthNotice(null);
    setAuthMode(targetMode);
    if (authStatus === 'authenticated' && authUser) {
      setActiveView('account');
    } else {
      setActiveView('auth');
    }
    scrollChatTop();
  };

  const handleOpenAccountView = () => {
    setErrorState(null);
    setAuthNotice(null);
    if (authStatus === 'authenticated' && authUser) {
      setActiveView('account');
    } else if (authStatus === 'checking') {
      setActiveView('account');
    } else {
      setAuthMode('login');
      setAuthNotice(
        uiLanguage === 'bn'
          ? 'অ্যাকাউন্ট ড্যাশবোর্ড দেখতে সাইন ইন করুন।'
          : 'Please sign in to access your account dashboard.'
      );
      setActiveView('auth');
    }
    scrollChatTop();
  };

  const handleAuthSuccess = (payload: {
    user: PublicUserSummary;
    session: PublicUserSessionSummary;
    isNewAccount: boolean;
  }) => {
    setAuthUser(payload.user);
    setAuthSession(payload.session);
    setAuthStatus('authenticated');
    setAuthNotice(null);
    setActiveView('account');
    scrollChatTop();
    showToast(
      payload.isNewAccount
        ? uiLanguage === 'bn'
          ? 'অ্যাকাউন্ট সফলভাবে তৈরি হয়েছে।'
          : 'Account created.'
        : uiLanguage === 'bn'
          ? 'সফলভাবে সাইন ইন হয়েছে।'
          : 'Signed in.'
    );
  };

  const scrollChatTop = useCallback(() => {
    chatRef.current?.scrollTo({ top: 0, behavior: prefsCalmRef.current ? 'auto' : 'smooth' });
  }, []);

  const handleAccountLoggedOut = useCallback(() => {
    const lang = uiLanguageRef.current;
    setAuthUser(null);
    setAuthSession(null);
    setAuthStatus('unauthenticated');
    setAuthMode('login');
    setAuthNotice(
      lang === 'bn'
        ? 'আপনি সফলভাবে সাইন আউট করেছেন। আপনার বেনামি অনুসন্ধান ইতিহাস অপরিবর্তিত রয়েছে।'
        : 'You have signed out. Your anonymous search history remains intact.'
    );
    setActiveView('auth');
    scrollChatTop();
  }, [scrollChatTop]);

  const handleAccountSessionExpired = useCallback((message: string) => {
    setAuthUser(null);
    setAuthSession(null);
    setAuthStatus('unauthenticated');
    setAuthMode('login');
    setAuthNotice(message);
    setActiveView('auth');
    scrollChatTop();
  }, [scrollChatTop]);

  const handleAccountBack = useCallback(() => {
    setActiveView('home');
    scrollChatTop();
  }, [scrollChatTop]);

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

  const scrollChatBottom = () => {
    window.requestAnimationFrame(() => {
      const el = chatRef.current;
      if (!el) return;
      el.scrollTo({ top: el.scrollHeight, behavior: prefs.calm ? 'auto' : 'smooth' });
    });
  };

  const scrollLatestTurnStart = () => {
    window.requestAnimationFrame(() => {
      const el = chatRef.current;
      if (!el) return;
      const turns = el.querySelectorAll('.veriq-turn');
      const last = turns.length > 0 ? (turns[turns.length - 1] as HTMLElement) : null;
      if (last) {
        const top = last.offsetTop - el.offsetTop - 8;
        el.scrollTo({ top: Math.max(0, top), behavior: prefs.calm ? 'auto' : 'smooth' });
      } else {
        el.scrollTo({ top: el.scrollHeight, behavior: prefs.calm ? 'auto' : 'smooth' });
      }
    });
  };

  const upsertThreadSummary = (nextThread: ChatThread) => {
    setThreads((prev) => {
      const filtered = prev.filter((item) => item.id !== nextThread.id);
      return [nextThread, ...filtered].sort((a, b) => {
        const ta = Date.parse(a.lastMessageAt || a.updatedAt || a.createdAt);
        const tb = Date.parse(b.lastMessageAt || b.updatedAt || b.createdAt);
        return tb - ta;
      });
    });
  };

  const handleOpenSourcesSheet = (cited: SourceSheetItem[], more: SourceSheetItem[]) => {
    setDrawerOpen(false);
    setProfileOpen(false);
    setSrcSheet({ open: true, cited, more });
  };

  const handleRefreshSession = () => {
    void fetchCurrentSessionInfo(uiLanguage)
      .then((info) => setSessionInfo(info))
      .catch(() => {
        setSessionInfo({ hasSession: false, valid: false });
      });
  };

  const handleRenewSession = () => {
    if (sessionBusy) return;
    setSessionBusy(true);
    void renewCurrentSessionOnServer(uiLanguage)
      .then((res) => {
        if (res.renewed) {
          showToast(uiLanguage === 'bn' ? 'সেশনের মেয়াদ বাড়ানো হয়েছে।' : 'Session renewed.');
        }
        return fetchCurrentSessionInfo(uiLanguage);
      })
      .then((info) => setSessionInfo(info))
      .catch(() => {
        showToast(
          uiLanguage === 'bn'
            ? 'সেশনের মেয়াদ বাড়ানো যায়নি।'
            : 'Could not renew session.'
        );
      })
      .finally(() => setSessionBusy(false));
  };

  const handleRotateSession = () => {
    if (sessionBusy) return;
    setSessionBusy(true);
    void rotateCurrentSessionOnServer(uiLanguage)
      .then((res) => {
        if (res.rotated) {
          showToast(
            uiLanguage === 'bn'
              ? 'সেশন টোকেন নিরাপদভাবে রোটেট করা হয়েছে।'
              : 'Session token rotated.'
          );
        }
        return fetchCurrentSessionInfo(uiLanguage);
      })
      .then((info) => setSessionInfo(info))
      .catch(() => {
        showToast(
          uiLanguage === 'bn'
            ? 'সেশন টোকেন রোটেট করা যায়নি।'
            : 'Could not rotate session token.'
        );
      })
      .finally(() => setSessionBusy(false));
  };

  const handleRevokeSession = () => {
    if (sessionBusy) return;
    setSessionBusy(true);
    void revokeCurrentSessionOnServer(uiLanguage)
      .then(() => {
        setSessionInfo({ hasSession: false, valid: false });
        saveActiveThreadId(null);
        setActiveThreadId(null);
        setThreadMessages([]);
        setThreads([]);
        setActiveReport(null);
        setActiveSearchResult(null);
        setActiveView('home');
        showToast(
          uiLanguage === 'bn' ? 'বর্তমান সেশন বাতিল করা হয়েছে।' : 'Current session revoked.'
        );
      })
      .catch(() => {
        showToast(
          uiLanguage === 'bn' ? 'সেশন বাতিল করা যায়নি।' : 'Could not revoke session.'
        );
      })
      .finally(() => setSessionBusy(false));
  };

  const handleStopRequest = () => {
    const key = activeThreadIdRef.current ?? '__new__';
    const threadCtrl = abortByThreadRef.current.get(key);
    if (threadCtrl) {
      threadCtrl.abort();
      abortByThreadRef.current.delete(key);
    }
    submittingThreadsRef.current.delete(key);
    setLoadingByThread((prev) => {
      if (!(key in prev)) return prev;
      const next = { ...prev };
      delete next[key];
      return next;
    });
    staleGuardRef.current.invalidate();
    abortRef.current?.abort();
    abortRef.current = null;
    submittingRef.current = false;
    setIsLoading(null);
    showToast(uiLanguage === 'bn' ? 'বন্ধ করা হয়েছে।' : 'Stopped.');
  };

  const handleSendInThread = async (
    targetQuery: string,
    messageType: 'search' | 'investigation',
    reuseClientRequestId?: string,
    options?: { forceRefresh?: boolean }
  ) => {
    const cleanQuery = targetQuery.trim().slice(0, 1000);
    const originThreadId = activeThreadIdRef.current;
    let lockKey = originThreadId ?? '__new__';
    if (!cleanQuery || submittingThreadsRef.current.has(lockKey) || loadingByThread[lockKey]) {
      return;
    }
    submittingThreadsRef.current.add(lockKey);
    submittingRef.current = true;

    const reqToken = staleGuardRef.current.next();
    const resolvedLang = detectQueryLanguage(cleanQuery, uiLanguage);
    const controller = new AbortController();
    abortByThreadRef.current.set(lockKey, controller);

    const prevRetry = pendingRetryByThreadRef.current.get(lockKey) ?? null;
    const isRetrySame =
      Boolean(reuseClientRequestId) ||
      (prevRetry &&
        prevRetry.content === cleanQuery &&
        prevRetry.messageType === messageType &&
        prevRetry.threadId === originThreadId);

    const clientRequestId =
      reuseClientRequestId ??
      (isRetrySame && prevRetry ? prevRetry.clientRequestId : generateClientUuidV7());

    const startedAt = Date.now();
    setErrorState(null);
    setErrorByThread((prev) => ({ ...prev, [lockKey]: null }));
    setLoadingByThread((prev) => ({
      ...prev,
      [lockKey]: {
        mode: messageType === 'search' ? 'search' : 'investigate',
        query: cleanQuery,
        startedAt,
      },
    }));
    setQuery('');
    setActiveView('thread');
    scrollChatBottom();

    let targetThreadId = originThreadId;

    try {
      if (!targetThreadId) {
        const created = await createThreadOnServer(undefined, resolvedLang);
        targetThreadId = created.thread.id;
        upsertThreadSummary(created.thread);
        messagesByThreadRef.current.set(targetThreadId, []);
        saveLocalThreadDetail(created.thread, []);

        // Migrate in-flight lock/abort/loading key from __new__ to the real server thread ID
        submittingThreadsRef.current.delete(lockKey);
        abortByThreadRef.current.delete(lockKey);
        const oldLockKey = lockKey;
        lockKey = targetThreadId;
        submittingThreadsRef.current.add(lockKey);
        abortByThreadRef.current.set(lockKey, controller);

        setLoadingByThread((prev) => {
          const next = { ...prev };
          const entry = next[oldLockKey];
          delete next[oldLockKey];
          if (entry && !controller.signal.aborted) {
            next[targetThreadId as string] = entry;
          }
          return next;
        });

        // Only attach as active if the user hasn't already switched to a different chat
        if (activeThreadIdRef.current === originThreadId && !controller.signal.aborted) {
          setActiveThreadId(targetThreadId);
          activeThreadIdRef.current = targetThreadId;
          saveActiveThreadId(targetThreadId);
          setThreadMessages([]);
        }
      }

      const retryMeta = {
        content: cleanQuery,
        messageType,
        clientRequestId,
        threadId: targetThreadId,
        forceRefresh: options?.forceRefresh,
      };
      pendingRetryByThreadRef.current.set(lockKey, retryMeta);
      if (activeThreadIdRef.current === targetThreadId) {
        pendingRetryRef.current = retryMeta;
      }

      const res = await sendThreadMessage(
        targetThreadId,
        {
          content: cleanQuery,
          messageType,
          uiLanguage: resolvedLang,
          clientRequestId,
          ...(options?.forceRefresh ? { forceRefresh: true } : {}),
        },
        controller.signal
      );

      if (controller.signal.aborted) {
        return;
      }

      pendingRetryByThreadRef.current.delete(lockKey);
      if (activeThreadIdRef.current === targetThreadId) {
        pendingRetryRef.current = null;
      }
      upsertThreadSummary(res.thread);

      // Reconcile strictly into THIS thread's isolated message cache (never leak into another chat)
      const existingForThread =
        messagesByThreadRef.current.get(targetThreadId) ??
        loadLocalThreadDetail(targetThreadId)?.messages ??
        [];
      const mergedForThread = reconcileThreadMessages(existingForThread, [
        res.userMessage,
        res.assistantMessage,
      ]);
      messagesByThreadRef.current.set(targetThreadId, mergedForThread);
      saveLocalThreadDetail(res.thread, mergedForThread);

      // Update visible UI ONLY if this exact thread is currently open
      if (activeThreadIdRef.current === targetThreadId) {
        setThreadMessages(mergedForThread);
        if (res.report) {
          setActiveReport(res.report);
        }
        if (res.searchResult) {
          setActiveSearchResult(res.searchResult);
        }
        setActiveView('thread');
        scrollLatestTurnStart();
      } else {
        showToast(
          uiLanguage === 'bn'
            ? `"${res.thread.title.slice(0, 28)}" চ্যাটে উত্তর প্রস্তুত।`
            : `Reply ready in "${res.thread.title.slice(0, 28)}".`
        );
      }
    } catch (err: unknown) {
      if (controller.signal.aborted) return;
      const e = err as { code?: string; message?: string };
      // If thread was deleted server-side, clean its isolated cache cleanly
      if (e?.code === 'THREAD_NOT_FOUND' && targetThreadId) {
        removeLocalThread(targetThreadId);
        messagesByThreadRef.current.delete(targetThreadId);
        if (activeThreadIdRef.current === targetThreadId) {
          saveActiveThreadId(null);
          setActiveThreadId(null);
          activeThreadIdRef.current = null;
          setThreadMessages([]);
          setActiveView('home');
        }
      }
      const errObj = {
        code: e?.code || (messageType === 'search' ? 'SEARCH_ERROR' : 'INVESTIGATION_ERROR'),
        message:
          e?.message ||
          (resolvedLang === 'bn'
            ? messageType === 'search'
              ? 'ওয়েব সার্চ সম্পন্ন করা যায়নি। আবার চেষ্টা করুন।'
              : 'অনুসন্ধান সম্পন্ন করা যায়নি। আবার চেষ্টা করুন।'
            : messageType === 'search'
              ? 'Unable to complete the web search. Please try again.'
              : 'Unable to complete the investigation. Please try again.'),
      };
      setErrorByThread((prev) => ({ ...prev, [lockKey]: errObj }));
      if (activeThreadIdRef.current === targetThreadId) {
        setErrorState(errObj);
        const currentMsgs = messagesByThreadRef.current.get(targetThreadId ?? '') ?? [];
        if (currentMsgs.length === 0 && !targetThreadId) {
          setActiveView('home');
        }
      }
    } finally {
      if (abortByThreadRef.current.get(lockKey) === controller) {
        abortByThreadRef.current.delete(lockKey);
      }
      submittingThreadsRef.current.delete(lockKey);
      submittingRef.current = submittingThreadsRef.current.size > 0;
      setLoadingByThread((prev) => {
        if (!(lockKey in prev)) return prev;
        const next = { ...prev };
        delete next[lockKey];
        return next;
      });
      if (staleGuardRef.current.isCurrent(reqToken)) {
        setIsLoading(null);
      }
    }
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
    void handleSendInThread(finalQuery, mode === 'search' ? 'search' : 'investigation');
  };

  const handleOpenThread = (threadId: string) => {
    // Do NOT abort another thread's in-flight request — each chat is independent!
    const openToken = detailGuardRef.current.next();
    setErrorState(null);
    pendingRetryRef.current = pendingRetryByThreadRef.current.get(threadId) ?? null;
    setActiveThreadId(threadId);
    activeThreadIdRef.current = threadId;
    saveActiveThreadId(threadId);
    setActiveView('thread');

    const memCached = messagesByThreadRef.current.get(threadId);
    const localCached = memCached ? null : loadLocalThreadDetail(threadId);
    const initialMsgs = memCached ?? (localCached ? reconcileThreadMessages([], localCached.messages) : []);
    if (localCached) {
      messagesByThreadRef.current.set(threadId, initialMsgs);
    }
    setThreadMessages(initialMsgs);
    scrollChatBottom();

    void fetchThreadDetail(threadId, uiLanguage)
      .then((detail) => {
        upsertThreadSummary(detail.thread);
        const reconciled = reconcileThreadMessages(
          messagesByThreadRef.current.get(detail.thread.id) ?? [],
          detail.messages
        );
        messagesByThreadRef.current.set(detail.thread.id, reconciled);
        saveLocalThreadDetail(detail.thread, reconciled);
        // Guard against stale response overwriting a newer selected thread
        if (!detailGuardRef.current.isCurrent(openToken) || activeThreadIdRef.current !== threadId) {
          return;
        }
        setThreadMessages(reconciled);
        scrollChatBottom();
      })
      .catch(() => {
        if (!detailGuardRef.current.isCurrent(openToken) || activeThreadIdRef.current !== threadId) {
          return;
        }
        if (initialMsgs.length === 0) {
          showToast(
            uiLanguage === 'bn'
              ? 'কথোপকথনটি লোড করা যায়নি।'
              : 'Could not load this conversation.'
          );
        }
      });
  };

  const handleDeleteThread = (threadId: string) => {
    const activeCtrl = abortByThreadRef.current.get(threadId);
    if (activeCtrl) {
      activeCtrl.abort();
      abortByThreadRef.current.delete(threadId);
    }
    submittingThreadsRef.current.delete(threadId);
    pendingRetryByThreadRef.current.delete(threadId);
    setLoadingByThread((prev) => {
      if (!(threadId in prev)) return prev;
      const next = { ...prev };
      delete next[threadId];
      return next;
    });
    setErrorByThread((prev) => {
      if (!(threadId in prev)) return prev;
      const next = { ...prev };
      delete next[threadId];
      return next;
    });

    void deleteThreadOnServer(threadId, uiLanguage)
      .then((res) => {
        removeLocalThread(threadId);
        messagesByThreadRef.current.delete(threadId);
        setThreads(res.threads);
        if (activeThreadIdRef.current === threadId) {
          saveActiveThreadId(null);
          setActiveThreadId(null);
          activeThreadIdRef.current = null;
          setThreadMessages([]);
          setActiveReport(null);
          setActiveSearchResult(null);
          setActiveView('home');
        }
      })
      .catch(() => {
        showToast(
          uiLanguage === 'bn'
            ? 'কথোপকথনটি মুছে ফেলা যায়নি।'
            : 'Could not delete this conversation.'
        );
      });
  };

  const handleOpenHistoryItem = (entry: HistoryEntry) => {
    detailGuardRef.current.invalidate();
    setErrorState(null);
    pendingRetryRef.current = null;
    saveActiveThreadId(null);
    setActiveThreadId(null);
    activeThreadIdRef.current = null;
    setThreadMessages([]);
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
    // Abort any active thread requests before clearing all chats
    for (const ctrl of abortByThreadRef.current.values()) {
      ctrl.abort();
    }
    abortByThreadRef.current.clear();
    submittingThreadsRef.current.clear();
    pendingRetryByThreadRef.current.clear();
    pendingRetryRef.current = null;
    setLoadingByThread({});
    setErrorByThread({});

    const currentThreadIds = threads.map((item) => item.id);
    const deleteThreadsPromise = Promise.allSettled(
      currentThreadIds.map((id) => deleteThreadOnServer(id, uiLanguage))
    );

    void Promise.allSettled([deleteThreadsPromise, clearHistoryOnServer(uiLanguage)]).then(
      ([threadsOutcome, historyOutcome]) => {
        const failedThreads: string[] = [];
        if (threadsOutcome.status === 'fulfilled') {
          threadsOutcome.value.forEach((result, idx) => {
            const id = currentThreadIds[idx];
            if (result.status === 'fulfilled') {
              removeLocalThread(id);
              messagesByThreadRef.current.delete(id);
            } else if (historySyncState === 'local_only' || historySyncState === 'not_configured') {
              removeLocalThread(id);
              messagesByThreadRef.current.delete(id);
            } else {
              failedThreads.push(id);
            }
          });
        }
        setThreads((prev) => prev.filter((item) => failedThreads.includes(item.id)));

        if (historyOutcome.status === 'fulfilled') {
          clearAllHistory();
          clearPendingHistoryIds();
          resetLegacyMigrationFlag();
          setHistory([]);
          setCanSyncLocalHistory(false);
          setHistoryBackend(historyOutcome.value.backend);
          setHistorySyncState('server_synced');
        } else if (historySyncState === 'local_only' || historySyncState === 'not_configured') {
          clearAllHistory();
          clearPendingHistoryIds();
          resetLegacyMigrationFlag();
          setHistory([]);
          setCanSyncLocalHistory(false);
          setHistorySyncState(historySyncState);
        } else {
          setHistorySyncState('sync_error');
        }

        if (failedThreads.length === 0) {
          saveActiveThreadId(null);
          setActiveThreadId(null);
          activeThreadIdRef.current = null;
          setThreadMessages([]);
          setActiveView('home');
          setActiveReport(null);
          setActiveSearchResult(null);
        } else {
          showToast(
            uiLanguage === 'bn'
              ? 'কিছু চ্যাট সার্ভার থেকে মুছে ফেলা যায়নি। আবার চেষ্টা করুন।'
              : 'Some chats could not be deleted from the server. Please try again.'
          );
        }
      }
    );
  };

  const handleCopyAllChats = async () => {
    const qLabel = uiLanguage === 'bn' ? 'প্রশ্ন' : 'Question';
    const aLabel = uiLanguage === 'bn' ? 'উত্তর' : 'Answer';
    const sections: string[] = [];

    for (const thread of threads) {
      const msgs =
        messagesByThreadRef.current.get(thread.id) ??
        loadLocalThreadDetail(thread.id)?.messages ??
        [];
      if (msgs.length === 0) continue;
      const lines = msgs.map((m) => `${m.role === 'user' ? qLabel : aLabel}: ${m.content}`);
      sections.push(`${thread.title}\n${lines.join('\n')}`);
    }

    for (const entry of history) {
      if (entry.type === 'investigation' && entry.report) {
        const sources = entry.report.sections.sourceAnalysis
          .map((s) => `- ${s.originalTitle}: ${s.relevantFinding} (${s.url})`)
          .join('\n');
        sections.push(
          `${qLabel}: ${entry.query}\n${aLabel}: ${entry.report.sections.directAnswer}${sources ? `\n${sources}` : ''}`
        );
      } else if (entry.type === 'search' && entry.searchResult) {
        const sources = entry.searchResult.sources
          .map((s) => `- ${s.originalTitle}: ${s.snippet} (${s.url})`)
          .join('\n');
        sections.push(
          `${qLabel}: ${entry.query}\n${aLabel}: ${entry.searchResult.overview}${sources ? `\n${sources}` : ''}`
        );
      }
    }

    if (sections.length === 0) {
      showToast(uiLanguage === 'bn' ? 'কপি করার মতো কোনো চ্যাট নেই।' : 'No chats to copy.');
      return;
    }

    try {
      await navigator.clipboard.writeText(sections.join('\n\n---\n\n'));
      showToast(uiLanguage === 'bn' ? 'চ্যাট কপি হয়েছে।' : 'Chats copied.');
    } catch {
      showToast(
        uiLanguage === 'bn' ? 'এখানে কপি করা যাচ্ছে না।' : 'Copying is not allowed here.'
      );
    }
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
    const currentId = activeThreadIdRef.current;
    setThreadMessages((prev) => {
      const nextMsgs = prev.map((msg) => {
        if (
          msg.role === 'assistant' &&
          msg.responseReference?.kind === 'investigation' &&
          msg.responseReference.id === updated.id
        ) {
          return {
            ...msg,
            responseReference: {
              ...msg.responseReference,
              report: updated,
            },
          };
        }
        return msg;
      });
      if (currentId) {
        messagesByThreadRef.current.set(currentId, nextMsgs);
        const threadObj = threads.find((item) => item.id === currentId);
        if (threadObj) {
          saveLocalThreadDetail(threadObj, nextMsgs);
        }
      }
      return nextMsgs;
    });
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

  const showBack = activeView !== 'home' || Boolean(effectiveIsLoading);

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
          detailGuardRef.current.invalidate();
          setDrawerOpen(false);
          setProfileOpen(false);
          setErrorState(null);
          pendingRetryRef.current = null;
          saveActiveThreadId(null);
          setActiveThreadId(null);
          activeThreadIdRef.current = null;
          setThreadMessages([]);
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
        {activeView === 'thread' ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            {threadMessages.map((msg) => {
              if (msg.role === 'user') {
                return (
                  <div key={msg.id} className="veriq-q">
                    {msg.content}
                  </div>
                );
              }
              if (msg.responseReference?.report) {
                return (
                  <InvestigationReportView
                    key={msg.id}
                    uiLanguage={uiLanguage}
                    report={msg.responseReference.report}
                    showFollowups={prefs.followups}
                    hideQueryBubble
                    onBack={() => {
                      detailGuardRef.current.invalidate();
                      saveActiveThreadId(null);
                      setActiveThreadId(null);
                      activeThreadIdRef.current = null;
                      setThreadMessages([]);
                      setActiveView('home');
                    }}
                    onReportUpdated={handleReportUpdated}
                    onFollowupQuery={(q) => void handleSendInThread(q, 'investigation')}
                    onCheckAgain={(q) =>
                      void handleSendInThread(q, 'investigation', undefined, { forceRefresh: true })
                    }
                    onOpenSourcesSheet={handleOpenSourcesSheet}
                  />
                );
              }
              if (msg.responseReference?.searchResult) {
                return (
                  <SearchResultsView
                    key={msg.id}
                    uiLanguage={uiLanguage}
                    result={msg.responseReference.searchResult}
                    hideQueryBubble
                    onBack={() => {
                      detailGuardRef.current.invalidate();
                      saveActiveThreadId(null);
                      setActiveThreadId(null);
                      activeThreadIdRef.current = null;
                      setThreadMessages([]);
                      setActiveView('home');
                    }}
                    onUpgradeToInvestigation={(q) => void handleSendInThread(q, 'investigation')}
                    onCheckAgain={(q) =>
                      void handleSendInThread(q, 'search', undefined, { forceRefresh: true })
                    }
                    onOpenSourcesSheet={handleOpenSourcesSheet}
                  />
                );
              }
              return (
                <section key={msg.id} className="veriq-turn">
                  <p className="veriq-summary">{msg.content}</p>
                </section>
              );
            })}

            {effectiveErrorState && !effectiveIsLoading && (
              <div className="veriq-err" role="alert">
                <span>{effectiveErrorState.message}</span>
                {pendingRetryByThreadRef.current.get(currentThreadKey) && (
                  <button
                    type="button"
                    className="veriq-sync-btn"
                    style={{ marginLeft: 10 }}
                    onClick={() => {
                      const retry = pendingRetryByThreadRef.current.get(currentThreadKey);
                      if (!retry) return;
                      void handleSendInThread(
                        retry.content,
                        retry.messageType,
                        retry.clientRequestId,
                        retry.forceRefresh ? { forceRefresh: true } : undefined
                      );
                    }}
                  >
                    {uiLanguage === 'bn' ? 'আবার চেষ্টা করুন' : 'Retry'}
                  </button>
                )}
              </div>
            )}

            {effectiveIsLoading && (
              <>
                <LoadingProgressView
                  uiLanguage={uiLanguage}
                  mode={effectiveIsLoading}
                  query={effectiveLoadingQuery}
                />
                <p className="veriq-wait-timer">
                  {loadingElapsedSec < 8
                    ? uiLanguage === 'bn'
                      ? 'যাচাই শুরু হয়েছে'
                      : 'Check started'
                    : loadingElapsedSec < 20
                      ? uiLanguage === 'bn'
                        ? 'এখনো কাজ চলছে'
                        : 'Still working'
                      : uiLanguage === 'bn'
                        ? 'একটু সময় লাগছে, অপেক্ষা করুন'
                        : 'Taking a little longer, please wait'}
                  {' · '}
                  {loadingElapsedSec.toLocaleString(uiLanguage === 'bn' ? 'bn-BD' : 'en')}
                  {uiLanguage === 'bn' ? ' সেকেন্ড' : 's'}
                </p>
              </>
            )}

            {!effectiveIsLoading && threadMessages.length === 0 && !effectiveErrorState && (
              <SearchWorkspace
                uiLanguage={uiLanguage}
                query={query}
                onQueryChange={setQuery}
                onRunInvestigate={(q) => void handleSendInThread(q ?? query, 'investigation')}
                onRunSearch={(q) => void handleSendInThread(q ?? query, 'search')}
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
                errorState={effectiveErrorState}
                onDismissError={() => {
                  setErrorState(null);
                  setErrorByThread((prev) => ({ ...prev, [currentThreadKey]: null }));
                }}
                defaultMode={mode}
              />
            )}
          </div>
        ) : effectiveIsLoading ? (
          <>
            <LoadingProgressView
              uiLanguage={uiLanguage}
              mode={effectiveIsLoading}
              query={effectiveLoadingQuery}
            />
            <p className="veriq-wait-timer">
              {loadingElapsedSec < 8
                ? uiLanguage === 'bn'
                  ? 'যাচাই শুরু হয়েছে'
                  : 'Check started'
                : loadingElapsedSec < 20
                  ? uiLanguage === 'bn'
                    ? 'এখনো কাজ চলছে'
                    : 'Still working'
                  : uiLanguage === 'bn'
                    ? 'একটু সময় লাগছে, অপেক্ষা করুন'
                    : 'Taking a little longer, please wait'}
              {' · '}
              {loadingElapsedSec.toLocaleString(uiLanguage === 'bn' ? 'bn-BD' : 'en')}
              {uiLanguage === 'bn' ? ' সেকেন্ড' : 's'}
            </p>
          </>
        ) : activeView === 'report' && activeReport ? (
          <InvestigationReportView
            uiLanguage={uiLanguage}
            report={activeReport}
            showFollowups={prefs.followups}
            onBack={() => setActiveView('home')}
            onReportUpdated={handleReportUpdated}
            onFollowupQuery={(q) => void handleSendInThread(q, 'investigation')}
            onCheckAgain={(q) =>
              void handleSendInThread(q, 'investigation', undefined, { forceRefresh: true })
            }
            onOpenSourcesSheet={handleOpenSourcesSheet}
          />
        ) : activeView === 'search' && activeSearchResult ? (
          <SearchResultsView
            uiLanguage={uiLanguage}
            result={activeSearchResult}
            onBack={() => setActiveView('home')}
            onUpgradeToInvestigation={(q) => {
              void handleSendInThread(q, 'investigation');
            }}
            onCheckAgain={(q) =>
              void handleSendInThread(q, 'search', undefined, { forceRefresh: true })
            }
            onOpenSourcesSheet={handleOpenSourcesSheet}
          />
        ) : activeView === 'methodology' ? (
          <MethodologyView
            uiLanguage={uiLanguage}
            onStartInvestigation={() => setActiveView('home')}
          />
        ) : activeView === 'evaluation' ? (
          <EvaluationDashboardView
            uiLanguage={uiLanguage}
            onBack={() => setActiveView('home')}
          />
        ) : activeView === 'auth' ? (
          <AuthView
            uiLanguage={uiLanguage}
            initialMode={authMode}
            notice={authNotice}
            onModeChange={(nextMode) => {
              setAuthMode(nextMode);
              setAuthNotice(null);
            }}
            onAuthenticated={handleAuthSuccess}
            onBack={() => {
              setAuthNotice(null);
              setActiveView('home');
              scrollChatTop();
            }}
          />
        ) : activeView === 'account' ? (
          authStatus === 'checking' ? (
            <div className="mx-auto w-full max-w-[448px] py-12 text-center text-[14px] text-[#bdbdbd]" role="status">
              {uiLanguage === 'bn' ? 'অ্যাকাউন্ট সেশন যাচাই হচ্ছে...' : 'Checking account session...'}
            </div>
          ) : authStatus === 'authenticated' && authUser ? (
            <AccountDashboardView
              key={authUser.id}
              uiLanguage={uiLanguage}
              user={authUser}
              session={authSession}
              onUserUpdated={setAuthUser}
              onSessionUpdated={setAuthSession}
              onLoggedOut={handleAccountLoggedOut}
              onSessionExpired={handleAccountSessionExpired}
              onBack={handleAccountBack}
              onToast={showToast}
            />
          ) : null
        ) : (
          <SearchWorkspace
            uiLanguage={uiLanguage}
            query={query}
            onQueryChange={setQuery}
            onRunInvestigate={(q) => void handleSendInThread(q ?? query, 'investigation')}
            onRunSearch={(q) => void handleSendInThread(q ?? query, 'search')}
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

      {activeView !== 'auth' && activeView !== 'account' && (
        <ChatFooter
          uiLanguage={uiLanguage}
          value={query}
          mode={mode}
          busy={Boolean(effectiveIsLoading)}
          onChangeValue={setQuery}
          onChangeMode={setMode}
          onSend={handleFooterSend}
          onStop={handleStopRequest}
          onToast={showToast}
          focusCounter={focusCounter}
        />
      )}

      <HistoryDrawer
        open={drawerOpen}
        uiLanguage={uiLanguage}
        threads={threads}
        activeThreadId={activeThreadId}
        history={history}
        activeId={activeId}
        historyStatusText={historyStatusMeta.text}
        historyStatusTone={historyStatusMeta.tone}
        canSyncLocalHistory={canSyncLocalHistory}
        isSyncingHistory={isSyncingHistory}
        onClose={() => setDrawerOpen(false)}
        onNewChat={() => {
          // Independent multi-chat: start a fresh empty chat without aborting other threads
          detailGuardRef.current.invalidate();
          setErrorState(null);
          pendingRetryRef.current = null;
          saveActiveThreadId(null);
          setActiveThreadId(null);
          activeThreadIdRef.current = null;
          setThreadMessages([]);
          setActiveReport(null);
          setActiveSearchResult(null);
          setActiveView('home');
          setDrawerOpen(false);
          setFocusCounter((n) => n + 1);
          scrollChatTop();
        }}
        onOpenThread={handleOpenThread}
        onDeleteThread={handleDeleteThread}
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
        threadCount={threads.length}
        sessionInfo={sessionInfo}
        sessionBusy={sessionBusy}
        authStatus={authStatus}
        authUser={authUser}
        onRefreshSession={handleRefreshSession}
        onRenewSession={handleRenewSession}
        onRotateSession={handleRotateSession}
        onRevokeSession={handleRevokeSession}
        onOpenAuth={handleOpenAuthView}
        onOpenAccount={handleOpenAccountView}
        onClose={() => setProfileOpen(false)}
        onChangeLanguage={applyDetectedLanguage}
        onUpdatePrefs={handleUpdatePrefs}
        onChangeAvatar={handleChangeAvatar}
        onClearHistory={handleClearHistory}
        onCopyAllChats={() => void handleCopyAllChats()}
        onOpenMethodology={() => {
          setErrorState(null);
          setActiveView('methodology');
          scrollChatTop();
        }}
        onOpenEvaluation={() => {
          setErrorState(null);
          setActiveView('evaluation');
          scrollChatTop();
        }}
        onToast={showToast}
      />

      {showScrollDown && (
        <button
          type="button"
          id="veriq-down"
          aria-label={uiLanguage === 'bn' ? 'নিচে যান' : 'Scroll to bottom'}
          onClick={scrollChatBottom}
        >
          ↓
        </button>
      )}

      <SourcesBottomSheet
        open={srcSheet.open}
        uiLanguage={uiLanguage}
        cited={srcSheet.cited}
        more={srcSheet.more}
        onClose={() => setSrcSheet((prev) => ({ ...prev, open: false }))}
      />

      {toastMsg && (
        <div id="veriq-toast" role="status">
          {toastMsg}
        </div>
      )}
    </div>
  );
}
