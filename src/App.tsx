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
  clearAllHistory,
  decodeShareableReportFromHash,
  loadHistory,
  loadSavedLanguage,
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

export default function App() {
  const [uiLanguage, setUiLanguage] = useState<Language>(() => loadSavedLanguage());
  const [activeView, setActiveView] = useState<AppView>('home');
  const [query, setQuery] = useState('');
  const [isLoading, setIsLoading] = useState<'investigate' | 'search' | null>(null);
  const [loadingQuery, setLoadingQuery] = useState('');
  const [activeReport, setActiveReport] = useState<InvestigationReport | null>(null);
  const [activeSearchResult, setActiveSearchResult] = useState<WebSearchResponse | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>(() => loadHistory());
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

    // Check for shareable report in URL hash
    const shared = decodeShareableReportFromHash();
    if (shared) {
      setActiveReport(shared);
      setQuery(shared.query);
      setActiveView('report');
    }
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
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: targetQuery, uiLanguage }),
      });

      const report = await parseJsonResponse<InvestigationReport>(res, uiLanguage);
      setActiveReport(report);
      setHistory(saveInvestigationToHistory(report));
      setActiveView('report');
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
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: targetQuery, uiLanguage }),
      });

      const result = await parseJsonResponse<WebSearchResponse>(res, uiLanguage);
      setActiveSearchResult(result);
      setHistory(saveSearchToHistory(result));
      setActiveView('search');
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
    setHistory(clearAllHistory());
  };

  const handleReportUpdated = (updated: InvestigationReport) => {
    setActiveReport(updated);
    setHistory(saveInvestigationToHistory(updated));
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
