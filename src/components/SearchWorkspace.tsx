import React from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Clock,
  FileSearch,
  Globe,
  Search,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { EXAMPLE_QUESTIONS, TRANSLATIONS } from '../i18n/translations';
import { VeriqLogo } from './VeriqLogo';
import type { HealthStatus, HistoryEntry, Language } from '../types/veriq';

interface SearchWorkspaceProps {
  uiLanguage: Language;
  query: string;
  onQueryChange: (val: string) => void;
  onRunInvestigate: (customQuery?: string) => void;
  onRunSearch: (customQuery?: string) => void;
  history: HistoryEntry[];
  onOpenHistoryItem: (entry: HistoryEntry) => void;
  onClearHistory: () => void;
  onDeleteHistoryItem?: (entryId: string) => void;
  canSyncLocalHistory?: boolean;
  onSyncLocalHistory?: () => void;
  isSyncingHistory?: boolean;
  historyStatusText?: string;
  historyStatusTone?: 'ok' | 'pending' | 'warn';
  health: HealthStatus | null;
  errorState: { code: string; message: string } | null;
  onDismissError: () => void;
  showHistoryOnly?: boolean;
}

export const SearchWorkspace: React.FC<SearchWorkspaceProps> = ({
  uiLanguage,
  query,
  onQueryChange,
  onRunInvestigate,
  onRunSearch,
  history,
  onOpenHistoryItem,
  onClearHistory,
  onDeleteHistoryItem,
  canSyncLocalHistory = false,
  onSyncLocalHistory,
  isSyncingHistory = false,
  historyStatusText,
  historyStatusTone = 'ok',
  health,
  errorState,
  onDismissError,
  showHistoryOnly = false,
}) => {
  const t = TRANSLATIONS[uiLanguage];
  const statusToneClass =
    historyStatusTone === 'warn'
      ? 'text-red-700'
      : historyStatusTone === 'pending'
        ? 'text-[#9A6700]'
        : 'text-[#0D8A7E]';

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      if (query.trim()) {
        onRunInvestigate();
      }
    }
  };

  if (showHistoryOnly) {
    return (
      <section className="max-w-4xl mx-auto px-4 sm:px-6 py-10">
        <div className="flex flex-wrap items-center justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h1 className="text-2xl font-bold text-[#101B33]">{t.hero.recentHeading}</h1>
            <p className="text-sm text-slate-600 mt-1">{t.hero.localNotice}</p>
            {historyStatusText && (
              <p className={`text-xs font-medium mt-1.5 ${statusToneClass}`}>{historyStatusText}</p>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {canSyncLocalHistory && onSyncLocalHistory && (
              <button
                type="button"
                disabled={isSyncingHistory}
                onClick={onSyncLocalHistory}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-[#101B33] bg-[#16C7B7]/20 hover:bg-[#16C7B7]/35 disabled:opacity-50 rounded-md border border-[#16C7B7]/50 transition-colors cursor-pointer min-h-[40px]"
              >
                <span>{isSyncingHistory ? t.hero.syncingHistory : t.hero.syncLocalHistory}</span>
              </button>
            )}
            {history.length > 0 && (
              <button
                type="button"
                onClick={onClearHistory}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-slate-700 bg-[#F2F5F9] hover:bg-slate-200 rounded-md border border-slate-200 transition-colors cursor-pointer min-h-[40px]"
              >
                <Trash2 className="w-4 h-4" />
                <span>{t.hero.clearHistory}</span>
              </button>
            )}
          </div>
        </div>

        {history.length === 0 ? (
          <div className="mt-8 p-8 bg-[#F2F5F9] rounded-lg border border-slate-200 text-center text-slate-600">
            <p className="text-sm">{t.hero.noHistory}</p>
          </div>
        ) : (
          <div className="mt-6 divide-y divide-slate-200 border border-slate-200 rounded-lg bg-white">
            {history.map((entry) => (
              <div
                key={entry.id}
                className="flex items-start justify-between gap-2 hover:bg-[#F2F5F9] transition-colors"
              >
                <button
                  type="button"
                  onClick={() => onOpenHistoryItem(entry)}
                  className="flex-1 min-w-0 text-left px-5 py-4 flex items-start justify-between gap-4 cursor-pointer"
                >
                  <div className="min-w-0 flex-1">
                    <p className="text-base font-medium text-[#101B33] break-words">
                      {entry.query}
                    </p>
                    <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 tabular-nums">
                      <span>
                        {entry.type === 'investigation' ? t.nav.investigate : t.nav.search}
                      </span>
                      {entry.assessment && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="font-medium text-[#101B33]">
                            {t.assessments[entry.assessment]}
                          </span>
                        </>
                      )}
                      <span aria-hidden="true">·</span>
                      <span>
                        {entry.sourceCount} {t.report.sourcesCountLabel}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>{new Date(entry.createdAt).toLocaleString()}</span>
                    </div>
                  </div>
                  <ArrowRight className="w-4 h-4 text-slate-400 shrink-0 mt-1" />
                </button>
                {onDeleteHistoryItem && (
                  <button
                    type="button"
                    aria-label={t.hero.deleteHistoryItem}
                    title={t.hero.deleteHistoryItem}
                    onClick={() => onDeleteHistoryItem(entry.id)}
                    className="p-3 mr-2 mt-2 text-slate-400 hover:text-red-600 rounded transition-colors cursor-pointer shrink-0"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    );
  }

  return (
    <div className="max-w-5xl mx-auto px-4 sm:px-6 pt-10 pb-16 sm:pt-14 sm:pb-24">
      {/* Search Configuration Notice if API Key Missing */}
      {health && !health.searchConfigured && (
        <div
          role="alert"
          className="mb-8 p-4 bg-[#F5B942]/15 border border-[#F5B942] rounded-lg flex items-start gap-3 text-sm text-[#101B33]"
        >
          <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5 text-[#9A6700]" />
          <div>
            <p className="font-semibold">{t.errors.notConfiguredTitle}</p>
            <p className="mt-1 text-slate-700">
              {uiLanguage === 'bn'
                ? 'সার্ভারে GEMINI_API_KEY যুক্ত না থাকায় লাইভ ওয়েব সার্চ ও প্রমাণ অনুসন্ধান সক্রিয় নয়। অনুগ্রহ করে সার্ভারের এনভায়রনমেন্ট কনফিগারেশনে GEMINI_API_KEY সেট করুন।'
                : 'Live web search and evidence investigation require GEMINI_API_KEY to be configured in the server environment.'}
            </p>
          </div>
        </div>
      )}

      {/* Active Request Error Banner */}
      {errorState && (
        <div
          role="alert"
          className="mb-8 p-4 bg-red-50 border border-red-200 rounded-lg flex items-start justify-between gap-4 text-sm text-red-900"
        >
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5 text-red-700" />
            <div>
              <p className="font-semibold">{t.errors.genericTitle}</p>
              <p className="mt-1 text-red-800">{errorState.message}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onDismissError}
            className="px-3 py-1.5 text-xs font-medium bg-white border border-red-200 rounded hover:bg-red-100 cursor-pointer shrink-0"
          >
            {t.errors.retry}
          </button>
        </div>
      )}

      {/* Hero Brand & Search Anchor */}
      <section className="text-center max-w-3xl mx-auto">
        <div className="flex flex-col items-center">
          <VeriqLogo variant="light" size="lg" />
          <p
            className="mt-3 text-xs sm:text-sm font-semibold tracking-[0.24em] text-[#0D8A7E]"
            style={{ fontFamily: '"Inter", sans-serif' }}
          >
            {t.brandTagline}
          </p>
        </div>

        <h1 className="mt-6 text-3xl sm:text-4xl font-bold tracking-tight text-[#101B33] leading-tight text-balance">
          {t.hero.headline}
        </h1>
        <p className="mt-3 text-base sm:text-lg text-slate-600 leading-relaxed max-w-2xl mx-auto">
          {t.hero.subtitle}
        </p>

        {/* Central Search & Investigation Console */}
        <div className="mt-8 bg-[#F2F5F9] p-2 sm:p-3 rounded-xl border border-slate-200 text-left">
          <div className="bg-white rounded-lg border border-slate-200 focus-within:border-[#16C7B7] focus-within:ring-2 focus-within:ring-[#16C7B7]/25 transition-all">
            <label htmlFor="veriq-main-input" className="sr-only">
              {t.hero.inputPlaceholder}
            </label>
            <textarea
              id="veriq-main-input"
              rows={3}
              value={query}
              onChange={(e) => onQueryChange(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder={t.hero.inputPlaceholder}
              className="w-full px-4 pt-3.5 pb-2 text-base text-[#101B33] placeholder:text-slate-400 bg-transparent resize-none focus:outline-none leading-relaxed"
            />
            <div className="px-3 pb-3 pt-2 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-t border-slate-100">
              <div className="flex items-center gap-2 text-xs text-slate-500">
                <ShieldCheck className="w-4 h-4 text-[#0D8A7E] shrink-0" />
                <span>{t.philosophyBadge}</span>
              </div>

              <div className="flex items-center gap-2.5 sm:justify-end">
                <button
                  type="button"
                  disabled={!query.trim()}
                  onClick={() => onRunSearch()}
                  className="flex-1 sm:flex-initial inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-[#101B33] bg-[#F2F5F9] hover:bg-slate-200 disabled:opacity-45 disabled:cursor-not-allowed rounded-md border border-slate-300 transition-colors cursor-pointer min-h-[44px] whitespace-nowrap"
                >
                  <Search className="w-4 h-4" />
                  <span>{t.hero.searchBtn}</span>
                </button>
                <button
                  type="button"
                  disabled={!query.trim()}
                  onClick={() => onRunInvestigate()}
                  className="flex-1 sm:flex-initial inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-semibold text-[#101B33] bg-[#16C7B7] hover:bg-[#14b4a5] disabled:opacity-45 disabled:cursor-not-allowed rounded-md transition-colors cursor-pointer min-h-[44px] whitespace-nowrap"
                >
                  <FileSearch className="w-4 h-4" />
                  <span>{t.hero.investigateBtn}</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Example Questions & Initial Demonstration */}
      <section className="mt-12">
        <div className="flex items-center justify-between gap-4 pb-3 border-b border-slate-200">
          <h2 className="text-sm font-semibold text-[#101B33]">{t.hero.examplesHeading}</h2>
          <span className="text-xs text-slate-500 flex items-center gap-1.5">
            <Globe className="w-3.5 h-3.5" />
            <span>বাংলা · English</span>
          </span>
        </div>

        <div className="mt-4 grid grid-cols-1 md:grid-cols-2 gap-4">
          {EXAMPLE_QUESTIONS.map((item, idx) => {
            const questionText = uiLanguage === 'bn' ? item.bn : item.en;
            const categoryText = uiLanguage === 'bn' ? item.tagBn : item.tagEn;
            const isFeatured = idx === 0;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onQueryChange(questionText);
                  onRunInvestigate(questionText);
                }}
                className={`text-left p-4 rounded-lg border transition-colors cursor-pointer flex flex-col justify-between gap-3 ${
                  isFeatured
                    ? 'bg-[#F2F5F9] border-[#101B33]/25 hover:border-[#16C7B7]'
                    : 'bg-white border-slate-200 hover:bg-[#F2F5F9] hover:border-slate-300'
                }`}
              >
                <div>
                  <div className="text-xs text-slate-500 flex items-center gap-2">
                    <span className={isFeatured ? 'font-semibold text-[#0D8A7E]' : ''}>
                      {isFeatured ? t.hero.featuredDemoLabel : categoryText}
                    </span>
                    {isFeatured && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>{categoryText}</span>
                      </>
                    )}
                  </div>
                  <p className="mt-1.5 text-sm sm:text-base font-medium text-[#101B33] leading-snug">
                    {questionText}
                  </p>
                </div>
                <div className="flex items-center justify-between text-xs font-medium text-[#0D8A7E]">
                  <span>{t.hero.investigateBtn}</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Recent Investigation History */}
      <section className="mt-12">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200">
          <h2 className="text-sm font-semibold text-[#101B33] flex items-center gap-2">
            <Clock className="w-4 h-4 text-slate-500" />
            <span>{t.hero.recentHeading}</span>
          </h2>
          <div className="flex flex-wrap items-center gap-3">
            {canSyncLocalHistory && onSyncLocalHistory && (
              <button
                type="button"
                disabled={isSyncingHistory}
                onClick={onSyncLocalHistory}
                className="text-xs font-medium text-[#0D8A7E] hover:text-[#101B33] disabled:opacity-50 inline-flex items-center gap-1.5 cursor-pointer py-1"
              >
                <span>{isSyncingHistory ? t.hero.syncingHistory : t.hero.syncLocalHistory}</span>
              </button>
            )}
            {history.length > 0 && (
              <button
                type="button"
                onClick={onClearHistory}
                className="text-xs font-medium text-slate-600 hover:text-[#101B33] inline-flex items-center gap-1.5 cursor-pointer py-1"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>{t.hero.clearHistory}</span>
              </button>
            )}
          </div>
        </div>

        <p className="mt-2.5 text-xs text-slate-500">{t.hero.localNotice}</p>
        {historyStatusText && (
          <p className={`mt-1 text-xs font-medium ${statusToneClass}`}>{historyStatusText}</p>
        )}

        {history.length === 0 ? (
          <div className="mt-4 p-6 bg-[#F2F5F9] rounded-lg border border-slate-200 text-sm text-slate-600">
            {t.hero.noHistory}
          </div>
        ) : (
          <div className="mt-4 divide-y divide-slate-200 border border-slate-200 rounded-lg bg-white">
            {history.slice(0, 6).map((entry) => (
              <div
                key={entry.id}
                className="flex items-center justify-between gap-2 hover:bg-[#F2F5F9] transition-colors"
              >
                <button
                  type="button"
                  onClick={() => onOpenHistoryItem(entry)}
                  className="flex-1 min-w-0 text-left px-4 py-3.5 flex items-center justify-between gap-4 cursor-pointer"
                >
                  <div className="min-w-0 flex-1">
                    <p className="text-sm font-medium text-[#101B33] truncate">
                      {entry.query}
                    </p>
                    <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 tabular-nums">
                      <span>
                        {entry.type === 'investigation' ? t.nav.investigate : t.nav.search}
                      </span>
                      {entry.assessment && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="font-medium text-[#101B33]">
                            {t.assessments[entry.assessment]}
                          </span>
                        </>
                      )}
                      <span aria-hidden="true">·</span>
                      <span>
                        {entry.sourceCount} {t.report.sourcesCountLabel}
                      </span>
                    </div>
                  </div>
                  <ArrowRight className="w-4 h-4 text-slate-400 shrink-0" />
                </button>
                {onDeleteHistoryItem && (
                  <button
                    type="button"
                    aria-label={t.hero.deleteHistoryItem}
                    title={t.hero.deleteHistoryItem}
                    onClick={() => onDeleteHistoryItem(entry.id)}
                    className="p-2.5 mr-1.5 text-slate-400 hover:text-red-600 rounded transition-colors cursor-pointer shrink-0"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};
