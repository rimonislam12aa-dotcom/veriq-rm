import React from 'react';
import { ArrowLeft, ExternalLink, FileSearch, Globe } from 'lucide-react';
import { TRANSLATIONS } from '../i18n/translations';
import { toSafeExternalUrl } from '../utils/url';
import type { Language, WebSearchResponse } from '../types/veriq';

interface SearchResultsViewProps {
  uiLanguage: Language;
  result: WebSearchResponse;
  onBack: () => void;
  onUpgradeToInvestigation: (query: string) => void;
}

export const SearchResultsView: React.FC<SearchResultsViewProps> = ({
  uiLanguage,
  result,
  onBack,
  onUpgradeToInvestigation,
}) => {
  const t = TRANSLATIONS[uiLanguage];

  return (
    <div className="max-w-5xl mx-auto px-4 sm:px-6 py-8 sm:py-12">
      {/* Top Action Row */}
      <div className="flex flex-wrap items-center justify-between gap-4 pb-5 border-b border-slate-200">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-2 text-sm font-medium text-slate-600 hover:text-[#101B33] cursor-pointer min-h-[40px]"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>{t.report.backToHome}</span>
        </button>

        <button
          type="button"
          onClick={() => onUpgradeToInvestigation(result.query)}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-[#101B33] bg-[#16C7B7] hover:bg-[#14b4a5] rounded-md transition-colors cursor-pointer min-h-[40px]"
        >
          <FileSearch className="w-4 h-4" />
          <span>{t.report.runInvestigation}</span>
        </button>
      </div>

      {/* Query Header */}
      <div className="mt-6">
        <p className="text-xs font-medium text-[#0D8A7E]">{t.searchView.heading}</p>
        <h1 className="mt-1.5 text-2xl sm:text-3xl font-bold text-[#101B33] leading-snug text-balance">
          {result.query}
        </h1>
        <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 tabular-nums">
          <span>
            {result.sources.length} {t.report.sourcesCountLabel}
          </span>
          <span aria-hidden="true">·</span>
          <span>
            {t.report.detectedLangLabel}:{' '}
            {result.detectedLanguage === 'bn' ? t.report.banglaName : t.report.englishName}
          </span>
          <span aria-hidden="true">·</span>
          <span>{new Date(result.createdAt).toLocaleString()}</span>
        </div>
      </div>

      {/* Overview & Key Takeaways */}
      <div className="mt-8 grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 p-6 bg-[#F2F5F9] rounded-lg border border-slate-200">
          <h2 className="text-sm font-bold text-[#101B33] uppercase tracking-wider">
            {t.searchView.overviewHeading}
          </h2>
          <p className="mt-3 text-base text-[#101B33] leading-relaxed whitespace-pre-line">
            {result.overview}
          </p>
        </div>

        <div className="p-6 bg-white rounded-lg border border-slate-200">
          <h2 className="text-sm font-bold text-[#101B33] uppercase tracking-wider">
            {t.searchView.takeawaysHeading}
          </h2>
          <ul className="mt-3 space-y-2.5 text-sm text-slate-700">
            {(result.keyTakeaways ?? []).map((point, idx) => (
              <li key={idx} className="flex items-start gap-2.5 leading-relaxed">
                <span className="font-mono text-xs text-[#0D8A7E] font-semibold mt-1 tabular-nums">
                  {String(idx + 1).padStart(2, '0')}
                </span>
                <span>{point}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Retrieved Sources List */}
      <section className="mt-10">
        <div className="pb-3 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-lg font-bold text-[#101B33]">{t.searchView.sourcesHeading}</h2>
        </div>

        {(result.sources ?? []).length === 0 ? (
          <div className="mt-4 p-6 bg-[#F2F5F9] rounded-lg border border-slate-200 text-sm text-slate-600">
            {t.searchView.noSources}
          </div>
        ) : (
          <div className="mt-4 space-y-4">
            {(result.sources ?? []).map((src) => (
              <article
                key={src.id}
                className="p-5 bg-white rounded-lg border border-slate-200 hover:border-slate-300 transition-colors"
              >
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500">
                  <span className="font-mono font-semibold text-[#101B33]">{src.id}</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-medium text-[#0D8A7E]">
                    {t.categories[src.category] ?? src.category}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{src.publisher || src.domain}</span>
                  <span aria-hidden="true">·</span>
                  <span>{src.publicationDate ?? t.report.dateNotSpecified}</span>
                  {src.doi && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono">DOI: {src.doi}</span>
                    </>
                  )}
                  {src.verificationStatus && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span>{t.verificationStatuses[src.verificationStatus]}</span>
                    </>
                  )}
                  {src.contentAccessLevel && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span>{t.accessLevels[src.contentAccessLevel]}</span>
                    </>
                  )}
                </div>

                <h3 className="mt-1.5 text-base font-semibold text-[#101B33]">
                  {src.originalTitle}
                </h3>

                {src.snippet && (
                  <p className="mt-2 text-sm text-slate-700 leading-relaxed">{src.snippet}</p>
                )}

                {src.relevanceNote && (
                  <p className="mt-1.5 text-xs text-slate-500">{src.relevanceNote}</p>
                )}

                {(() => {
                  const safeUrl = toSafeExternalUrl(src.url);
                  if (!safeUrl) return null;
                  return (
                    <div className="mt-3">
                      <a
                        href={safeUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#0D8A7E] hover:text-[#101B33] underline underline-offset-2 break-all"
                      >
                        <Globe className="w-3.5 h-3.5 shrink-0" />
                        <span>{t.report.openSource}</span>
                        <ExternalLink className="w-3 h-3 shrink-0" />
                      </a>
                    </div>
                  );
                })()}
              </article>
            ))}
          </div>
        )}
      </section>

      {/* Executed Search Queries */}
      {result.searchQueriesExecuted.length > 0 && (
        <section className="mt-10 pt-6 border-t border-slate-200">
          <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider">
            {t.report.queriesExecuted}
          </h3>
          <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs font-mono text-slate-600">
            {result.searchQueriesExecuted.map((q, i) => (
              <span key={i}>“{q}”</span>
            ))}
          </div>
        </section>
      )}
    </div>
  );
};
