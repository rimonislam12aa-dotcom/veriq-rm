import React, { useState } from 'react';
import { TRANSLATIONS } from '../i18n/translations';
import {
  deduplicateTakeaways,
  splitIntoParagraphs,
} from '../utils/answerPresentation';
import { toSafeExternalUrl } from '../utils/url';
import {
  mapSearchToPresentationModel,
  type SourceSheetItem,
} from '../utils/veriqAdapter';
import type { Language, WebSearchResponse } from '../types/veriq';

interface SearchResultsViewProps {
  uiLanguage: Language;
  result: WebSearchResponse;
  hideQueryBubble?: boolean;
  onBack: () => void;
  onUpgradeToInvestigation: (query: string) => void;
  onCheckAgain?: (query: string) => void;
  onOpenSourcesSheet?: (cited: SourceSheetItem[], more: SourceSheetItem[]) => void;
}

function extractHost(url: string, fallback: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return fallback;
  }
}

export const SearchResultsView: React.FC<SearchResultsViewProps> = ({
  uiLanguage,
  result,
  hideQueryBubble = false,
  onUpgradeToInvestigation,
  onCheckAgain,
  onOpenSourcesSheet,
}) => {
  const t = TRANSLATIONS[uiLanguage];
  const isBn = uiLanguage === 'bn';
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [showDetails, setShowDetails] = useState(false);
  const [copied, setCopied] = useState(false);

  const handleCopySearch = async () => {
    const links = result.sources
      .map((s) => toSafeExternalUrl(s.url))
      .filter((u): u is string => Boolean(u));
    const text = [
      result.query,
      result.overview,
      ...result.keyTakeaways.map((k) => `• ${k}`),
      ...links,
    ]
      .filter(Boolean)
      .join('\n');
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    } catch {
      // ignore clipboard errors
    }
  };

  const toggleCard = (id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const overviewParagraphs = splitIntoParagraphs(result.overview);
  const uniqueTakeaways = deduplicateTakeaways(result.overview, result.keyTakeaways);
  const presentation = mapSearchToPresentationModel(result);
  const { sources, citedSources, moreSources, uniqueHosts } = presentation;
  const loc = isBn ? 'bn-BD' : 'en-GB';

  return (
    <section className="veriq-turn veriq-answer">
      {!hideQueryBubble && <div className="veriq-q">{result.query}</div>}

      {/* Open conversational search overview */}
      {overviewParagraphs.length > 0 && (
        <div className="veriq-prose">
          {overviewParagraphs.map((para, idx) => (
            <p key={idx}>{para}</p>
          ))}
        </div>
      )}

      {/* Deduplicated key takeaways rendered cleanly without a redundant border box */}
      {uniqueTakeaways.length > 0 && (
        <div className="veriq-answer-section">
          <h4 className="veriq-section-head">{t.searchView.takeawaysHeading}</h4>
          <ul className="veriq-evidence-list">
            {uniqueTakeaways.map((point, idx) => (
              <li key={idx}>
                <div className="veriq-evidence-detail">{point}</div>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Boxed glowing source-link cards preserved intact */}
      {sources.length > 0 ? (
        <div className="veriq-answer-section">
          <h4 className="veriq-section-head sources">
            {isBn ? 'সূত্রসমূহ' : 'Sources'} (
            {sources.length.toLocaleString(isBn ? 'bn-BD' : 'en')})
          </h4>
          {sources.map((src) => {
            const safeUrl = toSafeExternalUrl(src.url);
            const host = safeUrl ? extractHost(safeUrl, src.domain) : src.domain;
            const isFull = expandedIds.has(src.id);

            return (
              <article
                key={src.id}
                className={`veriq-card${isFull ? ' full' : ''}`}
                onClick={(e) => {
                  if ((e.target as HTMLElement).closest('a')) return;
                  toggleCard(src.id);
                }}
              >
                <div className="veriq-card-body">
                  <h3>{src.originalTitle}</h3>
                  {src.snippet && <p>{src.snippet}</p>}
                  {safeUrl ? (
                    <>
                      <small className="veriq-from">
                        {isBn ? 'সূত্র' : 'Source'}: {host}
                      </small>
                      <small className="veriq-from page">{src.publisher || src.domain}</small>
                    </>
                  ) : (
                    <small className="veriq-from missing">
                      {isBn ? 'যাচাই করা কোনো সূত্র পেজ পাওয়া যায়নি।' : 'No verified source page found.'}
                    </small>
                  )}

                  <div className="veriq-meta-extra">
                    <div>
                      {t.categories[src.category] ?? src.category}
                      {src.publicationDate ? ` · ${src.publicationDate}` : ''}
                    </div>
                    {src.relevanceNote && <div>{src.relevanceNote}</div>}
                    {src.doi && <div>DOI: {src.doi}</div>}
                    {src.verificationStatus && (
                      <div>{t.verificationStatuses[src.verificationStatus]}</div>
                    )}
                    {src.contentAccessLevel && (
                      <div>{t.accessLevels[src.contentAccessLevel]}</div>
                    )}
                  </div>
                </div>

                {safeUrl && (
                  <a
                    className="veriq-cite"
                    href={safeUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    title={host}
                    aria-label={`${isBn ? 'সূত্র' : 'Source'}: ${host}`}
                  >
                    <svg viewBox="0 0 24 24" aria-hidden="true">
                      <path d="M10 14a4 4 0 005.7 0l3-3a4 4 0 10-5.7-5.7l-1 1M14 10a4 4 0 00-5.7 0l-3 3A4 4 0 1011 18.7l1-1" />
                    </svg>
                  </a>
                )}
              </article>
            );
          })}
        </div>
      ) : (
        <p className="veriq-none" style={{ marginTop: 12 }}>
          {t.searchView.noSources}
        </p>
      )}

      {citedSources.length > 0 && onOpenSourcesSheet && (
        <button
          type="button"
          className="veriq-srcbtn"
          onClick={() => onOpenSourcesSheet(citedSources, moreSources)}
        >
          <span className="veriq-stack" aria-hidden="true">
            {uniqueHosts.slice(0, 3).map((host) => (
              <i key={host} className="veriq-fav">
                {host.charAt(0).toUpperCase()}
              </i>
            ))}
          </span>
          <span>
            {citedSources.length.toLocaleString(loc)}
            {isBn ? 'টি সূত্র' : citedSources.length === 1 ? ' source' : ' sources'}
          </span>
        </button>
      )}

      <p className="veriq-note">
        {isBn
          ? 'প্রতিটি সূত্র খুলে মিলিয়ে দেখুন, কার্ডের কথাটি সেখানে আছে কি না।'
          : 'Open each source and confirm that it says what the card says.'}
      </p>

      <button
        type="button"
        className="veriq-copyone"
        onClick={handleCopySearch}
      >
        {copied
          ? isBn
            ? 'উত্তর কপি হয়েছে।'
            : 'Answer copied.'
          : isBn
            ? 'উত্তর কপি করুন'
            : 'Copy this answer'}
      </button>

      <div className="veriq-action-row">
        <button
          type="button"
          className="veriq-action-btn"
          onClick={() => onUpgradeToInvestigation(result.query)}
        >
          {isBn ? 'গভীরভাবে যাচাই করুন' : t.report.runInvestigation}
        </button>
        {onCheckAgain && (
          <button
            type="button"
            className="veriq-action-btn"
            onClick={() => onCheckAgain(result.query)}
          >
            {isBn ? 'আবার সার্চ করুন' : 'Check again'}
          </button>
        )}
      </div>

      {result.searchQueriesExecuted.length > 0 && (
        <>
          <button
            type="button"
            className="veriq-details-toggle"
            aria-expanded={showDetails}
            onClick={() => setShowDetails((prev) => !prev)}
          >
            <span>{isBn ? 'বিস্তারিত তথ্য' : 'Details'}</span>
            <span>{showDetails ? '−' : '+'}</span>
          </button>
          {showDetails && (
            <div className="veriq-more">
              <h4>{t.report.queriesExecuted}</h4>
              <div style={{ marginTop: 8, fontSize: 12.5, color: 'rgba(255,255,255,0.85)', display: 'grid', gap: 4 }}>
                {result.searchQueriesExecuted.map((q, i) => (
                  <div key={i}>“{q}”</div>
                ))}
              </div>
              <p className="veriq-note" style={{ marginTop: 8 }}>
                {t.report.detectedLangLabel}:{' '}
                {result.detectedLanguage === 'bn' ? t.report.banglaName : t.report.englishName} ·{' '}
                {new Date(result.createdAt).toLocaleString()}
              </p>
            </div>
          )}
        </>
      )}
    </section>
  );
};
