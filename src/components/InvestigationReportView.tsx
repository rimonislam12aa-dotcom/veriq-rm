import React, { useState } from 'react';
import { TRANSLATIONS } from '../i18n/translations';
import { apiUrl, parseJsonResponse } from '../utils/api';
import { encodeShareableReport, formatReportAsMarkdown } from '../utils/storage';
import { toSafeExternalUrl } from '../utils/url';
import { EvidenceMapView } from './EvidenceMapView';
import { InvestigationAssistant } from './InvestigationAssistant';
import type {
  AssessmentLabel,
  InvestigationReport,
  Language,
  VerifiedSource,
} from '../types/veriq';

interface InvestigationReportViewProps {
  uiLanguage: Language;
  report: InvestigationReport;
  showFollowups?: boolean;
  onBack: () => void;
  onReportUpdated: (updated: InvestigationReport) => void;
  onFollowupQuery?: (q: string) => void;
}

function getVerdictClass(assessment: AssessmentLabel): string {
  switch (assessment) {
    case 'Strongly Supported':
    case 'Partially Supported':
      return 'supported';
    case 'Contradicted by Available Evidence':
      return 'refuted';
    case 'Mixed Evidence':
      return 'mixed';
    default:
      return '';
  }
}

function extractHost(url: string, fallback: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return fallback;
  }
}

export const InvestigationReportView: React.FC<InvestigationReportViewProps> = ({
  uiLanguage,
  report,
  showFollowups = true,
  onReportUpdated,
  onFollowupQuery,
}) => {
  const t = TRANSLATIONS[uiLanguage];
  const reportT = TRANSLATIONS[report.reportLanguage];
  const isBn = uiLanguage === 'bn';

  const [expandedSourceIds, setExpandedSourceIds] = useState<Set<string>>(() => new Set());
  const [highlightedSourceIds, setHighlightedSourceIds] = useState<string[]>([]);
  const [showDetails, setShowDetails] = useState(false);
  const [isTranslating, setIsTranslating] = useState(false);
  const [translateError, setTranslateError] = useState<string | null>(null);
  const [copiedState, setCopiedState] = useState<'idle' | 'copied'>('idle');
  const [shareState, setShareState] = useState<'idle' | 'copied' | 'too_large'>('idle');

  const toggleSourceCard = (id: string) => {
    setExpandedSourceIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleHighlightSources = (sourceIds: string[]) => {
    setHighlightedSourceIds(sourceIds);
    setExpandedSourceIds((prev) => {
      const next = new Set(prev);
      sourceIds.forEach((id) => next.add(id));
      return next;
    });
    const firstId = sourceIds[0];
    if (firstId) {
      const el = document.getElementById(`veriq-source-${firstId}`);
      el?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  };

  const handleTranslateReport = async () => {
    const targetLang: Language = report.reportLanguage === 'bn' ? 'en' : 'bn';
    setIsTranslating(true);
    setTranslateError(null);
    try {
      const res = await fetch(apiUrl('/api/investigate/translate'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report, targetLanguage: targetLang, uiLanguage }),
      });
      const translated = await parseJsonResponse<InvestigationReport>(res, uiLanguage);
      onReportUpdated(translated);
    } catch (err) {
      setTranslateError(err instanceof Error ? err.message : 'Translation failed');
    } finally {
      setIsTranslating(false);
    }
  };

  const handleCopyReport = async () => {
    const markdown = formatReportAsMarkdown(report);
    try {
      await navigator.clipboard.writeText(markdown);
      setCopiedState('copied');
      setTimeout(() => setCopiedState('idle'), 2500);
    } catch {
      // Ignore clipboard failure
    }
  };

  const handleShareReport = async () => {
    const shareUrl = encodeShareableReport(report);
    if (!shareUrl) {
      setShareState('too_large');
      setTimeout(() => setShareState('idle'), 3500);
      return;
    }
    try {
      window.history.replaceState(null, '', shareUrl);
      await navigator.clipboard.writeText(shareUrl);
    } catch {
      window.history.replaceState(null, '', shareUrl);
    }
    setShareState('copied');
    setTimeout(() => setShareState('idle'), 2500);
  };

  const allSources = report.sections.sourceAnalysis ?? [];
  const supportingSources = allSources.filter((s) => s.evidenceRole === 'supporting' && toSafeExternalUrl(s.url));
  const opposingSources = allSources.filter((s) => s.evidenceRole === 'contradicting' && toSafeExternalUrl(s.url));
  const contextSources = allSources.filter(
    (s) => (s.evidenceRole === 'context' || s.evidenceRole === 'mixed') && toSafeExternalUrl(s.url)
  );
  const unmatchedSources = allSources.filter((s) => !toSafeExternalUrl(s.url));

  const renderSourceCard = (src: VerifiedSource, stanceClass?: 'supports' | 'against' | 'context') => {
    const safeUrl = toSafeExternalUrl(src.url);
    const host = safeUrl ? extractHost(safeUrl, src.domain) : src.domain;
    const isFull = expandedSourceIds.has(src.id);
    const isHighlighted = highlightedSourceIds.includes(src.id);

    const stanceLabel =
      stanceClass === 'supports'
        ? isBn
          ? 'পক্ষে'
          : 'Supports'
        : stanceClass === 'against'
          ? isBn
            ? 'বিপক্ষে'
            : 'Against'
          : isBn
            ? 'প্রসঙ্গ'
            : 'Context';

    return (
      <article
        key={src.id}
        id={`veriq-source-${src.id}`}
        className={`veriq-card${isFull ? ' full' : ''}${isHighlighted ? ' highlighted' : ''}`}
        onClick={(e) => {
          if ((e.target as HTMLElement).closest('a')) return;
          toggleSourceCard(src.id);
        }}
      >
        <div className="veriq-card-body">
          {safeUrl && (
            <span className={`veriq-stance${stanceClass === 'supports' ? ' supports' : stanceClass === 'against' ? ' against' : ''}`}>
              {stanceLabel}
            </span>
          )}
          <h3>{src.originalTitle}</h3>
          <p>{src.relevantFinding}</p>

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
              [{src.id}] {t.categories[src.category] ?? src.category}
              {src.publicationDate ? ` · ${src.publicationDate}` : ''}
            </div>
            {src.authorityAssessment && <div>{src.authorityAssessment}</div>}
            {src.methodologyNote && <div>{src.methodologyNote}</div>}
            {src.doi && <div>DOI: {src.doi}</div>}
            {src.verificationStatus && (
              <div>{t.verificationStatuses[src.verificationStatus]}</div>
            )}
            {src.contentAccessLevel && (
              <div>{t.accessLevels[src.contentAccessLevel]}</div>
            )}
            {src.limitations && src.limitations.length > 0 && (
              <div>{src.limitations.join(' · ')}</div>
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
  };

  const verdictClass = getVerdictClass(report.assessment);
  const assessmentText = reportT.assessments[report.assessment] ?? report.assessment;
  const unresolvedFollowups = (report.sections.evidenceAssessment?.unresolvedQuestions ?? []).slice(0, 3);

  return (
    <section className="veriq-turn">
      <div className="veriq-q">{report.query}</div>

      <div className={`veriq-verdict${verdictClass ? ` ${verdictClass}` : ''}`}>
        <h3>{assessmentText}</h3>
        {report.assessmentRationale && <p>{report.assessmentRationale}</p>}
      </div>

      <p className="veriq-summary">{report.sections.directAnswer}</p>

      {/* Supporting evidence source cards */}
      <h4 className="veriq-side supports">
        {isBn ? 'পক্ষের প্রমাণ' : 'Supporting evidence'} (
        {supportingSources.length.toLocaleString(isBn ? 'bn-BD' : 'en')})
      </h4>
      {supportingSources.length > 0 ? (
        supportingSources.map((src) => renderSourceCard(src, 'supports'))
      ) : (
        <p className="veriq-none">
          {isBn
            ? 'এই সার্চে পক্ষের কোনো মেলানো সূত্র পাওয়া যায়নি।'
            : 'This search matched no supporting source.'}
        </p>
      )}

      {/* Opposing evidence source cards */}
      <h4 className="veriq-side against">
        {isBn ? 'বিপক্ষের যুক্তি ও ভিন্ন মত' : 'Opposing arguments and views'} (
        {opposingSources.length.toLocaleString(isBn ? 'bn-BD' : 'en')})
      </h4>
      {opposingSources.length > 0 ? (
        opposingSources.map((src) => renderSourceCard(src, 'against'))
      ) : (
        <p className="veriq-none">
          {isBn
            ? 'এই উত্তরে বিপক্ষের কোনো যুক্তি পাওয়া যায়নি। এর মানে এই নয় যে ভিন্ন মত নেই।'
            : 'This answer returned no opposing argument. That does not mean none exists.'}
        </p>
      )}

      {/* Context / mixed source cards */}
      {contextSources.length > 0 && (
        <>
          <h4 className="veriq-side">
            {isBn ? 'প্রাসঙ্গিক তথ্য' : 'Context'} (
            {contextSources.length.toLocaleString(isBn ? 'bn-BD' : 'en')})
          </h4>
          {contextSources.map((src) => renderSourceCard(src, 'context'))}
        </>
      )}

      {/* Unmatched sources without safe external URL */}
      {unmatchedSources.length > 0 && (
        <>
          <h4 className="veriq-side unmatched">
            {isBn ? 'সূত্র মেলানো যায়নি' : 'Without a matched source'} (
            {unmatchedSources.length.toLocaleString(isBn ? 'bn-BD' : 'en')})
          </h4>
          {unmatchedSources.map((src) => renderSourceCard(src, 'context'))}
        </>
      )}

      <p className="veriq-note">
        {isBn
          ? 'প্রতিটি সূত্র খুলে মিলিয়ে দেখুন, কার্ডের কথাটি সেখানে আছে কি না।'
          : 'Open each source and confirm that it says what the card says.'}
      </p>

      {/* Follow-up question chips */}
      {showFollowups && unresolvedFollowups.length > 0 && onFollowupQuery && (
        <div className="veriq-follow">
          {unresolvedFollowups.map((q, idx) => (
            <button
              key={idx}
              type="button"
              className="veriq-fchip"
              onClick={() => onFollowupQuery(q)}
            >
              {q}
            </button>
          ))}
        </div>
      )}

      {/* Expandable full report details (preserves 100% of backend data & actions) */}
      <button
        type="button"
        className="veriq-details-toggle"
        aria-expanded={showDetails}
        onClick={() => setShowDetails((prev) => !prev)}
      >
        <span>
          {isBn
            ? 'বিস্তারিত দেখুন (প্রমাণ, ম্যাপ, সহকারী ও শেয়ার)'
            : 'View full details (evidence, map, assistant & share)'}
        </span>
        <span>{showDetails ? '−' : '+'}</span>
      </button>

      {showDetails && (
        <div style={{ marginTop: 10 }}>
          {/* Report action pills */}
          <div className="veriq-action-row">
            <button
              type="button"
              className="veriq-action-btn"
              disabled={isTranslating}
              onClick={handleTranslateReport}
            >
              {isTranslating
                ? t.report.translating
                : report.reportLanguage === 'bn'
                  ? 'Read in English'
                  : 'বাংলায় পড়ুন'}
            </button>
            <button
              type="button"
              className="veriq-action-btn"
              onClick={handleCopyReport}
            >
              {copiedState === 'copied' ? t.report.copied : t.report.copyReport}
            </button>
            <button
              type="button"
              className="veriq-action-btn"
              onClick={handleShareReport}
            >
              {shareState === 'copied'
                ? t.report.linkCopied
                : shareState === 'too_large'
                  ? t.report.shareTooLarge
                  : t.report.shareReport}
            </button>
          </div>

          {translateError && (
            <div className="veriq-err" style={{ marginTop: 10 }}>
              {translateError}
            </div>
          )}

          {/* Supporting & contradicting claim items */}
          {report.sections.supportingEvidence.length > 0 && (
            <div className="veriq-more">
              <h4 style={{ color: '#8fc99a' }}>{t.report.sectionB}</h4>
              <div style={{ marginTop: 8, display: 'grid', gap: 10 }}>
                {report.sections.supportingEvidence.map((item) => (
                  <div key={item.id} style={{ fontSize: 13.5, lineHeight: 1.55 }}>
                    <strong style={{ color: '#d9e0e4' }}>{item.claim}</strong>
                    <div style={{ color: '#bcc7cd', marginTop: 2 }}>{item.sourceFinding}</div>
                    <div style={{ color: '#9daab2', marginTop: 2 }}>{item.interpretation}</div>
                    {item.sourceIds.length > 0 && (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 4 }}>
                        {item.sourceIds.map((sid) => (
                          <button
                            key={sid}
                            type="button"
                            className="veriq-action-btn"
                            style={{ minHeight: 26, padding: '1px 8px', fontSize: 11.5 }}
                            onClick={() => handleHighlightSources([sid])}
                          >
                            {sid}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {report.sections.contradictingEvidence.length > 0 && (
            <div className="veriq-more">
              <h4 style={{ color: '#e5a3a3' }}>{t.report.sectionC}</h4>
              <div style={{ marginTop: 8, display: 'grid', gap: 10 }}>
                {report.sections.contradictingEvidence.map((item) => (
                  <div key={item.id} style={{ fontSize: 13.5, lineHeight: 1.55 }}>
                    <strong style={{ color: '#d9e0e4' }}>{item.claim}</strong>
                    <div style={{ color: '#bcc7cd', marginTop: 2 }}>{item.sourceFinding}</div>
                    <div style={{ color: '#9daab2', marginTop: 2 }}>{item.interpretation}</div>
                    {item.sourceIds.length > 0 && (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 4 }}>
                        {item.sourceIds.map((sid) => (
                          <button
                            key={sid}
                            type="button"
                            className="veriq-action-btn"
                            style={{ minHeight: 26, padding: '1px 8px', fontSize: 11.5 }}
                            onClick={() => handleHighlightSources([sid])}
                          >
                            {sid}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Evidence Assessment & Final Assessment */}
          <div className="veriq-more">
            <h4>{t.report.sectionE}</h4>
            <div style={{ marginTop: 8, display: 'grid', gap: 6, fontSize: 13.5, color: '#bcc7cd', lineHeight: 1.6 }}>
              <div><strong>{t.report.strengthLabel}:</strong> {report.sections.evidenceAssessment.strength}</div>
              <div><strong>{t.report.limitationsLabel}:</strong> {report.sections.evidenceAssessment.limitations}</div>
              <div><strong>{t.report.independenceLabel}:</strong> {report.sections.evidenceAssessment.sourceIndependence}</div>
              <div><strong>{t.report.agreementLabel}:</strong> {report.sections.evidenceAssessment.agreementAndDisagreement}</div>
              {report.sections.finalAssessment && (
                <div style={{ marginTop: 6, paddingTop: 6, borderTop: '1px solid #2c383f', color: '#d9e0e4' }}>
                  <strong>{t.report.sectionF}:</strong> {report.sections.finalAssessment}
                </div>
              )}
            </div>
          </div>

          {/* Evidence Map */}
          <EvidenceMapView
            uiLanguage={uiLanguage}
            evidenceMap={report.evidenceMap}
            onSelectSourceIds={handleHighlightSources}
          />

          {/* Follow-up Assistant (/api/assistant) */}
          <InvestigationAssistant
            uiLanguage={uiLanguage}
            report={report}
            onHighlightSources={handleHighlightSources}
          />

          {/* Process trace & metadata */}
          <div className="veriq-more">
            <h4>{isBn ? 'তদন্তের ধাপ ও মেটাডেটা' : 'Investigation trace & metadata'}</h4>
            <div style={{ marginTop: 8, fontSize: 12.5, color: '#9daab2', display: 'grid', gap: 6 }}>
              {report.evidenceClassification && (
                <div>
                  <strong>{isBn ? 'প্রমাণের ধরন:' : 'Classification:'}</strong>{' '}
                  {report.evidenceClassification}
                </div>
              )}
              <div>
                <strong>{t.report.detectedLangLabel}:</strong>{' '}
                {report.detectedLanguage === 'bn' ? t.report.banglaName : t.report.englishName} ·{' '}
                {new Date(report.createdAt).toLocaleString()}
              </div>
              {report.processTrace.map((step) => (
                <div key={step.step}>
                  <strong>{step.step}. {step.title}:</strong> {step.summary}
                </div>
              ))}
              {report.searchQueriesExecuted.length > 0 && (
                <div style={{ marginTop: 4 }}>
                  <strong>{t.report.queriesExecuted}:</strong>{' '}
                  {report.searchQueriesExecuted.map((q) => `“${q}”`).join(', ')}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
