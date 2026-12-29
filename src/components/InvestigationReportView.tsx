import React, { useState } from 'react';
import { TRANSLATIONS } from '../i18n/translations';
import {
  isDuplicateOrRestatement,
  splitIntoParagraphs,
} from '../utils/answerPresentation';
import { encodeShareableReport, formatReportAsMarkdown } from '../utils/storage';
import { toSafeExternalUrl } from '../utils/url';
import {
  mapReportToPresentationModel,
  translateVeriqReport,
  type SourceSheetItem,
} from '../utils/veriqAdapter';
import { EvidenceMapView } from './EvidenceMapView';
import { InvestigationAssistant } from './InvestigationAssistant';
import type {
  AssessmentLabel,
  EvidenceItem,
  InvestigationReport,
  Language,
  VerifiedSource,
} from '../types/veriq';

interface InvestigationReportViewProps {
  uiLanguage: Language;
  report: InvestigationReport;
  showFollowups?: boolean;
  hideQueryBubble?: boolean;
  onBack: () => void;
  onReportUpdated: (updated: InvestigationReport) => void;
  onFollowupQuery?: (q: string) => void;
  onCheckAgain?: (q: string) => void;
  onOpenSourcesSheet?: (cited: SourceSheetItem[], more: SourceSheetItem[]) => void;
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
  hideQueryBubble = false,
  onReportUpdated,
  onFollowupQuery,
  onCheckAgain,
  onOpenSourcesSheet,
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
      const el = document.getElementById(`veriq-source-${report.id}-${firstId}`);
      el?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  };

  const handleTranslateReport = async () => {
    const targetLang: Language = report.reportLanguage === 'bn' ? 'en' : 'bn';
    setIsTranslating(true);
    setTranslateError(null);
    try {
      const translated = await translateVeriqReport({
        report,
        targetLanguage: targetLang,
        uiLanguage,
      });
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

  const presentation = mapReportToPresentationModel(report);
  const {
    supportingSources,
    opposingSources,
    contextSources,
    unmatchedSources,
    citedSources,
    moreSources,
    uniqueHosts,
    evidenceIntelligence,
    isInsufficientEvidence,
    insufficientReasonCode,
    totalSourceCount: totalSources,
  } = presentation;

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
        id={`veriq-source-${report.id}-${src.id}`}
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

  const renderEvidencePoints = (items: EvidenceItem[]) => (
    <ul className="veriq-evidence-list">
      {items.map((item) => {
        const showFinding =
          item.sourceFinding &&
          !isDuplicateOrRestatement(item.sourceFinding, item.claim, 0.85);
        const showInterpretation =
          item.interpretation &&
          !isDuplicateOrRestatement(item.interpretation, item.sourceFinding, 0.85) &&
          !isDuplicateOrRestatement(item.interpretation, item.claim, 0.85);
        return (
          <li key={item.id}>
            <div className="veriq-evidence-claim">{item.claim}</div>
            {showFinding && <div className="veriq-evidence-detail">{item.sourceFinding}</div>}
            {showInterpretation && (
              <div className="veriq-evidence-note">{item.interpretation}</div>
            )}
            {item.sourceIds.length > 0 && (
              <div className="veriq-cite-row">
                {item.sourceIds.map((sid) => (
                  <button
                    key={sid}
                    type="button"
                    className="veriq-cite-chip"
                    onClick={() => handleHighlightSources([sid])}
                  >
                    {sid}
                  </button>
                ))}
              </div>
            )}
          </li>
        );
      })}
    </ul>
  );

  const verdictClass = getVerdictClass(report.assessment);
  const assessmentText = reportT.assessments[report.assessment] ?? report.assessment;
  const directAnswer = report.sections.directAnswer?.trim() || '';
  const rationale = report.assessmentRationale?.trim() || '';

  // Deduplicate: show rationale inside verdict bar only when it adds new detail beyond directAnswer
  const showDistinctRationale =
    Boolean(rationale) && !isDuplicateOrRestatement(rationale, directAnswer, 0.72);

  // Deduplicate: show finalAssessment inside details only when it adds detail beyond directAnswer/rationale
  const finalAssessment = report.sections.finalAssessment?.trim() || '';
  const showDistinctFinalAssessment =
    Boolean(finalAssessment) &&
    !isDuplicateOrRestatement(finalAssessment, directAnswer, 0.75) &&
    !isDuplicateOrRestatement(finalAssessment, rationale, 0.75);

  const answerParagraphs = splitIntoParagraphs(directAnswer);
  const limitationsText = report.sections.evidenceAssessment?.limitations?.trim() || '';
  const showLimitations =
    Boolean(limitationsText) && !isDuplicateOrRestatement(limitationsText, directAnswer, 0.8);

  const unresolvedFollowups = (report.sections.evidenceAssessment?.unresolvedQuestions ?? []).slice(0, 3);
  const loc = isBn ? 'bn-BD' : 'en-GB';
  const totalSheetSources = citedSources.length + moreSources.length;

  const insufficientCopy =
    insufficientReasonCode === 'zero_sources'
      ? isBn
        ? 'এই অনুসন্ধানে কোনো যাচাইকৃত বহিঃস্থ সূত্র পাওয়া যায়নি। সিদ্ধান্ত নেওয়ার আগে আবার যাচাই করুন।'
        : 'No verified external source was returned for this query. Re-check before drawing conclusions.'
      : isBn
        ? 'এই দাবির পক্ষে এখনো পর্যাপ্ত স্বাধীন প্রমাণ পাওয়া যায়নি। তাই একে নিশ্চিত বা প্রমাণিত হিসেবে ধরা হচ্ছে না।'
        : 'Sufficient independent evidence is not yet available to confirm this claim.';

  const checkedAtText = (() => {
    try {
      return new Date(report.createdAt).toLocaleString(loc, {
        dateStyle: 'medium',
        timeStyle: 'short',
      });
    } catch {
      return '';
    }
  })();

  return (
    <section className="veriq-turn veriq-answer">
      {!hideQueryBubble && <div className="veriq-q">{report.query}</div>}

      {/* 1. Crisp VERIQ (4).html monochrome verdict card */}
      <div className={`veriq-verdict has${verdictClass ? ` ${verdictClass}` : ''}`}>
        <div className="veriq-vrow">
          <span className="veriq-vicon" aria-hidden="true">
            {verdictClass === 'supported' ? '✓' : verdictClass === 'refuted' ? '✕' : '?'}
          </span>
          <div>
            <small>{isBn ? 'যাচাইয়ের ফল' : 'Fact-check result'}</small>
            <h3>{assessmentText}</h3>
            {report.evidenceClassification && (
              <span className="veriq-verdict-meta">{report.evidenceClassification}</span>
            )}
          </div>
        </div>
        {showDistinctRationale && <p className="veriq-headline">{rationale}</p>}
        {checkedAtText && (
          <div className="veriq-trust">
            {isBn ? 'যাচাই করা হয়েছে: ' : 'Checked: '}
            {checkedAtText}
          </div>
        )}
      </div>

      {/* Honest insufficient-evidence banner (never overstate unsupported claims) */}
      {isInsufficientEvidence && (
        <div className="veriq-insufficient-box" role="note">
          <strong>
            {isBn ? 'অপর্যাপ্ত প্রমাণ / অনিশ্চিত' : 'Insufficient evidence / unclear'}
          </strong>
          <p>{insufficientCopy}</p>
        </div>
      )}

      {/* Real backend Evidence Intelligence structural metadata (NOT calibrated probability) */}
      {evidenceIntelligence && (
        <div className="veriq-intel-strip" role="note">
          <div className="veriq-intel-row">
            <span>
              {isBn ? 'স্বাধীন উৎস গুচ্ছ:' : 'Independent clusters:'}{' '}
              <strong>{evidenceIntelligence.independentClusterCount.toLocaleString(loc)}</strong>
            </span>
            <span>
              {isBn ? 'পক্ষে:' : 'For:'}{' '}
              <strong>{evidenceIntelligence.supportingIndependentCount.toLocaleString(loc)}</strong>
            </span>
            <span>
              {isBn ? 'বিপক্ষে:' : 'Against:'}{' '}
              <strong>{evidenceIntelligence.contradictingIndependentCount.toLocaleString(loc)}</strong>
            </span>
            {evidenceIntelligence.rejectedCitationCount > 0 && (
              <span>
                {isBn ? 'বাদ দেওয়া উদ্ধৃতি:' : 'Rejected citations:'}{' '}
                <strong>{evidenceIntelligence.rejectedCitationCount.toLocaleString(loc)}</strong>
              </span>
            )}
          </div>
          {evidenceIntelligence.fallbackUsed && (
            <div className="veriq-intel-warn">
              {isBn
                ? 'সতর্কতা: আংশিক বা ফলব্যাক বিশ্লেষণ ব্যবহৃত হয়েছে।'
                : 'Notice: Fallback analysis path was used for this report.'}
            </div>
          )}
          <div className="veriq-intel-disclaimer">
            {isBn
              ? 'এটি গঠনমূলক উৎস নির্দেশক, কোনো পরিসংখ্যানগত নিশ্চয়তা শতকরা হার নয়।'
              : 'Structural source indicators only — not a statistically calibrated probability.'}
          </div>
        </div>
      )}

      {/* 2. Open conversational answer prose (flows naturally like ChatGPT/Gemini) */}
      {answerParagraphs.length > 0 && (
        <div className="veriq-prose">
          {answerParagraphs.map((para, idx) => (
            <p key={idx}>{para}</p>
          ))}
        </div>
      )}

      {/* 3. Supporting & contradicting evidence as clean scannable prose lists */}
      {report.sections.supportingEvidence.length > 0 && (
        <div className="veriq-answer-section">
          <h4 className="veriq-section-head supports">
            {isBn ? 'পক্ষের মূল প্রমাণ' : 'Supporting evidence'}
          </h4>
          {renderEvidencePoints(report.sections.supportingEvidence)}
        </div>
      )}

      {report.sections.contradictingEvidence.length > 0 && (
        <div className="veriq-answer-section">
          <h4 className="veriq-section-head against">
            {isBn ? 'ভিন্ন মত ও বিপরীত প্রমাণ' : 'Contradicting evidence'}
          </h4>
          {renderEvidencePoints(report.sections.contradictingEvidence)}
        </div>
      )}

      {/* 4. Compact limitations & uncertainty note */}
      {showLimitations && (
        <div className="veriq-limit-note">
          <strong>{isBn ? 'সীমাবদ্ধতা ও অনিশ্চয়তা:' : 'Limitations & uncertainty:'}</strong>{' '}
          {limitationsText}
        </div>
      )}

      {/* 5. Evidence Sources — strictly preserved boxed glowing source cards */}
      {totalSources > 0 && (
        <div className="veriq-answer-section">
          <h4 className="veriq-section-head sources">
            {isBn ? 'যাচাইকৃত সূত্রসমূহ' : 'Evidence sources'} (
            {totalSources.toLocaleString(isBn ? 'bn-BD' : 'en')})
          </h4>

          {supportingSources.length > 0 && (
            <>
              <div className="veriq-side supports">
                {isBn ? 'পক্ষে' : 'Supporting'} ({supportingSources.length.toLocaleString(isBn ? 'bn-BD' : 'en')})
              </div>
              {supportingSources.map((src) => renderSourceCard(src, 'supports'))}
            </>
          )}

          {opposingSources.length > 0 && (
            <>
              <div className="veriq-side against">
                {isBn ? 'বিপক্ষে' : 'Opposing'} ({opposingSources.length.toLocaleString(isBn ? 'bn-BD' : 'en')})
              </div>
              {opposingSources.map((src) => renderSourceCard(src, 'against'))}
            </>
          )}

          {contextSources.length > 0 && (
            <>
              <div className="veriq-side">
                {isBn ? 'প্রসঙ্গ' : 'Context'} ({contextSources.length.toLocaleString(isBn ? 'bn-BD' : 'en')})
              </div>
              {contextSources.map((src) => renderSourceCard(src, 'context'))}
            </>
          )}

          {unmatchedSources.length > 0 && (
            <>
              <div className="veriq-side unmatched">
                {isBn ? 'সূত্র মেলানো যায়নি' : 'Without a matched source'} (
                {unmatchedSources.length.toLocaleString(isBn ? 'bn-BD' : 'en')})
              </div>
              {unmatchedSources.map((src) => renderSourceCard(src, 'context'))}
            </>
          )}
        </div>
      )}

      {totalSources === 0 && (
        <p className="veriq-none" style={{ marginTop: 12 }}>
          {isBn
            ? 'এই অনুসন্ধানে কোনো মেলানো সূত্র পাওয়া যায়নি।'
            : 'No matched external source was found for this query.'}
        </p>
      )}

      {/* VERIQ (4).html stacked source-count pill opening slide-up SourcesBottomSheet */}
      {totalSheetSources > 0 && onOpenSourcesSheet && (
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
            {totalSheetSources.toLocaleString(loc)}
            {isBn ? 'টি সূত্র' : totalSheetSources === 1 ? ' source' : ' sources'}
          </span>
        </button>
      )}

      <button
        type="button"
        className="veriq-copyone"
        onClick={handleCopyReport}
      >
        {copiedState === 'copied'
          ? isBn
            ? 'উত্তর কপি হয়েছে।'
            : 'Answer copied.'
          : isBn
            ? 'উত্তর কপি করুন'
            : 'Copy this answer'}
      </button>

      {onCheckAgain && (
        <button
          type="button"
          className="veriq-copyone veriq-check-again-full"
          onClick={() => onCheckAgain(report.query)}
        >
          {isBn ? 'আবার যাচাই করুন' : 'Check again'}
        </button>
      )}

      <details className="veriq-how">
        <summary>{isBn ? 'VERIQ কীভাবে যাচাই করে?' : 'How does VERIQ check?'}</summary>
        <ul>
          <li>
            {isBn
              ? 'AI ওয়েবে সার্চ করে দাবির পক্ষে ও বিপক্ষে তথ্য খোঁজে।'
              : 'Evidence is searched for and against the claim across verified sources.'}
          </li>
          <li>
            {isBn
              ? 'শুধু সার্চে পাওয়া আসল পেজকেই সূত্র হিসেবে লিংক করা হয়।'
              : 'Only pages returned by the search are linked as sources.'}
          </li>
          <li>
            {isBn
              ? 'AI ভুল করতে পারে, তাই গুরুত্বপূর্ণ বিষয়ে সূত্র খুলে দেখুন।'
              : 'AI can be wrong, so open the sources for anything important.'}
          </li>
        </ul>
      </details>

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

      {/* Expandable full report details (preserves Evidence Map, Assistant, Trace, Translate, Copy & Share) */}
      <button
        type="button"
        className="veriq-details-toggle"
        aria-expanded={showDetails}
        onClick={() => setShowDetails((prev) => !prev)}
      >
        <span>
          {isBn
            ? 'বিস্তারিত দেখুন (ম্যাপ, মূল্যায়ন, সহকারী ও শেয়ার)'
            : 'View full details (map, assessment, assistant & share)'}
        </span>
        <span>{showDetails ? '−' : '+'}</span>
      </button>

      {showDetails && (
        <div style={{ marginTop: 10 }}>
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

          {/* Evidence Assessment (only non-duplicated fields) */}
          <div className="veriq-more">
            <h4>{t.report.sectionE}</h4>
            <div style={{ marginTop: 8, display: 'grid', gap: 6, fontSize: 13.5, color: 'rgba(255,255,255,0.85)', lineHeight: 1.6 }}>
              <div><strong>{t.report.strengthLabel}:</strong> {report.sections.evidenceAssessment.strength}</div>
              <div><strong>{t.report.independenceLabel}:</strong> {report.sections.evidenceAssessment.sourceIndependence}</div>
              <div><strong>{t.report.agreementLabel}:</strong> {report.sections.evidenceAssessment.agreementAndDisagreement}</div>
              {showDistinctFinalAssessment && (
                <div style={{ marginTop: 6, paddingTop: 6, borderTop: '1px solid rgba(255,255,255,0.22)', color: '#fff' }}>
                  <strong>{t.report.sectionF}:</strong> {finalAssessment}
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
            <div style={{ marginTop: 8, fontSize: 12.5, color: '#9a9a9a', display: 'grid', gap: 6 }}>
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
