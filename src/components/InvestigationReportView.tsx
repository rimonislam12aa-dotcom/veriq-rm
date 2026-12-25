import React, { useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  ExternalLink,
  HelpCircle,
  Languages,
  Scale,
  Share2,
  XCircle,
} from 'lucide-react';
import { TRANSLATIONS } from '../i18n/translations';
import { apiUrl, parseJsonResponse } from '../utils/api';
import { encodeShareableReport, formatReportAsMarkdown } from '../utils/storage';
import { toSafeExternalUrl } from '../utils/url';
import { EvidenceMapView } from './EvidenceMapView';
import { InvestigationAssistant } from './InvestigationAssistant';
import type { AssessmentLabel, InvestigationReport, Language } from '../types/veriq';

interface InvestigationReportViewProps {
  uiLanguage: Language;
  report: InvestigationReport;
  onBack: () => void;
  onReportUpdated: (updated: InvestigationReport) => void;
}

function getAssessmentDisplay(assessment: AssessmentLabel): {
  bg: string;
  border: string;
  iconColor: string;
  Icon: React.ComponentType<{ className?: string }>;
} {
  switch (assessment) {
    case 'Strongly Supported':
      return {
        bg: 'bg-[#16C7B7]/12',
        border: 'border-[#0D8A7E]',
        iconColor: 'text-[#0D8A7E]',
        Icon: CheckCircle2,
      };
    case 'Partially Supported':
      return {
        bg: 'bg-[#16C7B7]/8',
        border: 'border-[#16C7B7]',
        iconColor: 'text-[#0D8A7E]',
        Icon: CheckCircle2,
      };
    case 'Mixed Evidence':
      return {
        bg: 'bg-[#F5B942]/15',
        border: 'border-[#F5B942]',
        iconColor: 'text-[#9A6700]',
        Icon: Scale,
      };
    case 'Not Sufficiently Supported':
      return {
        bg: 'bg-[#F2F5F9]',
        border: 'border-slate-300',
        iconColor: 'text-slate-600',
        Icon: HelpCircle,
      };
    case 'Contradicted by Available Evidence':
      return {
        bg: 'bg-red-50',
        border: 'border-red-300',
        iconColor: 'text-red-700',
        Icon: XCircle,
      };
    default:
      return {
        bg: 'bg-[#F2F5F9]',
        border: 'border-slate-300',
        iconColor: 'text-slate-600',
        Icon: HelpCircle,
      };
  }
}

export const InvestigationReportView: React.FC<InvestigationReportViewProps> = ({
  uiLanguage,
  report,
  onBack,
  onReportUpdated,
}) => {
  const t = TRANSLATIONS[uiLanguage];
  const reportT = TRANSLATIONS[report.reportLanguage];

  const [selectedSourceIds, setSelectedSourceIds] = useState<string[]>([]);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null);
  const [isTranslating, setIsTranslating] = useState(false);
  const [translateError, setTranslateError] = useState<string | null>(null);
  const [copiedState, setCopiedState] = useState<'idle' | 'copied'>('idle');
  const [shareState, setShareState] = useState<'idle' | 'copied' | 'too_large'>('idle');
  const [showTrace, setShowTrace] = useState(false);

  const assessmentStyle = getAssessmentDisplay(report.assessment);
  const AssessmentIcon = assessmentStyle.Icon;

  const handleToggleEvidence = (evidenceId: string, sourceIds: string[]) => {
    if (selectedEvidenceId === evidenceId) {
      setSelectedEvidenceId(null);
      setSelectedSourceIds([]);
    } else {
      setSelectedEvidenceId(evidenceId);
      setSelectedSourceIds(sourceIds);
    }
  };

  const handleSelectSourceFromBadge = (sourceId: string) => {
    setSelectedSourceIds([sourceId]);
    const el = document.getElementById(`veriq-source-${sourceId}`);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'center' });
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
      // Fallback ignored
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
      setShareState('copied');
      setTimeout(() => setShareState('idle'), 2500);
    } catch {
      window.history.replaceState(null, '', shareUrl);
      setShareState('copied');
      setTimeout(() => setShareState('idle'), 2500);
    }
  };

  return (
    <article className="max-w-5xl mx-auto px-4 sm:px-6 py-8 sm:py-12 space-y-8">
      {/* Top Action Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-5 border-b border-slate-200">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-2 text-sm font-medium text-slate-600 hover:text-[#101B33] cursor-pointer min-h-[40px]"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>{t.report.backToHome}</span>
        </button>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={isTranslating}
            onClick={handleTranslateReport}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold text-[#101B33] bg-[#F2F5F9] hover:bg-slate-200 border border-slate-200 rounded-md transition-colors cursor-pointer disabled:opacity-50 min-h-[40px]"
          >
            <Languages className="w-4 h-4 text-[#0D8A7E]" />
            <span>
              {isTranslating
                ? t.report.translating
                : report.reportLanguage === 'bn'
                  ? 'Read report in English'
                  : 'বাংলায় প্রতিবেদন পড়ুন'}
            </span>
          </button>

          <button
            type="button"
            onClick={handleCopyReport}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold text-[#101B33] bg-white hover:bg-[#F2F5F9] border border-slate-200 rounded-md transition-colors cursor-pointer min-h-[40px]"
          >
            {copiedState === 'copied' ? (
              <Check className="w-4 h-4 text-[#0D8A7E]" />
            ) : (
              <Copy className="w-4 h-4" />
            )}
            <span>{copiedState === 'copied' ? t.report.copied : t.report.copyReport}</span>
          </button>

          <button
            type="button"
            onClick={handleShareReport}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold text-[#101B33] bg-white hover:bg-[#F2F5F9] border border-slate-200 rounded-md transition-colors cursor-pointer min-h-[40px]"
          >
            <Share2 className="w-4 h-4" />
            <span>
              {shareState === 'copied'
                ? t.report.linkCopied
                : shareState === 'too_large'
                  ? t.report.shareTooLarge
                  : t.report.shareReport}
            </span>
          </button>
        </div>
      </div>

      {translateError && (
        <div className="p-3 bg-red-50 border border-red-200 rounded-md text-xs text-red-800 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{translateError}</span>
        </div>
      )}

      {/* Report Title & Metadata Header */}
      <header>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 tabular-nums">
          <span className="font-semibold text-[#0D8A7E]">VERIQ EVIDENCE REPORT</span>
          <span aria-hidden="true">·</span>
          <span>
            {t.report.detectedLangLabel}:{' '}
            {report.detectedLanguage === 'bn' ? t.report.banglaName : t.report.englishName}
          </span>
          <span aria-hidden="true">·</span>
          <span>
            {report.sections.sourceAnalysis.length} {t.report.sourcesCountLabel}
          </span>
          <span aria-hidden="true">·</span>
          <span>{new Date(report.createdAt).toLocaleString()}</span>
        </div>

        <h1 className="mt-2 text-2xl sm:text-3xl font-bold text-[#101B33] leading-snug text-balance">
          {report.query}
        </h1>
      </header>

      {/* Qualitative Fact Verification Assessment Ledger */}
      <section
        aria-label="Qualitative Fact Verification Assessment"
        className={`p-5 sm:p-6 rounded-lg border ${assessmentStyle.bg} ${assessmentStyle.border}`}
      >
        <div className="flex items-start gap-3.5">
          <AssessmentIcon className={`w-6 h-6 shrink-0 mt-0.5 ${assessmentStyle.iconColor}`} />
          <div className="flex-1 min-w-0">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h2 className="text-lg sm:text-xl font-bold text-[#101B33]">
                {reportT.assessments[report.assessment]}
              </h2>
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-600">
                <span>{report.assessment}</span>
                {report.evidenceClassification && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="font-sans font-semibold text-[#0D8A7E]">
                      {reportT.evidenceClassifications[report.evidenceClassification]}
                    </span>
                  </>
                )}
              </div>
            </div>
            <p className="mt-2 text-sm sm:text-base text-[#101B33] leading-relaxed">
              {report.assessmentRationale}
            </p>
            <p className="mt-2.5 text-xs text-slate-600">{reportT.report.qualitativeNote}</p>

            {report.evidenceIntelligence && (
              <div
                aria-label="Evidence Intelligence Summary"
                className="mt-4 pt-3.5 border-t border-slate-300/60 space-y-2 text-xs text-slate-700"
              >
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span className="font-semibold text-[#101B33]">
                    {report.reportLanguage === 'bn'
                      ? 'প্রমাণ বিশ্লেষণ ফলাফল'
                      : 'Evidence Verification'}
                    :{' '}
                    <span className="font-mono text-[#0D8A7E]">
                      {report.evidenceIntelligence.verificationStatus}
                    </span>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">
                    {report.reportLanguage === 'bn'
                      ? `${report.evidenceIntelligence.independentClusterCount}টি স্বাধীন ক্লাস্টার / ${report.evidenceIntelligence.totalEvidenceCount}টি উৎস`
                      : `${report.evidenceIntelligence.independentClusterCount} independent cluster(s) / ${report.evidenceIntelligence.totalEvidenceCount} source(s)`}
                  </span>
                  {report.evidenceIntelligence.contradictionCount > 0 && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums text-red-700">
                        {report.evidenceIntelligence.contradictionCount}{' '}
                        {report.reportLanguage === 'bn' ? 'টি বিরোধ শনাক্ত' : 'contradiction(s)'}
                      </span>
                    </>
                  )}
                  {report.evidenceIntelligence.scopeDifferenceCount > 0 && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums text-[#9A6700]">
                        {report.evidenceIntelligence.scopeDifferenceCount}{' '}
                        {report.reportLanguage === 'bn'
                          ? 'টি প্রসঙ্গগত পার্থক্য'
                          : 'scope difference(s)'}
                      </span>
                    </>
                  )}
                  {report.evidenceIntelligence.rejectedCitationCount > 0 && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums text-slate-600">
                        {report.evidenceIntelligence.rejectedCitationCount}{' '}
                        {report.reportLanguage === 'bn'
                          ? 'টি অযাচাইকৃত উদ্ধৃতি বাতিল'
                          : 'ungrounded citation(s) rejected'}
                      </span>
                    </>
                  )}
                </div>

                {report.evidenceIntelligence.fallbackUsed && (
                  <p className="text-[#9A6700]">
                    {report.reportLanguage === 'bn'
                      ? 'AI প্রদানকারী অনুপলব্ধ থাকায় নির্ধারিত (deterministic) প্রমাণ বিশ্লেষণ ব্যবহার করা হয়েছে।'
                      : 'External AI synthesis was unavailable; deterministic Evidence Intelligence analysis was used.'}
                  </p>
                )}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Claim Breakdown & Executed Queries */}
      <section className="p-5 bg-[#F2F5F9] rounded-lg border border-slate-200 grid grid-cols-1 md:grid-cols-3 gap-5">
        <div>
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500">
            {reportT.report.mainClaimLabel}
          </h3>
          <p className="mt-1.5 text-sm text-[#101B33] leading-relaxed">
            {report.questionAnalysis.mainClaim}
          </p>
        </div>
        <div>
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500">
            {reportT.report.contextLabel}
          </h3>
          <p className="mt-1.5 text-sm text-[#101B33] leading-relaxed">
            {report.questionAnalysis.context}
          </p>
        </div>
        <div>
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500">
            {reportT.report.subtopicsLabel}
          </h3>
          <p className="mt-1.5 text-sm text-[#101B33] leading-relaxed">
            {report.questionAnalysis.subtopics.join(' · ')}
          </p>
        </div>
      </section>

      {/* SECTION A: DIRECT ANSWER */}
      <section className="p-6 bg-white rounded-lg border border-slate-200">
        <h2 className="text-xs font-bold uppercase tracking-wider text-[#0D8A7E]">
          {reportT.report.sectionA}
        </h2>
        <p className="mt-3 text-base sm:text-lg text-[#101B33] leading-relaxed whitespace-pre-line">
          {report.sections.directAnswer}
        </p>
      </section>

      {/* SECTION B & SECTION C: Supporting & Contradicting Evidence */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* SECTION B: Supporting Evidence */}
        <section className="p-6 bg-white rounded-lg border border-slate-200">
          <div className="pb-3 border-b border-slate-200 flex items-center justify-between gap-2">
            <h2 className="text-xs font-bold uppercase tracking-wider text-[#0D8A7E]">
              {reportT.report.sectionB}
            </h2>
            <span className="text-xs text-slate-500 tabular-nums">
              {report.sections.supportingEvidence.length}
            </span>
          </div>

          {report.sections.supportingEvidence.length === 0 ? (
            <p className="mt-4 text-sm text-slate-600">{reportT.report.noSupportingFound}</p>
          ) : (
            <div className="mt-4 space-y-4">
              {report.sections.supportingEvidence.map((item) => {
                const isSelected = selectedEvidenceId === item.id;
                return (
                  <div
                    key={item.id}
                    onClick={() => handleToggleEvidence(item.id, item.sourceIds)}
                    className={`p-4 rounded-lg border transition-colors cursor-pointer ${
                      isSelected
                        ? 'bg-[#F5B942]/15 border-[#F5B942]'
                        : 'bg-[#F2F5F9] border-slate-200 hover:border-slate-300'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <h3 className="text-sm sm:text-base font-semibold text-[#101B33]">
                        {item.claim}
                      </h3>
                      {item.directness && (
                        <span className="text-[11px] font-medium text-slate-500 shrink-0">
                          {item.directness === 'direct'
                            ? reportT.report.directEvidenceLabel
                            : reportT.report.indirectEvidenceLabel}
                        </span>
                      )}
                    </div>
                    <div className="mt-2 space-y-1.5 text-sm leading-relaxed">
                      <p className="text-[#101B33]">
                        <span className="font-semibold text-xs uppercase tracking-wide text-[#0D8A7E] mr-1.5">
                          {reportT.report.sourceFindingLabel}:
                        </span>
                        {item.sourceFinding}
                      </p>
                      <p className="text-slate-600">
                        <span className="font-semibold text-xs uppercase tracking-wide text-slate-500 mr-1.5">
                          {reportT.report.interpretationLabel}:
                        </span>
                        {item.interpretation}
                      </p>
                    </div>
                    {item.sourceIds.length > 0 && (
                      <div className="mt-3 flex flex-wrap items-center gap-1.5 text-xs">
                        <span className="text-slate-500">{reportT.report.citedSourcesLabel}:</span>
                        {item.sourceIds.map((sid) => (
                          <button
                            key={sid}
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleSelectSourceFromBadge(sid);
                            }}
                            className="font-mono font-semibold px-2 py-0.5 bg-white border border-slate-300 hover:border-[#101B33] rounded text-[#101B33] cursor-pointer"
                          >
                            {sid}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* SECTION C: Contradicting Evidence & Limitations */}
        <section className="p-6 bg-white rounded-lg border border-slate-200">
          <div className="pb-3 border-b border-slate-200 flex items-center justify-between gap-2">
            <h2 className="text-xs font-bold uppercase tracking-wider text-[#9A6700]">
              {reportT.report.sectionC}
            </h2>
            <span className="text-xs text-slate-500 tabular-nums">
              {report.sections.contradictingEvidence.length}
            </span>
          </div>

          {report.sections.contradictingEvidence.length === 0 ? (
            <p className="mt-4 text-sm text-slate-600">{reportT.report.noContradictingFound}</p>
          ) : (
            <div className="mt-4 space-y-4">
              {report.sections.contradictingEvidence.map((item) => {
                const isSelected = selectedEvidenceId === item.id;
                return (
                  <div
                    key={item.id}
                    onClick={() => handleToggleEvidence(item.id, item.sourceIds)}
                    className={`p-4 rounded-lg border transition-colors cursor-pointer ${
                      isSelected
                        ? 'bg-[#F5B942]/15 border-[#F5B942]'
                        : 'bg-[#F2F5F9] border-slate-200 hover:border-slate-300'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <h3 className="text-sm sm:text-base font-semibold text-[#101B33]">
                        {item.claim}
                      </h3>
                      {item.directness && (
                        <span className="text-[11px] font-medium text-slate-500 shrink-0">
                          {item.directness === 'direct'
                            ? reportT.report.directEvidenceLabel
                            : reportT.report.indirectEvidenceLabel}
                        </span>
                      )}
                    </div>
                    <div className="mt-2 space-y-1.5 text-sm leading-relaxed">
                      <p className="text-[#101B33]">
                        <span className="font-semibold text-xs uppercase tracking-wide text-[#9A6700] mr-1.5">
                          {reportT.report.sourceFindingLabel}:
                        </span>
                        {item.sourceFinding}
                      </p>
                      <p className="text-slate-600">
                        <span className="font-semibold text-xs uppercase tracking-wide text-slate-500 mr-1.5">
                          {reportT.report.interpretationLabel}:
                        </span>
                        {item.interpretation}
                      </p>
                    </div>
                    {item.sourceIds.length > 0 && (
                      <div className="mt-3 flex flex-wrap items-center gap-1.5 text-xs">
                        <span className="text-slate-500">{reportT.report.citedSourcesLabel}:</span>
                        {item.sourceIds.map((sid) => (
                          <button
                            key={sid}
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleSelectSourceFromBadge(sid);
                            }}
                            className="font-mono font-semibold px-2 py-0.5 bg-white border border-slate-300 hover:border-[#101B33] rounded text-[#101B33] cursor-pointer"
                          >
                            {sid}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {/* Visual Evidence Map */}
      <EvidenceMapView
        uiLanguage={uiLanguage}
        nodes={report.evidenceMap.nodes}
        edges={report.evidenceMap.edges}
        sources={report.sections.sourceAnalysis}
        onSelectSourceIds={(ids) => {
          setSelectedEvidenceId(null);
          setSelectedSourceIds(ids);
        }}
      />

      {/* SECTION D: SOURCE ANALYSIS */}
      <section className="p-6 bg-white rounded-lg border border-slate-200">
        <div className="pb-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xs font-bold uppercase tracking-wider text-[#101B33]">
            {reportT.report.sectionD}
          </h2>
          {selectedSourceIds.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setSelectedSourceIds([]);
                setSelectedEvidenceId(null);
              }}
              className="text-xs font-medium text-[#0D8A7E] hover:underline cursor-pointer"
            >
              {reportT.report.selectedEvidenceLabel}: {selectedSourceIds.join(', ')} (×)
            </button>
          )}
        </div>

        {report.sections.sourceAnalysis.length === 0 ? (
          <p className="mt-4 text-sm text-slate-600">
            {uiLanguage === 'bn'
              ? 'ওয়েব সার্চ থেকে কোনো বাহ্যিক উৎস পাওয়া যায়নি।'
              : 'No external web sources were returned for this query.'}
          </p>
        ) : (
          <div className="mt-4 space-y-4">
            {report.sections.sourceAnalysis.map((src) => {
              const isHighlighted = selectedSourceIds.includes(src.id);
              return (
                <div
                  key={src.id}
                  id={`veriq-source-${src.id}`}
                  className={`p-5 rounded-lg border transition-colors ${
                    isHighlighted
                      ? 'bg-[#F5B942]/15 border-[#F5B942]'
                      : 'bg-white border-slate-200'
                  }`}
                >
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500">
                    <span className="font-mono font-bold text-[#101B33]">{src.id}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-semibold text-[#0D8A7E]">
                      {reportT.categories[src.category]}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>{src.publisher || src.domain}</span>
                    <span aria-hidden="true">·</span>
                    <span>{src.publicationDate ?? reportT.report.dateNotSpecified}</span>
                    {src.doi && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono text-slate-600">DOI: {src.doi}</span>
                      </>
                    )}
                    {src.verificationStatus && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span
                          className={`font-medium ${
                            src.verificationStatus === 'verified_metadata'
                              ? 'text-[#0D8A7E]'
                              : src.verificationStatus === 'metadata_mismatch' ||
                                  src.verificationStatus === 'verification_failed'
                                ? 'text-red-700'
                                : 'text-slate-600'
                          }`}
                        >
                          {reportT.verificationStatuses[src.verificationStatus]}
                        </span>
                      </>
                    )}
                    {src.contentAccessLevel && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-slate-600">
                          {reportT.accessLevels[src.contentAccessLevel]}
                        </span>
                      </>
                    )}
                  </div>

                  <h3 className="mt-1.5 text-base font-bold text-[#101B33]">
                    {src.originalTitle}
                  </h3>

                  {(src.reliabilityTier || src.studyType || src.authors?.length) && (
                    <p className="mt-1 text-xs text-slate-500">
                      {[
                        src.reliabilityTier ? reportT.priorityTiers[src.reliabilityTier] : null,
                        src.studyType ? reportT.studyTypes[src.studyType] : null,
                        src.authors?.length ? src.authors.slice(0, 3).join(', ') : null,
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </p>
                  )}

                  <div className="mt-3 grid grid-cols-1 md:grid-cols-3 gap-3 text-sm">
                    <div>
                      <span className="block text-xs font-semibold text-slate-500">
                        {reportT.report.findingLabel}
                      </span>
                      <p className="mt-0.5 text-[#101B33] leading-relaxed">
                        {src.relevantFinding}
                      </p>
                    </div>
                    <div>
                      <span className="block text-xs font-semibold text-slate-500">
                        {reportT.report.authorityLabel}
                      </span>
                      <p className="mt-0.5 text-slate-700 leading-relaxed">
                        {src.authorityAssessment}
                      </p>
                    </div>
                    <div>
                      <span className="block text-xs font-semibold text-slate-500">
                        {reportT.report.methodologyLabel}
                      </span>
                      <p className="mt-0.5 text-slate-700 leading-relaxed">
                        {src.methodologyNote}
                      </p>
                    </div>
                  </div>

                  {(src.verificationNote || (src.limitations && src.limitations.length > 0)) && (
                    <p className="mt-2.5 text-xs text-amber-800 bg-amber-50/70 border border-amber-200/80 rounded px-2.5 py-1.5">
                      {[src.verificationNote, ...(src.limitations ?? [])].filter(Boolean).join(' ')}
                    </p>
                  )}

                  {(() => {
                    const safeUrl = toSafeExternalUrl(src.url);
                    if (!safeUrl) return null;
                    return (
                      <div className="mt-3 pt-2.5 border-t border-slate-100">
                        <a
                          href={safeUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#0D8A7E] hover:text-[#101B33] underline underline-offset-2 break-all"
                        >
                          <span>{safeUrl}</span>
                          <ExternalLink className="w-3.5 h-3.5 shrink-0" />
                        </a>
                      </div>
                    );
                  })()}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* SECTION E: EVIDENCE ASSESSMENT */}
      <section className="p-6 bg-[#F2F5F9] rounded-lg border border-slate-200">
        <h2 className="text-xs font-bold uppercase tracking-wider text-[#101B33]">
          {reportT.report.sectionE}
        </h2>

        <div className="mt-4 grid grid-cols-1 md:grid-cols-2 gap-5 text-sm">
          <div className="p-4 bg-white rounded-md border border-slate-200">
            <h3 className="font-semibold text-[#101B33]">{reportT.report.strengthLabel}</h3>
            <p className="mt-1.5 text-slate-700 leading-relaxed">
              {report.sections.evidenceAssessment.strength}
            </p>
          </div>
          <div className="p-4 bg-white rounded-md border border-slate-200">
            <h3 className="font-semibold text-[#101B33]">{reportT.report.limitationsLabel}</h3>
            <p className="mt-1.5 text-slate-700 leading-relaxed">
              {report.sections.evidenceAssessment.limitations}
            </p>
          </div>
          <div className="p-4 bg-white rounded-md border border-slate-200">
            <h3 className="font-semibold text-[#101B33]">{reportT.report.independenceLabel}</h3>
            <p className="mt-1.5 text-slate-700 leading-relaxed">
              {report.sections.evidenceAssessment.sourceIndependence}
            </p>
          </div>
          <div className="p-4 bg-white rounded-md border border-slate-200">
            <h3 className="font-semibold text-[#101B33]">{reportT.report.agreementLabel}</h3>
            <p className="mt-1.5 text-slate-700 leading-relaxed">
              {report.sections.evidenceAssessment.agreementAndDisagreement}
            </p>
          </div>
        </div>

        {report.sections.evidenceAssessment.unresolvedQuestions.length > 0 && (
          <div className="mt-5 p-4 bg-white rounded-md border border-slate-200">
            <h3 className="text-sm font-semibold text-[#101B33]">
              {reportT.report.unresolvedLabel}
            </h3>
            <ul className="mt-2 space-y-1.5 text-sm text-slate-700">
              {report.sections.evidenceAssessment.unresolvedQuestions.map((q, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="font-mono text-xs text-slate-400 mt-1 tabular-nums">
                    {idx + 1}.
                  </span>
                  <span>{q}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {/* SECTION F: FINAL ASSESSMENT */}
      <section className="p-6 bg-[#101B33] text-white rounded-lg">
        <h2 className="text-xs font-bold uppercase tracking-wider text-[#16C7B7]">
          {reportT.report.sectionF}
        </h2>
        <p className="mt-3 text-base sm:text-lg text-slate-100 leading-relaxed whitespace-pre-line">
          {report.sections.finalAssessment}
        </p>
      </section>

      {/* SECTION G: REFERENCES */}
      <section className="p-6 bg-white rounded-lg border border-slate-200">
        <h2 className="text-xs font-bold uppercase tracking-wider text-[#101B33]">
          {reportT.report.sectionG}
        </h2>
        {report.sections.sourceAnalysis.length === 0 ? (
          <p className="mt-3 text-sm text-slate-500">—</p>
        ) : (
          <ol className="mt-4 space-y-2.5 text-sm">
            {report.sections.sourceAnalysis.map((src) => (
              <li key={src.id} className="flex items-start gap-2.5">
                <span className="font-mono text-xs font-semibold text-[#101B33] mt-0.5 tabular-nums">
                  [{src.id}]
                </span>
                <div className="min-w-0 flex-1">
                  <span className="font-medium text-[#101B33]">{src.originalTitle}</span>
                  <span className="text-slate-500"> · {src.domain}</span>
                  {src.publicationDate && (
                    <span className="text-slate-500"> · {src.publicationDate}</span>
                  )}
                  {(() => {
                    const safeUrl = toSafeExternalUrl(src.url);
                    if (!safeUrl) return null;
                    return (
                      <div>
                        <a
                          href={safeUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-xs text-[#0D8A7E] hover:underline break-all"
                        >
                          {safeUrl}
                        </a>
                      </div>
                    );
                  })()}
                </div>
              </li>
            ))}
          </ol>
        )}

        {/* Executed Queries & Collapsible Process Trace */}
        <div className="mt-6 pt-5 border-t border-slate-200">
          {report.searchQueriesExecuted.length > 0 && (
            <div className="mb-4">
              <p className="text-xs font-semibold text-slate-500">
                {reportT.report.queriesExecuted}
              </p>
              <p className="mt-1 text-xs font-mono text-slate-600">
                {report.searchQueriesExecuted.join(' | ')}
              </p>
            </div>
          )}

          {report.processTrace.length > 0 && (
            <div>
              <button
                type="button"
                onClick={() => setShowTrace((v) => !v)}
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#101B33] hover:text-[#0D8A7E] cursor-pointer"
              >
                {showTrace ? (
                  <ChevronUp className="w-4 h-4" />
                ) : (
                  <ChevronDown className="w-4 h-4" />
                )}
                <span>{reportT.report.processTraceHeading}</span>
              </button>
              {showTrace && (
                <div className="mt-3 grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {report.processTrace.map((st) => (
                    <div
                      key={st.step}
                      className="p-3 bg-[#F2F5F9] rounded border border-slate-200 text-xs"
                    >
                      <span className="font-mono font-semibold text-[#0D8A7E] tabular-nums">
                        {st.step}. {st.title}
                      </span>
                      <p className="mt-1 text-slate-600">{st.summary}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </section>

      {/* AI Investigation Assistant */}
      <InvestigationAssistant
        uiLanguage={uiLanguage}
        report={report}
        onHighlightSources={(ids) => {
          setSelectedSourceIds(ids);
          if (ids[0]) {
            const el = document.getElementById(`veriq-source-${ids[0]}`);
            if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
          }
        }}
      />
    </article>
  );
};
