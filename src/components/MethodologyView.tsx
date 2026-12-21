import React from 'react';
import { ShieldCheck } from 'lucide-react';
import { TRANSLATIONS } from '../i18n/translations';
import type { AssessmentLabel, Language } from '../types/veriq';

interface MethodologyViewProps {
  uiLanguage: Language;
  onStartInvestigation: () => void;
}

const ASSESSMENT_ORDER: AssessmentLabel[] = [
  'Strongly Supported',
  'Partially Supported',
  'Mixed Evidence',
  'Not Sufficiently Supported',
  'Contradicted by Available Evidence',
];

export const MethodologyView: React.FC<MethodologyViewProps> = ({
  uiLanguage,
  onStartInvestigation,
}) => {
  const t = TRANSLATIONS[uiLanguage];

  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 py-10 sm:py-14">
      <div className="pb-6 border-b border-slate-200">
        <p className="text-xs font-semibold tracking-wider uppercase text-[#0D8A7E]">
          {t.philosophyBadge}
        </p>
        <h1 className="mt-2 text-2xl sm:text-3xl font-bold text-[#101B33] text-balance">
          {t.methodology.heading}
        </h1>
        <p className="mt-2 text-base text-slate-600">{t.methodology.subtitle}</p>
      </div>

      {/* 8-Step Grid */}
      <div className="mt-8 grid grid-cols-1 md:grid-cols-2 gap-4">
        {t.methodology.steps.map((step, i) => (
          <div
            key={i}
            className="p-5 bg-[#F2F5F9] rounded-lg border border-slate-200 flex flex-col gap-1.5"
          >
            <h2 className="text-base font-bold text-[#101B33]">{step.title}</h2>
            <p className="text-sm text-slate-700 leading-relaxed">{step.desc}</p>
          </div>
        ))}
      </div>

      {/* Qualitative Fact Verification Scale */}
      <section className="mt-10 p-6 bg-white rounded-lg border border-slate-200">
        <h2 className="text-lg font-bold text-[#101B33]">
          {uiLanguage === 'bn'
            ? 'দাবি যাচাইয়ের ৫টি গুণগত মূল্যায়ন স্তর'
            : 'Qualitative Fact Verification Rubric'}
        </h2>
        <p className="mt-1 text-sm text-slate-600">{t.report.qualitativeNote}</p>
        <div className="mt-4 divide-y divide-slate-100">
          {ASSESSMENT_ORDER.map((label) => (
            <div key={label} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
              <span className="text-sm font-semibold text-[#101B33]">
                {t.assessments[label]}
              </span>
              <span className="text-xs font-mono text-slate-500">{label}</span>
            </div>
          ))}
        </div>
      </section>

      {/* Transparency Commitments */}
      <section className="mt-8 p-6 bg-[#101B33] text-white rounded-lg">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="w-5 h-5 text-[#16C7B7]" />
          <h2 className="text-lg font-bold">{t.methodology.transparencyTitle}</h2>
        </div>
        <ul className="mt-4 space-y-2.5 text-sm text-slate-200">
          {t.methodology.transparencyItems.map((item, idx) => (
            <li key={idx} className="flex items-start gap-2.5 leading-relaxed">
              <span className="text-[#16C7B7] font-mono text-xs mt-1">•</span>
              <span>{item}</span>
            </li>
          ))}
        </ul>

        <div className="mt-6">
          <button
            type="button"
            onClick={onStartInvestigation}
            className="px-5 py-2.5 text-sm font-semibold text-[#101B33] bg-[#16C7B7] hover:bg-[#14b4a5] rounded-md transition-colors cursor-pointer min-h-[44px]"
          >
            {t.hero.investigateBtn}
          </button>
        </div>
      </section>
    </div>
  );
};
