import React, { useEffect, useState } from 'react';
import { Check, Loader2 } from 'lucide-react';
import { TRANSLATIONS } from '../i18n/translations';
import type { Language } from '../types/veriq';

interface LoadingProgressViewProps {
  uiLanguage: Language;
  mode: 'investigate' | 'search';
  query: string;
}

export const LoadingProgressView: React.FC<LoadingProgressViewProps> = ({
  uiLanguage,
  mode,
  query,
}) => {
  const t = TRANSLATIONS[uiLanguage];
  const [activeStep, setActiveStep] = useState(0);

  useEffect(() => {
    setActiveStep(0);
    const interval = setInterval(() => {
      setActiveStep((prev) => (prev < t.loading.steps.length - 1 ? prev + 1 : prev));
    }, 2400);
    return () => clearInterval(interval);
  }, [t.loading.steps.length, query]);

  return (
    <div
      role="status"
      aria-live="polite"
      className="max-w-3xl mx-auto px-4 sm:px-6 py-14 sm:py-20"
    >
      <div className="p-6 sm:p-8 bg-[#F2F5F9] rounded-xl border border-slate-200">
        <div className="flex items-center gap-3">
          <Loader2 className="w-5 h-5 text-[#0D8A7E] animate-spin shrink-0" />
          <h1 className="text-lg sm:text-xl font-bold text-[#101B33]">
            {mode === 'investigate' ? t.loading.investigatingTitle : t.loading.searchingTitle}
          </h1>
        </div>

        <p className="mt-3 text-base font-medium text-[#101B33] bg-white p-4 rounded-lg border border-slate-200">
          {query}
        </p>

        <div className="mt-6 space-y-3">
          {t.loading.steps.map((stepLabel, idx) => {
            const isDone = idx < activeStep;
            const isCurrent = idx === activeStep;
            return (
              <div
                key={idx}
                className={`flex items-center gap-3 p-3 rounded-md border text-sm transition-colors ${
                  isCurrent
                    ? 'bg-white border-[#16C7B7] text-[#101B33] font-medium'
                    : isDone
                      ? 'bg-white/70 border-slate-200 text-slate-600'
                      : 'bg-transparent border-transparent text-slate-400'
                }`}
              >
                <span className="w-5 h-5 flex items-center justify-center shrink-0">
                  {isDone ? (
                    <Check className="w-4 h-4 text-[#0D8A7E]" />
                  ) : isCurrent ? (
                    <Loader2 className="w-4 h-4 text-[#0D8A7E] animate-spin" />
                  ) : (
                    <span className="font-mono text-xs tabular-nums">{idx + 1}</span>
                  )}
                </span>
                <span>{stepLabel}</span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
