import React from 'react';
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
  const isBn = uiLanguage === 'bn';
  const label =
    mode === 'search'
      ? isBn
        ? 'VERIQ সার্চ করছে…'
        : 'VERIQ is searching…'
      : isBn
        ? 'VERIQ যাচাই করছে…'
        : 'VERIQ is checking…';

  return (
    <section className="veriq-turn" aria-busy="true">
      <div className="veriq-q">{query}</div>
      <p className="veriq-label">{label}</p>
      <div className="veriq-orbit" role="status" aria-label={label}>
        <div className="veriq-orbit-ring" aria-hidden="true">
          <span className="veriq-orbit-dot" />
          <span className="veriq-orbit-dot" />
          <span className="veriq-orbit-dot" />
        </div>
      </div>
    </section>
  );
};
