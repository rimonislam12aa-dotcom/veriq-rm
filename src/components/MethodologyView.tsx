import React from 'react';
import { TRANSLATIONS } from '../i18n/translations';
import type { Language } from '../types/veriq';

interface MethodologyViewProps {
  uiLanguage: Language;
  onStartInvestigation: () => void;
}

export const MethodologyView: React.FC<MethodologyViewProps> = ({
  uiLanguage,
  onStartInvestigation,
}) => {
  const t = TRANSLATIONS[uiLanguage];

  return (
    <section className="veriq-turn">
      <div className="veriq-verdict" style={{ borderColor: '#fff' }}>
        <h3>{t.methodology.heading}</h3>
        <p>{t.methodology.subtitle}</p>
      </div>

      <div style={{ display: 'grid', gap: 10 }}>
        {t.methodology.steps.map((step, idx) => (
          <article key={idx} className="veriq-more" style={{ margin: 0 }}>
            <h4 style={{ color: '#fff', fontSize: 14.5 }}>{step.title}</h4>
            <p style={{ marginTop: 6, fontSize: 14, color: 'rgba(255,255,255,0.85)', lineHeight: 1.65 }}>
              {step.desc}
            </p>
          </article>
        ))}
      </div>

      <div className="veriq-more" style={{ marginTop: 14 }}>
        <h4 style={{ color: '#fff', fontSize: 14 }}>{t.methodology.transparencyTitle}</h4>
        <ul
          style={{
            marginTop: 8,
            paddingLeft: 18,
            fontSize: 13.5,
            color: 'rgba(255,255,255,0.85)',
            lineHeight: 1.65,
            display: 'grid',
            gap: 6,
          }}
        >
          {t.methodology.transparencyItems.map((item, idx) => (
            <li key={idx}>{item}</li>
          ))}
        </ul>
        <div className="veriq-action-row" style={{ marginTop: 12 }}>
          <button
            type="button"
            className="veriq-action-btn"
            style={{ background: '#fff', color: '#000', borderColor: '#fff' }}
            onClick={onStartInvestigation}
          >
            {uiLanguage === 'bn' ? 'নতুন যাচাই শুরু করুন' : 'Start New Investigation'}
          </button>
        </div>
      </div>
    </section>
  );
};
