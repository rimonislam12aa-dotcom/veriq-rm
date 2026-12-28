import React, { useEffect, useRef, useState } from 'react';
import { TRANSLATIONS } from '../i18n/translations';
import { detectQueryLanguage } from '../utils/language';
import { toSafeExternalUrl } from '../utils/url';
import { askVeriqAssistant } from '../utils/veriqAdapter';
import type { AssistantMessage, InvestigationReport, Language } from '../types/veriq';

interface InvestigationAssistantProps {
  uiLanguage: Language;
  report: InvestigationReport;
  onHighlightSources: (sourceIds: string[]) => void;
}

export const InvestigationAssistant: React.FC<InvestigationAssistantProps> = ({
  uiLanguage,
  report,
  onHighlightSources,
}) => {
  const t = TRANSLATIONS[uiLanguage];
  const isBn = uiLanguage === 'bn';
  const abortRef = useRef<AbortController | null>(null);
  const [messages, setMessages] = useState<AssistantMessage[]>([]);
  const [input, setInput] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const askQuestion = async (questionText: string) => {
    const trimmed = questionText.trim();
    if (!trimmed || isLoading) return;

    const detectedLang = detectQueryLanguage(trimmed, uiLanguage);
    const controller = new AbortController();
    abortRef.current = controller;

    const userMsg: AssistantMessage = {
      id: `usr_${Date.now()}`,
      role: 'user',
      content: trimmed,
      timestamp: new Date().toISOString(),
    };

    const updatedMessages = [...messages, userMsg];
    setMessages(updatedMessages);
    setInput('');
    setIsLoading(true);
    setErrorMsg(null);

    try {
      const assistantReply = await askVeriqAssistant({
        report,
        question: trimmed,
        history: updatedMessages.map((m) => ({ role: m.role, content: m.content })),
        language: detectedLang,
        signal: controller.signal,
      });

      if (controller.signal.aborted) return;
      setMessages((prev) => [...prev, assistantReply]);
      if (assistantReply.sourceIdsCited && assistantReply.sourceIdsCited.length > 0) {
        onHighlightSources(assistantReply.sourceIdsCited);
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      setErrorMsg(err instanceof Error ? err.message : 'Unable to answer right now.');
    } finally {
      if (abortRef.current === controller) abortRef.current = null;
      setIsLoading(false);
    }
  };

  return (
    <section className="veriq-more" aria-labelledby="veriq-assistant-heading">
      <h4 id="veriq-assistant-heading" style={{ color: '#fff' }}>
        {t.assistant.heading}
      </h4>
      <p className="veriq-note" style={{ marginTop: 4, padding: 0 }}>
        {t.assistant.subtitle}
      </p>

      <div className="veriq-follow" style={{ marginTop: 10 }}>
        {t.assistant.suggestions.map((suggestion, idx) => (
          <button
            key={idx}
            type="button"
            className="veriq-fchip"
            disabled={isLoading}
            onClick={() => askQuestion(suggestion)}
          >
            {suggestion}
          </button>
        ))}
      </div>

      {messages.length > 0 && (
        <div style={{ marginTop: 12, display: 'grid', gap: 10 }}>
          {messages.map((msg) => (
            <div
              key={msg.id}
              style={{
                padding: '10px 12px',
                borderRadius: 12,
                border: `1px solid ${msg.role === 'user' ? 'rgba(255,255,255,0.35)' : 'rgba(255,255,255,0.5)'}`,
                background: '#000',
              }}
            >
              <div
                style={{
                  fontSize: 12,
                  fontWeight: 700,
                  color: '#fff',
                  opacity: msg.role === 'user' ? 0.78 : 1,
                  marginBottom: 4,
                }}
              >
                {msg.role === 'user'
                  ? isBn
                    ? 'আপনার প্রশ্ন'
                    : 'Your Question'
                  : 'VERIQ'}
              </div>
              <p style={{ fontSize: 14, color: '#fff', whiteSpace: 'pre-line', lineHeight: 1.6 }}>
                {msg.content}
              </p>

              {msg.sourceIdsCited && msg.sourceIdsCited.length > 0 && (
                <div style={{ marginTop: 8, display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {msg.sourceIdsCited.map((sid) => (
                    <button
                      key={sid}
                      type="button"
                      className="veriq-action-btn"
                      style={{ minHeight: 28, padding: '2px 8px', fontSize: 11.5 }}
                      onClick={() => onHighlightSources([sid])}
                    >
                      {sid}
                    </button>
                  ))}
                </div>
              )}

              {msg.additionalSources && msg.additionalSources.length > 0 && (
                <div style={{ marginTop: 8 }}>
                  {msg.additionalSources.map((src) => {
                    const safeUrl = toSafeExternalUrl(src.url);
                    return (
                      <div key={src.id} style={{ fontSize: 12.5, marginTop: 4 }}>
                        {safeUrl ? (
                          <a
                            href={safeUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="veriq-from"
                            style={{ textDecoration: 'underline' }}
                          >
                            [{src.id}] {src.originalTitle}
                          </a>
                        ) : (
                          <span>
                            [{src.id}] {src.originalTitle}
                          </span>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {isLoading && (
        <div
          className="veriq-orbit"
          role="status"
          aria-label={t.assistant.thinking}
          style={{ marginTop: 10 }}
        >
          <div className="veriq-orbit-ring" aria-hidden="true">
            <span className="veriq-orbit-dot" />
            <span className="veriq-orbit-dot" />
            <span className="veriq-orbit-dot" />
          </div>
        </div>
      )}

      {errorMsg && (
        <div className="veriq-err" style={{ marginTop: 10 }}>
          {errorMsg}
        </div>
      )}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          askQuestion(input);
        }}
        className="veriq-bar"
        style={{ marginTop: 12 }}
      >
        <label htmlFor="veriq-assistant-input" style={{ position: 'absolute', width: 1, height: 1, overflow: 'hidden' }}>
          {t.assistant.placeholder}
        </label>
        <input
          id="veriq-assistant-input"
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder={t.assistant.placeholder}
          style={{
            flex: 1,
            minWidth: 0,
            background: 'none',
            border: 0,
            color: '#fff',
            font: 'inherit',
            fontSize: 15,
            padding: '8px 12px',
            outline: 0,
          }}
        />
        <button
          type="submit"
          className="veriq-ib"
          disabled={!input.trim() || isLoading}
          aria-label={t.assistant.send}
          style={{
            background: '#fff',
            color: '#000',
            opacity: !input.trim() || isLoading ? 0.5 : 1,
          }}
        >
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 19V5M6 11l6-6 6 6" />
          </svg>
        </button>
      </form>
    </section>
  );
};
