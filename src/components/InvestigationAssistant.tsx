import React, { useState } from 'react';
import { ExternalLink, MessageSquare, Send } from 'lucide-react';
import { TRANSLATIONS } from '../i18n/translations';
import { apiUrl, parseJsonResponse } from '../utils/api';
import { toSafeExternalUrl } from '../utils/url';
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
  const [messages, setMessages] = useState<AssistantMessage[]>([]);
  const [input, setInput] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const askQuestion = async (questionText: string) => {
    const trimmed = questionText.trim();
    if (!trimmed || isLoading) return;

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
      const res = await fetch(apiUrl('/api/assistant'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          report,
          question: trimmed,
          history: updatedMessages.map((m) => ({ role: m.role, content: m.content })),
          language: uiLanguage,
        }),
      });

      const assistantReply = await parseJsonResponse<AssistantMessage>(res, uiLanguage);
      setMessages((prev) => [...prev, assistantReply]);
      if (assistantReply.sourceIdsCited && assistantReply.sourceIdsCited.length > 0) {
        onHighlightSources(assistantReply.sourceIdsCited);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to answer right now.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    askQuestion(input);
  };

  return (
    <section
      aria-labelledby="assistant-heading"
      className="p-6 bg-[#F2F5F9] rounded-lg border border-slate-200"
    >
      <div className="pb-4 border-b border-slate-200">
        <div className="flex items-center gap-2 text-[#101B33]">
          <MessageSquare className="w-5 h-5 text-[#0D8A7E]" />
          <h2 id="assistant-heading" className="text-lg font-bold">
            {t.assistant.heading}
          </h2>
        </div>
        <p className="mt-1 text-sm text-slate-600">{t.assistant.subtitle}</p>
      </div>

      {/* Quick Follow-Up Prompts */}
      <div className="mt-4 flex flex-wrap gap-2">
        {t.assistant.suggestions.map((suggestion, idx) => (
          <button
            key={idx}
            type="button"
            disabled={isLoading}
            onClick={() => askQuestion(suggestion)}
            className="text-left px-3 py-2 text-xs font-medium text-[#101B33] bg-white hover:bg-[#16C7B7]/15 border border-slate-200 hover:border-[#16C7B7] rounded-md transition-colors cursor-pointer disabled:opacity-50"
          >
            {suggestion}
          </button>
        ))}
      </div>

      {/* Conversation History */}
      {messages.length > 0 && (
        <div className="mt-5 space-y-4">
          {messages.map((msg) => (
            <div
              key={msg.id}
              className={`p-4 rounded-lg border ${
                msg.role === 'user'
                  ? 'bg-white border-slate-200 ml-0 sm:ml-8'
                  : 'bg-white border-[#16C7B7]/40 mr-0 sm:mr-8'
              }`}
            >
              <div className="text-xs font-semibold text-slate-500 mb-1.5">
                {msg.role === 'user'
                  ? uiLanguage === 'bn'
                    ? 'আপনার প্রশ্ন'
                    : 'Your Question'
                  : 'VERIQ Assistant'}
              </div>
              <p className="text-sm text-[#101B33] leading-relaxed whitespace-pre-line">
                {msg.content}
              </p>

              {msg.sourceIdsCited && msg.sourceIdsCited.length > 0 && (
                <div className="mt-3 pt-2.5 border-t border-slate-100 flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-slate-500 font-medium">{t.assistant.sourcesUsed}:</span>
                  {msg.sourceIdsCited.map((sid) => (
                    <button
                      key={sid}
                      type="button"
                      onClick={() => onHighlightSources([sid])}
                      className="font-mono font-semibold px-2 py-0.5 bg-[#F2F5F9] hover:bg-[#F5B942]/30 text-[#101B33] border border-slate-200 rounded cursor-pointer"
                    >
                      {sid}
                    </button>
                  ))}
                </div>
              )}

              {msg.additionalSources && msg.additionalSources.length > 0 && (
                <div className="mt-3 pt-2.5 border-t border-slate-100 space-y-1.5">
                  <div className="text-xs font-semibold text-[#0D8A7E]">
                    {t.assistant.newSourcesFound}:
                  </div>
                  {msg.additionalSources.map((src) => {
                    const safeUrl = toSafeExternalUrl(src.url);
                    return (
                      <div key={src.id} className="text-xs text-slate-700 flex items-center gap-2">
                        <span className="font-mono font-semibold">[{src.id}]</span>
                        {safeUrl ? (
                          <a
                            href={safeUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-[#0D8A7E] hover:underline inline-flex items-center gap-1"
                          >
                            <span>{src.originalTitle}</span>
                            <ExternalLink className="w-3 h-3" />
                          </a>
                        ) : (
                          <span>{src.originalTitle}</span>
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
        <div className="mt-4 p-4 bg-white rounded-lg border border-slate-200 text-sm text-slate-600">
          {t.assistant.thinking}
        </div>
      )}

      {errorMsg && (
        <div className="mt-4 p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-red-800">
          {errorMsg}
        </div>
      )}

      {/* Input Form */}
      <form onSubmit={handleSubmit} className="mt-4 flex flex-col sm:flex-row gap-2.5">
        <label htmlFor="veriq-assistant-input" className="sr-only">
          {t.assistant.placeholder}
        </label>
        <input
          id="veriq-assistant-input"
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder={t.assistant.placeholder}
          className="flex-1 px-4 py-2.5 text-sm bg-white border border-slate-300 rounded-md text-[#101B33] placeholder:text-slate-400 focus:outline-none focus:border-[#16C7B7] min-h-[44px]"
        />
        <button
          type="submit"
          disabled={!input.trim() || isLoading}
          className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-[#101B33] hover:bg-[#1B2B4B] disabled:opacity-45 disabled:cursor-not-allowed rounded-md transition-colors cursor-pointer min-h-[44px] whitespace-nowrap"
        >
          <Send className="w-4 h-4" />
          <span>{t.assistant.send}</span>
        </button>
      </form>
    </section>
  );
};
