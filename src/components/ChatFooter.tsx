import React, { useEffect, useRef, useState } from 'react';
import type { Language } from '../types/veriq';

export interface ChatAttachment {
  name: string;
  link?: string;
  text?: string;
}

interface ChatFooterProps {
  uiLanguage: Language;
  value: string;
  mode: 'investigate' | 'search';
  busy: boolean;
  onChangeValue: (val: string) => void;
  onChangeMode: (mode: 'investigate' | 'search') => void;
  onSend: (text: string, attachment: ChatAttachment | null) => void;
  onStop: () => void;
  onToast: (msg: string) => void;
  focusCounter?: number;
}

interface SpeechRecognitionAlternativeLike {
  transcript: string;
}

interface SpeechRecognitionResultLike {
  readonly isFinal: boolean;
  [index: number]: SpeechRecognitionAlternativeLike;
}

interface SpeechRecognitionEventLike {
  results: ArrayLike<SpeechRecognitionResultLike>;
}

interface SpeechRecognitionLike {
  lang: string;
  interimResults: boolean;
  continuous: boolean;
  onresult: ((ev: SpeechRecognitionEventLike) => void) | null;
  onerror: (() => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
}

type SpeechRecognitionCtor = new () => SpeechRecognitionLike;

function getSpeechRecognitionCtor(): SpeechRecognitionCtor | null {
  if (typeof window === 'undefined') return null;
  const w = window as unknown as {
    SpeechRecognition?: SpeechRecognitionCtor;
    webkitSpeechRecognition?: SpeechRecognitionCtor;
  };
  return w.SpeechRecognition ?? w.webkitSpeechRecognition ?? null;
}

export const ChatFooter: React.FC<ChatFooterProps> = ({
  uiLanguage,
  value,
  mode,
  busy,
  onChangeValue,
  onChangeMode,
  onSend,
  onStop,
  onToast,
  focusCounter = 0,
}) => {
  const isBn = uiLanguage === 'bn';
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const attachMenuRef = useRef<HTMLDivElement | null>(null);
  const clipBtnRef = useRef<HTMLButtonElement | null>(null);
  const recognitionRef = useRef<SpeechRecognitionLike | null>(null);

  const [menuOpen, setMenuOpen] = useState(false);
  const [linkMode, setLinkMode] = useState(false);
  const [linkInput, setLinkInput] = useState('');
  const [attachment, setAttachment] = useState<ChatAttachment | null>(null);
  const [listening, setListening] = useState(false);

  // Auto-grow textarea up to 120px matching attached HTML
  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(el.scrollHeight, 120)}px`;
  }, [value]);

  // Smoothly focus input when starting a new chat (matching VERIQ (4).html)
  useEffect(() => {
    if (focusCounter > 0) {
      textareaRef.current?.focus();
    }
  }, [focusCounter]);

  // Close attachment menu on outside pointerdown
  useEffect(() => {
    if (!menuOpen) return;
    const handlePointerDown = (e: PointerEvent) => {
      const target = e.target as Node;
      if (
        attachMenuRef.current?.contains(target) ||
        clipBtnRef.current?.contains(target)
      ) {
        return;
      }
      setMenuOpen(false);
      setLinkMode(false);
    };
    document.addEventListener('pointerdown', handlePointerDown);
    return () => document.removeEventListener('pointerdown', handlePointerDown);
  }, [menuOpen]);

  // Cleanup recognition on unmount
  useEffect(() => {
    return () => {
      recognitionRef.current?.stop();
    };
  }, []);

  const handleTriggerSend = () => {
    if (busy) {
      onStop();
      return;
    }
    const baseText =
      value.trim() ||
      (attachment
        ? attachment.link
          ? isBn
            ? 'এই লিংকটি যাচাই করুন।'
            : 'Check this link.'
          : isBn
            ? 'সংযুক্ত ফাইলটি যাচাই করুন।'
            : 'Check the attached file.'
        : '');
    if (!baseText) return;
    onSend(baseText, attachment);
    setAttachment(null);
  };

  const handleLinkSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    let v = linkInput.trim();
    if (v && !/^[a-z]+:\/\//i.test(v)) v = `https://${v}`;
    let parsed: URL | null = null;
    try {
      parsed = new URL(v);
    } catch {
      parsed = null;
    }
    if (!parsed || !/^https?:$/.test(parsed.protocol) || !parsed.hostname.includes('.')) {
      onToast(isBn ? 'এটি সঠিক ওয়েব লিংক নয়।' : 'That does not look like a web link.');
      return;
    }
    setAttachment({ name: parsed.href, link: parsed.href });
    setMenuOpen(false);
    setLinkMode(false);
    setLinkInput('');
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;

    if (file.type.startsWith('image/')) {
      onToast(isBn ? 'এখানে ছবি পাঠানো যায় না।' : 'Photos cannot be sent here.');
      return;
    }
    if (!/\.(txt|md|csv|json)$/i.test(file.name) && file.type !== 'text/plain') {
      onToast(
        isBn
          ? 'শুধু টেক্সট ফাইল যুক্ত করা যায়।'
          : 'Only text files can be attached.'
      );
      return;
    }
    file
      .text()
      .then((text) => {
        const clipped = text.slice(0, 750);
        setAttachment({ name: file.name, text: clipped });
        if (text.length > 750) {
          onToast(
            isBn
              ? 'ফাইলটি বড়: প্রথম ৭৫০ অক্ষর প্রশ্নের সাথে পাঠানো হবে।'
              : 'Long file: only the first 750 characters will be included.'
          );
        }
      })
      .catch(() => {
        onToast(isBn ? 'ফাইলটি পড়া যায়নি।' : 'That file could not be read.');
      });
  };

  const handleMicClick = () => {
    const Ctor = getSpeechRecognitionCtor();
    if (!Ctor) {
      onToast(
        isBn
          ? 'এখানে ভয়েস ইনপুট নেই। কিবোর্ডের মাইক ব্যবহার করুন।'
          : 'Voice input is not available here. Use your keyboard mic.'
      );
      return;
    }
    if (listening) {
      recognitionRef.current?.stop();
      setListening(false);
      return;
    }
    try {
      const rec = new Ctor();
      rec.lang = isBn ? 'bn-BD' : 'en-US';
      rec.interimResults = false;
      rec.continuous = false;
      rec.onresult = (ev) => {
        const lastIdx = ev.results.length - 1;
        const transcript = ev.results[lastIdx]?.[0]?.transcript?.trim();
        if (transcript) {
          onChangeValue(`${value} ${transcript}`.trim());
        }
      };
      rec.onerror = () => {
        setListening(false);
        onToast(
          isBn ? 'মাইক্রোফোনের অনুমতি পাওয়া যায়নি।' : 'Microphone was not allowed.'
        );
      };
      rec.onend = () => {
        setListening(false);
      };
      recognitionRef.current = rec;
      setListening(true);
      rec.start();
    } catch {
      setListening(false);
      onToast(
        isBn ? 'মাইক্রোফোনের অনুমতি পাওয়া যায়নি।' : 'Microphone was not allowed.'
      );
    }
  };

  return (
    <footer className="veriq-footer">
      {/* Subtle mode selector preserving both /api/investigate and /api/search */}
      <div className="veriq-mode-row" role="group" aria-label={isBn ? 'অনুসন্ধানের ধরন' : 'Search mode'}>
        <button
          type="button"
          className={`veriq-mode-btn${mode === 'investigate' ? ' active' : ''}`}
          aria-pressed={mode === 'investigate'}
          onClick={() => onChangeMode('investigate')}
        >
          {isBn ? 'যাচাই' : 'Verify'}
        </button>
        <button
          type="button"
          className={`veriq-mode-btn${mode === 'search' ? ' active' : ''}`}
          aria-pressed={mode === 'search'}
          onClick={() => onChangeMode('search')}
        >
          {isBn ? 'ওয়েব সার্চ' : 'Web Search'}
        </button>
      </div>

      {menuOpen && (
        <div id="veriq-amenu" ref={attachMenuRef}>
          {!linkMode ? (
            <div className="veriq-aopts" role="menu" aria-label={isBn ? 'সংযুক্ত করুন' : 'Attach'}>
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setMenuOpen(false);
                  onToast(isBn ? 'এখানে ছবি পাঠানো যায় না।' : 'Photos cannot be sent here.');
                }}
              >
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <rect x="3.5" y="5" width="17" height="14" rx="3" />
                  <circle cx="9" cy="10" r="1.6" />
                  <path d="M5 17l5-4.5 3.5 3 2.5-2 3.5 3.5" />
                </svg>
                <span>{isBn ? 'ছবি' : 'Photo'}</span>
              </button>
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setMenuOpen(false);
                  fileInputRef.current?.click();
                }}
              >
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M7 3h7l5 5v13H7zM14 3v5h5M12 18v-6M9.5 14.5L12 12l2.5 2.5" />
                </svg>
                <span>{isBn ? 'ফাইল আপলোড' : 'Upload File'}</span>
              </button>
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setLinkMode(true);
                  setLinkInput('');
                }}
              >
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1M14 10a4 4 0 00-5.7 0l-3 3A4 4 0 0011 18.7l1-1" />
                </svg>
                <span>{isBn ? 'লিংক পেস্ট' : 'Paste Link'}</span>
              </button>
            </div>
          ) : (
            <form className="veriq-link-form" noValidate onSubmit={handleLinkSubmit}>
              <label htmlFor="veriq-linkIn">
                {isBn ? 'ওয়েব লিংক পেস্ট করুন' : 'Paste a web link'}
              </label>
              <input
                id="veriq-linkIn"
                type="url"
                inputMode="url"
                placeholder="https://"
                autoComplete="off"
                autoFocus
                value={linkInput}
                onChange={(e) => setLinkInput(e.target.value)}
              />
              <p>
                {isBn
                  ? 'VERIQ পেজটি সরাসরি খুলতে পারে না। সার্চ করে যাচাই করে।'
                  : "VERIQ can't open the page itself. It checks by searching about it."}
              </p>
              <button type="submit">{isBn ? 'লিংক যোগ করুন' : 'Add link'}</button>
            </form>
          )}
        </div>
      )}

      {attachment && (
        <div id="veriq-attached">
          <span id="veriq-attName">
            {attachment.link ? '🔗 ' : '📎 '}
            {attachment.name}
          </span>
          <button
            type="button"
            id="veriq-attDel"
            aria-label={isBn ? 'সংযুক্তি সরান' : 'Remove attachment'}
            onClick={() => setAttachment(null)}
          >
            ✕
          </button>
        </div>
      )}

      <input
        ref={fileInputRef}
        type="file"
        accept=".txt,.md,.csv,.json,text/plain"
        hidden
        onChange={handleFileChange}
      />

      <form
        className="veriq-bar"
        onSubmit={(e) => {
          e.preventDefault();
          handleTriggerSend();
        }}
      >
        <button
          ref={clipBtnRef}
          type="button"
          className="veriq-ib"
          id="veriq-clip"
          aria-label={isBn ? 'সংযুক্ত করুন' : 'Attach'}
          aria-haspopup="menu"
          aria-expanded={menuOpen}
          onClick={() => {
            setMenuOpen((prev) => !prev);
            setLinkMode(false);
          }}
        >
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M20 11.5l-8.2 8.2a5 5 0 01-7.1-7.1l8.9-8.9a3.4 3.4 0 014.8 4.8l-8.9 8.9a1.7 1.7 0 01-2.4-2.4l8.2-8.2" />
          </svg>
        </button>

        <svg className="vmark" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M3 5h5l4 9 4-9h5l-7 15h-4z" />
        </svg>

        <textarea
          ref={textareaRef}
          id="veriq-input"
          rows={1}
          maxLength={1000}
          placeholder={isBn ? 'যেকোনো প্রশ্ন করুন…' : 'Ask VERIQ anything...'}
          aria-label={isBn ? 'যেকোনো প্রশ্ন করুন…' : 'Ask VERIQ anything...'}
          value={value}
          onChange={(e) => onChangeValue(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault();
              handleTriggerSend();
            }
          }}
        />

        <button
          type="button"
          className={`veriq-ib${listening ? ' on' : ''}`}
          id="veriq-mic"
          aria-label={isBn ? 'ভয়েস ইনপুট' : 'Voice input'}
          onClick={handleMicClick}
        >
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <rect x="9" y="3" width="6" height="11" rx="3" />
            <path d="M5.5 11a6.5 6.5 0 0013 0M12 17.5V21" />
          </svg>
        </button>

        <button
          type="submit"
          className="veriq-ib"
          id="veriq-send"
          aria-label={busy ? (isBn ? 'থামান' : 'Stop') : isBn ? 'পাঠান' : 'Send'}
        >
          {busy ? (
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <rect x="7" y="7" width="10" height="10" rx="2" fill="currentColor" stroke="none" />
            </svg>
          ) : (
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path d="M12 19V5M6 11l6-6 6 6" />
            </svg>
          )}
        </button>
      </form>
    </footer>
  );
};
