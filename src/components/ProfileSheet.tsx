import React, { useEffect, useRef, useState } from 'react';
import type { HistoryEntry, Language } from '../types/veriq';
import type { CurrentSessionInfoResponse } from '../utils/veriqAdapter';
import type { PublicUserSummary } from '../utils/userApiKeysApi';
import type { AuthFormMode, AuthStatus } from '../utils/userAuthState';
import { ApiKeysPanel } from './ApiKeysPanel';

export interface VeriqUserPrefs {
  name: string;
  email?: string;
  job?: string;
  defaultMode: 'investigate' | 'search';
  followups: boolean;
  size: '0.92' | '1' | '1.12' | '1.25';
  calm: boolean;
}

type ProfilePanel = 'main' | 'info' | 'pref' | 'session' | 'apikeys' | 'feed' | 'help' | 'priv' | 'terms';

interface ProfileSheetProps {
  open: boolean;
  uiLanguage: Language;
  prefs: VeriqUserPrefs;
  avatarSrc: string;
  history: HistoryEntry[];
  threadCount?: number;
  sessionInfo?: CurrentSessionInfoResponse | null;
  sessionBusy?: boolean;
  authStatus?: AuthStatus;
  authUser?: PublicUserSummary | null;
  onRefreshSession?: () => void;
  onRenewSession?: () => void;
  onRotateSession?: () => void;
  onRevokeSession?: () => void;
  onOpenAuth?: (mode: AuthFormMode) => void;
  onOpenAccount?: () => void;
  onClose: () => void;
  onChangeLanguage: (lang: Language) => void;
  onUpdatePrefs: (patch: Partial<VeriqUserPrefs>) => void;
  onChangeAvatar: (dataUrl: string) => void;
  onClearHistory: () => void;
  onCopyAllChats?: () => void;
  onOpenMethodology: () => void;
  onOpenEvaluation: () => void;
  onToast: (message: string) => void;
}

export const ProfileSheet: React.FC<ProfileSheetProps> = ({
  open,
  uiLanguage,
  prefs,
  avatarSrc,
  history,
  threadCount = 0,
  sessionInfo = null,
  sessionBusy = false,
  authStatus = 'unauthenticated',
  authUser = null,
  onRefreshSession,
  onRenewSession,
  onRotateSession,
  onRevokeSession,
  onOpenAuth,
  onOpenAccount,
  onClose,
  onChangeLanguage,
  onUpdatePrefs,
  onChangeAvatar,
  onClearHistory,
  onCopyAllChats,
  onOpenMethodology,
  onOpenEvaluation,
  onToast,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const [panel, setPanel] = useState<ProfilePanel>('main');
  const [confirmClear, setConfirmClear] = useState(false);
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const [feedbackText, setFeedbackText] = useState('');
  const isBn = uiLanguage === 'bn';
  const loc = isBn ? 'bn-BD' : 'en';

  useEffect(() => {
    if (open) {
      setPanel('main');
      setConfirmClear(false);
      setConfirmRevoke(false);
      onRefreshSession?.();
    }
  }, [open]);

  useEffect(() => {
    if (bodyRef.current) bodyRef.current.scrollTop = 0;
  }, [panel]);

  if (!open) return null;

  const panelTitle: Record<ProfilePanel, string> = {
    main: '',
    info: isBn ? 'ব্যক্তিগত তথ্য' : 'Personal info',
    pref: isBn ? 'সেটিংস' : 'Settings',
    session: isBn ? 'সেশন ও সিঙ্ক' : 'Session & sync',
    apikeys: isBn ? 'API কী ব্যবস্থাপনা' : 'API keys',
    feed: isBn ? 'মতামত' : 'Feedback',
    help: isBn ? 'সাহায্য' : 'Help',
    priv: isBn ? 'গোপনীয়তা নীতি' : 'Privacy Policy',
    terms: isBn ? 'ব্যবহারের শর্ত' : 'Terms of Service',
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;

    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement('canvas');
      const side = Math.min(img.width, img.height);
      canvas.width = 128;
      canvas.height = 128;
      const ctx = canvas.getContext('2d');
      if (ctx) {
        ctx.drawImage(
          img,
          (img.width - side) / 2,
          (img.height - side) / 2,
          side,
          side,
          0,
          0,
          128,
          128
        );
        const data = canvas.toDataURL('image/jpeg', 0.85);
        onChangeAvatar(data);
      }
      URL.revokeObjectURL(url);
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      onToast(isBn ? 'ছবিটি খোলা যায়নি।' : 'That image could not be opened.');
    };
    img.src = url;
  };

  const handleCopyAllChats = async () => {
    if (onCopyAllChats) {
      onCopyAllChats();
      return;
    }
    if (history.length === 0) {
      onToast(isBn ? 'কপি করার মতো কোনো চ্যাট নেই।' : 'No chats to copy.');
      return;
    }
    const qLabel = isBn ? 'প্রশ্ন' : 'Question';
    const aLabel = isBn ? 'উত্তর' : 'Answer';
    const text = history
      .map((entry) => {
        if (entry.type === 'investigation' && entry.report) {
          const sources = entry.report.sections.sourceAnalysis
            .map((s) => `- ${s.originalTitle}: ${s.relevantFinding} (${s.url})`)
            .join('\n');
          return `${qLabel}: ${entry.query}\n${aLabel}: ${entry.report.sections.directAnswer}${sources ? `\n${sources}` : ''}`;
        }
        if (entry.type === 'search' && entry.searchResult) {
          const sources = entry.searchResult.sources
            .map((s) => `- ${s.originalTitle}: ${s.snippet} (${s.url})`)
            .join('\n');
          return `${qLabel}: ${entry.query}\n${aLabel}: ${entry.searchResult.overview}${sources ? `\n${sources}` : ''}`;
        }
        return `${qLabel}: ${entry.query}`;
      })
      .join('\n\n---\n\n');

    try {
      await navigator.clipboard.writeText(text);
      onToast(isBn ? 'চ্যাট কপি হয়েছে।' : 'Chats copied.');
    } catch {
      onToast(isBn ? 'এখানে কপি করা যাচ্ছে না।' : 'Copying is not allowed here.');
    }
  };

  const handleCopyFeedback = async () => {
    const trimmed = feedbackText.trim();
    if (!trimmed) return;
    try {
      await navigator.clipboard.writeText(trimmed);
      onToast(isBn ? 'মতামত কপি হয়েছে।' : 'Feedback copied.');
    } catch {
      onToast(isBn ? 'এখানে কপি করা যাচ্ছে না।' : 'Copying is not allowed here.');
    }
  };

  const handleClearClick = () => {
    if (!confirmClear) {
      setConfirmClear(true);
      return;
    }
    setConfirmClear(false);
    onClearHistory();
    onClose();
  };

  const handleRevokeClick = () => {
    if (!confirmRevoke) {
      setConfirmRevoke(true);
      return;
    }
    setConfirmRevoke(false);
    onRevokeSession?.();
  };

  const isAuthenticated = authStatus === 'authenticated' && Boolean(authUser);
  const displayName = isAuthenticated && authUser
    ? authUser.displayName
    : prefs.name.trim() || (isBn ? 'আপনার প্রোফাইল' : 'Your profile');
  const displaySub = isAuthenticated && authUser
    ? authUser.email
    : prefs.email?.trim() || (isBn ? 'সাইন ইন করা নেই' : 'Not signed in');
  const totalSavedCount = threadCount + history.length;

  const formatIso = (raw?: string) => {
    if (!raw) return '—';
    try {
      return new Date(raw).toLocaleString(isBn ? 'bn-BD' : 'en-GB', {
        dateStyle: 'medium',
        timeStyle: 'short',
      });
    } catch {
      return raw;
    }
  };

  return (
    <section
      id="veriq-sheet"
      className={panel === 'main' ? 'main' : undefined}
      aria-label={isBn ? 'প্রোফাইল' : 'Profile'}
    >
      <div className="veriq-phead">
        <button
          type="button"
          className="veriq-ib"
          onClick={() => {
            if (panel !== 'main') {
              setPanel('main');
              setConfirmClear(false);
              setConfirmRevoke(false);
              return;
            }
            setConfirmClear(false);
            onClose();
          }}
          aria-label={
            panel === 'main'
              ? isBn
                ? 'বন্ধ করুন'
                : 'Close'
              : isBn
                ? 'পেছনে যান'
                : 'Go back'
          }
        >
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path
              d={
                panel === 'main'
                  ? 'M6 6l12 12M18 6L6 18'
                  : 'M15 5l-7 7 7 7'
              }
            />
          </svg>
        </button>
        {panel !== 'main' && <h2>{panelTitle[panel]}</h2>}
      </div>

      <div className="veriq-pbody" ref={bodyRef}>
        {panel === 'main' && (
          <div>
            <div className="veriq-gcard veriq-acct">
              <div className="veriq-arow">
                <div className="veriq-avwrap">
                  {avatarSrc ? (
                    <img id="veriq-pImg" src={avatarSrc} alt="" />
                  ) : (
                    <div id="veriq-pDefault" aria-hidden="true">
                      {(prefs.name.trim() || 'V').charAt(0).toUpperCase()}
                    </div>
                  )}
                  <button
                    type="button"
                    className="veriq-av-pick"
                    aria-label={isBn ? 'ছবি বেছে নিন' : 'Choose photo'}
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <svg viewBox="0 0 24 24" aria-hidden="true">
                      <path d="M4 20l4-1L19 8l-3-3L5 16zM14 7l3 3" />
                    </svg>
                  </button>
                </div>
                <div className="veriq-atext">
                  <b>{displayName}</b>
                  <small>{displaySub}</small>
                </div>
              </div>
              {isAuthenticated && onOpenAccount ? (
                <button
                  type="button"
                  className="veriq-manage"
                  onClick={() => {
                    onClose();
                    onOpenAccount();
                  }}
                >
                  {isBn ? 'অ্যাকাউন্ট ড্যাশবোর্ড খুলুন' : 'Open account dashboard'}
                </button>
              ) : onOpenAuth ? (
                <div className="mt-4 grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    className="min-h-[42px] rounded-full bg-white px-3 text-[13.5px] font-bold text-black hover:opacity-90 whitespace-nowrap"
                    onClick={() => {
                      onClose();
                      onOpenAuth('login');
                    }}
                  >
                    {isBn ? 'সাইন ইন' : 'Sign in'}
                  </button>
                  <button
                    type="button"
                    className="min-h-[42px] rounded-full bg-[#262626] px-3 text-[13.5px] font-semibold text-white hover:bg-[#333] whitespace-nowrap"
                    onClick={() => {
                      onClose();
                      onOpenAuth('register');
                    }}
                  >
                    {isBn ? 'রেজিস্টার' : 'Register'}
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  className="veriq-manage"
                  onClick={() => setPanel('info')}
                >
                  {isBn ? 'VERIQ অ্যাকাউন্ট ম্যানেজ করুন' : 'Manage your VERIQ account'}
                </button>
              )}
              <input
                ref={fileInputRef}
                type="file"
                accept="image/*"
                hidden
                onChange={handleFileChange}
              />
            </div>

            <div className="veriq-gcard">
              <button
                type="button"
                className="veriq-set item"
                onClick={() => setPanel('info')}
              >
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <circle cx="12" cy="8" r="4" />
                  <path d="M4 20c1.5-4 4.5-6 8-6s6.5 2 8 6" />
                </svg>
                <span>{isBn ? 'ব্রাউজার প্রোফাইল তথ্য' : 'Local profile info'}</span>
              </button>

              <label className="veriq-set item">
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <circle cx="12" cy="12" r="9" />
                  <path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18" />
                </svg>
                <span>{isBn ? 'ভাষা' : 'Language'}</span>
                <select
                  value={uiLanguage}
                  onChange={(e) => onChangeLanguage(e.target.value === 'en' ? 'en' : 'bn')}
                >
                  <option value="bn">বাংলা</option>
                  <option value="en">English</option>
                </select>
              </label>

              <button
                type="button"
                className="veriq-set item"
                onClick={() => setPanel('pref')}
              >
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <circle cx="12" cy="12" r="3" />
                  <path d="M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-2.7 1.1V21a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-2.7-1.1l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1A1.6 1.6 0 0 0 3.1 14H3a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.1-2.7l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1A1.6 1.6 0 0 0 9.7 3.4V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 2.7 1.1l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0 1.1 2.7h.7a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1.4z" />
                </svg>
                <span>{isBn ? 'সেটিংস' : 'Settings'}</span>
              </button>

              <button
                type="button"
                className="veriq-set item"
                onClick={() => {
                  onRefreshSession?.();
                  setPanel('session');
                }}
              >
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M12 3l8 4v6c0 5-3.5 7.5-8 8-4.5-.5-8-3-8-8V7l8-4z" />
                  <path d="M9 12l2 2 4-4" />
                </svg>
                <span>{isBn ? 'সেশন ও সিঙ্ক' : 'Session & sync'}</span>
              </button>

              <button
                type="button"
                className="veriq-set item"
                onClick={() => setPanel('apikeys')}
              >
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <circle cx="8" cy="12" r="4" />
                  <path d="M12 12h9M18 12v3M21 12v2" />
                </svg>
                <span>{isBn ? 'API কী ব্যবস্থাপনা' : 'API keys'}</span>
              </button>

              <button
                type="button"
                className="veriq-set item"
                onClick={() => setPanel('feed')}
              >
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M4 4h16v13H8l-4 4zM12 8v4M12 14.5v.1" />
                </svg>
                <span>{isBn ? 'মতামত' : 'Feedback'}</span>
              </button>

              <button
                type="button"
                className="veriq-set item"
                onClick={() => setPanel('help')}
              >
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <circle cx="12" cy="12" r="9" />
                  <path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .9-1 1.7M12 17v.1" />
                </svg>
                <span>{isBn ? 'সাহায্য' : 'Help'}</span>
              </button>
            </div>

            <div className="veriq-pfoot">
              <button type="button" onClick={() => setPanel('priv')}>
                {isBn ? 'গোপনীয়তা নীতি' : 'Privacy Policy'}
              </button>
              <span aria-hidden="true">•</span>
              <button type="button" onClick={() => setPanel('terms')}>
                {isBn ? 'ব্যবহারের শর্ত' : 'Terms of Service'}
              </button>
            </div>
          </div>
        )}

        {panel === 'info' && (
          <div>
            <div className="veriq-gcard">
              <label className="veriq-set col">
                <span>{isBn ? 'আপনার নাম' : 'Your name'}</span>
                <input
                  type="text"
                  maxLength={40}
                  autoComplete="name"
                  placeholder={isBn ? 'নাম' : 'Name'}
                  value={prefs.name}
                  onChange={(e) => onUpdatePrefs({ name: e.target.value })}
                />
              </label>
              <label className="veriq-set col">
                <span>{isBn ? 'ইমেইল (ঐচ্ছিক)' : 'Email (optional)'}</span>
                <input
                  type="email"
                  maxLength={80}
                  autoComplete="email"
                  inputMode="email"
                  placeholder="name@example.com"
                  value={prefs.email || ''}
                  onChange={(e) => onUpdatePrefs({ email: e.target.value })}
                />
              </label>
              <label className="veriq-set col">
                <span>{isBn ? 'পেশা (ঐচ্ছিক)' : 'Profession (optional)'}</span>
                <input
                  type="text"
                  maxLength={60}
                  value={prefs.job || ''}
                  onChange={(e) => onUpdatePrefs({ job: e.target.value })}
                />
              </label>
              {avatarSrc && (
                <button
                  type="button"
                  className="veriq-set"
                  onClick={() => onChangeAvatar('')}
                >
                  <span>{isBn ? 'ছবি সরান' : 'Remove photo'}</span>
                </button>
              )}
            </div>
            <p className="veriq-note">
              {isBn
                ? 'এই নাম, ইমেইল, পেশা ও ছবি শুধু এই ডিভাইসের ব্রাউজারে থাকে এবং AI-কে পাঠানো হয় না। সার্ভার-সংরক্ষিত VERIQ অ্যাকাউন্ট আলাদাভাবে “অ্যাকাউন্ট ড্যাশবোর্ড” থেকে পরিচালিত হয়।'
                : 'These local name, email, profession, and photo fields stay in this browser only and are never sent to the AI. Server-backed VERIQ accounts are managed separately via Sign in / Account Dashboard.'}
            </p>
          </div>
        )}

        {panel === 'pref' && (
          <div>
            <div className="veriq-gcard">
              <label className="veriq-set">
                <span>{isBn ? 'ডিফল্ট মোড' : 'Default mode'}</span>
                <select
                  value={prefs.defaultMode}
                  onChange={(e) =>
                    onUpdatePrefs({
                      defaultMode: e.target.value === 'search' ? 'search' : 'investigate',
                    })
                  }
                >
                  <option value="investigate">{isBn ? 'যাচাই' : 'Verify'}</option>
                  <option value="search">{isBn ? 'সার্চ' : 'Search'}</option>
                </select>
              </label>
              <label className="veriq-set">
                <span>{isBn ? 'পরবর্তী প্রশ্নের পরামর্শ' : 'Follow-up suggestions'}</span>
                <input
                  type="checkbox"
                  checked={prefs.followups}
                  onChange={(e) => onUpdatePrefs({ followups: e.target.checked })}
                />
              </label>
              <label className="veriq-set">
                <span>{isBn ? 'লেখার আকার' : 'Text size'}</span>
                <select
                  value={prefs.size}
                  onChange={(e) => {
                    const v = e.target.value;
                    if (v === '0.92' || v === '1' || v === '1.12' || v === '1.25') {
                      onUpdatePrefs({ size: v });
                    }
                  }}
                >
                  <option value="0.92">{isBn ? 'ছোট' : 'Small'}</option>
                  <option value="1">{isBn ? 'স্বাভাবিক' : 'Normal'}</option>
                  <option value="1.12">{isBn ? 'বড়' : 'Large'}</option>
                  <option value="1.25">{isBn ? 'খুব বড়' : 'Extra large'}</option>
                </select>
              </label>
              <label className="veriq-set">
                <span>{isBn ? 'অ্যানিমেশন কমান' : 'Reduce animation'}</span>
                <input
                  type="checkbox"
                  checked={prefs.calm}
                  onChange={(e) => onUpdatePrefs({ calm: e.target.checked })}
                />
              </label>
            </div>

            <h3>{isBn ? 'আপনার তথ্য' : 'Your data'}</h3>
            <p className="veriq-note">
              {isBn ? 'সংরক্ষিত চ্যাট ও ইতিহাস: ' : 'Saved chats & history: '}
              {totalSavedCount.toLocaleString(loc)}
            </p>
            <div className="veriq-gcard">
              <button
                type="button"
                className="veriq-set"
                onClick={() => {
                  onClose();
                  onOpenMethodology();
                }}
              >
                <span>{isBn ? 'পদ্ধতি (Methodology)' : 'Methodology'}</span>
              </button>
              <button
                type="button"
                className="veriq-set text-emerald-400 font-semibold"
                onClick={() => {
                  onClose();
                  onOpenEvaluation();
                }}
              >
                <span>{isBn ? 'মূল্যায়ন ড্যাশবোর্ড (Evaluation)' : 'Live Evaluation Dashboard'}</span>
              </button>
              <button type="button" className="veriq-set" onClick={handleCopyAllChats}>
                <span>{isBn ? 'সব চ্যাট কপি করুন' : 'Copy all chats'}</span>
              </button>
              <button
                type="button"
                id="veriq-clear"
                className="veriq-set"
                onClick={handleClearClick}
              >
                <span>
                  {confirmClear
                    ? isBn
                      ? 'নিশ্চিত করতে আবার ট্যাপ করুন'
                      : 'Tap again to confirm'
                    : isBn
                      ? 'সব চ্যাট মুছুন'
                      : 'Delete all chats'}
                </span>
              </button>
            </div>
          </div>
        )}

        {panel === 'apikeys' && (
          <ApiKeysPanel uiLanguage={uiLanguage} onToast={onToast} />
        )}

        {panel === 'session' && (
          <div>
            <div className="veriq-gcard veriq-pad">
              <div className="veriq-session-kv">
                <span>{isBn ? 'অবস্থা:' : 'Status:'}</span>
                <strong>
                  {sessionInfo?.hasSession && sessionInfo?.valid !== false
                    ? isBn
                      ? 'সক্রিয় বেনামি সেশন'
                      : 'Active anonymous session'
                    : isBn
                      ? 'এখনো কোনো সার্ভার সেশন নেই'
                      : 'No server session yet'}
                </strong>
              </div>
              {sessionInfo?.backend && (
                <div className="veriq-session-kv">
                  <span>{isBn ? 'স্টোরেজ:' : 'Storage:'}</span>
                  <strong>{sessionInfo.backend}</strong>
                </div>
              )}
              {sessionInfo?.session?.expiresAt && (
                <div className="veriq-session-kv">
                  <span>{isBn ? 'মেয়াদ:' : 'Expires:'}</span>
                  <strong>{formatIso(sessionInfo.session.expiresAt)}</strong>
                </div>
              )}
            </div>

            <div className="veriq-gcard">
              {onRenewSession && (
                <button
                  type="button"
                  className="veriq-set"
                  disabled={sessionBusy || !sessionInfo?.hasSession}
                  onClick={onRenewSession}
                >
                  <span>{isBn ? 'সেশনের মেয়াদ বাড়ান' : 'Renew session'}</span>
                </button>
              )}
              {onRotateSession && (
                <button
                  type="button"
                  className="veriq-set"
                  disabled={sessionBusy || !sessionInfo?.hasSession}
                  onClick={onRotateSession}
                >
                  <span>{isBn ? 'সেশন টোকেন রোটেট করুন' : 'Rotate session token'}</span>
                </button>
              )}
              {onRevokeSession && (
                <button
                  type="button"
                  className="veriq-set"
                  disabled={sessionBusy || !sessionInfo?.hasSession}
                  style={{ color: '#fff' }}
                  onClick={handleRevokeClick}
                >
                  <span>
                    {confirmRevoke
                      ? isBn
                        ? 'বাতিল করতে আবার ট্যাপ করুন'
                        : 'Tap again to revoke'
                      : isBn
                        ? 'বর্তমান সেশন বাতিল করুন'
                        : 'Revoke current session'}
                  </span>
                </button>
              )}
            </div>

            <p className="veriq-note">
              {isBn
                ? 'এটি বেনামি অনুসন্ধান ও ইতিহাস সেশন (HttpOnly কুকি)। আপনার নিবন্ধিত VERIQ অ্যাকাউন্ট সেশন ও অর্গানাইজেশন অনুমতি “অ্যাকাউন্ট ড্যাশবোর্ড”-এ আলাদাভাবে পরিচালিত হয়।'
                : 'This manages your anonymous search and history session cookie. Registered VERIQ account sessions and organization permissions are managed separately in Account Dashboard.'}
            </p>
          </div>
        )}

        {panel === 'feed' && (
          <div>
            <p className="veriq-note">
              {isBn
                ? 'ব্যাকএন্ডে সরাসরি মতামত পাঠানোর ব্যবস্থা এখনো যুক্ত নেই। লিখে কপি করুন, তারপর আমাদের পাঠান।'
                : 'Direct server feedback submission is not available yet. Write your note, copy it, and send it to us.'}
            </p>
            <textarea
              id="veriq-fbText"
              rows={6}
              maxLength={1000}
              value={feedbackText}
              onChange={(e) => setFeedbackText(e.target.value)}
              placeholder={isBn ? 'আপনার মতামত লিখুন…' : 'Write your feedback...'}
            />
            <button
              type="button"
              className="veriq-manage"
              onClick={handleCopyFeedback}
            >
              {isBn ? 'মতামত কপি করুন' : 'Copy feedback'}
            </button>
          </div>
        )}

        {panel === 'help' && (
          <div className="veriq-gcard veriq-pad">
            <b>{isBn ? 'VERIQ কীভাবে যাচাই করে?' : 'How does VERIQ check?'}</b>
            <ul className="veriq-info-list">
              <li>
                {isBn
                  ? 'OpenAlex, CrossRef, World Bank, PubMed, DOAJ, সরকারি/প্রাতিষ্ঠানিক RSS, Google News ও Wikipedia থেকে প্রাসঙ্গিক প্রমাণ খোঁজা হয়।'
                  : 'Relevant evidence is retrieved from OpenAlex, CrossRef, World Bank, PubMed, DOAJ, official/institutional RSS, Google News, and Wikipedia.'}
              </li>
              <li>
                {isBn
                  ? 'শুধু ব্যাকএন্ডে যাচাই করা আসল পেজকেই সূত্র হিসেবে লিংক করা হয়।'
                  : 'Only verified pages returned by the backend are linked as sources.'}
              </li>
              <li>
                {isBn
                  ? 'পক্ষে ও বিপক্ষের প্রমাণ আলাদাভাবে দেখানো হয়। পর্যাপ্ত প্রমাণ না থাকলে অপর্যাপ্ত/অনিশ্চিত অবস্থা জানানো হয়।'
                  : 'Supporting and opposing evidence are separated. When evidence is insufficient, an unclear or insufficient-evidence state is shown.'}
              </li>
              <li>
                {isBn
                  ? 'AI ভুল করতে পারে, তাই গুরুত্বপূর্ণ সিদ্ধান্তের আগে মূল সূত্র খুলে দেখুন।'
                  : 'AI can make mistakes, so open the original sources before important decisions.'}
              </li>
            </ul>
          </div>
        )}

        {panel === 'priv' && (
          <div className="veriq-gcard veriq-pad">
            <ul className="veriq-info-list">
              <li>
                {isBn
                  ? 'নাম, ইমেইল, পেশা, ছবি ও পছন্দগুলো শুধু এই ডিভাইসের ব্রাউজারে সেভ থাকে।'
                  : 'Your name, email, profession, photo and preferences stay in this device’s browser.'}
              </li>
              <li>
                {isBn
                  ? 'আপনার অনুসন্ধান প্রশ্নগুলো প্রাসঙ্গিক সূত্র খোঁজা ও বিশ্লেষণের জন্য VERIQ ব্যাকএন্ড সার্ভারে পাঠানো হয়।'
                  : 'Your queries are sent to the VERIQ backend server for source retrieval and evidence analysis.'}
              </li>
              <li>
                {isBn
                  ? 'কথোপকথন ও অনুসন্ধান ইতিহাস নিরাপদ বেনামি HttpOnly সেশনের অধীনে আলাদাভাবে সংরক্ষিত থাকে।'
                  : 'Conversation threads and search history are isolated under an anonymous HttpOnly session cookie.'}
              </li>
              <li>
                {isBn
                  ? 'প্রোফাইলের নাম, ইমেইল, পেশা ও ছবি কখনোই AI বিশ্লেষণে পাঠানো হয় না।'
                  : 'Your profile name, email, profession and photo are never sent to the AI.'}
              </li>
            </ul>
          </div>
        )}

        {panel === 'terms' && (
          <div className="veriq-gcard veriq-pad">
            <ul className="veriq-info-list">
              <li>
                {isBn
                  ? 'VERIQ একটি প্রমাণ-ভিত্তিক সহায়তা অ্যাপ। AI বিশ্লেষণ ভুল বা অসম্পূর্ণ হতে পারে।'
                  : 'VERIQ is an evidence-assisted tool. AI analysis can be incomplete or wrong.'}
              </li>
              <li>
                {isBn
                  ? 'চিকিৎসা, আইন বা আর্থিক সিদ্ধান্তের ক্ষেত্রে যোগ্য বিশেষজ্ঞের পরামর্শ নিন।'
                  : 'Consult a qualified professional before medical, legal or financial decisions.'}
              </li>
              <li>
                {isBn
                  ? 'কোনো তথ্য শেয়ার করার আগে মূল সূত্রগুলো খুলে মিলিয়ে দেখুন।'
                  : 'Open and verify the original sources before sharing any claim.'}
              </li>
            </ul>
          </div>
        )}
      </div>
    </section>
  );
};
