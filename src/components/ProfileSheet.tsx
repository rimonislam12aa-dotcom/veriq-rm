import React, { useRef, useState } from 'react';
import type { HistoryEntry, Language } from '../types/veriq';

export interface VeriqUserPrefs {
  name: string;
  defaultMode: 'investigate' | 'search';
  followups: boolean;
  size: '0.92' | '1' | '1.12' | '1.25';
  calm: boolean;
}

interface ProfileSheetProps {
  open: boolean;
  uiLanguage: Language;
  prefs: VeriqUserPrefs;
  avatarSrc: string;
  history: HistoryEntry[];
  onClose: () => void;
  onChangeLanguage: (lang: Language) => void;
  onUpdatePrefs: (patch: Partial<VeriqUserPrefs>) => void;
  onChangeAvatar: (dataUrl: string) => void;
  onClearHistory: () => void;
  onOpenMethodology: () => void;
  onToast: (message: string) => void;
}

export const ProfileSheet: React.FC<ProfileSheetProps> = ({
  open,
  uiLanguage,
  prefs,
  avatarSrc,
  history,
  onClose,
  onChangeLanguage,
  onUpdatePrefs,
  onChangeAvatar,
  onClearHistory,
  onOpenMethodology,
  onToast,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const isBn = uiLanguage === 'bn';

  if (!open) return null;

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

  const handleClearClick = () => {
    if (!confirmClear) {
      setConfirmClear(true);
      return;
    }
    setConfirmClear(false);
    onClearHistory();
    onClose();
  };

  return (
    <section
      id="veriq-sheet"
      aria-label={isBn ? 'প্রোফাইল' : 'Profile'}
    >
      <div className="veriq-phead">
        <button
          type="button"
          className="veriq-ib"
          onClick={() => {
            setConfirmClear(false);
            onClose();
          }}
          aria-label={isBn ? 'পেছনে যান' : 'Go back'}
        >
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M15 5l-7 7 7 7" />
          </svg>
        </button>
        <h2>{isBn ? 'প্রোফাইল' : 'Profile'}</h2>
      </div>

      <div className="veriq-pbody">
        <div className="veriq-who">
          {avatarSrc ? (
            <img id="veriq-pImg" src={avatarSrc} alt="" />
          ) : (
            <div id="veriq-pDefault" aria-hidden="true">
              <svg viewBox="0 0 24 24">
                <circle cx="12" cy="8.5" r="3.5" />
                <path d="M5 20c1-4 4-5.5 7-5.5s6 1.5 7 5.5" />
              </svg>
            </div>
          )}
          <div className="veriq-pbtns">
            <button
              type="button"
              className="veriq-pbtn"
              onClick={() => fileInputRef.current?.click()}
            >
              {isBn ? 'ছবি বেছে নিন' : 'Choose photo'}
            </button>
            {avatarSrc && (
              <button
                type="button"
                className="veriq-pbtn"
                onClick={() => onChangeAvatar('')}
              >
                {isBn ? 'ছবি সরান' : 'Remove photo'}
              </button>
            )}
          </div>
          <input
            ref={fileInputRef}
            type="file"
            accept="image/*"
            hidden
            onChange={handleFileChange}
          />
        </div>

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

        <h3>{isBn ? 'উত্তর' : 'Answers'}</h3>
        <label className="veriq-set">
          <span>{isBn ? 'ভাষা' : 'Language'}</span>
          <select
            value={uiLanguage}
            onChange={(e) => onChangeLanguage(e.target.value === 'en' ? 'en' : 'bn')}
          >
            <option value="bn">বাংলা</option>
            <option value="en">English</option>
          </select>
        </label>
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

        <h3>{isBn ? 'আরাম' : 'Comfort'}</h3>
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

        <h3>{isBn ? 'আপনার তথ্য' : 'Your data'}</h3>
        <p>
          {isBn ? 'সংরক্ষিত চ্যাট: ' : 'Saved chats: '}
          {history.length.toLocaleString(isBn ? 'bn-BD' : 'en')}
        </p>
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

        <p>
          {isBn
            ? 'নাম, ছবি ও সেটিংস শুধু এই ব্রাউজারে সেভ থাকে। ইতিহাস বর্তমান সেশনের সাথে সিঙ্ক হয়। কোনো লগইন নেই।'
            : 'Your name, photo and settings are saved only in this browser. History syncs with your active session. There is no sign-in.'}
        </p>
      </div>
    </section>
  );
};
