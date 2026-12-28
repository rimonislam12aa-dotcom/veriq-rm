import React, { useEffect, useRef } from 'react';
import type { Language } from '../types/veriq';
import type { SourceSheetItem } from '../utils/veriqAdapter';
import { toSafeExternalUrl } from '../utils/url';

interface SourcesBottomSheetProps {
  open: boolean;
  uiLanguage: Language;
  cited: SourceSheetItem[];
  more: SourceSheetItem[];
  onClose: () => void;
}

export const SourcesBottomSheet: React.FC<SourcesBottomSheetProps> = ({
  open,
  uiLanguage,
  cited,
  more,
  onClose,
}) => {
  const isBn = uiLanguage === 'bn';
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const touchStartRef = useRef<{ x: number; y: number } | null>(null);

  useEffect(() => {
    if (!open) return;
    if (bodyRef.current) bodyRef.current.scrollTop = 0;
    closeBtnRef.current?.focus();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const renderGroup = (
    heading: string,
    items: SourceSheetItem[],
    note?: string
  ) => {
    if (items.length === 0) return null;
    return (
      <div className="veriq-src-group">
        <h3>{heading}</h3>
        {note && <p>{note}</p>}
        {items.map((item) => {
          const safeUrl = toSafeExternalUrl(item.url);
          if (!safeUrl) return null;
          const initial = (item.host || '?').charAt(0).toUpperCase();
          return (
            <a
              key={`${item.id}-${safeUrl}`}
              className="veriq-srow"
              href={safeUrl}
              target="_blank"
              rel="noopener noreferrer"
            >
              <b>{item.title || item.host}</b>
              <span>
                <i className="veriq-fav" aria-hidden="true">
                  {initial}
                </i>
                <span>
                  {item.host}
                  {item.publisher && item.publisher !== item.host
                    ? ` · ${item.publisher}`
                    : ''}
                  {item.id ? ` · [${item.id}]` : ''}
                </span>
              </span>
            </a>
          );
        })}
      </div>
    );
  };

  return (
    <>
      <div
        className="veriq-scrim veriq-scrim-high"
        aria-hidden="true"
        onClick={onClose}
      />
      <section
        id="veriq-srcSheet"
        role="dialog"
        aria-modal="true"
        aria-labelledby="veriq-srcTitle"
        onTouchStart={(e) => {
          touchStartRef.current = {
            x: e.touches[0].clientX,
            y: e.touches[0].clientY,
          };
        }}
        onTouchEnd={(e) => {
          const start = touchStartRef.current;
          touchStartRef.current = null;
          if (!start) return;
          const dx = e.changedTouches[0].clientX - start.x;
          const dy = e.changedTouches[0].clientY - start.y;
          if (dy > 80 && dy > Math.abs(dx) && (bodyRef.current?.scrollTop ?? 0) <= 0) {
            onClose();
          }
        }}
      >
        <div className="veriq-shead">
          <button
            ref={closeBtnRef}
            type="button"
            id="veriq-srcX"
            aria-label={isBn ? 'বন্ধ করুন' : 'Close'}
            onClick={onClose}
          >
            ×
          </button>
          <h2 id="veriq-srcTitle">{isBn ? 'সূত্র' : 'Sources'}</h2>
          <span aria-hidden="true" />
        </div>

        <div id="veriq-srcBody" ref={bodyRef}>
          {cited.length === 0 && more.length === 0 ? (
            <p className="veriq-note" style={{ paddingTop: 16 }}>
              {isBn
                ? 'এই অনুসন্ধানে কোনো যাচাইকৃত সূত্র লিংক পাওয়া যায়নি।'
                : 'No verified external source links were returned for this query.'}
            </p>
          ) : (
            <>
              {renderGroup(
                isBn ? 'উদ্ধৃত সূত্র' : 'Citations',
                cited
              )}
              {renderGroup(
                isBn ? 'আরও সূত্র' : 'More sources',
                more,
                isBn
                  ? 'সার্চে পাওয়া গেছে, দাবিতে সরাসরি উদ্ধৃত হয়নি।'
                  : 'Retrieved during search, not directly cited in the claim bullets.'
              )}
            </>
          )}
        </div>
      </section>
    </>
  );
};
