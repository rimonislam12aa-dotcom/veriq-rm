import React from 'react';
import type { Language } from '../types/veriq';

export type AppView =
  | 'home'
  | 'report'
  | 'search'
  | 'methodology'
  | 'history'
  | 'evaluation'
  | 'auth'
  | 'account';

export interface HeaderProps {
  uiLanguage: Language;
  showBack: boolean;
  avatarSrc: string;
  onOpenDrawer: () => void;
  onBack: () => void;
  onOpenProfile: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  uiLanguage,
  showBack,
  avatarSrc,
  onOpenDrawer,
  onBack,
  onOpenProfile,
}) => {
  const isBn = uiLanguage === 'bn';

  return (
    <header className="veriq-header">
      <div className="left">
        <button
          type="button"
          className="veriq-ib"
          id="veriq-menu"
          onClick={onOpenDrawer}
          aria-label={isBn ? 'চ্যাট হিস্ট্রি খুলুন' : 'Open chat history'}
        >
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M4 7h16M4 12h11M4 17h16" />
          </svg>
        </button>
        <button
          type="button"
          className="veriq-ib"
          id="veriq-hback"
          onClick={onBack}
          aria-label={isBn ? 'পেছনে যান' : 'Go back'}
          style={{ visibility: showBack ? 'visible' : 'hidden' }}
        >
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M19 12H5M11 6l-6 6 6 6" />
          </svg>
        </button>
      </div>

      <div className="veriq-logo" aria-label="VERIQ">
        <svg viewBox="0 0 24 24" aria-hidden="true">
          <path d="M12 2.5l8.2 4.75v9.5L12 21.5l-8.2-4.75v-9.5z" />
          <path d="M8 11.5l3 3.5 5-6" />
        </svg>
        <span>VERIQ</span>
      </div>

      <button
        type="button"
        className="veriq-ib"
        id="veriq-user"
        onClick={onOpenProfile}
        aria-label={isBn ? 'প্রোফাইল' : 'Profile'}
      >
        {avatarSrc ? (
          <img className="avatar" src={avatarSrc} alt="" />
        ) : (
          <svg className="avatar" viewBox="0 0 40 40" aria-hidden="true">
            <circle cx="20" cy="20" r="20" fill="#000" />
            <circle cx="20" cy="15.5" r="7" fill="#fff" />
            <path
              d="M6.5 34.8c2.3-7 7.4-10 13.5-10s11.2 3 13.5 10a20 20 0 01-27 0z"
              fill="#fff"
            />
          </svg>
        )}
      </button>
    </header>
  );
};
