import React from 'react';
import { VeriqLogo } from './VeriqLogo';
import { TRANSLATIONS } from '../i18n/translations';
import type { Language } from '../types/veriq';

export type AppView = 'home' | 'report' | 'search' | 'methodology' | 'history';

interface HeaderProps {
  uiLanguage: Language;
  onChangeLanguage: (lang: Language) => void;
  activeView: AppView;
  onNavigate: (view: AppView) => void;
  hasActiveReport: boolean;
  hasActiveSearch: boolean;
}

export const Header: React.FC<HeaderProps> = ({
  uiLanguage,
  onChangeLanguage,
  activeView,
  onNavigate,
  hasActiveReport,
  hasActiveSearch,
}) => {
  const t = TRANSLATIONS[uiLanguage];

  const reportLabel = uiLanguage === 'bn' ? 'প্রতিবেদন' : 'Report';

  const navItems: Array<{ id: AppView; label: string; enabled: boolean }> = [
    {
      id: 'home',
      label: t.nav.investigate,
      enabled: true,
    },
    ...(hasActiveReport
      ? [
          {
            id: 'report' as AppView,
            label: reportLabel,
            enabled: true,
          },
        ]
      : []),
    {
      id: hasActiveSearch ? 'search' : 'home',
      label: t.nav.search,
      enabled: true,
    },
    {
      id: 'methodology',
      label: t.nav.methodology,
      enabled: true,
    },
    {
      id: 'history',
      label: t.nav.history,
      enabled: true,
    },
  ];

  const isNavActive = (item: { id: AppView; label: string }) => {
    if (item.label === t.nav.investigate) {
      return activeView === 'home';
    }
    if (item.label === reportLabel) {
      return activeView === 'report';
    }
    if (item.label === t.nav.search) {
      return activeView === 'search';
    }
    return activeView === item.id;
  };

  return (
    <header className="sticky top-0 z-30 bg-white/95 backdrop-blur-sm border-b border-slate-200">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4 sm:gap-8">
        {/* Zone 1: Brand Wordmark */}
        <button
          type="button"
          onClick={() => onNavigate('home')}
          className="cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#16C7B7] rounded shrink-0"
          aria-label="VERIQ Home"
        >
          <VeriqLogo variant="light" size="md" />
        </button>

        {/* Zone 2: Concise single-line navigation links */}
        <nav
          className="hidden md:flex items-center gap-6 text-sm font-medium"
          aria-label="Primary Navigation"
        >
          {navItems.map((item) => {
            const active = isNavActive(item);
            return (
              <button
                key={item.label}
                type="button"
                onClick={() => {
                  if (item.label === t.nav.search && !hasActiveSearch) {
                    onNavigate('home');
                  } else {
                    onNavigate(item.id);
                  }
                }}
                className={`py-1.5 whitespace-nowrap shrink-0 border-b-2 transition-colors cursor-pointer ${
                  active
                    ? 'border-[#16C7B7] text-[#101B33] font-semibold'
                    : 'border-transparent text-slate-600 hover:text-[#101B33] hover:border-slate-300'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        {/* Zone 3: Language Switcher */}
        <div
          className="flex items-center bg-[#F2F5F9] p-1 rounded-md border border-slate-200 shrink-0"
          role="group"
          aria-label="Language Selector"
        >
          <button
            type="button"
            onClick={() => onChangeLanguage('bn')}
            className={`px-3 py-1.5 text-xs font-semibold rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer min-h-[32px] ${
              uiLanguage === 'bn'
                ? 'bg-[#101B33] text-white'
                : 'text-slate-600 hover:text-[#101B33]'
            }`}
          >
            বাংলা
          </button>
          <button
            type="button"
            onClick={() => onChangeLanguage('en')}
            className={`px-3 py-1.5 text-xs font-semibold rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer min-h-[32px] ${
              uiLanguage === 'en'
                ? 'bg-[#101B33] text-white'
                : 'text-slate-600 hover:text-[#101B33]'
            }`}
          >
            EN
          </button>
        </div>
      </div>

      {/* Compact single-row mobile nav */}
      <nav
        className="flex md:hidden items-center justify-around border-t border-slate-100 px-2 py-1.5 bg-white text-xs font-medium"
        aria-label="Mobile Navigation"
      >
        {navItems.map((item) => {
          const active = isNavActive(item);
          return (
            <button
              key={item.label}
              type="button"
              onClick={() => {
                if (item.label === t.nav.search && !hasActiveSearch) {
                  onNavigate('home');
                } else {
                  onNavigate(item.id);
                }
              }}
              className={`px-2.5 py-2 rounded whitespace-nowrap shrink-0 cursor-pointer ${
                active ? 'text-[#101B33] font-semibold bg-[#F2F5F9]' : 'text-slate-600'
              }`}
            >
              {item.label}
            </button>
          );
        })}
      </nav>
    </header>
  );
};
