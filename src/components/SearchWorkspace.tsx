import React from 'react';
import type { HealthStatus, HistoryEntry, Language } from '../types/veriq';

interface SearchWorkspaceProps {
  uiLanguage: Language;
  query: string;
  onQueryChange: (val: string) => void;
  onRunInvestigate: (customQuery?: string) => void;
  onRunSearch: (customQuery?: string) => void;
  history: HistoryEntry[];
  onOpenHistoryItem: (entry: HistoryEntry) => void;
  onClearHistory: () => void;
  onDeleteHistoryItem: (entryId: string) => void;
  canSyncLocalHistory: boolean;
  onSyncLocalHistory: () => void;
  isSyncingHistory: boolean;
  historyStatusText: string;
  historyStatusTone: 'ok' | 'pending' | 'warn';
  health: HealthStatus | null;
  errorState: { code: string; message: string } | null;
  onDismissError: () => void;
  showHistoryOnly?: boolean;
  defaultMode?: 'investigate' | 'search';
}

const STARTERS: Record<Language, string[]> = {
  bn: [
    'আমরা কি মস্তিষ্কের মাত্র ১০% ব্যবহার করি?',
    'বাংলাদেশের সুন্দরবন কেন গুরুত্বপূর্ণ?',
    'টিকা কীভাবে কাজ করে?',
  ],
  en: [
    'Is it true that we only use 10% of our brain?',
    'Why are the Sundarbans important?',
    'How do vaccines work?',
  ],
};

export const SearchWorkspace: React.FC<SearchWorkspaceProps> = ({
  uiLanguage,
  onRunInvestigate,
  onRunSearch,
  errorState,
  onDismissError,
  defaultMode = 'investigate',
}) => {
  const isBn = uiLanguage === 'bn';
  const starters = STARTERS[uiLanguage];

  const handleStarter = (text: string) => {
    if (defaultMode === 'search') {
      onRunSearch(text);
    } else {
      onRunInvestigate(text);
    }
  };

  return (
    <div className="veriq-empty">
      <h1>{isBn ? 'জিজ্ঞেস করুন। যাচাই করুন। জানুন।' : 'Ask. Check. Know.'}</h1>

      {errorState && (
        <div className="veriq-err" style={{ textAlign: 'left', marginBottom: 16 }}>
          <div>{errorState.message}</div>
          <button type="button" onClick={onDismissError}>
            {isBn ? 'বন্ধ করুন' : 'Dismiss'}
          </button>
        </div>
      )}

      {starters.map((starter) => (
        <button
          key={starter}
          type="button"
          className="veriq-chip"
          onClick={() => handleStarter(starter)}
        >
          {starter}
        </button>
      ))}
    </div>
  );
};
