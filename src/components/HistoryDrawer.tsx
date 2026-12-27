import React, { useState } from 'react';
import type { HistoryEntry, Language } from '../types/veriq';

interface HistoryDrawerProps {
  open: boolean;
  uiLanguage: Language;
  history: HistoryEntry[];
  activeId: string | null;
  historyStatusText: string;
  historyStatusTone: 'ok' | 'pending' | 'warn';
  canSyncLocalHistory: boolean;
  isSyncingHistory: boolean;
  onClose: () => void;
  onNewChat: () => void;
  onOpenHistoryItem: (entry: HistoryEntry) => void;
  onDeleteHistoryItem: (entryId: string) => void;
  onSyncLocalHistory: () => void;
  onOpenMethodology: () => void;
}

export const HistoryDrawer: React.FC<HistoryDrawerProps> = ({
  open,
  uiLanguage,
  history,
  activeId,
  historyStatusText,
  historyStatusTone,
  canSyncLocalHistory,
  isSyncingHistory,
  onClose,
  onNewChat,
  onOpenHistoryItem,
  onDeleteHistoryItem,
  onSyncLocalHistory,
  onOpenMethodology,
}) => {
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const isBn = uiLanguage === 'bn';

  const handleDeleteClick = (entryId: string) => {
    if (confirmDeleteId === entryId) {
      setConfirmDeleteId(null);
      onDeleteHistoryItem(entryId);
    } else {
      setConfirmDeleteId(entryId);
    }
  };

  const sortedHistory = [...history].sort(
    (a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)
  );

  return (
    <>
      {open && (
        <div
          className="veriq-scrim"
          aria-hidden="true"
          onClick={() => {
            setConfirmDeleteId(null);
            onClose();
          }}
        />
      )}
      <nav
        id="veriq-drawer"
        className={open ? 'open' : undefined}
        aria-label={isBn ? 'ইতিহাস' : 'History'}
        aria-hidden={!open}
      >
        <h2>{isBn ? 'ইতিহাস' : 'History'}</h2>

        <div className={`veriq-sync-line ${historyStatusTone}`}>
          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {historyStatusText}
          </span>
          {canSyncLocalHistory && (
            <button
              type="button"
              className="veriq-sync-btn"
              disabled={isSyncingHistory}
              onClick={onSyncLocalHistory}
            >
              {isSyncingHistory
                ? isBn
                  ? 'সিঙ্ক...'
                  : 'Syncing...'
                : isBn
                  ? 'সিঙ্ক করুন'
                  : 'Sync'}
            </button>
          )}
        </div>

        <button type="button" id="veriq-new" onClick={onNewChat}>
          {isBn ? '+ নতুন চ্যাট' : '+ New chat'}
        </button>

        <div id="veriq-list">
          {sortedHistory.length === 0 ? (
            <p className="veriq-note">
              {isBn ? 'এখনো কোনো চ্যাট নেই।' : 'No past chats yet.'}
            </p>
          ) : (
            sortedHistory.map((item) => {
              const isCur = item.id === activeId;
              const isConfirming = confirmDeleteId === item.id;
              const dateLabel = (() => {
                try {
                  return new Date(item.createdAt).toLocaleDateString(isBn ? 'bn-BD' : 'en-GB');
                } catch {
                  return '';
                }
              })();
              const typeLabel =
                item.type === 'investigation'
                  ? isBn
                    ? 'যাচাই'
                    : 'Verify'
                  : isBn
                    ? 'সার্চ'
                    : 'Search';

              return (
                <div
                  key={item.id}
                  className={`veriq-row${isCur ? ' cur' : ''}`}
                >
                  <button
                    type="button"
                    className="open"
                    onClick={() => {
                      setConfirmDeleteId(null);
                      onOpenHistoryItem(item);
                      onClose();
                    }}
                  >
                    <span>{item.query}</span>
                    <small>
                      {typeLabel}
                      {dateLabel ? ` · ${dateLabel}` : ''}
                    </small>
                  </button>
                  <button
                    type="button"
                    className="del"
                    onClick={() => handleDeleteClick(item.id)}
                    aria-label={
                      isConfirming
                        ? isBn
                          ? 'মুছে ফেলা নিশ্চিত করুন'
                          : 'Confirm delete'
                        : isBn
                          ? 'মুছুন'
                          : 'Delete'
                    }
                  >
                    {isConfirming
                      ? isBn
                        ? 'নিশ্চিত করুন'
                        : 'Confirm'
                      : isBn
                        ? 'মুছুন'
                        : 'Delete'}
                  </button>
                </div>
              );
            })
          )}
        </div>

        <div className="veriq-drawer-footer">
          <button
            type="button"
            className="veriq-drawer-link"
            onClick={() => {
              setConfirmDeleteId(null);
              onOpenMethodology();
              onClose();
            }}
          >
            {isBn ? 'পদ্ধতি (Methodology)' : 'Methodology'}
          </button>
        </div>
      </nav>
    </>
  );
};
