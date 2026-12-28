import React, { useRef, useState } from 'react';
import type { ChatThread, HistoryEntry, Language } from '../types/veriq';

interface HistoryDrawerProps {
  open: boolean;
  uiLanguage: Language;
  threads: ChatThread[];
  activeThreadId: string | null;
  history: HistoryEntry[];
  activeId: string | null;
  historyStatusText: string;
  historyStatusTone: 'ok' | 'pending' | 'warn';
  canSyncLocalHistory: boolean;
  isSyncingHistory: boolean;
  onClose: () => void;
  onNewChat: () => void;
  onOpenThread: (threadId: string) => void;
  onDeleteThread: (threadId: string) => void;
  onOpenHistoryItem: (entry: HistoryEntry) => void;
  onDeleteHistoryItem: (entryId: string) => void;
  onSyncLocalHistory: () => void;
  onOpenMethodology: () => void;
}

export const HistoryDrawer: React.FC<HistoryDrawerProps> = ({
  open,
  uiLanguage,
  threads,
  activeThreadId,
  history,
  activeId,
  historyStatusText,
  historyStatusTone,
  canSyncLocalHistory,
  isSyncingHistory,
  onClose,
  onNewChat,
  onOpenThread,
  onDeleteThread,
  onOpenHistoryItem,
  onDeleteHistoryItem,
  onSyncLocalHistory,
  onOpenMethodology,
}) => {
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [showLegacyHistory, setShowLegacyHistory] = useState(false);
  const touchStartRef = useRef<{ x: number; y: number } | null>(null);
  const isBn = uiLanguage === 'bn';

  const handleDeleteThreadClick = (threadId: string) => {
    const key = `thread:${threadId}`;
    if (confirmDeleteId === key) {
      setConfirmDeleteId(null);
      onDeleteThread(threadId);
    } else {
      setConfirmDeleteId(key);
    }
  };

  const handleDeleteLegacyClick = (entryId: string) => {
    const key = `legacy:${entryId}`;
    if (confirmDeleteId === key) {
      setConfirmDeleteId(null);
      onDeleteHistoryItem(entryId);
    } else {
      setConfirmDeleteId(key);
    }
  };

  const sortedThreads = [...threads].sort((a, b) => {
    const ta = Date.parse(a.lastMessageAt || a.updatedAt || a.createdAt);
    const tb = Date.parse(b.lastMessageAt || b.updatedAt || b.createdAt);
    return tb - ta;
  });

  const sortedHistory = [...history].sort(
    (a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)
  );

  const formatDate = (raw: string | null | undefined) => {
    if (!raw) return '';
    try {
      return new Date(raw).toLocaleDateString(isBn ? 'bn-BD' : 'en-GB');
    } catch {
      return '';
    }
  };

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
          if (dx < -60 && -dx > Math.abs(dy)) {
            setConfirmDeleteId(null);
            onClose();
          }
        }}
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

        <button
          type="button"
          id="veriq-new"
          onClick={() => {
            setConfirmDeleteId(null);
            onNewChat();
          }}
        >
          {isBn ? '+ নতুন চ্যাট' : '+ New chat'}
        </button>

        <div id="veriq-list">
          {sortedThreads.length === 0 && sortedHistory.length === 0 ? (
            <p className="veriq-note">
              {isBn ? 'এখনো কোনো চ্যাট নেই।' : 'No past chats yet.'}
            </p>
          ) : (
            <>
              {sortedThreads.map((thread) => {
                const isCur = thread.id === activeThreadId;
                const isConfirming = confirmDeleteId === `thread:${thread.id}`;
                const dateLabel = formatDate(
                  thread.lastMessageAt || thread.updatedAt || thread.createdAt
                );
                const msgCount = thread.messageCount ?? 0;
                const msgLabel =
                  msgCount > 0
                    ? isBn
                      ? `${msgCount.toLocaleString('bn-BD')}টি বার্তা`
                      : `${msgCount} ${msgCount === 1 ? 'msg' : 'msgs'}`
                    : isBn
                      ? 'নতুন চ্যাট'
                      : 'New chat';

                return (
                  <div
                    key={thread.id}
                    className={`veriq-row${isCur ? ' cur' : ''}`}
                  >
                    <button
                      type="button"
                      className="open"
                      onClick={() => {
                        setConfirmDeleteId(null);
                        onOpenThread(thread.id);
                        onClose();
                      }}
                    >
                      <span>{thread.title}</span>
                      <small>
                        {msgLabel}
                        {dateLabel ? ` · ${dateLabel}` : ''}
                      </small>
                    </button>
                    <button
                      type="button"
                      className="del"
                      onClick={() => handleDeleteThreadClick(thread.id)}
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
              })}

              {sortedHistory.length > 0 && (
                <div style={{ marginTop: sortedThreads.length > 0 ? 14 : 4 }}>
                  <button
                    type="button"
                    className="veriq-drawer-link"
                    style={{
                      width: '100%',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      fontSize: 12,
                      opacity: 0.85,
                      marginBottom: 6,
                    }}
                    onClick={() => setShowLegacyHistory((prev) => !prev)}
                    aria-expanded={showLegacyHistory}
                  >
                    <span>
                      {isBn
                        ? `পূর্বের একক অনুসন্ধান (${sortedHistory.length.toLocaleString('bn-BD')})`
                        : `Previous single queries (${sortedHistory.length})`}
                    </span>
                    <span aria-hidden="true">{showLegacyHistory ? '−' : '+'}</span>
                  </button>

                  {showLegacyHistory &&
                    sortedHistory.map((item) => {
                      const isCur = !activeThreadId && item.id === activeId;
                      const isConfirming = confirmDeleteId === `legacy:${item.id}`;
                      const dateLabel = formatDate(item.createdAt);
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
                            onClick={() => handleDeleteLegacyClick(item.id)}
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
                    })}
                </div>
              )}
            </>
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
