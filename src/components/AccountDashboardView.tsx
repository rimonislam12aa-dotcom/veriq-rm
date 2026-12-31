import React, { useCallback, useEffect, useState } from 'react';
import {
  Building2,
  ChevronDown,
  ChevronUp,
  Copy,
  KeyRound,
  LogOut,
  RefreshCw,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import type { Language } from '../types/veriq';
import {
  getMyAccount,
  listMyOrgApiKeys,
  listMyOrgConsumers,
  listMyOrganizations,
  listMySessions,
  logoutEndUser,
  revokeMySession,
  revokeOtherMySessions,
  rotateMySession,
  updateMyProfile,
  type PublicUserSessionListItem,
  type PublicUserSessionSummary,
  type PublicUserSummary,
  type UserApiConsumerRecord,
  type UserOrganizationMembershipItem,
  type UserOwnedApiCredentialSummary,
} from '../utils/userApiKeysApi';
import {
  USER_DISPLAY_NAME_MAX_LENGTH,
  formatPermissionRows,
  getAccountStatusLabel,
  getMembershipStatusLabel,
  getRoleLabel,
  isUnauthenticatedError,
  mapAuthErrorMessage,
  validateDisplayNameInput,
} from '../utils/userAuthState';

export interface AccountDashboardViewProps {
  uiLanguage: Language;
  user: PublicUserSummary;
  session: PublicUserSessionSummary | null;
  onUserUpdated: (user: PublicUserSummary) => void;
  onSessionUpdated: (session: PublicUserSessionSummary) => void;
  onLoggedOut: () => void;
  onSessionExpired: (message: string) => void;
  onBack: () => void;
  onToast: (message: string) => void;
}

interface OrgReadPreviewState {
  loading: boolean;
  error: string | null;
  loaded: boolean;
  consumers: UserApiConsumerRecord[];
  apiKeys: UserOwnedApiCredentialSummary[];
}

function formatDateTime(iso: string | null | undefined, isBn: boolean): string {
  if (!iso) return isBn ? 'নেই' : 'None';
  try {
    return new Date(iso).toLocaleString(isBn ? 'bn-BD' : 'en-GB', {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

export const AccountDashboardView: React.FC<AccountDashboardViewProps> = ({
  uiLanguage,
  user,
  session,
  onUserUpdated,
  onSessionUpdated,
  onLoggedOut,
  onSessionExpired,
  onBack,
  onToast,
}) => {
  const isBn = uiLanguage === 'bn';

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [organizations, setOrganizations] = useState<UserOrganizationMembershipItem[]>([]);
  const [sessions, setSessions] = useState<PublicUserSessionListItem[]>([]);

  // Profile edit state
  const [displayNameDraft, setDisplayNameDraft] = useState(user.displayName);
  const [profileSaving, setProfileSaving] = useState(false);
  const [profileError, setProfileError] = useState<string | null>(null);
  const [profileSuccess, setProfileSuccess] = useState<string | null>(null);

  // Session action state
  const [sessionBusy, setSessionBusy] = useState(false);
  const [sessionMessage, setSessionMessage] = useState<string | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);
  const [confirmRevokeOthers, setConfirmRevokeOthers] = useState(false);
  const [confirmRevokeSessionId, setConfirmRevokeSessionId] = useState<string | null>(null);

  // Logout state
  const [loggingOut, setLoggingOut] = useState(false);

  // Organization read-only metadata preview state
  const [expandedOrgIds, setExpandedOrgIds] = useState<Record<string, boolean>>({});
  const [orgPreviews, setOrgPreviews] = useState<Record<string, OrgReadPreviewState>>({});

  useEffect(() => {
    setDisplayNameDraft(user.displayName);
  }, [user.displayName]);

  const handleApiError = useCallback(
    (err: unknown, fallbackSetter: (msg: string | null) => void) => {
      if (isUnauthenticatedError(err)) {
        onSessionExpired(mapAuthErrorMessage(err, uiLanguage));
        return;
      }
      fallbackSetter(mapAuthErrorMessage(err, uiLanguage));
    },
    [onSessionExpired, uiLanguage]
  );

  const loadDashboardData = useCallback(
    async (isManualRefresh = false) => {
      if (isManualRefresh) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setLoadError(null);
      try {
        const [accountRes, orgRes, sessionsRes] = await Promise.all([
          getMyAccount(),
          listMyOrganizations(),
          listMySessions(),
        ]);
        onUserUpdated(accountRes.user);
        onSessionUpdated(accountRes.session);
        setOrganizations(orgRes.organizations);
        setSessions(sessionsRes.sessions);
      } catch (err: unknown) {
        handleApiError(err, setLoadError);
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [handleApiError, onSessionUpdated, onUserUpdated]
  );

  useEffect(() => {
    void loadDashboardData(false);
  }, [loadDashboardData]);

  const handleCopyUserId = async () => {
    try {
      await navigator.clipboard.writeText(user.id);
      onToast(isBn ? 'অ্যাকাউন্ট আইডি কপি হয়েছে।' : 'Account ID copied.');
    } catch {
      onToast(isBn ? 'এখানে কপি করা যাচ্ছে না।' : 'Copying is not allowed here.');
    }
  };

  const handleSaveProfile = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (profileSaving) return;
    setProfileError(null);
    setProfileSuccess(null);

    const validationError = validateDisplayNameInput(displayNameDraft, uiLanguage);
    if (validationError) {
      setProfileError(validationError);
      return;
    }

    const trimmed = displayNameDraft.trim();
    if (trimmed === user.displayName) {
      setProfileSuccess(isBn ? 'কোনো পরিবর্তন নেই।' : 'No changes to save.');
      return;
    }

    setProfileSaving(true);
    try {
      const updated = await updateMyProfile({ displayName: trimmed });
      onUserUpdated(updated.user);
      setProfileSuccess(isBn ? 'প্রোফাইল আপডেট হয়েছে।' : 'Display name updated.');
    } catch (err: unknown) {
      handleApiError(err, setProfileError);
    } finally {
      setProfileSaving(false);
    }
  };

  const handleRotateSession = async () => {
    if (sessionBusy) return;
    setSessionBusy(true);
    setSessionError(null);
    setSessionMessage(null);
    setConfirmRevokeOthers(false);
    setConfirmRevokeSessionId(null);
    try {
      const rotated = await rotateMySession();
      onSessionUpdated(rotated.session);
      const refreshed = await listMySessions();
      setSessions(refreshed.sessions);
      setSessionMessage(
        isBn
          ? 'বর্তমান সেশন টোকেন সফলভাবে রোটেট করা হয়েছে।'
          : 'Current session token rotated.'
      );
    } catch (err: unknown) {
      handleApiError(err, setSessionError);
    } finally {
      setSessionBusy(false);
    }
  };

  const handleRevokeOtherSessions = async () => {
    if (!confirmRevokeOthers) {
      setConfirmRevokeOthers(true);
      setConfirmRevokeSessionId(null);
      return;
    }
    setSessionBusy(true);
    setSessionError(null);
    setSessionMessage(null);
    setConfirmRevokeOthers(false);
    try {
      const outcome = await revokeOtherMySessions();
      const refreshed = await listMySessions();
      setSessions(refreshed.sessions);
      setSessionMessage(
        isBn
          ? `অন্যান্য ${outcome.revokedCount.toLocaleString('bn-BD')}টি সেশন বাতিল হয়েছে।`
          : `Revoked ${outcome.revokedCount} other session${outcome.revokedCount === 1 ? '' : 's'}.`
      );
    } catch (err: unknown) {
      handleApiError(err, setSessionError);
    } finally {
      setSessionBusy(false);
    }
  };

  const handleRevokeSingleSession = async (sessionId: string) => {
    if (confirmRevokeSessionId !== sessionId) {
      setConfirmRevokeSessionId(sessionId);
      setConfirmRevokeOthers(false);
      return;
    }
    setSessionBusy(true);
    setSessionError(null);
    setSessionMessage(null);
    setConfirmRevokeSessionId(null);
    try {
      const outcome = await revokeMySession(sessionId);
      if (outcome.loggedOutCurrent) {
        onLoggedOut();
        return;
      }
      const refreshed = await listMySessions();
      setSessions(refreshed.sessions);
      setSessionMessage(isBn ? 'নির্বাচিত সেশন বাতিল হয়েছে।' : 'Selected session revoked.');
    } catch (err: unknown) {
      handleApiError(err, setSessionError);
    } finally {
      setSessionBusy(false);
    }
  };

  const toggleOrgPreview = async (item: UserOrganizationMembershipItem) => {
    const orgId = item.organization.id;
    const isOpen = Boolean(expandedOrgIds[orgId]);
    if (isOpen) {
      setExpandedOrgIds((prev) => ({ ...prev, [orgId]: false }));
      return;
    }

    setExpandedOrgIds((prev) => ({ ...prev, [orgId]: true }));
    if (orgPreviews[orgId]?.loaded) return;

    const canReadConsumers = item.permissions.canReadConsumers;
    const canListKeys = item.permissions.listKeysScope !== 'none';
    if (!canReadConsumers && !canListKeys) return;

    setOrgPreviews((prev) => ({
      ...prev,
      [orgId]: {
        loading: true,
        error: null,
        loaded: false,
        consumers: [],
        apiKeys: [],
      },
    }));

    try {
      const [consumersRes, keysRes] = await Promise.all([
        canReadConsumers ? listMyOrgConsumers(orgId) : Promise.resolve({ consumers: [] }),
        canListKeys ? listMyOrgApiKeys(orgId) : Promise.resolve({ apiKeys: [] }),
      ]);
      setOrgPreviews((prev) => ({
        ...prev,
        [orgId]: {
          loading: false,
          error: null,
          loaded: true,
          consumers: consumersRes.consumers,
          apiKeys: keysRes.apiKeys,
        },
      }));
    } catch (err: unknown) {
      if (isUnauthenticatedError(err)) {
        onSessionExpired(mapAuthErrorMessage(err, uiLanguage));
        return;
      }
      setOrgPreviews((prev) => ({
        ...prev,
        [orgId]: {
          loading: false,
          error: mapAuthErrorMessage(err, uiLanguage),
          loaded: false,
          consumers: [],
          apiKeys: [],
        },
      }));
    }
  };

  const handleLogout = async () => {
    if (loggingOut) return;
    setLoggingOut(true);
    try {
      await logoutEndUser();
    } catch {
      // Even if network fails after revocation or expiry, clear client auth state cleanly.
    } finally {
      setLoggingOut(false);
      onLoggedOut();
    }
  };

  const otherSessionCount = sessions.filter((s) => !s.isCurrent).length;
  const activeSession = session ?? sessions.find((s) => s.isCurrent) ?? null;

  return (
    <section
      className="mx-auto w-full max-w-[448px] space-y-5 pb-8"
      aria-labelledby="veriq-dashboard-heading"
    >
      {/* Top heading row */}
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h1
            id="veriq-dashboard-heading"
            className="text-[22px] font-bold tracking-tight text-white leading-tight"
          >
            {isBn ? 'অ্যাকাউন্ট ড্যাশবোর্ড' : 'Account Dashboard'}
          </h1>
          <p className="mt-1 truncate text-[13px] text-[#bdbdbd]">{user.email}</p>
        </div>
        <button
          type="button"
          disabled={refreshing || loading}
          onClick={() => void loadDashboardData(true)}
          aria-label={isBn ? 'ড্যাশবোর্ড রিফ্রেশ করুন' : 'Refresh dashboard'}
          className="inline-flex min-h-[38px] shrink-0 items-center gap-1.5 rounded-lg border border-[#2a2a2a] bg-[#141414] px-3 text-[12.5px] font-semibold text-white whitespace-nowrap hover:border-white/50 disabled:opacity-50"
        >
          <RefreshCw
            size={14}
            className={refreshing ? 'animate-spin' : undefined}
            aria-hidden="true"
          />
          <span>{isBn ? 'রিফ্রেশ' : 'Refresh'}</span>
        </button>
      </div>

      {loadError && (
        <div
          role="alert"
          className="rounded-xl border border-red-400/50 bg-red-950/35 px-3.5 py-2.5 text-[13px] text-red-100"
        >
          {loadError}
        </div>
      )}

      {/* 1. Account Overview */}
      <div className="veriq-gcard p-4 space-y-3" aria-labelledby="veriq-overview-title">
        <div className="flex items-center gap-3">
          <div
            className="grid h-12 w-12 shrink-0 place-items-center rounded-full bg-[#0b4f45] text-[20px] font-semibold text-white"
            aria-hidden="true"
          >
            {(user.displayName.trim() || user.email || 'V').charAt(0).toUpperCase()}
          </div>
          <div className="min-w-0 flex-1">
            <h2 id="veriq-overview-title" className="truncate text-[16px] font-bold text-white">
              {user.displayName}
            </h2>
            <p className="truncate text-[13px] text-[#bdbdbd]">{user.email}</p>
          </div>
        </div>

        <div className="divide-y divide-[#2a2a2a] border-t border-[#2a2a2a] pt-1">
          <div className="veriq-session-kv items-center">
            <span>{isBn ? 'অ্যাকাউন্ট অবস্থা' : 'Account status'}</span>
            <strong className={user.status === 'active' ? 'text-emerald-300' : 'text-amber-300'}>
              {getAccountStatusLabel(user.status, uiLanguage)}
            </strong>
          </div>
          <div className="veriq-session-kv items-center">
            <span>{isBn ? 'ইমেইল যাচাই' : 'Email verification'}</span>
            <strong className={user.emailVerifiedAt ? 'text-emerald-300' : 'text-[#e5e5e5]'}>
              {user.emailVerifiedAt
                ? isBn
                  ? 'যাচাইকৃত'
                  : 'Verified'
                : isBn
                  ? 'যাচাই করা হয়নি'
                  : 'Not verified'}
            </strong>
          </div>
          <div className="veriq-session-kv items-center">
            <span>{isBn ? 'সদস্যপদ' : 'Organizations'}</span>
            <strong className="tabular-nums">
              {loading ? '—' : organizations.length.toLocaleString(isBn ? 'bn-BD' : 'en')}
            </strong>
          </div>
          <div className="veriq-session-kv items-center">
            <span>{isBn ? 'শেষ সাইন ইন' : 'Last sign in'}</span>
            <strong className="tabular-nums text-[12.5px]">
              {formatDateTime(user.lastLoginAt, isBn)}
            </strong>
          </div>
          <div className="veriq-session-kv items-center">
            <span>{isBn ? 'তৈরির তারিখ' : 'Created'}</span>
            <strong className="tabular-nums text-[12.5px]">
              {formatDateTime(user.createdAt, isBn)}
            </strong>
          </div>
          <div className="flex items-center justify-between gap-2 py-2 text-[13px] text-[#cfcfcf]">
            <span className="shrink-0">{isBn ? 'ইউজার আইডি' : 'Account ID'}</span>
            <button
              type="button"
              onClick={() => void handleCopyUserId()}
              title={user.id}
              className="inline-flex min-w-0 items-center gap-1.5 font-mono text-[11.5px] text-white hover:underline"
            >
              <span className="truncate">{user.id}</span>
              <Copy size={13} className="shrink-0 text-[#9a9a9a]" aria-hidden="true" />
            </button>
          </div>
        </div>

        {!user.emailVerifiedAt && (
          <p className="border-t border-[#2a2a2a] pt-2.5 text-[12px] leading-relaxed text-[#9a9a9a]">
            {isBn
              ? 'ইমেইল যাচাইকরণ ডেলিভারি বর্তমানে SMTP কনফিগারেশনের ওপর নির্ভরশীল; যাচাই সম্পন্ন না হওয়া পর্যন্ত এটি “যাচাই করা হয়নি” দেখাবে।'
              : 'Email verification delivery depends on live SMTP configuration. Your account remains usable with its verified session.'}
          </p>
        )}
      </div>

      {/* 2. User Profile Edit */}
      <div className="veriq-gcard p-4 space-y-3" aria-labelledby="veriq-profile-edit-title">
        <div className="flex items-center gap-2">
          <UserCheck size={16} className="text-[#bdbdbd]" aria-hidden="true" />
          <h2 id="veriq-profile-edit-title" className="text-[14px] font-bold text-white">
            {isBn ? 'ব্যবহারকারীর প্রোফাইল' : 'User Profile'}
          </h2>
        </div>

        <form onSubmit={(e) => void handleSaveProfile(e)} noValidate className="space-y-3">
          <div className="space-y-1.5">
            <label
              htmlFor="veriq-dashboard-display-name"
              className="block text-[12.5px] font-semibold text-[#e5e5e5]"
            >
              {isBn ? 'প্রদর্শিত নাম' : 'Display name'}
            </label>
            <input
              id="veriq-dashboard-display-name"
              name="displayName"
              type="text"
              maxLength={USER_DISPLAY_NAME_MAX_LENGTH}
              value={displayNameDraft}
              onChange={(e) => {
                setDisplayNameDraft(e.target.value);
                setProfileError(null);
                setProfileSuccess(null);
              }}
              disabled={profileSaving}
              className="w-full rounded-lg border border-white/25 bg-black px-3 py-2 text-[14.5px] text-white focus:border-white focus:outline-none disabled:opacity-60"
            />
          </div>

          {profileError && (
            <p role="alert" className="text-[12.5px] text-red-200">
              {profileError}
            </p>
          )}
          {profileSuccess && (
            <p role="status" className="text-[12.5px] text-emerald-300">
              {profileSuccess}
            </p>
          )}

          <button
            type="submit"
            disabled={profileSaving}
            className="min-h-[40px] w-full rounded-lg border border-white bg-white px-3 text-[13px] font-bold text-black hover:opacity-90 disabled:opacity-50 whitespace-nowrap"
          >
            {profileSaving
              ? isBn
                ? 'সংরক্ষণ হচ্ছে...'
                : 'Saving...'
              : isBn
                ? 'নাম সংরক্ষণ করুন'
                : 'Save display name'}
          </button>
        </form>
      </div>

      {/* 3. Organization Memberships & Role-Aware Permissions */}
      <div className="veriq-gcard p-4 space-y-3" aria-labelledby="veriq-orgs-title">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Building2 size={16} className="text-[#bdbdbd]" aria-hidden="true" />
            <h2 id="veriq-orgs-title" className="text-[14px] font-bold text-white">
              {isBn ? 'অর্গানাইজেশন ও রোল' : 'Organization Memberships'}
            </h2>
          </div>
          {!loading && (
            <span className="tabular-nums text-[12px] text-[#9a9a9a]">
              {organizations.length.toLocaleString(isBn ? 'bn-BD' : 'en')}
            </span>
          )}
        </div>

        {loading ? (
          <div className="space-y-2 py-2" aria-busy="true">
            <div className="h-4 w-2/3 rounded bg-white/10" />
            <div className="h-4 w-1/2 rounded bg-white/10" />
          </div>
        ) : organizations.length === 0 ? (
          <div className="border-t border-[#2a2a2a] pt-3 text-[13px] leading-relaxed text-[#bdbdbd]">
            {isBn
              ? 'আপনি এখনো কোনো অর্গানাইজেশনের সদস্য নন। অর্গানাইজেশন অ্যাডমিন সদস্যপদ দিলে এখানে আপনার রোল এবং অনুমতি দেখা যাবে।'
              : 'You do not belong to any organization yet. When an administrator assigns a membership, your organization role and backend permissions will appear here.'}
          </div>
        ) : (
          <div className="divide-y divide-[#2a2a2a] border-t border-[#2a2a2a]">
            {organizations.map((item) => {
              const orgId = item.organization.id;
              const permissionRows = formatPermissionRows(item.permissions, uiLanguage);
              const canInspectReadOnly =
                item.permissions.canReadConsumers || item.permissions.listKeysScope !== 'none';
              const isExpanded = Boolean(expandedOrgIds[orgId]);
              const preview = orgPreviews[orgId];

              return (
                <article key={item.membership.id} className="py-3.5 first:pt-3 last:pb-0 space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h3 className="truncate text-[15px] font-bold text-white">
                        {item.organization.name}
                      </h3>
                      <p className="truncate font-mono text-[11.5px] text-[#9a9a9a]">
                        {item.organization.slug} · {item.organization.planTier}
                      </p>
                    </div>
                    <span className="shrink-0 text-[12px] font-semibold text-white">
                      {getRoleLabel(item.membership.role, uiLanguage)}
                    </span>
                  </div>

                  <div className="divide-y divide-[#2a2a2a]/80 rounded-lg border border-[#2a2a2a] bg-black/50 px-3 py-1">
                    <div className="veriq-session-kv text-[12.5px]">
                      <span>{isBn ? 'অর্গানাইজেশন অবস্থা' : 'Org status'}</span>
                      <strong className="capitalize">{item.organization.status}</strong>
                    </div>
                    <div className="veriq-session-kv text-[12.5px]">
                      <span>{isBn ? 'সদস্যপদ অবস্থা' : 'Membership'}</span>
                      <strong>
                        {getMembershipStatusLabel(item.membership.status, uiLanguage)}
                      </strong>
                    </div>
                    {permissionRows.map((row) => (
                      <div key={row.key} className="veriq-session-kv text-[12.5px]">
                        <span>{row.label}</span>
                        <strong className={row.allowed ? 'text-white' : 'text-[#9a9a9a]'}>
                          {row.value}
                        </strong>
                      </div>
                    ))}
                  </div>

                  {canInspectReadOnly && (
                    <div className="space-y-2">
                      <button
                        type="button"
                        aria-expanded={isExpanded}
                        onClick={() => void toggleOrgPreview(item)}
                        className="flex min-h-[38px] w-full items-center justify-between rounded-lg border border-[#2a2a2a] bg-black px-3 text-[12.5px] font-semibold text-white hover:border-white/40"
                      >
                        <span>
                          {isBn
                            ? 'অনুমোদিত কনজিউমার ও API কী তালিকা দেখুন'
                            : 'View authorized consumers & API key metadata'}
                        </span>
                        {isExpanded ? (
                          <ChevronUp size={15} aria-hidden="true" />
                        ) : (
                          <ChevronDown size={15} aria-hidden="true" />
                        )}
                      </button>

                      {isExpanded && (
                        <div className="rounded-lg border border-[#2a2a2a] bg-black/70 p-3 space-y-2.5 text-[12px]">
                          {preview?.loading && (
                            <p className="text-[#bdbdbd]">
                              {isBn ? 'লোড হচ্ছে...' : 'Loading organization data...'}
                            </p>
                          )}
                          {preview?.error && (
                            <p role="alert" className="text-red-200">
                              {preview.error}
                            </p>
                          )}
                          {preview?.loaded && item.permissions.canReadConsumers && (
                            <div className="space-y-1">
                              <div className="font-semibold text-white">
                                {isBn ? 'কনজিউমারসমূহ' : 'Consumers'} ({preview.consumers.length})
                              </div>
                              {preview.consumers.length === 0 ? (
                                <p className="text-[#9a9a9a]">
                                  {isBn ? 'কোনো কনজিউমার নেই।' : 'No consumers registered.'}
                                </p>
                              ) : (
                                <ul className="divide-y divide-[#2a2a2a]">
                                  {preview.consumers.map((consumer) => (
                                    <li
                                      key={consumer.id}
                                      className="flex items-center justify-between gap-2 py-1.5"
                                    >
                                      <span className="truncate text-[#e5e5e5]">
                                        {consumer.name}
                                      </span>
                                      <span className="shrink-0 font-mono text-[11px] text-[#9a9a9a]">
                                        {consumer.environment} · {consumer.status}
                                      </span>
                                    </li>
                                  ))}
                                </ul>
                              )}
                            </div>
                          )}
                          {preview?.loaded && item.permissions.listKeysScope !== 'none' && (
                            <div className="space-y-1 border-t border-[#2a2a2a] pt-2">
                              <div className="flex items-center gap-1.5 font-semibold text-white">
                                <KeyRound size={13} aria-hidden="true" />
                                <span>
                                  {isBn ? 'API কী মেটাডেটা' : 'API key metadata'} (
                                  {preview.apiKeys.length})
                                </span>
                              </div>
                              {preview.apiKeys.length === 0 ? (
                                <p className="text-[#9a9a9a]">
                                  {isBn
                                    ? 'এই স্কোপে কোনো API কী পাওয়া যায়নি।'
                                    : 'No API keys visible for your current role scope.'}
                                </p>
                              ) : (
                                <ul className="divide-y divide-[#2a2a2a]">
                                  {preview.apiKeys.map((key) => (
                                    <li key={key.id} className="space-y-0.5 py-1.5">
                                      <div className="flex items-center justify-between gap-2">
                                        <span className="truncate font-mono text-[11.5px] text-white">
                                          {key.label || key.keyPrefix}
                                        </span>
                                        <span className="shrink-0 text-[11px] text-[#bdbdbd]">
                                          {key.status}
                                        </span>
                                      </div>
                                      <div className="font-mono text-[11px] text-[#9a9a9a]">
                                        {key.keyPrefix}... · {key.environment}
                                      </div>
                                    </li>
                                  ))}
                                </ul>
                              )}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )}

        <p className="border-t border-[#2a2a2a] pt-2.5 text-[12px] leading-relaxed text-[#9a9a9a]">
          {isBn
            ? 'সকল রোল ও অনুমতি সরাসরি সার্ভার থেকে নির্ধারিত হয়। ফ্রন্টএন্ড কোনো অতিরিক্ত অনুমতি প্রদান বা সদস্যপদ পরিবর্তন করে না।'
            : 'All roles and permissions are enforced server-side. Organization creation, invitations, and role changes are managed by an administrator.'}
        </p>
      </div>

      {/* 4. Session Management */}
      <div className="veriq-gcard p-4 space-y-3" aria-labelledby="veriq-sessions-title">
        <div className="flex items-center justify-between gap-2">
          <h2 id="veriq-sessions-title" className="text-[14px] font-bold text-white">
            {isBn ? 'সক্রিয় সেশনসমূহ' : 'Active Sessions'}
          </h2>
          {!loading && (
            <span className="tabular-nums text-[12px] text-[#9a9a9a]">
              {sessions.length.toLocaleString(isBn ? 'bn-BD' : 'en')}
            </span>
          )}
        </div>

        {activeSession && (
          <div className="rounded-lg border border-[#2a2a2a] bg-black/50 px-3 py-1.5 text-[12.5px]">
            <div className="veriq-session-kv">
              <span>{isBn ? 'বর্তমান সেশন মেয়াদ' : 'Current session expires'}</span>
              <strong className="tabular-nums">
                {formatDateTime(activeSession.expiresAt, isBn)}
              </strong>
            </div>
          </div>
        )}

        {sessionError && (
          <p role="alert" className="text-[12.5px] text-red-200">
            {sessionError}
          </p>
        )}
        {sessionMessage && (
          <p role="status" className="text-[12.5px] text-emerald-300">
            {sessionMessage}
          </p>
        )}

        {loading ? (
          <div className="space-y-2 py-2" aria-busy="true">
            <div className="h-4 w-3/4 rounded bg-white/10" />
            <div className="h-4 w-1/2 rounded bg-white/10" />
          </div>
        ) : (
          <div className="divide-y divide-[#2a2a2a] border-t border-[#2a2a2a]">
            {sessions.map((item) => (
              <div
                key={item.id}
                className="flex flex-col gap-1.5 py-2.5 text-[12.5px]"
              >
                <div className="flex items-center justify-between gap-2">
                  <strong className="text-white">
                    {item.isCurrent
                      ? isBn
                        ? 'বর্তমান সেশন'
                        : 'Current session'
                      : isBn
                        ? 'অন্যান্য সেশন'
                        : 'Other session'}
                  </strong>
                  <span className="font-mono text-[11px] text-[#9a9a9a]">
                    {item.id.slice(0, 8)}…
                  </span>
                </div>
                <div className="flex flex-wrap gap-x-4 gap-y-0.5 tabular-nums text-[11.5px] text-[#bdbdbd]">
                  <span>
                    {isBn ? 'শেষ ব্যবহার: ' : 'Last seen: '}
                    {formatDateTime(item.lastSeenAt, isBn)}
                  </span>
                  <span>
                    {isBn ? 'মেয়াদ: ' : 'Expires: '}
                    {formatDateTime(item.expiresAt, isBn)}
                  </span>
                </div>
                {!item.isCurrent && (
                  <div className="pt-1">
                    <button
                      type="button"
                      disabled={sessionBusy}
                      onClick={() => void handleRevokeSingleSession(item.id)}
                      className="rounded-md border border-red-400/40 px-2.5 py-1 text-[11.5px] font-semibold text-red-200 hover:border-red-300 disabled:opacity-50"
                    >
                      {confirmRevokeSessionId === item.id
                        ? isBn
                          ? 'নিশ্চিত করতে আবার ট্যাপ করুন'
                          : 'Tap again to revoke'
                        : isBn
                          ? 'এই সেশন বাতিল করুন'
                          : 'Revoke session'}
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        <div className="grid grid-cols-1 gap-2 border-t border-[#2a2a2a] pt-3 sm:grid-cols-2">
          <button
            type="button"
            disabled={sessionBusy || loading}
            onClick={() => void handleRotateSession()}
            className="min-h-[40px] rounded-lg border border-white/30 bg-black px-3 text-[12.5px] font-semibold text-white hover:border-white disabled:opacity-50 whitespace-nowrap"
          >
            {isBn ? 'টোকেন রোটেট করুন' : 'Rotate session'}
          </button>
          <button
            type="button"
            disabled={sessionBusy || loading || otherSessionCount === 0}
            onClick={() => void handleRevokeOtherSessions()}
            className="min-h-[40px] rounded-lg border border-red-400/40 bg-black px-3 text-[12.5px] font-semibold text-red-200 hover:border-red-300 disabled:opacity-40 whitespace-nowrap"
          >
            {confirmRevokeOthers
              ? isBn
                ? 'নিশ্চিত করতে ট্যাপ করুন'
                : 'Tap again to confirm'
              : isBn
                ? 'অন্যান্য সেশন বাতিল'
                : 'Revoke others'}
          </button>
        </div>
      </div>

      {/* 5. Account Security */}
      <div className="veriq-gcard p-4 space-y-2.5" aria-labelledby="veriq-security-title">
        <div className="flex items-center gap-2">
          <ShieldCheck size={16} className="text-[#bdbdbd]" aria-hidden="true" />
          <h2 id="veriq-security-title" className="text-[14px] font-bold text-white">
            {isBn ? 'অ্যাকাউন্ট নিরাপত্তা' : 'Account Security'}
          </h2>
        </div>
        <ul className="veriq-info-list text-[12.5px]">
          <li>
            {isBn
              ? 'পাসওয়ার্ড Argon2id অ্যালগরিদমে হ্যাশ করে সংরক্ষিত হয়।'
              : 'Passwords are stored exclusively as Argon2id hashes.'}
          </li>
          <li>
            {isBn
              ? 'সেশন টোকেন HttpOnly কুকিতে থাকে এবং ব্রাউজার স্টোরেজে রাখা হয় না।'
              : 'Sessions use HttpOnly cookies and are never stored in localStorage or sessionStorage.'}
          </li>
          <li>
            {isBn
              ? 'সকল পরিবর্তনশীল অনুরোধে সার্ভার-ভিত্তিক CSRF ও Origin যাচাই কার্যকর থাকে।'
              : 'All state-changing account requests enforce CSRF and Origin checks on the server.'}
          </li>
          <li>
            {isBn
              ? 'বেনামি অনুসন্ধান ও ইতিহাস সেশন এই অ্যাকাউন্ট সেশন থেকে আলাদাভাবে পরিচালিত হয়।'
              : 'Anonymous search and investigation history remains isolated from this account session.'}
          </li>
        </ul>
      </div>

      {/* 6. Logout & navigation */}
      <div className="space-y-2.5">
        <button
          type="button"
          disabled={loggingOut}
          onClick={() => void handleLogout()}
          className="inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-xl border border-red-400/50 bg-[#141414] px-4 text-[14px] font-bold text-red-200 hover:border-red-300 disabled:opacity-50"
        >
          <LogOut size={16} aria-hidden="true" />
          <span>
            {loggingOut
              ? isBn
                ? 'সাইন আউট হচ্ছে...'
                : 'Signing out...'
              : isBn
                ? 'সাইন আউট করুন'
                : 'Sign out'}
          </span>
        </button>
        <button
          type="button"
          onClick={onBack}
          className="min-h-[40px] w-full rounded-xl border border-[#2a2a2a] bg-transparent px-4 text-[13px] font-semibold text-[#bdbdbd] hover:border-white/40 hover:text-white"
        >
          {isBn ? 'সার্চ ও যাচাইয়ে ফিরে যান' : 'Back to search'}
        </button>
      </div>
    </section>
  );
};
