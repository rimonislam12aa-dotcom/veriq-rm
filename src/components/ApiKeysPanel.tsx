import React, { useCallback, useEffect, useState } from 'react';
import type { Language } from '../types/veriq';
import {
  ApiKeysClientError,
  SUPPORTED_API_SCOPES,
  createApiConsumer,
  createApiOrganization,
  fetchApiUsageSummary,
  issueApiCredential,
  listApiConsumers,
  listApiCredentials,
  listApiOrganizations,
  loginAdminForApiKeys,
  logoutAdminForApiKeys,
  revokeApiCredential,
  rotateApiCredential,
  type AdminSession,
  type ApiConsumer,
  type ApiEnvironment,
  type ApiOrganization,
  type ApiScope,
  type ApiUsageSummary,
  type PublicApiCredential,
} from '../utils/apiKeysApi';

interface ApiKeysPanelProps {
  uiLanguage: Language;
  onToast: (message: string) => void;
}

function formatDate(iso: string | null, isBn: boolean): string {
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

export const ApiKeysPanel: React.FC<ApiKeysPanelProps> = ({ uiLanguage, onToast }) => {
  const isBn = uiLanguage === 'bn';

  // Admin JWT is kept ONLY in memory (never written to localStorage/sessionStorage).
  const [session, setSession] = useState<AdminSession | null>(null);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [authBusy, setAuthBusy] = useState(false);

  const [organizations, setOrganizations] = useState<ApiOrganization[]>([]);
  const [selectedOrgId, setSelectedOrgId] = useState('');
  const [consumers, setConsumers] = useState<ApiConsumer[]>([]);
  const [credentials, setCredentials] = useState<PublicApiCredential[]>([]);
  const [usage, setUsage] = useState<ApiUsageSummary | null>(null);
  const [loadingData, setLoadingData] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [statusMsg, setStatusMsg] = useState('');

  // Create org / consumer forms
  const [showNewOrg, setShowNewOrg] = useState(false);
  const [newOrgName, setNewOrgName] = useState('');
  const [newOrgSlug, setNewOrgSlug] = useState('');
  const [showNewConsumer, setShowNewConsumer] = useState(false);
  const [newConsumerName, setNewConsumerName] = useState('');
  const [newConsumerEnv, setNewConsumerEnv] = useState<ApiEnvironment>('test');

  // Issue credential form
  const [selectedConsumerId, setSelectedConsumerId] = useState('');
  const [selectedScopes, setSelectedScopes] = useState<ApiScope[]>([
    'evidence:verify',
    'evidence:read',
  ]);
  const [expiresAtInput, setExpiresAtInput] = useState('');
  const [actionBusy, setActionBusy] = useState(false);

  // One-time plaintext secret display (cleared immediately on dismiss/unmount/logout)
  const [oneTimeKey, setOneTimeKey] = useState<{ apiKey: string; prefix: string; warning: string } | null>(null);
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [revokeReason, setRevokeReason] = useState('');
  const [showSnippet, setShowSnippet] = useState(false);

  useEffect(() => {
    return () => {
      setOneTimeKey(null);
      setSession(null);
    };
  }, []);

  const handleClientError = useCallback(
    (err: unknown, fallback: string) => {
      if (err instanceof ApiKeysClientError && err.status === 401) {
        setSession(null);
        setOneTimeKey(null);
        setErrorMsg(
          isBn
            ? 'সেশনের মেয়াদ শেষ বা বাতিল হয়েছে। আবার সাইন ইন করুন।'
            : 'Session expired or revoked. Please sign in again.'
        );
        return;
      }
      setErrorMsg(err instanceof Error ? err.message : fallback);
    },
    [isBn]
  );

  const loadOrganizations = useCallback(
    async (token: string, preferredOrgId?: string) => {
      setLoadingData(true);
      setErrorMsg('');
      try {
        const list = await listApiOrganizations(token);
        setOrganizations(list);
        const nextOrg =
          (preferredOrgId && list.some((o) => o.id === preferredOrgId) ? preferredOrgId : '') ||
          list[0]?.id ||
          '';
        setSelectedOrgId(nextOrg);
      } catch (err) {
        handleClientError(err, isBn ? 'অর্গানাইজেশন লোড করা যায়নি।' : 'Failed to load organizations.');
      } finally {
        setLoadingData(false);
      }
    },
    [handleClientError, isBn]
  );

  const loadOrgDetails = useCallback(
    async (token: string, orgId: string) => {
      if (!orgId) {
        setConsumers([]);
        setCredentials([]);
        setUsage(null);
        setSelectedConsumerId('');
        return;
      }
      setLoadingData(true);
      setErrorMsg('');
      try {
        const [consumerList, credList, usageData] = await Promise.all([
          listApiConsumers(token, orgId),
          listApiCredentials(token, orgId),
          fetchApiUsageSummary(token, orgId),
        ]);
        setConsumers(consumerList);
        setCredentials(credList);
        setUsage(usageData);
        setSelectedConsumerId((prev) =>
          prev && consumerList.some((c) => c.id === prev) ? prev : consumerList[0]?.id || ''
        );
      } catch (err) {
        handleClientError(err, isBn ? 'API কী তালিকা লোড করা যায়নি।' : 'Failed to load API keys.');
      } finally {
        setLoadingData(false);
      }
    },
    [handleClientError, isBn]
  );

  useEffect(() => {
    if (session && selectedOrgId) {
      void loadOrgDetails(session.token, selectedOrgId);
    }
  }, [session, selectedOrgId, loadOrgDetails]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg('');
    setStatusMsg('');
    if (!username.trim() || !password) {
      setErrorMsg(isBn ? 'ইউজারনেম এবং পাসওয়ার্ড দিন।' : 'Enter both username and password.');
      return;
    }
    setAuthBusy(true);
    try {
      const nextSession = await loginAdminForApiKeys(username.trim(), password);
      setPassword('');
      setSession(nextSession);
      await loadOrganizations(nextSession.token);
    } catch (err) {
      setPassword('');
      setErrorMsg(
        err instanceof Error
          ? err.message
          : isBn
            ? 'সাইন ইন করা যায়নি।'
            : 'Unable to sign in.'
      );
    } finally {
      setAuthBusy(false);
    }
  };

  const handleLogout = async () => {
    const token = session?.token;
    setSession(null);
    setOneTimeKey(null);
    setOrganizations([]);
    setSelectedOrgId('');
    setConsumers([]);
    setCredentials([]);
    setUsage(null);
    setConfirmRevokeId(null);
    setStatusMsg('');
    setErrorMsg('');
    if (token) {
      try {
        await logoutAdminForApiKeys(token);
      } catch {
        // Local in-memory session already cleared
      }
    }
    onToast(isBn ? 'অ্যাডমিন সেশন বন্ধ হয়েছে।' : 'Admin session signed out.');
  };

  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!session) return;
    setActionBusy(true);
    setErrorMsg('');
    setStatusMsg('');
    try {
      const org = await createApiOrganization(session.token, {
        name: newOrgName.trim(),
        slug: newOrgSlug.trim().toLowerCase(),
      });
      setNewOrgName('');
      setNewOrgSlug('');
      setShowNewOrg(false);
      await loadOrganizations(session.token, org.id);
      setStatusMsg(isBn ? 'অর্গানাইজেশন তৈরি হয়েছে।' : 'Organization created.');
    } catch (err) {
      handleClientError(err, isBn ? 'অর্গানাইজেশন তৈরি করা যায়নি।' : 'Failed to create organization.');
    } finally {
      setActionBusy(false);
    }
  };

  const handleCreateConsumer = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!session || !selectedOrgId) return;
    setActionBusy(true);
    setErrorMsg('');
    setStatusMsg('');
    try {
      const consumer = await createApiConsumer(session.token, selectedOrgId, {
        name: newConsumerName.trim(),
        environment: newConsumerEnv,
      });
      setNewConsumerName('');
      setShowNewConsumer(false);
      await loadOrgDetails(session.token, selectedOrgId);
      setSelectedConsumerId(consumer.id);
      setStatusMsg(isBn ? 'API কনজিউমার তৈরি হয়েছে।' : 'API consumer created.');
    } catch (err) {
      handleClientError(err, isBn ? 'কনজিউমার তৈরি করা যায়নি।' : 'Failed to create consumer.');
    } finally {
      setActionBusy(false);
    }
  };

  const toggleScope = (scope: ApiScope) => {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  };

  const handleIssueKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!session || !selectedOrgId || !selectedConsumerId) return;
    if (selectedScopes.length === 0) {
      setErrorMsg(isBn ? 'অন্তত একটি স্কোপ নির্বাচন করুন।' : 'Select at least one scope.');
      return;
    }
    setActionBusy(true);
    setErrorMsg('');
    setStatusMsg('');
    setOneTimeKey(null);
    try {
      const expiresAt = expiresAtInput ? new Date(expiresAtInput).toISOString() : undefined;
      const issued = await issueApiCredential(session.token, selectedOrgId, {
        consumerId: selectedConsumerId,
        scopes: selectedScopes,
        ...(expiresAt ? { expiresAt } : {}),
      });
      setOneTimeKey({
        apiKey: issued.apiKey,
        prefix: issued.credential.keyPrefix,
        warning: issued.warning,
      });
      setExpiresAtInput('');
      await loadOrgDetails(session.token, selectedOrgId);
      setStatusMsg(isBn ? 'নতুন API কী তৈরি হয়েছে। এখনই কপি করে সংরক্ষণ করুন।' : 'API key created. Copy and store it securely now.');
    } catch (err) {
      handleClientError(err, isBn ? 'API কী তৈরি করা যায়নি।' : 'Failed to create API key.');
    } finally {
      setActionBusy(false);
    }
  };

  const handleRotateKey = async (credentialId: string) => {
    if (!session || !selectedOrgId) return;
    setActionBusy(true);
    setErrorMsg('');
    setStatusMsg('');
    setOneTimeKey(null);
    try {
      const rotated = await rotateApiCredential(session.token, selectedOrgId, credentialId, {
        gracePeriodSec: 3600,
      });
      setOneTimeKey({
        apiKey: rotated.apiKey,
        prefix: rotated.credential.keyPrefix,
        warning: rotated.warning,
      });
      await loadOrgDetails(session.token, selectedOrgId);
      setStatusMsg(isBn ? 'কী রোটেট করা হয়েছে (১ ঘণ্টার গ্রেস উইন্ডো)।' : 'Key rotated with a 1-hour grace window.');
    } catch (err) {
      handleClientError(err, isBn ? 'কী রোটেট করা যায়নি।' : 'Failed to rotate API key.');
    } finally {
      setActionBusy(false);
    }
  };

  const handleConfirmRevoke = async (credentialId: string) => {
    if (!session || !selectedOrgId) return;
    setActionBusy(true);
    setErrorMsg('');
    setStatusMsg('');
    try {
      await revokeApiCredential(session.token, selectedOrgId, credentialId, revokeReason);
      setConfirmRevokeId(null);
      setRevokeReason('');
      await loadOrgDetails(session.token, selectedOrgId);
      setStatusMsg(isBn ? 'API কী স্থায়ীভাবে বাতিল করা হয়েছে।' : 'API key permanently revoked.');
    } catch (err) {
      handleClientError(err, isBn ? 'কী বাতিল করা যায়নি।' : 'Failed to revoke API key.');
    } finally {
      setActionBusy(false);
    }
  };

  const handleCopyOneTimeKey = async () => {
    if (!oneTimeKey) return;
    try {
      await navigator.clipboard.writeText(oneTimeKey.apiKey);
      onToast(isBn ? 'API কী কপি হয়েছে।' : 'API key copied.');
    } catch {
      onToast(isBn ? 'কপি করা যায়নি; ম্যানুয়ালি নির্বাচন করুন।' : 'Copy blocked; select the key manually.');
    }
  };

  const consumerNameById = new Map(consumers.map((c) => [c.id, c.name]));

  if (!session) {
    return (
      <div className="space-y-4 text-sm text-white/90">
        <div className="rounded-xl border border-white/15 bg-white/[0.03] p-4 space-y-2">
          <p className="text-xs leading-relaxed text-white/75">
            {isBn
              ? 'এই প্যানেলের অ্যাডমিন API কী ব্যবস্থাপনা সার্ভার-অনুমোদিত অ্যাডমিন সেশন (crawler_admin) দিয়ে সুরক্ষিত। ব্যক্তিগত ইউজার অ্যাকাউন্ট ও অর্গানাইজেশন অনুমতি “অ্যাকাউন্ট ড্যাশবোর্ড”-এ আলাদাভাবে পরিচালিত হয়।'
              : 'This panel manages server-authorized admin API keys (crawler_admin). First-party user accounts and organization permissions are managed separately in the Account Dashboard.'}
          </p>
        </div>

        <form onSubmit={handleLogin} className="rounded-xl border border-white/15 bg-white/[0.02] p-4 space-y-3">
          <h4 className="text-xs font-semibold tracking-wide text-white uppercase">
            {isBn ? 'অ্যাডমিন সাইন ইন' : 'Admin Sign In'}
          </h4>
          {errorMsg && (
            <div role="alert" className="rounded-lg border border-red-400/40 bg-red-500/10 px-3 py-2 text-xs text-red-200">
              {errorMsg}
            </div>
          )}
          <label className="block space-y-1">
            <span className="text-xs text-white/70">{isBn ? 'ইউজারনেম' : 'Username'}</span>
            <input
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full rounded-lg border border-white/20 bg-black px-3 py-2 text-xs text-white focus:border-white focus:outline-none"
              placeholder={isBn ? 'অ্যাডমিন ইউজারনেম' : 'Admin username'}
              required
            />
          </label>
          <label className="block space-y-1">
            <span className="text-xs text-white/70">{isBn ? 'পাসওয়ার্ড' : 'Password'}</span>
            <input
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border border-white/20 bg-black px-3 py-2 text-xs text-white focus:border-white focus:outline-none"
              placeholder="••••••••••••"
              required
            />
          </label>
          <button
            type="submit"
            disabled={authBusy}
            className="w-full rounded-lg border border-white bg-white px-3 py-2 text-xs font-semibold text-black whitespace-nowrap disabled:opacity-50"
          >
            {authBusy
              ? isBn
                ? 'যাচাই হচ্ছে...'
                : 'Signing in...'
              : isBn
                ? 'সাইন ইন করুন'
                : 'Sign in'}
          </button>
          <p className="text-[11px] leading-relaxed text-white/50">
            {isBn
              ? 'সেশন টোকেন ও API কী কখনো ব্রাউজারের localStorage-এ সংরক্ষণ করা হয় না।'
              : 'Session tokens and API keys are never stored in browser localStorage.'}
          </p>
        </form>
      </div>
    );
  }

  return (
    <div className="space-y-4 text-xs text-white/90">
      <div className="flex items-center justify-between gap-2 rounded-xl border border-white/15 bg-white/[0.03] px-3 py-2.5">
        <div className="min-w-0">
          <div className="truncate font-semibold text-white">{session.username}</div>
          <div className="text-[11px] text-white/55">{session.role}</div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={loadingData}
            onClick={() => void loadOrganizations(session.token, selectedOrgId)}
            className="rounded-md border border-white/25 px-2.5 py-1 text-[11px] whitespace-nowrap hover:border-white/50 disabled:opacity-50"
          >
            {isBn ? 'রিফ্রেশ' : 'Refresh'}
          </button>
          <button
            type="button"
            onClick={() => void handleLogout()}
            className="rounded-md border border-white/25 px-2.5 py-1 text-[11px] whitespace-nowrap hover:border-white/50"
          >
            {isBn ? 'লগ আউট' : 'Sign out'}
          </button>
        </div>
      </div>

      {errorMsg && (
        <div role="alert" className="rounded-lg border border-red-400/40 bg-red-500/10 px-3 py-2 text-red-200">
          {errorMsg}
        </div>
      )}
      {statusMsg && (
        <div role="status" className="rounded-lg border border-emerald-400/40 bg-emerald-500/10 px-3 py-2 text-emerald-200">
          {statusMsg}
        </div>
      )}

      {oneTimeKey && (
        <div className="rounded-xl border border-amber-300/60 bg-amber-500/10 p-3 space-y-2">
          <div className="font-semibold text-amber-200">
            {isBn ? 'নতুন API কী — শুধু একবার দেখানো হবে' : 'New API Key — Shown Once Only'}
          </div>
          <p className="text-[11px] leading-relaxed text-amber-100/85">
            {isBn
              ? 'এখনই নিরাপদ স্থানে সংরক্ষণ করুন। এই প্যানেল বন্ধ করলে এটি আর পুনরায় দেখা যাবে না।'
              : oneTimeKey.warning}
          </p>
          <div className="break-all rounded-md border border-white/20 bg-black p-2 font-mono text-[11px] text-white select-all">
            {oneTimeKey.apiKey}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleCopyOneTimeKey()}
              className="rounded-md border border-white bg-white px-2.5 py-1 text-[11px] font-semibold text-black whitespace-nowrap"
            >
              {isBn ? 'কপি করুন' : 'Copy key'}
            </button>
            <button
              type="button"
              onClick={() => setOneTimeKey(null)}
              className="rounded-md border border-white/25 px-2.5 py-1 text-[11px] whitespace-nowrap"
            >
              {isBn ? 'সংরক্ষণ করেছি, বন্ধ করুন' : 'I saved it, hide'}
            </button>
          </div>
        </div>
      )}

      {/* Organization selector & create */}
      <div className="rounded-xl border border-white/15 bg-white/[0.02] p-3 space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <label htmlFor="veriq-org-select" className="font-semibold text-white">
            {isBn ? 'অর্গানাইজেশন' : 'Organization'}
          </label>
          <button
            type="button"
            onClick={() => setShowNewOrg((v) => !v)}
            className="rounded-md border border-white/25 px-2 py-0.5 text-[11px] whitespace-nowrap"
          >
            {showNewOrg ? (isBn ? 'বাতিল' : 'Cancel') : isBn ? '+ নতুন' : '+ New'}
          </button>
        </div>

        {showNewOrg && (
          <form onSubmit={handleCreateOrg} className="space-y-2 border-t border-white/10 pt-2">
            <input
              type="text"
              required
              minLength={2}
              value={newOrgName}
              onChange={(e) => setNewOrgName(e.target.value)}
              placeholder={isBn ? 'অর্গানাইজেশনের নাম' : 'Organization name'}
              className="w-full rounded-md border border-white/20 bg-black px-2.5 py-1.5 text-white focus:border-white focus:outline-none"
            />
            <input
              type="text"
              required
              minLength={3}
              value={newOrgSlug}
              onChange={(e) => setNewOrgSlug(e.target.value)}
              placeholder="slug-example"
              className="w-full rounded-md border border-white/20 bg-black px-2.5 py-1.5 font-mono text-white focus:border-white focus:outline-none"
            />
            <button
              type="submit"
              disabled={actionBusy}
              className="w-full rounded-md border border-white bg-white px-2.5 py-1.5 font-semibold text-black whitespace-nowrap disabled:opacity-50"
            >
              {isBn ? 'তৈরি করুন' : 'Create organization'}
            </button>
          </form>
        )}

        {organizations.length === 0 ? (
          <p className="text-[11px] text-white/55">
            {loadingData
              ? isBn
                ? 'লোড হচ্ছে...'
                : 'Loading...'
              : isBn
                ? 'কোনো অর্গানাইজেশন নেই। প্রথমে একটি তৈরি করুন।'
                : 'No organizations yet. Create one to issue API keys.'}
          </p>
        ) : (
          <select
            id="veriq-org-select"
            value={selectedOrgId}
            onChange={(e) => setSelectedOrgId(e.target.value)}
            className="w-full rounded-md border border-white/20 bg-black px-2.5 py-1.5 text-white focus:border-white focus:outline-none"
          >
            {organizations.map((org) => (
              <option key={org.id} value={org.id}>
                {org.name} ({org.slug})
              </option>
            ))}
          </select>
        )}
      </div>

      {/* Consumer selector & create */}
      {selectedOrgId && (
        <div className="rounded-xl border border-white/15 bg-white/[0.02] p-3 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <label htmlFor="veriq-consumer-select" className="font-semibold text-white">
              {isBn ? 'API কনজিউমার' : 'API Consumer'}
            </label>
            <button
              type="button"
              onClick={() => setShowNewConsumer((v) => !v)}
              className="rounded-md border border-white/25 px-2 py-0.5 text-[11px] whitespace-nowrap"
            >
              {showNewConsumer ? (isBn ? 'বাতিল' : 'Cancel') : isBn ? '+ নতুন' : '+ New'}
            </button>
          </div>

          {showNewConsumer && (
            <form onSubmit={handleCreateConsumer} className="space-y-2 border-t border-white/10 pt-2">
              <input
                type="text"
                required
                minLength={2}
                value={newConsumerName}
                onChange={(e) => setNewConsumerName(e.target.value)}
                placeholder={isBn ? 'কনজিউমারের নাম' : 'Consumer name'}
                className="w-full rounded-md border border-white/20 bg-black px-2.5 py-1.5 text-white focus:border-white focus:outline-none"
              />
              <select
                value={newConsumerEnv}
                onChange={(e) => setNewConsumerEnv(e.target.value === 'live' ? 'live' : 'test')}
                className="w-full rounded-md border border-white/20 bg-black px-2.5 py-1.5 text-white focus:border-white focus:outline-none"
              >
                <option value="test">test</option>
                <option value="live">live</option>
              </select>
              <button
                type="submit"
                disabled={actionBusy}
                className="w-full rounded-md border border-white bg-white px-2.5 py-1.5 font-semibold text-black whitespace-nowrap disabled:opacity-50"
              >
                {isBn ? 'কনজিউমার তৈরি করুন' : 'Create consumer'}
              </button>
            </form>
          )}

          {consumers.length === 0 ? (
            <p className="text-[11px] text-white/55">
              {isBn
                ? 'এই অর্গানাইজেশনে কোনো কনজিউমার নেই।'
                : 'No consumers yet for this organization.'}
            </p>
          ) : (
            <form onSubmit={handleIssueKey} className="space-y-3">
              <select
                id="veriq-consumer-select"
                value={selectedConsumerId}
                onChange={(e) => setSelectedConsumerId(e.target.value)}
                className="w-full rounded-md border border-white/20 bg-black px-2.5 py-1.5 text-white focus:border-white focus:outline-none"
              >
                {consumers.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} — {c.environment}
                  </option>
                ))}
              </select>

              <div className="space-y-1.5">
                <div className="text-[11px] text-white/70">
                  {isBn ? 'অনুমোদিত স্কোপ (Scopes)' : 'Permissions (Scopes)'}
                </div>
                <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
                  {SUPPORTED_API_SCOPES.map((scope) => (
                    <label key={scope} className="flex items-center gap-2 text-[11px] text-white/80">
                      <input
                        type="checkbox"
                        checked={selectedScopes.includes(scope)}
                        onChange={() => toggleScope(scope)}
                        className="accent-white"
                      />
                      <span className="font-mono">{scope}</span>
                    </label>
                  ))}
                </div>
              </div>

              <label className="block space-y-1">
                <span className="text-[11px] text-white/70">
                  {isBn ? 'মেয়াদ উত্তীর্ণের সময় (ঐচ্ছিক)' : 'Expiration (optional)'}
                </span>
                <input
                  type="datetime-local"
                  value={expiresAtInput}
                  onChange={(e) => setExpiresAtInput(e.target.value)}
                  className="w-full rounded-md border border-white/20 bg-black px-2.5 py-1.5 text-white focus:border-white focus:outline-none"
                />
              </label>

              <button
                type="submit"
                disabled={actionBusy || !selectedConsumerId}
                className="w-full rounded-md border border-white bg-white px-3 py-2 font-semibold text-black whitespace-nowrap disabled:opacity-50"
              >
                {actionBusy
                  ? isBn
                    ? 'প্রক্রিয়াকরণ...'
                    : 'Processing...'
                  : isBn
                    ? 'নতুন API কী তৈরি করুন'
                    : 'Create API key'}
              </button>
            </form>
          )}
        </div>
      )}

      {/* Usage summary */}
      {selectedOrgId && usage && (
        <div className="rounded-xl border border-white/15 bg-white/[0.02] p-3 space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-white">
              {isBn ? 'ব্যবহারের সারসংক্ষেপ' : 'Usage Summary'}
            </span>
            <span className="text-[11px] text-white/50">
              {isBn ? 'বিলিং: PENDING' : `Billing: ${usage.billingStatus}`}
            </span>
          </div>
          <div className="grid grid-cols-3 gap-2 pt-1 tabular-nums">
            <div>
              <div className="text-[11px] text-white/55">{isBn ? 'অনুরোধ' : 'Requests'}</div>
              <div className="font-semibold text-white">{usage.totalRequests}</div>
            </div>
            <div>
              <div className="text-[11px] text-white/55">{isBn ? 'ইউনিট' : 'Units'}</div>
              <div className="font-semibold text-white">{usage.totalUnits}</div>
            </div>
            <div>
              <div className="text-[11px] text-white/55">{isBn ? 'ত্রুটি' : 'Errors'}</div>
              <div className="font-semibold text-white">{usage.errorCount}</div>
            </div>
          </div>
        </div>
      )}

      {/* Existing credentials */}
      {selectedOrgId && (
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <h4 className="font-semibold text-white">
              {isBn ? 'API কীসমূহ' : 'API Keys'} ({credentials.length})
            </h4>
            <span className="text-[11px] text-white/50">
              {isBn ? 'নাম পরিবর্তন স্কিমা অপেক্ষমাণ' : 'Key rename pending schema'}
            </span>
          </div>

          {credentials.length === 0 ? (
            <div className="rounded-xl border border-white/15 bg-white/[0.02] p-3 text-[11px] text-white/55">
              {loadingData
                ? isBn
                  ? 'লোড হচ্ছে...'
                  : 'Loading keys...'
                : isBn
                  ? 'এখনো কোনো API কী তৈরি করা হয়নি।'
                  : 'No API keys issued yet.'}
            </div>
          ) : (
            <div className="space-y-2">
              {credentials.map((cred) => {
                const isActive = cred.status === 'active';
                const isRevoked = cred.status === 'revoked';
                return (
                  <div
                    key={cred.id}
                    className="rounded-xl border border-white/15 bg-white/[0.02] p-3 space-y-2"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="break-all font-mono text-[11px] font-semibold text-white">
                          {cred.keyPrefix}...
                        </div>
                        <div className="text-[11px] text-white/55">
                          {consumerNameById.get(cred.consumerId) ?? cred.consumerId.slice(0, 8)} ·{' '}
                          {cred.environment}
                        </div>
                      </div>
                      <span
                        className={`shrink-0 text-[11px] font-semibold ${
                          isActive
                            ? 'text-emerald-300'
                            : isRevoked
                              ? 'text-red-300'
                              : 'text-amber-300'
                        }`}
                      >
                        {cred.status}
                      </span>
                    </div>

                    <div className="grid grid-cols-1 gap-0.5 text-[11px] text-white/60">
                      <div>
                        {isBn ? 'তৈরি:' : 'Created:'} {formatDate(cred.createdAt, isBn)}
                      </div>
                      <div>
                        {isBn ? 'মেয়াদ:' : 'Expires:'} {formatDate(cred.expiresAt, isBn)}
                      </div>
                      <div>
                        {isBn ? 'শেষ ব্যবহার:' : 'Last used:'} {formatDate(cred.lastUsedAt, isBn)}
                      </div>
                      <div className="font-mono text-[10px] text-white/55 break-words">
                        {cred.scopes.join(', ')}
                      </div>
                      {cred.revocationReason && (
                        <div className="text-red-200/80">
                          {isBn ? 'বাতিলের কারণ:' : 'Revoked:'} {cred.revocationReason}
                        </div>
                      )}
                    </div>

                    {!isRevoked && cred.status !== 'expired' && (
                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        {isActive && (
                          <button
                            type="button"
                            disabled={actionBusy}
                            onClick={() => void handleRotateKey(cred.id)}
                            className="rounded-md border border-white/25 px-2.5 py-1 text-[11px] whitespace-nowrap hover:border-white/50 disabled:opacity-50"
                          >
                            {isBn ? 'রোটেট' : 'Rotate'}
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={actionBusy}
                          onClick={() => {
                            setConfirmRevokeId(confirmRevokeId === cred.id ? null : cred.id);
                            setRevokeReason('');
                          }}
                          className="rounded-md border border-red-400/40 px-2.5 py-1 text-[11px] text-red-200 whitespace-nowrap hover:border-red-300 disabled:opacity-50"
                        >
                          {isBn ? 'বাতিল' : 'Revoke'}
                        </button>
                      </div>
                    )}

                    {confirmRevokeId === cred.id && (
                      <div className="space-y-2 border-t border-white/10 pt-2">
                        <input
                          type="text"
                          value={revokeReason}
                          onChange={(e) => setRevokeReason(e.target.value)}
                          placeholder={isBn ? 'কারণ (ঐচ্ছিক)' : 'Reason (optional)'}
                          className="w-full rounded-md border border-white/20 bg-black px-2.5 py-1 text-white focus:border-white focus:outline-none"
                        />
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            disabled={actionBusy}
                            onClick={() => void handleConfirmRevoke(cred.id)}
                            className="rounded-md border border-red-400 bg-red-500/20 px-2.5 py-1 text-[11px] font-semibold text-red-100 whitespace-nowrap disabled:opacity-50"
                          >
                            {isBn ? 'স্থায়ী বাতিল নিশ্চিত করুন' : 'Confirm revoke'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmRevokeId(null)}
                            className="rounded-md border border-white/20 px-2.5 py-1 text-[11px] whitespace-nowrap"
                          >
                            {isBn ? 'না' : 'Cancel'}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Integration example */}
      <div className="rounded-xl border border-white/15 bg-white/[0.02] p-3 space-y-2">
        <button
          type="button"
          onClick={() => setShowSnippet((v) => !v)}
          className="flex w-full items-center justify-between text-left font-semibold text-white"
        >
          <span>{isBn ? 'ইন্টিগ্রেশন উদাহরণ' : 'Integration Example'}</span>
          <span className="text-[11px] text-white/55">{showSnippet ? '−' : '+'}</span>
        </button>
        {showSnippet && (
          <pre className="overflow-x-auto rounded-md border border-white/15 bg-black p-2.5 font-mono text-[10px] leading-relaxed text-white/85">
{`curl -X POST https://<host>/api/v1/search \\
  -H "X-API-Key: $VERIQ_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"query":"climate research 2025","language":"en"}'`}
          </pre>
        )}
      </div>

      <p className="text-[11px] leading-relaxed text-white/50">
        {isBn
          ? 'নিরাপত্তা নোট: মূল API কী শুধু একবার দেখানো হয় এবং সার্ভারে HMAC-SHA-256 হ্যাশ হিসেবে সংরক্ষিত থাকে। আলাদা ইউজার মালিকানা ও কী-র নাম পরিবর্তন (rename) স্কিমা মাইগ্রেশন অনুমোদনের পর যুক্ত হবে।'
          : 'Security note: plaintext keys are shown once and stored only as HMAC-SHA-256 digests. Per-user ownership and key renaming require an approved auth & schema migration.'}
      </p>
    </div>
  );
};
