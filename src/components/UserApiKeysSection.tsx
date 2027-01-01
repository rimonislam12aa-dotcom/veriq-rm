import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  BarChart3,
  Check,
  ChevronDown,
  ChevronUp,
  Code2,
  Copy,
  KeyRound,
  Pencil,
  Plus,
  RefreshCw,
  RotateCw,
  Trash2,
} from 'lucide-react';
import type { Language } from '../types/veriq';
import {
  API_KEY_SCOPE_OPTIONS,
  DEFAULT_ONE_TIME_KEY_WARNING,
  MAX_ROTATION_GRACE_SEC,
  createMyOrgApiKey,
  createPersonalDeveloperWorkspace,
  ensureMyOrgDefaultConsumer,
  getMyOrganizationUsage,
  isValidRotationGracePeriodSec,
  listMyOrgApiKeys,
  listMyOrgConsumers,
  logDashboardDiagnosticFailure,
  renameMyOrgApiKey,
  revokeMyOrgApiKey,
  rotateMyOrgApiKey,
  type UserApiConsumerRecord,
  type UserApiEnvironment,
  type UserOrgUsageSummary,
  type UserOrganizationMembershipItem,
  type UserOwnedApiCredentialSummary,
} from '../utils/userApiKeysApi';
import { isUnauthenticatedError, mapAuthErrorMessage } from '../utils/userAuthState';

export interface UserApiKeysSectionSnapshot {
  selectedOrgId: string;
  apiKeys: UserOwnedApiCredentialSummary[];
  consumers: UserApiConsumerRecord[];
  usage: UserOrgUsageSummary | null;
  oneTimeKey: {
    apiKey: string;
    keyPrefix: string;
    warning: string;
    label: string | null;
  } | null;
  showQuickstart: boolean;
  createOpen: boolean;
}

export interface UserApiKeysSectionProps {
  uiLanguage: Language;
  organizations: UserOrganizationMembershipItem[];
  organizationsLoaded: boolean;
  organizationsError?: string | null;
  onWorkspaceCreated: () => void | Promise<void>;
  onSessionExpired: (message: string) => void;
  onToast: (message: string) => void;
  /** Optional initial state override for deterministic server-side rendering tests. */
  initialSectionState?: Partial<UserApiKeysSectionSnapshot>;
}

const DEFAULT_CREATE_SCOPES = ['evidence:verify', 'evidence:read'];

function formatDateTime(iso: string | null | undefined, isBn: boolean): string {
  if (!iso) return isBn ? 'নেই' : 'None';
  try {
    const parsed = new Date(iso);
    if (Number.isNaN(parsed.getTime())) return iso;
    return parsed.toLocaleString(isBn ? 'bn-BD' : 'en-GB', {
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

function getCredentialStatusText(
  status: UserOwnedApiCredentialSummary['status'],
  isBn: boolean
): { label: string; toneClass: string } {
  switch (status) {
    case 'active':
      return {
        label: isBn ? 'সক্রিয়' : 'Active',
        toneClass: 'text-emerald-300',
      };
    case 'rotating':
      return {
        label: isBn ? 'রোটেটিং (গ্রেস উইন্ডো)' : 'Rotating (Grace)',
        toneClass: 'text-amber-300',
      };
    case 'revoked':
      return {
        label: isBn ? 'বাতিল' : 'Revoked',
        toneClass: 'text-red-300',
      };
    case 'expired':
      return {
        label: isBn ? 'মেয়াদোত্তীর্ণ' : 'Expired',
        toneClass: 'text-[#9a9a9a]',
      };
  }
}

function computeExpirationIso(preset: 'none' | '30d' | '90d' | 'custom', customValue: string): string | undefined {
  if (preset === 'none') return undefined;
  if (preset === '30d') {
    return new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
  }
  if (preset === '90d') {
    return new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString();
  }
  if (!customValue.trim()) return undefined;
  const parsed = new Date(customValue);
  if (Number.isNaN(parsed.getTime())) return undefined;
  return parsed.toISOString();
}

export const UserApiKeysSection: React.FC<UserApiKeysSectionProps> = ({
  uiLanguage,
  organizations,
  organizationsLoaded,
  organizationsError,
  onWorkspaceCreated,
  onSessionExpired,
  onToast,
  initialSectionState,
}) => {
  const isBn = uiLanguage === 'bn';
  const hasSnapshot = Boolean(initialSectionState);

  const [selectedOrgId, setSelectedOrgId] = useState<string>(
    initialSectionState?.selectedOrgId ?? organizations[0]?.organization.id ?? ''
  );
  const [usageEnvFilter, setUsageEnvFilter] = useState<UserApiEnvironment | 'all'>('all');

  const [loadingKeys, setLoadingKeys] = useState(false);
  const [workspaceBusy, setWorkspaceBusy] = useState(false);
  const [actionBusy, setActionBusy] = useState(false);
  const [sectionError, setSectionError] = useState<string | null>(null);
  const [sectionMessage, setSectionMessage] = useState<string | null>(null);

  const [workspaceNameInput, setWorkspaceNameInput] = useState('');
  const [apiKeys, setApiKeys] = useState<UserOwnedApiCredentialSummary[]>(
    initialSectionState?.apiKeys ?? []
  );
  const [consumers, setConsumers] = useState<UserApiConsumerRecord[]>(
    initialSectionState?.consumers ?? []
  );
  const [consumersStatus, setConsumersStatus] = useState<'idle' | 'loading' | 'loaded' | 'error'>(
    hasSnapshot ? 'loaded' : 'idle'
  );
  const [consumersError, setConsumersError] = useState<string | null>(null);
  const [provisioningConsumer, setProvisioningConsumer] = useState(false);
  const [usage, setUsage] = useState<UserOrgUsageSummary | null>(
    initialSectionState?.usage ?? null
  );

  // Create API key form state
  const [createOpen, setCreateOpen] = useState<boolean>(
    initialSectionState?.createOpen ?? false
  );
  const [keyLabel, setKeyLabel] = useState('');
  const [keyEnv, setKeyEnv] = useState<UserApiEnvironment>('test');
  const [selectedConsumerId, setSelectedConsumerId] = useState<string>('');
  const [selectedScopes, setSelectedScopes] = useState<string[]>(DEFAULT_CREATE_SCOPES);
  const [expiryPreset, setExpiryPreset] = useState<'none' | '30d' | '90d' | 'custom'>('none');
  const [customExpiresAt, setCustomExpiresAt] = useState('');

  // One-time plaintext secret banner (never persisted)
  const [oneTimeKey, setOneTimeKey] = useState<UserApiKeysSectionSnapshot['oneTimeKey']>(
    initialSectionState?.oneTimeKey ?? null
  );
  const [copiedSecret, setCopiedSecret] = useState(false);

  // Inline rename / rotate / revoke controls
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState('');
  const [rotatingId, setRotatingId] = useState<string | null>(null);
  const [rotateGracePreset, setRotateGracePreset] = useState<'3600' | '86400' | '604800' | '0' | 'custom'>('3600');
  const [rotateGraceSec, setRotateGraceSec] = useState<string>('3600');
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [revokeReason, setRevokeReason] = useState('');

  // Quickstart docs drawer
  const [showQuickstart, setShowQuickstart] = useState<boolean>(
    initialSectionState?.showQuickstart ?? false
  );

  const mountedRef = useRef(true);
  const callbacksRef = useRef({ onSessionExpired, onWorkspaceCreated, onToast });
  callbacksRef.current = { onSessionExpired, onWorkspaceCreated, onToast };
  const uiLangRef = useRef(uiLanguage);
  uiLangRef.current = uiLanguage;
  const loadedOrgKeyRef = useRef<string>('');
  const fetchRequestIdRef = useRef<number>(0);

  // Clear ephemeral secrets from memory on unmount
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      setOneTimeKey(null);
    };
  }, []);

  // Keep selectedOrgId synchronized when organizations list changes
  useEffect(() => {
    if (organizations.length === 0) {
      if (selectedOrgId !== '') setSelectedOrgId('');
      return;
    }
    const stillExists = organizations.some((o) => o.organization.id === selectedOrgId);
    if (!selectedOrgId || !stillExists) {
      setSelectedOrgId(organizations[0].organization.id);
    }
  }, [organizations, selectedOrgId]);

  const activeOrg = useMemo(
    () => organizations.find((o) => o.organization.id === selectedOrgId) ?? organizations[0] ?? null,
    [organizations, selectedOrgId]
  );

  const activeOrgId = activeOrg?.organization.id ?? '';
  const orgConsumers = useMemo(
    () => (activeOrgId ? consumers.filter((c) => c.organizationId === activeOrgId) : []),
    [consumers, activeOrgId]
  );

  const consumersForCreateEnv = useMemo(
    () => orgConsumers.filter((c) => c.environment === keyEnv && c.status === 'active'),
    [orgConsumers, keyEnv]
  );

  const hasDisabledConsumerForCreateEnv = useMemo(
    () => orgConsumers.some((c) => c.environment === keyEnv && c.status !== 'active'),
    [orgConsumers, keyEnv]
  );

  useEffect(() => {
    if (consumersForCreateEnv.length === 0) {
      setSelectedConsumerId('');
      return;
    }
    if (!consumersForCreateEnv.some((c) => c.id === selectedConsumerId)) {
      setSelectedConsumerId(consumersForCreateEnv[0].id);
    }
  }, [consumersForCreateEnv, selectedConsumerId]);

  const handleClientError = useCallback((err: unknown, endpoint: string) => {
    logDashboardDiagnosticFailure(endpoint, err);
    if (isUnauthenticatedError(err)) {
      setOneTimeKey(null);
      callbacksRef.current.onSessionExpired(mapAuthErrorMessage(err, uiLangRef.current));
      return;
    }
    setSectionError(mapAuthErrorMessage(err, uiLangRef.current));
  }, []);

  const fetchDeveloperData = useCallback(
    async (
      orgItem: UserOrganizationMembershipItem | null,
      envFilter: UserApiEnvironment | 'all'
    ) => {
      if (!orgItem) return;
      const orgId = orgItem.organization.id;
      const requestId = ++fetchRequestIdRef.current;
      const canListKeys = orgItem.permissions.listKeysScope !== 'none';
      const canReadConsumers = orgItem.permissions.canReadConsumers;
      const canReadOrg = orgItem.permissions.canReadOrg;

      setLoadingKeys(true);
      setSectionError(null);
      if (canReadConsumers) {
        setConsumersStatus('loading');
        setConsumersError(null);
      } else {
        setConsumersStatus('loaded');
        setConsumersError(null);
      }

      try {
        const [keysRes, consumersRes, usageRes] = await Promise.allSettled([
          canListKeys
            ? listMyOrgApiKeys(orgId)
            : Promise.resolve({ apiKeys: [] }),
          canReadConsumers
            ? listMyOrgConsumers(orgId)
            : Promise.resolve({ consumers: [] }),
          canReadOrg
            ? getMyOrganizationUsage(orgId, envFilter === 'all' ? undefined : envFilter)
            : Promise.resolve({ usage: null }),
        ]);

        if (!mountedRef.current || fetchRequestIdRef.current !== requestId) return;

        for (const [res, ep] of [
          [keysRes, '/api/me/organizations/:organizationId/api-keys'],
          [consumersRes, '/api/me/organizations/:organizationId/consumers'],
          [usageRes, '/api/me/organizations/:organizationId/usage'],
        ] as const) {
          if (res.status === 'rejected') {
            logDashboardDiagnosticFailure(ep, res.reason);
            if (isUnauthenticatedError(res.reason)) {
              setOneTimeKey(null);
              callbacksRef.current.onSessionExpired(
                mapAuthErrorMessage(res.reason, uiLangRef.current)
              );
              return;
            }
          }
        }

        if (keysRes.status === 'fulfilled') {
          setApiKeys(keysRes.value.apiKeys);
        }
        if (consumersRes.status === 'fulfilled') {
          setConsumers(consumersRes.value.consumers);
          setConsumersStatus('loaded');
          setConsumersError(null);
        } else {
          setConsumers([]);
          setConsumersStatus('error');
          setConsumersError(mapAuthErrorMessage(consumersRes.reason, uiLangRef.current));
        }
        if (usageRes.status === 'fulfilled') {
          setUsage(usageRes.value.usage);
        }

        if (keysRes.status === 'rejected') {
          setSectionError(mapAuthErrorMessage(keysRes.reason, uiLangRef.current));
        } else if (consumersRes.status === 'rejected') {
          setSectionError(mapAuthErrorMessage(consumersRes.reason, uiLangRef.current));
        } else if (usageRes.status === 'rejected') {
          setSectionError(mapAuthErrorMessage(usageRes.reason, uiLangRef.current));
        }
      } finally {
        if (mountedRef.current && fetchRequestIdRef.current === requestId) {
          setLoadingKeys(false);
        }
      }
    },
    []
  );

  useEffect(() => {
    if (hasSnapshot || !organizationsLoaded || !activeOrg) {
      return;
    }
    const loadKey = `${activeOrg.organization.id}:${usageEnvFilter}`;
    if (loadedOrgKeyRef.current === loadKey) {
      return;
    }
    loadedOrgKeyRef.current = loadKey;
    void fetchDeveloperData(activeOrg, usageEnvFilter);
  }, [hasSnapshot, organizationsLoaded, activeOrg, usageEnvFilter, fetchDeveloperData]);

  const handleProvisionWorkspace = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (workspaceBusy) return;
    setWorkspaceBusy(true);
    setSectionError(null);
    setSectionMessage(null);
    try {
      const res = await createPersonalDeveloperWorkspace(workspaceNameInput);
      setWorkspaceNameInput('');
      setSelectedOrgId(res.organization.id);
      setConsumers(res.consumers);
      setConsumersStatus('loaded');
      setConsumersError(null);
      setSectionMessage(
        res.created
          ? isBn
            ? 'ব্যক্তিগত ডেভেলপার ওয়ার্কস্পেস তৈরি হয়েছে। এখন আপনি API কী তৈরি করতে পারেন।'
            : 'Personal developer workspace created. You can now issue API keys.'
          : isBn
            ? 'আপনার ডেভেলপার ওয়ার্কস্পেস লোড হয়েছে।'
            : 'Your existing developer workspace is ready.'
      );
      loadedOrgKeyRef.current = '';
      await callbacksRef.current.onWorkspaceCreated();
    } catch (err) {
      handleClientError(err, '/api/me/developer-workspace');
    } finally {
      if (mountedRef.current) setWorkspaceBusy(false);
    }
  };

  const handleEnsureDefaultConsumer = async () => {
    if (provisioningConsumer || actionBusy || !activeOrg) return;
    if (!activeOrg.permissions.canCreateKeys) return;
    setProvisioningConsumer(true);
    setSectionError(null);
    setSectionMessage(null);
    setConsumersError(null);
    const targetOrg = activeOrg;
    const targetEnv = keyEnv;
    try {
      const { consumer } = await ensureMyOrgDefaultConsumer(
        targetOrg.organization.id,
        targetEnv
      );
      if (!mountedRef.current) return;
      setConsumers((prev) => {
        const filtered = prev.filter((item) => item.id !== consumer.id);
        return [consumer, ...filtered];
      });
      setConsumersStatus('loaded');
      setConsumersError(null);
      setSelectedConsumerId(consumer.id);
      setSectionMessage(
        isBn
          ? `"${targetEnv}" এনভায়রনমেন্টের জন্য সক্রিয় কনজিউমার অ্যাপ (${consumer.name}) প্রস্তুত। এখন API কী তৈরি করতে পারেন।`
          : `Active "${targetEnv}" consumer app (${consumer.name}) is ready. You can now issue an API key.`
      );
      loadedOrgKeyRef.current = '';
      await fetchDeveloperData(targetOrg, usageEnvFilter);
    } catch (err) {
      handleClientError(err, '/api/me/organizations/:organizationId/consumers/default');
    } finally {
      if (mountedRef.current) setProvisioningConsumer(false);
    }
  };

  const handleToggleScope = (scope: string) => {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((item) => item !== scope) : [...prev, scope]
    );
  };

  const parsedRotateGraceSec = Number(rotateGraceSec.trim());
  const rotateGraceValid =
    rotateGraceSec.trim() !== '' && isValidRotationGracePeriodSec(parsedRotateGraceSec);

  const handleCreateKey = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (actionBusy || !activeOrg) return;

    if (!selectedConsumerId) {
      setSectionError(
        isBn
          ? 'নির্বাচিত এনভায়রনমেন্টের জন্য কোনো সক্রিয় কনজিউমার অ্যাপ পাওয়া যায়নি।'
          : 'No active consumer app is available for the selected environment.'
      );
      return;
    }

    if (selectedScopes.length === 0) {
      setSectionError(
        isBn
          ? 'অন্তত একটি API স্কোপ নির্বাচন করুন।'
          : 'Select at least one API permission scope.'
      );
      return;
    }

    const expiresAt = computeExpirationIso(expiryPreset, customExpiresAt);
    if (expiryPreset === 'custom' && customExpiresAt.trim() && !expiresAt) {
      setSectionError(
        isBn ? 'একটি সঠিক মেয়াদোত্তীর্ণ তারিখ দিন।' : 'Enter a valid expiration date and time.'
      );
      return;
    }

    setActionBusy(true);
    setSectionError(null);
    setSectionMessage(null);
    setCopiedSecret(false);

    try {
      const issued = await createMyOrgApiKey(activeOrg.organization.id, {
        consumerId: selectedConsumerId,
        environment: keyEnv,
        label: keyLabel.trim() ? keyLabel.trim() : undefined,
        scopes: selectedScopes,
        ...(expiresAt ? { expiresAt } : {}),
      });

      setOneTimeKey({
        apiKey: issued.apiKey,
        keyPrefix: issued.credential.keyPrefix,
        warning: isBn
          ? 'এই API কীটি এখনই নিরাপদে সংরক্ষণ করুন। নিরাপত্তার কারণে সম্পূর্ণ কী আর কখনো দেখানো হবে না।'
          : DEFAULT_ONE_TIME_KEY_WARNING,
        label: issued.credential.label,
      });
      setKeyLabel('');
      setCustomExpiresAt('');
      setExpiryPreset('none');
      setCreateOpen(false);
      setSectionMessage(
        isBn
          ? 'নতুন API কী তৈরি হয়েছে। নিচের ব্যানার থেকে কীটি এখনই কপি করে সংরক্ষণ করুন।'
          : 'New API key issued. Copy and store it from the banner below now.'
      );
      loadedOrgKeyRef.current = '';
      await fetchDeveloperData(activeOrg, usageEnvFilter);
    } catch (err) {
      handleClientError(err, '/api/me/organizations/:organizationId/api-keys');
    } finally {
      if (mountedRef.current) setActionBusy(false);
    }
  };

  const handleSaveRename = async (credentialId: string) => {
    if (actionBusy || !activeOrg) return;
    setActionBusy(true);
    setSectionError(null);
    setSectionMessage(null);
    try {
      const cleanLabel = renameDraft.trim() || null;
      await renameMyOrgApiKey(activeOrg.organization.id, credentialId, cleanLabel);
      setRenamingId(null);
      setRenameDraft('');
      setSectionMessage(isBn ? 'API কী লেবেল আপডেট হয়েছে।' : 'API key label updated.');
      loadedOrgKeyRef.current = '';
      await fetchDeveloperData(activeOrg, usageEnvFilter);
    } catch (err) {
      handleClientError(err, '/api/me/organizations/:organizationId/api-keys/:credentialId');
    } finally {
      if (mountedRef.current) setActionBusy(false);
    }
  };

  const handleRotateKey = async (credentialId: string) => {
    if (actionBusy || !activeOrg) return;
    if (!rotateGraceValid) {
      setSectionError(
        isBn
          ? `গ্রেস সময়কাল ০ থেকে ${MAX_ROTATION_GRACE_SEC.toLocaleString('bn-BD')} সেকেন্ডের মধ্যে একটি পূর্ণসংখ্যা হতে হবে।`
          : `Grace period must be an integer between 0 and ${MAX_ROTATION_GRACE_SEC} seconds (7 days max).`
      );
      return;
    }

    setActionBusy(true);
    setSectionError(null);
    setSectionMessage(null);
    setCopiedSecret(false);
    try {
      const rotated = await rotateMyOrgApiKey(activeOrg.organization.id, credentialId, {
        gracePeriodSec: parsedRotateGraceSec,
      });
      setOneTimeKey({
        apiKey: rotated.apiKey,
        keyPrefix: rotated.credential.keyPrefix,
        warning:
          rotated.warning ??
          (isBn
            ? 'রোটেট করা API কীটি এখনই নিরাপদে সংরক্ষণ করুন। সম্পূর্ণ কী আর কখনো দেখানো হবে না।'
            : DEFAULT_ONE_TIME_KEY_WARNING),
        label: rotated.credential.label,
      });
      setRotatingId(null);
      setSectionMessage(
        parsedRotateGraceSec > 0
          ? isBn
            ? 'API কী রোটেট হয়েছে। পুরোনো কী গ্রেস উইন্ডো শেষ না হওয়া পর্যন্ত সচল থাকবে।'
            : `API key rotated. The previous key remains valid for ${parsedRotateGraceSec}s.`
          : isBn
            ? 'API কী রোটেট হয়েছে এবং পুরোনো কী তাৎক্ষণিক বাতিল করা হয়েছে।'
            : 'API key rotated and the previous key was revoked immediately.'
      );
      loadedOrgKeyRef.current = '';
      await fetchDeveloperData(activeOrg, usageEnvFilter);
    } catch (err) {
      handleClientError(err, '/api/me/organizations/:organizationId/api-keys/:credentialId/rotate');
    } finally {
      if (mountedRef.current) setActionBusy(false);
    }
  };

  const handleRevokeKey = async (credentialId: string) => {
    if (actionBusy || !activeOrg) return;
    setActionBusy(true);
    setSectionError(null);
    setSectionMessage(null);
    try {
      await revokeMyOrgApiKey(
        activeOrg.organization.id,
        credentialId,
        revokeReason.trim() || undefined
      );
      setRevokingId(null);
      setRevokeReason('');
      setSectionMessage(isBn ? 'API কী বাতিল করা হয়েছে।' : 'API key revoked.');
      loadedOrgKeyRef.current = '';
      await fetchDeveloperData(activeOrg, usageEnvFilter);
    } catch (err) {
      handleClientError(err, '/api/me/organizations/:organizationId/api-keys/:credentialId/revoke');
    } finally {
      if (mountedRef.current) setActionBusy(false);
    }
  };

  const handleCopySecret = async (secret: string) => {
    try {
      await navigator.clipboard.writeText(secret);
      setCopiedSecret(true);
      callbacksRef.current.onToast(
        isBn ? 'API কী ক্লিপবোর্ডে কপি হয়েছে।' : 'API key copied to clipboard.'
      );
    } catch {
      callbacksRef.current.onToast(
        isBn ? 'ক্লিপবোর্ডে কপি করা যায়নি।' : 'Clipboard copy is not available here.'
      );
    }
  };

  const canManageCredential = (cred: UserOwnedApiCredentialSummary): boolean => {
    if (!activeOrg) return false;
    if (cred.status === 'revoked' || cred.status === 'expired') return false;
    const scope = activeOrg.permissions.manageKeysScope;
    if (scope === 'none') return false;
    if (cred.createdByActorKind !== 'registered_user') return false;
    if (scope === 'own') {
      return cred.ownerUserId === activeOrg.membership.userId;
    }
    return scope === 'org_user_owned';
  };

  const topEndpoints = useMemo(() => {
    if (!usage?.byEndpoint) return [];
    return Object.entries(usage.byEndpoint)
      .sort((a, b) => b[1].requests - a[1].requests)
      .slice(0, 5);
  }, [usage]);

  const isZeroOrgs =
    organizationsLoaded && !organizationsError && organizations.length === 0;

  return (
    <div
      id="veriq-api-keys-section"
      data-dashboard-section="api-keys"
      className="veriq-gcard w-full min-w-0 max-w-full p-4 space-y-4"
      aria-labelledby="veriq-api-keys-heading"
    >
      {/* Header row */}
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <KeyRound size={16} className="shrink-0 text-[#bdbdbd]" aria-hidden="true" />
            <h2
              id="veriq-api-keys-heading"
              className="veriq-wrap-anywhere text-[14px] font-bold text-white"
            >
              {isBn ? 'API কী ও ডেভেলপার প্ল্যাটফর্ম' : 'API Keys & Developer Platform'}
            </h2>
          </div>
          <p className="mt-1 veriq-wrap-anywhere text-[12px] leading-relaxed text-[#9a9a9a]">
            {isBn
              ? 'VERIQ প্রমাণ যাচাই ও অনুসন্ধান ইঞ্জিনের জন্য আপনার ব্যক্তিগত বা টিম API কী তৈরি, রোটেট ও পরিচালনা করুন।'
              : 'Create, rotate, revoke, and monitor API keys for VERIQ Evidence Verification & Investigation APIs.'}
          </p>
        </div>

        {activeOrg && (
          <button
            type="button"
            disabled={loadingKeys || actionBusy}
            onClick={() => {
              loadedOrgKeyRef.current = '';
              void fetchDeveloperData(activeOrg, usageEnvFilter);
            }}
            aria-label={isBn ? 'API কী তালিকা রিফ্রেশ করুন' : 'Refresh API keys'}
            className="inline-flex min-h-[36px] shrink-0 items-center gap-1.5 rounded-lg border border-[#2a2a2a] bg-black px-2.5 text-[12px] font-semibold text-white whitespace-nowrap hover:border-white/50 disabled:opacity-50"
          >
            <RefreshCw
              size={13}
              className={loadingKeys ? 'animate-spin' : undefined}
              aria-hidden="true"
            />
            <span>{isBn ? 'রিফ্রেশ' : 'Refresh'}</span>
          </button>
        )}
      </div>

      {/* Section error / success banners */}
      {sectionError && (
        <div
          role="alert"
          data-section-error="api-keys"
          className="veriq-wrap-anywhere rounded-lg border border-red-400/50 bg-red-950/35 px-3 py-2 text-[12.5px] text-red-100"
        >
          {sectionError}
        </div>
      )}
      {sectionMessage && (
        <div
          role="status"
          className="veriq-wrap-anywhere rounded-lg border border-emerald-400/40 bg-emerald-950/30 px-3 py-2 text-[12.5px] text-emerald-200"
        >
          {sectionMessage}
        </div>
      )}

      {/* One-time plaintext secret banner */}
      {oneTimeKey && (
        <div
          role="alert"
          data-one-time-api-key="true"
          className="min-w-0 rounded-xl border border-amber-300/60 bg-black p-3.5 space-y-2.5"
        >
          <div className="flex items-start justify-between gap-2">
            <div className="flex min-w-0 items-start gap-2">
              <AlertTriangle size={16} className="mt-0.5 shrink-0 text-amber-300" aria-hidden="true" />
              <div className="min-w-0">
                <p className="text-[13px] font-bold text-white">
                  {isBn
                    ? 'আপনার API কী এখনই সংরক্ষণ করুন'
                    : 'Save your API key now'}
                  {oneTimeKey.label ? ` · ${oneTimeKey.label}` : ''}
                </p>
                <p className="mt-0.5 text-[12px] leading-snug text-amber-200/90">
                  {oneTimeKey.warning}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                setOneTimeKey(null);
                setCopiedSecret(false);
              }}
              className="shrink-0 rounded-md border border-[#2a2a2a] px-2 py-1 text-[11.5px] font-semibold text-[#cfcfcf] hover:border-white/40 hover:text-white"
            >
              {isBn ? 'বন্ধ করুন' : 'Dismiss'}
            </button>
          </div>

          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <code className="min-w-0 flex-1 break-all rounded-lg border border-[#2a2a2a] bg-[#141414] px-2.5 py-2 font-mono text-[12px] text-white select-all">
              {oneTimeKey.apiKey}
            </code>
            <button
              type="button"
              onClick={() => void handleCopySecret(oneTimeKey.apiKey)}
              className="inline-flex min-h-[38px] shrink-0 items-center justify-center gap-1.5 rounded-lg border border-white bg-white px-3 text-[12.5px] font-bold text-black hover:opacity-90"
            >
              {copiedSecret ? (
                <>
                  <Check size={14} aria-hidden="true" />
                  <span>{isBn ? 'কপি হয়েছে' : 'Copied'}</span>
                </>
              ) : (
                <>
                  <Copy size={14} aria-hidden="true" />
                  <span>{isBn ? 'কী কপি করুন' : 'Copy key'}</span>
                </>
              )}
            </button>
          </div>
        </div>
      )}

      {/* Case 1: Zero organizations yet -> Personal Developer Workspace CTA */}
      {!organizationsLoaded ? (
        <div className="space-y-2 py-1" aria-busy="true">
          <div className="h-4 w-3/4 rounded bg-white/10" />
          <div className="h-4 w-1/2 rounded bg-white/10" />
        </div>
      ) : isZeroOrgs ? (
        <form
          onSubmit={(e) => void handleProvisionWorkspace(e)}
          className="space-y-3 border-t border-[#2a2a2a] pt-3"
        >
          <p className="veriq-wrap-anywhere text-[12.5px] leading-relaxed text-[#cfcfcf]">
            {isBn
              ? 'API কী তৈরি করতে একটি ডেভেলপার ওয়ার্কস্পেস প্রয়োজন। নিচের বাটনে ক্লিক করে তাৎক্ষণিক আপনার ব্যক্তিগত ওয়ার্কস্পেস তৈরি করুন (টেস্ট ও লাইভ কনজিউমারসহ)।'
              : 'Create a personal developer workspace to start issuing test and live VERIQ API keys with default consumers and metered rate limits.'}
          </p>
          <div className="space-y-1.5">
            <label
              htmlFor="veriq-workspace-name-input"
              className="block text-[12px] font-semibold text-[#e5e5e5]"
            >
              {isBn ? 'ওয়ার্কস্পেসের নাম (ঐচ্ছিক)' : 'Workspace name (optional)'}
            </label>
            <input
              id="veriq-workspace-name-input"
              type="text"
              maxLength={80}
              value={workspaceNameInput}
              onChange={(e) => setWorkspaceNameInput(e.target.value)}
              disabled={workspaceBusy}
              placeholder={isBn ? 'যেমন: My Research API' : 'e.g. Newsroom Verification Lab'}
              className="w-full rounded-lg border border-white/25 bg-black px-3 py-2 text-[13.5px] text-white placeholder-[#737373] focus:border-white focus:outline-none disabled:opacity-60"
            />
          </div>
          <button
            type="submit"
            disabled={workspaceBusy}
            className="inline-flex min-h-[42px] w-full items-center justify-center gap-2 rounded-lg border border-white bg-white px-3.5 py-2 text-[13px] font-bold text-black hover:opacity-90 disabled:opacity-50"
          >
            <Plus size={15} aria-hidden="true" />
            <span>
              {workspaceBusy
                ? isBn
                  ? 'ওয়ার্কস্পেস তৈরি হচ্ছে...'
                  : 'Creating workspace...'
                : isBn
                  ? 'ব্যক্তিগত ডেভেলপার ওয়ার্কস্পেস তৈরি করুন'
                  : 'Create Personal Developer Workspace'}
            </span>
          </button>
        </form>
      ) : activeOrg ? (
        <div className="space-y-4 border-t border-[#2a2a2a] pt-3">
          {/* Workspace selector + quota/role summary */}
          <div className="space-y-2">
            {organizations.length > 1 && (
              <div className="space-y-1">
                <label
                  htmlFor="veriq-apikey-org-select"
                  className="block text-[12px] font-semibold text-[#e5e5e5]"
                >
                  {isBn ? 'সক্রিয় ওয়ার্কস্পেস' : 'Active workspace'}
                </label>
                <select
                  id="veriq-apikey-org-select"
                  value={activeOrg.organization.id}
                  onChange={(e) => {
                    loadedOrgKeyRef.current = '';
                    setSelectedOrgId(e.target.value);
                    setApiKeys([]);
                    setConsumers([]);
                    setSelectedConsumerId('');
                    setUsage(null);
                    setConsumersStatus('idle');
                    setConsumersError(null);
                    setRenamingId(null);
                    setRotatingId(null);
                    setRevokingId(null);
                  }}
                  className="w-full rounded-lg border border-white/25 bg-black px-3 py-2 text-[13px] text-white focus:border-white focus:outline-none"
                >
                  {organizations.map((item) => (
                    <option key={item.organization.id} value={item.organization.id}>
                      {item.organization.name} ({item.membership.role})
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div className="grid grid-cols-2 gap-2 rounded-lg border border-[#2a2a2a] bg-black/50 p-2.5 text-[12px]">
              <div className="min-w-0">
                <span className="block text-[11px] text-[#9a9a9a]">
                  {isBn ? 'প্ল্যান ও সীমা' : 'Plan & Rate Limit'}
                </span>
                <strong className="tabular-nums text-white">
                  {activeOrg.organization.planTier} · {activeOrg.organization.rateLimitRpm} RPM
                </strong>
              </div>
              <div className="min-w-0 text-right">
                <span className="block text-[11px] text-[#9a9a9a]">
                  {isBn ? 'দৈনিক কোটা' : 'Daily Quota'}
                </span>
                <strong className="tabular-nums text-white">
                  {activeOrg.organization.dailyQuota.toLocaleString(isBn ? 'bn-BD' : 'en')}
                </strong>
              </div>
            </div>
          </div>

          {/* Usage telemetry overview */}
          <div className="space-y-2 rounded-lg border border-[#2a2a2a] bg-black/50 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-[12.5px] font-bold text-white">
                <BarChart3 size={14} className="text-[#bdbdbd]" aria-hidden="true" />
                <span>{isBn ? 'ব্যবহার ও কোটা মিটার' : 'Usage Summary'}</span>
              </div>
              <div className="flex items-center gap-1">
                {(['all', 'test', 'live'] as const).map((envOpt) => (
                  <button
                    key={envOpt}
                    type="button"
                    onClick={() => {
                      loadedOrgKeyRef.current = '';
                      setUsageEnvFilter(envOpt);
                    }}
                    className={`rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                      usageEnvFilter === envOpt
                        ? 'border-white bg-white text-black font-bold'
                        : 'border-[#2a2a2a] bg-black text-[#cfcfcf] hover:border-white/40'
                    }`}
                  >
                    {envOpt}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2 border-t border-[#2a2a2a] pt-2 text-center">
              <div className="min-w-0">
                <span className="block text-[11px] text-[#9a9a9a]">
                  {isBn ? 'অনুরোধ' : 'Requests'}
                </span>
                <strong className="tabular-nums text-[15px] text-white">
                  {(usage?.totalRequests ?? 0).toLocaleString(isBn ? 'bn-BD' : 'en')}
                </strong>
              </div>
              <div className="min-w-0">
                <span className="block text-[11px] text-[#9a9a9a]">
                  {isBn ? 'ইউনিট' : 'Units'}
                </span>
                <strong className="tabular-nums text-[15px] text-white">
                  {(usage?.totalUnits ?? 0).toLocaleString(isBn ? 'bn-BD' : 'en')}
                </strong>
              </div>
              <div className="min-w-0">
                <span className="block text-[11px] text-[#9a9a9a]">
                  {isBn ? 'ত্রুটি' : 'Errors'}
                </span>
                <strong className="tabular-nums text-[15px] text-white">
                  {(usage?.errorCount ?? 0).toLocaleString(isBn ? 'bn-BD' : 'en')}
                </strong>
              </div>
            </div>

            {usage?.lastRequestAt && (
              <p className="text-[11px] tabular-nums text-[#9a9a9a]">
                {isBn ? 'সর্বশেষ অনুরোধ: ' : 'Last request: '}
                {formatDateTime(usage.lastRequestAt, isBn)}
              </p>
            )}

            {topEndpoints.length > 0 && (
              <div className="space-y-1 border-t border-[#2a2a2a] pt-2 text-[11.5px]">
                <span className="font-semibold text-[#cfcfcf]">
                  {isBn ? 'শীর্ষ এন্ডপয়েন্ট' : 'Top endpoints'}
                </span>
                <ul className="space-y-0.5">
                  {topEndpoints.map(([endpoint, stats]) => (
                    <li
                      key={endpoint}
                      className="flex items-center justify-between gap-2 text-[#bdbdbd]"
                    >
                      <span className="min-w-0 truncate font-mono text-[11px]">{endpoint}</span>
                      <span className="shrink-0 tabular-nums text-[11px]">
                        {stats.requests} req · {stats.units} u
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          {/* Create API Key action / drawer */}
          {activeOrg.permissions.canCreateKeys ? (
            <div className="space-y-2">
              <button
                type="button"
                aria-expanded={createOpen}
                onClick={() => setCreateOpen((prev) => !prev)}
                className="flex min-h-[40px] w-full items-center justify-between gap-2 rounded-lg border border-white bg-white px-3 py-2 text-[13px] font-bold text-black hover:opacity-90"
              >
                <span className="inline-flex items-center gap-1.5">
                  <Plus size={15} aria-hidden="true" />
                  <span>{isBn ? 'নতুন API কী তৈরি করুন' : 'Create new API key'}</span>
                </span>
                {createOpen ? (
                  <ChevronUp size={15} aria-hidden="true" />
                ) : (
                  <ChevronDown size={15} aria-hidden="true" />
                )}
              </button>

              {createOpen && (
                <form
                  onSubmit={(e) => void handleCreateKey(e)}
                  className="space-y-3 rounded-lg border border-[#2a2a2a] bg-black p-3"
                >
                  <div className="space-y-1">
                    <label
                      htmlFor="veriq-new-key-label"
                      className="block text-[12px] font-semibold text-[#e5e5e5]"
                    >
                      {isBn ? 'কী লেবেল' : 'Key label'}
                    </label>
                    <input
                      id="veriq-new-key-label"
                      type="text"
                      maxLength={80}
                      value={keyLabel}
                      onChange={(e) => setKeyLabel(e.target.value)}
                      placeholder={isBn ? 'যেমন: Production Fact-Checker' : 'e.g. CI Verification Bot'}
                      disabled={actionBusy}
                      className="w-full rounded-lg border border-white/25 bg-[#141414] px-3 py-2 text-[13px] text-white placeholder-[#737373] focus:border-white focus:outline-none disabled:opacity-60"
                    />
                  </div>

                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <div className="space-y-1">
                      <label
                        htmlFor="veriq-new-key-env"
                        className="block text-[12px] font-semibold text-[#e5e5e5]"
                      >
                        {isBn ? 'এনভায়রনমেন্ট' : 'Environment'}
                      </label>
                      <select
                        id="veriq-new-key-env"
                        value={keyEnv}
                        onChange={(e) =>
                          setKeyEnv(e.target.value === 'live' ? 'live' : 'test')
                        }
                        disabled={actionBusy}
                        className="w-full rounded-lg border border-white/25 bg-[#141414] px-2.5 py-2 text-[13px] text-white focus:border-white focus:outline-none"
                      >
                        <option value="test">test (Sandbox)</option>
                        <option value="live">live (Production)</option>
                      </select>
                    </div>

                    <div className="space-y-1">
                      <label
                        htmlFor="veriq-new-key-consumer"
                        className="block text-[12px] font-semibold text-[#e5e5e5]"
                      >
                        {isBn ? 'কনজিউমার অ্যাপ' : 'Consumer app'}
                      </label>
                      <select
                        id="veriq-new-key-consumer"
                        value={selectedConsumerId}
                        onChange={(e) => setSelectedConsumerId(e.target.value)}
                        disabled={
                          actionBusy ||
                          provisioningConsumer ||
                          consumersStatus !== 'loaded' ||
                          consumersForCreateEnv.length === 0
                        }
                        className="w-full rounded-lg border border-white/25 bg-[#141414] px-2.5 py-2 text-[13px] text-white focus:border-white focus:outline-none disabled:opacity-60"
                      >
                        {consumersStatus === 'loading' || consumersStatus === 'idle' ? (
                          <option value="">
                            {isBn ? 'কনজিউমার লোড হচ্ছে...' : 'Loading consumers...'}
                          </option>
                        ) : consumersStatus === 'error' ? (
                          <option value="">
                            {isBn ? 'কনজিউমার লোড করা যায়নি' : 'Failed to load consumers'}
                          </option>
                        ) : consumersForCreateEnv.length === 0 ? (
                          <option value="">
                            {isBn ? 'সক্রিয় কনজিউমার নেই' : 'No active consumer available'}
                          </option>
                        ) : (
                          consumersForCreateEnv.map((c) => (
                            <option key={c.id} value={c.id}>
                              {c.name} ({c.environment})
                            </option>
                          ))
                        )}
                      </select>
                    </div>
                  </div>
                  {(consumersStatus === 'loading' || consumersStatus === 'idle') &&
                  activeOrg.permissions.canReadConsumers ? (
                    <p className="text-[11.5px] text-[#bdbdbd]" aria-busy="true">
                      {isBn
                        ? 'এই ওয়ার্কস্পেসের কনজিউমার অ্যাপগুলো লোড হচ্ছে...'
                        : 'Loading consumer apps for this workspace...'}
                    </p>
                  ) : consumersStatus === 'error' ? (
                    <div className="space-y-2 rounded-lg border border-red-400/40 bg-red-950/25 p-2.5">
                      <p className="text-[11.5px] text-red-100">
                        {consumersError ||
                          (isBn
                            ? 'কনজিউমার অ্যাপ তালিকা লোড করা যায়নি।'
                            : 'Failed to load consumer apps.')}
                      </p>
                      <button
                        type="button"
                        disabled={loadingKeys || actionBusy}
                        onClick={() => {
                          loadedOrgKeyRef.current = '';
                          void fetchDeveloperData(activeOrg, usageEnvFilter);
                        }}
                        className="inline-flex min-h-[32px] items-center gap-1.5 rounded-md border border-red-300/60 bg-black px-2.5 text-[11.5px] font-semibold text-white hover:border-white disabled:opacity-50"
                      >
                        <RefreshCw size={12} aria-hidden="true" />
                        <span>{isBn ? 'পুনরায় চেষ্টা করুন' : 'Retry'}</span>
                      </button>
                    </div>
                  ) : (
                    consumersForCreateEnv.length === 0 && (
                      <div className="space-y-2 rounded-lg border border-amber-400/40 bg-amber-950/20 p-2.5">
                        <p className="text-[11.5px] text-amber-200/90">
                          {hasDisabledConsumerForCreateEnv
                            ? isBn
                              ? `নির্বাচিত "${keyEnv}" এনভায়রনমেন্টের বিদ্যমান কনজিউমার অ্যাপ নিষ্ক্রিয় রয়েছে এবং কোনো সক্রিয় কনজিউমার অ্যাপ নেই।`
                              : `Existing "${keyEnv}" consumer apps in this workspace are disabled, and no active consumer app is available.`
                            : isBn
                              ? `নির্বাচিত "${keyEnv}" এনভায়রনমেন্টে কোনো সক্রিয় কনজিউমার অ্যাপ নেই।`
                              : `No active consumer app exists for the "${keyEnv}" environment in this workspace.`}
                        </p>
                        <button
                          type="button"
                          data-provision-default-consumer="true"
                          disabled={provisioningConsumer || actionBusy}
                          onClick={() => void handleEnsureDefaultConsumer()}
                          className="inline-flex min-h-[34px] items-center gap-1.5 rounded-md border border-white bg-white px-3 text-[12px] font-bold text-black hover:opacity-90 disabled:opacity-50"
                        >
                          <Plus size={13} aria-hidden="true" />
                          <span>
                            {provisioningConsumer
                              ? isBn
                                ? 'কনজিউমার অ্যাপ তৈরি হচ্ছে...'
                                : 'Provisioning consumer app...'
                              : isBn
                                ? `ডিফল্ট "${keyEnv}" কনজিউমার অ্যাপ তৈরি করুন`
                                : `Provision default "${keyEnv}" consumer app`}
                          </span>
                        </button>
                      </div>
                    )
                  )}

                  <div className="space-y-1.5">
                    <span className="block text-[12px] font-semibold text-[#e5e5e5]">
                      {isBn ? 'অনুমতি স্কোপ' : 'Permission scopes'}
                    </span>
                    <div className="grid grid-cols-1 gap-1.5 rounded-lg border border-[#2a2a2a] bg-[#141414] p-2.5 max-h-48 overflow-y-auto">
                      {API_KEY_SCOPE_OPTIONS.map((opt) => {
                        const checked = selectedScopes.includes(opt.scope);
                        return (
                          <label
                            key={opt.scope}
                            className="flex cursor-pointer items-start gap-2 text-[12px] text-[#e5e5e5]"
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => handleToggleScope(opt.scope)}
                              disabled={actionBusy}
                              className="mt-0.5 h-4 w-4 shrink-0 accent-white"
                            />
                            <span className="min-w-0 leading-snug">
                              <span className="font-mono text-[11.5px] text-white">
                                {opt.scope}
                              </span>
                              <span className="block text-[11px] text-[#9a9a9a]">
                                {isBn ? opt.labelBn : opt.labelEn}
                              </span>
                            </span>
                          </label>
                        );
                      })}
                    </div>
                  </div>

                  <div className="space-y-1">
                    <label
                      htmlFor="veriq-new-key-expiry"
                      className="block text-[12px] font-semibold text-[#e5e5e5]"
                    >
                      {isBn ? 'মেয়াদ' : 'Expiration'}
                    </label>
                    <select
                      id="veriq-new-key-expiry"
                      value={expiryPreset}
                      onChange={(e) =>
                        setExpiryPreset(
                          e.target.value as 'none' | '30d' | '90d' | 'custom'
                        )
                      }
                      disabled={actionBusy}
                      className="w-full rounded-lg border border-white/25 bg-[#141414] px-2.5 py-2 text-[13px] text-white focus:border-white focus:outline-none"
                    >
                      <option value="none">
                        {isBn ? 'মেয়াদহীন (ম্যানুয়াল রোটেশন)' : 'No expiration (rotate manually)'}
                      </option>
                      <option value="30d">{isBn ? '৩০ দিন' : '30 days'}</option>
                      <option value="90d">{isBn ? '৯০ দিন' : '90 days'}</option>
                      <option value="custom">{isBn ? 'কাস্টম তারিখ' : 'Custom date & time'}</option>
                    </select>
                    {expiryPreset === 'custom' && (
                      <input
                        type="datetime-local"
                        value={customExpiresAt}
                        onChange={(e) => setCustomExpiresAt(e.target.value)}
                        disabled={actionBusy}
                        className="mt-1.5 w-full rounded-lg border border-white/25 bg-[#141414] px-2.5 py-1.5 text-[12.5px] text-white focus:border-white focus:outline-none"
                      />
                    )}
                  </div>

                  <div className="flex flex-wrap gap-2 pt-1">
                    <button
                      type="submit"
                      disabled={
                        actionBusy ||
                        provisioningConsumer ||
                        selectedScopes.length === 0 ||
                        !selectedConsumerId
                      }
                      className="min-h-[38px] flex-1 rounded-lg border border-white bg-white px-3 text-[12.5px] font-bold text-black hover:opacity-90 disabled:opacity-50"
                    >
                      {actionBusy
                        ? isBn
                          ? 'তৈরি হচ্ছে...'
                          : 'Issuing...'
                        : isBn
                          ? 'API কী ইস্যু করুন'
                          : 'Issue API key'}
                    </button>
                    <button
                      type="button"
                      disabled={actionBusy}
                      onClick={() => setCreateOpen(false)}
                      className="min-h-[38px] rounded-lg border border-[#2a2a2a] bg-transparent px-3 text-[12.5px] font-semibold text-[#cfcfcf] hover:border-white/40 hover:text-white"
                    >
                      {isBn ? 'বাতিল' : 'Cancel'}
                    </button>
                  </div>
                </form>
              )}
            </div>
          ) : (
            <p className="rounded-lg border border-[#2a2a2a] bg-black/50 px-3 py-2 text-[12px] text-[#9a9a9a]">
              {isBn
                ? 'আপনার বর্তমান রোল অনুযায়ী শুধু কী মেটাডেটা ও ব্যবহার দেখার অনুমতি রয়েছে।'
                : 'Your current role allows viewing authorized metadata without creating or modifying API keys.'}
            </p>
          )}

          {/* Keys List */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-[12.5px]">
              <span className="font-bold text-white">
                {isBn ? 'ইস্যুকৃত API কীসমূহ' : 'Issued API keys'}
              </span>
              <span className="tabular-nums text-[12px] text-[#9a9a9a]">
                {apiKeys.length.toLocaleString(isBn ? 'bn-BD' : 'en')}
              </span>
            </div>

            {activeOrg.permissions.listKeysScope === 'none' ? (
              <p className="rounded-lg border border-[#2a2a2a] bg-black/50 px-3 py-2.5 text-[12px] text-[#9a9a9a]">
                {isBn
                  ? 'এই অর্গানাইজেশনে API কী তালিকা দেখার অনুমতি নেই।'
                  : 'Your current membership role does not include API key listing.'}
              </p>
            ) : loadingKeys && apiKeys.length === 0 ? (
              <div className="space-y-2 py-2" aria-busy="true">
                <div className="h-4 w-2/3 rounded bg-white/10" />
                <div className="h-4 w-1/2 rounded bg-white/10" />
              </div>
            ) : apiKeys.length === 0 ? (
              <p className="rounded-lg border border-[#2a2a2a] bg-black/50 px-3 py-2.5 text-[12.5px] text-[#bdbdbd]">
                {isBn
                  ? 'এখনো কোনো API কী তৈরি করা হয়নি। শুরু করতে ওপরের বাটনে ক্লিক করুন।'
                  : 'No API keys issued in this workspace yet. Create your first key above.'}
              </p>
            ) : (
              <div className="divide-y divide-[#2a2a2a] rounded-lg border border-[#2a2a2a] bg-black/50">
                {apiKeys.map((cred) => {
                  const statusMeta = getCredentialStatusText(cred.status, isBn);
                  const canManage = canManageCredential(cred);
                  const credUsage = usage?.byCredential?.[cred.id];
                  const isRenaming = renamingId === cred.id;
                  const isRotating = rotatingId === cred.id;
                  const isRevoking = revokingId === cred.id;

                  return (
                    <article key={cred.id} className="min-w-0 p-3 space-y-2">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 flex-1">
                          <h3 className="veriq-wrap-anywhere text-[13.5px] font-bold text-white">
                            {cred.label || (isBn ? 'নামহীন API কী' : 'Untitled API key')}
                          </h3>
                          <p className="veriq-wrap-anywhere font-mono text-[11.5px] text-[#bdbdbd]">
                            {cred.keyPrefix}... · {cred.environment}
                          </p>
                        </div>
                        <span className={`shrink-0 text-[11.5px] font-semibold ${statusMeta.toneClass}`}>
                          {statusMeta.label}
                        </span>
                      </div>

                      <div className="veriq-wrap-anywhere font-mono text-[11px] leading-relaxed text-[#9a9a9a]">
                        {cred.scopes.join(', ')}
                      </div>

                      <div className="flex flex-wrap gap-x-4 gap-y-0.5 tabular-nums text-[11px] text-[#9a9a9a]">
                        <span>
                          {isBn ? 'তৈরি: ' : 'Created: '}
                          {formatDateTime(cred.createdAt, isBn)}
                        </span>
                        <span>
                          {isBn ? 'শেষ ব্যবহার: ' : 'Last used: '}
                          {formatDateTime(cred.lastUsedAt, isBn)}
                        </span>
                        <span>
                          {isBn ? 'মেয়াদ: ' : 'Expires: '}
                          {cred.expiresAt
                            ? formatDateTime(cred.expiresAt, isBn)
                            : isBn
                              ? 'মেয়াদহীন'
                              : 'Never'}
                        </span>
                        {cred.graceExpiresAt && cred.status === 'rotating' && (
                          <span className="text-amber-300">
                            {isBn ? 'গ্রেস শেষ: ' : 'Grace ends: '}
                            {formatDateTime(cred.graceExpiresAt, isBn)}
                          </span>
                        )}
                        {credUsage && (
                          <span className="text-[#cfcfcf]">
                            {credUsage.requests} req · {credUsage.errors} err
                          </span>
                        )}
                      </div>

                      {cred.revocationReason && (
                        <p className="veriq-wrap-anywhere text-[11px] text-red-200/80">
                          {isBn ? 'বাতিলের কারণ: ' : 'Reason: '}
                          {cred.revocationReason}
                        </p>
                      )}

                      {canManage && (
                        <div className="space-y-2 pt-1">
                          <div className="flex flex-wrap gap-1.5">
                            <button
                              type="button"
                              disabled={actionBusy}
                              onClick={() => {
                                setRenamingId(isRenaming ? null : cred.id);
                                setRenameDraft(cred.label ?? '');
                                setRotatingId(null);
                                setRevokingId(null);
                              }}
                              className="inline-flex min-h-[32px] items-center gap-1 rounded-md border border-[#2a2a2a] bg-[#141414] px-2.5 text-[11.5px] font-semibold text-white hover:border-white/50 disabled:opacity-50"
                            >
                              <Pencil size={12} aria-hidden="true" />
                              <span>{isBn ? 'নাম পরিবর্তন' : 'Rename'}</span>
                            </button>

                            <button
                              type="button"
                              disabled={actionBusy}
                              onClick={() => {
                                setRotatingId(isRotating ? null : cred.id);
                                setRenamingId(null);
                                setRevokingId(null);
                              }}
                              className="inline-flex min-h-[32px] items-center gap-1 rounded-md border border-[#2a2a2a] bg-[#141414] px-2.5 text-[11.5px] font-semibold text-white hover:border-white/50 disabled:opacity-50"
                            >
                              <RotateCw size={12} aria-hidden="true" />
                              <span>{isBn ? 'রোটেট' : 'Rotate'}</span>
                            </button>

                            <button
                              type="button"
                              disabled={actionBusy}
                              onClick={() => {
                                setRevokingId(isRevoking ? null : cred.id);
                                setRevokeReason('');
                                setRenamingId(null);
                                setRotatingId(null);
                              }}
                              className="inline-flex min-h-[32px] items-center gap-1 rounded-md border border-red-400/40 bg-[#141414] px-2.5 text-[11.5px] font-semibold text-red-200 hover:border-red-300 disabled:opacity-50"
                            >
                              <Trash2 size={12} aria-hidden="true" />
                              <span>{isBn ? 'বাতিল করুন' : 'Revoke'}</span>
                            </button>
                          </div>

                          {isRenaming && (
                            <div className="flex flex-col gap-2 rounded-lg border border-[#2a2a2a] bg-[#141414] p-2.5 sm:flex-row">
                              <input
                                type="text"
                                maxLength={80}
                                value={renameDraft}
                                onChange={(e) => setRenameDraft(e.target.value)}
                                placeholder={isBn ? 'নতুন লেবেল লিখুন' : 'New label'}
                                disabled={actionBusy}
                                className="min-w-0 flex-1 rounded-md border border-white/25 bg-black px-2.5 py-1.5 text-[12.5px] text-white focus:border-white focus:outline-none"
                              />
                              <div className="flex gap-1.5">
                                <button
                                  type="button"
                                  disabled={actionBusy}
                                  onClick={() => void handleSaveRename(cred.id)}
                                  className="min-h-[32px] rounded-md border border-white bg-white px-2.5 text-[11.5px] font-bold text-black hover:opacity-90 disabled:opacity-50"
                                >
                                  {isBn ? 'সংরক্ষণ' : 'Save'}
                                </button>
                                <button
                                  type="button"
                                  disabled={actionBusy}
                                  onClick={() => setRenamingId(null)}
                                  className="min-h-[32px] rounded-md border border-[#2a2a2a] px-2.5 text-[11.5px] text-[#cfcfcf] hover:text-white"
                                >
                                  {isBn ? 'বাতিল' : 'Cancel'}
                                </button>
                              </div>
                            </div>
                          )}

                          {isRotating && (
                            <div className="space-y-2 rounded-lg border border-amber-400/40 bg-amber-950/20 p-2.5">
                              <p className="text-[11.5px] leading-snug text-amber-100">
                                {rotateGraceValid && parsedRotateGraceSec === 0
                                  ? isBn
                                    ? 'সতর্কতা: ০ সেকেন্ড গ্রেস দিলে পুরোনো কী তাৎক্ষণিক বাতিল হয়ে যাবে।'
                                    : 'Warning: Rotating with 0s grace immediately revokes the previous key.'
                                  : isBn
                                    ? 'একটি নতুন গোপন কী ইস্যু করা হবে এবং নির্বাচিত গ্রেস সময়কাল শেষে পুরোনো কী বন্ধ হবে।'
                                    : 'A new secret key will be issued once. The old key expires automatically after the grace window.'}
                              </p>
                              <label className="block text-[11.5px] font-semibold text-[#e5e5e5]">
                                {isBn ? 'পুরোনো কী গ্রেস সময়কাল' : 'Old key grace window'}
                              </label>
                              <select
                                value={rotateGracePreset}
                                onChange={(e) => {
                                  const next = e.target.value as
                                    | '3600'
                                    | '86400'
                                    | '604800'
                                    | '0'
                                    | 'custom';
                                  setRotateGracePreset(next);
                                  if (next !== 'custom') {
                                    setRotateGraceSec(next);
                                  }
                                }}
                                disabled={actionBusy}
                                className="w-full rounded-md border border-white/25 bg-black px-2.5 py-1.5 text-[12px] text-white"
                              >
                                <option value="3600">
                                  {isBn ? '১ ঘণ্টা গ্রেস (নিরাপদ রোলওভার)' : '1 hour grace (3600s rollover)'}
                                </option>
                                <option value="86400">
                                  {isBn ? '২৪ ঘণ্টা গ্রেস (86400s)' : '24 hours grace (86400s)'}
                                </option>
                                <option value="604800">
                                  {isBn ? '৭ দিন সর্বোচ্চ গ্রেস (604800s)' : `7 days max grace (${MAX_ROTATION_GRACE_SEC}s)`}
                                </option>
                                <option value="0">
                                  {isBn ? 'তাৎক্ষণিক পুরোনো কী বাতিল (0s)' : 'Immediate old key revocation (0s)'}
                                </option>
                                <option value="custom">
                                  {isBn ? 'কাস্টম সেকেন্ড' : 'Custom seconds'}
                                </option>
                              </select>
                              {rotateGracePreset === 'custom' && (
                                <div className="space-y-1">
                                  <input
                                    type="number"
                                    inputMode="numeric"
                                    min={0}
                                    max={MAX_ROTATION_GRACE_SEC}
                                    step={1}
                                    value={rotateGraceSec}
                                    onChange={(e) => setRotateGraceSec(e.target.value)}
                                    disabled={actionBusy}
                                    aria-label={isBn ? 'কাস্টম গ্রেস সেকেন্ড' : 'Custom grace period seconds'}
                                    className="w-full rounded-md border border-white/25 bg-black px-2.5 py-1.5 text-[12px] text-white"
                                  />
                                  <p className="text-[11px] text-[#bdbdbd]">
                                    {isBn
                                      ? `অনুমোদিত সীমা: ০ থেকে ${MAX_ROTATION_GRACE_SEC} সেকেন্ড (৭ দিন)।`
                                      : `Allowed range: 0 to ${MAX_ROTATION_GRACE_SEC} seconds (7 days max).`}
                                  </p>
                                </div>
                              )}
                              {!rotateGraceValid && (
                                <p role="alert" className="text-[11px] text-red-200">
                                  {isBn
                                    ? `সঠিক পূর্ণসংখ্যা দিন (0–${MAX_ROTATION_GRACE_SEC})।`
                                    : `Enter a whole number between 0 and ${MAX_ROTATION_GRACE_SEC}.`}
                                </p>
                              )}
                              <div className="flex gap-1.5">
                                <button
                                  type="button"
                                  disabled={actionBusy || !rotateGraceValid}
                                  onClick={() => void handleRotateKey(cred.id)}
                                  className="min-h-[32px] rounded-md border border-white bg-white px-2.5 text-[11.5px] font-bold text-black hover:opacity-90 disabled:opacity-50"
                                >
                                  {isBn ? 'নতুন কী ইস্যু করুন' : 'Confirm rotate'}
                                </button>
                                <button
                                  type="button"
                                  disabled={actionBusy}
                                  onClick={() => setRotatingId(null)}
                                  className="min-h-[32px] rounded-md border border-[#2a2a2a] px-2.5 text-[11.5px] text-[#cfcfcf] hover:text-white"
                                >
                                  {isBn ? 'বাতিল' : 'Cancel'}
                                </button>
                              </div>
                            </div>
                          )}

                          {isRevoking && (
                            <div className="space-y-2 rounded-lg border border-red-400/40 bg-red-950/25 p-2.5">
                              <p className="text-[11.5px] text-red-100">
                                {isBn
                                  ? 'বাতিল করলে এই কী দিয়ে করা সকল API অনুরোধ তাৎক্ষণিক বন্ধ হবে।'
                                  : 'Revoking immediately blocks all API requests using this key.'}
                              </p>
                              <input
                                type="text"
                                maxLength={240}
                                value={revokeReason}
                                onChange={(e) => setRevokeReason(e.target.value)}
                                placeholder={isBn ? 'কারণ (ঐচ্ছিক)' : 'Reason (optional)'}
                                disabled={actionBusy}
                                className="w-full rounded-md border border-red-300/30 bg-black px-2.5 py-1.5 text-[12px] text-white placeholder-[#737373]"
                              />
                              <div className="flex gap-1.5">
                                <button
                                  type="button"
                                  disabled={actionBusy}
                                  onClick={() => void handleRevokeKey(cred.id)}
                                  className="min-h-[32px] rounded-md border border-red-300 bg-red-500 px-2.5 text-[11.5px] font-bold text-black hover:opacity-90 disabled:opacity-50"
                                >
                                  {isBn ? 'নিশ্চিত বাতিল' : 'Confirm revoke'}
                                </button>
                                <button
                                  type="button"
                                  disabled={actionBusy}
                                  onClick={() => setRevokingId(null)}
                                  className="min-h-[32px] rounded-md border border-[#2a2a2a] px-2.5 text-[11.5px] text-[#cfcfcf] hover:text-white"
                                >
                                  {isBn ? 'ফিরে যান' : 'Keep key'}
                                </button>
                              </div>
                            </div>
                          )}
                        </div>
                      )}
                    </article>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      ) : null}

      {/* Developer Quickstart Drawer */}
      <div className="border-t border-[#2a2a2a] pt-3 space-y-2">
        <button
          type="button"
          aria-expanded={showQuickstart}
          onClick={() => setShowQuickstart((prev) => !prev)}
          className="flex min-h-[36px] w-full items-center justify-between gap-2 rounded-lg border border-[#2a2a2a] bg-black px-3 py-1.5 text-left text-[12.5px] font-semibold text-white hover:border-white/40"
        >
          <span className="inline-flex items-center gap-1.5">
            <Code2 size={14} className="text-[#bdbdbd]" aria-hidden="true" />
            <span>{isBn ? 'ডেভেলপার API কুইকস্টার্ট' : 'Developer API quickstart'}</span>
          </span>
          {showQuickstart ? (
            <ChevronUp size={14} aria-hidden="true" />
          ) : (
            <ChevronDown size={14} aria-hidden="true" />
          )}
        </button>

        {showQuickstart && (
          <div className="space-y-2.5 rounded-lg border border-[#2a2a2a] bg-black/70 p-3 text-[12px]">
            <p className="leading-relaxed text-[#bdbdbd]">
              {isBn
                ? 'VERIQ প্রমাণ যাচাই API স্বাধীনভাবে প্রমাণ সংগ্রহ ও বিশ্লেষণ চালায় — GEMINI_API_KEY ছাড়াই ডিটারমিনিস্টিক ক্লেইম এক্সট্র্যাকশন ও এভিডেন্স ভেরিফিকেশন কাজ করে।'
                : 'VERIQ verification endpoints execute deterministic evidence retrieval and credibility scoring independently, even without external AI API keys.'}
            </p>
            <div className="space-y-1">
              <span className="font-semibold text-white">cURL (X-API-Key)</span>
              <pre className="overflow-x-auto rounded-md border border-[#2a2a2a] bg-[#141414] p-2 font-mono text-[11px] leading-relaxed text-[#e5e5e5]">
{`curl -X POST https://your-veriq-host/api/v1/evidence/verify \\
  -H "Content-Type: application/json" \\
  -H "X-API-Key: $VERIQ_API_KEY" \\
  -d '{"claim":"WHO recommends oral rehydration therapy","language":"en"}'`}
              </pre>
            </div>
            <div className="space-y-1">
              <span className="font-semibold text-white">
                {isBn ? 'প্রধান ডেভেলপার এন্ডপয়েন্ট' : 'Core Developer Endpoints'}
              </span>
              <ul className="space-y-1 font-mono text-[11px] text-[#bdbdbd]">
                <li>POST /api/v1/evidence/verify (evidence:verify)</li>
                <li>POST /api/v1/evidence/claims/extract (evidence:extract)</li>
                <li>POST /api/v1/workflow/investigate (evidence:verify)</li>
                <li>GET /api/v1/developer (api_key or session)</li>
                <li>GET /api/v1/developer/usage (evidence:read)</li>
              </ul>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
