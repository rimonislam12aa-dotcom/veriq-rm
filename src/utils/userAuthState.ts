import type { Language } from '../types/veriq';
import {
  UserApiKeysClientError,
  type OrganizationMemberRole,
  type OrganizationMemberStatus,
  type UserAccountStatus,
  type UserRolePermissions,
} from './userApiKeysApi';

export type AuthStatus = 'checking' | 'authenticated' | 'unauthenticated';
export type AuthFormMode = 'login' | 'register';

export const USER_PASSWORD_MIN_LENGTH = 10;
export const USER_PASSWORD_MAX_LENGTH = 256;
export const USER_DISPLAY_NAME_MIN_LENGTH = 1;
export const USER_DISPLAY_NAME_MAX_LENGTH = 120;

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

export interface AuthValidationResult {
  valid: boolean;
  errors: Partial<Record<'email' | 'password' | 'confirmPassword' | 'displayName', string>>;
}

export function validateEmailInput(raw: string, uiLanguage: Language): string | null {
  const isBn = uiLanguage === 'bn';
  const normalized = raw.trim().toLowerCase();
  if (
    normalized.length < 3 ||
    normalized.length > 254 ||
    CONTROL_CHAR_RE.test(normalized) ||
    !EMAIL_RE.test(normalized)
  ) {
    return isBn ? 'একটি সঠিক ইমেইল ঠিকানা দিন।' : 'Enter a valid email address.';
  }
  return null;
}

export function validateDisplayNameInput(raw: string, uiLanguage: Language): string | null {
  const isBn = uiLanguage === 'bn';
  const trimmed = raw.trim();
  if (
    trimmed.length < USER_DISPLAY_NAME_MIN_LENGTH ||
    trimmed.length > USER_DISPLAY_NAME_MAX_LENGTH ||
    CONTROL_CHAR_RE.test(trimmed)
  ) {
    return isBn
      ? `নাম ${USER_DISPLAY_NAME_MIN_LENGTH} থেকে ${USER_DISPLAY_NAME_MAX_LENGTH} অক্ষরের মধ্যে হতে হবে।`
      : `Display name must be between ${USER_DISPLAY_NAME_MIN_LENGTH} and ${USER_DISPLAY_NAME_MAX_LENGTH} characters.`;
  }
  return null;
}

export function validateLoginForm(
  email: string,
  password: string,
  uiLanguage: Language
): AuthValidationResult {
  const isBn = uiLanguage === 'bn';
  const errors: AuthValidationResult['errors'] = {};
  const emailErr = validateEmailInput(email, uiLanguage);
  if (emailErr) errors.email = emailErr;
  if (!password || password.length === 0) {
    errors.password = isBn ? 'পাসওয়ার্ড দিন।' : 'Enter your password.';
  } else if (password.length > USER_PASSWORD_MAX_LENGTH) {
    errors.password = isBn
      ? `পাসওয়ার্ড সর্বোচ্চ ${USER_PASSWORD_MAX_LENGTH} অক্ষরের হতে পারে।`
      : `Password cannot exceed ${USER_PASSWORD_MAX_LENGTH} characters.`;
  }
  return { valid: Object.keys(errors).length === 0, errors };
}

export function validateRegisterForm(
  displayName: string,
  email: string,
  password: string,
  confirmPassword: string,
  uiLanguage: Language
): AuthValidationResult {
  const isBn = uiLanguage === 'bn';
  const errors: AuthValidationResult['errors'] = {};
  const nameErr = validateDisplayNameInput(displayName, uiLanguage);
  if (nameErr) errors.displayName = nameErr;
  const emailErr = validateEmailInput(email, uiLanguage);
  if (emailErr) errors.email = emailErr;
  if (
    !password ||
    password.length < USER_PASSWORD_MIN_LENGTH ||
    password.length > USER_PASSWORD_MAX_LENGTH ||
    password.includes('\x00')
  ) {
    errors.password = isBn
      ? `পাসওয়ার্ড অন্তত ${USER_PASSWORD_MIN_LENGTH} এবং সর্বোচ্চ ${USER_PASSWORD_MAX_LENGTH} অক্ষরের হতে হবে।`
      : `Password must be between ${USER_PASSWORD_MIN_LENGTH} and ${USER_PASSWORD_MAX_LENGTH} characters.`;
  }
  if (confirmPassword !== password) {
    errors.confirmPassword = isBn
      ? 'পাসওয়ার্ড দুটি মিলছে না।'
      : 'Passwords do not match.';
  }
  return { valid: Object.keys(errors).length === 0, errors };
}

export function resolveAccountRouteAccess<T extends string>(
  authStatus: AuthStatus,
  requestedView: T
): 'allow' | 'wait' | 'redirect_login' | 'redirect_account' {
  if (requestedView === 'account') {
    if (authStatus === 'checking') return 'wait';
    return authStatus === 'authenticated' ? 'allow' : 'redirect_login';
  }
  if (requestedView === 'auth') {
    return authStatus === 'authenticated' ? 'redirect_account' : 'allow';
  }
  return 'allow';
}

export function isUnauthenticatedError(err: unknown): boolean {
  return err instanceof UserApiKeysClientError && err.status === 401;
}

export function mapAuthErrorMessage(err: unknown, uiLanguage: Language): string {
  const isBn = uiLanguage === 'bn';
  if (err instanceof UserApiKeysClientError) {
    switch (err.code) {
      case 'INVALID_CREDENTIALS':
        return isBn ? 'ইমেইল অথবা পাসওয়ার্ড সঠিক নয়।' : 'Invalid email or password.';
      case 'EMAIL_ALREADY_EXISTS':
      case 'USER_EMAIL_CONFLICT':
      case 'CONFLICT':
        return isBn
          ? 'এই ইমেইল দিয়ে আগেই একটি অ্যাকাউন্ট তৈরি করা হয়েছে।'
          : 'An account with this email already exists.';
      case 'CSRF_VALIDATION_FAILED':
        return isBn
          ? 'নিরাপত্তা যাচাই (CSRF) ব্যর্থ হয়েছে। পেজটি রিলোড করে আবার চেষ্টা করুন।'
          : 'Security verification (CSRF) failed. Reload the page and try again.';
      case 'AUTH_RATE_LIMITED':
        return isBn
          ? 'অনেকবার চেষ্টা করা হয়েছে। কিছুক্ষণ অপেক্ষা করে আবার চেষ্টা করুন।'
          : 'Too many attempts. Please wait and try again.';
      case 'AUTH_LOCKED_OUT':
        return isBn
          ? 'বারবার ভুল চেষ্টার কারণে অ্যাকাউন্ট লগইন সাময়িকভাবে লক হয়েছে। পরে আবার চেষ্টা করুন।'
          : 'Account sign-in is temporarily locked due to repeated failed attempts. Try again later.';
      case 'ACCOUNT_INACTIVE':
        return isBn
          ? 'এই অ্যাকাউন্টটি বর্তমানে সক্রিয় নয়।'
          : 'This account is not currently active.';
      case 'UNAUTHENTICATED':
      case 'INVALID_SESSION':
      case 'SESSION_EXPIRED':
      case 'SESSION_REVOKED':
        return isBn
          ? 'আপনার সেশনের মেয়াদ শেষ বা বাতিল হয়েছে। আবার সাইন ইন করুন।'
          : 'Your session has expired or was revoked. Please sign in again.';
      case 'INVALID_EMAIL':
        return isBn ? 'একটি সঠিক ইমেইল ঠিকানা দিন।' : 'Enter a valid email address.';
      case 'INVALID_PASSWORD':
        return isBn
          ? `পাসওয়ার্ড ${USER_PASSWORD_MIN_LENGTH} থেকে ${USER_PASSWORD_MAX_LENGTH} অক্ষরের মধ্যে হতে হবে।`
          : `Password must be between ${USER_PASSWORD_MIN_LENGTH} and ${USER_PASSWORD_MAX_LENGTH} characters.`;
      case 'INVALID_DISPLAY_NAME':
        return isBn
          ? `নাম ${USER_DISPLAY_NAME_MIN_LENGTH} থেকে ${USER_DISPLAY_NAME_MAX_LENGTH} অক্ষরের মধ্যে হতে হবে।`
          : `Display name must be between ${USER_DISPLAY_NAME_MIN_LENGTH} and ${USER_DISPLAY_NAME_MAX_LENGTH} characters.`;
      case 'BACKEND_UNREACHABLE':
        return isBn
          ? 'অথেনটিকেশন সার্ভার পাওয়া যায়নি। ব্যাকএন্ড চালু আছে কি না যাচাই করুন।'
          : 'Authentication backend endpoint was not found. Verify the server is running.';
      case 'DATABASE_NOT_CONFIGURED':
      case 'SERVICE_UNAVAILABLE':
        return isBn
          ? 'অ্যাকাউন্ট সেবাটি এই মুহূর্তে চালু নেই।'
          : 'Account storage service is currently unavailable.';
      default:
        if (err.status === 409) {
          return isBn
            ? 'এই ইমেইল দিয়ে আগেই একটি অ্যাকাউন্ট তৈরি করা হয়েছে।'
            : 'An account with this email already exists.';
        }
        return err.message;
    }
  }
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return isBn
    ? 'অনুরোধটি সম্পন্ন করা যায়নি। আবার চেষ্টা করুন।'
    : 'Unable to complete the request. Please try again.';
}

export type DashboardSectionKey = 'account' | 'organizations' | 'sessions';

export function mapDashboardSectionErrorMessage(
  section: DashboardSectionKey,
  err: unknown,
  uiLanguage: Language
): string {
  const isBn = uiLanguage === 'bn';
  if (isUnauthenticatedError(err)) {
    return mapAuthErrorMessage(err, uiLanguage);
  }
  if (err instanceof UserApiKeysClientError) {
    if (
      err.code === 'DATABASE_NOT_CONFIGURED' ||
      err.code === 'SERVICE_UNAVAILABLE' ||
      err.code === 'BACKEND_UNREACHABLE' ||
      err.code === 'ACCOUNT_INACTIVE' ||
      err.code === 'CSRF_VALIDATION_FAILED'
    ) {
      return mapAuthErrorMessage(err, uiLanguage);
    }
    if (err.status >= 500 || err.status === 0 || err.code === 'INTERNAL_SERVER_ERROR') {
      switch (section) {
        case 'account':
          return isBn
            ? 'অ্যাকাউন্টের সর্বশেষ তথ্য লোড করা যায়নি। অনুগ্রহ করে পরে আবার রিফ্রেশ করুন।'
            : 'Unable to refresh account details right now. Please try refreshing again.';
        case 'organizations':
          return isBn
            ? 'অর্গানাইজেশনের তথ্য লোড করা যায়নি। আপনার অ্যাকাউন্ট সক্রিয় রয়েছে; পরে আবার রিফ্রেশ করুন।'
            : 'Unable to load organization memberships right now. Please try refreshing again.';
        case 'sessions':
          return isBn
            ? 'সক্রিয় সেশনের তালিকা লোড করা যায়নি। অনুগ্রহ করে পরে আবার রিফ্রেশ করুন।'
            : 'Unable to load active sessions right now. Please try refreshing again.';
      }
    }
  }
  return mapAuthErrorMessage(err, uiLanguage);
}

export function getRoleLabel(role: OrganizationMemberRole, uiLanguage: Language): string {
  const isBn = uiLanguage === 'bn';
  switch (role) {
    case 'owner':
      return isBn ? 'মালিক (owner)' : 'Owner';
    case 'admin':
      return isBn ? 'অ্যাডমিন (admin)' : 'Admin';
    case 'developer':
      return isBn ? 'ডেভেলপার (developer)' : 'Developer';
    case 'analyst':
      return isBn ? 'বিশ্লেষক (analyst)' : 'Analyst';
    case 'viewer':
      return isBn ? 'দর্শক (viewer)' : 'Viewer';
    case 'member':
      return isBn ? 'সদস্য (member)' : 'Member';
  }
}

export function getAccountStatusLabel(status: UserAccountStatus, uiLanguage: Language): string {
  const isBn = uiLanguage === 'bn';
  switch (status) {
    case 'active':
      return isBn ? 'সক্রিয়' : 'Active';
    case 'suspended':
      return isBn ? 'স্থগিত' : 'Suspended';
    case 'disabled':
      return isBn ? 'নিষ্ক্রিয়' : 'Disabled';
  }
}

export function getMembershipStatusLabel(
  status: OrganizationMemberStatus,
  uiLanguage: Language
): string {
  const isBn = uiLanguage === 'bn';
  switch (status) {
    case 'active':
      return isBn ? 'সক্রিয়' : 'Active';
    case 'invited':
      return isBn ? 'আমন্ত্রিত' : 'Invited';
    case 'suspended':
      return isBn ? 'স্থগিত' : 'Suspended';
    case 'removed':
      return isBn ? 'অপসারিত' : 'Removed';
  }
}

export function getKeyScopeLabel(
  scope: UserRolePermissions['listKeysScope'],
  uiLanguage: Language
): string {
  const isBn = uiLanguage === 'bn';
  switch (scope) {
    case 'none':
      return isBn ? 'অনুমতি নেই' : 'None';
    case 'own':
      return isBn ? 'শুধু নিজের কী' : 'Own keys only';
    case 'org_user_owned':
      return isBn ? 'অর্গানাইজেশনের ইউজার কী' : 'Org user-owned keys';
  }
}

export function formatPermissionRows(
  permissions: UserRolePermissions,
  uiLanguage: Language
): Array<{ key: string; label: string; value: string; allowed: boolean }> {
  const isBn = uiLanguage === 'bn';
  return [
    {
      key: 'canReadOrg',
      label: isBn ? 'অর্গানাইজেশন দেখা' : 'Read organization',
      value: permissions.canReadOrg
        ? isBn
          ? 'অনুমোদিত'
          : 'Allowed'
        : isBn
          ? 'অনুমতি নেই'
          : 'Not allowed',
      allowed: permissions.canReadOrg,
    },
    {
      key: 'canReadConsumers',
      label: isBn ? 'কনজিউমার দেখা' : 'Read consumers',
      value: permissions.canReadConsumers
        ? isBn
          ? 'অনুমোদিত'
          : 'Allowed'
        : isBn
          ? 'অনুমতি নেই'
          : 'Not allowed',
      allowed: permissions.canReadConsumers,
    },
    {
      key: 'listKeysScope',
      label: isBn ? 'API কী তালিকা' : 'List API keys',
      value: getKeyScopeLabel(permissions.listKeysScope, uiLanguage),
      allowed: permissions.listKeysScope !== 'none',
    },
    {
      key: 'canCreateKeys',
      label: isBn ? 'API কী তৈরি' : 'Create API keys',
      value: permissions.canCreateKeys
        ? isBn
          ? 'অনুমোদিত'
          : 'Allowed'
        : isBn
          ? 'অনুমতি নেই'
          : 'Not allowed',
      allowed: permissions.canCreateKeys,
    },
    {
      key: 'manageKeysScope',
      label: isBn ? 'API কী পরিচালনা' : 'Manage API keys',
      value: getKeyScopeLabel(permissions.manageKeysScope, uiLanguage),
      allowed: permissions.manageKeysScope !== 'none',
    },
  ];
}
