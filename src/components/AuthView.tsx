import React, { useEffect, useState } from 'react';
import { Eye, EyeOff } from 'lucide-react';
import type { Language } from '../types/veriq';
import {
  loginEndUser,
  registerEndUser,
  type PublicUserSessionSummary,
  type PublicUserSummary,
} from '../utils/userApiKeysApi';
import {
  USER_DISPLAY_NAME_MAX_LENGTH,
  USER_PASSWORD_MAX_LENGTH,
  USER_PASSWORD_MIN_LENGTH,
  mapAuthErrorMessage,
  validateLoginForm,
  validateRegisterForm,
  type AuthFormMode,
} from '../utils/userAuthState';

export interface AuthViewProps {
  uiLanguage: Language;
  initialMode?: AuthFormMode;
  notice?: string | null;
  onModeChange?: (mode: AuthFormMode) => void;
  onAuthenticated: (payload: {
    user: PublicUserSummary;
    session: PublicUserSessionSummary;
    isNewAccount: boolean;
  }) => void;
  onBack: () => void;
}

export const AuthView: React.FC<AuthViewProps> = ({
  uiLanguage,
  initialMode = 'login',
  notice = null,
  onModeChange,
  onAuthenticated,
  onBack,
}) => {
  const isBn = uiLanguage === 'bn';
  const [mode, setMode] = useState<AuthFormMode>(initialMode);
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [fieldErrors, setFieldErrors] = useState<
    Partial<Record<'displayName' | 'email' | 'password' | 'confirmPassword', string>>
  >({});
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    setMode(initialMode);
    setFieldErrors({});
    setFormError(null);
  }, [initialMode]);

  const switchMode = (next: AuthFormMode) => {
    if (submitting || next === mode) return;
    setMode(next);
    setFieldErrors({});
    setFormError(null);
    setPassword('');
    setConfirmPassword('');
    setShowPassword(false);
    setShowConfirmPassword(false);
    onModeChange?.(next);
  };

  const clearFieldError = (field: 'displayName' | 'email' | 'password' | 'confirmPassword') => {
    setFieldErrors((prev) => {
      if (!prev[field]) return prev;
      const next = { ...prev };
      delete next[field];
      return next;
    });
  };

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (submitting) return;
    setFormError(null);

    if (mode === 'login') {
      const check = validateLoginForm(email, password, uiLanguage);
      if (!check.valid) {
        setFieldErrors(check.errors);
        return;
      }
      setFieldErrors({});
      setSubmitting(true);
      try {
        const result = await loginEndUser({
          email: email.trim().toLowerCase(),
          password,
        });
        setPassword('');
        onAuthenticated({
          user: result.user,
          session: result.session,
          isNewAccount: false,
        });
      } catch (err: unknown) {
        setPassword('');
        setFormError(mapAuthErrorMessage(err, uiLanguage));
      } finally {
        setSubmitting(false);
      }
      return;
    }

    const check = validateRegisterForm(displayName, email, password, confirmPassword, uiLanguage);
    if (!check.valid) {
      setFieldErrors(check.errors);
      return;
    }
    setFieldErrors({});
    setSubmitting(true);
    try {
      const result = await registerEndUser({
        displayName: displayName.trim(),
        email: email.trim().toLowerCase(),
        password,
      });
      setPassword('');
      setConfirmPassword('');
      onAuthenticated({
        user: result.user,
        session: result.session,
        isNewAccount: true,
      });
    } catch (err: unknown) {
      setPassword('');
      setConfirmPassword('');
      setFormError(mapAuthErrorMessage(err, uiLanguage));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section
      className="mx-auto w-full max-w-[448px] space-y-5 pb-6"
      aria-labelledby="veriq-auth-heading"
    >
      <div className="space-y-1.5">
        <h1
          id="veriq-auth-heading"
          className="text-[22px] font-bold tracking-tight text-white leading-tight"
        >
          {mode === 'login'
            ? isBn
              ? 'VERIQ অ্যাকাউন্টে সাইন ইন'
              : 'Sign in to VERIQ'
            : isBn
              ? 'নতুন VERIQ অ্যাকাউন্ট তৈরি'
              : 'Create your VERIQ account'}
        </h1>
        <p className="text-[13.5px] leading-relaxed text-[#bdbdbd]">
          {mode === 'login'
            ? isBn
              ? 'আপনার অ্যাকাউন্ট, সেশন ও অর্গানাইজেশন অনুমতি দেখতে সাইন ইন করুন।'
              : 'Access your account profile, active sessions, and organization permissions.'
            : isBn
              ? 'স্বতন্ত্র ফার্স্ট-পার্টি অ্যাকাউন্ট। নিরাপদ HttpOnly সেশনে পরিচালিত।'
              : 'First-party VERIQ account secured with Argon2id hashing and HttpOnly sessions.'}
        </p>
      </div>

      <div
        role="tablist"
        aria-label={isBn ? 'অথেনটিকেশন মোড' : 'Authentication mode'}
        className="grid grid-cols-2 rounded-xl border border-[#2a2a2a] bg-[#141414] p-1"
      >
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'login'}
          disabled={submitting}
          onClick={() => switchMode('login')}
          className={`min-h-[40px] rounded-lg px-3 text-[13.5px] font-semibold whitespace-nowrap transition-colors ${
            mode === 'login'
              ? 'bg-white text-black'
              : 'text-[#bdbdbd] hover:text-white'
          }`}
        >
          {isBn ? 'সাইন ইন' : 'Sign in'}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'register'}
          disabled={submitting}
          onClick={() => switchMode('register')}
          className={`min-h-[40px] rounded-lg px-3 text-[13.5px] font-semibold whitespace-nowrap transition-colors ${
            mode === 'register'
              ? 'bg-white text-black'
              : 'text-[#bdbdbd] hover:text-white'
          }`}
        >
          {isBn ? 'রেজিস্টার' : 'Register'}
        </button>
      </div>

      {notice && !formError && (
        <div
          role="status"
          className="rounded-xl border border-white/25 bg-[#141414] px-3.5 py-2.5 text-[13px] leading-relaxed text-[#e5e5e5]"
        >
          {notice}
        </div>
      )}

      {formError && (
        <div
          role="alert"
          className="rounded-xl border border-red-400/50 bg-red-950/35 px-3.5 py-2.5 text-[13px] leading-relaxed text-red-100"
        >
          {formError}
        </div>
      )}

      <form
        onSubmit={(e) => void handleSubmit(e)}
        noValidate
        className="veriq-gcard space-y-4 p-4"
      >
        {mode === 'register' && (
          <div className="space-y-1.5">
            <label
              htmlFor="veriq-auth-name"
              className="block text-[13px] font-semibold text-white"
            >
              {isBn ? 'প্রদর্শিত নাম' : 'Display name'}
            </label>
            <input
              id="veriq-auth-name"
              name="displayName"
              type="text"
              autoComplete="name"
              maxLength={USER_DISPLAY_NAME_MAX_LENGTH}
              value={displayName}
              onChange={(e) => {
                setDisplayName(e.target.value);
                clearFieldError('displayName');
              }}
              aria-invalid={Boolean(fieldErrors.displayName)}
              aria-describedby={fieldErrors.displayName ? 'veriq-auth-name-err' : undefined}
              placeholder={isBn ? 'আপনার নাম' : 'Your full name'}
              disabled={submitting}
              required
              className="w-full rounded-lg border border-white/25 bg-black px-3 py-2.5 text-[15px] text-white placeholder:text-white/45 focus:border-white focus:outline-none disabled:opacity-60"
            />
            {fieldErrors.displayName && (
              <p id="veriq-auth-name-err" role="alert" className="text-[12px] text-red-200">
                {fieldErrors.displayName}
              </p>
            )}
          </div>
        )}

        <div className="space-y-1.5">
          <label
            htmlFor="veriq-auth-email"
            className="block text-[13px] font-semibold text-white"
          >
            {isBn ? 'ইমেইল ঠিকানা' : 'Email address'}
          </label>
          <input
            id="veriq-auth-email"
            name="email"
            type="email"
            inputMode="email"
            autoComplete="email"
            autoCapitalize="none"
            spellCheck={false}
            maxLength={254}
            value={email}
            onChange={(e) => {
              setEmail(e.target.value);
              clearFieldError('email');
            }}
            aria-invalid={Boolean(fieldErrors.email)}
            aria-describedby={fieldErrors.email ? 'veriq-auth-email-err' : undefined}
            placeholder="name@example.com"
            disabled={submitting}
            required
            className="w-full rounded-lg border border-white/25 bg-black px-3 py-2.5 text-[15px] text-white placeholder:text-white/45 focus:border-white focus:outline-none disabled:opacity-60"
          />
          {fieldErrors.email && (
            <p id="veriq-auth-email-err" role="alert" className="text-[12px] text-red-200">
              {fieldErrors.email}
            </p>
          )}
        </div>

        <div className="space-y-1.5">
          <label
            htmlFor="veriq-auth-password"
            className="block text-[13px] font-semibold text-white"
          >
            {isBn ? 'পাসওয়ার্ড' : 'Password'}
          </label>
          <div className="relative">
            <input
              id="veriq-auth-password"
              name="password"
              type={showPassword ? 'text' : 'password'}
              autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
              maxLength={USER_PASSWORD_MAX_LENGTH}
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                clearFieldError('password');
              }}
              aria-invalid={Boolean(fieldErrors.password)}
              aria-describedby={
                fieldErrors.password
                  ? 'veriq-auth-password-err'
                  : mode === 'register'
                    ? 'veriq-auth-password-hint'
                    : undefined
              }
              placeholder={mode === 'register' ? (isBn ? 'অন্তত ১০ অক্ষর' : 'At least 10 characters') : '••••••••••'}
              disabled={submitting}
              required
              className="w-full rounded-lg border border-white/25 bg-black py-2.5 pl-3 pr-11 text-[15px] text-white placeholder:text-white/45 focus:border-white focus:outline-none disabled:opacity-60"
            />
            <button
              type="button"
              onClick={() => setShowPassword((prev) => !prev)}
              aria-label={
                showPassword
                  ? isBn
                    ? 'পাসওয়ার্ড লুকান'
                    : 'Hide password'
                  : isBn
                    ? 'পাসওয়ার্ড দেখান'
                    : 'Show password'
              }
              aria-pressed={showPassword}
              className="absolute right-1 top-1/2 grid h-9 w-9 -translate-y-1/2 place-items-center rounded-md text-[#bdbdbd] hover:bg-white/10 hover:text-white"
            >
              {showPassword ? <EyeOff size={18} aria-hidden="true" /> : <Eye size={18} aria-hidden="true" />}
            </button>
          </div>
          {fieldErrors.password ? (
            <p id="veriq-auth-password-err" role="alert" className="text-[12px] text-red-200">
              {fieldErrors.password}
            </p>
          ) : mode === 'register' ? (
            <p id="veriq-auth-password-hint" className="text-[12px] text-[#9a9a9a]">
              {isBn
                ? `ন্যূনতম ${USER_PASSWORD_MIN_LENGTH} অক্ষর ব্যবহার করুন।`
                : `Use between ${USER_PASSWORD_MIN_LENGTH} and ${USER_PASSWORD_MAX_LENGTH} characters.`}
            </p>
          ) : null}
        </div>

        {mode === 'register' && (
          <div className="space-y-1.5">
            <label
              htmlFor="veriq-auth-confirm"
              className="block text-[13px] font-semibold text-white"
            >
              {isBn ? 'পাসওয়ার্ড নিশ্চিত করুন' : 'Confirm password'}
            </label>
            <div className="relative">
              <input
                id="veriq-auth-confirm"
                name="confirmPassword"
                type={showConfirmPassword ? 'text' : 'password'}
                autoComplete="new-password"
                maxLength={USER_PASSWORD_MAX_LENGTH}
                value={confirmPassword}
                onChange={(e) => {
                  setConfirmPassword(e.target.value);
                  clearFieldError('confirmPassword');
                }}
                aria-invalid={Boolean(fieldErrors.confirmPassword)}
                aria-describedby={fieldErrors.confirmPassword ? 'veriq-auth-confirm-err' : undefined}
                placeholder={isBn ? 'পাসওয়ার্ড আবার লিখুন' : 'Re-enter your password'}
                disabled={submitting}
                required
                className="w-full rounded-lg border border-white/25 bg-black py-2.5 pl-3 pr-11 text-[15px] text-white placeholder:text-white/45 focus:border-white focus:outline-none disabled:opacity-60"
              />
              <button
                type="button"
                onClick={() => setShowConfirmPassword((prev) => !prev)}
                aria-label={
                  showConfirmPassword
                    ? isBn
                      ? 'নিশ্চিতকরণ পাসওয়ার্ড লুকান'
                      : 'Hide confirm password'
                    : isBn
                      ? 'নিশ্চিতকরণ পাসওয়ার্ড দেখান'
                      : 'Show confirm password'
                }
                aria-pressed={showConfirmPassword}
                className="absolute right-1 top-1/2 grid h-9 w-9 -translate-y-1/2 place-items-center rounded-md text-[#bdbdbd] hover:bg-white/10 hover:text-white"
              >
                {showConfirmPassword ? (
                  <EyeOff size={18} aria-hidden="true" />
                ) : (
                  <Eye size={18} aria-hidden="true" />
                )}
              </button>
            </div>
            {fieldErrors.confirmPassword && (
              <p id="veriq-auth-confirm-err" role="alert" className="text-[12px] text-red-200">
                {fieldErrors.confirmPassword}
              </p>
            )}
          </div>
        )}

        <button
          type="submit"
          disabled={submitting}
          className="min-h-[44px] w-full rounded-xl bg-white px-4 py-2.5 text-[14px] font-bold text-black hover:opacity-90 disabled:opacity-50 whitespace-nowrap"
        >
          {submitting
            ? mode === 'login'
              ? isBn
                ? 'সাইন ইন হচ্ছে...'
                : 'Signing in...'
              : isBn
                ? 'অ্যাকাউন্ট তৈরি হচ্ছে...'
                : 'Creating account...'
            : mode === 'login'
              ? isBn
                ? 'সাইন ইন করুন'
                : 'Sign in'
              : isBn
                ? 'অ্যাকাউন্ট তৈরি করুন'
                : 'Create account'}
        </button>

        <p className="border-t border-[#2a2a2a] pt-3 text-[12px] leading-relaxed text-[#9a9a9a]">
          {mode === 'register'
            ? isBn
              ? 'নতুন অ্যাকাউন্টে স্বয়ংক্রিয়ভাবে কোনো অর্গানাইজেশন বা রোল যুক্ত হয় না। অ্যাডমিন অনুমোদনের মাধ্যমে সদস্যপদ দেওয়া হয়।'
              : 'New accounts start without organization membership or elevated roles. Organization access is granted by an administrator.'
            : isBn
              ? 'আপনার সেশন টোকেন কখনো ব্রাউজারের localStorage বা sessionStorage-এ সংরক্ষণ করা হয় না।'
              : 'Session tokens are stored exclusively in HttpOnly cookies and never in localStorage or sessionStorage.'}
        </p>
      </form>

      <div className="flex flex-wrap items-center justify-between gap-2 text-[13px] text-[#bdbdbd]">
        <button
          type="button"
          onClick={() => switchMode(mode === 'login' ? 'register' : 'login')}
          className="underline underline-offset-4 hover:text-white"
        >
          {mode === 'login'
            ? isBn
              ? 'নতুন অ্যাকাউন্ট তৈরি করুন'
              : 'Need an account? Register'
            : isBn
              ? 'আগেই অ্যাকাউন্ট আছে? সাইন ইন করুন'
              : 'Already have an account? Sign in'}
        </button>
        <button
          type="button"
          onClick={onBack}
          className="text-[#bdbdbd] hover:text-white"
        >
          {isBn ? 'সার্চে ফিরে যান' : 'Back to search'}
        </button>
      </div>
    </section>
  );
};
