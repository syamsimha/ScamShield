import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Mail,
  Shield,
  ShieldCheck,
  User,
} from 'lucide-react';
import { Button, Card, CardContent, CardDescription, CardHeader, CardTitle, LanguageSwitcher } from '../components/common';
import { isSupabaseConfigured, supabase } from '../lib/supabase';
import { useAuth } from '../context/AuthContext';
import { useTranslation } from '../i18n/I18nContext';
import { AuthScreen, PasswordValidation } from '../types/auth';

const evaluatePasswordStrength = (password: string): PasswordValidation => {
  const hasMinLength = password.length >= 8;
  const hasUpperCase = /[A-Z]/.test(password);
  const hasLowerCase = /[a-z]/.test(password);
  const hasNumber = /\d/.test(password);
  const hasSpecialChar = /[^A-Za-z0-9]/.test(password);

  const checks = [hasMinLength, hasUpperCase, hasLowerCase, hasNumber, hasSpecialChar];
  const passed = checks.filter(Boolean).length;
  const score = Math.min(4, Math.max(0, passed - 1));
  const isValid = hasMinLength && hasUpperCase && hasLowerCase && hasNumber;

  let feedback = 'Use at least 8 characters with upper, lower, and numeric characters.';
  if (isValid && hasSpecialChar) {
    feedback = 'Strong password';
  } else if (isValid) {
    feedback = 'Good password (add a symbol for extra strength)';
  }

  return {
    hasMinLength,
    hasUpperCase,
    hasLowerCase,
    hasNumber,
    hasSpecialChar,
    isValid,
    score,
    feedback,
  };
};

const isValidEmail = (email: string): boolean => {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());
};

export const AuthView: React.FC = () => {
  const { t } = useTranslation();
  const { isPasswordRecovery, clearPasswordRecovery, authError, clearAuthError, refreshProfile } =
    useAuth();

  const [screen, setScreen] = useState<AuthScreen>(
    isPasswordRecovery ? 'reset-password' : 'login',
  );

  useEffect(() => {
    if (isPasswordRecovery) {
      setScreen('reset-password');
    }
  }, [isPasswordRecovery]);

  // Form states
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [agreedToTerms, setAgreedToTerms] = useState(false);

  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [oauthLoading, setOauthLoading] = useState<'google' | 'facebook' | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [resendCooldown, setResendCooldown] = useState(0);

  useEffect(() => {
    if (authError) {
      setErrorMsg(authError);
    }
  }, [authError]);

  useEffect(() => {
    if (resendCooldown <= 0) return;
    const timer = window.setInterval(() => {
      setResendCooldown((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [resendCooldown]);

  const switchScreen = (next: AuthScreen) => {
    setScreen(next);
    setErrorMsg(null);
    setSuccessMsg(null);
    clearAuthError();
    setPassword('');
    setConfirmPassword('');
  };

  const handleOAuthLogin = async (provider: 'google' | 'facebook') => {
    setErrorMsg(null);
    setSuccessMsg(null);
    clearAuthError();

    if (!isSupabaseConfigured || !supabase) {
      setErrorMsg('Supabase client is not configured. Add VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY to frontend/.env.');
      return;
    }

    setOauthLoading(provider);
    try {
      const { error } = await supabase.auth.signInWithOAuth({
        provider,
        options: {
          redirectTo: window.location.origin,
          ...(provider === 'facebook' ? { scopes: 'email,public_profile' } : {}),
        },
      });
      if (error) {
        setErrorMsg(`Unable to start ${provider === 'google' ? 'Google' : 'Facebook'} sign-in: ${error.message}`);
        setOauthLoading(null);
      }
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : 'OAuth initialization failed.');
      setOauthLoading(null);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);
    clearAuthError();

    if (!isSupabaseConfigured || !supabase) {
      setErrorMsg('Supabase authentication is not configured yet.');
      return;
    }
    if (!email.trim() || !password) {
      setErrorMsg('Please enter your email address and password.');
      return;
    }
    if (!isValidEmail(email)) {
      setErrorMsg('Please enter a valid email address.');
      return;
    }

    setIsSubmitting(true);
    try {
      const { error } = await supabase.auth.signInWithPassword({
        email: email.trim().toLowerCase(),
        password,
      });
      if (error) {
        // Generic authentication failure message (prevents account enumeration)
        setErrorMsg('Invalid email or password. Please verify your credentials and try again.');
        return;
      }
      await refreshProfile();
    } catch {
      setErrorMsg('Authentication service unavailable. Please try again shortly.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);
    clearAuthError();

    if (!isSupabaseConfigured || !supabase) {
      setErrorMsg('Supabase authentication is not configured yet.');
      return;
    }
    if (!fullName.trim() || !email.trim() || !password || !confirmPassword) {
      setErrorMsg('All registration fields are required.');
      return;
    }
    if (fullName.trim().length < 2) {
      setErrorMsg('Full name must be at least 2 characters.');
      return;
    }
    if (!isValidEmail(email)) {
      setErrorMsg('Please enter a valid email address.');
      return;
    }
    const strength = evaluatePasswordStrength(password);
    if (!strength.isValid) {
      setErrorMsg('Password must be at least 8 characters and include uppercase, lowercase, and numeric characters.');
      return;
    }
    if (password !== confirmPassword) {
      setErrorMsg('Passwords do not match.');
      return;
    }
    if (!agreedToTerms) {
      setErrorMsg('Please accept the Terms of Service and Security Policy to create an account.');
      return;
    }

    setIsSubmitting(true);
    try {
      const normalizedEmail = email.trim().toLowerCase();
      const { data, error } = await supabase.auth.signUp({
        email: normalizedEmail,
        password,
        options: {
          data: {
            full_name: fullName.trim(),
          },
          emailRedirectTo: window.location.origin,
        },
      });

      if (error) {
        if (error.message.toLowerCase().includes('already') || error.message.toLowerCase().includes('registered')) {
          setErrorMsg('An account with this email address already exists. Please sign in or reset your password.');
        } else {
          setErrorMsg(error.message);
        }
        return;
      }

      // Supabase returns identities=[] for duplicate email when email confirmation is enabled
      if (data.user && Array.isArray(data.user.identities) && data.user.identities.length === 0) {
        setErrorMsg('An account with this email address already exists. Please sign in instead.');
        return;
      }

      if (data.session) {
        await refreshProfile();
      } else {
        setSuccessMsg(
          'Registration successful. Please check your email inbox to confirm your account before signing in.',
        );
        setPassword('');
        setConfirmPassword('');
      }
    } catch {
      setErrorMsg('Unable to complete registration. Please try again.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleForgotPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);
    clearAuthError();

    if (!isSupabaseConfigured || !supabase) {
      setErrorMsg('Supabase authentication is not configured yet.');
      return;
    }
    if (!isValidEmail(email)) {
      setErrorMsg('Please enter a valid email address.');
      return;
    }
    if (resendCooldown > 0) return;

    setIsSubmitting(true);
    try {
      const { error } = await supabase.auth.resetPasswordForEmail(email.trim().toLowerCase(), {
        redirectTo: window.location.origin,
      });
      if (error && error.status === 429) {
        setErrorMsg('Too many recovery requests. Please wait before trying again.');
        return;
      }
      // Generic confirmation response to avoid leaking registered emails
      setSuccessMsg(
        'If an account is registered with that email address, a secure password recovery link has been sent.',
      );
      setResendCooldown(60);
    } catch {
      setErrorMsg('Unable to process password recovery request right now.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);

    if (!isSupabaseConfigured || !supabase) {
      setErrorMsg('Supabase authentication is not configured yet.');
      return;
    }
    const strength = evaluatePasswordStrength(password);
    if (!strength.isValid) {
      setErrorMsg('New password must be at least 8 characters and include uppercase, lowercase, and numeric characters.');
      return;
    }
    if (password !== confirmPassword) {
      setErrorMsg('Passwords do not match.');
      return;
    }

    setIsSubmitting(true);
    try {
      const { error } = await supabase.auth.updateUser({ password });
      if (error) {
        setErrorMsg(
          error.message.toLowerCase().includes('expired') || error.message.toLowerCase().includes('session')
            ? 'Your password recovery link is invalid or has expired. Please request a new one.'
            : error.message,
        );
        return;
      }
      clearPasswordRecovery();
      if (typeof window !== 'undefined') {
        window.history.replaceState(null, '', '/');
      }
      setSuccessMsg('Your password has been updated securely. Signing you in...');
      await refreshProfile();
    } catch {
      setErrorMsg('Failed to update password. Please request a fresh recovery link.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const strength = evaluatePasswordStrength(password);

  return (
    <div className="min-h-screen bg-surface-base text-content-primary flex flex-col justify-center items-center p-3 sm:p-6 overflow-x-hidden">
      <div className="w-full max-w-md space-y-5">
        <div className="flex justify-end">
          <LanguageSwitcher />
        </div>
        {/* Brand Header */}
        <div className="flex flex-col items-center text-center space-y-2">
          <div className="w-12 h-12 rounded-xl bg-brand/15 border border-brand/30 flex items-center justify-center shadow-glow-blue">
            <ShieldCheck className="w-7 h-7 text-brand" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-content-primary">
            {t('app.name')}
          </h1>
          <p className="text-xs text-content-muted max-w-sm">
            {t('auth.subtitle')}
          </p>
        </div>

        {!isSupabaseConfigured && (
          <Card variant="subtle" className="border-status-warning/50 bg-status-warning/10">
            <CardContent className="p-4 flex items-start gap-3 text-xs text-status-warning">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <div className="space-y-1">
                <p className="font-semibold">Supabase Configuration Required</p>
                <p className="text-content-secondary leading-relaxed">
                  Set <code className="font-mono text-content-primary">VITE_SUPABASE_URL</code> and{' '}
                  <code className="font-mono text-content-primary">VITE_SUPABASE_ANON_KEY</code> in{' '}
                  <code className="font-mono text-content-primary">frontend/.env</code> to enable authentication.
                </p>
              </div>
            </CardContent>
          </Card>
        )}

        <Card variant="default" className="border-border-default shadow-elevated">
          <CardHeader>
            <CardTitle className="text-lg">
              {screen === 'login' && t('auth.signInTitle')}
              {screen === 'register' && t('auth.createAccountTitle')}
              {screen === 'forgot-password' && t('auth.forgotPasswordTitle')}
              {screen === 'reset-password' && t('auth.resetPasswordTitle')}
            </CardTitle>
            <CardDescription>
              {screen === 'login' && t('auth.signInDesc')}
              {screen === 'register' && t('auth.createAccountDesc')}
              {screen === 'forgot-password' && t('auth.forgotPasswordDesc')}
              {screen === 'reset-password' && t('auth.resetPasswordDesc')}
            </CardDescription>
          </CardHeader>

          <CardContent className="space-y-4">
            {errorMsg && (
              <div
                role="alert"
                className="flex items-start gap-2.5 p-3 rounded-lg bg-status-danger/10 border border-status-danger/30 text-xs text-status-danger"
              >
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{errorMsg}</span>
              </div>
            )}

            {successMsg && (
              <div
                role="status"
                className="flex items-start gap-2.5 p-3 rounded-lg bg-status-safe/10 border border-status-safe/30 text-xs text-status-safe"
              >
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{successMsg}</span>
              </div>
            )}

            {/* LOGIN FORM */}
            {screen === 'login' && (
              <form onSubmit={handleLogin} className="space-y-4" noValidate>
                <div className="space-y-1.5">
                  <label htmlFor="login-email" className="block text-xs font-medium text-content-secondary">
                    Email address
                  </label>
                  <div className="relative">
                    <Mail className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      id="login-email"
                      type="email"
                      autoComplete="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="you@organization.com"
                      className="w-full pl-9 pr-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary placeholder:text-content-muted focus:outline-none focus:ring-2 focus:ring-brand/40"
                    />
                  </div>
                </div>

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <label htmlFor="login-password" className="block text-xs font-medium text-content-secondary">
                      Password
                    </label>
                    <button
                      type="button"
                      onClick={() => switchScreen('forgot-password')}
                      className="text-xs text-brand hover:underline"
                    >
                      Forgot password?
                    </button>
                  </div>
                  <div className="relative">
                    <Lock className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      id="login-password"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete="current-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Enter your password"
                      className="w-full pl-9 pr-10 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary placeholder:text-content-muted focus:outline-none focus:ring-2 focus:ring-brand/40"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-content-muted hover:text-content-primary p-1"
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <Button
                  type="submit"
                  variant="primary"
                  className="w-full"
                  isLoading={isSubmitting}
                  disabled={!isSupabaseConfigured || oauthLoading !== null}
                >
                  {t('auth.signInBtn')}
                </Button>
              </form>
            )}

            {/* REGISTER FORM */}
            {screen === 'register' && (
              <form onSubmit={handleRegister} className="space-y-3.5" noValidate>
                <div className="space-y-1.5">
                  <label htmlFor="reg-name" className="block text-xs font-medium text-content-secondary">
                    Full Name
                  </label>
                  <div className="relative">
                    <User className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      id="reg-name"
                      type="text"
                      autoComplete="name"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Shyam Simha"
                      className="w-full pl-9 pr-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary placeholder:text-content-muted focus:outline-none focus:ring-2 focus:ring-brand/40"
                    />
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="reg-email" className="block text-xs font-medium text-content-secondary">
                    Email address
                  </label>
                  <div className="relative">
                    <Mail className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      id="reg-email"
                      type="email"
                      autoComplete="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="you@organization.com"
                      className="w-full pl-9 pr-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary placeholder:text-content-muted focus:outline-none focus:ring-2 focus:ring-brand/40"
                    />
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="reg-password" className="block text-xs font-medium text-content-secondary">
                    Password
                  </label>
                  <div className="relative">
                    <Lock className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      id="reg-password"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete="new-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Minimum 8 characters"
                      className="w-full pl-9 pr-10 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary placeholder:text-content-muted focus:outline-none focus:ring-2 focus:ring-brand/40"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-content-muted hover:text-content-primary p-1"
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                  {password.length > 0 && (
                    <div className="space-y-1 pt-0.5">
                      <div className="grid grid-cols-4 gap-1">
                        {[0, 1, 2, 3].map((idx) => (
                          <div
                            key={idx}
                            className={`h-1 rounded-full ${
                              idx < strength.score
                                ? strength.score >= 3
                                  ? 'bg-status-safe'
                                  : 'bg-status-warning'
                                : 'bg-surface-elevated'
                            }`}
                          />
                        ))}
                      </div>
                      <p className="text-[11px] text-content-muted">{strength.feedback}</p>
                    </div>
                  )}
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="reg-confirm" className="block text-xs font-medium text-content-secondary">
                    Confirm Password
                  </label>
                  <div className="relative">
                    <KeyRound className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      id="reg-confirm"
                      type={showConfirmPassword ? 'text' : 'password'}
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter your password"
                      className="w-full pl-9 pr-10 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary placeholder:text-content-muted focus:outline-none focus:ring-2 focus:ring-brand/40"
                    />
                    <button
                      type="button"
                      onClick={() => setShowConfirmPassword((prev) => !prev)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-content-muted hover:text-content-primary p-1"
                      aria-label={showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'}
                    >
                      {showConfirmPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <label className="flex items-start gap-2 text-xs text-content-secondary cursor-pointer pt-1">
                  <input
                    type="checkbox"
                    checked={agreedToTerms}
                    onChange={(e) => setAgreedToTerms(e.target.checked)}
                    className="mt-0.5 rounded border-border-default bg-surface-subtle text-brand focus:ring-brand/40"
                  />
                  <span>
                    I accept the ScamShield AI Security Policy &amp; Terms of Use.
                  </span>
                </label>

                <Button
                  type="submit"
                  variant="primary"
                  className="w-full"
                  isLoading={isSubmitting}
                  disabled={!isSupabaseConfigured || oauthLoading !== null}
                >
                  Create Account
                </Button>
              </form>
            )}

            {/* FORGOT PASSWORD FORM */}
            {screen === 'forgot-password' && (
              <form onSubmit={handleForgotPassword} className="space-y-4" noValidate>
                <div className="space-y-1.5">
                  <label htmlFor="forgot-email" className="block text-xs font-medium text-content-secondary">
                    Registered Email address
                  </label>
                  <div className="relative">
                    <Mail className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      id="forgot-email"
                      type="email"
                      autoComplete="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="you@organization.com"
                      className="w-full pl-9 pr-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary placeholder:text-content-muted focus:outline-none focus:ring-2 focus:ring-brand/40"
                    />
                  </div>
                </div>

                <Button
                  type="submit"
                  variant="primary"
                  className="w-full"
                  isLoading={isSubmitting}
                  disabled={!isSupabaseConfigured || resendCooldown > 0}
                >
                  {resendCooldown > 0
                    ? `Resend available in ${resendCooldown}s`
                    : 'Send Recovery Link'}
                </Button>

                <Button
                  type="button"
                  variant="ghost"
                  className="w-full"
                  onClick={() => switchScreen('login')}
                >
                  Back to Sign In
                </Button>
              </form>
            )}

            {/* RESET PASSWORD FORM */}
            {screen === 'reset-password' && (
              <form onSubmit={handleResetPassword} className="space-y-4" noValidate>
                <div className="space-y-1.5">
                  <label htmlFor="reset-password" className="block text-xs font-medium text-content-secondary">
                    New Password
                  </label>
                  <div className="relative">
                    <Lock className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      id="reset-password"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete="new-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Minimum 8 characters"
                      className="w-full pl-9 pr-10 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary placeholder:text-content-muted focus:outline-none focus:ring-2 focus:ring-brand/40"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-content-muted hover:text-content-primary p-1"
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="reset-confirm" className="block text-xs font-medium text-content-secondary">
                    Confirm New Password
                  </label>
                  <div className="relative">
                    <KeyRound className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      id="reset-confirm"
                      type={showConfirmPassword ? 'text' : 'password'}
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter new password"
                      className="w-full pl-9 pr-10 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary placeholder:text-content-muted focus:outline-none focus:ring-2 focus:ring-brand/40"
                    />
                    <button
                      type="button"
                      onClick={() => setShowConfirmPassword((prev) => !prev)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-content-muted hover:text-content-primary p-1"
                      aria-label={showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'}
                    >
                      {showConfirmPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <Button
                  type="submit"
                  variant="primary"
                  className="w-full"
                  isLoading={isSubmitting}
                  disabled={!isSupabaseConfigured}
                >
                  Update Password
                </Button>

                <Button
                  type="button"
                  variant="ghost"
                  className="w-full"
                  onClick={() => {
                    clearPasswordRecovery();
                    switchScreen('login');
                  }}
                >
                  Cancel &amp; Return to Sign In
                </Button>
              </form>
            )}

            {/* OAUTH PROVIDERS (shown on login and register) */}
            {(screen === 'login' || screen === 'register') && (
              <>
                <div className="relative py-2">
                  <div className="absolute inset-0 flex items-center">
                    <div className="w-full border-t border-border-subtle" />
                  </div>
                  <div className="relative flex justify-center text-[11px] uppercase tracking-wider">
                    <span className="bg-surface-card px-2.5 text-content-muted">
                      Or continue with
                    </span>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => handleOAuthLogin('google')}
                    isLoading={oauthLoading === 'google'}
                    disabled={!isSupabaseConfigured || isSubmitting || oauthLoading !== null}
                    className="w-full justify-center"
                  >
                    <svg className="w-4 h-4 mr-2" viewBox="0 0 24 24" aria-hidden="true">
                      <path
                        fill="#EA4335"
                        d="M12 5c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 1.09 14.97 0 12 0 7.31 0 3.25 2.69 1.25 6.64l3.66 2.84C5.77 6.91 8.63 5 12 5z"
                      />
                      <path
                        fill="#4285F4"
                        d="M23.49 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47c-.29 1.52-1.14 2.82-2.4 3.68l3.73 2.89c2.18-2.01 3.69-4.97 3.69-8.81z"
                      />
                      <path
                        fill="#FBBC05"
                        d="M4.91 14.52A7.13 7.13 0 0 1 4.53 12c0-.88.15-1.73.38-2.52L1.25 6.64A11.97 11.97 0 0 0 0 12c0 1.94.46 3.77 1.25 5.36l3.66-2.84z"
                      />
                      <path
                        fill="#34A853"
                        d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.73-2.89c-1.08.72-2.45 1.16-4.2 1.16-3.37 0-6.23-1.91-7.09-4.48L1.25 17.36C3.25 21.31 7.31 24 12 24z"
                      />
                    </svg>
                    {t('auth.continueWithGoogle')}
                  </Button>

                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => handleOAuthLogin('facebook')}
                    isLoading={oauthLoading === 'facebook'}
                    disabled={!isSupabaseConfigured || isSubmitting || oauthLoading !== null}
                    className="w-full justify-center"
                  >
                    <svg className="w-4 h-4 mr-2 shrink-0" viewBox="0 0 24 24" fill="#1877F2" aria-hidden="true">
                      <path d="M24 12.073C24 5.405 18.627 0 12 0S0 5.405 0 12.073c0 6.026 4.388 11.02 10.125 11.927v-8.437H7.078v-3.49h3.047V9.41c0-3.025 1.792-4.697 4.533-4.697 1.312 0 2.686.236 2.686.236v2.97h-1.514c-1.491 0-1.956.93-1.956 1.886v2.268h3.328l-.532 3.49h-2.796V24C19.612 23.093 24 18.1 24 12.073z" />
                    </svg>
                    {t('auth.continueWithFacebook')}
                  </Button>
                </div>

                <div className="pt-2 text-center text-xs text-content-muted">
                  {screen === 'login' ? (
                    <>
                      Don&apos;t have an account?{' '}
                      <button
                        type="button"
                        onClick={() => switchScreen('register')}
                        className="text-brand font-medium hover:underline"
                      >
                        Create one
                      </button>
                    </>
                  ) : (
                    <>
                      Already have an account?{' '}
                      <button
                        type="button"
                        onClick={() => switchScreen('login')}
                        className="text-brand font-medium hover:underline"
                      >
                        Sign in
                      </button>
                    </>
                  )}
                </div>
              </>
            )}
          </CardContent>
        </Card>

        <div className="flex items-center justify-center gap-2 text-[11px] text-content-muted">
          <Shield className="w-3.5 h-3.5 text-brand" />
          <span>Protected by Supabase Auth &amp; Server-Side RBAC</span>
        </div>
      </div>
    </div>
  );
};
