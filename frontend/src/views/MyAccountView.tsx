import React, { useState } from 'react';
import {
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  LogOut,
  Mail,
  Shield,
  User,
} from 'lucide-react';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '../components/common';
import { useAuth } from '../context/AuthContext';
import { useTranslation } from '../i18n/I18nContext';
import { updateOwnProfile } from '../api/scanService';
import { supabase } from '../lib/supabase';

export const MyAccountView: React.FC = () => {
  const { t } = useTranslation();
  const { user, refreshProfile, signOut } = useAuth();

  // Profile Information state
  const [fullName, setFullName] = useState(user?.full_name || '');
  const [isSavingProfile, setIsSavingProfile] = useState(false);
  const [profileError, setProfileError] = useState<string | null>(null);
  const [profileSuccess, setProfileSuccess] = useState<string | null>(null);

  // Account Security state
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [isUpdatingPassword, setIsUpdatingPassword] = useState(false);
  const [securityError, setSecurityError] = useState<string | null>(null);
  const [securitySuccess, setSecuritySuccess] = useState<string | null>(null);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setProfileError(null);
    setProfileSuccess(null);

    const trimmed = fullName.trim();
    if (trimmed.length < 2) {
      setProfileError('Full name must be at least 2 characters.');
      return;
    }

    setIsSavingProfile(true);
    try {
      await updateOwnProfile(trimmed);
      if (supabase) {
        await supabase.auth.updateUser({ data: { full_name: trimmed } });
      }
      await refreshProfile();
      setProfileSuccess('Profile information updated.');
    } catch (err: unknown) {
      setProfileError(err instanceof Error ? err.message : 'Unable to update profile.');
    } finally {
      setIsSavingProfile(false);
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setSecurityError(null);
    setSecuritySuccess(null);

    if (newPassword.length < 8) {
      setSecurityError('New password must be at least 8 characters.');
      return;
    }
    if (!/[A-Z]/.test(newPassword) || !/[a-z]/.test(newPassword) || !/\d/.test(newPassword)) {
      setSecurityError('Password must include uppercase, lowercase, and numeric characters.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setSecurityError('Passwords do not match.');
      return;
    }
    if (!supabase) {
      setSecurityError('Supabase client is not configured.');
      return;
    }

    setIsUpdatingPassword(true);
    try {
      const { error } = await supabase.auth.updateUser({ password: newPassword });
      if (error) {
        setSecurityError(error.message);
        return;
      }
      setNewPassword('');
      setConfirmPassword('');
      setSecuritySuccess('Your password has been updated securely.');
    } catch {
      setSecurityError('Failed to update password.');
    } finally {
      setIsUpdatingPassword(false);
    }
  };

  const role = (user?.role || 'USER').toUpperCase();
  const roleVariant =
    role === 'SUPER_ADMIN' || role === 'OWNER'
      ? 'danger'
      : role === 'ADMIN'
      ? 'warning'
      : 'info';

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <h1 className="text-xl font-bold text-content-primary tracking-tight">{t('account.title')}</h1>
        <p className="text-xs text-content-muted mt-1">
          {t('account.subtitle')}
        </p>
      </div>

      {/* SECTION 1: PROFILE INFORMATION */}
      <Card variant="default">
        <CardHeader>
          <div className="flex items-center justify-between gap-4 flex-wrap">
            <div className="flex items-center gap-3">
              <div className="w-11 h-11 rounded-full bg-brand/15 border border-brand/30 flex items-center justify-center text-brand font-bold text-base">
                {(user?.full_name || user?.email || 'U').charAt(0).toUpperCase()}
              </div>
              <div>
                <CardTitle>{t('account.profileTitle')}</CardTitle>
                <CardDescription>
                  Verified identity and server-enforced access tier.
                </CardDescription>
              </div>
            </div>
            <Badge variant={roleVariant} size="sm" dot>
              {role}
            </Badge>
          </div>
        </CardHeader>

        <CardContent className="space-y-5">
          {profileError && (
            <div className="p-3 rounded-lg bg-status-danger/10 border border-status-danger/30 text-xs text-status-danger">
              {profileError}
            </div>
          )}
          {profileSuccess && (
            <div className="flex items-center gap-2 p-3 rounded-lg bg-status-safe/10 border border-status-safe/30 text-xs text-status-safe">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{profileSuccess}</span>
            </div>
          )}

          <form onSubmit={handleSaveProfile} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label htmlFor="account-full-name" className="block text-xs font-medium text-content-secondary">
                  Full Name
                </label>
                <div className="relative">
                  <User className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    id="account-full-name"
                    type="text"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    className="w-full pl-9 pr-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary focus:outline-none focus:ring-2 focus:ring-brand/40"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-content-secondary">
                  Email Address (Read-only)
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="email"
                    value={user?.email || ''}
                    disabled
                    className="w-full pl-9 pr-3 py-2 rounded-lg bg-surface-elevated border border-border-subtle text-sm text-content-muted cursor-not-allowed"
                  />
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              <div className="p-3 rounded-lg bg-surface-subtle border border-border-subtle">
                <p className="text-[11px] text-content-muted">Account Status (Read-only)</p>
                <p className="text-xs font-semibold text-status-safe mt-1">
                  {user?.account_status || 'ACTIVE'}
                </p>
              </div>
              <div className="p-3 rounded-lg bg-surface-subtle border border-border-subtle">
                <p className="text-[11px] text-content-muted">Verified Role (Read-only)</p>
                <p className="text-xs font-semibold text-content-primary mt-1 flex items-center gap-1.5">
                  <Shield className="w-3.5 h-3.5 text-brand" />
                  {role}
                </p>
              </div>
            </div>

            <div className="flex justify-end">
              <Button type="submit" variant="primary" size="sm" isLoading={isSavingProfile}>
                {t('account.saveProfile')}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      {/* SECTION 2: ACCOUNT SECURITY */}
      <Card variant="default">
        <CardHeader>
          <CardTitle>{t('account.securityTitle')}</CardTitle>
          <CardDescription>
            Update your password via Supabase Auth, inspect active session details, or sign out.
          </CardDescription>
        </CardHeader>

        <CardContent className="space-y-6">
          {securityError && (
            <div className="p-3 rounded-lg bg-status-danger/10 border border-status-danger/30 text-xs text-status-danger">
              {securityError}
            </div>
          )}
          {securitySuccess && (
            <div className="flex items-center gap-2 p-3 rounded-lg bg-status-safe/10 border border-status-safe/30 text-xs text-status-safe">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{securitySuccess}</span>
            </div>
          )}

          <form onSubmit={handlePasswordChange} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label htmlFor="security-new-pw" className="block text-xs font-medium text-content-secondary">
                  New Password
                </label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    id="security-new-pw"
                    type={showPassword ? 'text' : 'password'}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="Minimum 8 characters"
                    className="w-full pl-9 pr-10 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary focus:outline-none focus:ring-2 focus:ring-brand/40"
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
                <label htmlFor="security-confirm-pw" className="block text-xs font-medium text-content-secondary">
                  Confirm New Password
                </label>
                <div className="relative">
                  <KeyRound className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    id="security-confirm-pw"
                    type={showPassword ? 'text' : 'password'}
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Re-enter new password"
                    className="w-full pl-9 pr-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary focus:outline-none focus:ring-2 focus:ring-brand/40"
                  />
                </div>
              </div>
            </div>

            <div className="flex justify-end">
              <Button type="submit" variant="primary" size="sm" isLoading={isUpdatingPassword}>
                {t('account.changePassword')}
              </Button>
            </div>
          </form>

          <div className="pt-4 border-t border-border-subtle flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1 text-xs">
              <p className="font-semibold text-content-primary">Active Session</p>
              <p className="text-content-muted">
                Signed in as <span className="text-content-primary">{user?.email || 'authenticated user'}</span>{' '}
                via <span className="font-mono uppercase">{user?.auth_provider || 'SUPABASE'}</span>
              </p>
            </div>

            <Button
              variant="danger"
              size="sm"
              onClick={signOut}
              leftIcon={<LogOut className="w-4 h-4" />}
            >
              {t('userMenu.signOut')}
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
};
