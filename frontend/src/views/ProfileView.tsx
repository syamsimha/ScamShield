import React, { useState } from 'react';
import { CheckCircle2, Mail, Shield, User } from 'lucide-react';
import { Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle } from '../components/common';
import { useAuth } from '../context/AuthContext';
import { updateOwnProfile } from '../api/scanService';
import { supabase } from '../lib/supabase';

export const ProfileView: React.FC = () => {
  const { user, refreshProfile } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name || '');
  const [isSaving, setIsSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);
    const trimmed = fullName.trim();
    if (trimmed.length < 2) {
      setErrorMsg('Full name must be at least 2 characters.');
      return;
    }

    setIsSaving(true);
    try {
      await updateOwnProfile(trimmed);
      if (supabase) {
        await supabase.auth.updateUser({ data: { full_name: trimmed } });
      }
      await refreshProfile();
      setSuccessMsg('Profile updated successfully.');
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to update profile.');
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <h1 className="text-xl font-bold text-content-primary tracking-tight">My Profile</h1>
        <p className="text-xs text-content-muted mt-1">
          View your verified identity, assigned role, and update your display name.
        </p>
      </div>

      <Card variant="default">
        <CardHeader>
          <div className="flex items-center justify-between gap-4 flex-wrap">
            <div className="flex items-center gap-3">
              <div className="w-11 h-11 rounded-full bg-brand/15 border border-brand/30 flex items-center justify-center text-brand font-bold text-base">
                {(user?.full_name || user?.email || 'U').charAt(0).toUpperCase()}
              </div>
              <div>
                <CardTitle>{user?.full_name || 'Authenticated User'}</CardTitle>
                <CardDescription>{user?.email || 'No email on record'}</CardDescription>
              </div>
            </div>
            <Badge
              variant={
                user?.role === 'SUPER_ADMIN' || user?.role === 'OWNER'
                  ? 'danger'
                  : user?.role === 'ADMIN'
                  ? 'warning'
                  : 'info'
              }
              size="sm"
              dot
            >
              {user?.role || 'USER'}
            </Badge>
          </div>
        </CardHeader>

        <CardContent className="space-y-5">
          {errorMsg && (
            <div className="p-3 rounded-lg bg-status-danger/10 border border-status-danger/30 text-xs text-status-danger">
              {errorMsg}
            </div>
          )}
          {successMsg && (
            <div className="flex items-center gap-2 p-3 rounded-lg bg-status-safe/10 border border-status-safe/30 text-xs text-status-safe">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{successMsg}</span>
            </div>
          )}

          <form onSubmit={handleSave} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label htmlFor="profile-name" className="block text-xs font-medium text-content-secondary">
                  Full Name
                </label>
                <div className="relative">
                  <User className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    id="profile-name"
                    type="text"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    className="w-full pl-9 pr-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary focus:outline-none focus:ring-2 focus:ring-brand/40"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-content-secondary">
                  Email Address (Verified)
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

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
              <div className="p-3 rounded-lg bg-surface-subtle border border-border-subtle">
                <p className="text-[11px] text-content-muted">Account Status</p>
                <p className="text-xs font-semibold text-status-safe mt-1">
                  {user?.account_status || 'ACTIVE'}
                </p>
              </div>
              <div className="p-3 rounded-lg bg-surface-subtle border border-border-subtle">
                <p className="text-[11px] text-content-muted">Auth Provider</p>
                <p className="text-xs font-semibold text-content-primary mt-1">
                  {user?.auth_provider || 'SUPABASE'}
                </p>
              </div>
              <div className="p-3 rounded-lg bg-surface-subtle border border-border-subtle">
                <p className="text-[11px] text-content-muted">Verified Role</p>
                <p className="text-xs font-semibold text-content-primary mt-1 flex items-center gap-1.5">
                  <Shield className="w-3.5 h-3.5 text-brand" />
                  {user?.role || 'USER'}
                </p>
              </div>
            </div>

            <div className="flex justify-end">
              <Button type="submit" variant="primary" size="sm" isLoading={isSaving}>
                Save Profile Changes
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  );
};
