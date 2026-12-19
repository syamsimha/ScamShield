import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Eye,
  EyeOff,
  FileSearch,
  Lock,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  UserCheck,
  UserPlus,
  UserX,
  Users,
  X,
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
import {
  createAdminUser,
  fetchAdminAuditLogs,
  fetchAdminReports,
  fetchAdminUsers,
  moderateReportStatus,
  updateAdminUserRole,
  updateAdminUserStatus,
} from '../api/scanService';
import { useAuth } from '../context/AuthContext';
import {
  AdminReportRecord,
  AdminUserRecord,
  AuditLogEntry,
  ScanServiceError,
} from '../types/scan';

type AdminTab = 'users' | 'moderation' | 'audit';

interface ConfirmDialogState {
  title: string;
  description: string;
  confirmLabel: string;
  variant: 'danger' | 'primary';
  onConfirm: () => Promise<void>;
}

export const AdminControlsView: React.FC<{ onNavigateHome?: () => void }> = ({
  onNavigateHome,
}) => {
  const { user } = useAuth();
  const currentRole = (user?.role || 'USER').toUpperCase();
  const isSuperAdmin = currentRole === 'SUPER_ADMIN' || currentRole === 'OWNER';
  const isAdmin = isSuperAdmin || currentRole === 'ADMIN';

  const [activeTab, setActiveTab] = useState<AdminTab>('users');

  // User management state
  const [users, setUsers] = useState<AdminUserRecord[]>([]);
  const [usersLoading, setUsersLoading] = useState(false);
  const [usersError, setUsersError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [roleFilter, setRoleFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [selectedUser, setSelectedUser] = useState<AdminUserRecord | null>(null);

  // Create user modal state
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [createFullName, setCreateFullName] = useState('');
  const [createEmail, setCreateEmail] = useState('');
  const [createRole, setCreateRole] = useState<'USER' | 'ADMIN'>('USER');
  const [onboardingMethod, setOnboardingMethod] = useState<'INVITE' | 'TEMP_PASSWORD'>('INVITE');
  const [tempPassword, setTempPassword] = useState('');
  const [showTempPassword, setShowTempPassword] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [createSubmitting, setCreateSubmitting] = useState(false);

  // Confirmation dialog & toast
  const [confirmDialog, setConfirmDialog] = useState<ConfirmDialogState | null>(null);
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [actionBanner, setActionBanner] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // Moderation & Audit state
  const [reports, setReports] = useState<AdminReportRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [modLoading, setModLoading] = useState(false);
  const [modError, setModError] = useState<string | null>(null);
  const [moderatingId, setModeratingId] = useState<string | null>(null);

  const loadUsers = useCallback(async () => {
    if (!isAdmin) return;
    setUsersLoading(true);
    setUsersError(null);
    try {
      const res = await fetchAdminUsers({
        search: searchQuery || undefined,
        role: roleFilter || undefined,
        account_status: statusFilter || undefined,
      });
      setUsers(res.items);
    } catch (err: unknown) {
      setUsersError(
        err instanceof ScanServiceError
          ? err.message
          : 'Unable to load user directory. Verify backend Supabase Admin configuration.',
      );
    } finally {
      setUsersLoading(false);
    }
  }, [isAdmin, searchQuery, roleFilter, statusFilter]);

  const loadModerationAndAudit = useCallback(async () => {
    if (!isAdmin) return;
    setModLoading(true);
    setModError(null);
    try {
      const [reportsRes, logsRes] = await Promise.all([
        fetchAdminReports(100),
        fetchAdminAuditLogs(50),
      ]);
      setReports(reportsRes.items);
      setAuditLogs(logsRes.items);
    } catch (err: unknown) {
      setModError(err instanceof Error ? err.message : 'Unable to load moderation and audit data.');
    } finally {
      setModLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    if (isAdmin) {
      loadUsers();
      loadModerationAndAudit();
    }
  }, [isAdmin, loadUsers, loadModerationAndAudit]);

  if (!isAdmin) {
    return (
      <Card variant="default" className="max-w-lg mx-auto mt-10 border-status-danger/40">
        <CardHeader>
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-lg bg-status-danger/10 text-status-danger">
              <Lock className="w-5 h-5" />
            </div>
            <div>
              <CardTitle>Access Denied</CardTitle>
              <CardDescription>
                Administrator privileges (ADMIN or SUPER_ADMIN) are required to view Admin Controls.
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <Button variant="primary" size="sm" onClick={onNavigateHome}>
            Return to Overview
          </Button>
        </CardContent>
      </Card>
    );
  }

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateError(null);

    if (createFullName.trim().length < 2) {
      setCreateError('Full name must be at least 2 characters.');
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(createEmail.trim())) {
      setCreateError('Please enter a valid email address.');
      return;
    }
    if (onboardingMethod === 'TEMP_PASSWORD' && tempPassword.length < 8) {
      setCreateError('Temporary password must be at least 8 characters.');
      return;
    }

    setCreateSubmitting(true);
    try {
      const created = await createAdminUser({
        full_name: createFullName.trim(),
        email: createEmail.trim().toLowerCase(),
        role: isSuperAdmin ? createRole : 'USER',
        onboarding_method: onboardingMethod,
        temporary_password: onboardingMethod === 'TEMP_PASSWORD' ? tempPassword : undefined,
      });
      setShowCreateModal(false);
      setCreateFullName('');
      setCreateEmail('');
      setCreateRole('USER');
      setTempPassword('');
      setActionBanner({
        type: 'success',
        text: `Provisioned ${created.role} account for ${created.email}.`,
      });
      await Promise.all([loadUsers(), loadModerationAndAudit()]);
    } catch (err: unknown) {
      setCreateError(err instanceof Error ? err.message : 'Failed to create user account.');
    } finally {
      setCreateSubmitting(false);
    }
  };

  const requestStatusChange = (target: AdminUserRecord) => {
    const nextStatus = target.account_status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE';
    setConfirmDialog({
      title: nextStatus === 'SUSPENDED' ? 'Suspend User Account' : 'Activate User Account',
      description:
        nextStatus === 'SUSPENDED'
          ? `Suspending ${target.email} will immediately block API access and sign-in.`
          : `Reactivating ${target.email} will restore their ${target.role} access.`,
      confirmLabel: nextStatus === 'SUSPENDED' ? 'Suspend Account' : 'Activate Account',
      variant: nextStatus === 'SUSPENDED' ? 'danger' : 'primary',
      onConfirm: async () => {
        await updateAdminUserStatus(target.user_id, nextStatus);
        setActionBanner({
          type: 'success',
          text: `${target.email} is now ${nextStatus}.`,
        });
        await Promise.all([loadUsers(), loadModerationAndAudit()]);
      },
    });
  };

  const requestRoleChange = (target: AdminUserRecord, nextRole: 'USER' | 'ADMIN') => {
    setConfirmDialog({
      title: `Change Role to ${nextRole}`,
      description: `Are you sure you want to change ${target.email} from ${target.role} to ${nextRole}?`,
      confirmLabel: `Assign ${nextRole}`,
      variant: 'primary',
      onConfirm: async () => {
        await updateAdminUserRole(target.user_id, nextRole);
        setActionBanner({
          type: 'success',
          text: `Updated ${target.email} role to ${nextRole}.`,
        });
        await Promise.all([loadUsers(), loadModerationAndAudit()]);
      },
    });
  };

  const handleModerate = async (reportId: string, nextStatus: 'VERIFIED' | 'DISMISSED') => {
    setModeratingId(reportId);
    setActionBanner(null);
    try {
      await moderateReportStatus(reportId, nextStatus, `Moderated by ${currentRole}`);
      setActionBanner({ type: 'success', text: `Report marked as ${nextStatus}.` });
      await loadModerationAndAudit();
    } catch (err: unknown) {
      setActionBanner({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to update report status.',
      });
    } finally {
      setModeratingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1 className="text-xl font-bold text-content-primary tracking-tight">
              Admin Controls
            </h1>
            <Badge variant={isSuperAdmin ? 'danger' : 'warning'} size="sm" dot>
              {currentRole}
            </Badge>
          </div>
          <p className="text-xs text-content-muted mt-1">
            {isSuperAdmin
              ? 'Owner-level user provisioning, role governance, report moderation, and security audit logs.'
              : 'User account management, community report moderation, and security audit logs.'}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              loadUsers();
              loadModerationAndAudit();
            }}
            isLoading={usersLoading || modLoading}
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
          >
            Refresh
          </Button>
          <Button
            variant="primary"
            size="sm"
            onClick={() => {
              setCreateError(null);
              setShowCreateModal(true);
            }}
            leftIcon={<UserPlus className="w-3.5 h-3.5" />}
          >
            Create Account
          </Button>
        </div>
      </div>

      {actionBanner && (
        <div
          className={`flex items-center justify-between gap-3 p-3 rounded-lg border text-xs ${
            actionBanner.type === 'success'
              ? 'bg-status-safe/10 border-status-safe/30 text-status-safe'
              : 'bg-status-danger/10 border-status-danger/30 text-status-danger'
          }`}
        >
          <span>{actionBanner.text}</span>
          <button
            type="button"
            onClick={() => setActionBanner(null)}
            className="p-0.5 hover:opacity-80"
            aria-label="Dismiss notification"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Sub-navigation */}
      <div className="flex flex-wrap gap-2">
        <Button
          variant={activeTab === 'users' ? 'primary' : 'outline'}
          size="sm"
          onClick={() => setActiveTab('users')}
          leftIcon={<Users className="w-3.5 h-3.5" />}
        >
          Account Management ({users.length})
        </Button>
        <Button
          variant={activeTab === 'moderation' ? 'primary' : 'outline'}
          size="sm"
          onClick={() => setActiveTab('moderation')}
          leftIcon={<ShieldAlert className="w-3.5 h-3.5" />}
        >
          Report Moderation ({reports.length})
        </Button>
        <Button
          variant={activeTab === 'audit' ? 'primary' : 'outline'}
          size="sm"
          onClick={() => setActiveTab('audit')}
          leftIcon={<FileSearch className="w-3.5 h-3.5" />}
        >
          Security Audit Logs ({auditLogs.length})
        </Button>
      </div>

      {/* TAB 1: ACCOUNT MANAGEMENT */}
      {activeTab === 'users' && (
        <Card variant="default">
          <CardHeader>
            <CardTitle>User &amp; Administrator Directory</CardTitle>
            <CardDescription>
              Search accounts, filter by role or status, and manage active credentials.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {/* Search & Filters */}
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <div className="md:col-span-2 relative">
                <Search className="w-4 h-4 text-content-muted absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search by full name or email..."
                  className="w-full pl-9 pr-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-xs text-content-primary placeholder:text-content-muted focus:outline-none focus:ring-2 focus:ring-brand/40"
                />
              </div>

              <select
                value={roleFilter}
                onChange={(e) => setRoleFilter(e.target.value)}
                aria-label="Filter by role"
                className="px-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-xs text-content-primary focus:outline-none focus:ring-2 focus:ring-brand/40"
              >
                <option value="">All Roles</option>
                <option value="SUPER_ADMIN">SUPER_ADMIN</option>
                <option value="ADMIN">ADMIN</option>
                <option value="USER">USER</option>
              </select>

              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                aria-label="Filter by status"
                className="px-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-xs text-content-primary focus:outline-none focus:ring-2 focus:ring-brand/40"
              >
                <option value="">All Statuses</option>
                <option value="ACTIVE">ACTIVE</option>
                <option value="SUSPENDED">SUSPENDED</option>
                <option value="PENDING">PENDING</option>
              </select>
            </div>

            {usersError && (
              <div className="p-3 rounded-lg bg-status-danger/10 border border-status-danger/30 text-xs text-status-danger">
                {usersError}
              </div>
            )}

            {users.length === 0 && !usersLoading ? (
              <div className="py-10 text-center text-xs text-content-muted border border-dashed border-border-subtle rounded-lg">
                No user accounts match the current filters.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-border-subtle text-[11px] font-mono uppercase text-content-muted">
                      <th className="py-2.5 px-3">User</th>
                      <th className="py-2.5 px-3">Role</th>
                      <th className="py-2.5 px-3">Status</th>
                      <th className="py-2.5 px-3">Provider</th>
                      <th className="py-2.5 px-3">Registered</th>
                      <th className="py-2.5 px-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle text-xs">
                    {users.map((u) => {
                      const isTargetSuperAdmin = u.role === 'SUPER_ADMIN';
                      const isSelf = u.user_id === user?.user_id;
                      const canToggleStatus = !isSelf && (!isTargetSuperAdmin || isSuperAdmin);

                      return (
                        <tr key={u.user_id} className="hover:bg-surface-subtle/60">
                          <td className="py-3 px-3">
                            <div className="font-medium text-content-primary">{u.full_name || '—'}</div>
                            <div className="text-[11px] text-content-muted">{u.email}</div>
                          </td>
                          <td className="py-3 px-3">
                            <Badge
                              variant={
                                u.role === 'SUPER_ADMIN'
                                  ? 'danger'
                                  : u.role === 'ADMIN'
                                  ? 'warning'
                                  : 'info'
                              }
                              size="sm"
                            >
                              {u.role}
                            </Badge>
                          </td>
                          <td className="py-3 px-3">
                            <Badge
                              variant={u.account_status === 'ACTIVE' ? 'success' : 'danger'}
                              size="sm"
                              dot
                            >
                              {u.account_status}
                            </Badge>
                          </td>
                          <td className="py-3 px-3 font-mono text-[11px] text-content-secondary uppercase">
                            {u.auth_provider}
                          </td>
                          <td className="py-3 px-3 text-content-muted">
                            {new Date(u.created_at).toLocaleDateString()}
                          </td>
                          <td className="py-3 px-3">
                            <div className="flex items-center justify-end gap-1.5 flex-wrap">
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => setSelectedUser(u)}
                              >
                                Details
                              </Button>

                              {canToggleStatus && (
                                <Button
                                  variant={u.account_status === 'ACTIVE' ? 'outline' : 'primary'}
                                  size="sm"
                                  onClick={() => requestStatusChange(u)}
                                  leftIcon={
                                    u.account_status === 'ACTIVE' ? (
                                      <UserX className="w-3.5 h-3.5" />
                                    ) : (
                                      <UserCheck className="w-3.5 h-3.5" />
                                    )
                                  }
                                >
                                  {u.account_status === 'ACTIVE' ? 'Suspend' : 'Activate'}
                                </Button>
                              )}

                              {isSuperAdmin && !isTargetSuperAdmin && !isSelf && (
                                <Button
                                  variant="outline"
                                  size="sm"
                                  onClick={() =>
                                    requestRoleChange(u, u.role === 'ADMIN' ? 'USER' : 'ADMIN')
                                  }
                                >
                                  {u.role === 'ADMIN' ? 'Demote to USER' : 'Promote to ADMIN'}
                                </Button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* TAB 2: REPORT MODERATION */}
      {activeTab === 'moderation' && (
        <Card variant="default">
          <CardHeader>
            <CardTitle>Community Scam Report Moderation</CardTitle>
            <CardDescription>
              Verify or dismiss clustered scam reports submitted by users and Telegram Bot.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {modError && (
              <div className="p-3 rounded-lg bg-status-danger/10 border border-status-danger/30 text-xs text-status-danger">
                {modError}
              </div>
            )}
            {reports.length === 0 ? (
              <div className="py-10 text-center text-xs text-content-muted border border-dashed border-border-subtle rounded-lg">
                No scam reports pending moderation.
              </div>
            ) : (
              <div className="space-y-3">
                {reports.map((rep) => (
                  <div
                    key={rep.id}
                    className="p-4 rounded-lg bg-surface-subtle border border-border-subtle flex flex-col md:flex-row md:items-center justify-between gap-3"
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <Badge variant="neutral" size="sm">{rep.target_type}</Badge>
                        <Badge variant="info" size="sm">{rep.category}</Badge>
                        <Badge
                          variant={
                            rep.status === 'VERIFIED'
                              ? 'success'
                              : rep.status === 'DISMISSED'
                              ? 'danger'
                              : 'warning'
                          }
                          size="sm"
                        >
                          {rep.status}
                        </Badge>
                      </div>
                      <p className="text-xs font-mono text-content-primary truncate">
                        {rep.target_preview}
                      </p>
                      <p className="text-xs text-content-secondary">{rep.description}</p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <Button
                        variant="primary"
                        size="sm"
                        disabled={moderatingId === rep.id || rep.status === 'VERIFIED'}
                        onClick={() => handleModerate(rep.id, 'VERIFIED')}
                        leftIcon={<CheckCircle2 className="w-3.5 h-3.5" />}
                      >
                        Verify
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={moderatingId === rep.id || rep.status === 'DISMISSED'}
                        onClick={() => handleModerate(rep.id, 'DISMISSED')}
                      >
                        Dismiss
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* TAB 3: AUDIT LOGS */}
      {activeTab === 'audit' && (
        <Card variant="default">
          <CardHeader>
            <CardTitle>Security &amp; Administrative Audit Trail</CardTitle>
            <CardDescription>
              Immutable record of account provisioning, role updates, suspensions, and report moderation.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {auditLogs.length === 0 ? (
              <div className="py-10 text-center text-xs text-content-muted border border-dashed border-border-subtle rounded-lg">
                No audit events recorded yet.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-border-subtle text-[11px] font-mono uppercase text-content-muted">
                      <th className="py-2.5 px-3">Timestamp</th>
                      <th className="py-2.5 px-3">Event</th>
                      <th className="py-2.5 px-3">Action</th>
                      <th className="py-2.5 px-3">Actor Role</th>
                      <th className="py-2.5 px-3">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle text-xs">
                    {auditLogs.map((log) => (
                      <tr key={log.id} className="hover:bg-surface-subtle/60">
                        <td className="py-2.5 px-3 text-content-muted whitespace-nowrap">
                          {new Date(log.created_at).toLocaleString()}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-brand">
                          {log.event_type}
                        </td>
                        <td className="py-2.5 px-3 text-content-primary">{log.action}</td>
                        <td className="py-2.5 px-3">
                          <Badge variant="neutral" size="sm">
                            {log.actor_role || 'SYSTEM'}
                          </Badge>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-content-muted max-w-xs truncate">
                          {JSON.stringify(log.details)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* CREATE ACCOUNT MODAL */}
      {showCreateModal && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm"
        >
          <Card variant="default" className="w-full max-w-md border-border-default shadow-elevated">
            <CardHeader>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Plus className="w-4 h-4 text-brand" />
                  <CardTitle className="text-base">Provision New Account</CardTitle>
                </div>
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="p-1 rounded-lg text-content-muted hover:text-content-primary"
                  aria-label="Close modal"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <CardDescription>
                Creates a verified Supabase Auth identity and corresponding profile.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleCreateUser} className="space-y-4">
                {createError && (
                  <div className="p-3 rounded-lg bg-status-danger/10 border border-status-danger/30 text-xs text-status-danger">
                    {createError}
                  </div>
                )}

                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-content-secondary">Full Name</label>
                  <input
                    type="text"
                    required
                    value={createFullName}
                    onChange={(e) => setCreateFullName(e.target.value)}
                    placeholder="Analyst Name"
                    className="w-full px-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary focus:outline-none focus:ring-2 focus:ring-brand/40"
                  />
                </div>

                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-content-secondary">Email Address</label>
                  <input
                    type="email"
                    required
                    value={createEmail}
                    onChange={(e) => setCreateEmail(e.target.value)}
                    placeholder="user@organization.com"
                    className="w-full px-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary focus:outline-none focus:ring-2 focus:ring-brand/40"
                  />
                </div>

                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-content-secondary">Assigned Role</label>
                  <select
                    value={isSuperAdmin ? createRole : 'USER'}
                    disabled={!isSuperAdmin}
                    onChange={(e) => setCreateRole(e.target.value as 'USER' | 'ADMIN')}
                    className="w-full px-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary focus:outline-none focus:ring-2 focus:ring-brand/40 disabled:opacity-70"
                  >
                    <option value="USER">USER</option>
                    {isSuperAdmin && <option value="ADMIN">ADMIN</option>}
                  </select>
                  {!isSuperAdmin && (
                    <p className="text-[11px] text-content-muted">
                      Only SUPER_ADMIN can provision ADMIN accounts.
                    </p>
                  )}
                </div>

                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-content-secondary">
                    Onboarding Method
                  </label>
                  <select
                    value={onboardingMethod}
                    onChange={(e) =>
                      setOnboardingMethod(e.target.value as 'INVITE' | 'TEMP_PASSWORD')
                    }
                    className="w-full px-3 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary focus:outline-none focus:ring-2 focus:ring-brand/40"
                  >
                    <option value="INVITE">Send Email Invitation Link</option>
                    <option value="TEMP_PASSWORD">Set Temporary Password</option>
                  </select>
                </div>

                {onboardingMethod === 'TEMP_PASSWORD' && (
                  <div className="space-y-1.5">
                    <label className="block text-xs font-medium text-content-secondary">
                      Temporary Password
                    </label>
                    <div className="relative">
                      <input
                        type={showTempPassword ? 'text' : 'password'}
                        value={tempPassword}
                        onChange={(e) => setTempPassword(e.target.value)}
                        placeholder="Minimum 8 characters"
                        className="w-full pl-3 pr-10 py-2 rounded-lg bg-surface-subtle border border-border-default text-sm text-content-primary focus:outline-none focus:ring-2 focus:ring-brand/40"
                      />
                      <button
                        type="button"
                        onClick={() => setShowTempPassword((p) => !p)}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 text-content-muted hover:text-content-primary"
                        aria-label="Toggle password visibility"
                      >
                        {showTempPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                  </div>
                )}

                <div className="flex justify-end gap-2 pt-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setShowCreateModal(false)}
                  >
                    Cancel
                  </Button>
                  <Button type="submit" variant="primary" size="sm" isLoading={createSubmitting}>
                    Create Account
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>
        </div>
      )}

      {/* ACCOUNT DETAILS MODAL */}
      {selectedUser && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm"
        >
          <Card variant="default" className="w-full max-w-md border-border-default shadow-elevated">
            <CardHeader>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Shield className="w-4 h-4 text-brand" />
                  <CardTitle className="text-base">Account Details</CardTitle>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedUser(null)}
                  className="p-1 rounded-lg text-content-muted hover:text-content-primary"
                  aria-label="Close details"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </CardHeader>
            <CardContent className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <p className="text-content-muted">Full Name</p>
                  <p className="font-medium text-content-primary mt-0.5">{selectedUser.full_name || '—'}</p>
                </div>
                <div>
                  <p className="text-content-muted">Role</p>
                  <p className="font-medium text-content-primary mt-0.5">{selectedUser.role}</p>
                </div>
                <div>
                  <p className="text-content-muted">Email</p>
                  <p className="font-medium text-content-primary mt-0.5 break-all">{selectedUser.email}</p>
                </div>
                <div>
                  <p className="text-content-muted">Status</p>
                  <p className="font-medium text-content-primary mt-0.5">{selectedUser.account_status}</p>
                </div>
                <div>
                  <p className="text-content-muted">Auth Provider</p>
                  <p className="font-mono text-content-primary mt-0.5 uppercase">{selectedUser.auth_provider}</p>
                </div>
                <div>
                  <p className="text-content-muted">Registered</p>
                  <p className="text-content-primary mt-0.5">
                    {new Date(selectedUser.created_at).toLocaleString()}
                  </p>
                </div>
              </div>
              <div className="pt-2 flex justify-end">
                <Button variant="outline" size="sm" onClick={() => setSelectedUser(null)}>
                  Close
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* CONFIRMATION DIALOG */}
      {confirmDialog && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm"
        >
          <Card variant="default" className="w-full max-w-sm border-border-default shadow-elevated">
            <CardHeader>
              <CardTitle className="text-base">{confirmDialog.title}</CardTitle>
              <CardDescription>{confirmDialog.description}</CardDescription>
            </CardHeader>
            <CardContent className="flex justify-end gap-2">
              <Button
                variant="outline"
                size="sm"
                disabled={confirmLoading}
                onClick={() => setConfirmDialog(null)}
              >
                Cancel
              </Button>
              <Button
                variant={confirmDialog.variant}
                size="sm"
                isLoading={confirmLoading}
                onClick={async () => {
                  setConfirmLoading(true);
                  try {
                    await confirmDialog.onConfirm();
                    setConfirmDialog(null);
                  } catch (err: unknown) {
                    setActionBanner({
                      type: 'error',
                      text: err instanceof Error ? err.message : 'Operation failed.',
                    });
                    setConfirmDialog(null);
                  } finally {
                    setConfirmLoading(false);
                  }
                }}
              >
                {confirmDialog.confirmLabel}
              </Button>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
};
