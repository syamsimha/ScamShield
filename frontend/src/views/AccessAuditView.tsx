import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  KeyRound,
  Lock,
  LogOut,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  Zap,
} from 'lucide-react';
import { Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle } from '../components/common';
import {
  demoRoleLogin,
  fetchAdminAuditLogs,
  fetchAdminReports,
  fetchAuthMe,
  fetchCommunityReports,
  loginWithPassword,
  logoutSession,
  moderateReportStatus,
  registerUserAccount,
  scanMessage,
} from '../api/scanService';
import {
  AdminReportRecord,
  AuditLogEntry,
  AuthMeResponse,
  ScamReportItem,
  ScanServiceError,
} from '../types/scan';

export const AccessAuditView: React.FC = () => {
  const [authMe, setAuthMe] = useState<AuthMeResponse | null>(null);
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authSuccess, setAuthSuccess] = useState<string | null>(null);

  const [reports, setReports] = useState<Array<ScamReportItem | AdminReportRecord>>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [auditStatusError, setAuditStatusError] = useState<string | null>(null);
  const [moderationFeedback, setModerationFeedback] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);
  const [isRefreshing, setIsRefreshing] = useState(false);

  const [rateTestRunning, setRateTestRunning] = useState(false);
  const [rateTestResult, setRateTestResult] = useState<string | null>(null);

  const refreshAll = useCallback(async () => {
    setIsRefreshing(true);
    setAuditStatusError(null);
    try {
      const me = await fetchAuthMe();
      setAuthMe(me);

      if (me.role === 'ADMIN' || me.role === 'OWNER') {
        const [adminRepRes, auditRes] = await Promise.all([
          fetchAdminReports(50),
          fetchAdminAuditLogs(50),
        ]);
        setReports(adminRepRes.items);
        setAuditLogs(auditRes.items);
      } else {
        const publicRep = await fetchCommunityReports(25);
        setReports(publicRep.recent_reports);

        // Attempt admin audit-logs call explicitly to demonstrate real server-side 401/403 enforcement
        try {
          const auditRes = await fetchAdminAuditLogs(50);
          setAuditLogs(auditRes.items);
        } catch (err: unknown) {
          setAuditLogs([]);
          if (err instanceof ScanServiceError) {
            setAuditStatusError(`HTTP ${err.status ?? ''} [${err.errorCode}]: ${err.message}`);
          } else {
            setAuditStatusError('Administrator role required to inspect audit logs.');
          }
        }
      }
    } catch (err: unknown) {
      setAuditStatusError(
        err instanceof Error ? err.message : 'Unable to reach RBAC / Audit backend.',
      );
    } finally {
      setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  const handlePasswordAuth = async (event: React.FormEvent) => {
    event.preventDefault();
    setAuthError(null);
    setAuthSuccess(null);
    setModerationFeedback(null);
    setAuthLoading(true);
    try {
      if (authMode === 'register') {
        const res = await registerUserAccount({
          email,
          full_name: fullName,
          password,
        });
        setAuthSuccess(`Registered & signed in as ${res.user.email} (${res.user.role})`);
      } else {
        const res = await loginWithPassword({ email, password });
        setAuthSuccess(`Signed in via bcrypt verification as ${res.user.email} (${res.user.role})`);
      }
      setPassword('');
      await refreshAll();
    } catch (err: unknown) {
      setAuthError(
        err instanceof ScanServiceError
          ? err.message
          : err instanceof Error
          ? err.message
          : 'Authentication failed.',
      );
    } finally {
      setAuthLoading(false);
    }
  };

  const handleDemoRoleSwitch = async (role: 'USER' | 'ADMIN') => {
    setAuthError(null);
    setAuthSuccess(null);
    setModerationFeedback(null);
    setAuthLoading(true);
    try {
      const res = await demoRoleLogin(role);
      setAuthSuccess(`Active JWT session: ${res.email || role} (Role: ${res.role || role})`);
      await refreshAll();
    } catch (err: unknown) {
      setAuthError(
        err instanceof ScanServiceError
          ? err.message
          : err instanceof Error
          ? err.message
          : `Could not sign in as ${role}.`,
      );
    } finally {
      setAuthLoading(false);
    }
  };

  const handleLogout = async () => {
    logoutSession();
    setAuthSuccess('Signed out cleanly. Session reverted to unauthenticated guest demo.');
    setModerationFeedback(null);
    await refreshAll();
  };

  const handleModerate = async (reportId: string, statusVal: 'VERIFIED' | 'DISMISSED') => {
    setModerationFeedback(null);
    try {
      const updated = await moderateReportStatus(
        reportId,
        statusVal,
        `Moderated in Access & Audit console`,
      );
      setModerationFeedback({
        ok: true,
        message: `HTTP 200 OK: Report ${updated.id.slice(0, 8)} updated to ${updated.status} and logged to audit trail.`,
      });
      await refreshAll();
    } catch (err: unknown) {
      if (err instanceof ScanServiceError) {
        setModerationFeedback({
          ok: false,
          message: `HTTP ${err.status ?? 403} [${err.errorCode}]: ${err.message}`,
        });
      } else {
        setModerationFeedback({
          ok: false,
          message: err instanceof Error ? err.message : 'Moderation failed.',
        });
      }
      if (authMe?.role === 'ADMIN' || authMe?.role === 'OWNER') {
        await refreshAll();
      }
    }
  };

  const handleRateLimitBurstTest = async () => {
    setRateTestRunning(true);
    setRateTestResult(null);
    let okCount = 0;
    let limitedCount = 0;
    let otherErr: string | null = null;
    try {
      for (let i = 0; i < 35; i += 1) {
        try {
          await scanMessage({ message_text: `Rate-limit verification check #${i + 1} at college.` });
          okCount += 1;
        } catch (err: unknown) {
          if (err instanceof ScanServiceError && err.status === 429) {
            limitedCount += 1;
            setRateTestResult(
              `Triggered HTTP 429 RATE_LIMITED cleanly after ${okCount} request(s): "${err.message}"`,
            );
            break;
          } else {
            otherErr = err instanceof Error ? err.message : 'Request failed';
            break;
          }
        }
      }
      if (limitedCount === 0 && !otherErr) {
        setRateTestResult(
          `Completed ${okCount} checks without hitting the configured per-minute ceiling.`,
        );
      } else if (otherErr) {
        setRateTestResult(`Stopped cleanly: ${otherErr}`);
      }
    } finally {
      setRateTestRunning(false);
    }
  };

  const activeRole = authMe?.role || 'GUEST';

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-content-primary tracking-tight">
            Role-Based Access Control &amp; Security Audit Log
          </h1>
          <p className="text-xs text-content-muted mt-1">
            Switch between USER and ADMIN roles, inspect 403/429 enforcement, protect reports, and view admin audit trails.
          </p>
        </div>

        <Button
          variant="outline"
          size="sm"
          onClick={refreshAll}
          isLoading={isRefreshing}
          leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
        >
          Refresh Status
        </Button>
      </div>

      {/* Role Switcher + Account Login/Register */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card variant="default">
          <CardHeader
            action={
              <Badge
                variant={
                  activeRole === 'ADMIN' || activeRole === 'OWNER'
                    ? 'warning'
                    : activeRole === 'USER'
                    ? 'info'
                    : 'neutral'
                }
                size="sm"
              >
                Role: {activeRole}
              </Badge>
            }
          >
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-brand" />
              <CardTitle>Active Session &amp; Quick Role Switcher</CardTitle>
            </div>
            <CardDescription>
              Log in as different roles to verify what each role can and cannot perform.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="p-3.5 rounded-lg bg-surface-subtle border border-border-subtle text-xs space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-content-muted">Principal:</span>
                <span className="font-mono text-content-primary">
                  {authMe?.is_authenticated ? authMe.email || authMe.user_id : 'Unauthenticated Guest'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-content-muted">Granted Permissions:</span>
                <span className="font-mono text-content-secondary text-[11px]">
                  {authMe?.permissions && authMe.permissions.length > 0
                    ? authMe.permissions.join(', ')
                    : 'Demo read/scan only (no admin access)'}
                </span>
              </div>
            </div>

            <div className="flex flex-wrap gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => handleDemoRoleSwitch('USER')}
                isLoading={authLoading}
                leftIcon={<UserCheck className="w-3.5 h-3.5" />}
              >
                Sign In as USER
              </Button>
              <Button
                variant="primary"
                size="sm"
                onClick={() => handleDemoRoleSwitch('ADMIN')}
                isLoading={authLoading}
                leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
              >
                Sign In as ADMIN
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={handleLogout}
                leftIcon={<LogOut className="w-3.5 h-3.5" />}
              >
                Sign Out
              </Button>
            </div>

            {authError && <p className="text-xs text-status-danger">{authError}</p>}
            {authSuccess && <p className="text-xs text-status-success">{authSuccess}</p>}

            <div className="pt-2 border-t border-border-subtle space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-content-primary flex items-center gap-1.5">
                  <Zap className="w-3.5 h-3.5 text-brand" />
                  Rate Limit Protection Check (HTTP 429)
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={handleRateLimitBurstTest}
                  isLoading={rateTestRunning}
                >
                  Trigger Rate Limit Check
                </Button>
              </div>
              {rateTestResult && (
                <p className="text-xs font-mono text-content-secondary bg-surface-subtle p-2 rounded border border-border-subtle">
                  {rateTestResult}
                </p>
              )}
            </div>
          </CardContent>
        </Card>

        {/* Real Bcrypt Password Register / Login */}
        <Card variant="default">
          <CardHeader
            action={
              <div className="flex gap-1.5">
                <Button
                  variant={authMode === 'login' ? 'primary' : 'outline'}
                  size="sm"
                  onClick={() => setAuthMode('login')}
                >
                  Login
                </Button>
                <Button
                  variant={authMode === 'register' ? 'primary' : 'outline'}
                  size="sm"
                  onClick={() => setAuthMode('register')}
                >
                  Register
                </Button>
              </div>
            }
          >
            <div className="flex items-center gap-2">
              <Lock className="w-4 h-4 text-brand" />
              <CardTitle>
                {authMode === 'login' ? 'Email & Password Sign In' : 'Create Protected Account (USER)'}
              </CardTitle>
            </div>
            <CardDescription>
              Passwords are salted and hashed server-side with bcrypt; public registration always assigns least-privilege USER role.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handlePasswordAuth} className="space-y-3">
              {authMode === 'register' && (
                <div>
                  <label className="block text-xs font-medium text-content-secondary mb-1">
                    Full Name
                  </label>
                  <input
                    type="text"
                    required
                    minLength={2}
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="e.g., Shyam Analyst"
                    className="w-full rounded-lg border border-border-default bg-surface px-3 py-2 text-xs text-content-primary"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-content-secondary mb-1">
                  Email Address
                </label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@example.com"
                  className="w-full rounded-lg border border-border-default bg-surface px-3 py-2 text-xs text-content-primary"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-content-secondary mb-1">
                  Password (min 8 characters)
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  maxLength={72}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full rounded-lg border border-border-default bg-surface px-3 py-2 text-xs text-content-primary"
                />
              </div>

              <Button type="submit" variant="primary" size="sm" isLoading={authLoading}>
                {authMode === 'login' ? 'Sign In with Bcrypt' : 'Register USER Account'}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>

      {/* Report Protection & Admin Moderation */}
      <Card variant="default">
        <CardHeader>
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-brand" />
            <CardTitle>Protected Scam Reports Moderation (ADMIN Only)</CardTitle>
          </div>
          <CardDescription>
            Attempting Verify/Dismiss as USER returns HTTP 403 Forbidden and logs PERMISSION_DENIED; ADMIN succeeds and logs REPORT_MODERATED.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {moderationFeedback && (
            <div
              className={`p-3 rounded-lg border text-xs font-mono ${
                moderationFeedback.ok
                  ? 'bg-status-success/10 border-status-success/40 text-status-success'
                  : 'bg-status-danger/10 border-status-danger/40 text-status-danger'
              }`}
            >
              {moderationFeedback.message}
            </div>
          )}

          {reports.length > 0 ? (
            reports.slice(0, 8).map((rep) => (
              <div
                key={rep.id}
                className="p-3 rounded-lg bg-surface-subtle border border-border-subtle flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <Badge variant="neutral" size="sm">
                      {rep.status}
                    </Badge>
                    <span className="font-semibold text-content-primary">{rep.category}</span>
                    <span className="font-mono text-[11px] text-content-muted">
                      {rep.group_key}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-content-secondary truncate">
                    {rep.target_preview}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => handleModerate(rep.id, 'VERIFIED')}
                    leftIcon={<CheckCircle2 className="w-3.5 h-3.5" />}
                  >
                    Verify
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => handleModerate(rep.id, 'DISMISSED')}
                  >
                    Dismiss
                  </Button>
                </div>
              </div>
            ))
          ) : (
            <p className="text-xs text-content-muted py-4 text-center">
              No community reports available yet. Submit one under Awareness &amp; Reports to test moderation.
            </p>
          )}
        </CardContent>
      </Card>

      {/* Admin Audit Log Viewer */}
      <Card variant="default">
        <CardHeader>
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-brand" />
            <CardTitle>Critical Actions Audit Log (ADMIN Only)</CardTitle>
          </div>
          <CardDescription>
            Records actor, role, timestamp, action, and scrubbed metadata without exposing passwords, OTPs, or API secrets.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {auditStatusError ? (
            <div className="p-4 rounded-lg bg-status-danger/10 border border-status-danger/40 text-xs text-status-danger font-mono">
              Access Restricted — {auditStatusError}
            </div>
          ) : auditLogs.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-border-default text-content-muted font-mono">
                    <th className="py-2 pr-3">Time</th>
                    <th className="py-2 pr-3">Actor</th>
                    <th className="py-2 pr-3">Role</th>
                    <th className="py-2 pr-3">Event / Action</th>
                    <th className="py-2">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {auditLogs.slice(0, 20).map((entry) => (
                    <tr key={entry.id}>
                      <td className="py-2 pr-3 font-mono text-[11px] text-content-muted whitespace-nowrap">
                        {new Date(entry.created_at).toLocaleString()}
                      </td>
                      <td className="py-2 pr-3 font-mono text-[11px] text-content-primary">
                        {entry.owner_user_id || 'ANONYMOUS'}
                      </td>
                      <td className="py-2 pr-3">
                        <Badge
                          variant={entry.actor_role === 'ADMIN' ? 'warning' : 'neutral'}
                          size="sm"
                        >
                          {entry.actor_role || 'NONE'}
                        </Badge>
                      </td>
                      <td className="py-2 pr-3 font-mono text-[11px] text-content-secondary">
                        {entry.event_type} · {entry.action}
                      </td>
                      <td className="py-2 font-mono text-[11px] text-content-muted break-all">
                        {JSON.stringify(entry.details)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-xs text-content-muted py-4 text-center">
              No audit log entries recorded yet.
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
};
