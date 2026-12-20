import React, { useEffect, useRef, useState } from 'react';
import { ChevronDown, LogOut, Shield, User } from 'lucide-react';
import { Badge } from '../common';
import { useAuth } from '../../context/AuthContext';
import { useTranslation } from '../../i18n/I18nContext';

export interface UserMenuProps {
  onNavigateAccount?: () => void;
}

export const UserMenu: React.FC<UserMenuProps> = ({
  onNavigateAccount,
}) => {
  const { t } = useTranslation();
  const { user, signOut } = useAuth();
  const [isOpen, setIsOpen] = useState(false);
  const [isSigningOut, setIsSigningOut] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    const handleClickOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setIsOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsOpen(false);
    };
    document.addEventListener('mousedown', handleClickOutside);
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen]);

  const displayName = user?.full_name || user?.email?.split('@')[0] || 'Authenticated User';
  const displayRole = (user?.role || 'USER').toUpperCase();
  const initials = displayName
    .split(/\s+/)
    .slice(0, 2)
    .map((part) => part.charAt(0).toUpperCase())
    .join('') || 'U';

  const roleBadgeVariant =
    displayRole === 'SUPER_ADMIN' || displayRole === 'OWNER'
      ? 'danger'
      : displayRole === 'ADMIN'
      ? 'warning'
      : 'info';

  const handleSignOut = async () => {
    setIsSigningOut(true);
    try {
      await signOut();
    } finally {
      setIsSigningOut(false);
      setIsOpen(false);
    }
  };

  return (
    <div ref={containerRef} className="relative pl-2 border-l border-border-subtle">
      <button
        type="button"
        onClick={() => setIsOpen((prev) => !prev)}
        aria-expanded={isOpen}
        aria-haspopup="menu"
        className="flex items-center gap-2.5 px-2 py-1 rounded-lg hover:bg-surface-elevated transition-colors text-left"
      >
        <div className="hidden lg:flex flex-col text-right">
          <span className="text-xs font-semibold text-content-primary leading-tight max-w-[140px] truncate">
            {displayName}
          </span>
          <span className="text-[10px] font-mono text-content-muted leading-tight">
            {displayRole}
          </span>
        </div>

        <div className="w-8 h-8 rounded-full bg-brand/15 border border-brand/30 flex items-center justify-center text-xs font-bold text-brand shrink-0">
          {initials}
        </div>
        <ChevronDown className={`w-3.5 h-3.5 text-content-muted transition-transform ${isOpen ? 'rotate-180' : ''}`} />
      </button>

      {isOpen && (
        <div
          role="menu"
          className="absolute right-0 mt-2 w-64 rounded-xl bg-surface-card border border-border-default shadow-elevated py-2 z-50"
        >
          <div className="px-4 py-2.5 border-b border-border-subtle space-y-1">
            <p className="text-xs font-semibold text-content-primary truncate">{displayName}</p>
            {user?.email && (
              <p className="text-[11px] text-content-muted truncate">{user.email}</p>
            )}
            <div className="pt-1 flex items-center justify-between">
              <span className="text-[10px] uppercase tracking-wider text-content-muted">
                {t('userMenu.currentRole')}
              </span>
              <Badge variant={roleBadgeVariant} size="sm" dot>
                {displayRole}
              </Badge>
            </div>
          </div>

          <div className="py-1">
            <button
              type="button"
              role="menuitem"
              onClick={() => {
                setIsOpen(false);
                onNavigateAccount?.();
              }}
              className="w-full flex items-center gap-2.5 px-4 py-2 text-xs text-content-secondary hover:text-content-primary hover:bg-surface-elevated transition-colors"
            >
              <User className="w-4 h-4 text-brand" />
              <span>{t('userMenu.myAccount')}</span>
            </button>

            <div className="flex items-center justify-between px-4 py-2 text-xs text-content-muted">
              <span className="flex items-center gap-2.5">
                <Shield className="w-4 h-4 text-content-muted" />
                <span>{t('userMenu.verifiedRole')}</span>
              </span>
              <span className="font-mono text-[11px] text-content-primary">{displayRole}</span>
            </div>
          </div>

          <div className="pt-1 border-t border-border-subtle">
            <button
              type="button"
              role="menuitem"
              disabled={isSigningOut}
              onClick={handleSignOut}
              className="w-full flex items-center gap-2.5 px-4 py-2 text-xs font-medium text-status-danger hover:bg-status-danger/10 transition-colors disabled:opacity-50"
            >
              <LogOut className="w-4 h-4" />
              <span>{isSigningOut ? t('userMenu.signingOut') : t('userMenu.signOut')}</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
