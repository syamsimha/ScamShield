import React from 'react';
import { HelpCircle, Menu, Shield } from 'lucide-react';
import { LanguageSwitcher, ThemeToggle } from '../common';
import { UserMenu } from '../auth';
import { NavSection, NAVIGATION_ITEMS } from './types';
import { useTranslation } from '../../i18n/I18nContext';

export interface HeaderProps {
  activeSection: NavSection;
  onOpenMobile: () => void;
  onNavigateAccount?: () => void;
  onOpenOnboarding?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  activeSection,
  onOpenMobile,
  onNavigateAccount,
  onOpenOnboarding,
}) => {
  const { t } = useTranslation();
  const currentConfig =
    NAVIGATION_ITEMS.find((item) => item.id === activeSection) || NAVIGATION_ITEMS[0]!;
  const navKey = `nav.${currentConfig.id}`;
  const translatedTitle = t(navKey);

  return (
    <header className="h-16 px-3 sm:px-4 md:px-8 border-b border-border-subtle bg-surface-card/80 backdrop-blur sticky top-0 z-30 flex items-center justify-between gap-2 min-w-0">
      {/* Left: Mobile Toggle & Page Title */}
      <div className="flex items-center gap-2 sm:gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobile}
          aria-label="Open navigation menu"
          className="md:hidden p-2 rounded-lg border border-border-default text-content-secondary hover:text-content-primary hover:bg-surface-elevated transition-colors shrink-0 min-w-[40px] min-h-[40px] flex items-center justify-center"
        >
          <Menu className="w-5 h-5" />
        </button>

        <div className="min-w-0">
          <nav aria-label="Breadcrumb" className="hidden sm:flex items-center gap-1.5 text-xs text-content-muted">
            <span>{t('app.name')}</span>
            <span>/</span>
            <span className="text-content-primary font-medium">{translatedTitle}</span>
          </nav>
          <h2 className="text-sm font-semibold text-content-primary tracking-tight truncate">
            {translatedTitle}
          </h2>
        </div>
      </div>

      {/* Right: Language, Guide, Theme, & User Menu */}
      <div className="flex items-center gap-1.5 sm:gap-2.5 shrink-0">
        <div className="hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-surface-subtle border border-border-subtle text-[11px] font-mono text-content-secondary">
          <Shield className="w-3.5 h-3.5 text-brand" />
          <span>{t('header.localEngine')}</span>
        </div>

        <LanguageSwitcher compact />

        {onOpenOnboarding && (
          <button
            type="button"
            onClick={onOpenOnboarding}
            title={t('header.tourButton')}
            aria-label={t('header.tourButton')}
            className="inline-flex items-center gap-1 px-2 py-1.5 rounded-lg border border-border-default text-xs font-medium text-content-secondary hover:text-content-primary hover:bg-surface-elevated transition-colors min-h-[36px]"
          >
            <HelpCircle className="w-4 h-4 text-brand shrink-0" />
            <span className="hidden sm:inline">{t('header.tourButton')}</span>
          </button>
        )}

        <ThemeToggle size="sm" />

        <UserMenu onNavigateAccount={onNavigateAccount} />
      </div>
    </header>
  );
};
