import React, { useState, useEffect } from 'react';
import { Sidebar } from './Sidebar';
import { Header } from './Header';
import { NavSection } from './types';
import { fetchHealth } from '../../api/scanService';
import { useTranslation } from '../../i18n/I18nContext';

export interface AppLayoutProps {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  onOpenOnboarding?: () => void;
  children: React.ReactNode;
}

export const AppLayout: React.FC<AppLayoutProps> = ({
  activeSection,
  onSelectSection,
  onOpenOnboarding,
  children,
}) => {
  const { t } = useTranslation();
  const [isCollapsed, setIsCollapsed] = useState(false);
  const [isMobileOpen, setIsMobileOpen] = useState(false);
  const [gatewayStatus, setGatewayStatus] = useState<'checking' | 'online' | 'offline'>('checking');

  useEffect(() => {
    let cancelled = false;
    fetchHealth()
      .then(() => {
        if (!cancelled) setGatewayStatus('online');
      })
      .catch(() => {
        if (!cancelled) setGatewayStatus('offline');
      });
    return () => {
      cancelled = true;
    };
  }, [activeSection]);

  return (
    <div className="min-h-screen bg-surface-app text-content-primary flex flex-col md:flex-row font-sans transition-colors duration-150 overflow-x-hidden">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:px-3 focus:py-2 focus:rounded-lg focus:bg-brand focus:text-white focus:text-xs"
      >
        {t('header.skipToMain')}
      </a>
      {/* Sidebar Navigation */}
      <Sidebar
        activeSection={activeSection}
        onSelectSection={onSelectSection}
        isCollapsed={isCollapsed}
        onToggleCollapse={() => setIsCollapsed(!isCollapsed)}
        isMobileOpen={isMobileOpen}
        onCloseMobile={() => setIsMobileOpen(false)}
        gatewayStatus={gatewayStatus}
      />

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 min-h-screen">
        <Header
          activeSection={activeSection}
          onOpenMobile={() => setIsMobileOpen(true)}
          onNavigateAccount={() => onSelectSection('account')}
          onOpenOnboarding={onOpenOnboarding}
        />

        <main id="main-content" className="flex-1 p-3 sm:p-4 md:p-8 max-w-7xl w-full mx-auto min-w-0">
          {children}
        </main>
      </div>
    </div>
  );
};

