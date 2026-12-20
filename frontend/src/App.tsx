import React, { useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { ThemeProvider } from './context/ThemeProvider';
import { AuthProvider, useAuth } from './context/AuthContext';
import { I18nProvider } from './i18n/I18nContext';
import { AppLayout } from './components/layout/AppLayout';
import { NavSection } from './components/layout/types';
import { ErrorBoundary } from './components/common';
import {
  OnboardingModal,
  ONBOARDING_STORAGE_KEY,
} from './components/onboarding/OnboardingModal';
import {
  OverviewView,
  ScannerView,
  HistoryView,
  AnalyticsView,
  CommunityView,
  AdminControlsView,
  MyAccountView,
  AuthView,
} from './views';

export const ScamShieldApp: React.FC = () => {
  const { user, isLoading, isAuthenticated, isPasswordRecovery } = useAuth();
  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [showOnboarding, setShowOnboarding] = useState<boolean>(false);

  useEffect(() => {
    if (!isAuthenticated || isPasswordRecovery) return;
    try {
      const done = window.localStorage.getItem(ONBOARDING_STORAGE_KEY);
      if (done !== 'true') {
        setShowOnboarding(true);
      }
    } catch {
      // Ignore storage errors
    }
  }, [isAuthenticated, isPasswordRecovery]);

  const handleCloseOnboarding = () => {
    setShowOnboarding(false);
    try {
      window.localStorage.setItem(ONBOARDING_STORAGE_KEY, 'true');
    } catch {
      // Ignore storage errors
    }
  };

  const role = (user?.role || 'USER').toUpperCase();
  const isAdmin = role === 'ADMIN' || role === 'SUPER_ADMIN' || role === 'OWNER';

  // Protect admin route from direct navigation or role downgrade
  useEffect(() => {
    if (!isAuthenticated) {
      setActiveSection('overview');
      return;
    }
    if (activeSection === 'security' && !isAdmin) {
      setActiveSection('overview');
    }
  }, [isAuthenticated, isAdmin, activeSection]);

  if (isLoading) {
    return (
      <div className="min-h-screen bg-surface-base text-content-primary flex flex-col items-center justify-center gap-3">
        <div className="w-11 h-11 rounded-xl bg-brand/15 border border-brand/30 flex items-center justify-center animate-pulse">
          <ShieldCheck className="w-6 h-6 text-brand" />
        </div>
        <p className="text-xs font-mono text-content-muted">Verifying secure session...</p>
      </div>
    );
  }

  if (!isAuthenticated || isPasswordRecovery) {
    return <AuthView />;
  }

  const handleSelectSection = (section: NavSection) => {
    if (section === 'security' && !isAdmin) {
      setActiveSection('overview');
      return;
    }
    setActiveSection(section);
  };

  const renderActiveSection = () => {
    switch (activeSection) {
      case 'overview':
        return <OverviewView onNavigateToScanner={() => handleSelectSection('scanner')} />;
      case 'scanner':
        return <ScannerView />;
      case 'history':
        return <HistoryView />;
      case 'analytics':
        return <AnalyticsView />;
      case 'community':
        return <CommunityView />;
      case 'security':
        return <AdminControlsView onNavigateHome={() => handleSelectSection('overview')} />;
      case 'account':
        return <MyAccountView />;
      default:
        return <OverviewView onNavigateToScanner={() => handleSelectSection('scanner')} />;
    }
  };

  return (
    <>
      <AppLayout
        activeSection={activeSection}
        onSelectSection={handleSelectSection}
        onOpenOnboarding={() => setShowOnboarding(true)}
      >
        <ErrorBoundary
          key={activeSection}
          componentName={`${activeSection.charAt(0).toUpperCase() + activeSection.slice(1)} Module`}
          onNavigateHome={() => handleSelectSection('overview')}
        >
          {renderActiveSection()}
        </ErrorBoundary>
      </AppLayout>
      <OnboardingModal isOpen={showOnboarding} onClose={handleCloseOnboarding} />
    </>
  );
};

export const App: React.FC = () => {
  return (
    <ThemeProvider defaultTheme="dark">
      <I18nProvider>
        <AuthProvider>
          <ScamShieldApp />
        </AuthProvider>
      </I18nProvider>
    </ThemeProvider>
  );
};

export default App;
