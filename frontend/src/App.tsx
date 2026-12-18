import React, { useState } from 'react';
import { ThemeProvider } from './context/ThemeProvider';
import { AppLayout } from './components/layout/AppLayout';
import { NavSection } from './components/layout/types';
import { ErrorBoundary } from './components/common';
import {
  OverviewView,
  ScannerView,
  HistoryView,
  AnalyticsView,
} from './views';

export const ScamShieldApp: React.FC = () => {
  const [activeSection, setActiveSection] = useState<NavSection>('overview');

  const renderActiveSection = () => {
    switch (activeSection) {
      case 'overview':
        return <OverviewView onNavigateToScanner={() => setActiveSection('scanner')} />;
      case 'scanner':
        return <ScannerView />;
      case 'history':
        return <HistoryView />;
      case 'analytics':
        return <AnalyticsView />;
      default:
        return <OverviewView onNavigateToScanner={() => setActiveSection('scanner')} />;
    }
  };

  return (
    <AppLayout
      activeSection={activeSection}
      onSelectSection={setActiveSection}
    >
      <ErrorBoundary
        key={activeSection}
        componentName={`${activeSection.charAt(0).toUpperCase() + activeSection.slice(1)} Module`}
        onNavigateHome={() => setActiveSection('overview')}
      >
        {renderActiveSection()}
      </ErrorBoundary>
    </AppLayout>
  );
};

export const App: React.FC = () => {
  return (
    <ThemeProvider defaultTheme="dark">
      <ScamShieldApp />
    </ThemeProvider>
  );
};

export default App;
