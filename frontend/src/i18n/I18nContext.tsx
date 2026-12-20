import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { en } from './en';
import { te } from './te';
import { hi } from './hi';
import { SupportedLanguage } from './types';
import { getSpeechLocale, normalizeLanguage, translateFromMap } from './i18nUtils';

const STORAGE_KEY = 'scamshield_lang';

const DICTIONARIES: Record<SupportedLanguage, Record<string, string>> = {
  en,
  te,
  hi,
};

interface I18nContextValue {
  language: SupportedLanguage;
  speechLocale: string;
  setLanguage: (lang: SupportedLanguage) => void;
  t: (key: string, vars?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue | undefined>(undefined);

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [language, setLanguageState] = useState<SupportedLanguage>(() => {
    if (typeof window === 'undefined') return 'en';
    try {
      return normalizeLanguage(window.localStorage.getItem(STORAGE_KEY));
    } catch {
      return 'en';
    }
  });

  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.lang = language;
    }
    if (typeof window !== 'undefined') {
      try {
        window.localStorage.setItem(STORAGE_KEY, language);
      } catch {
        // Ignore storage errors in restricted environments
      }
    }
  }, [language]);

  const setLanguage = useCallback((lang: SupportedLanguage) => {
    setLanguageState(normalizeLanguage(lang));
  }, []);

  const t = useCallback(
    (key: string, vars?: Record<string, string | number>) =>
      translateFromMap(DICTIONARIES, language, key, vars),
    [language],
  );

  return (
    <I18nContext.Provider
      value={{
        language,
        speechLocale: getSpeechLocale(language),
        setLanguage,
        t,
      }}
    >
      {children}
    </I18nContext.Provider>
  );
};

export const useTranslation = (): I18nContextValue => {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error('useTranslation must be used within an I18nProvider');
  }
  return ctx;
};
