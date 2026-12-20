import React from 'react';
import { Languages } from 'lucide-react';
import { LANGUAGE_OPTIONS, SupportedLanguage } from '../../i18n/types';
import { useTranslation } from '../../i18n/I18nContext';

export interface LanguageSwitcherProps {
  compact?: boolean;
}

export const LanguageSwitcher: React.FC<LanguageSwitcherProps> = ({ compact = false }) => {
  const { language, setLanguage, t } = useTranslation();

  return (
    <div className="inline-flex items-center gap-1.5 rounded-lg border border-border-default bg-surface-subtle px-2 py-1 min-h-[36px]">
      <Languages className="w-3.5 h-3.5 text-brand shrink-0" aria-hidden="true" />
      <label htmlFor="scamshield-lang-select" className="sr-only">
        {t('header.languageLabel')}
      </label>
      <select
        id="scamshield-lang-select"
        aria-label={t('header.languageLabel')}
        value={language}
        onChange={(e) => setLanguage(e.target.value as SupportedLanguage)}
        className="bg-transparent text-xs font-medium text-content-primary focus:outline-none cursor-pointer pr-1"
      >
        {LANGUAGE_OPTIONS.map((opt) => (
          <option
            key={opt.code}
            value={opt.code}
            className="bg-surface-card text-content-primary"
          >
            {compact ? opt.nativeLabel : `${opt.nativeLabel} (${opt.englishName})`}
          </option>
        ))}
      </select>
    </div>
  );
};
