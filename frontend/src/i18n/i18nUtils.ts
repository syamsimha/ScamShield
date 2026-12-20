import type { SupportedLanguage } from './types';

const SPEECH_LOCALES: Record<SupportedLanguage, string> = {
  en: 'en-IN',
  te: 'te-IN',
  hi: 'hi-IN',
};

export function normalizeLanguage(raw: unknown): SupportedLanguage {
  if (typeof raw === 'string') {
    const code = raw.trim().toLowerCase().slice(0, 2);
    if (code === 'te' || code === 'hi' || code === 'en') {
      return code;
    }
  }
  return 'en';
}

export function getSpeechLocale(lang: SupportedLanguage): string {
  return SPEECH_LOCALES[lang] || 'en-IN';
}

export function interpolate(
  template: string,
  vars?: Record<string, string | number>,
): string {
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (_match, key: string) => {
    const val = vars[key];
    return val !== undefined && val !== null ? String(val) : `{${key}}`;
  });
}

export function translateFromMap(
  dictionaries: Record<SupportedLanguage, Record<string, string>>,
  lang: SupportedLanguage,
  key: string,
  vars?: Record<string, string | number>,
): string {
  const dict = dictionaries[lang] || dictionaries.en;
  const raw = dict[key] ?? dictionaries.en[key] ?? key;
  return interpolate(raw, vars);
}
