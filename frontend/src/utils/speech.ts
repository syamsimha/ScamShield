export interface SpeakOptions {
  text: string;
  locale: string;
  onStart?: () => void;
  onEnd?: () => void;
  onError?: () => void;
}

export interface SpeakResult {
  started: boolean;
  hasMatchingVoice: boolean;
  voiceName?: string;
}

const LOCALE_NAME_HINTS: Record<string, string[]> = {
  te: ['telugu', 'తెలుగు', 'shruti', 'mohan', 'chitra'],
  hi: ['hindi', 'हिन्दी', 'swara', 'madhur', 'hemant', 'kalpana', 'lekha'],
  en: ['english', 'india', 'heera', 'ravi', 'neerja', 'prabhat'],
};

export function isSpeechSynthesisSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    'speechSynthesis' in window &&
    typeof window.SpeechSynthesisUtterance !== 'undefined'
  );
}

export function selectBestVoice(
  voices: SpeechSynthesisVoice[],
  targetLocale: string,
): SpeechSynthesisVoice | null {
  if (!voices || voices.length === 0) return null;
  const normalized = targetLocale.toLowerCase();
  const baseLang = normalized.split('-')[0] || 'en';
  const hints = LOCALE_NAME_HINTS[baseLang] || [];

  return (
    voices.find((v) => v.lang.toLowerCase().replace('_', '-') === normalized) ||
    voices.find((v) => v.lang.toLowerCase().startsWith(baseLang)) ||
    voices.find((v) => hints.some((h) => v.name.toLowerCase().includes(h))) ||
    null
  );
}

export async function getAvailableVoicesAsync(timeoutMs = 600): Promise<SpeechSynthesisVoice[]> {
  if (!isSpeechSynthesisSupported()) return [];
  const immediate = window.speechSynthesis.getVoices();
  if (immediate && immediate.length > 0) {
    return immediate;
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      window.speechSynthesis.removeEventListener?.('voiceschanged', handleVoicesChanged);
      resolve(window.speechSynthesis.getVoices() || []);
    };
    const handleVoicesChanged = () => finish();

    window.speechSynthesis.addEventListener?.('voiceschanged', handleVoicesChanged);
    window.setTimeout(finish, timeoutMs);
  });
}

export function stopSpeaking(): void {
  if (!isSpeechSynthesisSupported()) return;
  try {
    window.speechSynthesis.cancel();
  } catch {
    // Ignore browser speech cancellation errors
  }
}

export async function speakText({
  text,
  locale,
  onStart,
  onEnd,
  onError,
}: SpeakOptions): Promise<SpeakResult> {
  if (!isSpeechSynthesisSupported() || !text.trim()) {
    onError?.();
    return { started: false, hasMatchingVoice: false };
  }

  try {
    window.speechSynthesis.cancel();
    const voices = await getAvailableVoicesAsync();
    const matchedVoice = selectBestVoice(voices, locale);
    const baseLang = locale.toLowerCase().split('-')[0] || 'en';

    // If user selected Telugu/Hindi and browser has NO Telugu/Hindi voice installed,
    // do not read Telugu/Hindi script with an English voice (which skips native script).
    if (!matchedVoice && (baseLang === 'te' || baseLang === 'hi')) {
      return { started: false, hasMatchingVoice: false };
    }

    const utterance = new window.SpeechSynthesisUtterance(text);
    utterance.lang = matchedVoice?.lang || locale;
    utterance.rate = 0.95;
    utterance.pitch = 1.0;

    if (matchedVoice) {
      utterance.voice = matchedVoice;
    }

    utterance.onstart = () => onStart?.();
    utterance.onend = () => onEnd?.();
    utterance.onerror = () => onError?.();

    window.speechSynthesis.speak(utterance);
    return {
      started: true,
      hasMatchingVoice: Boolean(matchedVoice),
      voiceName: matchedVoice?.name,
    };
  } catch {
    onError?.();
    return { started: false, hasMatchingVoice: false };
  }
}
