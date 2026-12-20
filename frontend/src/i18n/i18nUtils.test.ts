import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { en } from './en.ts';
import { te } from './te.ts';
import { hi } from './hi.ts';
import { getSpeechLocale, interpolate, normalizeLanguage, translateFromMap } from './i18nUtils.ts';

describe('R5 Multilingual i18n & Speech Locale Helpers', () => {
  it('normalizes supported language codes and defaults safely to en', () => {
    assert.equal(normalizeLanguage('te'), 'te');
    assert.equal(normalizeLanguage('TE-IN'), 'te');
    assert.equal(normalizeLanguage('hi-IN'), 'hi');
    assert.equal(normalizeLanguage('fr'), 'en');
    assert.equal(normalizeLanguage(null), 'en');
  });

  it('maps languages to expected Web Speech API locales', () => {
    assert.equal(getSpeechLocale('en'), 'en-IN');
    assert.equal(getSpeechLocale('te'), 'te-IN');
    assert.equal(getSpeechLocale('hi'), 'hi-IN');
  });

  it('ensures Telugu and Hindi dictionaries contain every key defined in English', () => {
    const enKeys = Object.keys(en);
    for (const key of enKeys) {
      assert.ok(te[key] && te[key]!.trim().length > 0, `Missing Telugu key: ${key}`);
      assert.ok(hi[key] && hi[key]!.trim().length > 0, `Missing Hindi key: ${key}`);
    }
  });

  it('interpolates dynamic variables cleanly in Telugu and Hindi', () => {
    const dicts = { en, te, hi };
    const teText = translateFromMap(dicts, 'te', 'onboarding.stepOf', { current: 2, total: 4 });
    const hiText = translateFromMap(dicts, 'hi', 'report.spokenSummary', {
      verdict: 'MALICIOUS',
      score: 90,
      headline: 'Alert',
      advice: 'Stop',
    });
    assert.equal(teText, 'దశ 2 / 4');
    assert.ok(hiText.includes('90'));
    assert.equal(interpolate('Hello {name}', { name: 'Shyam' }), 'Hello Shyam');
  });
});
