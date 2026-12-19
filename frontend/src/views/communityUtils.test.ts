import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  countQuizAnswers,
  formatRefreshCadenceLabel,
  validateScamReportInput,
} from './communityUtils.ts';

describe('R3 Community & Awareness Helpers', () => {
  it('validates scam report target and description bounds accurately', () => {
    assert.ok(validateScamReportInput('abc', 'Phishing bank KYC') !== null);
    assert.ok(validateScamReportInput('https://sbi-kyc.top', 'bad') !== null);
    assert.equal(validateScamReportInput('https://sbi-kyc.top', 'Requested PAN and OTP'), null);
  });

  it('counts completed 5-question quiz selections accurately', () => {
    const qids = ['q1', 'q2', 'q3', 'q4', 'q5'];
    assert.equal(countQuizAnswers(qids, { q1: 0, q3: 2 }), 2);
    assert.equal(countQuizAnswers(qids, { q1: 0, q2: 1, q3: 2, q4: 3, q5: 1 }), 5);
  });

  it('formats hourly trending refresh cadence cleanly', () => {
    assert.equal(formatRefreshCadenceLabel(3600), 'Every 1h');
    assert.equal(formatRefreshCadenceLabel(900), 'Every 15m');
  });
});
