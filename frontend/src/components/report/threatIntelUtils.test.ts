import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  countQueriedProviders,
  extractSafeEvidenceTags,
  formatProviderExplanation,
  getCacheStatusMeta,
  getExtractedUrlStatusMeta,
  getIntelVerdictStyle,
  isInformationalMLBaseline,
  resolveProviderVerdict,
} from './threatIntelUtils.ts';
import type { ProviderReport } from '../../types/scan.ts';

describe('Threat Intelligence UI Rendering & Integrity Helpers', () => {
  it('resolves all five IntelVerdict states accurately without assuming UNAVAILABLE is CLEAN', () => {
    const mal: ProviderReport = {
      provider_name: 'VirusTotal',
      status: 'AVAILABLE_FLAGGED',
      source_verdict: 'MALICIOUS',
      response_time_ms: 92,
      threat_details: 'Flagged by VirusTotal (5 malicious)',
    };
    const sus: ProviderReport = {
      provider_name: 'Google Web Risk',
      status: 'AVAILABLE_FLAGGED',
      source_verdict: 'SUSPICIOUS',
      response_time_ms: 85,
    };
    const clean: ProviderReport = {
      provider_name: 'URLhaus',
      status: 'AVAILABLE_CLEAN',
      source_verdict: 'CLEAN',
      response_time_ms: 60,
    };
    const unknown: ProviderReport = {
      provider_name: 'VirusTotal',
      status: 'ERROR',
      source_verdict: 'UNKNOWN',
      response_time_ms: 55,
      error_category: 'URL_NOT_INDEXED',
    };
    const unconfigured: ProviderReport = {
      provider_name: 'PhishTank',
      status: 'UNCONFIGURED',
      source_verdict: 'PROVIDER_UNAVAILABLE',
      response_time_ms: 0,
    };

    assert.equal(resolveProviderVerdict(mal), 'MALICIOUS');
    assert.equal(resolveProviderVerdict(sus), 'SUSPICIOUS');
    assert.equal(resolveProviderVerdict(clean), 'CLEAN');
    assert.equal(resolveProviderVerdict(unknown), 'UNKNOWN');
    assert.equal(resolveProviderVerdict(unconfigured), 'PROVIDER_UNAVAILABLE');

    assert.equal(getIntelVerdictStyle('MALICIOUS').badgeVariant, 'danger');
    assert.equal(getIntelVerdictStyle('UNKNOWN').label, 'UNKNOWN');
    assert.equal(getIntelVerdictStyle('PROVIDER_UNAVAILABLE').label, 'UNAVAILABLE');
  });

  it('distinguishes cached hits, live lookups, and unconfigured bypassed providers honestly', () => {
    const cached: ProviderReport = {
      provider_name: 'VirusTotal',
      status: 'AVAILABLE_CLEAN',
      source_verdict: 'CLEAN',
      response_time_ms: 2,
      from_cache: true,
      cache_expires_at: '2026-12-18T19:00:00+00:00',
    };
    const live: ProviderReport = {
      provider_name: 'Google Web Risk',
      status: 'AVAILABLE_CLEAN',
      source_verdict: 'CLEAN',
      response_time_ms: 110,
      from_cache: false,
    };
    const unconfigured: ProviderReport = {
      provider_name: 'PhishTank',
      status: 'UNCONFIGURED',
      source_verdict: 'PROVIDER_UNAVAILABLE',
      response_time_ms: 0,
    };

    assert.equal(getCacheStatusMeta(cached).label, 'Cached Hit');
    assert.equal(getCacheStatusMeta(live).label, 'Live Lookup');
    assert.equal(getCacheStatusMeta(unconfigured).label, 'Not Queried');

    const counts = countQueriedProviders([cached, live, unconfigured]);
    assert.deepEqual(counts, { queried: 2, unconfigured: 1, cached: 1, total: 3 });

    const explanation = formatProviderExplanation(unconfigured, 'fallback');
    assert.match(explanation, /did not inspect/i);
  });

  it('formats error explanations and safe evidence tags cleanly', () => {
    const vtReport: ProviderReport = {
      provider_name: 'VirusTotal',
      status: 'AVAILABLE_FLAGGED',
      source_verdict: 'MALICIOUS',
      response_time_ms: 120,
      threat_details: 'Flagged by VirusTotal (4 malicious, 1 suspicious engines)',
      raw_evidence: {
        last_analysis_stats: { malicious: 4, suspicious: 1, harmless: 65 },
      },
    };
    const tags = extractSafeEvidenceTags(vtReport);
    assert.deepEqual(tags, ['VT Engines: 4 malicious / 1 suspicious / 65 harmless']);

    const cooldownReport: ProviderReport = {
      provider_name: 'PhishTank',
      status: 'ERROR',
      source_verdict: 'PROVIDER_UNAVAILABLE',
      response_time_ms: 0,
      error_category: 'COOLDOWN_ACTIVE_HTTP_509',
      raw_evidence: { retry_after_seconds: 120 },
    };
    const msg = formatProviderExplanation(cooldownReport, 'fallback');
    assert.match(msg, /cooldown/i);
    assert.deepEqual(extractSafeEvidenceTags(cooldownReport), ['Cooldown: 120s']);
  });

  it('distinguishes extracted URL inspection statuses honestly without masking blocked or incomplete links', () => {
    assert.equal(getExtractedUrlStatusMeta('ANALYZED').badgeVariant, 'info');
    assert.equal(getExtractedUrlStatusMeta('BLOCKED_SSRF').label, 'SSRF Blocked');
    assert.equal(getExtractedUrlStatusMeta('BLOCKED_SSRF').badgeVariant, 'danger');
    assert.equal(getExtractedUrlStatusMeta('MALFORMED').badgeVariant, 'warning');
    assert.equal(getExtractedUrlStatusMeta('SKIPPED_LIMIT').label, 'Skipped (Cap)');
    assert.equal(getExtractedUrlStatusMeta('ERROR').badgeVariant, 'danger');
  });

  it('identifies untrained HEURISTIC_BASELINE metadata cleanly so UI stays informational', () => {
    assert.equal(
      isInformationalMLBaseline({ provenance: 'HEURISTIC_BASELINE' }),
      true
    );
    assert.equal(
      isInformationalMLBaseline({ training_status: 'BLOCKED_PENDING_VERIFIED_DATASET' }),
      true
    );
    assert.equal(
      isInformationalMLBaseline({ status: 'INFERRED', provenance: 'TRAINED_RANDOM_FOREST' }),
      false
    );
    assert.equal(isInformationalMLBaseline(null), false);
  });
});
