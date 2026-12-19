import type {
  ExtractedURLStatus,
  IntelVerdict,
  ProviderReport,
  ProviderStatus,
} from '../../types/scan.ts';

export interface IntelVerdictStyle {
  label: string;
  badgeVariant: 'danger' | 'warning' | 'success' | 'info' | 'neutral';
  summary: string;
}

export interface CacheStatusMeta {
  label: string;
  badgeVariant: 'info' | 'neutral';
  detail?: string;
}

const ERROR_EXPLANATIONS: Record<string, string> = {
  URL_NOT_INDEXED: 'URL is not yet indexed in this provider database; cannot be treated as clean.',
  UNANALYZED_URL_STATS: 'Provider returned zero completed engine evaluations; status remains unknown.',
  PHISHTANK_INACTIVE_RECORD: 'URL exists historically in database as inactive; cannot confirm active or clean.',
  UPSTREAM_TIMEOUT: 'External request exceeded timeout budget; provider unavailable.',
  BAD_REQUEST_HTTP_400: 'Provider rejected lookup format (HTTP 400).',
  RATE_LIMITED_HTTP_429: 'Rate limit reached (HTTP 429); cooldown activated.',
  RATE_LIMITED_HTTP_509: 'PhishTank rate threshold exceeded (HTTP 509); cooldown activated.',
  FEED_NOT_LOADED: 'Community threat feed has not initialized yet; cannot assume safe.',
  FEED_STALE: 'Cached community feed is stale beyond the freshness window; retained for positive matches only.',
};

export function resolveProviderVerdict(report: ProviderReport): IntelVerdict {
  if (report.source_verdict) {
    return report.source_verdict;
  }
  if (report.status === 'AVAILABLE_FLAGGED') return 'MALICIOUS';
  if (report.status === 'AVAILABLE_CLEAN') return 'CLEAN';
  return 'PROVIDER_UNAVAILABLE';
}

export function getIntelVerdictStyle(verdict: IntelVerdict): IntelVerdictStyle {
  switch (verdict) {
    case 'MALICIOUS':
      return {
        label: 'MALICIOUS',
        badgeVariant: 'danger',
        summary: 'Confirmed malicious indicator.',
      };
    case 'SUSPICIOUS':
      return {
        label: 'SUSPICIOUS',
        badgeVariant: 'warning',
        summary: 'Suspicious or unverified risk indicator reported.',
      };
    case 'CLEAN':
      return {
        label: 'CLEAN',
        badgeVariant: 'success',
        summary: 'Queried cleanly with no active blocklist match.',
      };
    case 'UNKNOWN':
      return {
        label: 'UNKNOWN',
        badgeVariant: 'info',
        summary: 'Inconclusive or unindexed; does not establish safety.',
      };
    case 'PROVIDER_UNAVAILABLE':
    default:
      return {
        label: 'UNAVAILABLE',
        badgeVariant: 'neutral',
        summary: 'Provider could not complete verification; never treated as clean.',
      };
  }
}

export function getCacheStatusMeta(report: ProviderReport): CacheStatusMeta {
  if (report.status === 'UNCONFIGURED') {
    return {
      label: 'Not Queried',
      badgeVariant: 'neutral',
    };
  }
  if (report.from_cache) {
    return {
      label: 'Cached Hit',
      badgeVariant: 'info',
      detail: report.cache_expires_at ? `Expires ${report.cache_expires_at}` : undefined,
    };
  }
  if (report.status === 'AVAILABLE_CLEAN' || report.status === 'AVAILABLE_FLAGGED') {
    return {
      label: 'Live Lookup',
      badgeVariant: 'neutral',
      detail: report.cache_expires_at ? `TTL until ${report.cache_expires_at}` : undefined,
    };
  }
  return {
    label: 'Uncached (Live)',
    badgeVariant: 'neutral',
  };
}

export function formatProviderExplanation(
  report: ProviderReport,
  fallbackStatusDescription: string,
): string {
  if (report.status === 'UNCONFIGURED') {
    return 'API key not configured in backend. This feed did not inspect the URL.';
  }
  if (report.threat_details) {
    return report.threat_details;
  }
  if (report.error_category) {
    if (report.error_category.startsWith('INVALID_CREDENTIALS')) {
      return `Authentication failed (${report.error_category}). Backend credentials require attention.`;
    }
    if (report.error_category.startsWith('COOLDOWN_ACTIVE')) {
      return `Skipped while upstream rate-limit cooldown is active (${report.error_category}).`;
    }
    const mappedExplanation = ERROR_EXPLANATIONS[report.error_category];
    if (mappedExplanation) {
      return mappedExplanation;
    }
    return `Upstream lookup did not return a clean/flagged result (${report.error_category}).`;
  }
  return fallbackStatusDescription;
}

export function extractSafeEvidenceTags(report: ProviderReport): string[] {
  const ev = report.raw_evidence;
  if (!ev || typeof ev !== 'object') return [];

  const tags: string[] = [];

  const stats = ev.last_analysis_stats;
  if (stats && typeof stats === 'object') {
    const s = stats as Record<string, unknown>;
    if (typeof s.malicious === 'number' || typeof s.harmless === 'number') {
      tags.push(
        `VT Engines: ${Number(s.malicious ?? 0)} malicious / ${Number(s.suspicious ?? 0)} suspicious / ${Number(s.harmless ?? 0)} harmless`,
      );
    }
  }

  if (Array.isArray(ev.threat_types) && ev.threat_types.length > 0) {
    tags.push(`Threats: ${ev.threat_types.map(String).join(', ')}`);
  }

  if (typeof ev.url_status === 'string' && ev.url_status) {
    tags.push(`URLhaus Status: ${ev.url_status}`);
  }

  if (Array.isArray(ev.tags) && ev.tags.length > 0) {
    tags.push(`Tags: ${ev.tags.slice(0, 4).map(String).join(', ')}`);
  }

  if (ev.phish_id !== undefined && ev.phish_id !== null) {
    tags.push(`Phish ID: ${String(ev.phish_id)}`);
  }

  if (typeof ev.retry_after_seconds === 'number') {
    tags.push(`Cooldown: ${ev.retry_after_seconds}s`);
  }

  if (typeof ev.feed_availability === 'string' && ev.feed_availability) {
    tags.push(`Feed: ${ev.feed_availability}`);
  }

  if (typeof ev.entry_count === 'number' && ev.entry_count > 0) {
    tags.push(`Feed Entries: ${ev.entry_count}`);
  }

  if (typeof ev.cache_age_seconds === 'number') {
    const mins = Math.round(ev.cache_age_seconds / 60);
    tags.push(mins >= 60 ? `Feed Age: ${Math.round(mins / 60)}h` : `Feed Age: ${mins}m`);
  }

  return tags;
}

export function countQueriedProviders(providers: ProviderReport[]): {
  queried: number;
  unconfigured: number;
  cached: number;
  total: number;
} {
  let queried = 0;
  let unconfigured = 0;
  let cached = 0;

  for (const p of providers) {
    if (p.status === 'UNCONFIGURED') {
      unconfigured += 1;
    } else {
      queried += 1;
    }
    if (p.from_cache) {
      cached += 1;
    }
  }

  return { queried, unconfigured, cached, total: providers.length };
}

export function getStatusLabel(status: ProviderStatus): string {
  switch (status) {
    case 'AVAILABLE_CLEAN':
      return 'Clean / Unlisted';
    case 'AVAILABLE_FLAGGED':
      return 'Flagged Threat';
    case 'TIMEOUT':
      return 'Request Timeout';
    case 'ERROR':
      return 'Lookup Unavailable';
    case 'UNCONFIGURED':
    default:
      return 'Unconfigured Feed';
  }
}

export interface ExtractedUrlStatusMeta {
  label: string;
  badgeVariant: 'success' | 'danger' | 'warning' | 'info' | 'neutral';
  summary: string;
}

export function getExtractedUrlStatusMeta(
  status: ExtractedURLStatus
): ExtractedUrlStatusMeta {
  switch (status) {
    case 'ANALYZED':
      return {
        label: 'Analyzed',
        badgeVariant: 'info',
        summary: 'Normalized, SSRF-checked, and evaluated across configured threat-intelligence feeds.',
      };
    case 'BLOCKED_SSRF':
      return {
        label: 'SSRF Blocked',
        badgeVariant: 'danger',
        summary: 'Blocked by static SSRF guard (internal/loopback/private target); never dispatched externally.',
      };
    case 'MALFORMED':
      return {
        label: 'Malformed URL',
        badgeVariant: 'warning',
        summary: 'URL syntax or hostname is invalid; cannot be verified safely.',
      };
    case 'SKIPPED_LIMIT':
      return {
        label: 'Skipped (Cap)',
        badgeVariant: 'neutral',
        summary: 'Skipped because the message exceeded the per-message extracted URL cap.',
      };
    case 'ERROR':
    default:
      return {
        label: 'Inspection Unavailable',
        badgeVariant: 'danger',
        summary: 'An inspection failure prevented verification; cannot assume safe.',
      };
  }
}

export function isInformationalMLBaseline(
  evaluationMetadata?: Record<string, unknown> | null
): boolean {
  if (!evaluationMetadata) return false;
  const provenance =
    typeof evaluationMetadata.provenance === 'string' ? evaluationMetadata.provenance : null;
  const trainingStatus =
    typeof evaluationMetadata.training_status === 'string'
      ? evaluationMetadata.training_status
      : null;
  return (
    provenance === 'HEURISTIC_BASELINE' ||
    trainingStatus === 'BLOCKED_PENDING_VERIFIED_DATASET'
  );
}
