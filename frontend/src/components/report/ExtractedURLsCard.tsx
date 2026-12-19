import React from 'react';
import {
  Link2,
  ShieldAlert,
  AlertTriangle,
  Lock,
  Ban,
  Cpu,
} from 'lucide-react';
import { ExtractedURLReport } from '../../types/scan';
import { Card, CardHeader, CardTitle, CardDescription, CardContent, Badge } from '../common';
import {
  extractSafeEvidenceTags,
  formatProviderExplanation,
  getExtractedUrlStatusMeta,
  getIntelVerdictStyle,
  getStatusLabel,
  resolveProviderVerdict,
} from './threatIntelUtils';

export interface ExtractedURLsCardProps {
  reports?: ExtractedURLReport[];
  fallbackUrls?: string[];
  intelLookupSanitized?: boolean;
  intelSanitizationNote?: string | null;
}

const VERDICT_BADGE_MAP: Record<string, 'danger' | 'warning' | 'success' | 'info'> = {
  MALICIOUS: 'danger',
  SUSPICIOUS: 'warning',
  NO_KNOWN_THREAT: 'success',
  UNVERIFIED: 'info',
};

export const ExtractedURLsCard: React.FC<ExtractedURLsCardProps> = ({
  reports = [],
  fallbackUrls = [],
  intelLookupSanitized = false,
  intelSanitizationNote,
}) => {
  const effectiveReports: ExtractedURLReport[] =
    reports.length > 0
      ? reports
      : fallbackUrls.map((url) => ({
          original_url: url,
          canonical_url: url,
          status: 'ERROR' as const,
          threat_intelligence: [],
          findings: [],
          error_reason: 'Per-URL inspection details were not returned for this record.',
        }));

  if (effectiveReports.length === 0) {
    return null;
  }

  return (
    <Card variant="default">
      <CardHeader
        action={
          <Badge variant="info" size="sm">
            {effectiveReports.length} {effectiveReports.length === 1 ? 'URL' : 'URLs'} Extracted
          </Badge>
        }
      >
        <div className="flex items-center gap-2">
          <Link2 className="w-4 h-4 text-brand shrink-0" />
          <CardTitle>Extracted URLs &amp; Threat Intelligence</CardTitle>
        </div>
        <CardDescription>
          Passive normalization, SSRF validation, lexical analysis, and threat-intelligence checks for links parsed from the message.
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4">
        {intelLookupSanitized && (
          <div
            role="note"
            className="p-3 rounded-lg bg-status-info-bg/20 border border-status-info-border flex items-start gap-2 text-xs text-content-secondary"
          >
            <Lock className="w-4 h-4 text-status-info shrink-0 mt-0.5" />
            <div>
              <span className="font-semibold text-content-primary">Privacy Sanitization Disclosure: </span>
              <span>
                {intelSanitizationNote ||
                  'Sensitive query parameters, credentials, or URL fragments were redacted prior to external threat-intelligence lookups.'}
              </span>
            </div>
          </div>
        )}

        {effectiveReports.map((item, idx) => {
          const statusMeta = getExtractedUrlStatusMeta(item.status);
          const intelStyle = item.threat_intel_verdict
            ? getIntelVerdictStyle(item.threat_intel_verdict)
            : null;
          const displayUrl = item.canonical_url || item.original_url;
          const mlMetaStatus =
            typeof item.ml_analysis?.evaluation_metadata?.status === 'string'
              ? item.ml_analysis.evaluation_metadata.status
              : undefined;

          return (
            <div
              key={`${displayUrl}-${idx}`}
              className="p-4 rounded-lg bg-surface-subtle border border-border-subtle space-y-3"
            >
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
                <div className="min-w-0 space-y-1">
                  <div className="flex items-center gap-2">
                    {item.status === 'BLOCKED_SSRF' ? (
                      <Ban className="w-4 h-4 text-status-danger shrink-0" />
                    ) : item.verdict === 'MALICIOUS' ? (
                      <ShieldAlert className="w-4 h-4 text-status-danger shrink-0" />
                    ) : item.status === 'MALFORMED' || item.status === 'ERROR' ? (
                      <AlertTriangle className="w-4 h-4 text-status-warning shrink-0" />
                    ) : (
                      <Link2 className="w-4 h-4 text-brand shrink-0" />
                    )}
                    <code className="text-xs font-mono text-content-primary break-all">
                      {displayUrl}
                    </code>
                  </div>
                  <p className="text-[11px] text-content-muted pl-6">{statusMeta.summary}</p>
                </div>

                <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                  <Badge variant={statusMeta.badgeVariant} size="sm">
                    {statusMeta.label}
                  </Badge>
                  {item.verdict && (
                    <Badge variant={VERDICT_BADGE_MAP[item.verdict] || 'info'} size="sm" dot>
                      {item.verdict}
                      {typeof item.risk_score === 'number' ? ` (${item.risk_score})` : ''}
                    </Badge>
                  )}
                  {intelStyle && (
                    <Badge variant={intelStyle.badgeVariant} size="sm">
                      Intel: {intelStyle.label}
                    </Badge>
                  )}
                </div>
              </div>

              {item.intel_lookup_sanitized && (
                <div className="text-[11px] text-status-info flex items-center gap-1.5 pl-6">
                  <Lock className="w-3.5 h-3.5 shrink-0" />
                  <span>
                    {item.intel_sanitization_note ||
                      'Credentials, fragments, or sensitive query parameters were stripped from this URL.'}
                  </span>
                </div>
              )}

              {item.error_reason && (
                <div
                  className={`ml-0 sm:ml-6 p-2.5 rounded border text-xs ${
                    item.status === 'BLOCKED_SSRF'
                      ? 'bg-status-danger-bg/20 border-status-danger-border text-status-danger'
                      : 'bg-surface-card border-border-subtle text-content-secondary'
                  }`}
                >
                  {item.error_reason}
                </div>
              )}

              {item.ml_analysis && (
                <div className="ml-0 sm:ml-6 flex flex-wrap items-center gap-2 text-[11px] font-mono text-content-muted">
                  <Cpu className="w-3.5 h-3.5 text-brand shrink-0" />
                  <span>URL Heuristic ML:</span>
                  <span className="text-content-primary">
                    {item.ml_analysis.prediction || mlMetaStatus || 'UNAVAILABLE'}
                  </span>
                  {typeof item.ml_analysis.threat_probability === 'number' && (
                    <span>({(item.ml_analysis.threat_probability * 100).toFixed(1)}%)</span>
                  )}
                </div>
              )}

              {item.threat_intelligence && item.threat_intelligence.length > 0 && (
                <div className="ml-0 sm:ml-6 space-y-1.5">
                  {item.threat_intelligence.map((provider, pIdx) => {
                    const effectiveVerdict = resolveProviderVerdict(provider);
                    const verdictStyle = getIntelVerdictStyle(effectiveVerdict);
                    const explanation = formatProviderExplanation(
                      provider,
                      getStatusLabel(provider.status)
                    );
                    const tags = extractSafeEvidenceTags(provider);

                    return (
                      <div
                        key={`${provider.provider_name}-${pIdx}`}
                        className="p-2.5 rounded bg-surface-card border border-border-subtle flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                      >
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-xs font-medium text-content-primary">
                              {provider.provider_name}
                            </span>
                            <span className="text-[11px] text-content-muted">
                              {getStatusLabel(provider.status)}
                            </span>
                          </div>
                          {explanation && (
                            <p className="text-[11px] text-content-secondary break-words">
                              {explanation}
                            </p>
                          )}
                          {tags.length > 0 && (
                            <div className="flex flex-wrap gap-1">
                              {tags.map((tag, tIdx) => (
                                <span
                                  key={tIdx}
                                  className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-surface-subtle border border-border-subtle text-content-muted"
                                >
                                  {tag}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5 shrink-0 font-mono text-[11px]">
                          {provider.from_cache && (
                            <Badge variant="info" size="sm">
                              Cached
                            </Badge>
                          )}
                          <Badge variant={verdictStyle.badgeVariant} size="sm">
                            {verdictStyle.label}
                          </Badge>
                          <span className="text-content-muted">
                            {provider.status === 'UNCONFIGURED' ? 'Bypassed' : `${provider.response_time_ms} ms`}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
};
