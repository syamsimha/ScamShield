import React from 'react';
import {
  Network,
  CheckCircle2,
  AlertOctagon,
  Clock,
  AlertTriangle,
  ShieldOff,
  HelpCircle,
  Lock,
  Database,
} from 'lucide-react';
import { IntelVerdict, ProviderReport, ProviderStatus } from '../../types/scan';
import { Card, CardHeader, CardTitle, CardDescription, CardContent, Badge } from '../common';
import {
  countQueriedProviders,
  extractSafeEvidenceTags,
  formatProviderExplanation,
  getCacheStatusMeta,
  getIntelVerdictStyle,
  getStatusLabel,
  resolveProviderVerdict,
} from './threatIntelUtils';

export interface ThreatIntelTableProps {
  providers: ProviderReport[];
  threatIntelVerdict?: IntelVerdict | null;
  intelLookupSanitized?: boolean;
  intelSanitizationNote?: string | null;
}

interface StatusRenderConfig {
  badgeVariant: 'success' | 'danger' | 'warning' | 'neutral' | 'info';
  icon: React.ComponentType<{ className?: string }>;
  description: string;
}

const STATUS_CONFIGS: Record<ProviderStatus, StatusRenderConfig> = {
  AVAILABLE_CLEAN: {
    badgeVariant: 'success',
    icon: CheckCircle2,
    description: 'Target was queried successfully; not present in active blocklist.',
  },
  AVAILABLE_FLAGGED: {
    badgeVariant: 'danger',
    icon: AlertOctagon,
    description: 'Target confirmed as an indicator of compromise (IoC).',
  },
  TIMEOUT: {
    badgeVariant: 'warning',
    icon: Clock,
    description: 'Provider failed to respond within the deadline. Cannot assume safe.',
  },
  ERROR: {
    badgeVariant: 'danger',
    icon: AlertTriangle,
    description: 'Provider lookup did not return a conclusive clean/flagged result. Cannot assume safe.',
  },
  UNCONFIGURED: {
    badgeVariant: 'neutral',
    icon: ShieldOff,
    description: 'API key not configured in backend. This feed did not inspect the URL.',
  },
};

export const ThreatIntelTable: React.FC<ThreatIntelTableProps> = ({
  providers,
  threatIntelVerdict,
  intelLookupSanitized,
  intelSanitizationNote,
}) => {
  if (!providers || providers.length === 0) {
    return (
      <Card variant="default">
        <CardHeader>
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-content-muted" />
            <CardTitle>Threat Intelligence Feeds</CardTitle>
          </div>
          <CardDescription>Multi-source reputation verification (separate from ML)</CardDescription>
        </CardHeader>
        <CardContent>
          <p className="text-xs text-content-muted py-4 text-center">
            No external threat intelligence telemetry reported for this target.
          </p>
        </CardContent>
      </Card>
    );
  }

  const counts = countQueriedProviders(providers);
  const aggregateStyle = threatIntelVerdict ? getIntelVerdictStyle(threatIntelVerdict) : null;

  return (
    <Card variant="default">
      <CardHeader
        action={
          <div className="flex flex-wrap items-center gap-1.5">
            {aggregateStyle && (
              <Badge variant={aggregateStyle.badgeVariant} size="sm" dot>
                Intel: {aggregateStyle.label}
              </Badge>
            )}
            <Badge variant="neutral" size="sm">
              {counts.queried}/{counts.total} Queried
            </Badge>
            {counts.cached > 0 && (
              <Badge variant="info" size="sm">
                {counts.cached} Cached
              </Badge>
            )}
          </div>
        }
      >
        <div className="flex items-center gap-2">
          <Network className="w-4 h-4 text-brand" />
          <CardTitle>Threat Intelligence Providers</CardTitle>
        </div>
        <CardDescription>
          Independent reputation checks across VirusTotal v3, Google Web Risk, URLhaus, PhishTank, and OpenPhish (evaluated separately from local ML).
        </CardDescription>
      </CardHeader>

      <CardContent className="p-0">
        {intelLookupSanitized && (
          <div
            role="note"
            className="mx-5 mt-1 mb-3 p-3 rounded-lg bg-status-info-bg/20 border border-status-info-border flex items-start gap-2 text-xs text-content-secondary"
          >
            <Lock className="w-4 h-4 text-status-info shrink-0 mt-0.5" />
            <div>
              <span className="font-semibold text-content-primary">Privacy Sanitization Disclosure: </span>
              <span>
                {intelSanitizationNote ||
                  'External threat-intelligence lookups received a sanitized URL with credentials, fragments, or sensitive query values redacted.'}
              </span>
            </div>
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left" aria-label="Threat intelligence provider results">
            <thead className="bg-surface-subtle text-content-muted font-mono uppercase text-[10px] border-b border-border-subtle">
              <tr>
                <th scope="col" className="px-5 py-3 font-medium">Provider</th>
                <th scope="col" className="px-4 py-3 font-medium">Source Verdict</th>
                <th scope="col" className="px-4 py-3 font-medium">Status &amp; Cache</th>
                <th scope="col" className="px-4 py-3 font-medium">Latency</th>
                <th scope="col" className="px-5 py-3 font-medium">Evidence &amp; Explanations</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {providers.map((p, idx) => {
                const statusConfig = STATUS_CONFIGS[p.status] || STATUS_CONFIGS.UNCONFIGURED;
                const sourceVerdict = resolveProviderVerdict(p);
                const verdictStyle = getIntelVerdictStyle(sourceVerdict);
                const cacheMeta = getCacheStatusMeta(p);
                const explanation = formatProviderExplanation(p, statusConfig.description);
                const evidenceTags = extractSafeEvidenceTags(p);

                const StatusIcon =
                  sourceVerdict === 'UNKNOWN' ? HelpCircle : statusConfig.icon;
                const statusBadgeVariant =
                  sourceVerdict === 'SUSPICIOUS'
                    ? 'warning'
                    : sourceVerdict === 'UNKNOWN'
                    ? 'info'
                    : statusConfig.badgeVariant;
                const statusLabel =
                  sourceVerdict === 'SUSPICIOUS' && p.status === 'AVAILABLE_FLAGGED'
                    ? 'Flagged Suspicious'
                    : sourceVerdict === 'UNKNOWN'
                    ? 'Inconclusive / Unknown'
                    : getStatusLabel(p.status);

                return (
                  <tr key={`${p.provider_name}-${idx}`} className="hover:bg-surface-subtle/50 transition-colors align-top">
                    <td className="px-5 py-3.5 font-medium text-content-primary whitespace-nowrap">
                      {p.provider_name}
                    </td>

                    <td className="px-4 py-3.5 whitespace-nowrap">
                      <Badge variant={verdictStyle.badgeVariant} size="sm" dot>
                        {verdictStyle.label}
                      </Badge>
                    </td>

                    <td className="px-4 py-3.5">
                      <div className="flex flex-col gap-1.5 items-start">
                        <div className="flex items-center gap-1.5">
                          <StatusIcon
                            className={`w-3.5 h-3.5 shrink-0 ${
                              statusBadgeVariant === 'danger'
                                ? 'text-status-danger'
                                : statusBadgeVariant === 'warning'
                                ? 'text-status-warning'
                                : statusBadgeVariant === 'success'
                                ? 'text-status-success'
                                : statusBadgeVariant === 'info'
                                ? 'text-status-info'
                                : 'text-content-muted'
                            }`}
                          />
                          <Badge variant={statusBadgeVariant} size="sm">
                            {statusLabel}
                          </Badge>
                        </div>
                        <div className="flex items-center gap-1">
                          <Badge variant={cacheMeta.badgeVariant} size="sm">
                            <span className="inline-flex items-center gap-1">
                              {p.from_cache && <Database className="w-2.5 h-2.5" />}
                              {cacheMeta.label}
                            </span>
                          </Badge>
                        </div>
                      </div>
                    </td>

                    <td className="px-4 py-3.5 font-mono text-content-muted whitespace-nowrap">
                      {p.status === 'UNCONFIGURED' ? 'Bypassed' : `${p.response_time_ms} ms`}
                    </td>

                    <td className="px-5 py-3.5 text-content-secondary max-w-md space-y-1.5">
                      <p
                        className={
                          p.threat_details
                            ? 'font-mono text-status-danger font-medium break-words'
                            : 'text-content-muted break-words'
                        }
                      >
                        {explanation}
                      </p>

                      {p.error_category && (
                        <div className="text-[10px] font-mono text-content-muted">
                          Code: {p.error_category}
                        </div>
                      )}

                      {evidenceTags.length > 0 && (
                        <div className="flex flex-wrap gap-1 pt-0.5">
                          {evidenceTags.map((tag, tagIdx) => (
                            <span
                              key={tagIdx}
                              className="px-1.5 py-0.5 rounded bg-surface-subtle border border-border-subtle text-[10px] font-mono text-content-muted"
                            >
                              {tag}
                            </span>
                          ))}
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </CardContent>
    </Card>
  );
};
