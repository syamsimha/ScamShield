import React, { useEffect, useState } from 'react';
import {
  X,
  Globe,
  MessageSquare,
  Calendar,
  Clock,
  Copy,
  Check,
  Shield,
  AlertTriangle,
  Cpu,
  Network,
  ListFilter,
} from 'lucide-react';
import { HistoryDetailResponse, HistoryItem, ScanServiceError, Verdict } from '../../types/scan';
import { fetchHistoryDetail } from '../../api/scanService';
import { Button, Badge } from '../common';

export interface HistoryDetailModalProps {
  item: HistoryItem | null;
  onClose: () => void;
}

const renderVerdictBadge = (verdict: Verdict) => {
  switch (verdict) {
    case 'MALICIOUS':
      return <Badge variant="danger" dot>{verdict}</Badge>;
    case 'SUSPICIOUS':
      return <Badge variant="warning" dot>{verdict}</Badge>;
    case 'NO_KNOWN_THREAT':
      return <Badge variant="success" dot>{verdict}</Badge>;
    case 'UNVERIFIED':
    default:
      return <Badge variant="info" dot>{verdict}</Badge>;
  }
};

export const HistoryDetailModal: React.FC<HistoryDetailModalProps> = ({ item, onClose }) => {
  const [copied, setCopied] = useState(false);
  const [detail, setDetail] = useState<HistoryDetailResponse | null>(null);
  const [isLoadingDetail, setIsLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    if (item) {
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [item, onClose]);

  useEffect(() => {
    if (!item) {
      setDetail(null);
      setDetailError(null);
      setIsLoadingDetail(false);
      return;
    }

    let cancelled = false;
    setIsLoadingDetail(true);
    setDetailError(null);
    setDetail(null);

    fetchHistoryDetail(item.scan_id)
      .then((response) => {
        if (!cancelled) {
          setDetail(response);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          if (err instanceof ScanServiceError) {
            setDetailError(err.message);
          } else {
            setDetailError(
              err instanceof Error ? err.message : 'Unable to retrieve stored scan detail.',
            );
          }
        }
      })
      .finally(() => {
        if (!cancelled) {
          setIsLoadingDetail(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [item]);

  if (!item) return null;

  const activeScan = detail?.scan;
  const displayPreview = activeScan?.target_preview || item.target_preview;
  const displayVerdict = activeScan?.verdict || item.verdict;
  const displayRiskScore = activeScan ? activeScan.risk_score : item.risk_score;
  const displayLatency = activeScan ? activeScan.execution_time_ms : item.execution_time_ms;
  const displayTimestamp = activeScan?.scanned_at || item.scanned_at;

  const handleCopyId = () => {
    navigator.clipboard.writeText(item.scan_id);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const formattedDate = new Date(displayTimestamp).toLocaleString(undefined, {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZoneName: 'short',
  });

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm overflow-y-auto"
    >
      <div className="w-full max-w-2xl rounded-xl border border-border-default bg-surface-card shadow-2xl p-6 space-y-5 animate-fadeIn my-auto max-h-[90vh] flex flex-col">
        {/* Modal Header */}
        <div className="flex items-start justify-between gap-4 border-b border-border-subtle pb-4 shrink-0">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-surface-elevated border border-border-subtle text-brand">
              {item.target_type === 'URL' ? <Globe className="w-5 h-5" /> : <MessageSquare className="w-5 h-5" />}
            </div>
            <div>
              <h3 id="modal-title" className="text-sm font-semibold text-content-primary">
                Audit Record Details
              </h3>
              <p className="text-[11px] font-mono text-content-muted">
                {item.target_type} Target Investigation
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="p-1.5 rounded-lg text-content-muted hover:text-content-primary hover:bg-surface-elevated"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="space-y-4 text-xs overflow-y-auto pr-1 min-h-0 flex-1">
          {/* Target Preview Box */}
          <div className="space-y-1">
            <span className="text-[11px] font-mono text-content-muted uppercase">Target Content Preview</span>
            <div className="p-3 rounded-lg bg-surface-subtle border border-border-subtle font-mono text-content-primary break-all">
              {displayPreview}
            </div>
          </div>

          {/* Verdict & Score Bar */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="p-3 rounded-lg bg-surface-subtle border border-border-subtle space-y-1">
              <span className="text-[10px] font-mono text-content-muted uppercase block">Authoritative Verdict</span>
              {renderVerdictBadge(displayVerdict)}
            </div>

            <div className="p-3 rounded-lg bg-surface-subtle border border-border-subtle space-y-1">
              <span className="text-[10px] font-mono text-content-muted uppercase block">Risk Score</span>
              {typeof displayRiskScore === 'number' ? (
                <span
                  className={`text-lg font-bold font-mono ${
                    displayRiskScore >= 70
                      ? 'text-status-danger'
                      : displayRiskScore >= 25
                      ? 'text-status-warning'
                      : 'text-status-success'
                  }`}
                >
                  {displayRiskScore} / 100
                </span>
              ) : (
                <span className="text-lg font-bold font-mono text-content-muted">N/A</span>
              )}
            </div>

            <div className="p-3 rounded-lg bg-surface-subtle border border-border-subtle space-y-1">
              <span className="text-[10px] font-mono text-content-muted uppercase block">Risk Band / Confidence</span>
              <span className="font-mono text-content-primary block">
                {detail?.risk?.risk_band || activeScan?.risk_band || 'UNVERIFIED'}
              </span>
              <span className="text-[10px] font-mono text-content-muted block">
                {detail?.risk?.confidence_level || activeScan?.confidence_level || 'Pending detail'}
              </span>
            </div>
          </div>

          {/* Loading or Error Banner for Detail Record */}
          {isLoadingDetail && (
            <div className="p-3 rounded-lg bg-surface-subtle border border-border-subtle text-content-muted font-mono animate-pulse">
              Loading stored forensic findings and provider telemetry...
            </div>
          )}

          {detailError && (
            <div role="alert" className="p-3 rounded-lg bg-status-warning-bg/20 border border-status-warning-border flex items-start gap-2 text-content-secondary">
              <AlertTriangle className="w-4 h-4 text-status-warning shrink-0 mt-0.5" />
              <span>{detailError}</span>
            </div>
          )}

          {/* Stored Risk Reasoning */}
          {detail?.risk?.reasoning_summary && (
            <div className="p-3 rounded-lg bg-surface-subtle border border-border-subtle space-y-1">
              <span className="text-[10px] font-mono text-content-muted uppercase block">
                Stored Assessment Summary
              </span>
              <p className="text-content-secondary leading-relaxed">{detail.risk.reasoning_summary}</p>
            </div>
          )}

          {/* Stored URL or Message Analysis Record */}
          {detail?.url_analysis && (
            <div className="p-3 rounded-lg bg-surface-subtle border border-border-subtle space-y-2">
              <div className="flex items-center gap-1.5 font-medium text-content-primary">
                <Cpu className="w-3.5 h-3.5 text-brand" />
                <span>URL Analysis & ML Record</span>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] font-mono">
                <div>
                  <span className="text-content-muted block">Domain</span>
                  <span className="text-content-primary break-all">{detail.url_analysis.target_domain || 'N/A'}</span>
                </div>
                <div>
                  <span className="text-content-muted block">ML Status</span>
                  <span className="text-content-primary">{detail.url_analysis.ml_status || 'N/A'}</span>
                </div>
                <div>
                  <span className="text-content-muted block">Prediction</span>
                  <span className="text-content-primary">{detail.url_analysis.ml_prediction || 'N/A'}</span>
                </div>
                <div>
                  <span className="text-content-muted block">P(Threat)</span>
                  <span className="text-content-primary">
                    {typeof detail.url_analysis.ml_threat_probability === 'number'
                      ? `${(detail.url_analysis.ml_threat_probability * 100).toFixed(1)}%`
                      : 'N/A'}
                  </span>
                </div>
              </div>
            </div>
          )}

          {detail?.message_analysis && (
            <div className="p-3 rounded-lg bg-surface-subtle border border-border-subtle space-y-2">
              <div className="flex items-center gap-1.5 font-medium text-content-primary">
                <Cpu className="w-3.5 h-3.5 text-brand" />
                <span>Message NLP Record</span>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-[11px] font-mono">
                <div>
                  <span className="text-content-muted block">Language</span>
                  <span className="text-content-primary">{detail.message_analysis.detected_language || 'N/A'}</span>
                </div>
                <div>
                  <span className="text-content-muted block">NLP Status</span>
                  <span className="text-content-primary">{detail.message_analysis.nl_status || 'N/A'}</span>
                </div>
                <div>
                  <span className="text-content-muted block">Threat Score</span>
                  <span className="text-content-primary">
                    {typeof detail.message_analysis.nl_threat_score === 'number'
                      ? detail.message_analysis.nl_threat_score
                      : 'N/A'}
                  </span>
                </div>
              </div>
            </div>
          )}

          {/* Stored Provider Reports */}
          {detail && detail.providers.length > 0 && (
            <div className="space-y-2">
              <div className="flex items-center gap-1.5 text-[11px] font-mono text-content-muted uppercase">
                <Network className="w-3.5 h-3.5 text-brand" />
                <span>Stored Threat Intel Feeds ({detail.providers.length})</span>
              </div>
              <div className="space-y-1.5">
                {detail.providers.map((provider) => (
                  <div
                    key={provider.id}
                    className="p-2.5 rounded-lg bg-surface-subtle border border-border-subtle flex items-center justify-between gap-2"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <span className="font-medium text-content-primary block">{provider.provider_name}</span>
                      {provider.threat_details && (
                        <span className="text-[11px] text-status-danger block truncate">
                          {provider.threat_details}
                        </span>
                      )}
                      {provider.error_category && (
                        <span className="text-[10px] font-mono text-content-muted block truncate">
                          Reason: {provider.error_category}
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center justify-end gap-1.5 shrink-0 font-mono text-[11px]">
                      {provider.from_cache && (
                        <Badge variant="info" size="sm">Cached</Badge>
                      )}
                      {provider.source_verdict && (
                        <Badge
                          variant={
                            provider.source_verdict === 'MALICIOUS'
                              ? 'danger'
                              : provider.source_verdict === 'SUSPICIOUS'
                              ? 'warning'
                              : provider.source_verdict === 'CLEAN'
                              ? 'success'
                              : 'neutral'
                          }
                          size="sm"
                        >
                          {provider.source_verdict}
                        </Badge>
                      )}
                      <span className="text-content-muted">{provider.response_time_ms} ms</span>
                      <Badge variant="neutral" size="sm">{provider.status}</Badge>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Stored Findings */}
          {detail && detail.findings.length > 0 && (
            <div className="space-y-2">
              <div className="flex items-center gap-1.5 text-[11px] font-mono text-content-muted uppercase">
                <ListFilter className="w-3.5 h-3.5 text-brand" />
                <span>Stored Forensic Findings ({detail.findings.length})</span>
              </div>
              <div className="space-y-1.5">
                {detail.findings.map((finding) => (
                  <div
                    key={finding.id}
                    className="p-2.5 rounded-lg bg-surface-subtle border border-border-subtle space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-content-primary">{finding.title}</span>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <Badge variant="neutral" size="sm">{finding.category}</Badge>
                        <Badge
                          variant={
                            finding.severity === 'CRITICAL' || finding.severity === 'HIGH'
                              ? 'danger'
                              : finding.severity === 'MEDIUM'
                              ? 'warning'
                              : 'neutral'
                          }
                          size="sm"
                        >
                          {finding.severity}
                        </Badge>
                      </div>
                    </div>
                    <p className="text-[11px] text-content-secondary">{finding.description}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Telemetry Details */}
          <div className="space-y-2 p-3 rounded-lg bg-surface-subtle border border-border-subtle text-[11px] font-mono">
            <div className="flex items-center justify-between">
              <span className="text-content-muted flex items-center gap-1">
                <Calendar className="w-3.5 h-3.5" /> Timestamp:
              </span>
              <span className="text-content-primary">{formattedDate}</span>
            </div>

            <div className="flex items-center justify-between">
              <span className="text-content-muted flex items-center gap-1">
                <Clock className="w-3.5 h-3.5" /> Pipeline Latency:
              </span>
              <span className="text-content-primary">
                {typeof displayLatency === 'number' && !Number.isNaN(displayLatency)
                  ? `${displayLatency} ms`
                  : 'N/A'}
              </span>
            </div>

            <div className="flex items-center justify-between pt-1 border-t border-border-subtle">
              <span className="text-content-muted">UUID:</span>
              <div className="flex items-center gap-1.5">
                <span className="text-content-primary truncate max-w-[200px]" title={item.scan_id}>
                  {item.scan_id}
                </span>
                <button
                  type="button"
                  onClick={handleCopyId}
                  aria-label="Copy UUID"
                  className="p-1 rounded text-content-muted hover:text-content-primary"
                >
                  {copied ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                </button>
              </div>
            </div>
          </div>

          {/* Privacy Notice */}
          <div className="flex items-center gap-2 text-[10px] text-content-muted">
            <Shield className="w-3.5 h-3.5 text-brand shrink-0" />
            <span>Full message payloads are discarded after ephemeral vectorization to preserve PII confidentiality.</span>
          </div>
        </div>

        {/* Modal Footer */}
        <div className="flex justify-end pt-3 border-t border-border-subtle shrink-0">
          <Button variant="secondary" size="sm" onClick={onClose}>
            Close
          </Button>
        </div>
      </div>
    </div>
  );
};

