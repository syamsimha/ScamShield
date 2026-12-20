import React, { useEffect, useState, useCallback } from 'react';
import { ArrowRight, Cpu, Database, Network, RefreshCw, ServerOff } from 'lucide-react';
import { Button, Card, CardHeader, CardTitle, CardDescription, CardContent, Badge } from '../components/common';
import { fetchHealth, fetchMLHealth, getApiBaseUrl } from '../api/scanService';
import { HealthResponse, MLHealthResponse, ScanServiceError } from '../types/scan';
import { useTranslation } from '../i18n/I18nContext';

export interface OverviewViewProps {
  onNavigateToScanner: () => void;
}

export const OverviewView: React.FC<OverviewViewProps> = ({ onNavigateToScanner }) => {
  const { t } = useTranslation();
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [mlHealth, setMlHealth] = useState<MLHealthResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const loadHealth = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const [data, mlData] = await Promise.all([
        fetchHealth(),
        fetchMLHealth().catch(() => null),
      ]);
      setHealth(data);
      setMlHealth(mlData);
    } catch (err: unknown) {
      setHealth(null);
      if (err instanceof ScanServiceError) {
        setError(err.message);
      } else {
        setError(err instanceof Error ? err.message : 'Unable to reach backend health endpoint.');
      }
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    loadHealth();
  }, [loadHealth]);

  const configuredProviders = health
    ? Object.values(health.providers || {}).filter((status) => status !== 'UNCONFIGURED').length
    : 0;
  const totalProviders = health ? Object.keys(health.providers || {}).length : 4;
  const authenticatedProviders =
    health?.provider_telemetry && health.provider_telemetry.length > 0
      ? health.provider_telemetry.filter((p) => p.auth_mode === 'AUTHENTICATED').length
      : configuredProviders;

  return (
    <div className="space-y-6">
      {/* Top Section Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-content-primary tracking-tight">
            {t('overview.title')}
          </h1>
          <p className="text-xs text-content-muted mt-1">
            {t('overview.subtitle')}
          </p>
        </div>

        <Button
          variant="outline"
          size="sm"
          isLoading={isLoading}
          leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
          onClick={loadHealth}
        >
          {t('overview.refreshStatus')}
        </Button>
      </div>

      {/* Honest Backend Connectivity Notice when offline */}
      {error && (
        <Card variant="default" className="border-status-warning-border bg-status-warning-bg/20">
          <CardContent className="p-4 flex items-start gap-3">
            <ServerOff className="w-5 h-5 text-status-warning shrink-0 mt-0.5" />
            <div className="space-y-1 flex-1 min-w-0">
              <div className="flex items-center gap-2">
                <h2 className="text-sm font-semibold text-content-primary">
                  Backend API Gateway Offline
                </h2>
                <Badge variant="warning" size="sm">Offline</Badge>
              </div>
              <p className="text-xs text-content-secondary">{error}</p>
              <p className="text-[11px] font-mono text-content-muted break-all">
                Target: {getApiBaseUrl()}/health
              </p>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Honest Empty State / Getting Started Hero */}
      <Card variant="default">
        <CardHeader
          action={
            <Badge
              variant={health ? 'success' : error ? 'warning' : 'neutral'}
              size="sm"
              dot
            >
              {health ? `${health.status} v${health.version}` : error ? 'Gateway Offline' : 'Checking...'}
            </Badge>
          }
        >
          <CardTitle>Inspection Pipeline Ready</CardTitle>
          <CardDescription>
            ScamShield AI is open directly in demo mode. Run real-time URL or multilingual message investigations below.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="rounded-lg p-5 bg-surface-subtle border border-border-subtle flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-content-primary">
                Launch Threat Investigation
              </h2>
              <p className="text-xs text-content-muted max-w-xl">
                Open the Threat Scanner to evaluate a suspicious website link, SMS alert, or WhatsApp message in English, Telugu script, or transliterated Telugish.
              </p>
            </div>
            <Button
              variant="primary"
              size="md"
              rightIcon={<ArrowRight className="w-4 h-4" />}
              onClick={onNavigateToScanner}
            >
              Open Threat Scanner
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Structural Engine Status Grid (Honest live telemetry from /health) */}
      <div>
        <h2 className="text-xs font-mono font-medium text-content-muted uppercase tracking-wider mb-3">
          Architecture Modules Status
        </h2>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <Card variant="subtle">
            <CardContent className="p-4 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-content-primary text-xs font-medium">
                  <Network className="w-4 h-4 text-brand" />
                  <span>Threat Intelligence</span>
                </div>
                <Badge
                  variant={!health ? 'neutral' : configuredProviders > 0 ? 'info' : 'warning'}
                  size="sm"
                >
                  {health
                    ? authenticatedProviders < configuredProviders
                      ? `${configuredProviders}/${totalProviders} Active (${authenticatedProviders} Keys)`
                      : `${configuredProviders}/${totalProviders} Keys`
                    : 'Unavailable'}
                </Badge>
              </div>
              <p className="text-xs text-content-muted">
                VirusTotal v3, URLhaus, OpenPhish community feed, and optional Web Risk / PhishTank feeds.
              </p>
            </CardContent>
          </Card>

          <Card variant="subtle">
            <CardContent className="p-4 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-content-primary text-xs font-medium">
                  <Cpu className="w-4 h-4 text-brand" />
                  <span>Machine Learning Engine</span>
                </div>
                <Badge
                  variant={health?.components?.ml_models_loaded ? 'success' : 'neutral'}
                  size="sm"
                >
                  {health
                    ? health.components.ml_models_loaded
                      ? 'Model Loaded'
                      : 'Not Loaded'
                    : 'Unavailable'}
                </Badge>
              </div>
              <p className="text-xs text-content-muted">
                32 lexical URL features and multilingual char-ngram Telugu/English NLP model.
              </p>
            </CardContent>
          </Card>

          <Card variant="subtle">
            <CardContent className="p-4 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-content-primary text-xs font-medium">
                  <Database className="w-4 h-4 text-brand" />
                  <span>Persistence & RLS</span>
                </div>
                <Badge
                  variant={health?.components?.supabase_connection === 'CONNECTED' ? 'success' : 'neutral'}
                  size="sm"
                >
                  {health ? health.components.supabase_connection : 'Unavailable'}
                </Badge>
              </div>
              <p className="text-xs text-content-muted">
                Supabase PostgreSQL audit tables, finding relations, and 2-hour L1/L2 TTL cache.
              </p>
            </CardContent>
          </Card>
        </div>
      </div>

      {/* Own ML Evaluation Metrics & API-Missed Threat Catches (R2) */}
      {mlHealth && (
        <div className="space-y-3">
          <h2 className="text-xs font-mono font-medium text-content-muted uppercase tracking-wider">
            {t('overview.mlMetricsTitle')}
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {[
              { label: 'URL Classifier (Scikit-Learn Hybrid)', summary: mlHealth.url_model },
              { label: 'Message Classifier (Indian Scam TF-IDF)', summary: mlHealth.message_model },
            ].map(({ label, summary }) => (
              <Card key={label} variant="subtle">
                <CardContent className="p-4 space-y-2 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-content-primary">{label}</span>
                    <Badge variant={summary.loaded ? 'success' : 'neutral'} size="sm">
                      {summary.training_status || summary.status}
                    </Badge>
                  </div>
                  <div className="font-mono text-[11px] text-content-muted truncate">
                    Model: {summary.model_id || 'Unavailable'}
                  </div>
                  {summary.evaluation_metrics && (
                    <div className="grid grid-cols-4 gap-2 pt-1 font-mono text-[11px]">
                      <div>
                        <span className="text-content-muted block">F1</span>
                        <span className="text-content-primary font-semibold">
                          {typeof summary.evaluation_metrics.f1_score === 'number'
                            ? summary.evaluation_metrics.f1_score.toFixed(4)
                            : '—'}
                        </span>
                      </div>
                      <div>
                        <span className="text-content-muted block">Prec</span>
                        <span className="text-content-primary font-semibold">
                          {typeof summary.evaluation_metrics.precision === 'number'
                            ? summary.evaluation_metrics.precision.toFixed(4)
                            : '—'}
                        </span>
                      </div>
                      <div>
                        <span className="text-content-muted block">Rec</span>
                        <span className="text-content-primary font-semibold">
                          {typeof summary.evaluation_metrics.recall === 'number'
                            ? summary.evaluation_metrics.recall.toFixed(4)
                            : '—'}
                        </span>
                      </div>
                      <div>
                        <span className="text-content-muted block">AUC</span>
                        <span className="text-content-primary font-semibold">
                          {typeof summary.evaluation_metrics.roc_auc === 'number'
                            ? summary.evaluation_metrics.roc_auc.toFixed(4)
                            : '—'}
                        </span>
                      </div>
                    </div>
                  )}
                </CardContent>
              </Card>
            ))}
          </div>

          {mlHealth.api_missed_catches && mlHealth.api_missed_catches.catches.length > 0 && (
            <Card variant="subtle">
              <CardContent className="p-4 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-content-primary">
                    New Threats Flagged Where Threat-Intel APIs Returned Clean
                  </span>
                  <Badge variant="warning" size="sm">
                    {mlHealth.api_missed_catches.total_catches} Caught ·{' '}
                    {mlHealth.api_missed_catches.verification_mode}
                  </Badge>
                </div>
                <div className="space-y-2">
                  {mlHealth.api_missed_catches.catches.slice(0, 6).map((item, idx) => (
                    <div
                      key={idx}
                      className="p-2.5 rounded bg-surface border border-border-subtle text-xs space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-content-primary truncate">
                          [{item.target_type}] {item.indicator_preview}
                        </span>
                        <Badge variant="danger" size="sm">
                          {item.combined_verdict} · ML {(item.ml_probability * 100).toFixed(1)}%
                        </Badge>
                      </div>
                      <div className="text-[11px] text-content-muted font-mono">
                        APIs: {item.api_intel_verdict} | Top Features:{' '}
                        {item.top_features.slice(0, 4).join(', ')}
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}
        </div>
      )}

      {/* Threat Intelligence Provider Telemetry (from /api/v1/health) */}
      {health?.provider_telemetry && health.provider_telemetry.length > 0 && (
        <div>
          <h2 className="text-xs font-mono font-medium text-content-muted uppercase tracking-wider mb-3">
            Threat Intelligence Feed Telemetry
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-3">
            {health.provider_telemetry.map((provider) => {
              const badgeVariant = !provider.configured
                ? 'neutral'
                : provider.cooldown_active
                ? 'warning'
                : provider.operational_status === 'HEALTHY'
                ? 'success'
                : provider.operational_status === 'DEGRADED'
                ? 'danger'
                : 'info';

              return (
                <Card key={provider.provider_slug} variant="subtle">
                  <CardContent className="p-3.5 space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-content-primary truncate">
                        {provider.provider_name}
                      </span>
                      <Badge variant={badgeVariant} size="sm">
                        {provider.operational_status}
                      </Badge>
                    </div>
                    <div className="space-y-1 text-[11px] font-mono text-content-muted">
                      <div className="flex justify-between gap-2">
                        <span>Auth:</span>
                        <span className="text-content-secondary">
                          {provider.auth_mode
                            ? provider.auth_mode
                            : provider.configured
                            ? 'Configured'
                            : 'UNCONFIGURED'}
                        </span>
                      </div>
                      <div className="flex justify-between gap-2">
                        <span>Cache H/M:</span>
                        <span className="text-content-secondary">
                          {provider.cache_hits} / {provider.cache_misses}
                          {provider.last_cache_result ? ` (${provider.last_cache_result})` : ''}
                        </span>
                      </div>
                      <div className="flex justify-between gap-2">
                        <span>Latency:</span>
                        <span className="text-content-secondary">
                          {provider.configured && typeof provider.last_response_time_ms === 'number'
                            ? `${provider.last_response_time_ms} ms`
                            : '—'}
                        </span>
                      </div>
                      {provider.cooldown_active && (
                        <div className="text-status-warning truncate">
                          Cooldown: {provider.cooldown_remaining_seconds}s
                        </div>
                      )}
                      {provider.last_error_category && (
                        <div className="text-status-danger truncate" title={provider.last_error_category}>
                          {provider.last_error_category}
                        </div>
                      )}
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};
