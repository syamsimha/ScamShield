import React from 'react';
import { Cpu, TrendingUp, Tag } from 'lucide-react';
import { Card, CardHeader, CardTitle, CardDescription, CardContent, Badge } from '../common';
import { isInformationalMLBaseline } from './threatIntelUtils';

export interface MLAnalysisCardProps {
  threatProbability: number | null | undefined;
  prediction?: string | null;
  topFeatures?: Array<{ feature: string; value: number; impact: string }> | null;
  topNgrams?: string[] | null;
  evaluationMetadata?: Record<string, unknown> | null;
}

export const MLAnalysisCard: React.FC<MLAnalysisCardProps> = ({
  threatProbability,
  prediction,
  topFeatures,
  topNgrams,
  evaluationMetadata,
}) => {
  const hasProbability =
    typeof threatProbability === 'number' && Number.isFinite(threatProbability);
  const percentScore = hasProbability ? Math.round(threatProbability * 100) : null;
  const mlStatus =
    typeof evaluationMetadata?.status === 'string' ? evaluationMetadata.status : null;
  const isInformationalBaseline = isInformationalMLBaseline(evaluationMetadata);
  const evalMetrics =
    evaluationMetadata &&
    typeof evaluationMetadata.evaluation_metrics === 'object' &&
    evaluationMetadata.evaluation_metrics !== null
      ? (evaluationMetadata.evaluation_metrics as Record<string, unknown>)
      : null;
  const f1Metric =
    evalMetrics && typeof evalMetrics.f1_score === 'number' ? evalMetrics.f1_score : null;
  const precisionMetric =
    evalMetrics && typeof evalMetrics.precision === 'number' ? evalMetrics.precision : null;
  const recallMetric =
    evalMetrics && typeof evalMetrics.recall === 'number' ? evalMetrics.recall : null;

  return (
    <Card variant="default">
      <CardHeader
        action={
          percentScore !== null ? (
            isInformationalBaseline ? (
              <Badge variant="info" size="sm">
                Informational Baseline · {percentScore}%
              </Badge>
            ) : (
              <Badge
                variant={percentScore >= 70 ? 'danger' : percentScore >= 35 ? 'warning' : 'success'}
                size="sm"
              >
                {prediction ? `${prediction} · ` : ''}P(Threat): {percentScore}%
              </Badge>
            )
          ) : (
            <Badge variant="neutral" size="sm">
              {mlStatus || 'Model Not Configured'}
            </Badge>
          )
        }
      >
        <div className="flex items-center gap-2">
          <Cpu className="w-4 h-4 text-brand" />
          <CardTitle>
            {isInformationalBaseline
              ? 'Heuristic Baseline Signal (Informational Only)'
              : 'Machine Learning Model Inference'}
          </CardTitle>
        </div>
        <CardDescription>
          {isInformationalBaseline
            ? 'Untrained lexical baseline (0 authoritative risk points pending R2 dataset training; does not decide verdict).'
            : 'Independent local ML classifier output (evaluated separately from external threat-intelligence feeds).'}
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4">
        {/* Probability Metric Bar */}
        <div className="p-4 rounded-lg bg-surface-subtle border border-border-subtle flex items-center justify-between gap-4">
          <div className="space-y-0.5">
            <span className="text-xs font-medium text-content-primary">
              {isInformationalBaseline
                ? 'Untrained Heuristic Baseline Score (Non-Authoritative)'
                : 'Calibrated Classifier Threat Probability'}
            </span>
            <p className="text-[11px] text-content-muted">
              {isInformationalBaseline
                ? 'Lexical reference signal only. Untrained weights cannot trigger SUSPICIOUS or MALICIOUS verdicts on their own.'
                : hasProbability
                ? 'Model score evaluating lexical feature vector or multilingual sub-word n-grams.'
                : 'No ML probability was produced for this inspection channel; deterministic heuristic and linguistic rules are reported below.'}
            </p>
          </div>
          <div className="text-right shrink-0">
            <span className="text-2xl font-bold font-mono text-content-primary">
              {hasProbability ? `${(threatProbability * 100).toFixed(1)}%` : 'N/A'}
            </span>
          </div>
        </div>

        {/* Evaluated Model Performance Metrics (R2) */}
        {!isInformationalBaseline && f1Metric !== null && (
          <div className="grid grid-cols-3 gap-2 text-center text-xs font-mono">
            <div className="px-2.5 py-1.5 rounded bg-surface-subtle border border-border-subtle">
              <span className="text-content-muted block text-[10px]">Holdout F1</span>
              <span className="text-content-primary font-semibold">{f1Metric.toFixed(4)}</span>
            </div>
            <div className="px-2.5 py-1.5 rounded bg-surface-subtle border border-border-subtle">
              <span className="text-content-muted block text-[10px]">Precision</span>
              <span className="text-content-primary font-semibold">
                {precisionMetric !== null ? precisionMetric.toFixed(4) : '—'}
              </span>
            </div>
            <div className="px-2.5 py-1.5 rounded bg-surface-subtle border border-border-subtle">
              <span className="text-content-muted block text-[10px]">Recall</span>
              <span className="text-content-primary font-semibold">
                {recallMetric !== null ? recallMetric.toFixed(4) : '—'}
              </span>
            </div>
          </div>
        )}

        {/* URL Feature Weights (if present) */}
        {topFeatures && topFeatures.length > 0 && (
          <div className="space-y-2">
            <h4 className="text-xs font-mono font-medium text-content-muted uppercase tracking-wider flex items-center gap-1.5">
              <TrendingUp className="w-3.5 h-3.5 text-brand" />
              <span>
                {isInformationalBaseline
                  ? 'Notable Extracted Features (Informational Baseline Only)'
                  : 'Key Extracted Features (Impact on Score)'}
              </span>
            </h4>
            <div className="space-y-1.5">
              {topFeatures.map((feat, idx) => (
                <div
                  key={idx}
                  className="px-3 py-2 rounded-md bg-surface-subtle border border-border-subtle flex items-center justify-between text-xs"
                >
                  <span className="font-mono text-content-primary">{feat.feature}</span>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-content-muted">val: {feat.value}</span>
                    <Badge
                      variant={
                        isInformationalBaseline
                          ? 'info'
                          : feat.impact === 'POSITIVE_RISK'
                          ? 'danger'
                          : 'neutral'
                      }
                      size="sm"
                    >
                      {isInformationalBaseline
                        ? feat.impact === 'POSITIVE_RISK'
                          ? 'INFO_SIGNAL'
                          : feat.impact
                        : feat.impact}
                    </Badge>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Message Sub-Word N-Grams (if present) */}
        {topNgrams && topNgrams.length > 0 && (
          <div className="space-y-2">
            <h4 className="text-xs font-mono font-medium text-content-muted uppercase tracking-wider flex items-center gap-1.5">
              <Tag className="w-3.5 h-3.5 text-brand" />
              <span>Salient Regional / Linguistic N-Gram Indicators</span>
            </h4>
            <div className="flex flex-wrap gap-1.5">
              {topNgrams.map((ngram, idx) => (
                <span
                  key={idx}
                  className="px-2.5 py-1 rounded bg-surface-subtle border border-border-default text-xs font-mono text-content-primary"
                >
                  &ldquo;{ngram}&rdquo;
                </span>
              ))}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
};

