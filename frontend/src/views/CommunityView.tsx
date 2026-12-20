import React, { useCallback, useEffect, useState } from 'react';
import {
  Award,
  CheckCircle2,
  Flame,
  Layers,
  RefreshCw,
  Send,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle } from '../components/common';
import { useTranslation } from '../i18n/I18nContext';
import {
  fetchAwarenessQuiz,
  fetchCommunityReports,
  fetchTrendingFeed,
  refreshTrendingFeed,
  submitAwarenessQuiz,
  submitCommunityReport,
} from '../api/scanService';
import {
  QuizSessionResponse,
  QuizSubmissionResponse,
  ReportsOverviewResponse,
  ScamReportCategory,
  ScanServiceError,
  TrendingFeedResponse,
} from '../types/scan';
import {
  countQuizAnswers,
  formatRefreshCadenceLabel,
  validateScamReportInput,
} from './communityUtils';

type CommunitySubTab = 'trending' | 'reports' | 'quiz';

const CATEGORY_OPTIONS: Array<{ value: ScamReportCategory; label: string }> = [
  { value: 'BANKING_KYC', label: 'Banking / KYC / PAN Freeze' },
  { value: 'UPI_FRAUD', label: 'UPI Collect / QR / Cashback' },
  { value: 'ELECTRICITY_UTILITY', label: 'Electricity / Utility Threat' },
  { value: 'DIGITAL_ARREST_TRAI', label: 'Digital Arrest / TRAI / Customs' },
  { value: 'JOB_INVESTMENT_SCAM', label: 'Telegram Task / Investment Scam' },
  { value: 'GOV_SUBSIDY_SCAM', label: 'Fake Govt Subsidy / Tax Refund' },
  { value: 'PHISHING_LINK', label: 'Deceptive Phishing Link' },
  { value: 'OTHER_SCAM', label: 'Other Digital Fraud' },
];

export const CommunityView: React.FC = () => {
  const { t } = useTranslation();
  const [subTab, setSubTab] = useState<CommunitySubTab>('trending');

  const [trending, setTrending] = useState<TrendingFeedResponse | null>(null);
  const [reportsOverview, setReportsOverview] = useState<ReportsOverviewResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isRefreshingFeed, setIsRefreshingFeed] = useState<boolean>(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Report submission form state
  const [targetType, setTargetType] = useState<'URL' | 'MESSAGE'>('URL');
  const [targetValue, setTargetValue] = useState<string>('');
  const [category, setCategory] = useState<ScamReportCategory>('BANKING_KYC');
  const [description, setDescription] = useState<string>('');
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitSuccess, setSubmitSuccess] = useState<string | null>(null);
  const [isSubmittingReport, setIsSubmittingReport] = useState<boolean>(false);

  // 5-question Quiz state
  const [quizSession, setQuizSession] = useState<QuizSessionResponse | null>(null);
  const [quizAnswers, setQuizAnswers] = useState<Record<string, number>>({});
  const [quizResult, setQuizResult] = useState<QuizSubmissionResponse | null>(null);
  const [quizError, setQuizError] = useState<string | null>(null);
  const [isSubmittingQuiz, setIsSubmittingQuiz] = useState<boolean>(false);

  const loadAll = useCallback(async () => {
    setIsLoading(true);
    setLoadError(null);
    try {
      const [trendingData, reportsData, quizData] = await Promise.all([
        fetchTrendingFeed(),
        fetchCommunityReports(),
        fetchAwarenessQuiz().catch(() => null),
      ]);
      setTrending(trendingData);
      setReportsOverview(reportsData);
      setQuizSession(quizData);
    } catch (err: unknown) {
      const msg =
        err instanceof ScanServiceError
          ? err.message
          : err instanceof Error
          ? err.message
          : 'Failed to load community awareness services.';
      setLoadError(msg);
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleRefreshFeed = async () => {
    setIsRefreshingFeed(true);
    setLoadError(null);
    try {
      const refreshed = await refreshTrendingFeed();
      setTrending(refreshed);
    } catch (err: unknown) {
      setLoadError(err instanceof Error ? err.message : 'Unable to refresh trending feed.');
    } finally {
      setIsRefreshingFeed(false);
    }
  };

  const handleSubmitReport = async (event: React.FormEvent) => {
    event.preventDefault();
    setSubmitError(null);
    setSubmitSuccess(null);

    const validationMsg = validateScamReportInput(targetValue, description);
    if (validationMsg) {
      setSubmitError(validationMsg);
      return;
    }

    setIsSubmittingReport(true);
    try {
      const created = await submitCommunityReport({
        target_type: targetType,
        target_value: targetValue.trim(),
        category,
        description: description.trim(),
        source: 'web',
      });
      setTargetValue('');
      setDescription('');
      setSubmitSuccess(`Report recorded and grouped under "${created.group_key}".`);
      const [updatedReports, updatedTrending] = await Promise.all([
        fetchCommunityReports(),
        fetchTrendingFeed(),
      ]);
      setReportsOverview(updatedReports);
      setTrending(updatedTrending);
    } catch (err: unknown) {
      setSubmitError(
        err instanceof ScanServiceError
          ? err.message
          : err instanceof Error
          ? err.message
          : 'Could not submit scam report.',
      );
    } finally {
      setIsSubmittingReport(false);
    }
  };

  const handleStartNewQuiz = async () => {
    setQuizError(null);
    setQuizResult(null);
    setQuizAnswers({});
    try {
      const fresh = await fetchAwarenessQuiz();
      setQuizSession(fresh);
    } catch (err: unknown) {
      setQuizError(err instanceof Error ? err.message : 'Could not load a new 5-question quiz.');
    }
  };

  const handleSubmitQuiz = async () => {
    if (!quizSession) return;
    const questionIds = quizSession.questions.map((q) => q.question_id);
    if (countQuizAnswers(questionIds, quizAnswers) < quizSession.total_questions) {
      setQuizError('Please answer all 5 questions before submitting.');
      return;
    }

    setQuizError(null);
    setIsSubmittingQuiz(true);
    try {
      const result = await submitAwarenessQuiz({
        quiz_id: quizSession.quiz_id,
        answers: questionIds.map((qid) => ({
          question_id: qid,
          selected_index: quizAnswers[qid] ?? 0,
        })),
      });
      setQuizResult(result);
    } catch (err: unknown) {
      setQuizError(err instanceof Error ? err.message : 'Quiz submission failed.');
    } finally {
      setIsSubmittingQuiz(false);
    }
  };

  const answeredCount = quizSession
    ? countQuizAnswers(
        quizSession.questions.map((q) => q.question_id),
        quizAnswers,
      )
    : 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-content-primary tracking-tight">
            {t('community.title')}
          </h1>
          <p className="text-xs text-content-muted mt-1">
            {t('community.subtitle')}
          </p>
        </div>

        <Button
          variant="outline"
          size="sm"
          onClick={loadAll}
          isLoading={isLoading}
          leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
        >
          {t('community.reloadAll')}
        </Button>
      </div>

      {loadError && (
        <Card variant="subtle" className="border-status-danger/40 bg-status-danger/5">
          <CardContent className="p-3 text-xs text-status-danger">{loadError}</CardContent>
        </Card>
      )}

      {/* Sub-navigation */}
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant={subTab === 'trending' ? 'primary' : 'outline'}
          size="sm"
          onClick={() => setSubTab('trending')}
          leftIcon={<Flame className="w-3.5 h-3.5" />}
        >
          {t('community.trendingTab')} ({trending?.total_count ?? 0})
        </Button>
        <Button
          variant={subTab === 'reports' ? 'primary' : 'outline'}
          size="sm"
          onClick={() => setSubTab('reports')}
          leftIcon={<ShieldAlert className="w-3.5 h-3.5" />}
        >
          {t('community.reportsTab')} ({reportsOverview?.total_groups ?? 0})
        </Button>
        <Button
          variant={subTab === 'quiz' ? 'primary' : 'outline'}
          size="sm"
          onClick={() => setSubTab('quiz')}
          leftIcon={<Award className="w-3.5 h-3.5" />}
        >
          {t('community.quizTab')}
        </Button>
      </div>

      {/* SUB-TAB 1: Hourly Trending Feed */}
      {subTab === 'trending' && (
        <div className="space-y-4">
          <Card variant="default">
            <CardHeader
              action={
                <Button
                  variant="outline"
                  size="sm"
                  onClick={handleRefreshFeed}
                  isLoading={isRefreshingFeed}
                  leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
                >
                  Refresh Feed Now
                </Button>
              }
            >
              <div className="flex items-center gap-2 flex-wrap">
                <CardTitle>Hourly Trending Scams Feed</CardTitle>
                {trending && (
                  <Badge variant="info" size="sm">
                    {formatRefreshCadenceLabel(trending.refresh_interval_seconds)}
                  </Badge>
                )}
              </div>
              <CardDescription>
                {trending
                  ? `Last updated: ${new Date(trending.last_refreshed_at).toLocaleString()} · Next scheduled update: ${new Date(trending.next_refresh_at).toLocaleTimeString()}`
                  : 'Loading hourly trending feed...'}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {trending && trending.items.length > 0 ? (
                trending.items.map((item) => (
                  <div
                    key={item.slug}
                    className="p-4 rounded-lg bg-surface-subtle border border-border-subtle space-y-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Badge
                          variant={
                            item.risk_level === 'CRITICAL'
                              ? 'danger'
                              : item.risk_level === 'HIGH'
                              ? 'warning'
                              : 'info'
                          }
                          size="sm"
                        >
                          {item.risk_level}
                        </Badge>
                        <span className="text-sm font-semibold text-content-primary">
                          {item.title}
                        </span>
                      </div>
                      <span className="text-xs font-mono text-content-muted">
                        {item.report_count} grouped occurrence(s) · {item.category}
                      </span>
                    </div>

                    {item.sample_pattern && (
                      <div className="text-xs font-mono text-content-secondary bg-surface px-2.5 py-1.5 rounded border border-border-subtle break-all">
                        Pattern: {item.sample_pattern}
                      </div>
                    )}

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                      <div className="text-content-secondary">
                        <span className="font-semibold text-content-primary">Advisory (EN): </span>
                        {item.advisory_en}
                      </div>
                      <div className="text-content-secondary">
                        <span className="font-semibold text-content-primary">Advisory (TE): </span>
                        {item.advisory_te}
                      </div>
                    </div>
                  </div>
                ))
              ) : (
                <p className="text-xs text-content-muted py-4 text-center">
                  No trending scam clusters have been recorded yet. Submit a scam report or sync community feeds to populate the hourly feed.
                </p>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      {/* SUB-TAB 2: Report Submission & Grouped Reports */}
      {subTab === 'reports' && (
        <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
          <div className="lg:col-span-2">
            <Card variant="default">
              <CardHeader>
                <CardTitle>Report a Scam</CardTitle>
                <CardDescription>
                  Sensitive OTPs, phone numbers, and query secrets are masked automatically before storage.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <form onSubmit={handleSubmitReport} className="space-y-4">
                  <div className="flex gap-2">
                    <Button
                      type="button"
                      variant={targetType === 'URL' ? 'primary' : 'outline'}
                      size="sm"
                      onClick={() => setTargetType('URL')}
                    >
                      Suspicious URL
                    </Button>
                    <Button
                      type="button"
                      variant={targetType === 'MESSAGE' ? 'primary' : 'outline'}
                      size="sm"
                      onClick={() => setTargetType('MESSAGE')}
                    >
                      Scam Message
                    </Button>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-content-secondary mb-1">
                      Category
                    </label>
                    <select
                      value={category}
                      onChange={(e) => setCategory(e.target.value as ScamReportCategory)}
                      className="w-full rounded-lg border border-border-default bg-surface px-3 py-2 text-xs text-content-primary"
                    >
                      {CATEGORY_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-content-secondary mb-1">
                      {targetType === 'URL' ? 'Suspicious Link' : 'Scam Message Text'}
                    </label>
                    <textarea
                      rows={3}
                      value={targetValue}
                      onChange={(e) => setTargetValue(e.target.value)}
                      placeholder={
                        targetType === 'URL'
                          ? 'https://sbi-yono-kyc-update.top/login'
                          : 'Paste the SMS or WhatsApp text you received...'
                      }
                      className="w-full rounded-lg border border-border-default bg-surface px-3 py-2 text-xs text-content-primary"
                    />
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-content-secondary mb-1">
                      What happened / Red flags observed
                    </label>
                    <textarea
                      rows={2}
                      value={description}
                      onChange={(e) => setDescription(e.target.value)}
                      placeholder="e.g., Claimed SBI YONO will freeze tonight unless PAN KYC is updated."
                      className="w-full rounded-lg border border-border-default bg-surface px-3 py-2 text-xs text-content-primary"
                    />
                  </div>

                  {submitError && <p className="text-xs text-status-danger">{submitError}</p>}
                  {submitSuccess && <p className="text-xs text-status-success">{submitSuccess}</p>}

                  <Button
                    type="submit"
                    variant="primary"
                    size="sm"
                    isLoading={isSubmittingReport}
                    leftIcon={<Send className="w-3.5 h-3.5" />}
                  >
                    Submit Scam Report
                  </Button>
                </form>
              </CardContent>
            </Card>
          </div>

          <div className="lg:col-span-3 space-y-4">
            <Card variant="default">
              <CardHeader>
                <div className="flex items-center gap-2">
                  <Layers className="w-4 h-4 text-brand" />
                  <CardTitle>
                    Grouped Scam Reports ({reportsOverview?.total_groups ?? 0} Clusters from{' '}
                    {reportsOverview?.total_reports ?? 0} Reports)
                  </CardTitle>
                </div>
                <CardDescription>
                  Similar domains and scam campaigns are grouped automatically to surface repeat threats.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {reportsOverview && reportsOverview.grouped_reports.length > 0 ? (
                  reportsOverview.grouped_reports.map((cluster) => (
                    <div
                      key={cluster.group_key}
                      className="p-3.5 rounded-lg bg-surface-subtle border border-border-subtle space-y-1.5 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-content-primary">{cluster.title}</span>
                        <div className="flex items-center gap-2">
                          <Badge variant="warning" size="sm">
                            {cluster.report_count} report(s)
                          </Badge>
                          <Badge variant="neutral" size="sm">
                            {cluster.category}
                          </Badge>
                        </div>
                      </div>
                      <div className="font-mono text-[11px] text-content-muted break-all">
                        Sample: {cluster.sample_preview}
                      </div>
                      <div className="flex items-center justify-between text-[11px] text-content-muted">
                        <span>Sources: {cluster.sources.join(', ')}</span>
                        <span>Last seen: {new Date(cluster.last_reported_at).toLocaleString()}</span>
                      </div>
                    </div>
                  ))
                ) : (
                  <p className="text-xs text-content-muted py-6 text-center">
                    No scam reports submitted yet. Submit the first report on the left or via Telegram <code className="font-mono">/report</code>.
                  </p>
                )}
              </CardContent>
            </Card>
          </div>
        </div>
      )}

      {/* SUB-TAB 3: 5-Question Awareness Quiz */}
      {subTab === 'quiz' && (
        <Card variant="default">
          <CardHeader
            action={
              <Button variant="outline" size="sm" onClick={handleStartNewQuiz}>
                New 5-Question Quiz
              </Button>
            }
          >
            <div className="flex items-center gap-2">
              <Award className="w-4 h-4 text-brand" />
              <CardTitle>Indian Cyber-Safety Awareness Quiz (5 Questions)</CardTitle>
            </div>
            <CardDescription>
              Answered {answeredCount} of {quizSession?.total_questions ?? 5} questions. Graded server-side with detailed red-flag explanations.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            {quizResult && (
              <div className="p-4 rounded-lg bg-surface-subtle border border-brand/40 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-base font-bold text-content-primary">
                    Score: {quizResult.score} / {quizResult.total_questions} ({quizResult.percentage}%)
                  </div>
                  <Badge
                    variant={
                      quizResult.score >= 4
                        ? 'success'
                        : quizResult.score >= 2
                        ? 'warning'
                        : 'danger'
                    }
                    size="sm"
                  >
                    {quizResult.readiness_band}
                  </Badge>
                </div>
                <p className="text-xs text-content-secondary">{quizResult.summary}</p>
              </div>
            )}

            {quizSession ? (
              <div className="space-y-4">
                {quizSession.questions.map((q, qIdx) => {
                  const fb = quizResult?.feedback.find((f) => f.question_id === q.question_id);
                  return (
                    <div
                      key={q.question_id}
                      className="p-4 rounded-lg bg-surface-subtle border border-border-subtle space-y-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-mono text-brand font-semibold">
                          Question {qIdx + 1} / {quizSession.total_questions} · {q.category}
                        </span>
                        {fb && (
                          <span
                            className={`inline-flex items-center gap-1 text-xs font-semibold ${
                              fb.is_correct ? 'text-status-success' : 'text-status-danger'
                            }`}
                          >
                            {fb.is_correct ? (
                              <>
                                <CheckCircle2 className="w-3.5 h-3.5" /> Correct
                              </>
                            ) : (
                              <>
                                <XCircle className="w-3.5 h-3.5" /> Missed
                              </>
                            )}
                          </span>
                        )}
                      </div>

                      <p className="text-sm font-medium text-content-primary">{q.prompt}</p>

                      {q.scenario_sample && (
                        <div className="text-xs font-mono text-content-muted bg-surface px-2.5 py-1 rounded border border-border-subtle">
                          Sample: {q.scenario_sample}
                        </div>
                      )}

                      <div className="space-y-1.5 pt-1">
                        {q.options.map((option, optIdx) => {
                          const selected = quizAnswers[q.question_id] === optIdx;
                          return (
                            <label
                              key={optIdx}
                              className={`flex items-start gap-2.5 p-2.5 rounded-md border text-xs cursor-pointer transition-colors ${
                                selected
                                  ? 'border-brand bg-brand/5 text-content-primary'
                                  : 'border-border-subtle bg-surface text-content-secondary'
                              }`}
                            >
                              <input
                                type="radio"
                                name={`quiz-${q.question_id}`}
                                checked={selected}
                                disabled={Boolean(quizResult)}
                                onChange={() =>
                                  setQuizAnswers((prev) => ({ ...prev, [q.question_id]: optIdx }))
                                }
                                className="mt-0.5"
                              />
                              <span>{option}</span>
                            </label>
                          );
                        })}
                      </div>

                      {fb && (
                        <div className="p-2.5 rounded bg-surface border border-border-subtle text-xs text-content-secondary space-y-1">
                          <div>
                            <span className="font-semibold text-content-primary">Correct Answer: </span>
                            {fb.correct_option}
                          </div>
                          <div>{fb.explanation}</div>
                        </div>
                      )}
                    </div>
                  );
                })}

                {quizError && <p className="text-xs text-status-danger">{quizError}</p>}

                {!quizResult && (
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={handleSubmitQuiz}
                    isLoading={isSubmittingQuiz}
                    disabled={answeredCount < quizSession.total_questions}
                  >
                    Submit Quiz &amp; View Score ({answeredCount}/5)
                  </Button>
                )}
              </div>
            ) : (
              <p className="text-xs text-content-muted">Quiz unavailable — check backend connection.</p>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
};
