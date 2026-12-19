"""Schemas for R3 Community Scam Reporting, Hourly Trending Feed, Awareness Quizzes, and Telegram Bot."""

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator


TargetKind = Literal["URL", "MESSAGE"]
TrendingTargetKind = Literal["URL", "MESSAGE", "MIXED"]
ScamCategory = Literal[
    "UPI_FRAUD",
    "BANKING_KYC",
    "ELECTRICITY_UTILITY",
    "DIGITAL_ARREST_TRAI",
    "JOB_INVESTMENT_SCAM",
    "GOV_SUBSIDY_SCAM",
    "PHISHING_LINK",
    "OTHER_SCAM",
]
RiskLevelLiteral = Literal["LOW", "MODERATE", "HIGH", "CRITICAL"]


class ScamReportCreateRequest(BaseModel):
    """Validated user submission to report a suspicious URL or message."""

    target_type: TargetKind
    target_value: str = Field(..., min_length=4, max_length=2000)
    category: ScamCategory = "OTHER_SCAM"
    description: str = Field(..., min_length=5, max_length=1000)
    detected_language: Optional[str] = Field(default=None, max_length=32)
    linked_scan_id: Optional[str] = Field(default=None, max_length=64)
    source: Literal["web", "extension", "telegram"] = "web"

    @field_validator("target_value", "description", mode="before")
    @classmethod
    def strip_text(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("Field must be a string.")
        cleaned = " ".join(value.split())
        if not cleaned:
            raise ValueError("Field must not be empty.")
        return cleaned


class ScamReportItem(BaseModel):
    """Sanitized stored user scam report."""

    id: str
    target_type: TargetKind
    target_preview: str
    canonical_target: Optional[str] = None
    group_key: str
    category: str
    detected_language: Optional[str] = None
    description: str
    status: str
    source: str = "web"
    created_at: str


class GroupedScamCluster(BaseModel):
    """Grouped view of multiple user reports targeting the same domain or scam pattern."""

    group_key: str
    title: str
    target_type: TargetKind
    category: str
    risk_level: RiskLevelLiteral
    report_count: int = Field(ge=1)
    sample_preview: str
    latest_status: str
    sources: List[str] = Field(default_factory=list)
    first_reported_at: str
    last_reported_at: str


class ReportsOverviewResponse(BaseModel):
    """Response payload combining grouped clusters and recent individual reports."""

    total_reports: int = Field(ge=0)
    total_groups: int = Field(ge=0)
    grouped_reports: List[GroupedScamCluster] = Field(default_factory=list)
    recent_reports: List[ScamReportItem] = Field(default_factory=list)


class TrendingScamItem(BaseModel):
    """Normalized hourly trending scam card."""

    slug: str
    title: str
    category: str
    target_type: TrendingTargetKind
    primary_language: Optional[str] = None
    risk_level: RiskLevelLiteral
    sample_pattern: Optional[str] = None
    report_count: int = Field(ge=0)
    advisory_en: str
    advisory_te: str
    evidence_summary: Dict[str, Any] = Field(default_factory=dict)
    first_seen_at: str
    last_seen_at: str


class TrendingFeedResponse(BaseModel):
    """Hourly refreshed trending scams feed payload."""

    items: List[TrendingScamItem] = Field(default_factory=list)
    total_count: int = Field(ge=0)
    last_refreshed_at: str
    next_refresh_at: str
    refresh_interval_seconds: int = Field(ge=60)
    source_breakdown: Dict[str, int] = Field(default_factory=dict)


class QuizQuestionOut(BaseModel):
    """Public quiz question payload (never exposes answer key)."""

    question_id: str
    category: str
    prompt: str
    scenario_sample: Optional[str] = None
    options: List[str] = Field(..., min_length=4, max_length=4)


class QuizSessionResponse(BaseModel):
    """Active 5-question awareness quiz session."""

    quiz_id: str
    total_questions: int = 5
    questions: List[QuizQuestionOut] = Field(..., min_length=5, max_length=5)


class QuizAnswerItem(BaseModel):
    question_id: str
    selected_index: int = Field(..., ge=0, le=3)


class QuizSubmissionRequest(BaseModel):
    quiz_id: Optional[str] = None
    answers: List[QuizAnswerItem] = Field(..., min_length=5, max_length=5)


class QuizQuestionFeedback(BaseModel):
    question_id: str
    prompt: str
    selected_index: int
    correct_index: int
    selected_option: str
    correct_option: str
    is_correct: bool
    explanation: str


class QuizSubmissionResponse(BaseModel):
    quiz_id: Optional[str] = None
    score: int = Field(ge=0, le=5)
    total_questions: int = 5
    percentage: int = Field(ge=0, le=100)
    readiness_band: Literal["EXPERT", "AWARE", "NEEDS_PRACTICE", "HIGH_RISK"]
    summary: str
    feedback: List[QuizQuestionFeedback] = Field(default_factory=list)


class TelegramBotStatusResponse(BaseModel):
    """Non-secret status for the Telegram bot integration."""

    configured: bool
    operational_status: Literal["READY", "UNCONFIGURED"]
    bot_username_hint: Optional[str] = None
    webhook_secret_configured: bool
    supported_commands: List[str] = Field(default_factory=list)
    polling_command: str


ReportModerationStatus = Literal["SUBMITTED", "UNDER_REVIEW", "VERIFIED", "DISMISSED"]


class ReportModerationRequest(BaseModel):
    """Admin-only report moderation status transition request."""

    status: ReportModerationStatus
    note: Optional[str] = Field(default=None, max_length=300)

    @field_validator("note", mode="before")
    @classmethod
    def clean_note(cls, value: object) -> Optional[str]:
        if value is None:
            return None
        cleaned = " ".join(str(value).split())
        return cleaned or None


class AdminReportRecord(BaseModel):
    """Admin moderation view of submitted reports (sensitive PII redacted)."""

    id: str
    owner_user_id: str
    target_type: TargetKind
    target_preview: str
    canonical_target: Optional[str] = None
    group_key: str
    category: str
    description: str
    status: str
    source: str
    created_at: str


class AdminReportsResponse(BaseModel):
    total_count: int = Field(ge=0)
    items: List[AdminReportRecord] = Field(default_factory=list)


class AuditLogEntry(BaseModel):
    """Admin-viewable critical security & moderation audit log row."""

    id: str
    owner_user_id: Optional[str] = None
    actor_role: Optional[str] = None
    event_type: str
    action: str
    details: Dict[str, Any] = Field(default_factory=dict)
    ip_address: Optional[str] = None
    request_id: Optional[str] = None
    created_at: str


class AuditLogsResponse(BaseModel):
    total_count: int = Field(ge=0)
    items: List[AuditLogEntry] = Field(default_factory=list)

