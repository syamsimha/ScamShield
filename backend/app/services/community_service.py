"""R3 Community Scam Reporting, Grouping, Hourly Trending Feed, and 5-Question Quiz Engine."""

import asyncio
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import logging
import random
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit
from uuid import uuid4

from app.core.config import Settings, get_settings
from app.db.repository import ScanRepository
from app.schemas.community import (
    AdminReportRecord,
    AdminReportsResponse,
    GroupedScamCluster,
    QuizAnswerItem,
    QuizQuestionFeedback,
    QuizQuestionOut,
    QuizSessionResponse,
    QuizSubmissionRequest,
    QuizSubmissionResponse,
    ReportsOverviewResponse,
    ScamReportCreateRequest,
    ScamReportItem,
    TrendingFeedResponse,
    TrendingScamItem,
)
from app.services.threat_intel.privacy import sanitize_url_for_threat_intel
from app.services.url_normalizer import URLNormalizer

logger = logging.getLogger(__name__)

_OTP_RE = re.compile(r"\b\d{4,8}\b")
_PHONE_RE = re.compile(r"(?:\+?\d[\d\s\-]{8,14}\d)")
_UPI_HANDLE_RE = re.compile(r"\b[a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,}\b")


def _mask_sensitive_text(text: str) -> str:
    """Redact UPI IDs, phone numbers, and OTP-like codes before storing reports."""
    masked = _UPI_HANDLE_RE.sub("[UPI REDACTED]", text)
    masked = _PHONE_RE.sub("[PHONE REDACTED]", masked)
    masked = _OTP_RE.sub("[CODE REDACTED]", masked)
    return " ".join(masked.split())[:500]


CATEGORY_ADVISORIES: Dict[str, Tuple[str, str, str]] = {
    "UPI_FRAUD": (
        "UPI Collect / Cashback Trap",
        "You NEVER need to enter your UPI PIN or scan a QR code to receive money or cashback.",
        "డబ్బులు రావడానికి లేదా క్యాష్‌బ్యాక్ పొందడానికి UPI PIN ఎప్పుడూ ఎంటర్ చేయవద్దు.",
    ),
    "BANKING_KYC": (
        "Fake Bank KYC / Account Freeze Threat",
        "Banks never demand PAN/KYC updates or OTPs through shortened links or unverified domains.",
        "బ్యాంకులు KYC లేదా ఖాతా బ్లాక్ పేరిట SMS లింక్‌లలో OTP/PIN ఎప్పుడూ అడగవు.",
    ),
    "ELECTRICITY_UTILITY": (
        "Electricity / Utility Disconnection Threat",
        "Verify electricity bills only via official state board apps/portals; ignore personal mobile call threats.",
        "విద్యుత్ బిల్లుల కోసం అధికారిక వెబ్‌సైట్‌ను మాత్రమే వాడండి; వ్యక్తిగత నంబర్లకు కాల్ చేసి డబ్బు పంపకండి.",
    ),
    "DIGITAL_ARREST_TRAI": (
        "Digital Arrest / TRAI / Police Impersonation",
        "Law enforcement and TRAI never conduct 'Digital Arrests' over Skype/WhatsApp video or demand escrow transfers.",
        "పోలీసులు, CBI లేదా TRAI వీడియో కాల్‌లో 'డిజిటల్ అరెస్ట్' చేసి డబ్బులు ట్రాన్స్‌ఫర్ చేయమని అడగరు.",
    ),
    "JOB_INVESTMENT_SCAM": (
        "Telegram Task / Fake Investment Scheme",
        "Prepaid liking tasks and guaranteed high-return stock groups are classic advance-fee frauds.",
        "టాస్క్‌లు చేసి రోజుకు వేలు సంపాదించండి లేదా గ్యారంటీ లాభాలు అనే టెలిగ్రామ్ గ్రూపులను నమ్మకండి.",
    ),
    "GOV_SUBSIDY_SCAM": (
        "Fake Government Scheme / Subsidy Link",
        "Only trust official .gov.in portals for PM-Kisan, ration card, LPG subsidy, or tax refunds.",
        "ప్రభుత్వ పథకాలు మరియు సబ్సిడీల కోసం కేవలం .gov.in అధికారిక వెబ్‌సైట్‌లను మాత్రమే వాడండి.",
    ),
    "PHISHING_LINK": (
        "Deceptive Phishing Domain Campaign",
        "Inspect the exact root domain carefully before entering passwords, card numbers, or OTPs.",
        "పాస్‌వర్డ్ లేదా కార్డ్ వివరాలు ఇచ్చే ముందు వెబ్‌సైట్ డొమైన్ పేరును జాగ్రత్తగా పరిశీలించండి.",
    ),
    "OTHER_SCAM": (
        "Suspicious Digital Fraud Activity",
        "Verify caller and sender identities independently before sharing money, codes, or remote-access apps.",
        "డబ్బు, OTP లేదా రిమోట్ యాప్ యాక్సెస్ ఇచ్చే ముందు అధికారిక మార్గాల్లో నిర్ధారించుకోండి.",
    ),
}


QUIZ_BANK: List[Dict[str, Any]] = [
    {
        "question_id": "q_upi_collect",
        "category": "UPI_FRAUD",
        "prompt": "A buyer on an online classifieds site sends you a QR code saying 'Scan and enter your UPI PIN to receive Rs. 8,500'. What should you do?",
        "scenario_sample": "QR code + 'Enter UPI PIN to receive money'",
        "options": [
            "Enter the UPI PIN carefully since it is an incoming payment.",
            "Refuse immediately — entering a UPI PIN authorizes money LEAVING your account, never receiving.",
            "Share a screenshot of the QR code with your bank branch manager.",
            "Send Rs. 1 first to verify whether the account works.",
        ],
        "correct_index": 1,
        "explanation": "In UPI, your PIN is strictly for debiting funds. Receiving money never requires scanning a QR code or entering a UPI PIN.",
    },
    {
        "question_id": "q_bank_kyc_url",
        "category": "BANKING_KYC",
        "prompt": "You receive an SMS: 'Your SBI YONO account will be suspended tonight. Complete PAN KYC at http://sbi-yono-kyc-update.top/login'. Which check reveals it is a scam?",
        "scenario_sample": "http://sbi-yono-kyc-update.top/login",
        "options": [
            "It mentions SBI YONO, which proves it came from the bank.",
            "Urgency threat + unofficial third-party domain (.top instead of onlinesbi.sbi).",
            "SMS alerts can only arrive at 9 AM.",
            "The word 'PAN' is lowercase.",
        ],
        "correct_index": 1,
        "explanation": "Lookalike hostnames on unrelated TLDs (.top, .xyz, .club) paired with countdown suspension threats are classic credential-harvesting phishing links.",
    },
    {
        "question_id": "q_digital_arrest",
        "category": "DIGITAL_ARREST_TRAI",
        "prompt": "A caller claims to be from FedEx/CBI Customs saying a parcel with illegal items was seized under your Aadhaar and demands you stay on a Skype video call ('Digital Arrest') and transfer security deposit. What is true?",
        "scenario_sample": "FedEx Customs + Skype Video Call + Security Transfer",
        "options": [
            "Indian law enforcement conducts official video-call 'Digital Arrests' via Skype.",
            "This is a scam — police and government agencies never do 'Digital Arrest' or collect bail/escrow via phone transfer.",
            "You should stay on video call until they verify your Aadhaar OTP.",
            "Transferring refundable verification money stops an FIR automatically.",
        ],
        "correct_index": 1,
        "explanation": "There is no legal concept of 'Digital Arrest' in India. Report such impersonation calls at cybercrime.gov.in or dial 1930.",
    },
    {
        "question_id": "q_electricity_cut",
        "category": "ELECTRICITY_UTILITY",
        "prompt": "An SMS states your home electricity will be disconnected tonight at 9:30 PM unless you call a personal mobile number and install AnyDesk to update a Rs. 12 bill. Why is this dangerous?",
        "scenario_sample": "BESCOM disconnection tonight + install AnyDesk",
        "options": [
            "Remote screen-sharing apps like AnyDesk let scammers watch your screen, steal OTPs, and drain bank apps.",
            "Utility boards always require Rs. 12 via personal mobile numbers at night.",
            "AnyDesk is required to generate Bharat BillPay receipts.",
            "Disconnection notices always arrive from personal 10-digit numbers.",
        ],
        "correct_index": 0,
        "explanation": "Never install remote access software (AnyDesk, QuickSupport, TeamViewer) for callers claiming to fix bills or KYC.",
    },
    {
        "question_id": "q_legit_transactional",
        "category": "BENIGN_AWARENESS",
        "prompt": "You receive: 'Rs. 450.00 debited from A/c XX4821 via UPI to Metro Rail. Avl Bal Rs. 24,510. Call official helpline 1800... if unauthorized.' No link or PIN ask is included. How should you treat it?",
        "scenario_sample": "Standard bank debit confirmation with no link or PIN request",
        "options": [
            "Click reply and send your full card number to confirm.",
            "Recognize it as a standard informational bank alert — verify inside your official banking app if you didn't make the payment.",
            "Delete your UPI account immediately.",
            "Forward the SMS to unknown WhatsApp support numbers.",
        ],
        "correct_index": 1,
        "explanation": "Legitimate bank transaction alerts inform you of activity without pressuring you to open external third-party links or share PIN/OTP.",
    },
    {
        "question_id": "q_telegram_task",
        "category": "JOB_INVESTMENT_SCAM",
        "prompt": "A recruiter on Telegram pays you Rs. 150 for liking two videos, then asks you to deposit Rs. 5,000 into a 'VIP merchant task' to unlock Rs. 8,000 commission. What pattern is this?",
        "scenario_sample": "Small initial payout followed by prepaid deposit tasks",
        "options": [
            "Verified corporate payroll onboarding.",
            "Prepaid task scam — scammers pay tiny bait amounts first to steal large prepaid deposits later.",
            "Standard SEBI-registered freelance contract.",
            "Safe affiliate marketing.",
        ],
        "correct_index": 1,
        "explanation": "Prepaid Telegram/WhatsApp task scams build false trust with small payouts and freeze withdrawals once larger sums are deposited.",
    },
    {
        "question_id": "q_otp_safety",
        "category": "BANKING_KYC",
        "prompt": "Someone pretending to be from customer care says 'Tell me the 6-digit OTP that just arrived so I can cancel a fraudulent Rs. 25,000 debit'. What happens if you read that OTP aloud?",
        "scenario_sample": "Caller asking for 6-digit OTP to 'cancel' a transaction",
        "options": [
            "The transaction is safely cancelled.",
            "The fraudster uses that OTP to APPROVE the fraudulent debit or log into your account.",
            "OTPs cannot authorize payments.",
            "Customer care agents require OTPs to reverse transactions.",
        ],
        "correct_index": 1,
        "explanation": "OTPs authorize transactions or logins — nobody needs your OTP to cancel or refund a payment.",
    },
]


def _normalize_report_target(request: ScamReportCreateRequest) -> Tuple[str, Optional[str], str, str]:
    """Return (sanitized_preview, canonical_target, group_key, group_title) safely."""
    if request.target_type == "URL":
        candidate = request.target_value.strip()
        if not (candidate.startswith("http://") or candidate.startswith("https://")):
            candidate = f"https://{candidate}"
        sanitized = sanitize_url_for_threat_intel(candidate).sanitized_url
        canonical: Optional[str] = sanitized
        domain = "unknown-host"
        try:
            norm = URLNormalizer.normalize(candidate, raise_on_error=False)
            if norm.is_valid and norm.canonical_url and norm.components:
                canonical = sanitize_url_for_threat_intel(norm.canonical_url).sanitized_url
                domain = norm.components.ascii_hostname.lower()
            else:
                parsed = urlsplit(sanitized)
                domain = (parsed.hostname or "unknown-host").lower()
        except Exception:
            parsed = urlsplit(sanitized)
            domain = (parsed.hostname or "unknown-host").lower()

        group_key = f"url:{domain}"
        group_title = f"Reported domain: {domain}"
        return sanitized[:500], canonical[:500] if canonical else None, group_key, group_title

    masked_preview = _mask_sensitive_text(request.target_value)
    # Check if message contains a domain/URL to group campaign messages cleanly
    url_match = re.search(r"https?://([^\s/]+)", request.target_value, re.IGNORECASE)
    if url_match:
        host = url_match.group(1).split(":")[0].lower()
        group_key = f"msg:{request.category.lower()}:{host}"
        group_title = f"{request.category.replace('_', ' ').title()} ({host})"
    else:
        group_key = f"msg:{request.category.lower()}"
        title_base, _, _ = CATEGORY_ADVISORIES.get(request.category, CATEGORY_ADVISORIES["OTHER_SCAM"])
        group_title = title_base

    digest = hashlib.sha256(masked_preview.lower().encode("utf-8")).hexdigest()[:16]
    return masked_preview, f"msg_sha256:{digest}", group_key, group_title


def _risk_level_for_count(count: int, has_high_risk_category: bool = True) -> str:
    if count >= 5 or (count >= 3 and has_high_risk_category):
        return "CRITICAL"
    if count >= 2 or has_high_risk_category:
        return "HIGH"
    return "MODERATE"


class CommunityService:
    """Service coordinating user scam reports, grouping, hourly trending feed, and quizzes."""

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()
        self._memory_reports: List[Dict[str, Any]] = []
        self._memory_trending: List[TrendingScamItem] = []
        self._last_refreshed_at: Optional[datetime] = None
        self._source_breakdown: Dict[str, int] = {}
        self._quiz_sessions: Dict[str, Dict[str, Dict[str, Any]]] = {}
        self._question_by_id: Dict[str, Dict[str, Any]] = {
            q["question_id"]: q for q in QUIZ_BANK
        }

    async def submit_report(
        self,
        request: ScamReportCreateRequest,
        *,
        owner_user_id: str,
        repository: Optional[ScanRepository] = None,
    ) -> ScamReportItem:
        preview, canonical, group_key, group_title = _normalize_report_target(request)
        now_iso = datetime.now(timezone.utc).isoformat()
        evidence = {
            "group_key": group_key,
            "group_title": group_title,
            "source": request.source,
        }

        created_id = str(uuid4())
        created_at = now_iso

        if repository is not None and repository.pool is not None:
            saved = await repository.create_scam_report(
                owner_user_id=owner_user_id,
                target_type=request.target_type,
                target_preview=preview,
                canonical_target=canonical,
                category=request.category,
                detected_language=request.detected_language,
                description=_mask_sensitive_text(request.description),
                evidence=evidence,
                linked_scan_id=request.linked_scan_id,
            )
            if saved:
                created_id = saved["id"]
                created_at = saved["created_at"]

        record = {
            "id": created_id,
            "owner_user_id": owner_user_id,
            "target_type": request.target_type,
            "target_preview": preview,
            "canonical_target": canonical,
            "group_key": group_key,
            "category": request.category,
            "detected_language": request.detected_language,
            "description": _mask_sensitive_text(request.description),
            "evidence": evidence,
            "status": "SUBMITTED",
            "source": request.source,
            "created_at": created_at,
        }
        self._memory_reports.insert(0, record)
        if len(self._memory_reports) > 200:
            self._memory_reports = self._memory_reports[:200]

        await self.refresh_trending_feed(repository=repository)

        return ScamReportItem(
            id=created_id,
            target_type=request.target_type,
            target_preview=preview,
            canonical_target=canonical,
            group_key=group_key,
            category=request.category,
            detected_language=request.detected_language,
            description=record["description"],
            status="SUBMITTED",
            source=request.source,
            created_at=created_at,
        )

    async def get_reports_overview(
        self,
        *,
        repository: Optional[ScanRepository] = None,
        limit: int = 50,
    ) -> ReportsOverviewResponse:
        raw_reports: List[Dict[str, Any]] = []
        if repository is not None and repository.pool is not None:
            raw_reports = await repository.list_scam_reports(limit=max(50, limit))
        else:
            raw_reports = list(self._memory_reports[:limit])

        grouped_map: Dict[str, Dict[str, Any]] = {}
        recent_items: List[ScamReportItem] = []

        for row in raw_reports:
            evidence = row.get("evidence") or {}
            group_key = str(row.get("group_key") or evidence.get("group_key") or f"{row['target_type'].lower()}:{row['category'].lower()}")
            group_title = str(evidence.get("group_title") or group_key)
            recent_items.append(
                ScamReportItem(
                    id=str(row["id"]),
                    target_type=row["target_type"],
                    target_preview=row["target_preview"],
                    canonical_target=row.get("canonical_target"),
                    group_key=group_key,
                    category=row["category"],
                    detected_language=row.get("detected_language"),
                    description=row["description"],
                    status=row["status"],
                    source=str(row.get("source") or evidence.get("source") or "web"),
                    created_at=row["created_at"],
                )
            )

            bucket = grouped_map.setdefault(
                group_key,
                {
                    "group_key": group_key,
                    "title": group_title,
                    "target_type": row["target_type"],
                    "category": row["category"],
                    "count": 0,
                    "sample_preview": row["target_preview"],
                    "latest_status": row["status"],
                    "sources": set(),
                    "first_reported_at": row["created_at"],
                    "last_reported_at": row["created_at"],
                },
            )
            bucket["count"] += 1
            bucket["sources"].add(str(row.get("source") or evidence.get("source") or "web"))
            if row["created_at"] < bucket["first_reported_at"]:
                bucket["first_reported_at"] = row["created_at"]
            if row["created_at"] >= bucket["last_reported_at"]:
                bucket["last_reported_at"] = row["created_at"]
                bucket["latest_status"] = row["status"]
                bucket["sample_preview"] = row["target_preview"]

        clusters = [
            GroupedScamCluster(
                group_key=b["group_key"],
                title=b["title"],
                target_type=b["target_type"],
                category=b["category"],
                risk_level=_risk_level_for_count(b["count"]),  # type: ignore[arg-type]
                report_count=b["count"],
                sample_preview=b["sample_preview"],
                latest_status=b["latest_status"],
                sources=sorted(b["sources"]),
                first_reported_at=b["first_reported_at"],
                last_reported_at=b["last_reported_at"],
            )
            for b in grouped_map.values()
        ]
        clusters.sort(key=lambda item: (item.report_count, item.last_reported_at), reverse=True)

        return ReportsOverviewResponse(
            total_reports=len(recent_items),
            total_groups=len(clusters),
            grouped_reports=clusters,
            recent_reports=recent_items[:limit],
        )

    async def list_reports_for_admin(
        self,
        *,
        repository: Optional[ScanRepository] = None,
        limit: int = 100,
    ) -> AdminReportsResponse:
        """Admin-only report moderation queue listing owners and moderation statuses."""
        if repository is not None and repository.pool is not None:
            raw_rows = await repository.list_admin_scam_reports(limit=limit)
        else:
            raw_rows = [
                {
                    "id": str(row["id"]),
                    "owner_user_id": str(row.get("owner_user_id") or "anonymous-demo"),
                    "target_type": row["target_type"],
                    "target_preview": row["target_preview"],
                    "canonical_target": row.get("canonical_target"),
                    "group_key": str(row.get("group_key") or "other"),
                    "category": row["category"],
                    "description": row["description"],
                    "status": row["status"],
                    "source": str(row.get("source") or "web"),
                    "created_at": row["created_at"],
                }
                for row in self._memory_reports[:limit]
            ]

        items = [AdminReportRecord(**row) for row in raw_rows]
        return AdminReportsResponse(total_count=len(items), items=items)

    async def update_report_status(
        self,
        *,
        report_id: str,
        status: str,
        moderation_note: Optional[str] = None,
        repository: Optional[ScanRepository] = None,
    ) -> Optional[AdminReportRecord]:
        """Update moderation status on a scam report across Supabase and memory."""
        updated_row: Optional[Dict[str, Any]] = None
        if repository is not None and repository.pool is not None:
            updated_row = await repository.update_scam_report_status(
                report_id=report_id,
                status=status,
                moderation_note=moderation_note,
            )

        for mem_row in self._memory_reports:
            if str(mem_row["id"]) == str(report_id):
                mem_row["status"] = status
                if moderation_note:
                    mem_row.setdefault("evidence", {})["moderation_note"] = moderation_note
                if updated_row is None:
                    updated_row = {
                        "id": str(mem_row["id"]),
                        "owner_user_id": str(mem_row.get("owner_user_id") or "anonymous-demo"),
                        "target_type": mem_row["target_type"],
                        "target_preview": mem_row["target_preview"],
                        "canonical_target": mem_row.get("canonical_target"),
                        "group_key": str(mem_row.get("group_key") or "other"),
                        "category": mem_row["category"],
                        "description": mem_row["description"],
                        "status": mem_row["status"],
                        "source": str(mem_row.get("source") or "web"),
                        "created_at": mem_row["created_at"],
                    }
                break

        if updated_row is None:
            return None

        await self.refresh_trending_feed(repository=repository)
        return AdminReportRecord(**updated_row)

    async def refresh_trending_feed(
        self,
        *,
        repository: Optional[ScanRepository] = None,
        feed_store: Optional[Any] = None,
    ) -> TrendingFeedResponse:
        """Aggregate real community reports and active feed threat clusters into trending_scams."""
        now = datetime.now(timezone.utc)
        reports_overview = await self.get_reports_overview(repository=repository, limit=100)

        generated_items: Dict[str, Tuple[TrendingScamItem, datetime, datetime]] = {}
        user_cluster_count = 0
        feed_cluster_count = 0

        for cluster in reports_overview.grouped_reports:
            user_cluster_count += 1
            _, advisory_en, advisory_te = CATEGORY_ADVISORIES.get(
                cluster.category, CATEGORY_ADVISORIES["OTHER_SCAM"]
            )
            slug = f"report-{hashlib.sha1(cluster.group_key.encode('utf-8')).hexdigest()[:12]}"
            first_dt = datetime.fromisoformat(cluster.first_reported_at.replace("Z", "+00:00"))
            last_dt = datetime.fromisoformat(cluster.last_reported_at.replace("Z", "+00:00"))
            item = TrendingScamItem(
                slug=slug,
                title=cluster.title,
                category=cluster.category,
                target_type=cluster.target_type,
                primary_language="MIXED",
                risk_level=cluster.risk_level,
                sample_pattern=cluster.sample_preview,
                report_count=cluster.report_count,
                advisory_en=advisory_en,
                advisory_te=advisory_te,
                evidence_summary={
                    "source": "USER_REPORTS",
                    "group_key": cluster.group_key,
                    "report_sources": cluster.sources,
                },
                first_seen_at=first_dt.isoformat(),
                last_seen_at=last_dt.isoformat(),
            )
            generated_items[slug] = (item, first_dt, last_dt)

        # Incorporate top active domains from live OpenPhish/URLhaus community snapshots when loaded
        if feed_store is not None and hasattr(feed_store, "_snapshots"):
            domain_counts: Counter[str] = Counter()
            sample_by_domain: Dict[str, str] = {}
            for snap in getattr(feed_store, "_snapshots", {}).values():
                urls = getattr(snap, "exact_urls", ()) or ()
                for u in list(urls)[:250]:
                    try:
                        host = (urlsplit(u).hostname or "").lower()
                        if host:
                            domain_counts[host] += 1
                            sample_by_domain.setdefault(host, sanitize_url_for_threat_intel(u).sanitized_url)
                    except Exception:
                        continue
            for host, cnt in domain_counts.most_common(5):
                feed_cluster_count += 1
                slug = f"feed-{hashlib.sha1(host.encode('utf-8')).hexdigest()[:12]}"
                title, advisory_en, advisory_te = CATEGORY_ADVISORIES["PHISHING_LINK"]
                item = TrendingScamItem(
                    slug=slug,
                    title=f"{title}: {host}",
                    category="PHISHING_LINK",
                    target_type="URL",
                    primary_language="ENGLISH",
                    risk_level="CRITICAL" if cnt >= 3 else "HIGH",
                    sample_pattern=sample_by_domain.get(host, f"https://{host}/"),
                    report_count=cnt,
                    advisory_en=advisory_en,
                    advisory_te=advisory_te,
                    evidence_summary={
                        "source": "COMMUNITY_THREAT_FEEDS",
                        "domain": host,
                        "active_indicators": cnt,
                    },
                    first_seen_at=now.isoformat(),
                    last_seen_at=now.isoformat(),
                )
                generated_items[slug] = (item, now, now)

        if repository is not None and repository.pool is not None:
            for slug, (item, first_dt, last_dt) in generated_items.items():
                await repository.upsert_trending_scam(
                    slug=slug,
                    title=item.title,
                    category=item.category,
                    target_type=item.target_type,
                    primary_language=item.primary_language,
                    risk_level=item.risk_level,
                    sample_pattern=item.sample_pattern,
                    report_count=item.report_count,
                    advisory_en=item.advisory_en,
                    advisory_te=item.advisory_te,
                    evidence_summary=item.evidence_summary,
                    first_seen_at=first_dt,
                    last_seen_at=last_dt,
                )

            db_items = await repository.list_trending_scams(limit=20)
            self._memory_trending = [TrendingScamItem(**row) for row in db_items]
        else:
            sorted_items = [pair[0] for pair in generated_items.values()]
            sorted_items.sort(key=lambda it: (it.report_count, it.last_seen_at), reverse=True)
            self._memory_trending = sorted_items[:20]

        self._last_refreshed_at = now
        self._source_breakdown = {
            "user_report_clusters": user_cluster_count,
            "feed_threat_clusters": feed_cluster_count,
        }
        return await self.get_trending_feed(repository=repository, feed_store=feed_store, skip_auto_refresh=True)

    async def get_trending_feed(
        self,
        *,
        repository: Optional[ScanRepository] = None,
        feed_store: Optional[Any] = None,
        skip_auto_refresh: bool = False,
    ) -> TrendingFeedResponse:
        now = datetime.now(timezone.utc)
        interval = int(self.settings.TRENDING_FEED_REFRESH_SECONDS)
        if not skip_auto_refresh and (
            self._last_refreshed_at is None
            or (now - self._last_refreshed_at).total_seconds() >= interval
        ):
            return await self.refresh_trending_feed(repository=repository, feed_store=feed_store)

        if repository is not None and repository.pool is not None and not self._memory_trending:
            db_rows = await repository.list_trending_scams(limit=20)
            items = [TrendingScamItem(**row) for row in db_rows]
        else:
            items = list(self._memory_trending)

        refreshed_at = self._last_refreshed_at or now
        next_refresh = refreshed_at + timedelta(seconds=interval)

        return TrendingFeedResponse(
            items=items,
            total_count=len(items),
            last_refreshed_at=refreshed_at.isoformat(),
            next_refresh_at=next_refresh.isoformat(),
            refresh_interval_seconds=interval,
            source_breakdown=dict(self._source_breakdown),
        )

    def create_quiz_session(self, *, seed: Optional[int] = None) -> QuizSessionResponse:
        """Create a 5-question cybersecurity & Indian scam awareness quiz."""
        rng = random.Random(seed)
        selected = rng.sample(QUIZ_BANK, 5)
        quiz_id = str(uuid4())
        self._quiz_sessions[quiz_id] = {q["question_id"]: q for q in selected}
        if len(self._quiz_sessions) > 500:
            oldest_key = next(iter(self._quiz_sessions))
            del self._quiz_sessions[oldest_key]

        questions_out = [
            QuizQuestionOut(
                question_id=q["question_id"],
                category=q["category"],
                prompt=q["prompt"],
                scenario_sample=q.get("scenario_sample"),
                options=list(q["options"]),
            )
            for q in selected
        ]
        return QuizSessionResponse(quiz_id=quiz_id, total_questions=5, questions=questions_out)

    def grade_quiz(self, request: QuizSubmissionRequest) -> QuizSubmissionResponse:
        """Grade a 5-question quiz submission server-side with explanations."""
        session_map = self._quiz_sessions.get(request.quiz_id or "", self._question_by_id)
        feedback: List[QuizQuestionFeedback] = []
        score = 0

        for ans in request.answers:
            question = session_map.get(ans.question_id) or self._question_by_id.get(ans.question_id)
            if not question:
                raise ValueError(f"Unknown quiz question_id: {ans.question_id}")
            correct_idx = int(question["correct_index"])
            is_correct = ans.selected_index == correct_idx
            if is_correct:
                score += 1
            options = question["options"]
            feedback.append(
                QuizQuestionFeedback(
                    question_id=ans.question_id,
                    prompt=question["prompt"],
                    selected_index=ans.selected_index,
                    correct_index=correct_idx,
                    selected_option=options[ans.selected_index],
                    correct_option=options[correct_idx],
                    is_correct=is_correct,
                    explanation=question["explanation"],
                )
            )

        percentage = round((score / 5) * 100)
        if score == 5:
            band = "EXPERT"
            summary = "Excellent scam awareness! You spotted every social-engineering and URL red flag."
        elif score >= 4:
            band = "AWARE"
            summary = "Strong awareness! Review the single missed scenario to stay completely protected."
        elif score >= 2:
            band = "NEEDS_PRACTICE"
            summary = "Moderate awareness — review UPI PIN, KYC URL, and Digital Arrest red flags below."
        else:
            band = "HIGH_RISK"
            summary = "High susceptibility to phishing/UPI tricks — carefully study all 5 explanations below."

        return QuizSubmissionResponse(
            quiz_id=request.quiz_id,
            score=score,
            total_questions=5,
            percentage=percentage,
            readiness_band=band,  # type: ignore[arg-type]
            summary=summary,
            feedback=feedback,
        )


class TrendingFeedScheduler:
    """Hourly background scheduler refreshing trending_scams cleanly."""

    def __init__(
        self,
        community_service: CommunityService,
        database_manager: Any,
        threat_intel: Any,
        settings: Settings,
    ) -> None:
        self.community_service = community_service
        self.database_manager = database_manager
        self.threat_intel = threat_intel
        self.settings = settings
        self._task: Optional[asyncio.Task[None]] = None
        self._stop_event = asyncio.Event()

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._run_loop(), name="trending-scam-hourly-scheduler")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _run_loop(self) -> None:
        interval = max(60, int(self.settings.TRENDING_FEED_REFRESH_SECONDS))
        while not self._stop_event.is_set():
            try:
                repo = ScanRepository(self.database_manager) if self.database_manager is not None else None
                feed_store = getattr(self.threat_intel, "feed_store", None)
                await self.community_service.refresh_trending_feed(
                    repository=repo,
                    feed_store=feed_store,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Hourly trending scam refresh failed cleanly: %s", type(exc).__name__)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=interval)
            except asyncio.TimeoutError:
                continue
