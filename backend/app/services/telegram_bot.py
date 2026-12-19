"""R3 Telegram Bot Integration for ScamShield AI.

Gives Telegram users the exact same URL & message checks as the ScamShield web app
plus /trending, /report, and an interactive 5-question /quiz flow.

Supports both:
- Webhook updates (`POST /api/v1/telegram/webhook`)
- Standalone long-polling daemon (`python -m app.services.telegram_bot` from backend/)
"""

import asyncio
import logging
import re
from typing import Any, Dict, List, Optional, Tuple
import httpx

from app.core.config import Settings, get_settings
from app.core.errors import SSRFRejectedException
from app.db.connection import DatabaseManager
from app.db.repository import ScanRepository
from app.schemas.community import (
    QuizAnswerItem,
    QuizSessionResponse,
    QuizSubmissionRequest,
    ScamReportCreateRequest,
)
from app.schemas.message_scan import MessageScanRequest
from app.schemas.url_scan import URLScanRequest
from app.services.community_service import CommunityService
from app.services.inspection_orchestrator import InspectionOrchestrator
from app.services.threat_intel.aggregator import ThreatIntelAggregator
from app.services.threat_intel.base import is_valid_credential_value
from app.services.url_normalizer import URLNormalizationError

logger = logging.getLogger("scamshield.telegram")

_URL_ONLY_RE = re.compile(r"^(?:https?://)?[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?::\d+)?(?:/\S*)?$")
_QUIZ_OPTION_LABELS = ("A", "B", "C", "D")


def _infer_report_category(text: str) -> str:
    lower = text.lower()
    if any(k in lower for k in ("upi", "phonepe", "gpay", "paytm", "bhim", "qr", "pin")):
        return "UPI_FRAUD"
    if any(k in lower for k in ("kyc", "yono", "sbi", "hdfc", "icici", "pan", "aadhaar", "bank")):
        return "BANKING_KYC"
    if any(k in lower for k in ("electricity", "bescom", "msedcl", "power cut", "meter")):
        return "ELECTRICITY_UTILITY"
    if any(k in lower for k in ("digital arrest", "trai", "cbi", "fedex", "customs", "police")):
        return "DIGITAL_ARREST_TRAI"
    if any(k in lower for k in ("task", "telegram", "part-time", "job", "stock", "investment")):
        return "JOB_INVESTMENT_SCAM"
    if any(k in lower for k in ("pm kisan", "ration", "subsidy", "refund", "income tax")):
        return "GOV_SUBSIDY_SCAM"
    if text.strip().startswith(("http://", "https://")):
        return "PHISHING_LINK"
    return "OTHER_SCAM"


def _looks_like_single_url(text: str) -> bool:
    stripped = text.strip()
    if not stripped or " " in stripped:
        return False
    return stripped.startswith(("http://", "https://")) or bool(_URL_ONLY_RE.match(stripped))


class TelegramBotService:
    """Stateless command router + bounded in-memory per-chat 5-question quiz session tracker."""

    SUPPORTED_COMMANDS: List[str] = [
        "/start",
        "/help",
        "/check <url or message>",
        "/report <url or message>",
        "/trending",
        "/quiz",
    ]

    def __init__(
        self,
        *,
        settings: Optional[Settings] = None,
        orchestrator: Optional[InspectionOrchestrator] = None,
        community_service: Optional[CommunityService] = None,
        repository: Optional[ScanRepository] = None,
        feed_store: Optional[Any] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.orchestrator = orchestrator or InspectionOrchestrator(settings=self.settings)
        self.community_service = community_service or CommunityService(settings=self.settings)
        self.repository = repository
        self.feed_store = feed_store
        # chat_id -> {"session": QuizSessionResponse, "index": int, "answers": List[QuizAnswerItem]}
        self._active_quizzes: Dict[str, Dict[str, Any]] = {}

    @property
    def is_configured(self) -> bool:
        return is_valid_credential_value(self.settings.TELEGRAM_BOT_TOKEN)

    def _build_api_url(self, method: str) -> str:
        token = (self.settings.TELEGRAM_BOT_TOKEN or "").strip()
        base = self.settings.TELEGRAM_API_BASE_URL.rstrip("/")
        return f"{base}/bot{token}/{method}"

    async def send_telegram_reply(
        self,
        chat_id: int | str,
        text: str,
        *,
        reply_markup: Optional[Dict[str, Any]] = None,
        client: Optional[httpx.AsyncClient] = None,
    ) -> bool:
        """Deliver a reply message to Telegram Bot API without logging credentials."""
        if not self.is_configured:
            return False
        payload: Dict[str, Any] = {"chat_id": chat_id, "text": text[:4096]}
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup

        url = self._build_api_url("sendMessage")
        try:
            if client is not None:
                resp = await client.post(url, json=payload, timeout=10.0)
            else:
                async with httpx.AsyncClient(timeout=10.0) as local_client:
                    resp = await local_client.post(url, json=payload)
            if resp.status_code != 200:
                logger.warning("Telegram sendMessage returned HTTP %s", resp.status_code)
                return False
            return True
        except Exception as exc:
            logger.warning("Telegram sendMessage failed cleanly: %s", type(exc).__name__)
            return False

    def _format_quiz_question(
        self, session: QuizSessionResponse, q_index: int
    ) -> Tuple[str, Dict[str, Any]]:
        q = session.questions[q_index]
        lines = [
            f"ScamShield Awareness Quiz ({q_index + 1}/{session.total_questions})",
            f"Category: {q.category}",
            "",
            q.prompt,
            "",
        ]
        buttons = []
        for idx, option in enumerate(q.options):
            label = _QUIZ_OPTION_LABELS[idx]
            lines.append(f"{label}. {option}")
            buttons.append(
                [
                    {
                        "text": f"{label}. {option[:36]}{'...' if len(option) > 36 else ''}",
                        "callback_data": f"quiz:{session.quiz_id}:{q_index}:{idx}",
                    }
                ]
            )
        lines.append("\nTap a button below or reply A / B / C / D.")
        return "\n".join(lines), {"inline_keyboard": buttons}

    async def _handle_quiz_answer(
        self, chat_key: str, selected_idx: int
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        state = self._active_quizzes.get(chat_key)
        if not state:
            return "No active quiz found. Send /quiz to start a 5-question awareness quiz.", None

        session: QuizSessionResponse = state["session"]
        q_idx: int = state["index"]
        question = session.questions[q_idx]
        state["answers"].append(
            QuizAnswerItem(question_id=question.question_id, selected_index=selected_idx)
        )
        q_idx += 1
        state["index"] = q_idx

        if q_idx < len(session.questions):
            return self._format_quiz_question(session, q_idx)

        # Complete quiz and grade server-side
        submission = self.community_service.grade_quiz(
            QuizSubmissionRequest(quiz_id=session.quiz_id, answers=state["answers"])
        )
        del self._active_quizzes[chat_key]

        lines = [
            f"Quiz Complete! Score: {submission.score}/{submission.total_questions} ({submission.percentage}%)",
            f"Readiness: {submission.readiness_band}",
            submission.summary,
            "",
            "Review:",
        ]
        for idx, fb in enumerate(submission.feedback, start=1):
            marker = "[OK]" if fb.is_correct else "[X]"
            lines.append(f"{idx}. {marker} Correct: {fb.correct_option}")
            lines.append(f"   {fb.explanation}")
        lines.append("\nSend /quiz to play again.")
        return "\n".join(lines), None

    async def _run_check(self, target_text: str) -> str:
        candidate = target_text.strip()
        if not candidate:
            return "Usage: /check <url or suspicious message>"

        if _looks_like_single_url(candidate):
            url_input = candidate if candidate.startswith(("http://", "https://")) else f"https://{candidate}"
            try:
                res = await self.orchestrator.scan_url(URLScanRequest(url=url_input))
            except SSRFRejectedException as exc:
                return (
                    "Verdict: MALICIOUS (100/100) — BLOCKED SSRF\n"
                    f"Target blocked by Static SSRF Guard: {exc.message}"
                )
            except URLNormalizationError:
                return "Invalid URL format. Send a valid http:// or https:// URL or paste full message text."

            score_txt = f"{res.risk_score}/100" if res.risk_score is not None else "Incomplete"
            ml_txt = (
                f"{res.ml_analysis.prediction} ({round(res.ml_analysis.threat_probability * 100, 1)}%)"
                if res.ml_analysis.threat_probability is not None
                else "Unavailable"
            )
            top_feats = [f.feature for f in (res.ml_analysis.top_contributing_features or [])[:4]]
            intel_summary = ", ".join(
                f"{r.provider_name}: {(r.source_verdict.value if r.source_verdict else r.status.value)}"
                for r in res.threat_intelligence
                if r.status.value != "UNCONFIGURED"
            )
            lines = [
                f"URL Verdict: {res.verdict.value} ({score_txt})",
                f"Target: {res.canonical_url}",
                f"Threat Intel ({res.threat_intel_verdict.value if res.threat_intel_verdict else 'UNKNOWN'}): {intel_summary or 'No active providers'}",
                f"Own ML Model: {ml_txt}",
            ]
            if top_feats:
                lines.append(f"Top Features: {', '.join(top_feats)}")
            if res.reasoning_summary:
                lines.append(f"Summary: {res.reasoning_summary}")
            lines.append(f"Latency: {res.execution_time_ms} ms")
            return "\n".join(lines)

        if len(candidate) < 5:
            return "Message is too short. Send at least 5 characters or a full URL to scan."

        msg_res = await self.orchestrator.scan_message(MessageScanRequest(message_text=candidate))
        score_txt = f"{msg_res.risk_score}/100" if msg_res.risk_score is not None else "Incomplete"
        ml_txt = (
            f"{msg_res.ml_analysis.prediction} ({round(msg_res.ml_analysis.threat_probability * 100, 1)}%)"
            if msg_res.ml_analysis.threat_probability is not None
            else "Unavailable"
        )
        ngrams = msg_res.ml_analysis.top_contributing_ngrams or []
        lines = [
            f"Message Verdict: {msg_res.verdict.value} ({score_txt})",
            f"Language: {msg_res.detected_language}",
            f"Extracted Links: {len(msg_res.extracted_urls)}",
            f"Own Message ML: {ml_txt}",
        ]
        if ngrams:
            lines.append(f"Top Indicators: {', '.join(ngrams[:5])}")
        if msg_res.reasoning_summary:
            lines.append(f"Summary: {msg_res.reasoning_summary}")
        lines.append(f"Guidance: {msg_res.user_guidance.english}")
        lines.append(f"Latency: {msg_res.execution_time_ms} ms")
        return "\n".join(lines)

    async def handle_update(
        self, update: Dict[str, Any]
    ) -> Optional[Tuple[int | str, str, Optional[Dict[str, Any]]]]:
        """Process one Telegram Update and return (chat_id, reply_text, reply_markup) if applicable."""
        if "callback_query" in update and isinstance(update["callback_query"], dict):
            cb = update["callback_query"]
            data = str(cb.get("data") or "")
            msg = cb.get("message") or {}
            chat_id = (msg.get("chat") or {}).get("id")
            if chat_id is None:
                return None
            if data.startswith("quiz:"):
                parts = data.split(":")
                if len(parts) == 4:
                    selected_idx = int(parts[3])
                    reply_text, markup = await self._handle_quiz_answer(str(chat_id), selected_idx)
                    return chat_id, reply_text, markup
            return None

        msg = update.get("message") or update.get("edited_message")
        if not isinstance(msg, dict):
            return None
        chat_id = (msg.get("chat") or {}).get("id")
        raw_text = str(msg.get("text") or "").strip()
        if chat_id is None or not raw_text:
            return None

        chat_key = str(chat_id)
        lower = raw_text.lower()

        if lower in {"/start", "/help"}:
            help_text = (
                "ScamShield AI Guard Bot\n"
                "Send any suspicious link or SMS/WhatsApp message directly to scan it in < 3s.\n\n"
                "Commands:\n"
                "/check <url or message> — Check URL reputation, ML & Indian scam intent\n"
                "/report <url or message> — Report & group a scam into community intelligence\n"
                "/trending — View top hourly trending scams\n"
                "/quiz — Take a 5-question scam awareness quiz"
            )
            return chat_id, help_text, None

        if lower == "/trending":
            feed = await self.community_service.get_trending_feed(
                repository=self.repository, feed_store=self.feed_store
            )
            if not feed.items:
                return (
                    chat_id,
                    "No trending scam alerts recorded yet. Report scams via /report <text>.",
                    None,
                )
            lines = [
                f"Top Hourly Trending Scams (Refreshed {feed.last_refreshed_at[:16]}Z):",
                "",
            ]
            for idx, item in enumerate(feed.items[:5], start=1):
                lines.append(
                    f"{idx}. [{item.risk_level}] {item.title} ({item.report_count} report/s)"
                )
                lines.append(f"   Tip: {item.advisory_en}")
            return chat_id, "\n".join(lines), None

        if lower == "/quiz":
            session = self.community_service.create_quiz_session()
            self._active_quizzes[chat_key] = {
                "session": session,
                "index": 0,
                "answers": [],
            }
            text_out, markup = self._format_quiz_question(session, 0)
            return chat_id, text_out, markup

        # Support A/B/C/D or 1/2/3/4 answers during active quiz
        if chat_key in self._active_quizzes and raw_text.strip().upper() in {"A", "B", "C", "D", "1", "2", "3", "4"}:
            mapped = {"A": 0, "1": 0, "B": 1, "2": 1, "C": 2, "3": 2, "D": 3, "4": 3}[raw_text.strip().upper()]
            text_out, markup = await self._handle_quiz_answer(chat_key, mapped)
            return chat_id, text_out, markup

        if lower.startswith("/report"):
            payload_text = raw_text[len("/report") :].strip()
            if len(payload_text) < 4:
                return chat_id, "Usage: /report <suspicious URL or message>", None
            is_url = _looks_like_single_url(payload_text)
            category = _infer_report_category(payload_text)
            report = await self.community_service.submit_report(
                ScamReportCreateRequest(
                    target_type="URL" if is_url else "MESSAGE",
                    target_value=payload_text,
                    category=category,  # type: ignore[arg-type]
                    description="Submitted via ScamShield Telegram Bot",
                    source="telegram",
                ),
                owner_user_id=f"telegram:{chat_key}",
                repository=self.repository,
            )
            overview = await self.community_service.get_reports_overview(repository=self.repository)
            cluster_count = next(
                (g.report_count for g in overview.grouped_reports if g.group_key == report.group_key),
                1,
            )
            return (
                chat_id,
                (
                    f"Report recorded cleanly!\n"
                    f"Category: {report.category}\n"
                    f"Cluster: {report.group_key} ({cluster_count} total report(s) grouped)\n"
                    f"Preview: {report.target_preview}"
                ),
                None,
            )

        if lower.startswith("/check"):
            target = raw_text[len("/check") :].strip()
            reply = await self._run_check(target)
            return chat_id, reply, None

        # Any free-form URL or message gets the exact same scan checks
        reply = await self._run_check(raw_text)
        return chat_id, reply, None


class TelegramPollingScheduler:
    """In-process background polling loop attaching @Bot to FastAPI lifespan cleanly."""

    def __init__(
        self,
        bot_service: TelegramBotService,
        settings: Settings,
    ) -> None:
        self.bot_service = bot_service
        self.settings = settings
        self._task: Optional[asyncio.Task[None]] = None
        self._stop_event = asyncio.Event()

    def start(self) -> None:
        if (
            self.bot_service.is_configured
            and not self.settings.is_testing
            and (self._task is None or self._task.done())
        ):
            self._stop_event.clear()
            self._task = asyncio.create_task(self._poll_loop(), name="telegram-bot-polling")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _poll_loop(self) -> None:
        offset = 0
        timeout_s = max(5, min(30, int(self.settings.TELEGRAM_POLL_TIMEOUT_SECONDS)))
        logger.info("Telegram Bot long-polling listener started cleanly.")
        async with httpx.AsyncClient(timeout=timeout_s + 10) as client:
            while not self._stop_event.is_set():
                try:
                    resp = await client.get(
                        self.bot_service._build_api_url("getUpdates"),
                        params={"offset": offset, "timeout": timeout_s},
                    )
                    if resp.status_code != 200:
                        logger.warning("Telegram getUpdates HTTP %s", resp.status_code)
                        await asyncio.sleep(5)
                        continue
                    data = resp.json()
                    for upd in data.get("result", []):
                        offset = max(offset, int(upd["update_id"]) + 1)
                        handled = await self.bot_service.handle_update(upd)
                        if handled:
                            chat_id, reply_text, markup = handled
                            await self.bot_service.send_telegram_reply(
                                chat_id, reply_text, reply_markup=markup, client=client
                            )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning("Telegram polling iteration failed cleanly: %s", type(exc).__name__)
                    await asyncio.sleep(4)


async def run_polling() -> None:
    """Run continuous Telegram long-polling loop when TELEGRAM_BOT_TOKEN is configured."""
    settings = get_settings()
    if not is_valid_credential_value(settings.TELEGRAM_BOT_TOKEN):
        raise SystemExit("TELEGRAM_BOT_TOKEN is not configured in backend/.env.")

    db = DatabaseManager(settings)
    await db.start()
    repo = ScanRepository(db)
    aggregator = ThreatIntelAggregator(settings=settings, repository=repo)
    await aggregator.feed_store.refresh_all()
    community = CommunityService(settings=settings)
    await community.refresh_trending_feed(repository=repo, feed_store=aggregator.feed_store)
    orchestrator = InspectionOrchestrator(threat_intel=aggregator, settings=settings, repository=repo)
    bot = TelegramBotService(
        settings=settings,
        orchestrator=orchestrator,
        community_service=community,
        repository=repo,
        feed_store=aggregator.feed_store,
    )

    offset = 0
    logger.info("Starting ScamShield Telegram Bot long-polling listener...")
    try:
        async with httpx.AsyncClient(timeout=settings.TELEGRAM_POLL_TIMEOUT_SECONDS + 10) as client:
            while True:
                try:
                    resp = await client.get(
                        bot._build_api_url("getUpdates"),
                        params={"offset": offset, "timeout": settings.TELEGRAM_POLL_TIMEOUT_SECONDS},
                    )
                    if resp.status_code != 200:
                        logger.warning("Telegram getUpdates returned HTTP %s", resp.status_code)
                        await asyncio.sleep(3)
                        continue
                    data = resp.json()
                    for upd in data.get("result", []):
                        offset = max(offset, int(upd["update_id"]) + 1)
                        handled = await bot.handle_update(upd)
                        if handled:
                            chat_id, reply_text, markup = handled
                            await bot.send_telegram_reply(
                                chat_id, reply_text, reply_markup=markup, client=client
                            )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning("Telegram polling error: %s", type(exc).__name__)
                    await asyncio.sleep(3)
    finally:
        await db.stop()


if __name__ == "__main__":
    asyncio.run(run_polling())
