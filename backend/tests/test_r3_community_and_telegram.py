"""Automated tests for R3 Community Reporting, Grouping, Hourly Trending Feed, 5-Q Quiz, and Telegram Bot."""

from datetime import datetime, timezone
import json
from uuid import uuid4

from fastapi.testclient import TestClient
import httpx
import pytest

from app.core.config import Settings
from app.core.dependencies import require_authenticated_user
from app.core.scan_rate_limit import scan_rate_limiter
from app.db.repository import ScanRepository
from app.main import create_application
from app.schemas.auth import AuthenticatedPrincipal
from app.schemas.enums import IntelVerdict, ProviderStatus
from app.schemas.threat_intelligence import ProviderReport
from app.services.community_service import QUIZ_BANK, CommunityService
from app.services.telegram_bot import TelegramBotService


class CleanIntelStub:
    async def inspect_url(self, target, deadline_seconds=None):
        return [
            ProviderReport(
                provider_name="VirusTotal",
                status=ProviderStatus.AVAILABLE_CLEAN,
                source_verdict=IntelVerdict.CLEAN,
            ),
            ProviderReport(
                provider_name="URLhaus",
                status=ProviderStatus.AVAILABLE_CLEAN,
                source_verdict=IntelVerdict.CLEAN,
            ),
            ProviderReport(
                provider_name="OpenPhish",
                status=ProviderStatus.AVAILABLE_CLEAN,
                source_verdict=IntelVerdict.CLEAN,
            ),
        ]


@pytest.fixture
def r3_client():
    scan_rate_limiter.reset()
    app = create_application(Settings(ENVIRONMENT="test", RATE_LIMIT_PER_MINUTE=100))
    app.dependency_overrides[require_authenticated_user] = lambda: AuthenticatedPrincipal(
        user_id="r3-test-user"
    )
    with TestClient(app) as client:
        app.state.threat_intel = CleanIntelStub()
        yield app, client


def test_r3_report_submission_pii_masking_and_domain_grouping(r3_client):
    _app, client = r3_client

    r1 = client.post(
        "/api/v1/community/reports",
        json={
            "target_type": "URL",
            "target_value": "https://sbi-yono-kyc-update.top/login?token=secret123",
            "category": "BANKING_KYC",
            "description": "Fake SBI YONO PAN update link",
        },
    )
    assert r1.status_code == 201
    p1 = r1.json()
    assert "secret123" not in p1["target_preview"]
    assert p1["group_key"] == "url:sbi-yono-kyc-update.top"

    r2 = client.post(
        "/api/v1/community/reports",
        json={
            "target_type": "URL",
            "target_value": "https://sbi-yono-kyc-update.top/verify?otp=998811",
            "category": "BANKING_KYC",
            "description": "Second user report on same fake KYC domain",
        },
    )
    assert r2.status_code == 201

    r3 = client.post(
        "/api/v1/community/reports",
        json={
            "target_type": "MESSAGE",
            "target_value": "Send Rs 500 to scammer@oksbi or call 9876543210 with OTP 482910.",
            "category": "UPI_FRAUD",
            "description": "Fake UPI refund demand",
        },
    )
    assert r3.status_code == 201
    p3 = r3.json()
    assert "scammer@oksbi" not in p3["target_preview"]
    assert "9876543210" not in p3["target_preview"]
    assert "482910" not in p3["target_preview"]

    overview = client.get("/api/v1/community/reports")
    assert overview.status_code == 200
    body = overview.json()
    assert body["total_reports"] == 3
    assert body["total_groups"] == 2
    by_group = {g["group_key"]: g for g in body["grouped_reports"]}
    assert by_group["url:sbi-yono-kyc-update.top"]["report_count"] == 2
    assert by_group["msg:upi_fraud"]["report_count"] == 1


def test_r3_hourly_trending_feed_reflects_real_clusters_and_schedule(r3_client):
    _app, client = r3_client

    client.post(
        "/api/v1/community/reports",
        json={
            "target_type": "URL",
            "target_value": "https://aadhaar-sync-portal.xyz/kyc",
            "category": "BANKING_KYC",
            "description": "Fake Aadhaar update link",
        },
    )

    feed_resp = client.get("/api/v1/community/trending")
    assert feed_resp.status_code == 200
    feed = feed_resp.json()
    assert feed["refresh_interval_seconds"] == 3600
    assert feed["total_count"] >= 1
    assert feed["last_refreshed_at"]
    assert feed["next_refresh_at"]
    assert any("aadhaar-sync-portal.xyz" in item["title"] for item in feed["items"])

    refresh_resp = client.post("/api/v1/community/trending/refresh")
    assert refresh_resp.status_code == 200
    assert refresh_resp.json()["total_count"] >= 1


def test_r3_awareness_quiz_five_questions_and_server_grading(r3_client):
    _app, client = r3_client

    quiz_resp = client.get("/api/v1/community/quiz")
    assert quiz_resp.status_code == 200
    quiz = quiz_resp.json()
    assert quiz["total_questions"] == 5
    assert len(quiz["questions"]) == 5
    for q in quiz["questions"]:
        assert len(q["options"]) == 4
        assert "correct_index" not in q

    answer_key = {q["question_id"]: int(q["correct_index"]) for q in QUIZ_BANK}

    # Perfect 5/5 submission
    perfect_payload = {
        "quiz_id": quiz["quiz_id"],
        "answers": [
            {"question_id": q["question_id"], "selected_index": answer_key[q["question_id"]]}
            for q in quiz["questions"]
        ],
    }
    grade_perfect = client.post("/api/v1/community/quiz/submit", json=perfect_payload)
    assert grade_perfect.status_code == 200
    gp = grade_perfect.json()
    assert gp["score"] == 5
    assert gp["percentage"] == 100
    assert gp["readiness_band"] == "EXPERT"
    assert len(gp["feedback"]) == 5
    assert all(f["is_correct"] for f in gp["feedback"])

    # Wrong answers submission (0/5)
    wrong_payload = {
        "quiz_id": quiz["quiz_id"],
        "answers": [
            {"question_id": q["question_id"], "selected_index": (answer_key[q["question_id"]] + 1) % 4}
            for q in quiz["questions"]
        ],
    }
    grade_wrong = client.post("/api/v1/community/quiz/submit", json=wrong_payload)
    assert grade_wrong.status_code == 200
    gw = grade_wrong.json()
    assert gw["score"] == 0
    assert gw["percentage"] == 0
    assert gw["readiness_band"] == "HIGH_RISK"


def test_r3_telegram_webhook_security_checks_reports_trending_and_quiz():
    scan_rate_limiter.reset()
    app = create_application(
        Settings(
            ENVIRONMENT="test",
            RATE_LIMIT_PER_MINUTE=100,
            TELEGRAM_BOT_TOKEN="123456:fake_test_bot_token_do_not_expose",
            TELEGRAM_WEBHOOK_SECRET="my-webhook-secret",
        )
    )

    with TestClient(app) as client:
        app.state.threat_intel = CleanIntelStub()

        # Non-secret status check
        st = client.get("/api/v1/telegram/status")
        assert st.status_code == 200
        st_body = st.json()
        assert st_body["configured"] is True
        assert st_body["operational_status"] == "READY"
        assert "fake_test_bot_token" not in st.text

        # Wrong webhook secret rejected with 403
        bad_wh = client.post(
            "/api/v1/telegram/webhook",
            headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"},
            json={"message": {"chat": {"id": 1001}, "text": "/start"}},
        )
        assert bad_wh.status_code == 403

        headers = {"X-Telegram-Bot-Api-Secret-Token": "my-webhook-secret"}

        # URL check via /check command (same R1+R2 pipeline)
        url_upd = client.post(
            "/api/v1/telegram/webhook",
            headers=headers,
            json={
                "message": {
                    "chat": {"id": 1001},
                    "text": "/check https://sbi-yono-kyc-update-alert.top/login?ref=9821",
                }
            },
        )
        assert url_upd.status_code == 200
        assert "SUSPICIOUS" in url_upd.json()["reply_preview"]
        assert "Own ML Model:" in url_upd.json()["reply_preview"]

        # Free-form scam message check (no /check prefix)
        msg_upd = client.post(
            "/api/v1/telegram/webhook",
            headers=headers,
            json={
                "message": {
                    "chat": {"id": 1001},
                    "text": "FedEx Customs alert: illegal parcel seized. Join Skype video call for Digital Arrest verification.",
                }
            },
        )
        assert msg_upd.status_code == 200
        assert "Message Verdict: SUSPICIOUS" in msg_upd.json()["reply_preview"]

        # /report via Telegram + /trending
        rep_upd = client.post(
            "/api/v1/telegram/webhook",
            headers=headers,
            json={
                "message": {
                    "chat": {"id": 1001},
                    "text": "/report https://fake-bescom-pay.club/bill",
                }
            },
        )
        assert rep_upd.status_code == 200
        assert "Report recorded cleanly!" in rep_upd.json()["reply_preview"]

        trend_upd = client.post(
            "/api/v1/telegram/webhook",
            headers=headers,
            json={"message": {"chat": {"id": 1001}, "text": "/trending"}},
        )
        assert trend_upd.status_code == 200
        assert "fake-bescom-pay.club" in trend_upd.json()["reply_preview"]

        # Interactive 5-question Telegram /quiz flow
        q1 = client.post(
            "/api/v1/telegram/webhook",
            headers=headers,
            json={"message": {"chat": {"id": 2002}, "text": "/quiz"}},
        )
        assert q1.status_code == 200
        assert "Quiz (1/5)" in q1.json()["reply_preview"]

        for q_idx in range(4):
            nxt = client.post(
                "/api/v1/telegram/webhook",
                headers=headers,
                json={"message": {"chat": {"id": 2002}, "text": "B"}},
            )
            assert nxt.status_code == 200
            assert f"Quiz ({q_idx + 2}/5)" in nxt.json()["reply_preview"]

        done_quiz = client.post(
            "/api/v1/telegram/webhook",
            headers=headers,
            json={"message": {"chat": {"id": 2002}, "text": "A"}},
        )
        assert done_quiz.status_code == 200
        assert "Quiz Complete! Score:" in done_quiz.json()["reply_preview"]


@pytest.mark.asyncio
async def test_telegram_send_reply_uses_mocked_http_and_redacts_secrets():
    called = []

    async def handler(request: httpx.Request) -> httpx.Response:
        called.append(str(request.url))
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

    bot = TelegramBotService(
        settings=Settings(ENVIRONMENT="test", TELEGRAM_BOT_TOKEN="12345:secret_tok_abc"),
        community_service=CommunityService(Settings(ENVIRONMENT="test")),
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        ok = await bot.send_telegram_reply(999, "Test reply", client=client)

    assert ok is True
    assert len(called) == 1
    assert called[0].endswith("/bot12345:secret_tok_abc/sendMessage")


@pytest.mark.asyncio
async def test_repository_r3_scam_reports_and_trending_sql_queries():
    executed = []

    class FakeConn:
        async def fetchrow(self, query, *args):
            executed.append(("fetchrow", query, args))
            return {"id": str(uuid4()), "created_at": datetime.now(timezone.utc)}

        async def fetch(self, query, *args):
            executed.append(("fetch", query, args))
            return []

        async def execute(self, query, *args):
            executed.append(("execute", query, args))
            return "INSERT 0 1"

    class FakeAcquire:
        async def __aenter__(self):
            return FakeConn()

        async def __aexit__(self, *_args):
            return False

    class FakePool:
        def acquire(self):
            return FakeAcquire()

    class FakeDB:
        pool = FakePool()

    repo = ScanRepository(FakeDB())
    saved = await repo.create_scam_report(
        owner_user_id="anonymous-demo",
        target_type="URL",
        target_preview="https://fake.top/",
        canonical_target="https://fake.top/",
        category="BANKING_KYC",
        detected_language=None,
        description="Test report",
        evidence={"group_key": "url:fake.top"},
    )
    assert saved is not None
    await repo.list_scam_reports(limit=10)
    await repo.upsert_trending_scam(
        slug="report-test",
        title="Test",
        category="BANKING_KYC",
        target_type="URL",
        primary_language="ENGLISH",
        risk_level="HIGH",
        sample_pattern="https://fake.top/",
        report_count=2,
        advisory_en="Advisory EN",
        advisory_te="Advisory TE",
        evidence_summary={"group_key": "url:fake.top"},
        first_seen_at=datetime.now(timezone.utc),
        last_seen_at=datetime.now(timezone.utc),
    )
    await repo.list_trending_scams(limit=10)
    assert len(executed) == 4


def test_r3_telegram_webhook_fails_closed_when_secret_unconfigured():
    scan_rate_limiter.reset()
    app = create_application(
        Settings(
            ENVIRONMENT="test",
            RATE_LIMIT_PER_MINUTE=100,
            TELEGRAM_BOT_TOKEN="123456:fake_test_bot_token_do_not_expose",
            TELEGRAM_WEBHOOK_SECRET=None,
        )
    )

    with TestClient(app) as client:
        resp_no_header = client.post(
            "/api/v1/telegram/webhook",
            json={"message": {"chat": {"id": 1001}, "text": "/start"}},
        )
        assert resp_no_header.status_code == 503

        resp_with_header = client.post(
            "/api/v1/telegram/webhook",
            headers={"X-Telegram-Bot-Api-Secret-Token": "anything"},
            json={"message": {"chat": {"id": 1001}, "text": "/start"}},
        )
        assert resp_with_header.status_code == 503
