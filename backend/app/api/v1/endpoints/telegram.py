"""Telegram Bot Status and Webhook Endpoints for R3."""

import hmac
from typing import Any, Dict, Optional
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status

from app.core.config import Settings, get_settings
from app.db.repository import ScanRepository
from app.schemas.community import TelegramBotStatusResponse
from app.services.community_service import CommunityService
from app.services.inspection_orchestrator import InspectionOrchestrator
from app.services.telegram_bot import TelegramBotService
from app.services.threat_intel.base import is_valid_credential_value

router = APIRouter(prefix="/telegram", tags=["Telegram Bot"])


def _build_bot_service(request: Request, settings: Settings) -> TelegramBotService:
    bot = getattr(request.app.state, "telegram_bot", None)
    if isinstance(bot, TelegramBotService):
        return bot

    shared_intel = getattr(request.app.state, "threat_intel", None)
    database = getattr(request.app.state, "database", None)
    repo = ScanRepository(database) if database is not None and hasattr(database, "pool") else None
    community = getattr(request.app.state, "community_service", None) or CommunityService(settings=settings)
    request.app.state.community_service = community
    orchestrator = InspectionOrchestrator(
        threat_intel=shared_intel,
        settings=settings,
        repository=repo,
    )
    bot = TelegramBotService(
        settings=settings,
        orchestrator=orchestrator,
        community_service=community,
        repository=repo,
        feed_store=getattr(shared_intel, "feed_store", None),
    )
    request.app.state.telegram_bot = bot
    return bot


@router.get("/status", response_model=TelegramBotStatusResponse)
async def telegram_bot_status(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> TelegramBotStatusResponse:
    """Expose non-secret Telegram Bot readiness and supported commands."""
    configured = is_valid_credential_value(settings.TELEGRAM_BOT_TOKEN)
    secret_ok = bool(settings.TELEGRAM_WEBHOOK_SECRET and settings.TELEGRAM_WEBHOOK_SECRET.strip())
    return TelegramBotStatusResponse(
        configured=configured,
        operational_status="READY" if configured else "UNCONFIGURED",
        bot_username_hint=None,
        webhook_secret_configured=secret_ok,
        supported_commands=TelegramBotService.SUPPORTED_COMMANDS,
        polling_command="python -m app.services.telegram_bot",
    )


@router.post("/webhook")
async def telegram_webhook(
    update: Dict[str, Any],
    request: Request,
    x_telegram_bot_api_secret_token: Optional[str] = Header(default=None),
    settings: Settings = Depends(get_settings),
) -> Dict[str, Any]:
    """Process a Telegram Bot API webhook update and deliver the inspection reply if configured."""
    expected_secret = (settings.TELEGRAM_WEBHOOK_SECRET or "").strip()
    if not expected_secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Telegram webhook secret is not configured; webhook endpoint is disabled.",
        )

    provided = (x_telegram_bot_api_secret_token or "").strip()
    if not provided or not hmac.compare_digest(provided, expected_secret):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid Telegram webhook secret token.",
        )

    bot = _build_bot_service(request, settings)
    handled = await bot.handle_update(update)
    if not handled:
        return {"ok": True, "handled": False}

    chat_id, reply_text, markup = handled
    delivered = await bot.send_telegram_reply(chat_id, reply_text, reply_markup=markup)
    return {
        "ok": True,
        "handled": True,
        "delivered": delivered,
        "reply_preview": reply_text,
    }
