"""Audit logging foundations and secret-safe audit ring buffer for ScamShield AI."""

from collections import deque
from datetime import datetime, timezone
import logging
from threading import Lock
from typing import Any, Deque, Dict, List, Optional
from uuid import uuid4

from app.core.logging import get_request_id
from app.schemas.audit import AuditEvent
from app.schemas.enums import AuditEventType, UserRole

audit_logger = logging.getLogger("scamshield.audit")

_SENSITIVE_DETAIL_MARKERS = (
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "otp",
    "credential",
    "private_key",
)

_AUDIT_LOCK = Lock()
_RECENT_AUDIT_BUFFER: Deque[Dict[str, Any]] = deque(maxlen=500)


def scrub_sensitive_details(details: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Ensure credentials, passwords, OTPs, and tokens never enter audit logs or API responses."""
    if not isinstance(details, dict):
        return {}
    cleaned: Dict[str, Any] = {}
    for key, value in details.items():
        key_lower = str(key).lower()
        if any(marker in key_lower for marker in _SENSITIVE_DETAIL_MARKERS):
            cleaned[str(key)] = "[REDACTED]"
        elif isinstance(value, dict):
            cleaned[str(key)] = scrub_sensitive_details(value)
        else:
            cleaned[str(key)] = value
    return cleaned


def emit_audit_event(event: AuditEvent) -> None:
    """Emit an authoritative security audit event to logger and secret-safe audit buffer."""
    req_id = event.request_id or get_request_id() or "-"
    safe_details = scrub_sensitive_details(event.details)

    audit_logger.info(
        "[%s] AUDIT_EVENT [%s] action='%s' actor='%s' role='%s' target='%s' details=%s",
        req_id,
        event.event_type.value,
        event.action,
        event.actor_user_id or "ANONYMOUS",
        event.actor_role.value if event.actor_role else "NONE",
        event.target_user_id or "NONE",
        safe_details,
    )

    entry = {
        "id": str(uuid4()),
        "owner_user_id": event.actor_user_id or "ANONYMOUS",
        "actor_role": event.actor_role.value if event.actor_role else "NONE",
        "event_type": event.event_type.value,
        "action": event.action,
        "target_user_id": event.target_user_id,
        "details": safe_details,
        "ip_address": event.ip_address,
        "request_id": req_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    with _AUDIT_LOCK:
        _RECENT_AUDIT_BUFFER.appendleft(entry)


def get_recent_audit_events(limit: int = 100) -> List[Dict[str, Any]]:
    """Return most recent scrubbed audit entries from memory."""
    with _AUDIT_LOCK:
        return list(_RECENT_AUDIT_BUFFER)[: max(1, limit)]


def clear_recent_audit_events() -> None:
    """Reset in-memory audit buffer cleanly for isolated tests."""
    with _AUDIT_LOCK:
        _RECENT_AUDIT_BUFFER.clear()


def record_security_audit(
    event_type: AuditEventType,
    action: str,
    actor_user_id: Optional[str] = None,
    actor_role: Optional[UserRole] = None,
    target_user_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> AuditEvent:
    """Construct and safely emit a scrubbed security audit event."""
    req_id = get_request_id()
    event = AuditEvent(
        event_type=event_type,
        action=action,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        target_user_id=target_user_id,
        details=scrub_sensitive_details(details),
        ip_address=ip_address,
        user_agent=user_agent,
        request_id=req_id,
    )
    emit_audit_event(event)
    return event
