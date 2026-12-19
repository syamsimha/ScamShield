"""Shared URL privacy sanitization for external threat intelligence lookups.

Security & Privacy Mandates:
- Strips embedded authority userinfo (username/password) before external dispatch.
- Drops URL fragments (#...) that may carry client-side session tokens.
- Redacts sensitive query parameter keys (tokens, OTPs, passwords, API keys, UPI/phone/email).
- Redacts PII-like query values (6-digit OTPs, Indian mobile numbers, account/card numbers).
- Explicitly reports whether sanitization occurred so external lookup transformations are documented.
"""

from dataclasses import dataclass
from typing import List, Set, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.schemas.common import mask_sensitive_pii

SENSITIVE_QUERY_KEYS: Set[str] = {
    "access_token",
    "account",
    "api_key",
    "apikey",
    "auth",
    "authorization",
    "client_secret",
    "code",
    "cookie",
    "email",
    "key",
    "mobile",
    "otp",
    "passwd",
    "password",
    "phone",
    "pin",
    "refresh_token",
    "secret",
    "session",
    "sessionid",
    "token",
    "upi",
    "vpa",
}


@dataclass(frozen=True)
class SanitizedIntelTarget:
    """Result of sanitizing a canonical URL prior to external provider submission."""

    sanitized_url: str
    was_sanitized: bool
    redacted_components: Tuple[str, ...] = ()

    @property
    def disclosure_note(self) -> str | None:
        if not self.was_sanitized:
            return None
        parts = ", ".join(self.redacted_components) if self.redacted_components else "sensitive fields"
        return (
            f"External threat-intelligence lookups received a sanitized URL ({parts} redacted) "
            "to prevent credential or PII leakage."
        )


def sanitize_url_for_threat_intel(value: str) -> SanitizedIntelTarget:
    """Redact credentials, fragments, and sensitive/PII query values before external lookup."""
    try:
        parts = urlsplit(value)
        redacted: List[str] = []

        authority = parts.netloc
        if "@" in authority:
            authority = authority.rsplit("@", 1)[-1]
            redacted.append("userinfo")

        sanitized_pairs = []
        for key, item in parse_qsl(parts.query, keep_blank_values=True):
            normalized_key = key.lower().replace("-", "_")
            is_sensitive_key = (
                normalized_key in SENSITIVE_QUERY_KEYS
                or any(marker in normalized_key for marker in ("token", "secret", "password", "passwd", "auth", "otp", "api_key", "apikey"))
            )
            if is_sensitive_key:
                sanitized_pairs.append((key, "[REDACTED]"))
                if f"query:{key}" not in redacted:
                    redacted.append(f"query:{key}")
            else:
                masked_item = mask_sensitive_pii(item)
                if masked_item != item:
                    sanitized_pairs.append((key, masked_item))
                    if f"pii:{key}" not in redacted:
                        redacted.append(f"pii:{key}")
                else:
                    sanitized_pairs.append((key, item))

        if parts.fragment:
            redacted.append("fragment")

        encoded_query = urlencode(sanitized_pairs)
        sanitized_url = urlunsplit((parts.scheme, authority, parts.path, encoded_query, ""))
        return SanitizedIntelTarget(
            sanitized_url=sanitized_url,
            was_sanitized=bool(redacted),
            redacted_components=tuple(redacted),
        )
    except Exception:
        return SanitizedIntelTarget(
            sanitized_url="[URL REDACTED]",
            was_sanitized=True,
            redacted_components=("malformed_url",),
        )
