"""Shared static IPv4 alternative-literal parser for schemas, URLNormalizer, and SSRFGuard.

Strictly passive: zero DNS resolution and zero network connections.
Follows POSIX/WHATWG 1-4 part decimal, octal (0...), and hexadecimal (0x...) IPv4 rules
so obfuscated loopback/private targets (e.g. 0177.0.0.1, 0x7f.0.0.1, 127.1, 2130706433)
are detected consistently before any classification.
"""

import ipaddress
import re
from typing import List, Optional

_NUMERIC_IPV4_PART_REGEX = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$", re.IGNORECASE)
_HEX_PART_REGEX = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
_OCTAL_PART_REGEX = re.compile(r"^0[0-7]+$")
_DECIMAL_PART_REGEX = re.compile(r"^(?:0|[1-9][0-9]*)$")


def _strip_ip_wrappers(host: str) -> str:
    cleaned = host.strip().rstrip(".")
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned


def _parse_ipv4_part(part: str) -> Optional[int]:
    if not part:
        return None
    if _HEX_PART_REGEX.match(part):
        try:
            return int(part, 16)
        except ValueError:
            return None
    if len(part) > 1 and part.startswith("0"):
        if _OCTAL_PART_REGEX.match(part):
            try:
                return int(part, 8)
            except ValueError:
                return None
        # Leading zero followed by invalid octal digit (e.g. 08, 09)
        return None
    if _DECIMAL_PART_REGEX.match(part):
        try:
            return int(part, 10)
        except ValueError:
            return None
    return None


def parse_ipv4_literal(host: str) -> Optional[ipaddress.IPv4Address]:
    """Parse standard dotted-decimal, 1-part, 2/3-part shorthand, octal, or hex IPv4 literals."""
    cleaned = _strip_ip_wrappers(host)
    if not cleaned:
        return None

    # Fast path for canonical dotted-decimal IPv4
    try:
        return ipaddress.IPv4Address(cleaned)
    except ValueError:
        pass

    parts = cleaned.split(".")
    if not (1 <= len(parts) <= 4):
        return None

    parsed_parts: List[int] = []
    for part in parts:
        val = _parse_ipv4_part(part)
        if val is None or val < 0:
            return None
        parsed_parts.append(val)

    if len(parsed_parts) == 1:
        total = parsed_parts[0]
        if total > 0xFFFFFFFF:
            return None
        return ipaddress.IPv4Address(total)

    for octet in parsed_parts[:-1]:
        if octet > 255:
            return None

    last = parsed_parts[-1]
    if len(parsed_parts) == 2:
        if last > 0xFFFFFF:
            return None
        total = (parsed_parts[0] << 24) | last
        return ipaddress.IPv4Address(total)

    if len(parsed_parts) == 3:
        if last > 0xFFFF:
            return None
        total = (parsed_parts[0] << 24) | (parsed_parts[1] << 16) | last
        return ipaddress.IPv4Address(total)

    if last > 255:
        return None
    total = (
        (parsed_parts[0] << 24)
        | (parsed_parts[1] << 16)
        | (parsed_parts[2] << 8)
        | last
    )
    return ipaddress.IPv4Address(total)


def is_malformed_numeric_ipv4_candidate(host: str) -> bool:
    """Return True when a host consists solely of 1-4 numeric/hex IPv4 parts that are out-of-range or invalid octal."""
    cleaned = _strip_ip_wrappers(host)
    if not cleaned:
        return False
    parts = cleaned.split(".")
    if not (1 <= len(parts) <= 4):
        return False
    if not all(_NUMERIC_IPV4_PART_REGEX.match(part) for part in parts):
        return False
    return parse_ipv4_literal(cleaned) is None

