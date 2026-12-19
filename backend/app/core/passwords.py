"""Bcrypt password hashing and verification utilities for ScamShield AI R4."""

import bcrypt

MAX_PASSWORD_BYTES = 72


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using bcrypt with a fresh per-password salt."""
    if not isinstance(plain_password, str) or len(plain_password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    encoded = plain_password.encode("utf-8")
    if len(encoded) > MAX_PASSWORD_BYTES:
        raise ValueError("Password exceeds bcrypt 72-byte maximum length.")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(encoded, salt).decode("utf-8")


def verify_password(plain_password: str, stored_hash: str) -> bool:
    """Verify a plaintext password in constant time against a stored bcrypt hash."""
    if not plain_password or not stored_hash:
        return False
    encoded = plain_password.encode("utf-8")
    if len(encoded) > MAX_PASSWORD_BYTES:
        return False
    try:
        return bcrypt.checkpw(encoded, stored_hash.encode("utf-8"))
    except Exception:
        return False
