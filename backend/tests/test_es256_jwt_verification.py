"""Cryptographic ES256 JWKS verification tests for Supabase Auth JWTs."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
import jwt
from jwt.exceptions import PyJWKClientError

from app.core.auth import SupabaseTokenVerifier, get_token_verifier
from app.core.config import Settings
from app.main import create_application

TEST_SUPABASE_URL = "https://exampleproject.supabase.co"


def _make_ec_keys():
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    return priv, pub


def _mint_es256(
    priv_key,
    *,
    kid: str = "kid-es256-1",
    iss: str = f"{TEST_SUPABASE_URL}/auth/v1",
    aud: str = "authenticated",
    exp_offset: int = 3600,
    nbf_offset: int | None = None,
    role: str = "USER",
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": "es256-user-1",
        "email": "es256@scamshield.ai",
        "iss": iss,
        "aud": aud,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=exp_offset)).timestamp()),
        "app_metadata": {"role": role, "account_status": "ACTIVE"},
        "user_metadata": {"full_name": "ES256 Analyst"},
    }
    if nbf_offset is not None:
        payload["nbf"] = int((now + timedelta(seconds=nbf_offset)).timestamp())
    return jwt.encode(payload, priv_key, algorithm="ES256", headers={"kid": kid})


def test_es256_valid_invalid_expired_issuer_audience_nbf_and_unknown_kid():
    priv_good, pub_good = _make_ec_keys()
    priv_wrong, _ = _make_ec_keys()

    settings = Settings(
        ENVIRONMENT="test",
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=None,
        THREAT_FEED_AUTO_REFRESH=False,
        TRENDING_FEED_AUTO_REFRESH=False,
    )
    app = create_application(settings)
    verifier = SupabaseTokenVerifier(settings)

    key_map = {
        "kid-es256-1": SimpleNamespace(
            key=pub_good,
            _jwk_data={"kid": "kid-es256-1", "alg": "ES256", "kty": "EC", "crv": "P-256"},
        )
    }

    def _lookup_key(tok: str):
        hdr = jwt.get_unverified_header(tok)
        kid = hdr.get("kid")
        if kid not in key_map:
            raise PyJWKClientError(f"Unable to find signing key for kid '{kid}'")
        return key_map[kid]

    verifier._jwks_client = SimpleNamespace(get_signing_key_from_jwt=_lookup_key)
    app.dependency_overrides[get_token_verifier] = lambda: verifier

    with TestClient(app) as client:
        # 1. Valid ES256 token -> 200
        valid_tok = _mint_es256(priv_good)
        ok = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {valid_tok}"})
        assert ok.status_code == 200
        assert ok.json()["user_id"] == "es256-user-1"
        assert ok.json()["role"] == "USER"

        # 2. Invalid signature (different EC key) -> 401
        bad_sig = _mint_es256(priv_wrong)
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {bad_sig}"}).status_code == 401

        # 3. Expired ES256 token -> 401
        expired = _mint_es256(priv_good, exp_offset=-60)
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired}"}).status_code == 401

        # 4. Future nbf claim -> 401
        future_nbf = _mint_es256(priv_good, nbf_offset=600)
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {future_nbf}"}).status_code == 401

        # 5. Incorrect issuer -> 401
        bad_iss = _mint_es256(priv_good, iss="https://evil.supabase.co/auth/v1")
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {bad_iss}"}).status_code == 401

        # 6. Incorrect audience -> 401
        bad_aud = _mint_es256(priv_good, aud="anon")
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {bad_aud}"}).status_code == 401

        # 7. Unknown kid -> 401
        unknown_kid = _mint_es256(priv_good, kid="kid-unknown-999")
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {unknown_kid}"}).status_code == 401

        # 8. Unsupported algorithm (none) and HS256 when secret is unset -> 401
        now = datetime.now(timezone.utc)
        none_tok = jwt.encode({"sub": "x", "exp": int((now + timedelta(hours=1)).timestamp())}, "", algorithm="none")
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {none_tok}"}).status_code == 401

        hs_tok = jwt.encode(
            {"sub": "x", "aud": "authenticated", "iss": f"{TEST_SUPABASE_URL}/auth/v1", "exp": int((now + timedelta(hours=1)).timestamp())},
            "some-secret",
            algorithm="HS256",
        )
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {hs_tok}"}).status_code == 401
