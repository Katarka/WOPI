"""Short-lived HMAC access tokens for WOPI.

Token format (opaque, URL-safe): ``<base64url(payload)>.<base64url(hmac)>``
Payload is a compact JSON with the claims::

    {"f": file_id, "u": user_id, "e": exp_epoch_seconds}

The token is verified on every WOPI REST request. Tokens are never logged.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass


class TokenError(Exception):
    """Raised when a token is malformed, tampered or expired."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


@dataclass(frozen=True)
class TokenClaims:
    file_id: str
    user_id: str
    expires_at: int

    @property
    def ttl_ms(self) -> int:
        """Absolute expiry in milliseconds since epoch (for access_token_ttl form field)."""
        return self.expires_at * 1000


def _sign(secret: str, payload_b64: str) -> str:
    mac = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256)
    return _b64url_encode(mac.digest())


def create_token(secret: str, file_id: str, user_id: str, ttl_seconds: int) -> str:
    now = int(time.time())
    payload = {"f": file_id, "u": user_id, "e": now + int(ttl_seconds)}
    payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64url_encode(payload_json)
    sig = _sign(secret, payload_b64)
    return f"{payload_b64}.{sig}"


def verify_token(secret: str, token: str, *, expected_file_id: str | None = None) -> TokenClaims:
    if not token or "." not in token:
        raise TokenError("malformed token")
    try:
        payload_b64, sig = token.rsplit(".", 1)
    except ValueError as exc:  # pragma: no cover - defensive
        raise TokenError("malformed token") from exc

    expected_sig = _sign(secret, payload_b64)
    if not hmac.compare_digest(sig, expected_sig):
        raise TokenError("bad signature")

    try:
        payload = json.loads(_b64url_decode(payload_b64))
        claims = TokenClaims(
            file_id=str(payload["f"]),
            user_id=str(payload["u"]),
            expires_at=int(payload["e"]),
        )
    except (ValueError, KeyError, TypeError) as exc:
        raise TokenError("bad payload") from exc

    if claims.expires_at < int(time.time()):
        raise TokenError("expired")

    if expected_file_id is not None and claims.file_id != expected_file_id:
        raise TokenError("file mismatch")

    return claims
