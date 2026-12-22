"""WOPI proof-key verification.

Implements Microsoft's ``SPOIdn`` RSA signature scheme used by the
``X-WOPI-Proof`` / ``X-WOPI-ProofOld`` headers.

Algorithm (per MS docs & reference implementation):
https://learn.microsoft.com/en-us/microsoft-365/cloud-storage-partner-program/online/security
Reference code: github.com/Microsoft/Office-Online-Test-Tools-and-Documentation

The signed payload is::

    int32BE(len(access_token))  + access_token_bytes
    int64BE(len(url))           + url_bytes.uppercase()
    int64BE(timestamp_ticks)

Signature = RSASSA-PKCS1-v1_5 with SHA-256 over that payload.

Because the token length must be known *before* parsing, we build a small
"stream reader" over the request body.

Key rotation: OOS publishes both current and old keys in discovery XML.
For X-WOPI-Proof we try [current, old]; for X-WOPI-ProofOld we try [old] only.
"""

from __future__ import annotations

import base64
import struct
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


# .NET DateTime.Ticks epoch: 0001-01-01T00:00:00 (UTC).
_TICKS_EPOCH_OFFSET = 62135596800  # seconds between 0001-01-01 and 1970-01-01
_TICKS_PER_SECOND = 10_000_000


class ProofError(Exception):
    """Raised when proof validation fails."""


@dataclass(frozen=True)
class ProofKey:
    modulus_b64: str
    exponent_b64: str

    def public_key(self):
        n = _b64_to_int(self.modulus_b64)
        e = _b64_to_int(self.exponent_b64)
        return RSAPublicNumbers(e, n).public_key()


def _b64_to_int(value: str) -> int:
    raw = base64.b64decode(value)
    return int.from_bytes(raw, "big")


class _StreamReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def read(self, size: int) -> bytes:
        if size < 0 or self._pos + size > len(self._data):
            raise ProofError("proof stream truncated")
        out = self._data[self._pos : self._pos + size]
        self._pos += size
        return out

    def read_int32_be(self) -> int:
        return struct.unpack(">i", self.read(4))[0]

    def read_int64_be(self) -> int:
        return struct.unpack(">q", self.read(8))[0]


def build_signature_stream(access_token: str, url: str, timestamp_ticks: int) -> bytes:
    token_bytes = access_token.encode("utf-8")
    url_bytes = url.encode("utf-8").upper()
    return (
        struct.pack(">i", len(token_bytes))
        + token_bytes
        + struct.pack(">q", len(url_bytes))
        + url_bytes
        + struct.pack(">q", timestamp_ticks)
    )


def parse_access_token_and_url(data: bytes) -> tuple[str, str]:
    """Parse the SPOIdn stream, returning (access_token, url)."""
    reader = _StreamReader(data)
    token_len = reader.read_int32_be()
    if token_len < 0 or token_len > 10_000_000:
        raise ProofError("invalid token length")
    token = reader.read(token_len).decode("utf-8", errors="replace")
    url_len = reader.read_int64_be()
    if url_len < 0 or url_len > 10_000_000:
        raise ProofError("invalid url length")
    url = reader.read(int(url_len)).decode("utf-8", errors="replace")
    return token, url


def _verify_with_key(key: ProofKey, data: bytes, signature: bytes) -> bool:
    try:
        pub = key.public_key()
        pub.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        return True
    except (InvalidSignature, ValueError, Exception):
        return False


def validate_proof(
    *,
    proof_header_value: str,
    keys: list[ProofKey],
    access_token: str,
    url: str,
    timestamp_ticks: int,
    tolerance_minutes: int = 20,
) -> None:
    """Validate a single proof header value against a candidate key list.

    Raises :class:`ProofError` on failure.
    """
    try:
        signature = base64.b64decode(proof_header_value)
    except Exception as exc:
        raise ProofError("proof not base64") from exc

    # Reconstruct the exact signed stream and verify the signature.
    stream = build_signature_stream(access_token, url, timestamp_ticks)
    matched = any(_verify_with_key(k, stream, signature) for k in keys)
    if not matched:
        raise ProofError("signature mismatch")

    # Timestamp freshness check (both directions), default 20 minutes.
    now_ticks = int((time.time() + _TICKS_EPOCH_OFFSET) * _TICKS_PER_SECOND)
    delta_seconds = abs(now_ticks - timestamp_ticks) / _TICKS_PER_SECOND
    if delta_seconds > tolerance_minutes * 60:
        raise ProofError("timestamp outside tolerance window")


def validate_request_proof(
    *,
    x_wopi_proof: str | None,
    x_wopi_proof_old: str | None,
    x_wopi_timestamp: str | None,
    current_key: ProofKey | None,
    old_key: ProofKey | None,
    access_token: str,
    full_url: str,
    tolerance_minutes: int = 20,
) -> None:
    """Validate the WOPI proof headers on an incoming request.

    Per MS docs, Office sends BOTH X-WOPI-Proof and X-WOPI-ProofOld; each must
    be checked against the appropriate key set:
      * X-WOPI-Proof     -> [current, old]
      * X-WOPI-ProofOld  -> [old]
    At least one valid signature (X-WOPI-Proof) is required.
    """
    if not x_wopi_proof and not x_wopi_proof_old:
        raise ProofError("missing proof headers")

    if not x_wopi_timestamp:
        raise ProofError("missing X-WOPI-TimeStamp")
    try:
        ts = int(x_wopi_timestamp)
    except ValueError as exc:
        raise ProofError("bad X-WOPI-TimeStamp") from exc

    candidates_current: list[ProofKey] = []
    if current_key is not None:
        candidates_current.append(current_key)
    if old_key is not None:
        candidates_current.append(old_key)

    ok = False
    last_err: ProofError | None = None
    if x_wopi_proof and candidates_current:
        try:
            validate_proof(
                proof_header_value=x_wopi_proof,
                keys=candidates_current,
                access_token=access_token,
                url=full_url,
                timestamp_ticks=ts,
                tolerance_minutes=tolerance_minutes,
            )
            ok = True
        except ProofError as exc:
            last_err = exc

    if not ok and x_wopi_proof_old and old_key is not None:
        try:
            validate_proof(
                proof_header_value=x_wopi_proof_old,
                keys=[old_key],
                access_token=access_token,
                url=full_url,
                timestamp_ticks=ts,
                tolerance_minutes=tolerance_minutes,
            )
            ok = True
        except ProofError as exc:
            last_err = exc

    if not ok:
        raise last_err or ProofError("no valid proof")
