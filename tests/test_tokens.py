"""Access-token validation tests: invalid / expired / wrong-file."""

from __future__ import annotations

import time

from app.tokens import TokenError, create_token, verify_token
from tests.conftest import auth_token


def test_missing_token_rejected(client, sample_file):
    fid, _ = sample_file
    r = client.get(f"/wopi/files/{fid}")
    assert r.status_code == 401


def test_invalid_signature_rejected(client, sample_file):
    fid, _ = sample_file
    r = client.get(f"/wopi/files/{fid}", params={"access_token": "garbage.token"})
    assert r.status_code == 401


def test_expired_token_rejected(client, container, sample_file):
    fid, _ = sample_file
    tok = auth_token(container, fid, ttl=-1)  # already expired
    r = client.get(f"/wopi/files/{fid}", params={"access_token": tok})
    assert r.status_code == 401


def test_token_bound_to_wrong_file_rejected(client, container, sample_file):
    fid, _ = sample_file
    other = "aaaaaaaaaaaaaaaaaa"
    tok = auth_token(container, fid)  # bound to fid
    r = client.get(f"/wopi/files/{other}", params={"access_token": tok})
    assert r.status_code == 401


def test_tampered_payload_rejected(container, sample_file):
    fid, _ = sample_file
    tok = auth_token(container, fid)
    payload, sig = tok.rsplit(".", 1)
    # Flip a char in the payload -> signature must fail.
    tampered = ("A" if payload[0] != "A" else "B") + payload[1:]
    try:
        verify_token(container.settings.secret_key, f"{tampered}.{sig}")
        assert False, "expected TokenError"
    except TokenError:
        pass


def test_verify_roundtrip(container):
    tok = create_token("s3cr3t", "f1", "u1", 60)
    claims = verify_token("s3cr3t", tok, expected_file_id="f1")
    assert claims.file_id == "f1"
    assert claims.user_id == "u1"
    assert claims.expires_at > int(time.time())
