"""Shared pytest fixtures.

Builds an isolated app per test with temp storage, proof validation OFF by
default (tests toggle it on with generated RSA keys), and a fake discovery
document so no real OOS is required.
"""

from __future__ import annotations

import os
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient

from app.config import Settings
from app.deps import Container, build_container
from app.discovery import DiscoveryData, ActionInfo, parse_discovery
from app.main import create_app
from app.proof import ProofKey


SAMPLE_DISCOVERY_XML = """<?xml version="1.0" encoding="utf-8"?>
<wopi-discovery>
  <net-zone name="external-http">
    <app name="docx">
      <action name="view" urlsrc="https://oos.example.local/wv/wordviewerframe.aspx?&lt;ui=UI_LLCC&amp;&gt;&lt;rs=DC_LLCC&amp;&gt;" default="true" />
      <action name="edit" urlsrc="https://oos.example.local/we/wordeditorframe.aspx?&lt;ui=UI_LLCC&amp;&gt;&lt;dchat=DISABLE_CHAT&amp;&gt;" />
      <proof-key oldexponent="AQAB" oldmodulus="OLDMODULUSBASE64==" exponent="AQAB" modulus="CURRENTMODULUSBASE64==" />
    </app>
    <app name="xlsx">
      <action name="view" urlsrc="https://oos.example.local/xls/viewexcel.aspx?&lt;ui=UI_LLCC&amp;&gt;" default="true" />
      <action name="edit" urlsrc="https://oos.example.local/xls/cshtmlview.aspx?&lt;ui=UI_LLCC&amp;&gt;" />
    </app>
    <app name="pptx">
      <action name="view" urlsrc="https://oos.example.local/ppt/pptview.aspx?&lt;ui=UI_LLCC&amp;&gt;" default="true" />
    </app>
  </net-zone>
</wopi-discovery>
"""


def make_docx_bytes(text: str = "hello") -> bytes:
    # Minimal valid-ish zip container header is not required for host logic;
    # we just need opaque bytes. Use a deterministic blob.
    return b"PK\x03\x04" + text.encode("utf-8") + b"-docx-payload"


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        host_base_url="http://testserver",
        files_root=str(tmp_path / "files"),
        db_path=str(tmp_path / "wopi.db"),
        templates_dir=os.path.join(os.path.dirname(__file__), "..", "templates"),
        static_dir=os.path.join(os.path.dirname(__file__), "..", "static"),
        secret_key="test-secret",
        token_ttl_seconds=3600,
        oos_discovery_url="https://oos.example.local/hosting/discovery",
        oos_origin="https://oos.example.local",
        proof_keys_enabled=False,   # off by default; toggled in proof tests
        lock_ttl_seconds=1800,
        max_lock_bytes=1024,
    )


class FakeDiscoveryClient:
    """DiscoveryClient stand-in returning a preloaded parsed document."""

    def __init__(self, data: DiscoveryData | None) -> None:
        self._data = data
        self.invalidate_calls = 0

    @property
    def data(self):
        return self._data

    def ensure_fresh(self, force: bool = False):
        return self._data

    def invalidate(self):
        self.invalidate_calls += 1


@pytest.fixture
def container(settings) -> Container:
    c = build_container(settings)
    c.discovery = FakeDiscoveryClient(parse_discovery(SAMPLE_DISCOVERY_XML))
    return c


@pytest.fixture
def app(container):
    return create_app(settings=container.settings, container=container)


@pytest.fixture
def client(app):
    with TestClient(app) as cl:
        yield cl


@pytest.fixture
def sample_file(client, container):
    """Upload a docx via the store directly; returns (file_id, content)."""
    content = make_docx_bytes("sample")
    meta = container.files.add(filename="report.docx", content=content, owner_id="owner1")
    return meta.file_id, content


def auth_token(container, file_id: str, user: str = "alice", ttl: int | None = None) -> str:
    from app.tokens import create_token

    ttl = ttl if ttl is not None else container.settings.token_ttl_seconds
    return create_token(container.settings.secret_key, file_id, user, ttl)


# --- RSA key helpers for proof tests -------------------------------------
def _int_to_b64(value: int) -> str:
    import base64

    length = (value.bit_length() + 7) // 8
    return base64.b64encode(value.to_bytes(length or 1, "big")).decode("ascii")


def generate_rsa_proof_keypair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key().public_numbers()
    key = ProofKey(modulus_b64=_int_to_b64(pub.n), exponent_b64=_int_to_b64(pub.e))
    return priv, key


def sign_proof(priv, access_token: str, url: str, timestamp_ticks: int | None = None) -> tuple[str, int]:
    """Produce an X-WOPI-Proof header value (base64) and the timestamp used."""
    import base64
    from app.proof import build_signature_stream, _TICKS_EPOCH_OFFSET, _TICKS_PER_SECOND

    if timestamp_ticks is None:
        timestamp_ticks = int((time.time() + _TICKS_EPOCH_OFFSET) * _TICKS_PER_SECOND)
    stream = build_signature_stream(access_token, url, timestamp_ticks)
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    sig = priv.sign(stream, padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(sig).decode("ascii"), timestamp_ticks
