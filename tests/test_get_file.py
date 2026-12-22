"""GetFile tests, including X-WOPI-MaxExpectedSize handling."""

from __future__ import annotations

from tests.conftest import auth_token


def test_get_file_returns_bytes_and_version(client, container, sample_file):
    file_id, content = sample_file
    tok = auth_token(container, file_id)
    r = client.get(f"/wopi/files/{file_id}/contents", params={"access_token": tok})
    assert r.status_code == 200
    assert r.content == content
    assert "X-WOPI-ItemVersion" in r.headers
    # Version equals CheckFileInfo.Version
    cfi = client.get(f"/wopi/files/{file_id}", params={"access_token": tok}).json()
    assert r.headers["X-WOPI-ItemVersion"] == cfi["Version"]


def test_max_expected_size_too_small_returns_412(client, container, sample_file):
    file_id, content = sample_file
    tok = auth_token(container, file_id)
    r = client.get(
        f"/wopi/files/{file_id}/contents",
        params={"access_token": tok},
        headers={"X-WOPI-MaxExpectedSize": "1"},  # smaller than file
    )
    assert r.status_code == 412


def test_max_expected_size_large_enough_ok(client, container, sample_file):
    file_id, content = sample_file
    tok = auth_token(container, file_id)
    r = client.get(
        f"/wopi/files/{file_id}/contents",
        params={"access_token": tok},
        headers={"X-WOPI-MaxExpectedSize": str(len(content) + 100)},
    )
    assert r.status_code == 200
    assert r.content == content
