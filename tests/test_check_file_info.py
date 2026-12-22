"""CheckFileInfo contract tests."""

from __future__ import annotations

from urllib.parse import quote

from tests.conftest import auth_token


def _check(client, container, file_id):
    tok = auth_token(container, file_id)
    return client.get(f"/wopi/files/{file_id}", params={"access_token": tok})


def test_check_file_info_contract(client, container, sample_file):
    file_id, content = sample_file
    r = _check(client, container, file_id)
    assert r.status_code == 200, r.text
    j = r.json()
    for field in [
        "BaseFileName", "OwnerId", "Size", "UserId", "Version",
        "UserCanWrite", "SupportsLocks", "SupportsGetLock", "SupportsUpdate",
        "SupportsRename", "SupportsExtendedLockLength", "UserCanNotWriteRelative",
        "LastModifiedTime", "PostMessageOrigin", "HostEditUrl", "HostViewUrl", "CloseUrl",
    ]:
        assert field in j, f"missing {field}"
    assert j["BaseFileName"] == "report.docx"
    assert j["Size"] == len(content)
    assert j["UserCanWrite"] is True
    assert j["SupportsLocks"] is True
    assert j["SupportsGetLock"] is True
    assert j["SupportsUpdate"] is True
    assert j["SupportsRename"] is True
    assert j["SupportsExtendedLockLength"] is True
    assert j["UserCanNotWriteRelative"] is False
    assert j["PostMessageOrigin"] == "https://oos.example.local"
    assert j["HostEditUrl"].endswith("/open?mode=edit")
    assert j["HostViewUrl"].endswith("/open?mode=view")


def test_version_changes_on_content_update(client, container, sample_file):
    file_id, content = sample_file
    v1 = _check(client, container, file_id).json()["Version"]
    tok = auth_token(container, file_id)
    # PutFile with no lock (proof off) -> 200
    r = client.post(
        f"/wopi/files/{file_id}/contents",
        params={"access_token": tok},
        headers={"X-WOPI-Lock": ""},
        content=b"changed-bytes",
    )
    assert r.status_code == 200, r.text
    v2 = _check(client, container, file_id).json()["Version"]
    assert v1 != v2, "Version must change when content changes"


def test_userid_reflects_token_claim(client, container, sample_file):
    file_id, _ = sample_file
    tok = auth_token(container, file_id, user="bob")
    r = client.get(f"/wopi/files/{file_id}", params={"access_token": tok})
    assert r.status_code == 200
    assert r.json()["UserId"] == "bob"


def test_unknown_file_404(client, container):
    tok = auth_token(container, "deadbeefdeadbeef")
    r = client.get("/wopi/files/deadbeefdeadbeef", params={"access_token": tok})
    assert r.status_code == 404
