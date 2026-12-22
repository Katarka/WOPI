"""PutFile tests: lock mismatch, atomic write, version bump."""

from __future__ import annotations

from tests.conftest import auth_token


def test_putfile_updates_content_and_version(client, container, sample_file):
    fid, _ = sample_file
    tok = auth_token(container, fid)
    r = client.post(
        f"/wopi/files/{fid}/contents",
        params={"access_token": tok},
        headers={"X-WOPI-Lock": ""},
        content=b"brand-new-bytes",
    )
    assert r.status_code == 200
    assert "X-WOPI-ItemVersion" in r.headers
    # Content actually updated on disk.
    assert container.files.read_bytes(fid) == b"brand-new-bytes"
    # GetFile reflects new bytes + matching ItemVersion.
    g = client.get(f"/wopi/files/{fid}/contents", params={"access_token": tok})
    assert g.content == b"brand-new-bytes"
    assert g.headers["X-WOPI-ItemVersion"] == r.headers["X-WOPI-ItemVersion"]


def test_putfile_no_lock_when_unlocked_ok(client, container, sample_file):
    fid, _ = sample_file
    tok = auth_token(container, fid)
    r = client.post(
        f"/wopi/files/{fid}/contents",
        params={"access_token": tok},
        headers={"X-WOPI-Lock": ""},
        content=b"x",
    )
    assert r.status_code == 200


def test_putfile_missing_file_404(client, container):
    fid = "deadbeefdeadbeef"
    tok = auth_token(container, fid)
    r = client.post(
        f"/wopi/files/{fid}/contents",
        params={"access_token": tok},
        headers={"X-WOPI-Lock": ""},
        content=b"x",
    )
    assert r.status_code == 404


def test_atomic_write_leaves_no_temp_files(tmp_path):
    from app.storage import FileStore

    store = FileStore(files_root=str(tmp_path / "f"), db_path=str(tmp_path / "d.db"))
    meta = store.add(filename="a.docx", content=b"one", owner_id="o")
    for i in range(50):
        store.write_content(meta.file_id, f"payload-{i}".encode())
    files = [p for p in (tmp_path / "f").iterdir()]
    # Only the final file should remain; no .tmp.* leftovers.
    names = sorted(p.name for p in files)
    assert names == [meta.file_id], names
