"""Full lock state machine: LOCK / UNLOCK / REFRESH_LOCK / GET_LOCK and all 409s.

Reference: https://learn.microsoft.com/en-us/microsoft-365/cloud-storage-partner-program/rest/files/lock
"""

from __future__ import annotations

from tests.conftest import auth_token


def _override(client, container, file_id, override, *, lock="", old_lock=None):
    tok = auth_token(container, file_id)
    headers = {"X-WOPI-Override": override, "X-WOPI-Lock": lock}
    if old_lock is not None:
        headers["X-WOPI-OldLock"] = old_lock
    return client.post(f"/wopi/files/{file_id}", params={"access_token": tok}, headers=headers)


# --- LOCK ------------------------------------------------------------------
def test_lock_success_sets_lock(client, container, sample_file):
    fid, _ = sample_file
    r = _override(client, container, fid, "LOCK", lock="L1")
    assert r.status_code == 200
    assert r.headers.get("X-WOPI-Lock") == "L1"
    assert container.locks.get(fid) == "L1"


def test_lock_same_lock_refreshes(client, container, sample_file):
    fid, _ = sample_file
    assert _override(client, container, fid, "LOCK", lock="L1").status_code == 200
    # Same lock again -> 200 (refresh), no conflict.
    r = _override(client, container, fid, "LOCK", lock="L1")
    assert r.status_code == 200
    assert container.locks.get(fid) == "L1"


def test_lock_conflict_different_lock_returns_409_with_current(client, container, sample_file):
    fid, _ = sample_file
    _override(client, container, fid, "LOCK", lock="L1")
    r = _override(client, container, fid, "LOCK", lock="L2")
    assert r.status_code == 409
    assert r.headers.get("X-WOPI-Lock") == "L1"  # current lock returned


def test_relock_with_old_lock_success(client, container, sample_file):
    fid, _ = sample_file
    _override(client, container, fid, "LOCK", lock="L1")
    r = _override(client, container, fid, "LOCK", lock="L2", old_lock="L1")
    assert r.status_code == 200
    assert container.locks.get(fid) == "L2"


def test_relock_wrong_old_lock_conflict(client, container, sample_file):
    fid, _ = sample_file
    _override(client, container, fid, "LOCK", lock="L1")
    r = _override(client, container, fid, "LOCK", lock="L2", old_lock="WRONG")
    assert r.status_code == 409
    assert r.headers.get("X-WOPI-Lock") == "L1"


# --- GET_LOCK --------------------------------------------------------------
def test_get_lock_matches_current(client, container, sample_file):
    fid, _ = sample_file
    _override(client, container, fid, "LOCK", lock="L1")
    r = _override(client, container, fid, "GET_LOCK", lock="L1")
    assert r.status_code == 200
    assert r.headers.get("X-WOPI-Lock") == "L1"


def test_get_lock_mismatch_conflict(client, container, sample_file):
    fid, _ = sample_file
    _override(client, container, fid, "LOCK", lock="L1")
    r = _override(client, container, fid, "GET_LOCK", lock="OTHER")
    assert r.status_code == 409
    assert r.headers.get("X-WOPI-Lock") == "L1"


def test_get_lock_empty_when_unlocked(client, container, sample_file):
    fid, _ = sample_file
    r = _override(client, container, fid, "GET_LOCK", lock="")
    assert r.status_code == 200
    assert r.headers.get("X-WOPI-Lock", "") == ""


# --- REFRESH_LOCK ----------------------------------------------------------
def test_refresh_lock_success(client, container, sample_file):
    fid, _ = sample_file
    _override(client, container, fid, "LOCK", lock="L1")
    r = _override(client, container, fid, "REFRESH_LOCK", lock="L1")
    assert r.status_code == 200


def test_refresh_lock_mismatch_conflict(client, container, sample_file):
    fid, _ = sample_file
    _override(client, container, fid, "LOCK", lock="L1")
    r = _override(client, container, fid, "REFRESH_LOCK", lock="OTHER")
    assert r.status_code == 409
    assert r.headers.get("X-WOPI-Lock") == "L1"


# --- UNLOCK ----------------------------------------------------------------
def test_unlock_correct_lock(client, container, sample_file):
    fid, _ = sample_file
    _override(client, container, fid, "LOCK", lock="L1")
    r = _override(client, container, fid, "UNLOCK", lock="L1")
    assert r.status_code == 200
    assert container.locks.get(fid) == ""


def test_unlock_wrong_lock_conflict(client, container, sample_file):
    fid, _ = sample_file
    _override(client, container, fid, "LOCK", lock="L1")
    r = _override(client, container, fid, "UNLOCK", lock="WRONG")
    assert r.status_code == 409
    assert r.headers.get("X-WOPI-Lock") == "L1"


def test_unlock_no_lock_is_success(client, container, sample_file):
    fid, _ = sample_file
    r = _override(client, container, fid, "UNLOCK", lock="ANY")
    assert r.status_code == 200


# --- PutFile interaction with locks ---------------------------------------
def test_putfile_wrong_lock_returns_409(client, container, sample_file):
    fid, _ = sample_file
    _override(client, container, fid, "LOCK", lock="L1")
    tok = auth_token(container, fid)
    r = client.post(
        f"/wopi/files/{fid}/contents",
        params={"access_token": tok},
        headers={"X-WOPI-Lock": "WRONG"},
        content=b"data",
    )
    assert r.status_code == 409
    assert r.headers.get("X-WOPI-Lock") == "L1"


def test_putfile_correct_lock_succeeds(client, container, sample_file):
    fid, _ = sample_file
    _override(client, container, fid, "LOCK", lock="L1")
    tok = auth_token(container, fid)
    r = client.post(
        f"/wopi/files/{fid}/contents",
        params={"access_token": tok},
        headers={"X-WOPI-Lock": "L1"},
        content=b"newdata",
    )
    assert r.status_code == 200
    assert "X-WOPI-ItemVersion" in r.headers


def test_putfile_overridelock_bypasses_check(client, container, sample_file):
    fid, _ = sample_file
    _override(client, container, fid, "LOCK", lock="L1")
    tok = auth_token(container, fid)
    r = client.post(
        f"/wopi/files/{fid}/contents",
        params={"access_token": tok},
        headers={"X-WOPI-Lock": "", "X-WOPI-OverrideLock": "true"},
        content=b"forced",
    )
    assert r.status_code == 200


# --- Lock TTL expiry -------------------------------------------------------
def test_lock_expires_after_ttl(settings, tmp_path):
    from app.locks import LockStore

    store = LockStore(db_path=str(tmp_path / "locks.db"), ttl_seconds=1)
    res = store.lock("f1", "L1")
    assert res.ok
    assert store.get("f1") == "L1"
    import time

    time.sleep(1.1)
    assert store.get("f1") == ""  # expired -> unlocked
