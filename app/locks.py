"""Persistent WOPI locks backed by SQLite.

Lock semantics follow the WOPI specification:
https://learn.microsoft.com/en-us/microsoft-365/cloud-storage-partner-program/rest/files/lock

Key rules implemented here (enforced at the DB layer so they survive process
restarts and are consistent across concurrent requests):

* A file has at most one current lock string (``X-WOPI-Lock``).
* LOCK with an existing different lock -> conflict (caller returns 409 + current lock).
* LOCK with the same lock -> refresh (200).
* LOCK honours ``X-WOPI-OldLock`` (relock): replace only if current == old (or none/expired).
* UNLOCK with a different lock -> conflict (409 + current lock); clearing a non-existent
  lock is a no-op success.
* REFRESH_LOCK on a non-held lock -> conflict; on empty/no lock it just (re)sets TTL.
* Locks expire after ``ttl`` seconds (WOPI default 30 minutes).
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator


@dataclass(frozen=True)
class LockResult:
    ok: bool
    current_lock: str = ""       # current stored lock (empty if none) -- used for 409 header
    new_lock: str = ""           # resulting stored lock after the operation


_SCHEMA = """
CREATE TABLE IF NOT EXISTS wopi_locks (
    file_id   TEXT PRIMARY KEY,
    lock      TEXT NOT NULL DEFAULT '',
    expires_at REAL NOT NULL
);
"""


class LockStore:
    def __init__(self, db_path: str, ttl_seconds: int = 1800) -> None:
        self.db_path = db_path
        self.ttl_seconds = ttl_seconds
        self._local = threading.local()
        parent = os.path.dirname(os.path.abspath(db_path))
        os.makedirs(parent, exist_ok=True)
        self._init_schema()

    # --- connection handling ---------------------------------------------
    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.db_path, timeout=15, isolation_level=None)
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=15000;")
            conn.row_factory = sqlite3.Row
            self._local.conn = conn
        return conn

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        conn = self._conn()
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
        except Exception:
            conn.execute("ROLLBACK")
            raise
        else:
            conn.execute("COMMIT")

    def _init_schema(self) -> None:
        conn = self._conn()
        conn.executescript(_SCHEMA)

    # --- helpers ----------------------------------------------------------
    def _read_current(self, conn: sqlite3.Connection, file_id: str) -> str:
        row = conn.execute(
            "SELECT lock, expires_at FROM wopi_locks WHERE file_id = ?", (file_id,)
        ).fetchone()
        if row is None:
            return ""
        if row["expires_at"] < time.time():
            # Expired -> treat as unlocked and clean up.
            conn.execute("DELETE FROM wopi_locks WHERE file_id = ?", (file_id,))
            return ""
        return row["lock"] or ""

    def _write(self, conn: sqlite3.Connection, file_id: str, lock: str) -> None:
        expires_at = time.time() + self.ttl_seconds
        if lock == "":
            conn.execute("DELETE FROM wopi_locks WHERE file_id = ?", (file_id,))
            return
        conn.execute(
            """
            INSERT INTO wopi_locks (file_id, lock, expires_at)
            VALUES (?, ?, ?)
            ON CONFLICT(file_id) DO UPDATE SET lock=excluded.lock, expires_at=excluded.expires_at
            """,
            (file_id, lock, expires_at),
        )

    # --- public API -------------------------------------------------------
    def get(self, file_id: str) -> str:
        """Return the current valid lock string ('' if none/expired)."""
        with self._tx() as conn:
            return self._read_current(conn, file_id)

    def refresh(self, file_id: str) -> None:
        """Extend TTL of the current lock (REFRESH_LOCK). No-op if none."""
        with self._tx() as conn:
            cur = self._read_current(conn, file_id)
            if cur != "":
                self._write(conn, file_id, cur)

    def lock(self, file_id: str, new_lock: str, old_lock: str | None = None) -> LockResult:
        """LOCK / relock.

        * ``old_lock`` provided & matches current -> replace with ``new_lock``.
        * ``old_lock`` provided & does NOT match current -> conflict.
        * No current lock -> set ``new_lock``.
        * Current lock equals ``new_lock`` -> refresh (success).
        * Current lock differs from ``new_lock`` (and no OldLock) -> conflict.
        """
        with self._tx() as conn:
            cur = self._read_current(conn, file_id)

            if old_lock is not None:
                # Relock semantics: allowed only when current == old_lock.
                if cur == old_lock:
                    self._write(conn, file_id, new_lock)
                    return LockResult(True, cur, new_lock)
                return LockResult(False, cur, cur)

            if cur == "" or cur == new_lock:
                self._write(conn, file_id, new_lock)
                return LockResult(True, cur, new_lock)

            return LockResult(False, cur, cur)

    def unlock(self, file_id: str, lock: str) -> LockResult:
        """UNLOCK. Conflict only if a *different* valid lock exists."""
        with self._tx() as conn:
            cur = self._read_current(conn, file_id)
            if cur == "" or cur == lock:
                self._write(conn, file_id, "")
                return LockResult(True, cur, "")
            return LockResult(False, cur, cur)

    def force_clear(self, file_id: str) -> None:
        with self._tx() as conn:
            self._write(conn, file_id, "")
