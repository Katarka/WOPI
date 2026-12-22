"""File metadata store (SQLite) + atomic file storage helpers.

Metadata lives in SQLite so it survives restarts alongside locks. Binary files
live under ``files_root`` keyed by a sanitised ``file_id``. All writes are
atomic: write temp -> fsync -> rename.
"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator

_SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class InvalidFileId(ValueError):
    """Raised when a file_id could not be derived / is unsafe."""


def _validate_file_id(file_id: str) -> None:
    # Guard against path traversal and weird characters.
    if not _SAFE_ID.match(file_id):
        raise InvalidFileId(f"unsafe file_id: {file_id!r}")


_SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    file_id          TEXT PRIMARY KEY,
    base_name        TEXT NOT NULL,
    ext              TEXT NOT NULL,
    owner_id         TEXT NOT NULL,
    size             INTEGER NOT NULL DEFAULT 0,
    version          TEXT NOT NULL,
    last_modified_ms INTEGER NOT NULL,
    created_ms       INTEGER NOT NULL
);
"""


@dataclass
class FileMeta:
    file_id: str
    base_name: str
    ext: str
    owner_id: str
    size: int
    version: str
    last_modified_ms: int
    created_ms: int

    @property
    def filename(self) -> str:
        return f"{self.base_name}.{self.ext}" if self.ext else self.base_name


def _now_ms() -> int:
    return int(time.time() * 1000)


def _version_for(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()[:32]


class FileStore:
    def __init__(self, files_root: str, db_path: str) -> None:
        self.files_root = os.path.abspath(files_root)
        self.db_path = os.path.abspath(db_path)
        os.makedirs(self.files_root, exist_ok=True)
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._local = threading.local()
        self._init_schema()

    # --- connection -------------------------------------------------------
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
        self._conn().executescript(_SCHEMA)

    # --- path mapping -----------------------------------------------------
    def path_for(self, file_id: str) -> str:
        _validate_file_id(file_id)
        path = os.path.join(self.files_root, file_id)
        real = os.path.realpath(path)
        root = os.path.realpath(self.files_root)
        if os.path.commonpath([root, real]) != root:
            raise InvalidFileId("path traversal detected")
        return real

    # --- CRUD -------------------------------------------------------------
    def get(self, file_id: str) -> FileMeta | None:
        row = self._conn().execute(
            "SELECT * FROM files WHERE file_id = ?", (file_id,)
        ).fetchone()
        return self._row_to_meta(row) if row else None

    @staticmethod
    def _row_to_meta(row: sqlite3.Row) -> FileMeta:
        return FileMeta(
            file_id=row["file_id"],
            base_name=row["base_name"],
            ext=row["ext"],
            owner_id=row["owner_id"],
            size=row["size"],
            version=row["version"],
            last_modified_ms=row["last_modified_ms"],
            created_ms=row["created_ms"],
        )

    def list_files(self) -> list[FileMeta]:
        rows = self._conn().execute(
            "SELECT * FROM files ORDER BY last_modified_ms DESC"
        ).fetchall()
        return [self._row_to_meta(r) for r in rows]

    def _new_file_id(self) -> str:
        while True:
            fid = os.urandom(9).hex()  # 18 hex chars, matches _SAFE_ID
            if self.get(fid) is None:
                return fid

    def add(self, *, filename: str, content: bytes, owner_id: str) -> FileMeta:
        filename = os.path.basename(filename)  # strip any directory components
        base, ext = os.path.splitext(filename)
        ext = ext.lstrip(".").lower()
        file_id = self._new_file_id()
        now = _now_ms()
        meta = FileMeta(
            file_id=file_id,
            base_name=base or "document",
            ext=ext,
            owner_id=owner_id,
            size=len(content),
            version=_version_for(content),
            last_modified_ms=now,
            created_ms=now,
        )
        self._atomic_write(file_id, content)
        with self._tx() as conn:
            conn.execute(
                """INSERT INTO files
                   (file_id, base_name, ext, owner_id, size, version, last_modified_ms, created_ms)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (meta.file_id, meta.base_name, meta.ext, meta.owner_id,
                 meta.size, meta.version, meta.last_modified_ms, meta.created_ms),
            )
        return meta

    def read_bytes(self, file_id: str) -> bytes:
        path = self.path_for(file_id)
        with open(path, "rb") as fh:
            return fh.read()

    def write_content(self, file_id: str, content: bytes) -> FileMeta:
        """Overwrite existing file content atomically; bump version."""
        meta = self.get(file_id)
        if meta is None:
            raise FileNotFoundError(file_id)
        self._atomic_write(file_id, content)
        new_version = _version_for(content)
        now = _now_ms()
        with self._tx() as conn:
            conn.execute(
                "UPDATE files SET size=?, version=?, last_modified_ms=? WHERE file_id=?",
                (len(content), new_version, now, file_id),
            )
        return self.get(file_id)  # type: ignore[return-value]

    def rename(self, file_id: str, new_name: str) -> FileMeta:
        new_name = os.path.basename(new_name)
        base, ext = os.path.splitext(new_name)
        ext = ext.lstrip(".").lower()
        with self._tx() as conn:
            conn.execute(
                "UPDATE files SET base_name=?, ext=?, last_modified_ms=? WHERE file_id=?",
                (base or new_name, ext, _now_ms(), file_id),
            )
        return self.get(file_id)  # type: ignore[return-value]

    def delete(self, file_id: str) -> bool:
        meta = self.get(file_id)
        if meta is None:
            return False
        try:
            os.remove(self.path_for(file_id))
        except FileNotFoundError:
            pass
        with self._tx() as conn:
            conn.execute("DELETE FROM files WHERE file_id = ?", (file_id,))
        return True

    # --- atomic write -----------------------------------------------------
    def _atomic_write(self, file_id: str, content: bytes) -> None:
        final_path = self.path_for(file_id)
        tmp_path = f"{final_path}.tmp.{os.getpid()}.{threading.get_ident()}"
        with open(tmp_path, "wb") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, final_path)
        # Best-effort dir fsync to persist the rename.
        try:
            dir_fd = os.open(os.path.dirname(final_path), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
