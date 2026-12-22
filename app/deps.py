"""FastAPI dependency wiring (settings, stores, discovery client).

Uses a module-level singleton container so tests can build an isolated app
with temp storage via :func:`create_app`.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.config import Settings, get_settings
from app.discovery import DiscoveryClient
from app.locks import LockStore
from app.storage import FileStore


@dataclass
class Container:
    settings: Settings
    files: FileStore
    locks: LockStore
    discovery: DiscoveryClient


def build_container(settings: Settings | None = None) -> Container:
    settings = settings or get_settings()
    files = FileStore(files_root=settings.files_root, db_path=settings.db_path)
    locks = LockStore(db_path=settings.db_path + ".locks", ttl_seconds=settings.lock_ttl_seconds)
    discovery = DiscoveryClient(
        url=settings.oos_discovery_url,
        timeout=settings.http_timeout_seconds,
        verify=not settings.allow_insecure_tls,
        refresh_seconds=settings.discovery_refresh_seconds,
    )
    return Container(settings=settings, files=files, locks=locks, discovery=discovery)
