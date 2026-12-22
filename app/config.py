"""Application configuration.

All settings are sourced from environment variables (12-factor). See
``.env.example`` for the full list and defaults.

Reference for WOPI behaviour driven by these knobs:
https://learn.microsoft.com/en-us/microsoft-365/cloud-storage-partner-program/rest/
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache


def _bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    raw = os.getenv(name)
    try:
        return int(raw) if raw not in (None, "") else default
    except ValueError:
        return default


@dataclass
class Settings:
    # --- Core / paths -----------------------------------------------------
    host_base_url: str = field(
        default_factory=lambda: os.getenv("WOPI_HOST_BASE_URL", "http://localhost:8000").rstrip("/")
    )
    files_root: str = field(default_factory=lambda: os.getenv("WOPI_FILES_ROOT", "./data/files"))
    db_path: str = field(default_factory=lambda: os.getenv("WOPI_DB_PATH", "./data/wopi.db"))
    templates_dir: str = field(default_factory=lambda: os.getenv("WOPI_TEMPLATES_DIR", "./templates"))
    static_dir: str = field(default_factory=lambda: os.getenv("WOPI_STATIC_DIR", "./static"))

    # --- Security / tokens -----------------------------------------------
    secret_key: str = field(default_factory=lambda: os.getenv("WOPI_SECRET_KEY", ""))
    token_ttl_seconds: int = field(default_factory=lambda: _int("WOPI_TOKEN_TTL_SECONDS", 3600))

    # --- OOS / discovery --------------------------------------------------
    oos_discovery_url: str = field(
        default_factory=lambda: os.getenv("OOS_DISCOVERY_URL", "https://oos.example.local/hosting/discovery")
    )
    oos_origin: str = field(default_factory=lambda: os.getenv("OOS_ORIGIN", "").rstrip("/"))
    ui_llcc: str = field(default_factory=lambda: os.getenv("WOPI_UI_LLCC", "ru-RU"))
    dc_llcc: str = field(default_factory=lambda: os.getenv("WOPI_DC_LLCC", "ru-RU"))
    disable_chat: str = field(default_factory=lambda: os.getenv("WOPI_DISABLE_CHAT", "true"))
    discovery_refresh_seconds: int = field(
        default_factory=lambda: _int("WOPI_DISCOVERY_REFRESH_SECONDS", 3600)
    )
    http_timeout_seconds: float = field(default_factory=lambda: float(_int("WOPI_HTTP_TIMEOUT_SECONDS", 10)))
    allow_insecure_tls: bool = field(default_factory=lambda: _bool("WOPI_ALLOW_INSECURE_TLS", False))

    # --- Locks ------------------------------------------------------------
    lock_ttl_seconds: int = field(default_factory=lambda: _int("WOPI_LOCK_TTL_SECONDS", 1800))
    max_lock_bytes: int = field(default_factory=lambda: _int("WOPI_MAX_LOCK_BYTES", 1024))

    # --- Storage limits ---------------------------------------------------
    max_file_size_bytes: int = field(
        default_factory=lambda: _int("WOPI_MAX_FILE_SIZE_BYTES", 250 * 1024 * 1024)
    )
    put_max_body_bytes: int = field(
        default_factory=lambda: _int("WOPI_PUT_MAX_BODY_BYTES", 250 * 1024 * 1024)
    )

    # --- Proof-key validation (M3) ---------------------------------------
    proof_keys_enabled: bool = field(default_factory=lambda: _bool("WOPI_PROOF_KEYS_ENABLED", True))
    # Dev-only escape hatch to run against a stub / isolated stand without real OOS keys.
    allow_disable_proof: bool = field(default_factory=lambda: _bool("WOPI_ALLOW_DISABLE_PROOF", False))
    proof_timestamp_tolerance_minutes: int = field(
        default_factory=lambda: _int("WOPI_PROOF_TIMESTAMP_TOLERANCE_MINUTES", 20)
    )

    # --- Misc -------------------------------------------------------------
    owner_id: str = field(default_factory=lambda: os.getenv("WOPI_OWNER_ID", "wopi-host"))
    log_level: str = field(default_factory=lambda: os.getenv("WOPI_LOG_LEVEL", "INFO"))

    def __post_init__(self) -> None:
        if not self.secret_key:
            # A stable dev fallback so the app boots out-of-the-box; production
            # MUST set WOPI_SECRET_KEY (enforced by scripts/check_config.py).
            self.secret_key = "dev-insecure-secret-change-me"
        if not self.oos_origin:
            # Derive origin from the discovery URL when not explicitly configured.
            self.oos_origin = _origin_from_url(self.oos_discovery_url)

    @property
    def proof_enforced(self) -> bool:
        """Proof validation is on unless globally disabled.

        Disabling is only honoured when the explicit dev escape hatch
        (WOPI_ALLOW_DISABLE_PROOF=true) is also set — production keeps it
        false, so proof validation can never be silently turned off.
        """
        if self.proof_keys_enabled:
            return True
        # proof_keys_enabled=false is a dev-only mode; require the opt-out flag.
        return not self.allow_disable_proof


def _origin_from_url(url: str) -> str:
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return ""
    return f"{parts.scheme}://{parts.netloc}"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
