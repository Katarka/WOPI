"""Discovery document fetching, caching and urlsrc placeholder substitution.

Fetches ``https://<oos>/hosting/discovery`` (an XML <wopi-discovery> doc),
caches it + the proof keys, and exposes:
  * per-extension action URLs (view / edit),
  * placeholder replacement of urlsrc tokens,
  * automatic refresh on key rotation or validation errors.

Reference: https://learn.microsoft.com/en-us/microsoft-365/cloud-storage-partner-program/online/discovery
"""

from __future__ import annotations

import re
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

import httpx

from app.proof import ProofKey


# Matches a single discovery placeholder like "<ui=UI_LLCC&>" or "<rs=DC_LLCC&>".
_PLACEHOLDER = re.compile(r"<[^<>]*>")


@dataclass
class ActionInfo:
    name: str          # e.g. "View", "Edit", "FormSettings"
    url_src: str       # raw urlsrc with placeholders
    is_default: bool = False


@dataclass
class DiscoveryData:
    netzone_name: str
    actions: dict[str, list[ActionInfo]] = field(default_factory=dict)  # ext -> actions
    proof_key: ProofKey | None = None
    old_proof_key: ProofKey | None = None
    fetched_at: float = 0.0

    def best_action(self, ext: str, wanted: str) -> ActionInfo | None:
        """Return the action for an extension, preferring exact `wanted`, then default."""
        acts = self.actions.get(ext.lower())
        if not acts:
            return None
        wanted_lower = wanted.lower()
        for a in acts:
            if a.name.lower() == wanted_lower:
                return a
        for a in acts:
            if a.is_default:
                return a
        return acts[0] if acts else None


def parse_discovery(xml_text: str) -> DiscoveryData:
    root = ET.fromstring(xml_text)
    data = DiscoveryData(netzone_name=root.attrib.get("netzone", ""), fetched_at=time.time())

    for net_zone in root.findall("net-zone"):
        for app in net_zone.findall("app"):
            ext = app.attrib.get("name", "")
            bucket = data.actions.setdefault(ext, [])
            for act in app.findall("action"):
                bucket.append(
                    ActionInfo(
                        name=act.attrib.get("name", ""),
                        url_src=act.attrib.get("urlsrc", ""),
                        is_default=act.attrib.get("default") == "true",
                    )
                )
            # Proof keys live under net-zone[@name="external"/"inside"] apps too.
            for pf in app.findall("proof-key"):
                _apply_proof_key(data, pf.attrib)

    # Also scan any top-level proof-key elements.
    for pf in root.iter("proof-key"):
        _apply_proof_key(data, pf.attrib)

    return data


def _apply_proof_key(data: DiscoveryData, attrib: dict) -> None:
    mod = attrib.get("modulus")
    exp = attrib.get("exponent")
    if mod and exp:
        data.proof_key = ProofKey(modulus_b64=mod, exponent_b64=exp)
    old_mod = attrib.get("oldmodulus")
    old_exp = attrib.get("oldexponent")
    if old_mod and old_exp:
        data.old_proof_key = ProofKey(modulus_b64=old_mod, exponent_b64=old_exp)


def substitute_placeholders(
    url_src: str,
    *,
    ui_llcc: str,
    dc_llcc: str,
    disable_chat: str,
) -> str:
    """Replace known discovery placeholders; strip any remaining ones.

    Rules requested:
      <ui=UI_LLCC&>   -> ui=<UI_LLCC>&
      <rs=DC_LLCC&>   -> rs=<DC_LLCC>&
      <dchat=DISABLE_CHAT&> -> dchat=<value>&
      any other <...> token -> removed
    """
    result = url_src
    # Normalise the trailing '&' inside the placeholder so we can rebuild cleanly.
    def repl(match: re.Match[str]) -> str:
        inner = match.group(0)[1:-1]  # strip < >
        key, _, value = inner.partition("=")
        key = key.strip().lower()
        value = value.rstrip("&").strip()
        if key == "ui":
            return f"ui={ui_llcc}&"
        if key == "rs":
            return f"rs={dc_llcc}&"
        if key == "dchat":
            return f"dchat={disable_chat}&"
        # Known-but-drop placeholders (wopibg, wopisrc handled elsewhere, etc.)
        _ = value
        return ""

    result = _PLACEHOLDER.sub(repl, result)
    return result


class DiscoveryClient:
    """Thread-safe cached discovery fetcher with refresh-on-error support."""

    def __init__(
        self,
        *,
        url: str,
        timeout: float = 10.0,
        verify: bool = True,
        refresh_seconds: int = 3600,
    ) -> None:
        self.url = url
        self.timeout = timeout
        self.verify = verify
        self.refresh_seconds = refresh_seconds
        self._lock = threading.Lock()
        self._data: DiscoveryData | None = None
        self._last_attempt = 0.0

    @property
    def data(self) -> DiscoveryData | None:
        return self._data

    def ensure_fresh(self, force: bool = False) -> DiscoveryData | None:
        now = time.time()
        stale = self._data is None or (now - self._data.fetched_at) > self.refresh_seconds
        if not force and not stale:
            return self._data
        with self._lock:
            # Re-check after acquiring lock.
            now = time.time()
            stale = self._data is None or (now - self._data.fetched_at) > self.refresh_seconds
            if not force and not stale:
                return self._data
            if now - self._last_attempt < 5 and not force:
                return self._data  # throttle hammering
            self._last_attempt = now
            try:
                text = self._fetch()
                self._data = parse_discovery(text)
            except Exception:
                # Keep serving stale cache on transient failure.
                return self._data
        return self._data

    def invalidate(self) -> None:
        """Force a refetch next time (e.g. after a proof-validation error)."""
        with self._lock:
            self._data = None
            self._last_attempt = 0.0

    def _fetch(self) -> str:
        with httpx.Client(timeout=self.timeout, verify=self.verify) as client:
            resp = client.get(self.url, headers={"Accept": "application/xml"})
            resp.raise_for_status()
            return resp.text
