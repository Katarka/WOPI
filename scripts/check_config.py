#!/usr/bin/env python3
"""Production configuration sanity check.

Run before deploying (``make check-config``). Exits non-zero with a list of
problems if the environment looks unsafe for production:

* WOPI_SECRET_KEY missing / left at the dev fallback
* proof keys disabled without the explicit dev escape hatch
* WOPI_HOST_BASE_URL not https (OOS requires TLS in production)
* storage paths not absolute (systemd WorkingDirectory pitfalls)

Usage:
    python scripts/check_config.py            # checks current environment
    set -a; . ./.env; set +a; python scripts/check_config.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.config import Settings  # noqa: E402


def main() -> int:
    s = Settings()
    problems: list[str] = []
    warnings: list[str] = []

    if not os.getenv("WOPI_SECRET_KEY"):
        problems.append("WOPI_SECRET_KEY is not set — tokens are forgeable.")
    elif s.secret_key == "dev-insecure-secret-change-me":
        problems.append("WOPI_SECRET_KEY is the insecure dev fallback.")

    if not s.host_base_url.startswith("https://"):
        problems.append(
            f"WOPI_HOST_BASE_URL={s.host_base_url!r} is not https. OOS must call the host over TLS."
        )

    if not s.proof_keys_enabled:
        if s.allow_disable_proof:
            warnings.append(
                "Proof-key validation DISABLED via dev escape hatch — never do this in production."
            )
        else:
            problems.append(
                "WOPI_PROOF_KEYS_ENABLED=false but WOPI_ALLOW_DISABLE_PROOF is not true; "
                "the app will still enforce proof validation (fail-closed)."
            )

    for name, value in (("WOPI_FILES_ROOT", s.files_root), ("WOPI_DB_PATH", s.db_path)):
        if not os.path.isabs(value):
            warnings.append(f"{name}={value!r} is relative; prefer an absolute path under /var/lib/wopi-host.")

    if s.lock_ttl_seconds > 1800:
        warnings.append("WOPI_LOCK_TTL_SECONDS > 1800; the WOPI spec caps locks at 30 minutes.")

    if str(s.oos_discovery_url).endswith("example.local/hosting/discovery"):
        warnings.append("OOS_DISCOVERY_URL still points to the example placeholder.")

    for w in warnings:
        print(f"WARN: {w}")
    for p in problems:
        print(f"ERROR: {p}")

    if problems:
        print(f"\nConfig check FAILED ({len(problems)} error(s), {len(warnings)} warning(s)).")
        return 1
    print(f"Config check OK ({len(warnings)} warning(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
