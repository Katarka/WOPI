#!/bin/bash
# Build wopi-host .deb from the repository root.
# Usage: packaging/build-deb.sh [version]   (default 1.0.0)
set -euo pipefail

VERSION="${1:-1.0.0}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE="$(mktemp -d /tmp/wopi-host-build.XXXXXX)"
PKG="wopi-host-$VERSION"
trap 'rm -rf "$STAGE"' EXIT

echo "[build-deb] staging $PKG in $STAGE"
mkdir -p "$STAGE/$PKG"
rsync -a --exclude .git --exclude .venv --exclude data --exclude dist \
      --exclude .pytest_cache --exclude __pycache__ --exclude '*.pyc' \
      --exclude 'tests' --exclude '.env' \
      "$ROOT"/ "$STAGE/$PKG"/
cp -r "$ROOT/packaging/debian" "$STAGE/$PKG/debian"
chmod +x "$STAGE/$PKG/debian/rules" "$STAGE/$PKG/debian/postinst" \
         "$STAGE/$PKG/debian/prerm" "$STAGE/$PKG/debian/postrm" \
         "$STAGE/$PKG/packaging/scripts/configure-wopi-host"

( cd "$STAGE/$PKG" && dpkg-buildpackage -us -uc -b -tc ) >/dev/null

OUT="$ROOT/dist"
mkdir -p "$OUT"
mv "$STAGE"/*.deb "$STAGE"/*.changes "$OUT"/ 2>/dev/null || true
echo "[build-deb] artifacts:"
ls -la "$OUT"/*.deb
