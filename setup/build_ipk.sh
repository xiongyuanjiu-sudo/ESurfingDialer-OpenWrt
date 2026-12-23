#!/bin/bash
# Pure-POSIX OpenWrt .ipk packager for esurfing-setup (no OpenWrt SDK needed).
# Usage: build_ipk.sh <version> [out_dir]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
VERSION="${1:-1.0.0}"
OUT_DIR="${2:-$HERE/dist}"
mkdir -p "$OUT_DIR"

STAGE="$(mktemp -d)"
TMP="$(mktemp -d)"
trap 'rm -rf "$STAGE" "$TMP"' EXIT
mkdir -p "$STAGE/control" "$STAGE/data"

cp -R "$HERE/files/." "$STAGE/data/"
chmod 0755 "$STAGE/data/usr/sbin/esurfing-setup"
chmod 0644 "$STAGE/data/etc/profile.d/99-esurfing-setup.sh"

cat > "$STAGE/control/control" <<EOF
Package: esurfing-setup
Version: ${VERSION}-1
Architecture: all
Depends: uci, busybox
Maintainer: ESurfingDialer
Section: net
Priority: optional
Description: ESurfingDialer / WireGuard first-login interactive setup wizard.
 Generates UCI for esurfing-dialer legs, optional dual-leg macvlan + mwan3 +
 firewall wiring, and optional WireGuard (wg0, vpn zone, Allow-WireGuard,
 wg-agent host, router SSH key). Backs up configs; supports --dry-run.
EOF
chmod 0644 "$STAGE/control/control"

printf '2.0\n' > "$TMP/debian-binary"
(cd "$STAGE/control" && tar --owner=0 --group=0 -czf "$TMP/control.tar.gz" .)
(cd "$STAGE/data" && tar --owner=0 --group=0 -czf "$TMP/data.tar.gz" .)
OUT_ABS="$(cd "$OUT_DIR" && pwd)/esurfing-setup_${VERSION}-1_all.ipk"
(cd "$TMP" && tar --owner=0 --group=0 -czf "$OUT_ABS" ./debian-binary ./control.tar.gz ./data.tar.gz)
echo "Built: $OUT_ABS"
