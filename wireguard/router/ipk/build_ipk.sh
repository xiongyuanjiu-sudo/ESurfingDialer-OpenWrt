#!/bin/bash
# Pure-POSIX OpenWrt .ipk packager for wg-agent (works on any Linux host without the OpenWrt SDK).
# Usage: build_ipk.sh <version> [out_dir]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
VERSION="${1:-1.0.0}"
OUT_DIR="${2:-$HERE/dist}"
mkdir -p "$OUT_DIR"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/control" "$STAGE/data"

cp "$HERE/wg-agent/control/control.in" "$STAGE/control/control"
sed -i "s|@VERSION@|$VERSION|" "$STAGE/control/control"
cp "$HERE/wg-agent/control/conffiles" "$STAGE/control/conffiles"
cp "$HERE/wg-agent/control/postinst" "$STAGE/control/postinst"
cp "$HERE/wg-agent/control/prerm" "$STAGE/control/prerm"
chmod 0644 "$STAGE/control/control" "$STAGE/control/conffiles"
chmod 0755 "$STAGE/control/postinst" "$STAGE/control/prerm"

cp -R "$HERE/wg-agent/files/." "$STAGE/data/"
chmod 0755 "$STAGE/data/usr/sbin/wg-agent" "$STAGE/data/etc/hotplug.d/iface/99-wg-agent"
chmod 0644 "$STAGE/data/etc/config/wg-agent" \
	"$STAGE/data/usr/share/nftables.d/chain-post/mangle_postrouting/30-wg0-mss.nft" \
	"$STAGE/data/lib/upgrade/keep.d/wg-agent"

TMP="$(mktemp -d)"
trap 'rm -rf "$STAGE" "$TMP"' EXIT
printf '2.0\n' > "$TMP/debian-binary"
(cd "$STAGE/control" && tar --owner=0 --group=0 -czf "$TMP/control.tar.gz" .)
(cd "$STAGE/data" && tar --owner=0 --group=0 -czf "$TMP/data.tar.gz" .)

OUT_ABS="$(cd "$OUT_DIR" && pwd)/wg-agent_${VERSION}-1_all.ipk"
(cd "$TMP" && tar --owner=0 --group=0 -czf "$OUT_ABS" ./debian-binary ./control.tar.gz ./data.tar.gz)
echo "Built: $OUT_ABS"
