#!/usr/bin/env bash
# Pure-POSIX OpenWrt .ipk packager (works on any Linux host without the full OpenWrt SDK).
set -euo pipefail

PKG_TYPE="$1" # "bin" or "luci"
VERSION="${2:-1.0.0}"
OUT_DIR="${3:-dist}"
mkdir -p "$OUT_DIR"

build_ipk() {
    local stage="$1"
    local out_file="$2"
    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' RETURN

    printf '2.0\n' > "$tmp/debian-binary"
    (cd "$stage/control" && tar --owner=0 --group=0 -czf "$tmp/control.tar.gz" .)
    (cd "$stage/data" && tar --owner=0 --group=0 -czf "$tmp/data.tar.gz" .)
    (cd "$tmp" && tar --owner=0 --group=0 -czf "$out_file" ./debian-binary ./control.tar.gz ./data.tar.gz)
}

if [ "$PKG_TYPE" = "bin" ]; then
    BIN_PATH="$4"
    ARCH_NAME="$5"
    STAGE="$(mktemp -d)"
    mkdir -p "$STAGE/control" "$STAGE/data/usr/bin" "$STAGE/data/etc/config" "$STAGE/data/etc/init.d" "$STAGE/data/etc/hotplug.d/iface"

    cp "$BIN_PATH" "$STAGE/data/usr/bin/esurfing-dialer"
    chmod 0755 "$STAGE/data/usr/bin/esurfing-dialer"
    cp openwrt/files/etc/config/esurfing-dialer "$STAGE/data/etc/config/esurfing-dialer"
    chmod 0600 "$STAGE/data/etc/config/esurfing-dialer"
    cp openwrt/files/etc/init.d/esurfing-dialer "$STAGE/data/etc/init.d/esurfing-dialer"
    chmod 0755 "$STAGE/data/etc/init.d/esurfing-dialer"
    cp openwrt/files/etc/hotplug.d/iface/99-esurfing-dialer "$STAGE/data/etc/hotplug.d/iface/99-esurfing-dialer"
    chmod 0755 "$STAGE/data/etc/hotplug.d/iface/99-esurfing-dialer"

    cat > "$STAGE/control/control" <<EOF
Package: esurfing-dialer
Version: ${VERSION}-1
Architecture: ${ARCH_NAME}
Maintainer: ESurfingDialer
Section: net
Priority: optional
Description: Pure-Rust multi-leg CCTP + optional H3C Portal campus network daemon for OpenWrt/ImmortalWrt.
EOF

    cat > "$STAGE/control/conffiles" <<EOF
/etc/config/esurfing-dialer
EOF

    cat > "$STAGE/control/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
chmod 600 /etc/config/esurfing-dialer 2>/dev/null || true
chmod 755 /etc/init.d/esurfing-dialer /etc/hotplug.d/iface/99-esurfing-dialer /usr/bin/esurfing-dialer 2>/dev/null || true
/etc/init.d/esurfing-dialer enable 2>/dev/null || true
exit 0
EOF
    chmod 0755 "$STAGE/control/postinst"

    OUT_ABS="$(realpath "$OUT_DIR")/esurfing-dialer_${VERSION}-1_${ARCH_NAME}.ipk"
    build_ipk "$STAGE" "$OUT_ABS"
    rm -rf "$STAGE"
    echo "Built: $OUT_ABS"
elif [ "$PKG_TYPE" = "luci" ]; then
    STAGE="$(mktemp -d)"
    mkdir -p "$STAGE/control" "$STAGE/data/www" "$STAGE/data/usr/share/luci/menu.d" "$STAGE/data/usr/share/rpcd/acl.d"

    cp -r openwrt/luci-app-esurfing-dialer/htdocs/* "$STAGE/data/www/"
    cp openwrt/luci-app-esurfing-dialer/root/usr/share/luci/menu.d/* "$STAGE/data/usr/share/luci/menu.d/"
    cp openwrt/luci-app-esurfing-dialer/root/usr/share/rpcd/acl.d/* "$STAGE/data/usr/share/rpcd/acl.d/"

    cat > "$STAGE/control/control" <<EOF
Package: luci-app-esurfing-dialer
Version: ${VERSION}-1
Architecture: all
Depends: esurfing-dialer, luci-base
Maintainer: ESurfingDialer
Section: luci
Priority: optional
Description: Pure-JS LuCI web interface for ESurfingDialer multi-leg daemon.
EOF

    cat > "$STAGE/control/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/* 2>/dev/null || true
/etc/init.d/rpcd restart 2>/dev/null || true
exit 0
EOF
    chmod 0755 "$STAGE/control/postinst"

    OUT_ABS="$(realpath "$OUT_DIR")/luci-app-esurfing-dialer_${VERSION}-1_all.ipk"
    build_ipk "$STAGE" "$OUT_ABS"
    rm -rf "$STAGE"
    echo "Built: $OUT_ABS"
else
    echo "Usage: $0 bin <version> <out_dir> <binary_path> <ipk_arch> | luci <version> <out_dir>"
    exit 1
fi
