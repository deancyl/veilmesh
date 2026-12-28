#!/bin/sh
# Package veilmesh-daemon static musl binary and OpenWrt scripts into a standard .ipk archive.
# Output layout conforms to opkg/ipk: gzipped tar containing debian-binary, control.tar.gz, data.tar.gz.
#
# Usage:
#   sh openwrt/build-openwrt-ipk.sh --dry-run
#   sh openwrt/build-openwrt-ipk.sh --version 0.0.1 --arch x86_64 --bin dist/openwrt/veilmesh-daemon-x86_64-unknown-linux-musl

set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_DIR="$(dirname -- "$SCRIPT_DIR")"
OUT_DIR="${OUT_DIR:-$REPO_DIR/dist/openwrt}"
PKG_NAME="veilmesh"
LUCI_PKG_NAME="luci-app-veilmesh"
PKG_VERSION="0.0.1"
PKG_ARCH="x86_64"
BIN_PATH=""
DRY_RUN=0
INCLUDE_LUCI=0
LUCI_DIR="$SCRIPT_DIR/luci-app-veilmesh"

usage() {
    cat <<EOF
Usage: $0 [options]
  --version <ver>   Package version (default: $PKG_VERSION)
  --arch <arch>     OpenWrt architecture (default: $PKG_ARCH; e.g. x86_64, aarch64_generic)
  --bin <path>      Path to compiled veilmesh-daemon musl binary
  --out-dir <dir>   Output directory (default: $OUT_DIR)
  --include-luci    Also package luci-app-veilmesh_<ver>_all.ipk alongside daemon .ipk
  --dry-run         Print packaging plan and validate layout without requiring compiled binary
  -h, --help        Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            PKG_VERSION="${2:-}"
            shift 2
            ;;
        --arch)
            PKG_ARCH="${2:-}"
            shift 2
            ;;
        --bin)
            BIN_PATH="${2:-}"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="${2:-}"
            shift 2
            ;;
        --include-luci)
            INCLUDE_LUCI=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

# Normalize tag-like or empty version strings for ipk metadata.
case "$PKG_VERSION" in
    ""|main|refs/*)
        PKG_VERSION="0.0.1"
        ;;
esac

if [ -z "$BIN_PATH" ]; then
    case "$PKG_ARCH" in
        x86_64)
            BIN_PATH="$OUT_DIR/veilmesh-daemon-x86_64-unknown-linux-musl"
            ;;
        aarch64*|arm64)
            BIN_PATH="$OUT_DIR/veilmesh-daemon-aarch64-unknown-linux-musl"
            ;;
        *)
            BIN_PATH="$OUT_DIR/veilmesh-daemon-$PKG_ARCH"
            ;;
    esac
fi

IPK_FILE="$OUT_DIR/${PKG_NAME}_${PKG_VERSION}_${PKG_ARCH}.ipk"
LUCI_IPK_FILE="$OUT_DIR/${LUCI_PKG_NAME}_${PKG_VERSION}_all.ipk"

validate_luci_layout() {
    for rel in \
        "Makefile" \
        "root/etc/config/veilmesh" \
        "root/etc/uci-defaults/30_luci-app-veilmesh" \
        "root/usr/share/luci/menu.d/luci-app-veilmesh.json" \
        "root/usr/share/rpcd/acl.d/luci-app-veilmesh.json" \
        "root/usr/libexec/rpcd/luci.veilmesh" \
        "root/www/luci-static/resources/view/veilmesh/overview.js" \
        "root/www/luci-static/resources/view/veilmesh/config.js" \
        "root/www/luci-static/resources/view/veilmesh/routing.js" \
        "root/www/luci-static/resources/view/veilmesh/openclash.js"; do
        if [ ! -f "$LUCI_DIR/$rel" ]; then
            echo "Error: required LuCI file missing: $LUCI_DIR/$rel" >&2
            exit 1
        fi
    done
}

build_luci_ipk() {
    validate_luci_layout
    LUCI_STAGE="$(mktemp -d)"
    trap 'rm -rf "$LUCI_STAGE"' EXIT INT TERM
    mkdir -p "$LUCI_STAGE/control" "$LUCI_STAGE/data" "$OUT_DIR"

    printf '2.0\n' > "$LUCI_STAGE/debian-binary"

    cat > "$LUCI_STAGE/control/control" <<EOF
Package: $LUCI_PKG_NAME
Version: $PKG_VERSION
Architecture: all
Section: luci
Priority: optional
Depends: luci-base, $PKG_NAME
Maintainer: VeilMesh Contributors
Description: LuCI support for VeilMesh (Experimental; not yet verified on physical router)
EOF

    cat > "$LUCI_STAGE/control/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
chmod 0755 /usr/libexec/rpcd/luci.veilmesh /etc/uci-defaults/30_luci-app-veilmesh
/etc/uci-defaults/30_luci-app-veilmesh >/dev/null 2>&1 || true
exit 0
EOF
    chmod 0755 "$LUCI_STAGE/control/postinst"

    cat > "$LUCI_STAGE/control/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
rm -f /tmp/luci-indexcache /tmp/luci-modulecache/* 2>/dev/null || true
exit 0
EOF
    chmod 0755 "$LUCI_STAGE/control/prerm"

    cp -R "$LUCI_DIR/root/." "$LUCI_STAGE/data/"
    chmod 0755 "$LUCI_STAGE/data/usr/libexec/rpcd/luci.veilmesh"
    chmod 0755 "$LUCI_STAGE/data/etc/uci-defaults/30_luci-app-veilmesh"

    tar --numeric-owner --owner=0 --group=0 -czf "$LUCI_STAGE/control.tar.gz" -C "$LUCI_STAGE/control" .
    tar --numeric-owner --owner=0 --group=0 -czf "$LUCI_STAGE/data.tar.gz" -C "$LUCI_STAGE/data" .
    tar --numeric-owner --owner=0 --group=0 -czf "$LUCI_IPK_FILE" -C "$LUCI_STAGE" debian-binary control.tar.gz data.tar.gz
    rm -rf "$LUCI_STAGE"
    trap - EXIT INT TERM
    echo "Built $LUCI_IPK_FILE"
}

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] Would package $IPK_FILE"
    echo "[dry-run]   binary:   $BIN_PATH -> /usr/bin/veilmesh-daemon"
    echo "[dry-run]   init:     $SCRIPT_DIR/veilmesh.init -> /etc/init.d/veilmesh"
    echo "[dry-run]   fw4:      $SCRIPT_DIR/veilmesh-fw4.sh -> /usr/libexec/veilmesh/veilmesh-fw4.sh"
    echo "[dry-run]   hook:     $SCRIPT_DIR/openclash-bypass-hook.sh -> /usr/libexec/veilmesh/openclash-bypass-hook.sh"
    echo "[dry-run]   panel:    $REPO_DIR/apps/panel-web -> /usr/share/veilmesh/panel-web"
    echo "[dry-run]   client:   $REPO_DIR/apps/client-web -> /usr/share/veilmesh/client-web"
    echo "[dry-run]   archive:  debian-binary (2.0), control.tar.gz, data.tar.gz"
    if [ "$INCLUDE_LUCI" -eq 1 ]; then
        validate_luci_layout
        echo "[dry-run] Would package $LUCI_IPK_FILE"
        echo "[dry-run]   source:   $LUCI_DIR/root/ -> /"
        echo "[dry-run]   depends:  luci-base, $PKG_NAME"
        echo "[dry-run]   archive:  debian-binary (2.0), control.tar.gz, data.tar.gz"
    fi
    exit 0
fi

if [ ! -f "$BIN_PATH" ]; then
    echo "Error: binary not found: $BIN_PATH" >&2
    exit 1
fi

for req in "$SCRIPT_DIR/veilmesh.init" "$SCRIPT_DIR/veilmesh-fw4.sh" "$SCRIPT_DIR/openclash-bypass-hook.sh"; do
    if [ ! -f "$req" ]; then
        echo "Error: required OpenWrt script missing: $req" >&2
        exit 1
    fi
done

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT INT TERM

mkdir -p "$STAGE_DIR/control" "$STAGE_DIR/data/usr/bin" \
    "$STAGE_DIR/data/etc/init.d" "$STAGE_DIR/data/usr/libexec/veilmesh" \
    "$STAGE_DIR/data/usr/share/veilmesh" \
    "$OUT_DIR"

printf '2.0\n' > "$STAGE_DIR/debian-binary"

cat > "$STAGE_DIR/control/control" <<EOF
Package: $PKG_NAME
Version: $PKG_VERSION
Architecture: $PKG_ARCH
Section: net
Priority: optional
Maintainer: VeilMesh Contributors
Description: Clean-room private P2P mesh daemon for OpenWrt with fw4 SO_MARK coexistence
EOF

cat > "$STAGE_DIR/control/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
chmod 0755 /usr/bin/veilmesh-daemon /etc/init.d/veilmesh /usr/libexec/veilmesh/*.sh
/etc/init.d/veilmesh enable 2>/dev/null || true
exit 0
EOF
chmod 0755 "$STAGE_DIR/control/postinst"

cat > "$STAGE_DIR/control/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
/etc/init.d/veilmesh stop 2>/dev/null || true
/etc/init.d/veilmesh disable 2>/dev/null || true
exit 0
EOF
chmod 0755 "$STAGE_DIR/control/prerm"

cp "$BIN_PATH" "$STAGE_DIR/data/usr/bin/veilmesh-daemon"
chmod 0755 "$STAGE_DIR/data/usr/bin/veilmesh-daemon"
cp "$SCRIPT_DIR/veilmesh.init" "$STAGE_DIR/data/etc/init.d/veilmesh"
chmod 0755 "$STAGE_DIR/data/etc/init.d/veilmesh"
cp "$SCRIPT_DIR/veilmesh-fw4.sh" "$STAGE_DIR/data/usr/libexec/veilmesh/veilmesh-fw4.sh"
chmod 0755 "$STAGE_DIR/data/usr/libexec/veilmesh/veilmesh-fw4.sh"
cp "$SCRIPT_DIR/openclash-bypass-hook.sh" "$STAGE_DIR/data/usr/libexec/veilmesh/openclash-bypass-hook.sh"
chmod 0755 "$STAGE_DIR/data/usr/libexec/veilmesh/openclash-bypass-hook.sh"

if [ -d "$REPO_DIR/apps/panel-web" ]; then
    mkdir -p "$STAGE_DIR/data/usr/share/veilmesh/panel-web"
    cp -R "$REPO_DIR/apps/panel-web/." "$STAGE_DIR/data/usr/share/veilmesh/panel-web/"
fi
if [ -d "$REPO_DIR/apps/client-web" ]; then
    mkdir -p "$STAGE_DIR/data/usr/share/veilmesh/client-web"
    cp -R "$REPO_DIR/apps/client-web/." "$STAGE_DIR/data/usr/share/veilmesh/client-web/"
fi

tar --numeric-owner --owner=0 --group=0 -czf "$STAGE_DIR/control.tar.gz" -C "$STAGE_DIR/control" .
tar --numeric-owner --owner=0 --group=0 -czf "$STAGE_DIR/data.tar.gz" -C "$STAGE_DIR/data" .
tar --numeric-owner --owner=0 --group=0 -czf "$IPK_FILE" -C "$STAGE_DIR" debian-binary control.tar.gz data.tar.gz

echo "Built $IPK_FILE"

if [ "$INCLUDE_LUCI" -eq 1 ]; then
    build_luci_ipk
fi
