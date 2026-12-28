#!/bin/sh
# Build static musl release binaries of veilmesh-daemon for OpenWrt routers.
# Targets:
#   - x86_64-unknown-linux-musl  (x86 soft-routers)
#   - aarch64-unknown-linux-musl (ARM64 routers: NanoPi R4S/R6S, MT798x, etc.)
#
# Recommended Cargo release profile snippet for smallest binary size:
#   [profile.release]
#   opt-level = "z"
#   lto = true
#   codegen-units = 1
#   panic = "abort"
#   strip = true

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${OUT_DIR:-$WORKSPACE_DIR/dist/openwrt}"

TARGETS="${TARGETS:-x86_64-unknown-linux-musl aarch64-unknown-linux-musl}"

mkdir -p "$OUT_DIR"

for target in $TARGETS; do
    echo "==> Building veilmesh-daemon for $target"
    if ! rustup target list --installed | grep -qx "$target"; then
        echo "    Note: target $target not installed; run: rustup target add $target"
        exit 1
    fi

    CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
    CARGO_PROFILE_RELEASE_LTO=true \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
    CARGO_PROFILE_RELEASE_STRIP=true \
    cargo build \
        --manifest-path "$WORKSPACE_DIR/Cargo.toml" \
        -p node-daemon \
        --release \
        --target "$target"

    SRC_BIN="${CARGO_TARGET_DIR:-$WORKSPACE_DIR/target}/$target/release/veilmesh-daemon"
    DST_BIN="$OUT_DIR/veilmesh-daemon-$target"
    cp "$SRC_BIN" "$DST_BIN"
    if command -v strip >/dev/null 2>&1; then
        strip "$DST_BIN" 2>/dev/null || true
    fi
    ls -lh "$DST_BIN"
done

echo "==> Done. Artifacts written to $OUT_DIR"
