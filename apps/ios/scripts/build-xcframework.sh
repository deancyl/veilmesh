#!/usr/bin/env sh
# Build VeilMeshFFI.xcframework for iOS device and simulator (macOS host required).
# Ready for future Apple Developer paid signing.
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
IOS_DIR="$(dirname -- "$SCRIPT_DIR")"
REPO_DIR="$(dirname -- "$(dirname -- "$IOS_DIR")")"
MANIFEST="$REPO_DIR/crates/core-ffi/Cargo.toml"
HEADER_DIR="$REPO_DIR/crates/core-ffi/include"
OUT_DIR="$IOS_DIR/Frameworks"
XCFRAMEWORK="$OUT_DIR/VeilMeshFFI.xcframework"

if [ "$(uname -s)" != "Darwin" ]; then
    echo "Error: build-xcframework.sh must run on macOS with Xcode installed." >&2
    exit 1
fi

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/Library/Caches/veilmesh-target-ffi}"

cargo build --manifest-path "$MANIFEST" --release --target aarch64-apple-ios
cargo build --manifest-path "$MANIFEST" --release --target aarch64-apple-ios-sim

mkdir -p "$OUT_DIR"
rm -rf "$XCFRAMEWORK"

xcodebuild -create-xcframework \
    -library "$CARGO_TARGET_DIR/aarch64-apple-ios/release/libveilmesh_ffi.a" \
    -headers "$HEADER_DIR" \
    -library "$CARGO_TARGET_DIR/aarch64-apple-ios-sim/release/libveilmesh_ffi.a" \
    -headers "$HEADER_DIR" \
    -output "$XCFRAMEWORK"

echo "Built $XCFRAMEWORK"
