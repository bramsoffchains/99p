#!/bin/bash
# Builds "build/99passwords.app" (ad-hoc signed). Optionally pass arm64 or
# x86_64 as the target architecture and the path to the macos source directory.
set -euo pipefail
cd "${2:-$(dirname "$0")}"
host_arch=$(uname -m)
arch=${1:-$host_arch}
case "$arch" in
  arm64) rust_target=aarch64-apple-darwin ;;
  x86_64) rust_target=x86_64-apple-darwin ;;
  *) echo "Expected macOS architecture arm64 or x86_64" >&2; exit 1 ;;
esac

cargo_args=(-p p99-ffi -p p99-bridge --release --locked --manifest-path ../Cargo.toml)
swift_args=(-c release)
rust_bin="$PWD/../target/release"
if [[ "$arch" != "$host_arch" ]]; then
  rustup target add "$rust_target"
  cargo_args+=(--target "$rust_target")
  rust_bin="$PWD/../target/$rust_target/release"
  swift_args+=(--arch "$arch" --scratch-path ".build-$arch" -Xlinker "-L$rust_bin")
fi
cargo build "${cargo_args[@]}"
swift build "${swift_args[@]}"
swift_bin=$(swift build "${swift_args[@]}" --show-bin-path)
lipo "$swift_bin/NinetyNinePasswords" -verify_arch "$arch"
lipo "$rust_bin/99p-bridge" -verify_arch "$arch"

app="build/99passwords.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
cp "$swift_bin/NinetyNinePasswords" "$rust_bin/99p-bridge" "$app/Contents/MacOS/"
cp Info.plist "$app/Contents/"
mkdir -p "$app/Contents/Resources" && cp AppIcon.icns "$app/Contents/Resources/"
# The Chrome extension, for "Load unpacked" from the app (tests left out).
rsync -a --exclude test --exclude e2e --exclude node_modules ../extension/ "$app/Contents/Resources/extension/"
codesign --force --sign - "$app"
echo "built $app"
