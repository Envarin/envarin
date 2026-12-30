#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --locked --release -p envarin-bridge
cd apps/flutter
printf "ARCHS = %s\n" "$(uname -m)" > macos/Runner/Configs/LocalRustArch.xcconfig
flutter pub get --enforce-lockfile
if [[ "${1:-}" == "--connected" ]]; then
  flutter build macos --no-pub --release --dart-define-from-file="$2"
else
  flutter build macos --no-pub --release
fi
app="build/macos/Build/Products/Release/Envarin Lab.app"
test -f "$app/Contents/Frameworks/libenvarin_bridge.dylib"
codesign --verify --deep --strict "$app"
# Test the embedded library in a fresh process, independent of the dev path.
unset ENVARIN_POC_LIBRARY
ENVARIN_LAB_SELF_TEST=1 "$app/Contents/MacOS/Envarin Lab"
