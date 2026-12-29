#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --locked --release -p envarin-bridge
case "$(uname -s)" in
  Darwin) suffix=dylib ;;
  Linux) suffix=so ;;
  *) echo 'This runner supports macOS and Linux.' >&2; exit 1 ;;
esac
export ENVARIN_POC_LIBRARY="$PWD/target/release/libenvarin_bridge.$suffix"
cd apps/cli
dart pub get --enforce-lockfile >&2
exec dart run bin/envarin.dart demo "$@"
