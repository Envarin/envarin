#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --locked --release --bin envarin-device
export ENVARIN_POC_DEVICE="$PWD/target/release/envarin-device"
cd apps/cli
dart pub get --enforce-lockfile >&2
exec dart run bin/envarin.dart scenario "$@"
