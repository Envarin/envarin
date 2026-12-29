#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
(cd "$root" && cargo build --locked --release --bin envarin-device)
export ENVARIN_POC_DEVICE="$root/target/release/envarin-device"
(cd "$root/apps/cli" && dart pub get --enforce-lockfile >&2)
exec dart "$root/apps/cli/bin/envarin.dart" identity "$@"
