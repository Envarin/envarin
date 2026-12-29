#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
export ENVARIN_POC_DEVICE="$root/target/release/envarin-device"
exec "$root/target/release/envarin-cli" workload "$@"
