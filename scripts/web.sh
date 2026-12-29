#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --locked --release --target wasm32-unknown-unknown -p envarin-bridge
bindgen="$PWD/.poc/bin/wasm-bindgen"
if [[ ! -x "$bindgen" ]]; then
  cargo install --locked --root "$PWD/.poc" --version 0.2.131 wasm-bindgen-cli
fi
"$bindgen" --target web --out-dir apps/flutter/web/pkg \
  target/wasm32-unknown-unknown/release/envarin_bridge.wasm
