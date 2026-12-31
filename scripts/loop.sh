#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== cargo fmt =="
cargo fmt --package atlas-core --package atlas-radio --package atlas-cli -- --check

echo "== cargo clippy =="
cargo clippy --workspace --all-targets --all-features -- -D warnings

echo "== cargo test =="
cargo test --workspace --all-features

echo "== cargo build --release =="
cargo build --workspace --release

echo "== authorized synthetic demo =="
OUT="${ATLAS_DEMO_DIR:-target/loop-demo}"
rm -rf "$OUT"
cargo run -q -p atlas-cli -- demo --authorized --scope "WiFi Atlas loop demo" --output "$OUT"

echo "== LOOP OK =="
