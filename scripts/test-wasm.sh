#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo build --locked -p cookie-inspector-cli
cargo build --locked -p cookie-inspector-wasm --target wasm32-unknown-unknown
wasm-bindgen --target nodejs --out-dir target/js target/wasm32-unknown-unknown/debug/cookie_inspector_wasm.wasm
node scripts/parity.cjs
node scripts/report-sizes.cjs
