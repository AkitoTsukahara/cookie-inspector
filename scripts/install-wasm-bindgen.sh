#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# The CLI must match the wasm-bindgen crate in the resolved dependency graph.
version=$(cargo tree --locked -p cookie-inspector-wasm --depth 1 --prefix none | awk '$1 == "wasm-bindgen" { print substr($2, 2) }')
test -n "$version"
cargo install wasm-bindgen-cli --version "=$version" --locked "$@"
