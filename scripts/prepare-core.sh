#!/bin/sh
# Read-only release rehearsal. Use a fresh checkout, with both toolchains installed.
set -eu
cd "$(dirname "$0")/.."
test -z "$(git status --porcelain)"
if test -e target/candidates/core || test -e target/candidates/core.json; then
    echo "Existing core candidate. Use a new checkout." >&2
    exit 1
fi
version=0.1.0
name=cookie-inspector-core
assets=target/github-v$version
mkdir -p "$assets"
for file in "$name-$version.crate" "$name-$version.zip" SHA256SUMS; do
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 \
        "https://github.com/AkitoTsukahara/cookie-inspector/releases/download/v$version/$file" \
        -o "$assets/$file"
done
cargo +stable fetch --locked
python3 scripts/rehearse.py core
# Never read cargo package's output as evidence of cargo publish's output.
stage=$(mktemp -d "$PWD/target/publish-dry-run.XXXXXXXX")
cargo +stable publish --dry-run --locked --registry crates-io -p "$name" --target-dir "$stage"
python3 scripts/check-core-release.py "$assets" --dry-run-dir "$stage"
