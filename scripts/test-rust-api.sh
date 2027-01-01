#!/bin/sh
set -eu
root=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/src"
python3 - "$work" <<'PY'
from pathlib import Path
import re
import sys

app = Path(sys.argv[1])
readme = Path("README.md").read_text()
package = '[package]\nname="consumer"\nversion="0.0.0"\nedition="2024"\n'
(app / 'Cargo.toml').write_text(package + re.search(r'```toml\n(.*?)```', readme, re.S)[1])
(app / 'src/main.rs').write_text(re.search(r'```rust\n(.*?)```', readme, re.S)[1])
with (app / "candidate").open("w") as manifest:
    manifest.write(package + '[dependencies]\nhttp="1"\nserde_json="1"\n')
    for crate in ("core", "observe", "engine", "report"):
        manifest.write(f'cookie-inspector-{crate} = {{ path = "{Path.cwd()}/crates/{crate}" }}\n')
PY
cd "$work"
mkdir fixtures
cp "$root"/fixtures/snapshot-v*.json fixtures/
test "$(cargo +stable run --quiet)" = "samesite-none-insecure"
grep -Fq 'cookie-inspector.git?tag=v0.1.0#adc05979622ed0bf604380439438d3e6b0668556' Cargo.lock
cp Cargo.toml current.toml
cp Cargo.lock current.lock
# Keep a pre-schema-2 reader independently of the current quickstart.
sed -e 's/tag = "v[0-9.]*"/rev = "b39c7d75ba4eed530c9061c961a7ab3779b9183d"/' -e '/^cookie-inspector-report = /d' -e 's/^cookie-inspector-core = /cookie-inspector-engine = /' Cargo.toml > legacy.toml
mv legacy.toml Cargo.toml
cp src/main.rs quickstart.rs
cat > src/main.rs <<'RS'
use cookie_inspector_engine::Batch;
fn main() {
    assert!(Batch::load(include_str!("../fixtures/snapshot-v1-null.json")).is_ok());
    assert!(Batch::load(include_str!("../fixtures/snapshot-v2.json")).is_err());
}
RS
cargo +stable run --quiet
mv quickstart.rs src/main.rs
mv current.toml Cargo.toml
mv current.lock Cargo.lock
cargo +stable run --quiet --locked --offline
mv candidate Cargo.toml
cp "$root/Cargo.lock" Cargo.lock
cargo +stable run --quiet --offline
cp "$root/fixtures/lifecycle.json" fixtures/
cp "$root/examples/response.rs" src/main.rs
cargo +stable run --quiet --offline
cp "$root/examples/contracts.rs" src/main.rs
cargo +stable run --quiet --offline
