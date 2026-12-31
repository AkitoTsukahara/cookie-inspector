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
(app / 'src/main.rs').write_text('fn main(){\n' + re.search(r'```rust\n(.*?)```', readme, re.S)[1] + '\n}')
with (app / "candidate").open("w") as manifest:
    manifest.write(package + '[dependencies]\nhttp="1"\n')
    for crate in ("core", "observe", "engine", "report"):
        manifest.write(f'cookie-inspector-{crate} = {{ path = "{Path.cwd()}/crates/{crate}" }}\n')
PY
cd "$work"
cargo +stable run --quiet
mv candidate Cargo.toml
cp "$root/Cargo.lock" Cargo.lock
cargo +stable run --quiet --offline
mkdir fixtures
cp "$root/fixtures/lifecycle.json" fixtures/
cp "$root/examples/response.rs" src/main.rs
cargo +stable run --quiet --offline
