#!/bin/sh
# Run after scripts/test-wasm.sh. Build private candidates only.
set -eu
root=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export PATH="$root/target/js-tools/bin:$root/target/js-tools/node_modules/.bin:$PATH"
version=$(python3 scripts/check-versions.py | awk '{print $NF}')
mkdir -p "$work"/src "$work"/pkg "$work"/consumer
tar -chf "$work/source.tar" Cargo.toml Cargo.lock LICENSE THIRD_PARTY.md crates fixtures
tar -xf "$work/source.tar" -C "$work/src"
for crate in core report observe engine cli wasm; do cmp LICENSE "$work/src/crates/$crate/LICENSE"; done
cp LICENSE THIRD_PARTY.md "$work/pkg/"
cp target/js/cookie_inspector_wasm* "$work/pkg/"
wasm-bindgen --target web --out-dir "$work/pkg/web" target/wasm32-unknown-unknown/debug/cookie_inspector_wasm.wasm
echo '{"type":"module"}' > "$work/pkg/web/package.json"
cat > "$work/pkg/package.json" <<JSON
{"name":"cookie-inspector-wasm","version":"$version","private":true,"license":"MIT","main":"cookie_inspector_wasm.js","types":"cookie_inspector_wasm.d.ts"}
JSON
python3 - "$work" <<'PY'
import sys,re
from pathlib import Path
readme=Path('README.md').read_text()
app=Path(sys.argv[1])/'consumer'
(app/'src').mkdir()
(app/'Cargo.toml').write_text('[package]\nname="consumer"\nversion="0.0.0"\nedition="2024"\n'+re.search(r'```toml\n(.*?)```',readme,re.S)[1])
(app/'src/main.rs').write_text('fn main(){\n'+re.search(r'```rust\n(.*?)```',readme,re.S)[1]+'\n}')
PY
cd "$work/consumer"
cargo run -q
sed "s|git = .*, rev = .* }|path = \"../src/crates/core\" }|" Cargo.toml | grep -v '^cookie-inspector-report' > local.toml
mv local.toml Cargo.toml
cargo run -q
cargo install --debug --locked --path ../src/crates/cli --root ../local
cli=../local/bin/cookie-inspector
"$cli" validate ../src/fixtures/policy.toml
"$cli" inspect ../src/fixtures/response.txt --url https://app.example.org/login --policy ../src/fixtures/policy.toml | grep -q samesite-none-insecure
for state in before after; do
  flags=''
  if [ "$state" = after ]; then flags='; Secure'; fi
  printf 'sid=fixture-secret; SameSite=None; HttpOnly%s\n' "$flags" | "$cli" inspect --url https://example.org/ --format snapshot > "$state.json"
done
"$cli" diff before.json after.json --format json > diff.json
"$cli" lifecycle ../src/fixtures/lifecycle.json > flow.json
if "$cli" diff after.json before.json --fail-on-new-violation --format json > gated.json; then exit 1; else test "$?" -eq 1; fi
npm pack ../pkg --ignore-scripts --silent
npm install --ignore-scripts --no-audit --no-fund "./cookie-inspector-wasm-$version.tgz"
cmp ../pkg/LICENSE node_modules/cookie-inspector-wasm/LICENSE
cat > test.ts <<'JS'
import {inspectWithOptions} from 'cookie-inspector-wasm';
const result: string = inspectWithOptions('sid=fixture-secret', 'https://example.org/', undefined, 0, 'static');
if (JSON.parse(result).evidence !== 'static' || result.includes('fixture-secret')) throw Error();
JS
tsc --strict --target es2022 --module node16 test.ts
node test.js
node --input-type=module <<'JS'
import fs from 'node:fs';
import assert from 'node:assert/strict';
import native from 'cookie-inspector-wasm';
import {initSync,inspect,compare,lifecycle} from 'cookie-inspector-wasm/web/cookie_inspector_wasm.js';
const read = p=>fs.readFileSync(p,'utf8');
initSync({module:fs.readFileSync('node_modules/cookie-inspector-wasm/web/cookie_inspector_wasm_bg.wasm')});
for (const evaluate of [native.lifecycle, lifecycle]) {
  assert.deepEqual(JSON.parse(evaluate(read('../src/fixtures/lifecycle.json'))),JSON.parse(read('flow.json')));
}
assert(JSON.parse(read('gated.json')).ci.failed);
const input='sid=fixture-secret; SameSite=None';
assert.equal(native.inspect(input),inspect(input));
for (const diff of [compare,native.compare]) {
  const data=diff(read('before.json'),read('after.json'));
  assert(!data.includes('fixture-secret'));
  assert.deepEqual(JSON.parse(data),JSON.parse(read('diff.json')));
  assert(JSON.parse(data).changes.some(x=>x.change==='resolved_violation'));
}
JS
echo "External Rust, CLI, Node, web module and TypeScript checks passed"
cmp ../pkg/THIRD_PARTY.md node_modules/cookie-inspector-wasm/THIRD_PARTY.md
node "$root/scripts/test-web-consumer.cjs"
