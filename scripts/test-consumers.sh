#!/bin/sh
# Build and install an npm candidate. No registry credentials needed.
set -eu
root=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export PATH="$root/scripts/node_modules/.bin:$root/target/js-tools/bin:$root/target/js-tools/node_modules/.bin:$PATH"
line=$(python3 scripts/check-versions.py)
version=${line##* }
channel=${1:-npm}
case "$channel" in npm|npm-public) ;; *) exit 2 ;; esac
out="$root/target/candidates/$channel"
mkdir -p "$work/pkg" "$work/consumer" "$work/src/fixtures" "$out"
cp fixtures/policy.toml fixtures/response.txt fixtures/lifecycle.json "$work/src/fixtures/"
cargo build --locked --release -p cookie-inspector-wasm --target wasm32-unknown-unknown
cargo build --locked --release -p cookie-inspector-cli
wasm=target/wasm32-unknown-unknown/release/cookie_inspector_wasm.wasm
for target in node web; do
  mode=$target
  if [ "$target" = node ]; then mode=nodejs; fi
  wasm-bindgen --target "$mode" --out-name index --out-dir "$work/pkg/$target" "$wasm"
done
echo '{"type":"module"}' > "$work/pkg/web/package.json"
cp crates/wasm/package.json "$work/pkg/"
if [ "$channel" = npm-public ]; then
  node - "$work/pkg/package.json" <<'JS'
const fs = require('node:fs');
const file = process.argv[2];
const pkg = JSON.parse(fs.readFileSync(file));
if (pkg.version !== '0.1.0' || pkg.private !== true) throw Error('Review npm release approval');
delete pkg.private;
pkg.publishConfig = { registry: 'https://registry.npmjs.org/', access: 'public', tag: 'latest' };
fs.writeFileSync(file, JSON.stringify(pkg, null, 2) + '\n');
JS
fi
python3 scripts/notices.py "$work/pkg"
cd "$work/consumer"
cli="$root/target/release/cookie-inspector"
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
archive=$(npm pack --offline ../pkg --ignore-scripts --silent)
test "$archive" = "akito_tsukahara-cookie-inspector-wasm-$version.tgz"
cp "$archive" "$out/"
PYTHONPATH="$root/scripts" python3 -c 'import sys; from pathlib import Path; from notices import checksum; checksum(Path(sys.argv[1]))' "$out/$archive"
npm install --offline --ignore-scripts --no-audit --no-fund "./$archive"
diff -r ../pkg node_modules/@akito_tsukahara/cookie-inspector-wasm
node -e "const assert=require('node:assert/strict');assert.throws(()=>require('@akito_tsukahara/cookie-inspector-wasm/node/index.js'),{code:'ERR_PACKAGE_PATH_NOT_EXPORTED'})"
cat > web.mts <<'JS'
import init, {inspect} from '@akito_tsukahara/cookie-inspector-wasm/web';
import {inspect as offline} from '@akito_tsukahara/cookie-inspector-wasm';
const run = async (input: string): Promise<string> => { await init(); return inspect(input); };
const nodeResult: string = offline('sid=demo');
JS
cat > test.ts <<'JS'
import {inspectWithOptions} from '@akito_tsukahara/cookie-inspector-wasm';
const result: string = inspectWithOptions('sid=fixture-secret', 'https://example.org/', undefined, 0, 'static');
if (JSON.parse(result).evidence !== 'static' || result.includes('fixture-secret')) throw Error();
JS
tsc --strict --target es2022 --module node16 test.ts web.mts
node test.js
python3 - "$root/UPGRADING.md" <<'END'
from pathlib import Path
import re, sys
Path("example.cjs").write_text(re.search(r'```js\n(.*?)```', Path(sys.argv[1]).read_text(), re.S)[1])
END
node example.cjs
python3 - "$root/README.md" <<'END'
from pathlib import Path
import re, sys
Path("check.mjs").write_text(re.search(r'```js\n(.*?)```', Path(sys.argv[1]).read_text(), re.S)[1])
END
test "$(node check.mjs)" = "samesite-none-insecure"
cp ../src/fixtures/lifecycle.json .
node <<'JS'
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {execFileSync} = require('node:child_process');
const guide = fs.readFileSync('node_modules/@akito_tsukahara/cookie-inspector-wasm/README.md', 'utf8');
const examples = Array.from(guide.matchAll(/^```js\n([\s\S]*?)^```/gm), m => m[1])
  .filter(code => code.includes("require('@akito_tsukahara/cookie-inspector-wasm')"));
assert.equal(examples.length, 3);
const run = code => execFileSync(process.execPath, ['-e', code], {encoding:'utf8'});
assert.match(run(examples[0]), /samesite-none-insecure/);
assert.doesNotMatch(run(examples[0].replace('SameSite=None', 'SameSite=None; Secure')), /samesite-none-insecure/);
run(examples[1]);
run(examples[2]);
JS
npm ci --offline --ignore-scripts --no-audit --no-fund
node example.cjs
node --input-type=module <<'JS'
import fs from 'node:fs';
import assert from 'node:assert/strict';
import native from '@akito_tsukahara/cookie-inspector-wasm';
import {initSync,inspect,compare,lifecycle} from '@akito_tsukahara/cookie-inspector-wasm/web';
const read = p=>fs.readFileSync(p,'utf8');
initSync({module:fs.readFileSync(new URL(import.meta.resolve('@akito_tsukahara/cookie-inspector-wasm/web/wasm')))});
for (const evaluate of [native.lifecycle, lifecycle]) {
  assert.throws(()=>evaluate("fixture-secret"), err=>!String(err).includes("fixture-secret"));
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
echo "Release CLI, Node, web module and TypeScript checks passed"
cmp ../pkg/THIRD_PARTY.md node_modules/@akito_tsukahara/cookie-inspector-wasm/THIRD_PARTY.md
node "$root/scripts/test-web-consumer.cjs"
