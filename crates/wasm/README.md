# Cookie Inspector for JavaScript

## Using a local package

With Node.js 24, install the verified tarball with
`npm install --ignore-scripts ./cookie-inspector-wasm-0.1.0.tgz`.
In Node ESM use `import api from 'cookie-inspector-wasm'`. CommonJS uses
`const api = require('cookie-inspector-wasm')`. Both initialize synchronously.
Call `JSON.parse(api.inspect('sid=demo'))`. TypeScript declarations are included.

For Web ESM, resolve the following module through your build tool or import map.
Serve the asset exported as `cookie-inspector-wasm/web/wasm` beside the module
as `index_bg.wasm` with MIME type `application/wasm`.

```js
import init, { inspect } from 'cookie-inspector-wasm/web';
await init();
const report = JSON.parse(inspect('sid=demo'));
```

Handle rejected initialization and thrown input errors separately. Avoid logging
input or raw exceptions. Only the exported paths are supported. Web CommonJS,
Node versions outside 24 and browsers other than tested Chromium are unverified.
Keep the previous tarball and lockfile. Test upgrades in a clean install and
restore both together on rollback. Never mix JS and Wasm from different builds.

## Building from source

Build from the repository root with Rust stable and Node.js for the examples.

```sh
rustup target add wasm32-unknown-unknown
scripts/install-wasm-bindgen.sh
cargo build --locked -p cookie-inspector-wasm --target wasm32-unknown-unknown
wasm-bindgen --target nodejs --out-dir target/js target/wasm32-unknown-unknown/debug/cookie_inspector_wasm.wasm
```

```js
const { inspect } = require('./target/js/cookie_inspector_wasm.js');
const json = inspect('sid=demo; SameSite=None', 'https://example.org/');
console.log(JSON.parse(json).findings.map(f => f.rule));
```

`inspect(fields, url?, policyToml?)` returns the same JSON string as the CLI.
Supply one field per line. The optional URL declares response context without
fetching it. All-invalid input or an exceeded limit raises an error.
If only some fields fail, check `complete`, `rejected_count` and each finding's
one-based `line`. Rejected fields occupy null slots in `cookies`.
For browser ESM builds use `--target web` and initialize the generated module
before calling `inspect`. The binding neither reads cookies nor captures traffic.
Callers own input strings and should avoid logging them. No npm package is required.

Run `scripts/test-wasm.sh` to compare the generated Node binding with the CLI.

Use `compare(before, after)` with two trusted CLI snapshot JSON strings.
It returns the same JSON comparison as `cookie-inspector diff --format json`.
A snapshot contains metadata and must be handled as potentially sensitive.

Use `inspectWithOptions(fields, url?, policyToml?, now?, evidence?)` to set
an exact Unix time in seconds (a JavaScript safe integer) and choose
`static` or `issued`. For example, the following evaluates an example
against a URL without asserting that a server sent it.

```js
const { inspectWithOptions } = require('./target/js/cookie_inspector_wasm.js');
const report = inspectWithOptions('sid=demo', 'https://example.org/', undefined, 0, 'static');
```

Omitting both options preserves `inspect` behavior. The time stays unknown
and a URL implies issued evidence. Input, policy and each snapshot allow
1 MiB each. Field input allows 256 nonblank lines and 16 KiB per line in UTF-8.
The binding checks sizes after conversion. Limit untrusted data before calling it.

The JSON `claim` can be `static`, `observed` or `predicted`. A URL paired with
`static` supplies context only. A missing time leaves expiry-based deletion
unknown. See [the CLI report guide](../cli/README.md#interpreting-time-and-evidence)
for policy and migration details.

Use `lifecycle(input)` with one [versioned flow](../../docs/LIFECYCLE.md).
It accepts and returns JSON strings, just like the CLI.

```js
const { lifecycle } = require('./target/js/cookie_inspector_wasm.js');
const input = require('node:fs').readFileSync('fixtures/lifecycle.json', 'utf8');
const report = JSON.parse(lifecycle(input));
console.log(report.records.map(record => record.kind));
```

Times, Max-Age and flow sequence numbers must be safe integers. Sequence
numbers must also be nonnegative. Out-of-range numbers throw an error.
Pass the original JSON text directly to `compare` or `lifecycle`. When
building an object in JavaScript, check `Number.isSafeInteger` before
serialization. Precision lost in an earlier conversion cannot be recovered.
