# Cookie Inspector for JavaScript

Inspect Set-Cookie metadata offline in Node.js or a browser. The WebAssembly
module analyzes the fields you supply. It never reads the browser cookie jar.
Use synthetic inputs for tests and keep raw fields out of logs.

## Node.js 24 and TypeScript

Install with `npm install @akito_tsukahara/cookie-inspector-wasm@0.1.0`.
For a verified local archive, use
`npm install --ignore-scripts ./akito_tsukahara-cookie-inspector-wasm-0.1.0.tgz`.
In Node ESM use `import api from '@akito_tsukahara/cookie-inspector-wasm'`. CommonJS uses
`const api = require('@akito_tsukahara/cookie-inspector-wasm')`. Both initialize synchronously.
TypeScript declarations are included.

```js
const { inspect } = require('@akito_tsukahara/cookie-inspector-wasm');
const report = JSON.parse(inspect('sid=demo; SameSite=None'));
console.log(report.findings.map(f => f.rule));
```

The result includes `samesite-none-insecure`. Add `; Secure` to the input
and run it again to see that warning disappear. This static check cannot
establish whether a browser stored or sent a cookie.

## Browser modules

For Web ESM, resolve the following module through your build tool or import map.
Serve the asset exported as `@akito_tsukahara/cookie-inspector-wasm/web/wasm` beside the module
as `index_bg.wasm` with MIME type `application/wasm`.

```js
import init, { inspect } from '@akito_tsukahara/cookie-inspector-wasm/web';
await init();
const report = JSON.parse(inspect('sid=demo'));
```

Handle rejected initialization and thrown input errors separately. Avoid logging
input or raw exceptions. Only the exported paths are supported. Web CommonJS,
Node versions outside 24 and browsers other than tested Chromium are unverified.
Keep the previous tarball and lockfile. Test upgrades in a clean install and
restore both together on rollback. Never mix JS and Wasm from different builds.

## 日本語ガイド

`npm install @akito_tsukahara/cookie-inspector-wasm@0.1.0` で導入します。
Node.js 24 では上記の CommonJS または ESM の例を使用できます。型定義を同梱しています。
入力は Set-Cookie のフィールド値を1行ずつ渡します。例の末尾に `; Secure` を追加すると
`samesite-none-insecure` の警告が消えます。静的解析ではブラウザーへの保存や送信を確認できません。
入力や例外の内容をログに残さないでください。

Web では ES モジュールと同じ場所に同じ版の `index_bg.wasm` を配置し、
`application/wasm` で配信します。`await init()` の完了後に診断してください。
検証対象は Chromium です。ブラウザーでの CommonJS、他のブラウザー、Node.js 24 以外は未検証です。

## API and input limits

`inspect(fields, url?, policyToml?)` returns the same JSON string as the CLI.
Supply one field per line. The optional URL declares response context without
fetching it. All-invalid input or an exceeded limit raises an error.
If only some fields fail, check `complete`, `rejected_count` and each finding's
one-based `line`. Rejected fields occupy null slots in `cookies`.
For browser ESM builds use `--target web` and initialize the generated module
before calling `inspect`. The binding neither reads cookies nor captures traffic.
Callers own input strings and should avoid logging them. No npm package is required.

Use `compare(before, after)` with two trusted CLI snapshot JSON strings.
It returns the same JSON comparison as `cookie-inspector diff --format json`.
A snapshot contains metadata and must be handled as potentially sensitive.

Use `inspectWithOptions(fields, url?, policyToml?, now?, evidence?)` to set
an exact Unix time in seconds (a JavaScript safe integer) and choose
`static` or `issued`. For example, the following evaluates an example
against a URL without asserting that a server sent it.

```js
const { inspectWithOptions } = require('@akito_tsukahara/cookie-inspector-wasm');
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
It accepts and returns JSON strings. Download the [sample flow](../../fixtures/lifecycle.json) to try it.

```js
const { lifecycle } = require('@akito_tsukahara/cookie-inspector-wasm');
// Save the linked example as lifecycle.json first.
const input = require('node:fs').readFileSync('lifecycle.json', 'utf8');
const report = JSON.parse(lifecycle(input));
console.log(report.records.map(record => record.kind));
```

Times, Max-Age and flow sequence numbers must be safe integers. Sequence
numbers must also be nonnegative. Out-of-range numbers throw an error.
Pass the original JSON text directly to `compare` or `lifecycle`. When
building an object in JavaScript, check `Number.isSafeInteger` before
serialization. Precision lost in an earlier conversion cannot be recovered.

## Building from source

Build from the repository root with Rust stable and Node.js.

```sh
rustup target add wasm32-unknown-unknown
scripts/install-wasm-bindgen.sh
cargo build --locked -p cookie-inspector-wasm --target wasm32-unknown-unknown
wasm-bindgen --target nodejs --out-dir target/js target/wasm32-unknown-unknown/debug/cookie_inspector_wasm.wasm
```

Run `scripts/test-wasm.sh` to compare the generated Node binding with the CLI.
