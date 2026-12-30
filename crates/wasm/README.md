# Cookie Inspector for JavaScript

Build from the repository root with Rust stable and Node.js for the examples.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --locked --version 0.2.131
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
fetching it. Invalid input raises an error with no original header or value.
For browser ESM builds use `--target web` and initialize the generated module
before calling `inspect`. The binding neither reads cookies nor captures traffic.
Callers own input strings and should avoid logging them. No npm package is required.

Run `scripts/test-wasm.sh` to compare the generated Node binding with the CLI.

Use `compare(before, after)` with two trusted CLI snapshot JSON strings.
It returns the same JSON comparison as `cookie-inspector diff --format json`.
A snapshot contains metadata and must be handled as potentially sensitive.
