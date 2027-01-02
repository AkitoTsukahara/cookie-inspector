# Cookie Inspector

Inspect HTTP `Set-Cookie` headers in Rust, JavaScript or TypeScript. Catch missing attributes, check a cookie against your application policy, and compare observations across releases.

**[Documentation (installation, quickstart, configuration and usage)](https://akitotsukahara.github.io/cookie-inspector/docs/)** · [crates.io](https://crates.io/crates/cookie-inspector-core/0.1.0) · [npm](https://www.npmjs.com/package/@akito_tsukahara/cookie-inspector-wasm) · [docs.rs](https://docs.rs/cookie-inspector-core/0.1.0/cookie_inspector_core/) · [GitHub downloads](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/v0.1.0) · [Interactive guide](https://akitotsukahara.github.io/cookie-inspector/?lang=en) · [日本語](README.ja.md) · [Core examples](crates/core/README.md) · [CLI quickstart](QUICKSTART.md)

[Rust](#rust) · [JavaScript / TypeScript](#javascript-and-typescript)

## Rust

`cookie-inspector-core` runs offline with **no dependencies by default**. It keeps metadata such as value length, never the cookie value. Enable the optional `serde` feature to serialize metadata.

In a project using Rust 1.100 or later, run:

```sh
cargo add cookie-inspector-core@0.1.0
```

Alternatively, add the dependency under `[dependencies]` in `Cargo.toml`.

```toml
[dependencies]
cookie-inspector-core = "0.1.0"
```

### Catch a missing Secure attribute

Save this as `src/main.rs` and run `cargo run`. Pass one field at a time, without the `Set-Cookie:` prefix. A comma in an Expires date belongs to the same field.

```rust
use cookie_inspector_core::{diagnose_issued, parse_set_cookie, DiagnosisContext, ParseContext};

fn main() {
    let field = "sid=demo; HttpOnly; SameSite=None";
    let cookie = parse_set_cookie(field, &ParseContext::default()).unwrap();

    for finding in diagnose_issued(&cookie, &DiagnosisContext::default()) {
        if finding.rule_id == "samesite-none-insecure" {
            println!("{}", finding.rule_id);
        }
    }
}
```

The example prints `samesite-none-insecure`. If cross-site use is intentional, serve over HTTPS and append `; Secure` to the field. Run it again and that line disappears. Other findings are filtered out in this example.

## JavaScript and TypeScript

Install on Node.js 24. The package includes TypeScript declarations and WebAssembly. You do not need Rust.

```sh
npm install @akito_tsukahara/cookie-inspector-wasm@0.1.0
```

Save this as `check.mjs` and run `node check.mjs`.

```js
import api from '@akito_tsukahara/cookie-inspector-wasm';

const report = JSON.parse(api.inspect('sid=demo; SameSite=None'));
for (const finding of report.findings) {
  if (finding.rule === 'samesite-none-insecure') {
    console.log(finding.rule);
  }
}
```

This prints `samesite-none-insecure`. Append `; Secure` to clear that warning. In a browser, use the `/web` entry point and wait for `await init()` before inspecting. [CommonJS and browser setup](crates/wasm/README.md)

## What can I check?

| Task | Start here |
| --- | --- |
| Require attributes for session cookies | [Policy example](crates/core/README.md#evaluate-an-approved-policy) |
| Compare two collections of cookies | [Inventory comparison](crates/core/README.md#compare-inventories) |
| Trace login, renewal and logout | [Lifecycle example](crates/core/README.md#trace-a-login-flow) |
| Inspect an HTTP response from middleware | [Observation adapter](crates/observe/README.md) |

An issued cookie may never reach storage. A deletion instruction alone cannot prove removal or server-side logout. Treat `UNKNOWN` as inconclusive. Collect browser evidence separately when storage or transmission matters.

## Questions

**How do I install from a ZIP?** Download the [core ZIP, .crate and SHA256SUMS](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/v0.1.0). Verify both files with `shasum -a 256 -c SHA256SUMS` on macOS or `sha256sum -c SHA256SUMS` on Linux. Extract the ZIP in your project root and use `cookie-inspector-core = { path = "./cookie-inspector-core-0.1.0" }` in place of the registry dependency. See [updates and recovery](UPGRADING.md).

**How do I switch from the Git tag?** Replace the dependency containing `git` and `tag` with the version above and run `cargo check`. Use the same source for all dependencies that share core types.

**Where can I get help?** [Open an issue](https://github.com/AkitoTsukahara/cookie-inspector/issues/new/choose) with your Rust, Node.js or browser version and a synthetic example. For security concerns, follow [the reporting procedure](SECURITY.md) using GitHub Issues.

## Other interfaces

Build the CLI and IDE plugin from source.

[CLI and CI](crates/cli/README.md) · [Reports](crates/report/README.md) · [JavaScript and WebAssembly](crates/wasm/README.md) · [IntelliJ IDEA](ide/README.md)

## Privacy and support

Names, domains and paths can still be sensitive. Keep raw headers out of logs and reports. For security concerns, use the [public-safe reporting form](SECURITY.md) without disclosing vulnerability details.

[Upgrades and compatibility](UPGRADING.md) · [MIT license](LICENSE) · [Third-party notices](THIRD_PARTY.md)

[Privacy and data handling](PRIVACY.md) · [Security reporting](SECURITY.md) · [Support](SUPPORT.md) · [Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md)
