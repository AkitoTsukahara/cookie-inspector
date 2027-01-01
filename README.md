# Cookie Inspector

Inspect HTTP `Set-Cookie` headers in Rust. Catch missing attributes, check a cookie against your application policy, and compare observations across releases.

[v0.1.0 downloads](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/v0.1.0) · [Interactive guide](https://akitotsukahara.github.io/cookie-inspector/?lang=en) · [日本語](README.ja.md) · [Core examples](crates/core/README.md) · [CLI quickstart](QUICKSTART.md)

## Add the library

`cookie-inspector-core` runs offline with **no dependencies by default**. It keeps metadata such as value length, never the cookie value. Enable the optional `serde` feature to serialize metadata.

**v0.1.0** is available as Rust library source on GitHub. Use Git and Rust 1.100 or later. Add this line under `[dependencies]` in `Cargo.toml` or create that section as shown.

```toml
[dependencies]
cookie-inspector-core = { git = "https://github.com/AkitoTsukahara/cookie-inspector.git", tag = "v0.1.0" }
```

## Catch a missing Secure attribute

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

## What can I check?

| Task | Start here |
| --- | --- |
| Require attributes for session cookies | [Policy example](crates/core/README.md#evaluate-an-approved-policy) |
| Compare two collections of cookies | [Inventory comparison](crates/core/README.md#compare-inventories) |
| Trace login, renewal and logout | [Lifecycle example](crates/core/README.md#trace-a-login-flow) |
| Inspect an HTTP response from middleware | [Observation adapter](crates/observe/README.md) |

An issued cookie may never reach storage. A deletion instruction alone cannot prove removal or server-side logout. Treat `UNKNOWN` as inconclusive. Collect browser evidence separately when storage or transmission matters.

## Questions

**Can I install without Git?** Download the [core ZIP, .crate and SHA256SUMS](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/v0.1.0). Verify both files with `shasum -a 256 -c SHA256SUMS` on macOS or `sha256sum -c SHA256SUMS` on Linux. Extract the ZIP in your project root and use `cookie-inspector-core = { path = "./cookie-inspector-core-0.1.0" }` in place of the Git dependency. See [updates and recovery](UPGRADING.md).

**Is this on crates.io?** The current release is on GitHub only. Use the tag or ZIP above. A registry version alone will not install it.

**Where can I get help?** [Open an issue](https://github.com/AkitoTsukahara/cookie-inspector/issues/new) with your Rust version and a synthetic example. Report security concerns privately.

## Other interfaces

The v0.1.0 downloads contain only the Rust core. These guides cover additional tools you can build from source.

[CLI and CI](crates/cli/README.md) · [Reports](crates/report/README.md) · [JavaScript and WebAssembly](crates/wasm/README.md) · [IntelliJ IDEA](ide/README.md)

## Privacy and support

Names, domains and paths can still be sensitive. Keep raw headers out of logs and reports. [Report vulnerabilities privately](SECURITY.md) with synthetic examples.

[Upgrades and compatibility](UPGRADING.md) · [MIT license](LICENSE) · [Third-party notices](THIRD_PARTY.md)
