# Cookie Inspector engine

Shared Rust diagnostics for the command line and WebAssembly.
`inspect(fields, url, policy)` accepts one response as newline-separated
Set-Cookie fields, an optional response URL and optional TOML policy text.
It returns schema-versioned JSON or a fixed error category. No filesystem,
network or browser access is required.

`ResponseUrl::parse` normalizes HTTP(S) URLs for the CLI and WebAssembly.
`parse_url` returns the origin and an owned normalized path. The engine uses
the [psl](https://crates.io/crates/psl) crate for offline suffix checks.
Its [source data](https://github.com/publicsuffix/list/blob/master/public_suffix_list.dat)
is published under the [Mozilla Public License 2.0](https://www.mozilla.org/MPL/2.0/).
