# Cookie Inspector engine

Shared Rust diagnostics for the command line and WebAssembly.
`inspect(fields, url, policy)` accepts one response as newline-separated
Set-Cookie fields, an optional response URL and optional TOML policy text.
It returns schema-versioned JSON or a fixed error category. No filesystem,
network or browser access is required.
