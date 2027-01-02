# Check a response and verify a fix

[日本語](QUICKSTART.ja.md) · [Rust library](README.md)

Use a checkout of Cookie Inspector, stable Rust 1.100 or later and a C toolchain with CMake.
From the repository root, install the CLI locally, then run the example in an
empty directory. The commands below use a POSIX shell and synthetic input.

On Apple Silicon, build the CLI from source using the command below. macOS may block the standalone CLI in the Apple Silicon test kit. Leave security protections enabled. The IntelliJ IDEA plugin includes its own helper and does not require the CLI.

```sh
cargo install --locked --path crates/cli
mkdir cookie-demo && cd cookie-demo
printf '%s\n' 'sid=demo; HttpOnly; SameSite=None; Path=/' > before.txt
cookie-inspector inspect before.txt --url https://example.org/login --evidence static
cookie-inspector inspect before.txt --url https://example.org/login --evidence static --format snapshot > before.json

printf '%s\n' 'sid=demo; Secure; HttpOnly; SameSite=None; Path=/' > after.txt
cookie-inspector inspect after.txt --url https://example.org/login --evidence static --fail-on high
cookie-inspector inspect after.txt --url https://example.org/login --evidence static --format snapshot > after.json
cookie-inspector diff before.json after.json
```

The first check reports `samesite-none-insecure`. If cross-site access is
intended, set Secure and serve the response over HTTPS. The second check
exits with 0. Look for `resolved` on that rule in the diff. A note about
cross-site access or an UNKNOWN about missing context can remain.
Static input makes no network request and cannot establish browser storage.
Keep snapshots private because names and paths can identify your application.
See the [CLI guide](crates/cli/README.md) and [security reporting instructions](SECURITY.md).

[Installation, upgrades, recovery and changes](UPGRADING.md)
