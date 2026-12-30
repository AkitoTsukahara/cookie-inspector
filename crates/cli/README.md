# Cookie Inspector CLI

From a checkout with Rust stable, build with `cargo build --locked -p cookie-inspector-cli`.
Run `target/debug/cookie-inspector --help` or install with
`cargo install --locked --path crates/cli`. Native HTTPS support uses rustls
and a native crypto backend. Building it may require a C compiler and CMake.

## Inspect a response

```sh
cookie-inspector validate fixtures/policy.toml
cookie-inspector inspect fixtures/response.txt --url https://app.example.org/login --policy fixtures/policy.toml --format json
cookie-inspector inspect fixtures/response.txt --format sarif > findings.sarif
cookie-inspector inspect fixtures/response.txt --format draft > draft.toml
```

Read one Set-Cookie field per line from a UTF-8 file or standard input.
The header name is optional. Do not supply raw HTTP dumps or request headers.
An empty input or invalid line stops the inspection. By default input is an
example (`static`). Pass `--url` to declare the response URL (`issued`)
without making a connection. Use `--now` with Unix seconds to evaluate
absolute dates and expiring exceptions reproducibly. Set `--evidence static`
with `--url` to evaluate an example in a known origin, or `--evidence issued`
for a recorded response. Neither proves storage or delivery. Fetch requires
issued evidence. Saved inputs keep their recorded evidence.

Each input, policy and snapshot is limited to 1 MiB. Allow up to 256 nonblank
fields and 16,384 UTF-8 bytes per line excluding LF or CRLF. File size includes
line endings. Exceeding a limit returns exit code 2.

Only `inspect --fetch https://example.org/` initiates a GET. Fetch uses no
ambient proxy, credentials, cookie jar or automatic redirects. URLs must use
HTTP or HTTPS. Omit user info, queries and fragments. Only inspect endpoints
you are authorized to access.

Both URL options normalize internationalized hostnames to ASCII, bracketed
IPv6 addresses, IPv4, default ports and dot segments. For example, a cookie
without Path at `https://app.example.org/a/../b` defaults to `/`. Encoded
slashes remain encoded. A policy origin may include a port and an optional
trailing slash, but no path. Supply ASCII (Punycode) in Cookie Domain attributes.

The offline [Public Suffix List](https://publicsuffix.org/list/) includes
private suffixes. A public suffix warning predicts browser behavior. The
browser may use a different list. Empty or malformed Domain attributes leave
the candidate key unresolved.

## Compare metadata

```sh
cookie-inspector inspect before.txt --url https://example.org/login --scope login --format snapshot > before.json
cookie-inspector inspect after.txt --url https://example.org/login --scope login --format snapshot > after.json
cookie-inspector inspect --saved before.json --policy fixtures/policy.toml
cookie-inspector diff before.json after.json --format json
```

Use the same scope ID only for equivalent collection conditions. Change it
when routes or collection methods change. Diff compares the stored policy
versions unless `--policy` explicitly re-evaluates both inputs under one policy.
A missing check is inconclusive. Unobserved cookies may still exist.

## Policy and CI

Use `version` (a positive policy revision), `default_mode` (`report-only` or
`discovery`) and `[[cookie]]` entries. Each entry has `match` (one optional
wildcard), `purpose`, optional `origin` and optional `[cookie.require]`.
Requirements accept boolean `secure`, `http_only`, `partitioned`, `host_only`,
explicit `domain`, `path`, `prefix`, a `same_site` list and `max_lifetime` such
as `12h` (s/m/h/d). Review drafts and replace every `TODO` before use.
Suppressions use `[[suppress]]` with `rule`, `cookie`, mandatory `reason` and
optional `expires` as a quoted YYYY-MM-DD date. At midnight UTC on that date
the exception becomes inactive. Without `--now`, dated exceptions stay inactive.
For each rule, cookie patterns must be disjoint. For example, `sid` and `s*`
overlap. Remove or narrow one of them before running validation, even if an
exception has expired. Ambiguous policies return exit code 2 in either order.

| Exit | Meaning |
|---|---|
| 0 | Report completed, including report-only policy findings |
| 1 | Unsuppressed general violation at or above `--fail-on` or general UNKNOWN with `--fail-on-unknown` |
| 2 | Command, input, configuration, network or output error |

## Formats

- `text` is the default. `json` schema 1 includes evidence, normalized cookies,
  findings, unknown_count and inventory. Each finding includes a rule, source,
  verdict, severity, claim, basis and optional remediation or missing evidence.
  `field_index` is the one-based position in `cookies`, counting fields without
  findings and skipping blank input lines. For scope conflicts it identifies
  the later field. `exception_status` is `active`, `expired`, `time_unknown`
  or `null` when no exception matches.
- `snapshot` schema 1 is the input for `--saved` and `diff`. It stores origin,
  scope, reference time, evidence flag, policy revision and parsed metadata.
  Inconsistent scope or expiry metadata causes an input error. The original
  request path is not stored, so a default path cannot be verified in full.
  Only use trusted snapshots. Do not edit derived fields by hand.
- `diff --format json` returns before/after scope and policy, blockers and changes.
- `sarif` emits SARIF 2.1.0 results with rule IDs, messages and levels.
  File input includes one-based physical lines and the basename only (ASCII
  letters, digits, dots, hyphens and underscores, otherwise `input.txt`).
  Avoid sensitive filenames. Standard input, fetched responses and saved
  snapshots omit locations. Active exceptions use external suppressions.
- `draft` produces a review-only TOML template.

Values and full header lines are omitted. Metadata can still include cookie
names, lengths, domains and effective paths. Review those fields before sharing.

For a confirmed deletion, missing Secure, HttpOnly and SameSite flags do not
trigger ordinary protection requirements. Scope and prefix checks still apply,
as do acceptance constraints such as SameSite=None with no Secure. Without
a reference time, Expires alone cannot confirm a deletion. A diff compares
explicit Max-Age durations. Absolute expiry does not establish the original
duration, so its inventory lifetime is unknown. Time-based policy checks
still use the remaining lifetime when a reference time is supplied.
