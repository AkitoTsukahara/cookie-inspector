# Cookie Inspector CLI

From a checkout with Rust stable (1.100 or newer), build with `cargo build --locked -p cookie-inspector-cli`.
Run `target/debug/cookie-inspector --help` or install with
`cargo install --locked --path crates/cli`. Native HTTPS support uses rustls
and a native crypto backend. Building it may require a C compiler and CMake.

Run `cookie-inspector inspect --help` for command options or
`cookie-inspector --version` for the installed version. Both exit with 0.
On exit 2, check file access first for read errors. For policy errors, use
the reported line and diagnostic code to correct the syntax or setting,
then run `cookie-inspector validate cookie-inspector.toml` again.
Diagnostics omit file paths and supplied values.

## Inspect a response

```sh
cookie-inspector validate fixtures/policy.toml
cookie-inspector inspect fixtures/response.txt --url https://app.example.org/login --policy fixtures/policy.toml --format json
cookie-inspector inspect fixtures/response.txt --format sarif > findings.sarif
cookie-inspector inspect fixtures/response.txt --format draft > draft.toml
```

Read one Set-Cookie field per line from a UTF-8 file or standard input.
The header name is optional. Do not supply raw HTTP dumps or request headers.
A colon inside a name such as `tenant:sid` is supported. Use an explicit
`Set-Cookie:` prefix when the name could be mistaken for a header. Reserved
request headers such as `Cookie:` and `Authorization:` are rejected as input
lines. Paths may include `:`, `@` and `=`. Keep secrets out of names and paths.

With mixed input the report includes valid fields and diagnostics for
rejected lines, including invalid UTF-8. Blank lines do not count as fields.
An empty file, all-invalid input or an exceeded limit fails with exit code 2.
Partial input cannot produce a snapshot or policy draft. Use
`--fail-on-unknown` to fail a CI check on any rejected field.

By default input is an example (`static`). Pass `--url` to declare the response URL (`issued`)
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
browser may use a different list. The last Domain wins. An empty final Domain selects
host-only scope. A malformed final Domain leaves the key unresolved.
HTTP triggers a transport warning even on loopback. Whether a Secure cookie
will be accepted over local HTTP depends on the browser.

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
the exception becomes inactive. Without a reference time, dated exceptions stay inactive.
For each rule, cookie patterns must be disjoint. For example, `sid` and `s*`
overlap. Remove or narrow one of them before running validation, even if an
exception has expired. Ambiguous policies return exit code 2 in either order.

| Exit | Meaning |
|---|---|
| 0 | Report completed, including report-only policy findings |
| 1 | An opted-in condition matched (see [CI gates](#ci-gates)), including `inspect --fail-on` and `inspect --fail-on-unknown` |
| 2 | Command, input, configuration, network or output error |

## Formats

- `text` is the default. `json` schema 1 includes evidence, normalized cookies,
  findings, unknown_count and inventory. Each finding includes a rule, source,
  verdict, severity, claim, basis and optional remediation or missing evidence.
  `field_index` is the one-based position in `cookies`, counting fields without
  findings and skipping blank input lines. For scope conflicts it identifies
  the later field. The physical `line` includes blank lines. It is null for
  fetched responses and snapshots. Check `complete` before using results.
  A rejected field occupies a null slot in `cookies` and increments
  `rejected_count`. Inventory only covers parsed fields.
  `exception_status` is `active`, `expired`, `time_unknown`
  or `null` when no exception matches.
- `snapshot` is the input for `--saved` and `diff`. An empty Domain anywhere
  in the input requires schema 2. Other snapshots use schema 1. Upgrade
  readers first. Older ambiguous Domain entries remain unresolved. Regenerate
  those baselines from trusted input when possible. A snapshot stores origin,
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
a reference time, Expires alone cannot confirm a deletion. Missing protection
flags that would otherwise be violations are then reported as UNKNOWN. A diff compares
explicit Max-Age durations. Absolute expiry does not establish the original
duration, so its inventory lifetime is unknown. Time-based policy checks
still use the remaining lifetime when a reference time is supplied.

## Interpreting time and evidence

`--now` takes precedence. Otherwise `--fetch` samples the local clock once
when the response arrives. Saved input reuses the recorded time, including
an unknown time. Text input never reads the clock. JSON reports include
`reference_time` in Unix seconds and `time_source` (`explicit`, `response`,
`snapshot` or `unknown`). A valid Max-Age takes precedence over Expires.
Expiry at the reference second counts as a deletion instruction.

`max_lifetime` caps explicit persistence. A session cookie with no expiry
satisfies this requirement. This says nothing about how long a browser
session lasts. A malformed expiry without a usable alternative produces
`invalid_expiry`. A missing reference time produces `time_unknown`.

A finding's `claim` is `static` for facts about an example, `observed` for
facts about a declared or fetched response and `predicted` for expected
browser behavior. The same distinctions appear in SARIF result properties.
For older reports interpret `observed` under `evidence: static` as an input
fact. Only a separate browser observation can establish storage or delivery.

See the [rule catalog](../../docs/RULES.md) and [configuration and exit
conditions](../../docs/DIAGNOSTICS.md). Each `[[rule]]` selects an `id`
and either a `severity` or `enabled = false`. A disabled rule contributes
no checks. Suppression keeps the checks and excludes active matches from
the failure threshold. Unknown IDs are invalid. The `suppressions` array
reports deadline status separately from match counts in declaration order.

## CI gates

By default a valid report exits 0. Combine options to exit 1 when **any**
selected condition is met. Errors still exit 2.

| Option | Condition |
| --- | --- |
| `inspect --fail-on LEVEL` | An unsuppressed general violation at or above LEVEL |
| `inspect --fail-on-unknown` | An unsuppressed unknown general check or a rejected field |
| `diff --fail-on-new-violation` | New unsuppressed general violation, including one on an added key |
| `diff --fail-on-weakening` | Observed attribute weakening, independently of rule suppression |
| `diff --fail-on-unknown` | Comparison blocker, unknown change or unobserved key |
| `inspect` or `diff` with `--policy FILE --fail-on-policy` | Any current unsuppressed policy violation, including a continuing one |

With any gate, `--format json` includes `ci.failed` and `ci.reasons`.
Without gates, or in older output, a missing `ci` conveys no CI decision.
For example, `cookie-inspector inspect fields.txt --format json --fail-on high --fail-on-unknown`
can return both `threshold` and `unknown`. A passing gate returns an empty
list. Check the exit code first because exit 2 has no report. When migrating
scripts, supply each option that takes a value only once. Duplicate values
now exit 2, including repeated thresholds. Boolean flags are idempotent.

The changes still describe the underlying inventory, including
suppressed violations. Unknown comparisons alone never constitute new
violations. An explicitly supplied policy checks the current snapshot even
when comparison is blocked.

```sh
printf '%s\n' 'sid=demo; Secure; HttpOnly; SameSite=Lax' |
  cookie-inspector inspect --url https://example.org/ --format snapshot > before.json
printf '%s\n' 'sid=demo; HttpOnly; SameSite=Lax' |
  cookie-inspector inspect --url https://example.org/ --format snapshot > after.json
# Exits 1, reporting new_violation and weakened
cookie-inspector diff before.json after.json --format json \
  --fail-on-new-violation --fail-on-weakening
```

## Lifecycle

Run `cookie-inspector lifecycle fixtures/lifecycle.json` or pipe the same
JSON to `cookie-inspector lifecycle -`. See the [input guide](../../docs/LIFECYCLE.md).
The command reports observations as JSON and exits 0 for a valid flow,
including an incomplete one. A deletion instruction does not establish
browser removal or server-side revocation.

## Integer limits and older files

Reference times, expiry timestamps and Max-Age must fit the inclusive
range −9007199254740991 to 9007199254740991. This applies to all parsed
occurrences, including an earlier Max-Age overridden by another one.
The CLI rejects out-of-range inputs with exit 2, including saved metadata.
Keep the original file and use a compatible reader for historical data.
Do not round values or edit the schema number to force an import.
