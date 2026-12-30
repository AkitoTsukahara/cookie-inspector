# cookie-inspector-core

Rust types for recording HTTP cookie metadata without storing cookie values.
Represent a server response, a browser storage decision, or a browser send
decision separately. The crate performs no I/O and has no external dependencies by default. Enable the optional `serde` feature for metadata snapshots.

Parse individual Set-Cookie fields and check snapshot compatibility.
Collect observations separately and compare inventories in memory.

## Parse an HTTP response field

Pass each field value separately, preserving commas in Expires. The parser
retains the value length and prefix-spoof flag. Supply request context only
when available. Scope resolution currently supports ASCII DNS names and
paths representable as labels. A candidate key cannot prove storage.

```rust
use cookie_inspector_core::{parse_set_cookie, ParseContext};

let cookie = parse_set_cookie("id=demo; Secure; Max-Age=0", &ParseContext::default()).unwrap();
assert_eq!(cookie.metadata.is_deletion, Some(true));
assert!(cookie.key.is_none());
```

## Check whether two snapshots are comparable

Give each collection scope a stable identifier that accounts for the routes,
adapter, and evidence level. A change in scope can explain why a previously
observed cookie is missing.

```rust
use cookie_inspector_core::{Label, ReasonCode, Snapshot, SCHEMA_VERSION};

let before = Snapshot {
    schema_version: SCHEMA_VERSION,
    scope: Label::new("checkout-issued").unwrap(),
    policy_version: Some(1),
    observations: vec![],
};
let mut after = before.clone();
after.scope = Label::new("checkout-stored").unwrap();

assert_eq!(
    before.comparison_blocker(&after).unwrap(),
    Some(ReasonCode::ObservationScopeChanged)
);
```

`Ok(None)` means that schema, scope and policy versions match. You still
need complete cookie keys to match observations. An unsupported schema is
an error. A change in scope or policy yields an explicit reason to skip
the corresponding comparison.

## Privacy

Supply only normalized metadata. Never pass cookie values, tokens, raw URLs
or headers into labels. Debug formatting hides labels, but callers can read
their contents. Review identifiers before exporting them.

Licensed under MIT.

## Inspect issued attributes

Use `diagnose_issued` on a parsed HTTP response field. Check `diagnose_syntax`
before parsing for forbidden control characters and `diagnose_response_scopes`
across all fields of the same response for duplicate keys.

```rust
use cookie_inspector_core::{diagnose_issued, parse_set_cookie, DiagnosisContext, ParseContext, Scheme};

let cookie = parse_set_cookie("sid=demo; SameSite=None", &ParseContext::default()).unwrap();
let ctx = DiagnosisContext { scheme: Some(Scheme::Https), ..Default::default() };
let findings = diagnose_issued(&cookie, &ctx);
assert!(findings.iter().any(|f| f.rule_id == "samesite-none-insecure"));
```

A prediction about storage is not a browser observation. Unknown results
include a reason and the information required to resolve it.

## Evaluate an approved policy

Use `Discovery` to identify declared purposes, then `ReportOnly` to compare
attributes without changing a response. Supply reviewed rules explicitly.
Name patterns are case-sensitive and support one `*` wildcard. An origin,
when provided, matches scheme, host and port. Overlapping matches are errors.
Rules specify their own requirements. A missing purpose is never inferred.

```rust
use cookie_inspector_core::{parse_set_cookie, ParseContext, Label, Policy, PolicyContext,
    PolicyMode, PolicyRule, Purpose, Requirements};

let policy = Policy {
    version: 1,
    mode: PolicyMode::ReportOnly,
    rules: vec![PolicyRule {
        name_pattern: Label::new("session").unwrap(),
        origin: None,
        purpose: Purpose::Session,
        require: Requirements {
            secure: Some(true),
            http_only: Some(true),
            ..Default::default()
        },
        exceptions: vec![],
    }],
};
let cookie = parse_set_cookie("session=demo; Secure", &ParseContext::default()).unwrap();
let result = policy.evaluate_issued(&cookie, &PolicyContext::default()).unwrap();
assert_eq!(result.findings[0].rule_id, "policy-httponly");
```

Use a reason identifier for each exception. Time-limited exceptions require
an explicit evaluation time. Suppressed and expired exceptions are reported
separately from findings. Treat all identifiers as potentially sensitive.

## Trace a login flow

Call `inspect_lifecycle` separately for each expected `CookieKey` in one
login, refresh and logout flow. Supply ordered `LifecycleEvent` records.
Use `Coverage::Complete` only when every response at both boundaries was
captured. Otherwise missing events are inconclusive.

```rust
use cookie_inspector_core::{parse_set_cookie, ParseContext, inspect_lifecycle,
    Coverage, FlowKind, Purpose, ReasonCode};

let context = ParseContext { host: Some("example.org"), ..Default::default() };
let expected = parse_set_cookie("sid=demo; Path=/", &context).unwrap().key.unwrap();
let report = inspect_lifecycle(&[], &expected, Some(Purpose::Session), Coverage::Partial);
assert_eq!(report[0].kind, FlowKind::Unknown(ReasonCode::IncompleteFlow));
```

The report uses event positions, with no user identifiers. Repeated issuance
within a stage is a review signal. A deletion instruction cannot demonstrate
browser removal or server-side session invalidation.

## Compare inventories

Create an `Inventory` per collection scope and policy version. Use `record`
for each observation with its declared purpose and explicit rule results.
An absent finding is not an explicit `Verdict::Ok`. For a violation to be
marked resolved, every matching observation must pass that check.

```rust
use cookie_inspector_core::{Inventory, Label, ReasonCode};

let scope = Label::new("checkout-issued").unwrap();
let before = Inventory::new(scope.clone(), Some(1));
let after = Inventory::new(scope, Some(2));
assert_eq!(before.compare(&after).blockers, [ReasonCode::PolicyChanged]);
```

Use a different scope ID when the collection conditions change. Missing
keys are counted separately. Unobserved cookies may still exist.

## Scope and comparison

Pass the actual request path to `ParseContext`. The parser does not resolve
URL dot segments. Use a normalized ASCII host or a bracketed IPv6 literal.
For a domain that requires a public suffix check, `diagnose_issued` reports
`psl_unavailable`. Use `evaluate_issued(cookie, context, lookup)` with
references to the cookie and context and a synchronous lookup that returns
`Some(true)` for a public suffix, `Some(false)` for other domains, or `None`
when unavailable. Record its `checks` for comparison. A missing finding
alone is insufficient evidence that a violation was resolved.

## Metadata and evidence

Use `Label::cookie_name("tenant:sid")` for a name and
`Label::cookie_path("/account:a@b=c")` for a path. Keep scope IDs and hosts
under their own restrictions. Pass only the field value to the parser.
Neither names nor paths are secret storage. They may appear in reports.

When matching public enums, handle `Claim::Static`, `ReasonCode::InvalidExpiry`
and `ReasonCode::InvalidField`. Use the same Unix second for parsing and
policy evaluation. The persistence cap accepts a session cookie without a
declared expiry and does not estimate session duration.
