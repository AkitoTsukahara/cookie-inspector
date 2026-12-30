# cookie-inspector-core

Rust types for recording HTTP cookie metadata without storing cookie values.
Represent a server response, a browser storage decision, or a browser send
decision separately. The crate performs no I/O and has no external dependencies.

Parse individual Set-Cookie fields and check snapshot compatibility.
Traffic capture, policy evaluation and full diffs are outside this preview.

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
