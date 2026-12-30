# cookie-inspector-core

Rust types for recording HTTP cookie metadata without storing cookie values.
Represent a server response, a browser storage decision, or a browser send
decision separately. The crate performs no I/O and has no external dependencies.

This preview provides data models and a snapshot compatibility check. It does
not parse headers, capture traffic, evaluate policies, or compute a full diff.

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
