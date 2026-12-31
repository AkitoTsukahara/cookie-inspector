# cookie-inspector-report

Render Rust cookie inventories and comparisons as JSON or text. Generate
a TOML policy draft for manual review. This crate does not perform I/O.

Only pass normalized cookie names, domains, paths, partition identifiers
and non-sensitive location labels. Review these fields before sharing a
report. Cookie values, raw headers and request URLs are excluded.

## Compare two collections

```rust
use cookie_inspector_core::{Inventory, Label};
use cookie_inspector_report::{comparison_json, inventory_text, policy_draft};

let before = Inventory::new(Label::new("checkout").unwrap(), Some(1));
let after = Inventory::new(Label::new("checkout").unwrap(), Some(2));
let report = comparison_json(&before.compare(&after));
assert_eq!(report["blockers"][0], "policy_changed");
assert!(inventory_text(&after).contains("checkout"));
assert!(policy_draft(&after).contains("report-only"));
```

Use `inventory_json` and `comparison_json` for structured output, or
`inventory_text` and `comparison_text` for human-readable summaries.
A policy draft lists unique names with purpose set to `TODO`. Review
origins and requirements before adopting any rule. Names containing a
wildcard are commented out to avoid expanding a literal match.

Native Rust inventories can contain 64-bit lifetimes. When exporting them
directly to JavaScript, check the range before converting to a JS number
or use an integer-preserving JSON reader. The CLI and WebAssembly engine
reject integers outside the JavaScript safe range.
