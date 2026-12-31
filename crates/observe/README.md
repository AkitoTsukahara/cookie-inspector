# cookie-inspector-observe

Observe the final `http::Response` in Rust middleware. Call `observe_response`
after downstream handlers finish and return the original response unchanged.
Pass normalized context, a path without query or fragment, and an optional
Unix timestamp. Each Set-Cookie field has a separate result. Sequence numbers
must be assigned across responses by the caller.

```rust
use cookie_inspector_core::{Context, EvidenceKind};
use cookie_inspector_observe::observe_response;

let response = http::Response::builder()
    .header("Set-Cookie", "sid=demo; Secure; HttpOnly")
    .body(()).unwrap();
let rows = observe_response(&response, &Context::default(), None, None);
assert_eq!(rows[0].as_ref().unwrap().evidence, EvidenceKind::Issued);
```

The server cannot observe JavaScript cookie writes, storage or delivery.
The experimental `observe_cdp` helper accepts an individual Chromium Network
event from a caller-controlled collector. Only use isolated test contexts.
Discard raw events immediately. Never log the input or enable trace recording.
An empty list of blocked cookies provides no evidence of acceptance.

Use `observe_cdp_json` for a serialized event up to 1 MiB. For correlation,
call `observe_cdp_scoped` with a bounded decoded event, the expected request ID,
one optional independently verified key per entry in wire order, and a sequence
number. Confirm the request and redirect hop before binding. Pass `None` for
uncertain entries, including unknown partition state. The adapter checks the
name, domain, host-only flag, path and partition against Chromium metadata.
Use `cdp_partition` for a confirmed top-level site and cross-site ancestor flag.
Missing or opaque metadata leaves the key unresolved. A request ID mismatch
rejects the event. The adapter opens no browser connection.

Run `cargo run -p cookie-inspector-observe --example lifecycle` from the
workspace to compare login, renewal and logout with missing, reversed and
wrong-path events. `cookie_inspector_report::lifecycle_json` lists unresolved
browser observations separately. A deletion instruction alone cannot establish
removal from storage or revocation on the server.

A response allows 256 fields, 16 KiB each and 1 MiB total. A count or total
overflow returns one error for the batch. A field overflow fails that row.
CDP events allow 256 entries and 64 reasons per entry. Discard raw data even
when conversion fails.

## Inspect a response before recording it

Use [the Rust consumer example](../../examples/response.rs) with a checkout of
this revision. Replace `observe_response` with `observe_response_detailed`
when you need size and expiry checks. Each successful field exposes the
original metadata through `observation()` and the value-free parse through
`parsed()`. Call `assess` with a policy and suffix lookup, then pass its
purpose and checks to `Inventory::record`. For cross-field checks collect
the parses in wire order and call `indexed_response_scopes` once per response.

Supply the port as well as scheme and host for origin-specific policies.
A missing key prevents correlation. Browser-only evidence and observations
without their original parse cannot establish issued checks. Inspect
`Assessment::unknown` even when no findings are returned.

### Ordering browser observations

Pass each confirmed event to `lifecycle_rows` as a separate
`(LifecycleStage, Vec<Observation>)` group in collection order. Each group
has one collector sequence number, shared by all rows in wire order.
Use a single increasing counter across responses and browsers. The adapter
assigns consecutive row numbers for use by `inspect_lifecycle` and the JSON
flow's `sequence` field. Missing, mixed, repeated or decreasing event numbers
leave the affected group's order unknown. Never group rows by cookie name
or infer order by sorting independent browser counters.
