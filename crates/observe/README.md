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
This prototype has fixture coverage only. It does not connect to a browser
or correlate cookies by name.
