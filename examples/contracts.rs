//! External consumer of the candidate workspace. See scripts/test-rust-api.sh.
use cookie_inspector_core::{
    Attribute, Context, CookieKey, Coverage, Label, LifecycleStage, Partition, Source,
};
use cookie_inspector_observe::{lifecycle_rows, observe_cdp_scoped};
use serde_json::json;

// An exhaustive match in an older application needs the EmptyDomain branch.
fn domain_kind(attribute: &Attribute) -> Option<&'static str> {
    use Attribute::*;
    match attribute {
        EmptyDomain => Some("host-only"),
        Domain(None) => Some("unresolved"),
        Domain(Some(_)) => Some("explicit"),
        Secure
        | HttpOnly
        | Partitioned
        | SameSite(_)
        | Path(_)
        | ExpiresUnixSeconds(_)
        | MaxAgeSeconds(_)
        | Unknown => None,
    }
}

fn main() {
    for (data, expected) in [
        (
            include_str!("../fixtures/snapshot-v1-null.json"),
            "unresolved",
        ),
        (include_str!("../fixtures/snapshot-v2.json"), "host-only"),
    ] {
        let batch = cookie_inspector_engine::Batch::load(data).unwrap();
        let attrs = batch.cookies[0].metadata.attributes.as_ref().unwrap();
        assert_eq!(attrs.iter().find_map(domain_kind), Some(expected));
    }
    let key = CookieKey {
        name: Label::cookie_name("s:id").unwrap(),
        domain: Label::new("example.org").unwrap(),
        host_only: true,
        path: Label::cookie_path("/").unwrap(),
        partition: Partition::Unpartitioned,
    };
    let browser = Source {
        name: Label::new("Chromium").unwrap(),
        version: Label::new("test").unwrap(),
    };
    let entry = json!({"cookie":{"name":"s:id","domain":"example.org","path":"/"},"blockedReasons":["SameSiteLax"]});
    let event = json!({"method":"Network.requestWillBeSentExtraInfo","params":{
        "requestId":"test", "associatedCookies":[entry,entry]}});
    // The collector independently verified both keys in wire order.
    let rows = observe_cdp_scoped(
        &event,
        &browser,
        &Context::default(),
        "test",
        &[Some(key.clone()), Some(key.clone())],
        7,
    )
    .unwrap();
    let events = lifecycle_rows([(LifecycleStage::Refresh, rows)]);
    let report = cookie_inspector_report::lifecycle_json(&events, &key, None, Coverage::Partial);
    assert_eq!(events[1].observation.sequence, Some(1));
    assert_eq!(report["records"][1]["kind"], "send_excluded");

    // Translate only verified metadata, never the original CDP entry.
    let flow_rows: Vec<_> = events
        .iter()
        .map(|row| {
            use cookie_inspector_core::{BrowserReason, EvidenceKind, SendOutcome};
            assert_eq!(row.observation.key.as_ref(), Some(&key));
            let EvidenceKind::Sent {
                browser,
                outcome: SendOutcome::Excluded(reasons),
            } = &row.observation.evidence
            else {
                panic!("expected exclusion")
            };
            assert_eq!(reasons, &[BrowserReason::SameSite]);
            json!({"sequence":row.observation.sequence,"stage":"refresh","key":"target",
            "evidence":{"sent":{"browser":browser.name.as_str(),"version":browser.version.as_str(),
                "outcome":{"excluded":["SameSite"]}}}})
        })
        .collect();
    let flow = json!({"schema_version":1,"target":key,"coverage":"partial","events":flow_rows});
    let serialized = cookie_inspector_engine::lifecycle(&flow.to_string()).unwrap();
    let from_json: serde_json::Value = serde_json::from_str(&serialized).unwrap();
    assert_eq!(report["records"], from_json["records"]);
}
