//! Run with cargo run -p cookie-inspector-observe --example lifecycle.
use cookie_inspector_core::*;
use cookie_inspector_observe::observe_response;
use cookie_inspector_report::lifecycle_json;
use http::Response;

fn main() {
    use LifecycleStage::*;
    let context = Context {
        host: Some(Label::new("app.example.org").unwrap()),
        scheme: Some(Scheme::Https),
        ..Default::default()
    };
    let mut events = Vec::new();
    for (stage, field) in [
        (Login, "sid=demo; Secure; HttpOnly; Path=/"),
        (Refresh, "sid=demo; HttpOnly; Path=/"),
        (Logout, "sid=; Max-Age=0; Path=/"),
    ] {
        let response = Response::builder()
            .header("Set-Cookie", field)
            .body(())
            .unwrap();
        for row in observe_response(&response, &context, Some("/"), Some(0)) {
            let mut observation = row.unwrap();
            observation.sequence = Some(events.len() as u64);
            events.push(LifecycleEvent { stage, observation });
        }
    }
    let target = events[0].observation.key.clone().unwrap();
    let report = |events: &[LifecycleEvent], coverage| {
        lifecycle_json(events, &target, Some(Purpose::Session), coverage)
    };
    let normal = report(&events, Coverage::Complete);
    assert_eq!(normal["records"][3]["kind"], "deletion_issued");
    println!("{normal}");
    let partial = report(&events[..2], Coverage::Partial);
    assert_eq!(partial["records"][3]["reason"], "incomplete_flow");
    println!("{partial}");
    let mut reversed = events.clone();
    reversed.swap(0, 1);
    let invalid = report(&reversed, Coverage::Complete);
    assert_eq!(invalid["records"][0]["reason"], "sequence_unknown");
    println!("{invalid}");
    let other = Response::builder()
        .header("Set-Cookie", "sid=; Max-Age=0; Path=/other")
        .body(())
        .unwrap();
    let mut deletion = observe_response(&other, &context, Some("/"), Some(0))
        .remove(0)
        .unwrap();
    deletion.sequence = Some(2);
    events[2].observation = deletion;
    let mismatch = report(&events, Coverage::Complete);
    assert_eq!(
        mismatch["records"][3]["kind"],
        "possible_deletion_scope_mismatch"
    );
    println!("{mismatch}");
}
