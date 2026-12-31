//! Run from a separate consumer crate with scripts/test-rust-api.sh.
use cookie_inspector_core::{Context, Inventory, Label, Scheme};
use cookie_inspector_engine::{Batch, validate};
use cookie_inspector_observe::observe_response_detailed;
use cookie_inspector_report::inventory_json;

fn main() {
    let field = "sid=fixture-secret; HttpOnly; SameSite=Lax; Max-Age=900";
    let response = http::Response::builder()
        .header("Set-Cookie", field)
        .body(())
        .unwrap();
    let scope = Label::new("home").unwrap();
    let context = Context {
        scheme: Some(Scheme::Https),
        host: Some(Label::new("example.org").unwrap()),
        port: Some(443),
        location: Some(scope.clone()),
        ..Default::default()
    };
    let settings = validate(
        r#"version=1
[[cookie]]
match="sid"
origin="https://example.org"
purpose="session"
[cookie.require]
secure=true
max_lifetime="10m"
"#,
    )
    .unwrap();
    let fields = observe_response_detailed(&response, &context, Some("/"), Some(0));
    let row = fields[0].as_ref().unwrap();
    // No Domain attribute in this example. No public suffix data supplied.
    let assessment = row.assess(Some(&settings.policy), |_| None).unwrap();
    assert!(assessment.unknown.is_empty());
    assert_eq!(row.parsed().max_age_seconds, Some(900));
    let mut inventory = Inventory::new(scope, Some(settings.policy.version));
    inventory.record(
        row.observation(),
        assessment.purpose(),
        &assessment.checks(),
    );
    assert!(
        !inventory_json(&inventory)
            .to_string()
            .contains("fixture-secret")
    );

    let mut batch = Batch::new(Some("https://example.org/"), "home", Some(0), true).unwrap();
    batch.add_field(field, Some("/")).unwrap();
    let result = batch.evaluate(Some(&settings)).unwrap();
    assert_eq!(assessment.findings().count(), 3);
    assert!(
        assessment
            .findings()
            .eq(result.rows.iter().map(|r| &r.finding))
    );
    // Sources differ intentionally. Compare the same key, purpose and checks.
    let (group, entry) = inventory.entries.first_key_value().unwrap();
    let (other, expected) = result.inventory.entries.first_key_value().unwrap();
    assert_eq!(group.key, other.key);
    assert_eq!(group.purpose, other.purpose);
    assert_eq!(entry, expected);

    use cookie_inspector_core::{Change, Severity};
    use cookie_inspector_engine::{compare, lifecycle};
    assert!(result.failed(Some(Severity::High), false));
    let mut fixed = Batch::new(Some("https://example.org/"), "home", Some(0), true).unwrap();
    fixed
        .add_field(
            "sid=demo; Secure; HttpOnly; SameSite=Lax; Max-Age=300",
            Some("/"),
        )
        .unwrap();
    assert!(
        !fixed
            .evaluate(Some(&settings))
            .unwrap()
            .failed(Some(Severity::High), true)
    );
    let diff = compare(&batch, &fixed, Some(&settings)).unwrap();
    assert!(
        diff.changes
            .values()
            .flatten()
            .any(|d| d.change == Change::ResolvedViolation && d.subject == Some("policy-secure"))
    );
    let report = lifecycle(include_str!("../fixtures/lifecycle.json")).unwrap();
    assert!(report.contains("deletion_issued"));
}
