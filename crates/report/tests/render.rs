use cookie_inspector_core::*;
use cookie_inspector_report::*;

fn label(s: &str) -> Label {
    Label::new(s).unwrap()
}

fn record(inv: &mut Inventory, field: &str, verdict: Verdict) {
    let parsed = parse_set_cookie(
        field,
        &ParseContext {
            host: Some("app.example.org"),
            request_path: Some("/login"),
            ..Default::default()
        },
    )
    .unwrap();
    let o = Observation {
        source: Source {
            name: label("fixture"),
            version: label("1"),
        },
        evidence: EvidenceKind::Issued,
        sequence: Some(1),
        observed_at_unix_seconds: Some(0),
        context: Context {
            location: Some(label("login")),
            ..Default::default()
        },
        key: parsed.key,
        cookie: parsed.metadata,
    };
    inv.record(&o, Some(Purpose::Session), &[("secure-missing", verdict)]);
}

#[test]
fn stable_reports_exclude_secrets_and_do_not_infer_purpose() {
    let mut a = Inventory::new(label("fixture"), Some(1));
    let mut b = a.clone();
    for field in [
        "id=secret-one; Secure; Extra=secret-extra",
        "a=secret-two; Secure",
        "id=secret-three; Secure",
    ] {
        record(&mut a, field, Verdict::Ok);
    }
    for field in [
        "a=short; Secure",
        "id=another; Secure; Extra=x",
        "id=longer; Secure",
    ] {
        record(&mut b, field, Verdict::Ok);
    }
    assert_eq!(
        inventory_json(&a).to_string(),
        inventory_json(&b).to_string()
    );
    assert_eq!(inventory_text(&a), inventory_text(&b));
    assert_eq!(inventory_json(&a)["entries"][1]["count"], 2);
    let draft = policy_draft(&a);
    assert_eq!(draft.matches("purpose = \"TODO\"").count(), 2);
    assert!(!draft.contains("session"));
    let mut c = Inventory::new(label("fixture"), Some(1));
    record(&mut c, "id=secret-new", Verdict::Violation);
    let diff = a.compare(&c);
    let json = comparison_json(&diff);
    let text = comparison_text(&diff);
    for kind in ["weakened", "unobserved", "new_violation"] {
        assert!(text.contains(kind));
        assert!(
            json["changes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["change"] == kind)
        );
    }
    for output in [
        inventory_json(&a).to_string(),
        inventory_text(&a),
        draft,
        json.to_string(),
        text,
    ] {
        assert!(!output.contains("secret"));
        assert!(!output.contains("value_length"));
    }
}

#[test]
fn wildcard_names_are_never_activated_and_quotes_are_escaped() {
    let mut a = Inventory::new(label("fixture"), None);
    record(&mut a, "app*=demo", Verdict::Ok);
    record(&mut a, "a\"b=demo", Verdict::Ok);
    let draft = policy_draft(&a);
    assert_eq!(draft.matches("[[cookie]]").count(), 1);
    assert!(draft.contains(r#"match = "a\"b""#));
}

#[test]
fn changed_collection_conditions_are_visible() {
    let a = Inventory::new(label("before"), Some(1));
    let b = Inventory::new(label("after"), Some(2));
    let diff = a.compare(&b);
    let report = comparison_json(&diff);
    assert_eq!(report["before"]["scope"], "before");
    assert_eq!(report["after"]["policy_version"], 2);
    assert_eq!(report["blockers"].as_array().unwrap().len(), 2);
    assert!(comparison_text(&diff).contains("policy_changed"));
}
