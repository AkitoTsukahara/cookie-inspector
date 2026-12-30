use cookie_inspector_core::Label;
use cookie_inspector_engine::{Batch, compare, validate};
const URL: &str = "https://example.org/a:b@c=d/login";

#[test]
fn names_paths_and_matching_round_trip_without_relaxing_scope() {
    let mut batch = Batch::new(Some(URL), "login", None, false).unwrap();
    let settings=validate("version=1\n[[cookie]]\nmatch='tenant:id'\npurpose='session'\n[cookie.require]\npath='/a:b@c=d'").unwrap();
    for field in [
        "tenant:id=fixture-secret; Path=/a:b@c=d",
        "Set-Cookie: tenantid=fixture-secret",
    ] {
        batch.add_field(field, Some("/a:b@c=d/login")).unwrap();
    }
    let saved = serde_json::to_string(&batch).unwrap();
    assert!(!saved.contains("fixture-secret"));
    let loaded = Batch::load(&saved).unwrap();
    let first = loaded.cookies[0].key.as_ref().unwrap();
    assert_eq!(first.path.as_str(), "/a:b@c=d");
    assert_eq!(first.path, loaded.cookies[1].key.as_ref().unwrap().path);
    assert_eq!(first.name.as_str(), "tenant:id");
    assert_ne!(first, loaded.cookies[1].key.as_ref().unwrap());
    let report = loaded.evaluate(Some(&settings)).unwrap().json();
    assert!(
        !report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["field_index"] == 1 && f["source"] == "policy")
    );
    assert!(Label::new("tenant:id").is_err());
    for invalid in ["a=b", "a;b", "a,b", "a\rb", "a\tb"] {
        assert!(Label::cookie_name(invalid).is_err());
    }
    assert!(Label::cookie_path("/?token=fixture-secret").is_err());
    assert!(Batch::new(Some(URL), "tenant:id", None, false).is_err());
}

#[test]
fn partial_results_preserve_positions_and_cannot_be_saved_or_compared() {
    let mut b = Batch::new(None, "offline", None, false).unwrap();
    let lines=b.add_input_bytes(b"a=fixture-secret; Secure; HttpOnly; SameSite=Lax\r\n\r\nAuthorization:fixture-secret=abc\r\nCookie: sid=fixture-secret\ninvalid=fixture-secret\xff\nsid=fixture-secret\0\nb=fixture-secret; SameSite=None",None).unwrap();
    assert_eq!(lines, [1, 3, 4, 5, 6, 7]);
    assert!(serde_json::to_string(&b).is_err());
    assert!(compare(&b, &b, None).is_err());
    let a = b.evaluate(None).unwrap();
    let report = a.json();
    assert_eq!(report["rejected_count"], 4);
    assert_eq!(report["complete"], false);
    assert_eq!(report["cookies"][5]["metadata"]["name"], "b");
    assert!(report["cookies"][1].is_null());
    let fields = report["findings"].as_array().unwrap();
    assert!(
        fields
            .iter()
            .any(|f| f["rule"] == "control-character" && f["line"] == 6)
    );
    assert!(fields.iter().any(|f| f["rule"] == "samesite-none-insecure"
        && f["field_index"] == 6
        && f["line"] == 7
        && f["claim"] == "predicted"));
    assert!(fields.iter().all(|f| f["claim"] != "observed"));
    let sarif = a.sarif_for_file("safe.txt", &lines);
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|r| r["ruleId"] == "unparseable-field"
        && r["locations"][0]["physicalLocation"]["region"]["startLine"] == 5));
    for s in [report.to_string(), a.text(), sarif.to_string()] {
        assert!(!s.contains("fixture-secret") && !s.contains("Authorization"));
    }
    assert!(a.failed(None, true));
}
