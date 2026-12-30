use cookie_inspector_core::Severity;
use cookie_inspector_engine::*;

#[test]
fn rejects_ambiguous_policy_before_inspection() {
    let rules = "version=1\n[[cookie]]\nmatch='id_*'\npurpose='session'\n[[cookie]]\nmatch='id_a'\npurpose='csrf-token'";
    assert!(matches!(validate(rules), Err(Error::Policy)));
    assert!(validate("version=1\ndefault_mode='enforce'").is_err());
    assert!(validate("version=1\n[[suppress]]\nrule='secure-missing'\ncookie='id'").is_err());
}

#[test]
fn suppression_requires_unexpired_deadline() {
    let settings=validate("version=1\n[[suppress]]\nrule='secure-missing'\ncookie='id'\nreason='reviewed'\nexpires='1970-01-02'").unwrap();
    for (now, failed) in [(None, true), (Some(0), false), (Some(86400), true)] {
        let mut batch = Batch::new(Some("https://example.org"), "login", now, true).unwrap();
        batch
            .add_field("id=demo; HttpOnly; SameSite=Lax", Some("/"))
            .unwrap();
        let result = batch.evaluate(Some(&settings)).unwrap();
        assert_eq!(result.failed(Some(Severity::Medium), false), failed);
        assert_eq!(result.rows[0].inactive_exception, failed);
        let expected = match now {
            None => "time_unknown",
            Some(0) => "active",
            _ => "expired",
        };
        assert_eq!(result.json()["findings"][0]["exception_status"], expected);
    }
}

#[test]
fn invalid_origin_and_snapshot_are_not_echoed() {
    for url in [
        "https://app.example.org:99999",
        "https://app.example.org:bad",
        "https://fixture-secret@site.test/",
    ] {
        assert!(parse_url(url).is_err());
    }
    let mut b = Batch::new(None, "offline", None, false).unwrap();
    b.add_field("a=fixture-secret", None).unwrap();
    let mut data = serde_json::to_value(b).unwrap();
    assert!(!data.to_string().contains("fixture-secret"));
    data["cookies"][0]["metadata"]["value"] = "fixture-secret".into();
    assert!(matches!(
        Batch::load(&data.to_string()),
        Err(Error::Snapshot)
    ));
}

#[test]
fn shared_release_contract() {
    let contract: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/contract.json")).unwrap();
    let cases = contract["cases"].as_array().unwrap();
    let mut snapshots = Vec::new();
    for case in cases {
        let field = case["field"].as_str().unwrap();
        let json = inspect(field, None, contract["policy"].as_str()).unwrap();
        assert!(!json.contains("fixture-secret"));
        let report: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            report["cookies"][0]["metadata"]["is_deletion"],
            case["deletion"]
        );
        let findings = report["findings"].as_array().unwrap();
        let expected = case["rules"].as_array().unwrap();
        if expected.is_empty() {
            assert!(findings.is_empty());
        }
        for rule in expected {
            assert!(findings.iter().any(|f| f["rule"] == *rule));
        }
        let mut batch = Batch::new(Some("https://app.example.org"), "default", None, true).unwrap();
        batch.add_field(field, Some("/")).unwrap();
        snapshots.push(serde_json::to_string(&batch).unwrap());
    }
    let diff = compare_json(&snapshots[0], &snapshots[1]).unwrap();
    let report: serde_json::Value = serde_json::from_str(&diff).unwrap();
    let expected = &contract["diff"]["changes"][0];
    assert!(
        report["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["subject"] == expected["subject"] && d["change"] == expected["change"])
    );
}

#[test]
fn snapshot_invariants_and_round_trips() {
    let mut batch = Batch::new(Some("https://app.example.org"), "login", Some(10), true).unwrap();
    for field in [
        "sid=fixture-secret; Path=/old; Path=/; Max-Age=0; Max-Age=bad; Expires=Thu, 01 Jan 1970 00:01:00 GMT",
        "sid=demo; Domain=example.org; Path=/other; Max-Age=1",
        "x=demo; Partitioned; Secure; Path=/",
        "x=demo; Path=relative",
        "x=demo; Domain=; Path=/",
        "x=demo; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    ] {
        batch.add_field(field, Some("/app/page")).unwrap();
    }
    let original = serde_json::to_value(&batch).unwrap();
    Batch::load(&original.to_string()).unwrap();
    for (pointer, value) in [
        ("/0/key/path", "/elsewhere".into()),
        ("/0/key/domain", "other.org".into()),
        ("/0/key/host_only", false.into()),
        ("/0/key/partition", serde_json::json!({"Key":"site"})),
        ("/0/max_age_seconds", 1.into()),
        ("/0/metadata/is_deletion", false.into()),
        ("/0/key", serde_json::Value::Null),
        ("/1/key/domain", "app.example.org".into()),
        ("/1/key/host_only", true.into()),
        ("/2/key", original["cookies"][3]["key"].clone()),
        ("/3/key/path", "relative".into()),
        ("/5/expires_unix_seconds", 1.into()),
        ("/5/metadata/is_deletion", false.into()),
    ] {
        let mut data = original.clone();
        *data["cookies"].pointer_mut(pointer).unwrap() = value;
        assert!(
            matches!(Batch::load(&data.to_string()), Err(Error::Snapshot)),
            "{pointer}"
        );
    }
}

#[test]
fn field_numbers_include_quiet_fields_and_scope_findings() {
    let report: serde_json::Value = serde_json::from_str(&inspect(
        "ok=fixture-secret; Secure; HttpOnly; SameSite=Lax\nsid=demo; Path=/\nsid=demo; Path=/other\nsid=demo; Path=/other",
        Some("https://app.example.org"),None).unwrap()).unwrap();
    let rows = report["findings"].as_array().unwrap();
    assert!(rows.iter().all(|r| r["field_index"] != 1));
    for (rule, index) in [
        ("secure-missing", 2),
        ("scope-collision", 3),
        ("duplicate-in-response", 4),
    ] {
        assert!(
            rows.iter()
                .any(|r| r["rule"] == rule && r["field_index"] == index)
        );
    }
    assert!(!report.to_string().contains("fixture-secret"));
}

#[test]
fn independent_suppressions_remain_valid() {
    let settings = validate(
        r#"
        version=1
        [[suppress]]
        rule="secure-missing"
        cookie="sid*"
        reason="test"
        [[suppress]]
        rule="secure-missing"
        cookie="theme"
        reason="test"
        [[suppress]]
        rule="samesite-absent"
        cookie="sid"
        reason="test"
    "#,
    )
    .unwrap();
    let mut batch = Batch::new(Some("https://example.org"), "login", None, true).unwrap();
    batch.add_field("sid=demo; HttpOnly", Some("/")).unwrap();
    let result = batch.evaluate(Some(&settings)).unwrap();
    assert!(!result.failed(Some(Severity::Low), false));
    assert_eq!(result.rows.iter().filter(|r| r.suppressed).count(), 2);
}
