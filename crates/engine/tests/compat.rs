use cookie_inspector_engine::{Batch, compare_json, inspect, validate_located};
use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};

fn bridge(input: Value) -> Option<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cookie-inspector-ide"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!String::from_utf8_lossy(&output.stdout).contains("fixture-secret"));
    output
        .status
        .success()
        .then(|| serde_json::from_slice(&output.stdout).unwrap())
}
#[test]
fn protocols_and_locations() {
    let legacy = bridge(json!({"fields":["sid=fixture-secret"]})).unwrap();
    assert!(legacy["rows"][0][0].is_string());
    assert!(bridge(json!({"protocol":4,"fields":[]})).is_none());
    assert!(bridge(json!({"protocol":2})).is_none());
    let current = bridge(json!({"protocol":2,"fields":["sid=fixture-secret"]})).unwrap();
    assert_eq!(current["protocol"], 2);
    assert_eq!(current["rows"][0][0]["rule"], "secure-missing");
    assert_eq!(current["rows"][0][0]["reason"], "scheme_unknown");
    assert_eq!(current["rows"][0][0]["severity"], "medium");
    assert_eq!(
        legacy["rows"][0][0],
        "static | secure-missing | Unknown(SchemeUnknown) | Static | ASVS 3.3.1 | Supply the request scheme."
    );
    for field in ["rule", "severity", "verdict", "claim", "basis"] {
        assert!(current["rows"][0][0][field].is_string())
    }
    for (input, n, code) in [
        ("version=1\ntypo='fixture-secret'", 2, "key"),
        ("version=1\nversion=2", 2, "duplicate"),
        ("# comment\nversion=0", 2, "version"),
        (
            "version=1\n[[cookie]]\nmatch='sid'\npurpose='session'\norigin='fixture-secret'",
            5,
            "origin",
        ),
        (
            "version=1\n[[cookie]]\nmatch='sid'\npurpose='session'\n[cookie.require]\nmax_lifetime='fixture-secret'",
            6,
            "max_lifetime",
        ),
        (
            "version=1\n[[suppress]]\nrule='secure-missing'\ncookie='sid'\nreason='fixture-secret'\nexpires='2026-02-30'",
            6,
            "expires",
        ),
    ] {
        let error = bridge(json!({"protocol":2,"fields":[],"policy":input})).unwrap();
        assert_eq!(error["line"], n);
        assert_eq!(error["code"], code);
        assert!(validate_located(input).is_err());
    }
}
#[test]
fn deletion_preserves_scope_and_absolute_expiry_is_not_a_duration() {
    let policy = "version=1\n[[cookie]]\nmatch='sid'\npurpose='session'\n[cookie.require]\nsecure=true\nhttp_only=true\npath='/'";
    let report: Value = serde_json::from_str(
        &inspect(
            "sid=; Path=/other; Max-Age=0",
            Some("https://example.org/"),
            Some(policy),
        )
        .unwrap(),
    )
    .unwrap();
    let violations: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["verdict"] == "violation")
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    assert_eq!(violations, ["policy-path"]);
    let snapshot = |now| {
        let mut b = Batch::new(Some("https://example.org/"), "login", Some(now), true).unwrap();
        b.add_input(include_str!("../../../fixtures/response.txt"), Some("/"))
            .unwrap();
        serde_json::to_string(&b).unwrap()
    };
    let a = snapshot(1800000000);
    let b = snapshot(1800000001);
    for (x, y) in [(&a, &b), (&b, &a)] {
        assert!(
            !compare_json(x, y)
                .unwrap()
                .contains("\"subject\":\"lifetime\"")
        )
    }
}

#[test]
fn snapshot_v1_and_report_v1() {
    let source = include_str!("../../../fixtures/snapshot-v1.json");
    let report = Batch::load(source).unwrap().evaluate(None).unwrap().json();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["evidence"], "issued");
    assert_eq!(report["cookies"][1]["key"]["path"], "/");
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "samesite-none-insecure"
                && f["field_index"] == 1
                && f["severity"] == "high"
                && f["verdict"] == "violation")
    );
    for field in ["schema_version", "cookies", "scope", "issued"] {
        let mut value: Value = serde_json::from_str(source).unwrap();
        value.as_object_mut().unwrap().remove(field);
        assert!(Batch::load(&value.to_string()).is_err());
    }
    let mut value: Value = serde_json::from_str(source).unwrap();
    value["schema_version"] = json!(2);
    assert!(Batch::load(&value.to_string()).is_err());
}

#[test]
fn persisted_versions_and_partial_report_contract() {
    for (raw, version) in [
        (include_str!("../../../fixtures/snapshot-v1-null.json"), 1),
        (include_str!("../../../fixtures/snapshot-v2.json"), 2),
    ] {
        let b = Batch::load(raw).unwrap();
        let saved = serde_json::to_value(&b).unwrap();
        assert_eq!(saved, serde_json::from_str::<Value>(raw).unwrap());
        assert_eq!(saved["schema_version"], version);
        let report = b.evaluate(None).unwrap().json();
        assert_eq!(report["schema_version"], 1);
        assert_eq!(report["complete"], true);
        assert_eq!(report["cookies"][0]["key"].is_null(), version == 1);
        for other in [1, 2, 99] {
            let mut invalid = saved.clone();
            invalid["schema_version"] = json!(other);
            assert_eq!(Batch::load(&invalid.to_string()).is_ok(), other == version);
        }
    }
    let mut partial = Batch::new(None, "demo", None, false).unwrap();
    partial
        .add_input_bytes(b"sid=fixture-secret; Domain=\n\xff", None)
        .unwrap();
    let report = partial.evaluate(None).unwrap().json();
    let contract: Value =
        serde_json::from_str(include_str!("../../../fixtures/partial-report-v1.json")).unwrap();
    for (key, expected) in contract.as_object().unwrap() {
        assert_eq!(&report[key], expected);
    }
    assert!(!report.to_string().contains("fixture-secret"));
    assert!(serde_json::to_string(&partial).is_err());
}

#[test]
fn json_numbers_are_exact_even_with_duplicate_attributes() {
    let limit = (1_i64 << 53) - 1;
    for n in [
        i64::MIN,
        -limit - 1,
        -limit,
        limit,
        limit + 1,
        limit + 2,
        i64::MAX,
    ] {
        let ok = n.unsigned_abs() <= limit as u64;
        let mut batch = Batch::new(None, "test", None, false).unwrap();
        assert_eq!(batch.received_at(n).is_ok(), ok);
        assert_eq!(Batch::new(None, "test", Some(n), false).is_ok(), ok);
        batch
            .add_field(
                &format!("sid=fixture-secret; Max-Age={n}; Max-Age=60"),
                None,
            )
            .unwrap();
        assert_eq!(batch.evaluate(None).is_ok(), ok);
        assert_eq!(serde_json::to_string(&batch).is_ok(), ok);
        let mut snapshot: Value =
            serde_json::from_str(include_str!("../../../fixtures/snapshot-v2.json")).unwrap();
        snapshot["now"] = json!(n);
        assert_eq!(Batch::load(&snapshot.to_string()).is_ok(), ok);
    }
}

#[test]
fn detailed_ide_status_preserves_legacy_suppression_and_redaction() {
    let config = "version=1\n[[suppress]]\nrule='samesite-none-insecure'\ncookie='s:id'\nreason='fixture-secret'";
    let field = "s:id=fixture-secret; SameSite=None";
    let request = |protocol| {
        bridge(
            json!({"protocol":protocol,"fields":[field,"Cookie:sid=fixture-secret","ok=fixture-secret; Max-Age=9007199254740993"],"policy":config}),
        )
    };
    for protocol in [1, 2] {
        let old = bridge(json!({"protocol":protocol,"fields":[field],"policy":config})).unwrap();
        assert!(!old.to_string().contains("samesite-none-insecure"));
    }
    let rows = &request(3).unwrap()["rows"];
    let report: Value = serde_json::from_str(&inspect(field, None, Some(config)).unwrap()).unwrap();
    let expected = report["findings"].as_array().unwrap();
    assert_eq!(rows[0].as_array().unwrap().len(), expected.len());
    for (a, b) in rows[0].as_array().unwrap().iter().zip(expected) {
        for key in ["rule", "suppressed", "exception_status", "verdict"] {
            assert_eq!(a[key], b[key]);
        }
    }
    assert!(expected.iter().any(|r| r["suppressed"] == true));
    assert_eq!(rows[1][0]["parsed"], false);
    assert_eq!(rows[2][0]["parsed"], false);
    assert!(!rows.to_string().contains("s:id"));
}
