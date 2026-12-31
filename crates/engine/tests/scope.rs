use cookie_inspector_engine::{Batch, inspect, parse_url, validate};
use serde_json::Value;

#[test]
fn normalized_origins_and_policy_restrictions() {
    let (origin, path) = parse_url("HTTPS://BÜCHER.example:443/a/%2e%2e/b").unwrap();
    assert_eq!(origin.host.as_str(), "xn--bcher-kva.example");
    assert_eq!(origin.port, 443);
    assert_eq!(path, "/b");
    assert_eq!(
        parse_url("http://[0:0:0:0:0:0:0:1]:8080/x")
            .unwrap()
            .0
            .host
            .as_str(),
        "[::1]"
    );
    assert_eq!(parse_url("http://example.org").unwrap().0.port, 80);
    for invalid in [
        "https://user:fixture-secret@example.org",
        "https://example.org/?fixture-secret",
        "https://example.org/#fixture-secret",
        "https:///example.org",
        "https://example.org:",
        "https://example.org\n",
        "https://[::1]:65536",
        "https://example.org/a/..",
    ] {
        let policy =
            format!("version=1\n[[cookie]]\nmatch='sid'\npurpose='session'\norigin='{invalid}'");
        assert!(validate(&policy).is_err());
        if !invalid.ends_with("/..") {
            let error = inspect("sid=fixture-secret", Some(invalid), None).unwrap_err();
            assert!(!error.message().contains("fixture-secret"));
        }
    }
}

#[test]
fn suffix_list_and_domain_attributes() {
    for (host, attrs, expected) in [
        (
            "app.example.org",
            "Domain=.EXAMPLE.ORG",
            vec!["domain-broad"],
        ),
        (
            "app.example.org",
            "Domain=org",
            vec!["domain-public-suffix"],
        ),
        (
            "app.example.co.uk",
            "Domain=co.uk",
            vec!["domain-public-suffix"],
        ),
        (
            "app.github.io",
            "Domain=github.io",
            vec!["domain-public-suffix"],
        ),
        ("127.0.0.1", "Domain=127.0.0.1", vec![]),
        ("127.0.0.1", "Domain=0.0.1", vec!["domain-mismatch"]),
        (
            "app.example.org",
            "Domain=example.org.",
            vec!["domain-invalid", "domain-mismatch"],
        ),
        ("app.example.org", "Domain=", vec!["domain-empty"]),
        (
            "app.example.org",
            "Domain=org; Domain=example.org",
            vec!["domain-duplicate", "domain-broad"],
        ),
        (
            "app.example.org",
            "Domain=example.org; Domain=org",
            vec!["domain-duplicate", "domain-public-suffix"],
        ),
    ] {
        let json = inspect(
            &format!("sid=fixture-secret; {attrs}"),
            Some(&format!("https://{host}/")),
            None,
        )
        .unwrap();
        assert!(!json.contains("fixture-secret"));
        let doc: Value = serde_json::from_str(&json).unwrap();
        let rules: Vec<_> = doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["rule"].as_str())
            .filter(|id| id.starts_with("domain-"))
            .collect();
        assert_eq!(rules, expected, "{host} {attrs}");
    }
}

#[test]
fn boundary_contract() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../../fixtures/boundaries.json")).unwrap();
    for case in cases {
        let fill = "x".repeat(case["repeat"].as_u64().unwrap_or(0) as usize);
        let input = case["input"].as_str().unwrap().replace("{x}", &fill) + "; Secure; HttpOnly";
        let mut batch = Batch::new(
            Some("https://app.example.org/account/login"),
            "default",
            None,
            true,
        )
        .unwrap();
        batch.add_field(&input, Some("/account/login")).unwrap();
        Batch::load(&serde_json::to_string(&batch).unwrap()).unwrap();
        let c = &batch.cookies[0];
        let path = case["path"].as_str().map(|v| v.replace("{x}", &fill));
        assert_eq!(c.key.as_ref().map(|key| key.path.as_str()), path.as_deref());
        assert_eq!(c.metadata.is_deletion, case["deletion"].as_bool());
        assert_eq!(c.expires_unix_seconds, case["expires"].as_i64());
        let analysis = batch.evaluate(None).unwrap().json();
        let findings = analysis["findings"].as_array().unwrap();
        let unknown: Vec<_> = findings
            .iter()
            .filter(|f| f["verdict"] == "unknown")
            .map(|f| &f["reason"])
            .collect();
        assert_eq!(
            serde_json::json!(unknown),
            case["unknown"],
            "{}",
            case["id"]
        );
        if let Some(rule) = case["issue"].as_str() {
            assert!(findings.iter().any(|f| f["rule"] == rule));
        }
        assert_eq!(c.oversized_pair, case["issue"] == "size-exceeds-limit");
        assert_eq!(
            c.oversized_attributes > 0,
            case["issue"] == "attribute-too-long"
        );
    }
}

#[test]
fn only_explicit_policy_passes_resolve_violations() {
    use cookie_inspector_core::Change;
    use cookie_inspector_engine::compare;
    let settings = validate(
        "version=1\n[[cookie]]\nmatch='sid'\npurpose='session'\n[cookie.require]\nsecure=true",
    )
    .unwrap();
    let batch = |field| {
        let mut b = Batch::new(Some("https://app.example.org/"), "login", None, true).unwrap();
        b.add_field(field, Some("/")).unwrap();
        b
    };
    let a = batch("sid=demo; SameSite=None");
    let b = batch("sid=demo; SameSite=None; Secure");
    for (old, new, expected) in [
        (&a, &b, Change::ResolvedViolation),
        (&b, &a, Change::NewViolation),
    ] {
        let diff = compare(old, new, Some(&settings)).unwrap();
        for rule in ["policy-secure", "secure-missing", "samesite-none-insecure"] {
            assert!(
                diff.changes
                    .values()
                    .flatten()
                    .any(|d| d.subject == Some(rule) && d.change == expected),
                "{rule}"
            );
        }
    }
}

#[test]
fn verified_repairs_require_live_comparable_fields() {
    use cookie_inspector_core::Change;
    use cookie_inspector_engine::compare;
    let batch = |field: &str| {
        let mut b = Batch::new(Some("https://app.example.org/"), "login", Some(0), true).unwrap();
        b.add_input(field, Some("/")).unwrap();
        b
    };
    let oversized = format!("id={}", "x".repeat(4096));
    let large_attr = format!("id=x; Extension={}", "x".repeat(1025));
    for (bad, good, rule) in [
        (
            "__Host-id=x; Secure",
            "__Host-id=x; Secure; Path=/",
            "prefix-host-violation",
        ),
        (
            "__Secure-id=x",
            "__Secure-id=x; Secure",
            "prefix-secure-violation",
        ),
        (
            "__Http-id=x; Secure",
            "__Http-id=x; Secure; HttpOnly",
            "prefix-http-violation",
        ),
        (
            "id=x; Domain=app.example.org; Domain=app.example.org",
            "id=x; Domain=app.example.org",
            "domain-duplicate",
        ),
        (
            "id=x; Domain=bad..example; Domain=app.example.org",
            "id=x; Domain=app.example.org",
            "domain-invalid",
        ),
        (
            "id=x; Max-Age=34560001",
            "id=x; Max-Age=34560000",
            "lifetime-exceeds-cap",
        ),
        (
            "id=x; Expires=bad",
            "id=x; Expires=Wed, 09 Jun 2032 10:18:14 GMT",
            "expires-unparseable",
        ),
        (&oversized, "id=x", "size-exceeds-limit"),
        (&large_attr, "id=x", "attribute-too-long"),
    ] {
        let a = batch(bad);
        let b = batch(good);
        for (from, to, expected) in [
            (&a, &b, Change::ResolvedViolation),
            (&b, &a, Change::NewViolation),
        ] {
            let diff = compare(from, to, None).unwrap();
            assert!(
                diff.changes
                    .values()
                    .flatten()
                    .any(|d| d.subject == Some(rule) && d.change == expected),
                "{rule}"
            );
        }
        let deletion = batch(&format!("{good}; Max-Age=0"));
        let mut changed = batch(good);
        changed.policy_version = Some(2);
        for next in [&deletion, &changed] {
            assert!(
                !compare(&a, next, None)
                    .unwrap()
                    .changes
                    .values()
                    .flatten()
                    .any(|d| d.change == Change::ResolvedViolation)
            );
        }
    }
}

#[test]
fn empty_domain_is_distinct_and_legacy_null_is_not_reinterpreted() {
    for (attrs, host_only) in [
        ("Domain=", true),
        ("Domain=example.org; Domain=", true),
        ("Domain=; Domain=example.org", false),
    ] {
        let mut b = Batch::new(Some("https://app.example.org/"), "root", None, true).unwrap();
        b.add_field(&format!("sid=fixture-secret; {attrs}"), Some("/"))
            .unwrap();
        let key = b.cookies[0].key.as_ref().unwrap();
        assert_eq!(key.host_only, host_only);
        assert_eq!(
            key.domain.as_str(),
            if host_only {
                "app.example.org"
            } else {
                "example.org"
            }
        );
        let settings=validate("version=1\n[[cookie]]\nmatch='sid'\npurpose='session'\n[cookie.require]\nhost_only=true").unwrap();
        let report = b.evaluate(Some(&settings)).unwrap();
        assert_eq!(
            report
                .rows
                .iter()
                .any(|r| r.finding.rule_id == "policy-host-only"),
            !host_only
        );
        let mut snapshot = serde_json::to_value(&b).unwrap();
        assert_eq!(snapshot["schema_version"], 2);
        assert!(!snapshot.to_string().contains("fixture-secret"));
        assert_eq!(
            Batch::load(&snapshot.to_string()).unwrap().cookies,
            b.cookies
        );
        snapshot["schema_version"] = 1.into();
        assert!(Batch::load(&snapshot.to_string()).is_err());
    }
    let mut b = Batch::new(Some("https://app.example.org/"), "root", None, true).unwrap();
    b.add_field("sid=fixture-secret; Domain=bad..example", Some("/"))
        .unwrap();
    let legacy = serde_json::to_value(&b).unwrap();
    assert_eq!(legacy["schema_version"], 1);
    assert_eq!(
        legacy["cookies"][0]["metadata"]["attributes"][0],
        serde_json::json!({"Domain":null})
    );
    assert!(
        Batch::load(&legacy.to_string()).unwrap().cookies[0]
            .key
            .is_none()
    );
}

#[test]
fn secure_transport_and_local_browser_behavior_are_distinct() {
    for host in ["localhost", "127.0.0.1", "[::1]", "app.example.test"] {
        for scheme in ["http", "https"] {
            for secure in [false, true] {
                let json: Value = serde_json::from_str(
                    &inspect(
                        if secure {
                            "sid=fixture-secret; Secure"
                        } else {
                            "sid=fixture-secret"
                        },
                        Some(&format!("{scheme}://{host}/")),
                        None,
                    )
                    .unwrap(),
                )
                .unwrap();
                let rows = json["findings"].as_array().unwrap();
                assert_eq!(
                    rows.iter().any(|r| r["rule"] == "issued-over-insecure"),
                    scheme == "http"
                );
                let prediction = rows.iter().find(|r| r["rule"] == "secure-over-http");
                assert_eq!(prediction.is_some(), secure && scheme == "http");
                if let Some(f) = prediction {
                    assert_eq!(f["claim"], "predicted");
                    assert_eq!(
                        f["verdict"],
                        if host == "app.example.test" {
                            "violation"
                        } else {
                            "unknown"
                        }
                    );
                }
                assert!(!json.to_string().contains("fixture-secret"));
            }
        }
    }
}
