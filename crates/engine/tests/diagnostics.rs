use cookie_inspector_core::*;
use cookie_inspector_engine::*;
use cookie_inspector_report::*;

fn run(config: &str) -> Analysis {
    let settings = validate(&format!("version=1\n{config}")).unwrap();
    let mut batch = Batch::new(Some("https://example.org/"), "home", None, true).unwrap();
    batch
        .add_input("sid=fixture-secret; HttpOnly; SameSite=Lax", Some("/"))
        .unwrap();
    batch.evaluate(Some(&settings)).unwrap()
}

#[test]
fn origins_and_precedence() {
    let declaration = "[[cookie]]\nmatch='sid'\npurpose='session'\n[cookie.require]\nsecure=true";
    let result = run(declaration);
    assert_eq!(result.rows.len(), 2);
    assert_eq!(result.json()["violation_count"], 1);
    assert_eq!(result.json()["findings"][0]["source"], "general");
    assert_eq!(result.json()["findings"][1]["source"], "policy");
    assert!(result.failed(Some(Severity::High), false));
    let override_rule = "[[rule]]\nid='secure-missing'\nseverity='low'";
    let changed = run(&format!("{declaration}\n{override_rule}"));
    assert!(!changed.failed(Some(Severity::Medium), false));
    assert!(changed.failed(Some(Severity::Low), false));
    let suppression = "[[suppress]]\nrule='secure-missing'\ncookie='sid'\nreason='fixture-secret'";
    let suppressed = run(&format!("{declaration}\n{override_rule}\n{suppression}"));
    assert!(!suppressed.failed(Some(Severity::Low), true));
    assert_eq!(suppressed.suppressions[0].matches, 1);
    assert_eq!(
        suppressed.inventory.entries.values().next().unwrap().checks["secure-missing"]
            [&Verdict::Violation],
        1
    );
    let disabled = run("[[rule]]\nid='secure-missing'\nenabled=false");
    assert!(
        disabled
            .rows
            .iter()
            .all(|r| r.finding.rule_id != "secure-missing")
    );
    assert!(!disabled.failed(Some(Severity::Info), true));
    assert!(
        !disabled
            .inventory
            .entries
            .values()
            .next()
            .unwrap()
            .checks
            .contains_key("secure-missing")
    );
    let unmatched = run(&suppression.replace("'sid'", "'unmatched'"));
    assert_eq!(unmatched.json()["suppressions"][0]["matches"], 0);
    assert!(unmatched.failed(Some(Severity::Medium), false));
    for report in [
        suppressed.json().to_string(),
        suppressed.text(),
        suppressed.sarif().to_string(),
        unmatched.text(),
    ] {
        assert!(!report.contains("fixture-secret"));
    }
    for bad in [
        suppression.replace("secure-missing", "typo"),
        format!("{override_rule}\n{override_rule}"),
        format!("{suppression}\n{suppression}"),
        format!("{suppression}\n[[rule]]\nid='secure-missing'\nenabled=false"),
    ] {
        assert!(validate(&format!("version=1\n{bad}")).is_err())
    }
}

#[test]
fn facts_and_unavailable_evidence() {
    for kind in [
        FlowKind::DeletionIssued,
        FlowKind::Reissued,
        FlowKind::StorageBlocked(vec![BrowserReason::Other]),
    ] {
        assert_eq!(
            project_flow(&FlowRecord { index: None, kind }, &[]).outcome,
            Outcome::Note
        );
    }
    let mut inv = Inventory::new(Label::new("a").unwrap(), None);
    let old = inv.clone();
    inv.scope = Label::new("b").unwrap();
    let diff = old.compare(&inv);
    assert_eq!(
        project_comparison(&diff)[0].outcome,
        Outcome::Check(Verdict::Unknown(ReasonCode::ObservationScopeChanged))
    );
    let report = run("");
    let json = report.json();
    assert_eq!(
        json["inventory"]["entries"][0]["variants"][0]["same_site"],
        "lax"
    );
    let sarif = report.sarif();
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "secure-missing");
    assert_eq!(
        sarif["runs"][0]["results"][0]["properties"]["severity"],
        json["findings"][0]["severity"]
    );
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"][0]["shortDescription"]["text"],
        json["findings"][0]["basis"]
    );
    assert!(
        report
            .text()
            .contains("secure-missing General Medium Observed Violation")
    );
}

#[test]
fn exception_before_suppression_retains_inventory_violation() {
    let mut settings=validate("version=1\n[[cookie]]\nmatch='sid'\npurpose='session'\n[cookie.require]\nsecure=true\n[[suppress]]\nrule='policy-secure'\ncookie='sid'\nreason='fixture-secret'").unwrap();
    settings.policy.rules[0].exceptions.push(PolicyException {
        check: Check::Secure,
        reason: Label::new("review").unwrap(),
        expires_unix_seconds: Some(10),
    });
    for (now, matches) in [(Some(0), 0), (Some(10), 1), (None, 1)] {
        let mut batch = Batch::new(Some("https://example.org/"), "home", now, true).unwrap();
        batch
            .add_field("sid=fixture-secret; HttpOnly; SameSite=Lax", Some("/"))
            .unwrap();
        let report = batch.evaluate(Some(&settings)).unwrap();
        assert_eq!(report.suppressions[0].matches, matches);
        assert_eq!(
            report.inventory.entries.values().next().unwrap().checks["policy-secure"]
                [&Verdict::Violation],
            1
        );
        let policy = settings
            .policy
            .evaluate_issued(
                &batch.cookies[0],
                &PolicyContext {
                    now_unix_seconds: now,
                    ..Default::default()
                },
            )
            .unwrap();
        let rows = project_policy(&policy);
        let row = rows.iter().find(|p| p.id == "policy-secure").unwrap();
        assert_eq!(row.outcome, Outcome::Check(Verdict::Violation));
        assert_eq!(row.suppressed, matches == 0);
        assert_eq!(
            rows.iter().any(|p| p.id == "policy-exception-expiry"),
            now.is_none()
        );
    }
}

#[test]
fn every_catalog_entry_has_consistent_wire_metadata() {
    let mut result = run("");
    let finding = &mut result.rows[0].finding;
    for definition in RULES {
        finding.rule_id = definition.id;
        finding.basis = definition.basis;
        finding.severity = definition.severity;
        let json = finding_json(finding, false);
        let sarif = sarif_result(finding, false);
        assert_eq!(json["rule"], sarif["ruleId"]);
        for key in ["basis", "outcome", "severity", "claim"] {
            assert_eq!(json[key], sarif["properties"][key]);
        }
    }
    let mut batch = Batch::new(Some("https://example.org"), "home", None, true).unwrap();
    batch
        .add_field(
            "sid=fixture-secret; Secure; HttpOnly; SameSite=None",
            Some("/"),
        )
        .unwrap();
    let report = batch.evaluate(None).unwrap();
    assert_eq!(report.json()["findings"][0]["outcome"], "note");
    assert_eq!(report.violation_count(), 0);
    assert!(!report.failed(Some(Severity::Info), true));
    assert_eq!(
        Outcome::Check(Verdict::NotApplicable).code(),
        "not_applicable"
    );
}
