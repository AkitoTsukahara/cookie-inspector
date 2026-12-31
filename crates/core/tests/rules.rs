use cookie_inspector_core::*;

fn parse(s: &str) -> ParsedCookie {
    parse_set_cookie(
        s,
        &ParseContext {
            host: Some("app.example.org"),
            request_path: Some("/"),
            ..Default::default()
        },
    )
    .unwrap()
}

fn report(s: &str) -> Vec<Finding> {
    diagnose_issued(
        &parse(s),
        &DiagnosisContext {
            host: Some("app.example.org"),
            scheme: Some(Scheme::Https),
            purpose: Some(Purpose::Session),
            now_unix_seconds: Some(0),
        },
    )
}

#[test]
fn safe_session_and_cross_site_exception() {
    assert!(report("__Host-sid=x; Secure; HttpOnly; Path=/; SameSite=Lax").is_empty());
    let notices = report("embed=x; Secure; HttpOnly; SameSite=None");
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].severity, Severity::Info);
    assert_ne!(notices[0].verdict, Verdict::Violation);
}

#[test]
fn missing_purpose_and_scheme_are_unknown() {
    let f = diagnose_issued(&parse("id=x; SameSite=Lax"), &DiagnosisContext::default());
    assert!(
        f.iter()
            .any(|v| v.verdict == Verdict::Unknown(ReasonCode::PurposeUndeclared))
    );
    assert!(
        f.iter()
            .any(|v| v.verdict == Verdict::Unknown(ReasonCode::SchemeUnknown))
    );
    assert!(f.iter().all(|v| v.verdict != Verdict::Violation));
}

#[test]
fn predicted_rejection_is_not_browser_evidence() {
    let f = report("sid=secret; Partitioned; SameSite=None");
    let predicted = f
        .iter()
        .find(|v| v.rule_id == "samesite-none-insecure")
        .unwrap();
    assert_eq!(predicted.claim, Claim::Predicted);
    assert_eq!(predicted.evidence, EvidenceKind::Issued);
    assert!(predicted.browser_dependence.is_some());
    assert!(f.iter().any(|v| v.rule_id == "partitioned-insecure"));
    assert!(!format!("{f:?}").contains("secret"));
}

#[test]
fn rule_ids_have_basis_and_fixes() {
    for (input, id) in [
        ("sid=x", "secure-missing"),
        ("sid=x", "httponly-missing"),
        ("__Host-sid=x; Secure", "prefix-host-violation"),
        ("__secure-sid=x", "prefix-case-mismatch"),
        ("__Host-Http-sid=x; Secure; Path=/", "prefix-http-violation"),
        ("sid=x; Domain=example.org", "domain-broad"),
        ("sid=x; Domain=ample.org", "domain-mismatch"),
        ("sid=x; Max-Age=34560001", "lifetime-exceeds-cap"),
        ("sid=x; Expires=invalid", "expires-unparseable"),
        ("sid=x; SameSite=bogus", "samesite-invalid"),
        ("=__Host-secret", "nameless-prefix-spoof"),
    ] {
        let f = report(input)
            .into_iter()
            .find(|v| v.rule_id == id)
            .unwrap_or_else(|| panic!("{id}"));
        assert_eq!(f.verdict, Verdict::Violation);
        assert!(!f.basis.is_empty());
        assert!(f.fix.is_some());
    }
    assert!(diagnose_syntax("id=x\t").is_none());
    assert_eq!(
        diagnose_syntax("id=x\n").unwrap().rule_id,
        "control-character"
    );
}

#[test]
fn duplicates_and_distinct_scopes() {
    let fields = [
        parse("a=x"),
        parse("a=y; Path=/"),
        parse("a=z; Path=/other"),
        parse("a=x; Partitioned"),
    ];
    let f = diagnose_response_scopes(&fields);
    assert_eq!(
        f.iter()
            .filter(|x| x.verdict == Verdict::Violation)
            .map(|x| x.rule_id)
            .collect::<Vec<_>>(),
        ["duplicate-in-response", "scope-collision"]
    );
    assert_eq!(f[2].verdict, Verdict::Unknown(ReasonCode::KeyIncomplete));
}

#[test]
fn public_suffix_requires_an_explicit_provider_and_is_only_a_prediction() {
    let ctx = DiagnosisContext {
        host: Some("app.example.org"),
        ..Default::default()
    };
    let cookie = parse("sid=x; Domain=org");
    let rule = "domain-public-suffix";
    assert!(diagnose_issued(&cookie, &ctx).iter().any(|f| f.rule_id == rule &&
        f.verdict == Verdict::Unknown(ReasonCode::PslUnavailable)));
    let lookup = |name: &str| Some(name == "org");
    let findings = evaluate_issued(&cookie, &ctx, lookup).findings;
    assert!(findings.iter().any(|f| f.rule_id == rule
        && f.verdict == Verdict::Violation
        && f.claim == Claim::Predicted
        && f.evidence == EvidenceKind::Issued));
    assert!(!findings.iter().any(|f| f.rule_id == "domain-broad"));
    let exact = DiagnosisContext {
        host: Some("org"),
        ..Default::default()
    };
    assert!(
        evaluate_issued(&cookie, &exact, lookup)
            .checks
            .contains(&(rule, Verdict::NotApplicable))
    );
    let normal = evaluate_issued(&parse("sid=x; Domain=example.org"), &ctx, lookup);
    assert!(!normal.findings.iter().any(|f| f.rule_id == rule));
    assert!(normal.findings.iter().any(|f| f.rule_id == "domain-broad"));
}

#[test]
fn no_pass_without_explicit_evidence() {
    let ctx = DiagnosisContext::default();
    let mut cookie = parse("sid=x; Secure; SameSite=None");
    let check = ("samesite-none-insecure", Verdict::Ok);
    assert!(
        evaluate_issued(&cookie, &ctx, |_| None)
            .checks
            .contains(&check)
    );
    cookie.metadata.attributes = None;
    let missing = evaluate_issued(&cookie, &ctx, |_| None);
    assert!(!missing.checks.contains(&check));
    assert!(missing.checks.contains(&(
        "attributes-unknown",
        Verdict::Unknown(ReasonCode::AttributesUnknown)
    )));
}

#[test]
fn deletion_scopes_and_rejection() {
    let deletes = [
        parse("sid=x; Max-Age=0; Path=/"),
        parse("sid=x; Max-Age=0; Path=/a"),
    ];
    assert!(diagnose_response_scopes(&deletes).is_empty());
    let issue = parse("sid=x; Path=/b");
    for fields in [
        [issue.clone(), deletes[0].clone()],
        [deletes[0].clone(), issue],
    ] {
        assert_eq!(
            diagnose_response_scopes(&fields)[0].verdict,
            Verdict::Violation
        );
    }
    let rows = report("__Host-id=x; Max-Age=0; Path=/a; SameSite=None");
    for id in ["prefix-host-violation", "samesite-none-insecure"] {
        assert!(
            rows.iter()
                .any(|f| f.rule_id == id && f.verdict == Verdict::Violation)
        );
    }
    assert!(!rows.iter().any(|f| f.rule_id == "secure-missing"));
}

#[test]
fn scope_checks_need_evidence_for_a_pass() {
    let cookie = parse("id=x; Domain=app.example.org");
    let ctx = DiagnosisContext {
        host: Some("app.example.org"),
        ..Default::default()
    };
    let exact = evaluate_issued(&cookie, &ctx, |_| Some(false));
    for id in ["domain-broad", "domain-mismatch", "domain-public-suffix"] {
        assert!(exact.checks.contains(&(id, Verdict::Ok)));
    }
    let unknown = evaluate_issued(&cookie, &DiagnosisContext::default(), |_| None);
    assert!(unknown.checks.contains(&(
        "domain-mismatch",
        Verdict::Unknown(ReasonCode::KeyIncomplete)
    )));
    let without_domain = evaluate_issued(&parse("id=x"), &ctx, |_| None);
    assert!(
        without_domain
            .checks
            .contains(&("domain-mismatch", Verdict::NotApplicable))
    );
    let prefix = evaluate_issued(&parse("__Secure-id=x; Secure"), &ctx, |_| None);
    assert!(prefix.checks.contains(&(
        "prefix-secure-violation",
        Verdict::Unknown(ReasonCode::SchemeUnknown)
    )));
}
