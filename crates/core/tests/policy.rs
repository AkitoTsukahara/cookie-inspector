use cookie_inspector_core::*;

fn label(s: &str) -> Label {
    Label::new(s).unwrap()
}
fn origin(host: &str) -> Origin {
    Origin {
        scheme: Scheme::Https,
        host: label(host),
        port: 443,
    }
}
fn policy() -> Policy {
    let session = PolicyRule {
        name_pattern: label("app_*"),
        origin: Some(origin("session.example")),
        purpose: Purpose::Session,
        require: Requirements {
            secure: Some(true),
            http_only: Some(true),
            allowed_same_site: Some(vec![SameSite::Lax]),
            ..Default::default()
        },
        exceptions: vec![],
    };
    let mut csrf = session.clone();
    csrf.origin = Some(origin("csrf.example"));
    csrf.purpose = Purpose::CsrfToken;
    csrf.require.http_only = Some(false);
    Policy {
        version: 2,
        mode: PolicyMode::ReportOnly,
        rules: vec![session, csrf],
    }
}
fn parsed() -> ParsedCookie {
    parse_set_cookie(
        "app_id=synthetic-secret; Secure; SameSite=Lax",
        &ParseContext::default(),
    )
    .unwrap()
}
fn evaluate(p: &Policy, host: &str) -> Result<PolicyResult, CoreError> {
    p.evaluate_issued(
        &parsed(),
        &PolicyContext {
            origin: Some(&origin(host)),
            now_unix_seconds: Some(10),
            location: Some(&label("login")),
        },
    )
}

#[test]
fn identical_input_different_declared_uses() {
    let p = policy();
    let session = evaluate(&p, "SESSION.example").unwrap();
    assert_eq!(session.purpose, Some(Purpose::Session));
    assert_eq!(session.findings.len(), 1);
    let f = &session.findings[0];
    assert_eq!(f.rule_id, "policy-httponly");
    assert_eq!(f.source, FindingSource::Policy { version: 2 });
    assert_eq!(f.verdict, Verdict::Violation);
    assert!(!format!("{session:?}").contains("synthetic-secret"));
    let csrf = evaluate(&p, "csrf.example").unwrap();
    assert_eq!(csrf.purpose, Some(Purpose::CsrfToken));
    assert!(csrf.findings.is_empty());
}

#[test]
fn no_guess_from_name_or_partial_context() {
    let p = policy();
    let input = parsed();
    let before = input.clone();
    let unknown = p
        .evaluate_issued(&input, &PolicyContext::default())
        .unwrap();
    assert_eq!(
        unknown.findings[0].verdict,
        Verdict::Unknown(ReasonCode::OriginUnknown)
    );
    assert_eq!(before, input);
    let other = evaluate(&p, "other.example").unwrap();
    assert_eq!(
        other.findings[0].verdict,
        Verdict::Unknown(ReasonCode::PurposeUndeclared)
    );
}

#[test]
fn discovery_and_invalid_policies() {
    let mut p = policy();
    p.mode = PolicyMode::Discovery;
    let result = evaluate(&p, "session.example").unwrap();
    assert_eq!(result.purpose, Some(Purpose::Session));
    assert!(result.findings.is_empty());
    p.rules.push(p.rules[0].clone());
    assert_eq!(
        evaluate(&p, "session.example"),
        Err(CoreError::InvalidPolicy)
    );
    p.rules.pop();
    p.rules[0].require.allowed_same_site = Some(vec![]);
    assert_eq!(
        evaluate(&p, "session.example"),
        Err(CoreError::InvalidPolicy)
    );
}

#[test]
fn exceptions_have_audit_trail_and_expire() {
    let mut p = policy();
    p.rules[0].exceptions.push(PolicyException {
        check: Check::HttpOnly,
        reason: label("review-3"),
        expires_unix_seconds: Some(11),
    });
    let active = evaluate(&p, "session.example").unwrap();
    assert_eq!(active.suppressed.len(), 1);
    assert!(active.findings.is_empty());
    p.rules[0].exceptions[0].expires_unix_seconds = Some(10);
    let expired = evaluate(&p, "session.example").unwrap();
    assert_eq!(expired.expired.len(), 1);
    assert_eq!(expired.findings.len(), 1);
}

#[test]
fn explicit_scope_and_lifetime() {
    let mut p = policy();
    p.rules[0].require = Requirements {
        host_only: Some(true),
        path: Some(label("/")),
        prefix: Some(label("__Host-")),
        max_lifetime_seconds: Some(60),
        ..Default::default()
    };
    let input = parse_set_cookie(
        "app_id=x; Path=/; Domain=example.org; Max-Age=61",
        &ParseContext::default(),
    )
    .unwrap();
    let result = p
        .evaluate_issued(
            &input,
            &PolicyContext {
                origin: Some(&origin("session.example")),
                ..Default::default()
            },
        )
        .unwrap();
    let ids: Vec<_> = result.findings.iter().map(|f| f.rule_id).collect();
    assert_eq!(
        ids,
        ["policy-host-only", "policy-prefix", "policy-lifetime"]
    );
}

#[test]
fn persistence_cap_is_independent_of_session_duration() {
    let mut policy = policy();
    policy.rules[0].require = Requirements {
        max_lifetime_seconds: Some(60),
        ..Default::default()
    };
    let host = origin("session.example");
    for (attrs, now, expected) in [
        ("", None, Some(Verdict::Ok)),
        ("; Max-Age=59", None, Some(Verdict::Ok)),
        ("; Max-Age=60", None, Some(Verdict::Ok)),
        ("; Max-Age=61", None, Some(Verdict::Violation)),
        (
            "; Max-Age=bad",
            None,
            Some(Verdict::Unknown(ReasonCode::InvalidExpiry)),
        ),
        (
            "; Expires=bad",
            None,
            Some(Verdict::Unknown(ReasonCode::InvalidExpiry)),
        ),
        (
            "; Expires=01 Jan 70 00:01:01 GMT",
            None,
            Some(Verdict::Unknown(ReasonCode::TimeUnknown)),
        ),
        (
            "; Expires=01 Jan 70 00:01:01 GMT",
            Some(0),
            Some(Verdict::Violation),
        ),
        (
            "; Expires=01 Jan 70 00:01:01 GMT",
            Some(1),
            Some(Verdict::Ok),
        ),
        ("; Expires=01 Jan 70 00:01:01 GMT", Some(61), None),
        ("; Max-Age=0; Expires=01 Jan 70 00:01:01 GMT", None, None),
    ] {
        let mut cookie = parse_set_cookie(
            &format!("app_id=fixture-secret{attrs}"),
            &ParseContext {
                now_unix_seconds: now,
                ..Default::default()
            },
        )
        .unwrap();
        let ctx = PolicyContext {
            origin: Some(&host),
            now_unix_seconds: now,
            ..Default::default()
        };
        let result = policy.evaluate_issued(&cookie, &ctx).unwrap();
        let actual = if result.passed.contains(&Check::Lifetime) {
            Some(Verdict::Ok)
        } else {
            result
                .findings
                .iter()
                .find(|f| f.rule_id == "policy-lifetime")
                .map(|f| f.verdict)
        };
        assert_eq!(actual, expected);
        cookie.metadata.attributes = None;
        assert_eq!(
            policy.evaluate_issued(&cookie, &ctx).unwrap().findings[0].verdict,
            Verdict::Unknown(ReasonCode::AttributesUnknown)
        );
    }
}
