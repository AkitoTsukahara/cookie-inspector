use cookie_inspector_core::*;

fn parse(s: &str) -> ParsedCookie {
    parse_set_cookie(
        s,
        &ParseContext {
            host: Some("APP.Example.org"),
            request_path: Some("/account/login"),
            now_unix_seconds: Some(1),
            ..Default::default()
        },
    )
    .unwrap()
}

#[test]
fn response_fields_are_independent() {
    let results = parse_set_cookies(
        [
            "a=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "= ",
            "b=; Secure",
        ],
        &ParseContext::default(),
    );
    assert_eq!(results.len(), 3);
    let a = results[0].as_ref().unwrap();
    assert_eq!(a.expires_unix_seconds, Some(0));
    assert_eq!(a.metadata.is_deletion, None);
    assert!(results[1].is_err());
    assert_eq!(
        results[2].as_ref().unwrap().metadata.value_length_octets,
        Some(0)
    );
}

#[test]
fn valid_max_age_wins_even_if_followed_by_invalid_age() {
    let parsed = parse("sid=; Max-Age=0; max-age=10; Max-age=+4; Expires=01-Jan-70 00:00:00 GMT");
    assert_eq!(parsed.max_age_seconds, Some(10));
    assert_eq!(parsed.metadata.is_deletion, Some(false));
    assert_eq!(parse("sid=x; Max-Age=-12").metadata.is_deletion, Some(true));
    assert_eq!(
        parse("sid=x; Expires=01 Jan 1970 00:00:01 GMT")
            .metadata
            .is_deletion,
        Some(true)
    );
    assert_eq!(
        parse("sid=x; Expires=29 Feb 1900 00:00:00").expires_unix_seconds,
        None
    );
    assert_eq!(
        parse("sid=x; Expires=Tue, 29 Feb 2000 00:00:00 GMT").expires_unix_seconds,
        Some(951782400)
    );
}

#[test]
fn preserves_duplicate_order_and_invalid_attributes() {
    let a = parse("id=one; sECure; SameSITE=LaX; SameSite=bogus; HTTPONLY; Something=x");
    assert_eq!(
        a.metadata.attributes.unwrap(),
        [
            Attribute::Secure,
            Attribute::SameSite(Some(SameSite::Lax)),
            Attribute::SameSite(None),
            Attribute::HttpOnly,
            Attribute::Unknown
        ]
    );
}

#[test]
fn scope_defaults_and_explicit_scope_differ() {
    let a = parse("id=x; Path=invalid").key.unwrap();
    assert!(a.host_only);
    assert_eq!(a.domain.as_str(), "app.example.org");
    assert_eq!(a.path.as_str(), "/account");
    let b = parse("id=x; Domain=.EXAMPLE.ORG; Path=/").key.unwrap();
    assert!(!b.host_only);
    assert_eq!(b.domain.as_str(), "example.org");
    assert_eq!(b.path.as_str(), "/");
    assert!(parse("id=x; Partitioned").key.is_none());
    assert!(
        parse_set_cookie("id=x", &ParseContext::default())
            .unwrap()
            .key
            .is_none()
    );
}

#[test]
fn sensitive_values_are_not_retained() {
    let a = parse("id=secret1; SameSite=secret1; Unknown=secret1");
    let b = parse("id=secret2; SameSite=secret2; Unknown=secret2");
    assert_eq!(a, b);
    assert!(!format!("{a:?}").contains("secret"));
    for input in ["id=secret\n", "secret=abc\u{7f}", "Cookie: id=secret"] {
        let err = parse_set_cookie(input, &ParseContext::default()).unwrap_err();
        assert!(!format!("{err:?} {err}").contains("secret"));
    }
}

#[test]
fn prefix_predictions_do_not_create_browser_evidence() {
    // RFC6265bis-22 §5.7 step 22 and historical nameless-cookie divergence.
    for input in ["=__Host-secret", "__sEcUrE-secret"] {
        let c = parse(input);
        assert_eq!(c.metadata.nameless_prefix_spoof, Some(true));
        assert_eq!(c.metadata.name, None);
        assert!(c.key.is_none());
    }
}

#[test]
fn sizes_are_octets() {
    let a = parse(&format!(
        "x={}; Secure={}",
        "é".repeat(2048),
        "x".repeat(1025)
    ));
    assert!(a.oversized_pair);
    assert_eq!(a.oversized_attributes, 1);
    assert_eq!(a.metadata.attributes, Some(vec![]));
    assert!(!parse(&format!("x={}", "x".repeat(4095))).oversized_pair);
}
