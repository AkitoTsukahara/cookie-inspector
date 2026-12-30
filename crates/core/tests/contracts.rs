use cookie_inspector_core::*;

fn label(s: &str) -> Label {
    Label::new(s).unwrap()
}

#[test]
fn raw_inputs_are_rejected_without_echoing_them() {
    for input in [
        "sid=secret",
        "Set-Cookie:sid=secret;Secure",
        "Authorization:Bearer secret",
        "https://user:secret@example.org",
        "/login?token=secret",
        "id\r\nsecret",
    ] {
        let error = Label::new(input).unwrap_err();
        assert_eq!(error, CoreError::InvalidMetadata);
        assert!(!format!("{error:?} {error}").contains("secret"));
    }
}

#[test]
fn nested_metadata_debug_hides_identifiers() {
    let cookie = CookieMetadata {
        name: Some(label("private-name")),
        value_length_octets: Some(0),
        nameless_prefix_spoof: None,
        attributes: Some(vec![
            Attribute::Path(Some(label("/private-path"))),
            Attribute::Unknown,
        ]),
        is_deletion: None,
    };
    assert!(!format!("{cookie:#?}").contains("private"));
}

#[test]
fn unknown_is_actionable_and_not_a_pass() {
    let reason = ReasonCode::PurposeUndeclared;
    assert_ne!(Verdict::Unknown(reason), Verdict::Ok);
    let (code, needs) = reason.details();
    assert_eq!(code, "purpose_undeclared");
    assert!(!needs.is_empty());
}

#[test]
fn identity_accounts_for_host_only_and_partition() {
    let key = CookieKey {
        name: label("sid"),
        domain: label("example.org"),
        host_only: true,
        path: label("/"),
        partition: Partition::Unpartitioned,
    };
    assert_ne!(
        key,
        CookieKey {
            host_only: false,
            ..key.clone()
        }
    );
    let a = CookieKey {
        partition: Partition::Key(label("site-a")),
        ..key.clone()
    };
    let b = CookieKey {
        partition: Partition::Key(label("site-b")),
        ..key.clone()
    };
    assert_ne!(key, a);
    assert_ne!(a, b);
}

#[test]
fn distinguish_unsupported_data_from_incomparable_observations() {
    let base = Snapshot {
        schema_version: SCHEMA_VERSION,
        scope: label("login"),
        policy_version: Some(1),
        observations: vec![],
    };
    assert_eq!(base.comparison_blocker(&base), Ok(None));
    let mut next = base.clone();
    next.policy_version = Some(2);
    assert_eq!(
        base.comparison_blocker(&next),
        Ok(Some(ReasonCode::PolicyChanged))
    );
    next.scope = label("logout");
    assert_eq!(
        base.comparison_blocker(&next),
        Ok(Some(ReasonCode::ObservationScopeChanged))
    );
    next.schema_version = 99;
    let unsupported = Err(CoreError::UnsupportedSchema { version: 99 });
    assert_eq!(base.comparison_blocker(&next), unsupported);
    assert_eq!(next.comparison_blocker(&base), unsupported);
}
