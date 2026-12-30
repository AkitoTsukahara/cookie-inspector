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
