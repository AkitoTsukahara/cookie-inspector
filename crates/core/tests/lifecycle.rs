mod common;
use FlowKind::*;
use LifecycleStage::*;
use common::*;
use cookie_inspector_core::*;

fn event(stage: LifecycleStage, seq: u64, line: &str) -> LifecycleEvent {
    LifecycleEvent {
        stage,
        observation: issued(line, seq),
    }
}
fn flow() -> Vec<LifecycleEvent> {
    vec![
        event(
            Login,
            1,
            "session=private-id; Secure; HttpOnly; SameSite=Strict; Max-Age=60",
        ),
        event(
            Refresh,
            2,
            "session=other; Secure; HttpOnly; SameSite=Strict; Max-Age=60",
        ),
        event(Logout, 3, "session=; Max-Age=0"),
    ]
}
fn inspect(events: &[LifecycleEvent]) -> Vec<FlowKind> {
    let key = events[0].observation.key.as_ref().unwrap();
    inspect_lifecycle(events, key, Some(Purpose::Session), Coverage::Complete)
        .into_iter()
        .map(|v| v.kind)
        .collect()
}

#[test]
fn matching_scope_tracks_only_issued_events() {
    let result = inspect(&flow());
    assert_eq!(result, [Issued, Reissued, DeletionIssued]);
    assert!(!format!("{result:?}").contains("private-id"));
}

#[test]
fn scope_mismatch_does_not_imply_deletion() {
    for suffix in [
        "Path=/x",
        "Domain=app.example.org",
        "Domain=example.org",
        "Partitioned",
    ] {
        let mut events = flow();
        events[2] = event(Logout, 3, &format!("session=; Max-Age=0; {suffix}"));
        assert_eq!(
            inspect(&events),
            [
                Issued,
                Reissued,
                PossibleDeletionScopeMismatch,
                LogoutDeletionUnobserved
            ]
        );
    }
    let mut events = flow();
    events[0] = event(Login, 1, "session=x; Partitioned");
    events[2] = event(Logout, 3, "session=; Partitioned; Max-Age=0");
    events[2].observation.key.as_mut().unwrap().partition = Partition::Key(label("top-b"));
    assert!(inspect(&events).contains(&PossibleDeletionScopeMismatch));
}

#[test]
fn repeated_issuance_and_attribute_regressions() {
    let mut events = flow();
    events[1] = event(Login, 2, "session=x; SameSite=Lax; Max-Age=61");
    assert_eq!(
        inspect(&events),
        [
            Issued,
            Reissued,
            RepeatedInStage,
            Weakened(vec!["secure", "http_only", "same_site", "lifetime"]),
            DeletionIssued
        ]
    );
}

#[test]
fn unknown_order_key_or_coverage_is_not_failure() {
    let mut events = flow();
    for seq in [None, Some(1), Some(0)] {
        events[1].observation.sequence = seq;
        assert_eq!(inspect(&events), [Unknown(ReasonCode::SequenceUnknown)]);
    }
    let mut events = flow();
    events[2].observation.key = None;
    assert_eq!(
        inspect(&events),
        [
            Issued,
            Reissued,
            Unknown(ReasonCode::KeyIncomplete),
            Unknown(ReasonCode::IncompleteFlow)
        ]
    );
    let partial = inspect_lifecycle(
        &events[..1],
        events[0].observation.key.as_ref().unwrap(),
        Some(Purpose::Session),
        Coverage::Partial,
    );
    assert_eq!(
        partial.last().unwrap().kind,
        Unknown(ReasonCode::IncompleteFlow)
    );
}

#[test]
fn browser_events_cannot_substitute_for_issuance() {
    let mut events = flow();
    let browser = Source {
        name: label("fixture"),
        version: label("1"),
    };
    events[1].observation.evidence = EvidenceKind::Stored {
        browser: browser.clone(),
        outcome: StorageOutcome::Blocked(vec![BrowserReason::InvalidPrefix]),
    };
    events[2].observation.evidence = EvidenceKind::Sent {
        browser,
        outcome: SendOutcome::Excluded(vec![BrowserReason::SameSite]),
    };
    assert_eq!(
        inspect(&events),
        [
            Issued,
            StorageBlocked(vec![BrowserReason::InvalidPrefix]),
            SendExcluded(vec![BrowserReason::SameSite]),
            LogoutDeletionUnobserved
        ]
    );
}

#[test]
fn deletion_of_another_known_scope_is_not_a_mismatch() {
    let mut events = flow();
    events[1] = event(Refresh, 2, "session=x; Path=/other");
    events[2] = event(Logout, 3, "session=; Path=/other; Max-Age=0");
    assert_eq!(inspect(&events), [Issued, LogoutDeletionUnobserved]);
}

#[test]
fn unrelated_missing_order_cannot_invalidate_the_target_flow() {
    let mut events = flow();
    let expected = inspect(&events);
    let mut unrelated = event(LifecycleStage::Logout, 4, "other=x; Path=/");
    unrelated.observation.sequence = None;
    events.insert(1, unrelated);
    assert_eq!(inspect(&events), expected);
}

#[test]
fn expiry_requires_an_observation_clock_for_deletion() {
    for (now, expected) in [
        (None, None),
        (Some(9), Some(false)),
        (Some(10), Some(true)),
        (Some(11), Some(true)),
    ] {
        let mut events = flow();
        let cookie = parse_set_cookie(
            "session=; Expires=Thu, 01 Jan 1970 00:00:10 GMT",
            &ParseContext {
                now_unix_seconds: now,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(cookie.metadata.is_deletion, expected);
        events[2].observation.cookie = cookie.metadata;
        events[2].observation.observed_at_unix_seconds = now;
        let findings = inspect(&events);
        assert_eq!(findings.contains(&DeletionIssued), expected == Some(true));
        assert_eq!(
            findings.contains(&Unknown(ReasonCode::TimeUnknown)),
            expected.is_none()
        );
    }
}
