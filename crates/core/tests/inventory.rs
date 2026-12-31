mod common;
use common::*;
use cookie_inspector_core::*;

fn inventory() -> Inventory {
    Inventory::new(label("login"), Some(3))
}
fn changes(diff: &Comparison) -> Vec<Change> {
    diff.changes.values().flatten().map(|d| d.change).collect()
}

#[test]
fn deterministic_counts_and_separate_groups() {
    let mut a = inventory();
    let mut b = inventory();
    let one = issued("id=a; Secure", 1);
    let mut two = issued("id=b", 2);
    two.context.location = Some(label("other"));
    for o in [&one, &one, &two] {
        a.record(o, None, &[]);
    }
    for o in [&two, &one, &one] {
        b.record(o, None, &[]);
    }
    assert_eq!(a, b);
    assert_eq!(a.entries.len(), 2);
    assert_eq!(a.entries.values().map(|e| e.count).sum::<usize>(), 3);
    assert!(a.compare(&b).changes.is_empty());
    b.record(&one, Some(Purpose::Other), &[]);
    assert_eq!(b.entries.len(), 3);
}

#[test]
fn compares_attribute_directions_and_explicit_verdicts() {
    use Verdict::*;
    let mut a = inventory();
    let mut b = inventory();
    a.record(
        &issued("id=a; Secure; SameSite=Strict", 1),
        None,
        &[("a", Ok), ("b", Violation), ("c", Violation)],
    );
    b.record(
        &issued("id=b; HttpOnly; SameSite=Lax", 1),
        None,
        &[("a", Violation), ("b", Violation), ("c", Ok)],
    );
    let result = a.compare(&b);
    assert_eq!(
        changes(&result),
        [
            Change::Weakened,
            Change::Strengthened,
            Change::Weakened,
            Change::NewViolation,
            Change::ContinuingViolation,
            Change::ResolvedViolation
        ]
    );
    assert_eq!(
        result.changes.values().next().unwrap()[0].subject,
        Some("secure")
    );
}

#[test]
fn unobserved_unassessed_or_partial_checks_never_resolve() {
    let mut a = inventory();
    let mut b = inventory();
    let o = issued("id=x", 1);
    a.record(&o, None, &[("check", Verdict::Violation)]);
    assert_eq!(changes(&a.compare(&b)), [Change::Unobserved]);
    assert_eq!(
        changes(&b.compare(&a)),
        [Change::Added, Change::NewViolation]
    );
    b.record(&o, None, &[]);
    b.record(&o, None, &[("check", Verdict::Ok), ("check", Verdict::Ok)]);
    assert_eq!(
        changes(&a.compare(&b)),
        [Change::Unknown(ReasonCode::CheckIncomplete)]
    );
}

#[test]
fn incompatible_contexts_are_not_regressions() {
    let mut a = inventory();
    let mut b = inventory();
    let mut o = issued("id=x", 1);
    a.record(&o, None, &[]);
    o.evidence = EvidenceKind::Static;
    b.record(&o, None, &[]);
    assert!(
        changes(&a.compare(&b))
            .iter()
            .all(|c| *c == Change::Unknown(ReasonCode::ObservationScopeChanged))
    );
    b.policy_version = Some(4);
    b.scope = label("different");
    let diff = a.compare(&b);
    assert!(diff.changes.is_empty());
    assert_eq!(
        diff.blockers,
        [
            ReasonCode::ObservationScopeChanged,
            ReasonCode::PolicyChanged
        ]
    );
}

#[test]
fn unresolved_keys_are_not_joined_by_name() {
    let mut a = inventory();
    let mut b = inventory();
    let mut o = issued("id=x", 1);
    b.record(&o, None, &[]);
    o.key = None;
    a.record(&o, None, &[]);
    assert!(a.entries.is_empty());
    assert_eq!(
        changes(&a.compare(&b)),
        [Change::Unknown(ReasonCode::KeyIncomplete)]
    );
}

#[test]
fn explicit_migrations_never_infer_identity() {
    let left = issued("__Host-sid=x; Secure; Path=/", 1);
    let right = issued("sid=x; Domain=example.org; Path=/", 1);
    let mut before = inventory();
    let mut after = inventory();
    before.record(&left, None, &[]);
    after.record(&right, None, &[]);
    let pair = (left.key.clone().unwrap(), right.key.clone().unwrap());
    assert!(!changes(&before.compare(&after)).contains(&Change::Weakened));
    for (a, b, keys, direction) in [
        (&before, &after, pair.clone(), Change::Weakened),
        (
            &after,
            &before,
            (pair.1.clone(), pair.0.clone()),
            Change::Strengthened,
        ),
    ] {
        let comparison = a.compare_mapped(b, &[keys]).unwrap();
        let subjects: Vec<_> = comparison
            .changes
            .values()
            .flatten()
            .filter(|d| d.change == direction)
            .map(|d| d.subject.unwrap())
            .collect();
        assert_eq!(subjects, ["domain", "host_only", "prefix"]);
    }
    assert!(
        before
            .compare_mapped(&after, &[pair.clone(), pair.clone()])
            .is_err()
    );
    for other in [
        "__Host-sid=x; Path=/other",
        "__Host-sid=x; Partitioned; Path=/",
    ] {
        let mut different = inventory();
        let item = issued(other, 1);
        different.record(&item, None, &[]);
        assert!(!changes(&before.compare(&different)).contains(&Change::Weakened));
        assert!(
            before
                .compare_mapped(&different, &[(pair.0.clone(), item.key.unwrap())])
                .is_err()
        );
    }
    after.record(&right, None, &[]);
    assert!(before.compare_mapped(&after, &[pair]).is_err());
}

#[test]
fn attribute_ordering_is_bidirectional() {
    for (old, new, subject) in [
        ("id=x; Max-Age=10", "id=x; Max-Age=20", "lifetime"),
        ("id=x", "id=x; Max-Age=20", "lifetime"),
        (
            "id=x",
            "id=x; Expires=Wed, 09 Jun 2032 10:18:14 GMT",
            "lifetime",
        ),
        ("id=x; SameSite=Lax", "id=x", "same_site"),
        ("id=x; SameSite=Strict", "id=x", "same_site"),
    ] {
        let mut a = inventory();
        let mut b = inventory();
        a.record(&issued(old, 1), None, &[]);
        b.record(&issued(new, 1), None, &[]);
        for (from, to, direction) in [(&a, &b, Change::Weakened), (&b, &a, Change::Strengthened)] {
            let comparison = from.compare(to);
            assert!(
                comparison
                    .changes
                    .values()
                    .flatten()
                    .any(|d| d.change == direction && d.subject == Some(subject))
            );
        }
    }
}
