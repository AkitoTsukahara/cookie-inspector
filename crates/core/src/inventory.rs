use crate::{
    Attributes, Change, CookieKey, EvidenceKind, Label, Observation, Purpose, ReasonCode, Source,
    Verdict,
};
use std::collections::{BTreeMap, BTreeSet};

/// Group only observations collected under the same conditions.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceLevel {
    Static,
    Issued,
    Stored(Source),
    Sent(Source),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Group {
    pub key: CookieKey,
    pub purpose: Option<Purpose>,
    pub location: Option<Label>,
    pub source: Source,
    pub evidence: EvidenceLevel,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub count: usize,
    pub variants: BTreeSet<Option<Attributes>>,
    /// One result per rule per observation. Missing checks never count as passes.
    pub checks: BTreeMap<&'static str, BTreeMap<Verdict, usize>>,
}

impl Entry {
    fn live(&self) -> bool {
        !self.variants.is_empty()
            && self
                .variants
                .iter()
                .all(|a| a.is_some_and(|v| v.deletion == Some(false)))
    }

    fn verdict(&self, id: &str) -> Verdict {
        if let Some(results) = self.checks.get(id) {
            if results.contains_key(&Verdict::Violation) {
                return Verdict::Violation;
            }
            for outcome in [Verdict::Ok, Verdict::NotApplicable] {
                if results.len() == 1 && results.get(&outcome) == Some(&self.count) {
                    return outcome;
                }
            }
            if let Some(reason) = results.keys().find(|v| matches!(v, Verdict::Unknown(_))) {
                return *reason;
            }
        }
        Verdict::Unknown(ReasonCode::CheckIncomplete)
    }
}

/// One collection scope and one policy revision. The scope identifier must
/// change when routes, collection conditions or evidence level change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inventory {
    pub scope: Label,
    pub policy_version: Option<u32>,
    pub entries: BTreeMap<Group, Entry>,
    /// Counts only. These observations are never correlated by name alone.
    pub unresolved: BTreeMap<Option<Label>, usize>,
}

impl Inventory {
    pub fn new(scope: Label, policy_version: Option<u32>) -> Self {
        Self {
            scope,
            policy_version,
            entries: BTreeMap::new(),
            unresolved: BTreeMap::new(),
        }
    }

    /// Supply explicit rule verdicts for this observation. Rule IDs must be
    /// static, non-sensitive identifiers. No raw observation is retained.
    pub fn record(
        &mut self,
        o: &Observation,
        purpose: Option<Purpose>,
        checks: &[(&'static str, Verdict)],
    ) {
        let Some(key) = o
            .key
            .as_ref()
            .filter(|k| Some(&k.name) == o.cookie.name.as_ref())
        else {
            *self.unresolved.entry(o.cookie.name.clone()).or_default() += 1;
            return;
        };
        let evidence = match &o.evidence {
            EvidenceKind::Static => EvidenceLevel::Static,
            EvidenceKind::Issued => EvidenceLevel::Issued,
            EvidenceKind::Stored { browser, .. } => EvidenceLevel::Stored(browser.clone()),
            EvidenceKind::Sent { browser, .. } => EvidenceLevel::Sent(browser.clone()),
        };
        let group = Group {
            key: key.clone(),
            purpose,
            location: o.context.location.clone(),
            source: o.source.clone(),
            evidence,
        };
        let entry = self.entries.entry(group).or_default();
        entry.count += 1;
        entry.variants.insert(Attributes::from_observation(o));
        for &(rule, verdict) in checks.iter().collect::<BTreeSet<_>>() {
            *entry
                .checks
                .entry(rule)
                .or_default()
                .entry(verdict)
                .or_default() += 1;
        }
    }

    pub fn compare(&self, next: &Self) -> Comparison {
        let mut diff = Comparison {
            scopes: [self.scope.clone(), next.scope.clone()],
            policy_versions: [self.policy_version, next.policy_version],
            blockers: vec![],
            changes: BTreeMap::new(),
        };
        if self.scope != next.scope {
            diff.blockers.push(ReasonCode::ObservationScopeChanged);
        }
        if self.policy_version != next.policy_version {
            diff.blockers.push(ReasonCode::PolicyChanged);
        }
        if !diff.blockers.is_empty() {
            return diff;
        }
        if !self.unresolved.is_empty() || !next.unresolved.is_empty() {
            diff.blockers.push(ReasonCode::KeyIncomplete);
        }
        let before_keys: BTreeSet<_> = self.entries.keys().map(|g| &g.key).collect();
        let after_keys: BTreeSet<_> = next.entries.keys().map(|g| &g.key).collect();
        for group in self
            .entries
            .keys()
            .chain(next.entries.keys())
            .collect::<BTreeSet<_>>()
        {
            let mut changes = Vec::new();
            let mut push = |change, subject| changes.push(Delta { change, subject });
            match (self.entries.get(group), next.entries.get(group)) {
                (Some(_), None) if after_keys.contains(&group.key) => {
                    push(Change::Unknown(ReasonCode::ObservationScopeChanged), None)
                }
                (Some(_), None) => push(Change::Unobserved, None),
                (None, Some(_)) if before_keys.contains(&group.key) => {
                    push(Change::Unknown(ReasonCode::ObservationScopeChanged), None)
                }
                (None, Some(new)) => {
                    if self.unresolved.contains_key(&Some(group.key.name.clone())) {
                        push(Change::Unknown(ReasonCode::KeyIncomplete), None);
                    } else {
                        push(Change::Added, None);
                        for id in new.checks.keys() {
                            match new.verdict(id) {
                                Verdict::Violation => push(Change::NewViolation, Some(*id)),
                                Verdict::Unknown(reason) => {
                                    push(Change::Unknown(reason), Some(*id))
                                }
                                _ => {}
                            }
                        }
                    }
                }
                (Some(old), Some(new)) => {
                    let incomplete = next.unresolved.contains_key(&Some(group.key.name.clone()))
                        || self.unresolved.contains_key(&Some(group.key.name.clone()));
                    if !incomplete {
                        compare_attributes(old, new, &mut push);
                    }
                    for &id in old
                        .checks
                        .keys()
                        .chain(new.checks.keys())
                        .collect::<BTreeSet<_>>()
                    {
                        use Verdict::*;
                        let change = match (old.verdict(id), new.verdict(id)) {
                            _ if incomplete => Change::Unknown(ReasonCode::KeyIncomplete),
                            (Violation, Violation) => Change::ContinuingViolation,
                            (Violation, Ok) | (Ok, Violation) if !old.live() || !new.live() => {
                                Change::Unknown(ReasonCode::CheckIncomplete)
                            }
                            (Violation, NotApplicable) | (NotApplicable, Violation) => {
                                Change::Unknown(ReasonCode::CheckIncomplete)
                            }
                            (Violation, Ok) => Change::ResolvedViolation,
                            (Ok, Violation) => Change::NewViolation,
                            (Unknown(reason), _) | (_, Unknown(reason)) => Change::Unknown(reason),
                            _ => continue,
                        };
                        push(change, Some(id));
                    }
                }
                (None, None) => unreachable!(),
            }
            if !changes.is_empty() {
                diff.changes.insert(group.clone(), changes);
            }
        }
        diff
    }
}

fn compare_attributes(
    old: &Entry,
    new: &Entry,
    push: &mut impl FnMut(Change, Option<&'static str>),
) {
    if old.variants == new.variants {
        return;
    }
    let a = old.variants.first().copied().flatten();
    let b = new.variants.first().copied().flatten();
    match (a, b) {
        (Some(a), Some(b))
            if old.variants.len() == 1
                && new.variants.len() == 1
                && a.deletion == Some(false)
                && b.deletion == Some(false) =>
        {
            let weaker = a.weakened_by(&b);
            let stronger = b.weakened_by(&a);
            for (field, changed) in [
                ("secure", a.secure != b.secure),
                ("http_only", a.http_only != b.http_only),
                ("same_site", a.same_site != b.same_site),
                ("lifetime", a.lifetime != b.lifetime),
            ] {
                if changed {
                    let change = if weaker.contains(&field) {
                        Change::Weakened
                    } else if stronger.contains(&field) {
                        Change::Strengthened
                    } else {
                        Change::AttributeChanged
                    };
                    push(change, Some(field));
                }
            }
        }
        _ => push(Change::Unknown(ReasonCode::AttributesUnknown), None),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delta {
    pub change: Change,
    /// Attribute name or rule ID, when applicable.
    pub subject: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comparison {
    /// Baseline and current collection identifiers, in that order.
    pub scopes: [Label; 2],
    pub policy_versions: [Option<u32>; 2],
    pub blockers: Vec<ReasonCode>,
    pub changes: BTreeMap<Group, Vec<Delta>>,
}

impl Inventory {
    /// Caller-attested migrations only. Keep added/unobserved keys and never
    /// transfer rule verdicts from one identity to another.
    pub fn compare_mapped(
        &self,
        next: &Self,
        pairs: &[(CookieKey, CookieKey)],
    ) -> Result<Comparison, crate::CoreError> {
        use crate::CoreError::InvalidMetadata;
        let mut diff = self.compare(next);
        if !diff.blockers.is_empty() {
            return Ok(diff);
        }
        let mut before = BTreeSet::new();
        let mut after = BTreeSet::new();
        for (a, b) in pairs {
            let mut old = self.entries.iter().filter(|(g, _)| &g.key == a);
            let mut new = next.entries.iter().filter(|(g, _)| &g.key == b);
            let (left, x) = old.next().ok_or(InvalidMetadata)?;
            let (right, y) = new.next().ok_or(InvalidMetadata)?;
            if old.next().is_some()
                || new.next().is_some()
                || !before.insert(a)
                || !after.insert(b)
                || self.entries.keys().any(|g| &g.key == b)
                || next.entries.keys().any(|g| &g.key == a)
                || left.location != right.location
                || left.source != right.source
                || left.purpose != right.purpose
                || left.evidence != right.evidence
                || a.path != b.path
                || a.partition != b.partition
                || x.count != 1
                || y.count != 1
                || !x.live()
                || !y.live()
            {
                return Err(InvalidMetadata);
            }
            let changes = diff.changes.get_mut(right).ok_or(InvalidMetadata)?;
            for (from, to, change) in [(a, b, Change::Weakened), (b, a, Change::Strengthened)] {
                let mut push = |subject| {
                    changes.push(Delta {
                        change,
                        subject: Some(subject),
                    })
                };
                if from.domain != to.domain
                    && !to.host_only
                    && from
                        .domain
                        .as_str()
                        .strip_suffix(to.domain.as_str())
                        .is_some_and(|s| s.ends_with('.'))
                {
                    push("domain");
                }
                if from.host_only && !to.host_only {
                    push("host_only")
                }
                if ["__Host-Http-", "__Host-", "__Secure-", "__Http-"]
                    .iter()
                    .any(|prefix| from.name.as_str().strip_prefix(prefix) == Some(to.name.as_str()))
                {
                    push("prefix");
                }
            }
        }
        Ok(diff)
    }
}
