use crate::{
    Attribute, BrowserReason, CookieKey, EvidenceKind, LifecycleEvent, LifecycleStage, Observation,
    Purpose, ReasonCode, SameSite, SendOutcome, StorageOutcome,
};
use std::collections::BTreeSet;

/// Effective issued attributes, excluding cookie contents and absolute timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Attributes {
    pub secure: bool,
    pub http_only: bool,
    pub same_site: SiteSetting,
    pub lifetime: Lifetime,
    pub deletion: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SiteSetting {
    Absent,
    Invalid,
    None,
    Lax,
    Strict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Lifetime {
    Session,
    Seconds(i64),
    /// A valid absolute expiry exists but its original duration is unknown.
    Unknown,
}

impl Attributes {
    pub fn from_observation(o: &Observation) -> Option<Self> {
        let attrs = o.cookie.attributes.as_ref()?;
        let mut same_site = SiteSetting::Absent;
        let (mut age, mut expires) = (None, None);
        for attr in attrs {
            match attr {
                Attribute::SameSite(v) => {
                    same_site = match v {
                        None => SiteSetting::Invalid,
                        Some(SameSite::None) => SiteSetting::None,
                        Some(SameSite::Lax) => SiteSetting::Lax,
                        Some(SameSite::Strict) => SiteSetting::Strict,
                    }
                }
                Attribute::MaxAgeSeconds(Some(n)) => age = Some(*n),
                Attribute::ExpiresUnixSeconds(Some(t)) => expires = Some(*t),
                _ => {}
            }
        }
        let lifetime = match (age, expires, o.observed_at_unix_seconds) {
            (Some(n), _, _) => Lifetime::Seconds(n.max(0)),
            // An absolute expiry does not establish the original duration.
            // Evaluate remaining time against policy at observation, never as a relative attribute.
            (_, Some(_), _) => Lifetime::Unknown,
            _ => Lifetime::Session,
        };
        Some(Self {
            secure: attrs.contains(&Attribute::Secure),
            http_only: attrs.contains(&Attribute::HttpOnly),
            same_site,
            lifetime,
            deletion: o.cookie.is_deletion,
        })
    }

    /// Order declared protections only. No browser defaults are assumed.
    pub fn weakened_by(&self, next: &Self) -> Vec<&'static str> {
        let mut fields = Vec::new();
        if self.secure && !next.secure {
            fields.push("secure");
        }
        if self.http_only && !next.http_only {
            fields.push("http_only");
        }
        if matches!(
            (self.same_site, next.same_site),
            (
                SiteSetting::Strict,
                SiteSetting::Lax | SiteSetting::None | SiteSetting::Absent
            ) | (SiteSetting::Lax, SiteSetting::None | SiteSetting::Absent)
        ) {
            fields.push("same_site");
        }
        let longer = match (self.lifetime, next.lifetime) {
            (Lifetime::Session, Lifetime::Seconds(n)) => n > 0,
            (Lifetime::Session, Lifetime::Unknown) => next.deletion == Some(false),
            (Lifetime::Seconds(a), Lifetime::Seconds(b)) => b > a,
            _ => false,
        };
        if longer {
            fields.push("lifetime");
        }
        fields
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    Partial,
    Complete,
}

/// Index into the caller's flow, never a session or user identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowRecord {
    pub index: Option<usize>,
    pub kind: FlowKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlowKind {
    Issued,
    Reissued,
    RepeatedInStage,
    Weakened(Vec<&'static str>),
    DeletionIssued,
    DeletionWithoutIssue,
    PossibleDeletionScopeMismatch,
    LoginIssueUnobserved,
    LogoutDeletionUnobserved,
    StorageBlocked(Vec<BrowserReason>),
    SendExcluded(Vec<BrowserReason>),
    Unknown(ReasonCode),
}

/// Inspect one expected key in one ordered flow. Stages may contain multiple
/// fields. Evidence from a browser never changes the issued-cookie history.
/// Complete means both login and logout responses were captured in full.
pub fn inspect_lifecycle(
    events: &[LifecycleEvent],
    target: &CookieKey,
    purpose: Option<Purpose>,
    coverage: Coverage,
) -> Vec<FlowRecord> {
    use FlowKind::*;
    use LifecycleStage::*;
    let mut records = Vec::new();
    let mut last_sequence = None;
    let mut last_stage = Login;
    let mut ordered = true;
    for e in events.iter().filter(|e| {
        !matches!(e.observation.evidence, EvidenceKind::Static)
            && e.observation.cookie.name.as_ref() == Some(&target.name)
    }) {
        let current = e.observation.sequence;
        if current.is_none()
            || current <= last_sequence
            || matches!(
                (last_stage, e.stage),
                (Logout, Login | Refresh) | (Refresh, Login)
            )
        {
            ordered = false;
            break;
        }
        last_sequence = current;
        last_stage = e.stage;
    }
    let mut active = BTreeSet::new();
    let mut previous: Option<(LifecycleStage, Option<Attributes>)> = None;
    let mut login = false;
    let mut logout = false;
    let mut uncertain = false;
    for (index, event) in events.iter().enumerate() {
        let o = &event.observation;
        if o.cookie.name.as_ref() != Some(&target.name)
            || matches!(o.evidence, EvidenceKind::Static)
        {
            continue;
        }
        let mut push = |kind| {
            records.push(FlowRecord {
                index: Some(index),
                kind,
            })
        };
        let Some(key) = o.key.as_ref().filter(|k| k.name == target.name) else {
            push(Unknown(ReasonCode::KeyIncomplete));
            if matches!(o.evidence, EvidenceKind::Issued) {
                uncertain = true;
                previous = None;
            }
            continue;
        };
        match &o.evidence {
            EvidenceKind::Stored {
                outcome: StorageOutcome::Blocked(reasons),
                ..
            } if key == target => push(StorageBlocked(reasons.clone())),
            EvidenceKind::Sent {
                outcome: SendOutcome::Excluded(reasons),
                ..
            } if key == target => push(SendExcluded(reasons.clone())),
            EvidenceKind::Issued => {}
            _ => continue,
        }
        if !ordered || !matches!(o.evidence, EvidenceKind::Issued) {
            continue;
        }
        let Some(deletion) = o.cookie.is_deletion else {
            if key == target {
                push(Unknown(ReasonCode::TimeUnknown));
                uncertain = true;
                previous = None;
            }
            continue;
        };
        if key != target {
            if deletion {
                if !active.remove(key) && previous.is_some() {
                    push(PossibleDeletionScopeMismatch);
                }
            } else {
                active.insert(key);
            }
            continue;
        }
        if deletion {
            if previous.is_none() && !uncertain {
                push(DeletionWithoutIssue);
            }
            push(DeletionIssued);
            previous = None;
            logout = event.stage == Logout;
        } else {
            login |= event.stage == Login;
            logout = false;
            let current = Attributes::from_observation(o);
            if let Some((stage, old)) = previous {
                push(Reissued);
                if stage == event.stage {
                    push(RepeatedInStage);
                }
                if let (Some(a), Some(b)) = (old, current) {
                    let fields = a.weakened_by(&b);
                    if !fields.is_empty() {
                        push(Weakened(fields));
                    }
                } else {
                    push(Unknown(ReasonCode::AttributesUnknown));
                }
            } else {
                push(Issued);
            }
            previous = Some((event.stage, current));
        }
    }
    let mut summary = |kind| records.push(FlowRecord { index: None, kind });
    // The order of issuance is unknown, but individual browser outcomes are facts.
    if !ordered {
        summary(Unknown(ReasonCode::SequenceUnknown));
        return records;
    }
    if purpose.is_none() {
        summary(Unknown(ReasonCode::PurposeUndeclared));
    }
    if matches!(purpose, Some(Purpose::Session | Purpose::AuthRefresh)) {
        if coverage == Coverage::Partial || uncertain {
            summary(Unknown(ReasonCode::IncompleteFlow));
        } else {
            if !login && purpose == Some(Purpose::Session) {
                summary(LoginIssueUnobserved);
            }
            if !logout {
                summary(LogoutDeletionUnobserved);
            }
        }
    }
    records
}
