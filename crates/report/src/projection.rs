use cookie_inspector_core::*;

/// A read-only reporting view. Domain records retain indices, deltas and reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    Note,
    Check(Verdict),
}
impl Outcome {
    pub fn code(self) -> &'static str {
        match self {
            Self::Note => "note",
            Self::Check(v) => super::verdict(v),
        }
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub struct Projection<'a> {
    pub id: &'static str,
    pub source: &'static str,
    pub outcome: Outcome,
    pub basis: &'static str,
    pub evidence: Option<&'a EvidenceKind>,
    pub severity: Option<Severity>,
    pub suppressed: bool,
}

pub fn project_finding(f: &Finding, suppressed: bool) -> Projection<'_> {
    Projection {
        id: f.rule_id,
        source: match f.source {
            FindingSource::General => "general",
            FindingSource::Policy { .. } => "policy",
        },
        outcome: if f.verdict == Verdict::NotApplicable {
            Outcome::Note
        } else {
            Outcome::Check(f.verdict)
        },
        basis: f.basis,
        evidence: Some(&f.evidence),
        severity: Some(f.severity),
        suppressed,
    }
}

pub fn project_policy(r: &PolicyResult) -> Vec<Projection<'_>> {
    let mut rows: Vec<_> = r
        .findings
        .iter()
        .map(|f| project_finding(f, false))
        .collect();
    for (check, suppressed) in r
        .passed
        .iter()
        .map(|c| (c, false))
        .chain(r.suppressed.iter().map(|e| (&e.check, true)))
    {
        let definition = rule(check.id()).unwrap();
        rows.push(Projection {
            id: definition.id,
            source: "policy",
            outcome: Outcome::Check(if suppressed {
                Verdict::Violation
            } else {
                Verdict::Ok
            }),
            basis: definition.basis,
            evidence: None,
            severity: Some(definition.severity),
            suppressed,
        });
    }
    rows
}

pub fn project_flow<'a>(record: &FlowRecord, events: &'a [LifecycleEvent]) -> Projection<'a> {
    use FlowKind::*;
    let id = match record.kind {
        Issued => "issued",
        Reissued => "reissued",
        RepeatedInStage => "repeated_in_stage",
        Weakened(_) => "weakened",
        DeletionIssued => "deletion_issued",
        DeletionWithoutIssue => "deletion_without_issue",
        PossibleDeletionScopeMismatch => "possible_deletion_scope_mismatch",
        LoginIssueUnobserved => "login_issue_unobserved",
        LogoutDeletionUnobserved => "logout_deletion_unobserved",
        StorageBlocked(_) => "storage_blocked",
        SendExcluded(_) => "send_excluded",
        Unknown(_) => "unknown",
    };
    Projection {
        id,
        source: "flow",
        outcome: match record.kind {
            Unknown(r) => Outcome::Check(Verdict::Unknown(r)),
            _ => Outcome::Note,
        },
        basis: "Lifecycle observations",
        evidence: record
            .index
            .and_then(|i| events.get(i))
            .map(|e| &e.observation.evidence),
        severity: None,
        suppressed: false,
    }
}

/// Comparison describes changes, never a new CI decision.
pub fn project_comparison(diff: &Comparison) -> Vec<Projection<'_>> {
    diff.blockers
        .iter()
        .map(|r| Change::Unknown(*r))
        .chain(diff.changes.values().flatten().map(|d| d.change))
        .map(|c| Projection {
            id: super::change(c),
            source: "comparison",
            outcome: match c {
                Change::Unknown(r) => Outcome::Check(Verdict::Unknown(r)),
                _ => Outcome::Note,
            },
            basis: "Inventory comparison",
            evidence: None,
            severity: None,
            suppressed: false,
        })
        .collect()
}

pub fn severity_code(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}
pub fn claim_code(c: Claim) -> &'static str {
    match c {
        Claim::Static => "static",
        Claim::Observed => "observed",
        Claim::Predicted => "predicted",
    }
}
pub fn claim_text(c: Claim) -> &'static str {
    match c {
        Claim::Static => "Static",
        Claim::Observed => "Observed",
        Claim::Predicted => "Predicted",
    }
}
pub fn verdict_text(v: Verdict) -> String {
    match v {
        Verdict::Ok => "Ok".into(),
        Verdict::Violation => "Violation".into(),
        Verdict::NotApplicable => "NotApplicable".into(),
        Verdict::Unknown(r) => format!("Unknown({})", legacy_reason(r)),
    }
}
pub(crate) fn browser_code(reason: &BrowserReason) -> &'static str {
    match reason {
        BrowserReason::InvalidPrefix => "InvalidPrefix",
        BrowserReason::SameSite => "SameSite",
        BrowserReason::SecureOnly => "SecureOnly",
        BrowserReason::UserPreferences => "UserPreferences",
        BrowserReason::Other => "Other",
    }
}
pub(crate) fn site_code(site: SiteSetting) -> &'static str {
    match site {
        SiteSetting::Absent => "absent",
        SiteSetting::Invalid => "invalid",
        SiteSetting::None => "none",
        SiteSetting::Lax => "lax",
        SiteSetting::Strict => "strict",
    }
}
fn legacy_reason(r: ReasonCode) -> &'static str {
    match r {
        ReasonCode::PurposeUndeclared => "PurposeUndeclared",
        ReasonCode::SchemeUnknown => "SchemeUnknown",
        ReasonCode::OriginUnknown => "OriginUnknown",
        ReasonCode::TopLevelSiteUnknown => "TopLevelSiteUnknown",
        ReasonCode::PslUnavailable => "PslUnavailable",
        ReasonCode::BrowserNotObserved => "BrowserNotObserved",
        ReasonCode::BrowserBehaviorUnverified => "BrowserBehaviorUnverified",
        ReasonCode::OutsideBaselineSpec => "OutsideBaselineSpec",
        ReasonCode::ServerParsingUnknown => "ServerParsingUnknown",
        ReasonCode::ObservationScopeChanged => "ObservationScopeChanged",
        ReasonCode::KeyIncomplete => "KeyIncomplete",
        ReasonCode::SequenceUnknown => "SequenceUnknown",
        ReasonCode::IncompleteFlow => "IncompleteFlow",
        ReasonCode::CheckIncomplete => "CheckIncomplete",
        ReasonCode::PolicyChanged => "PolicyChanged",
        ReasonCode::TimeUnknown => "TimeUnknown",
        ReasonCode::AttributesUnknown => "AttributesUnknown",
        ReasonCode::InvalidExpiry => "InvalidExpiry",
        ReasonCode::InvalidField => "InvalidField",
    }
}

/// Stable fields shared by the report and IDE. Callers supply positions separately.
pub fn finding_json(f: &Finding, suppressed: bool) -> serde_json::Value {
    let view = project_finding(f, suppressed);
    let reason = match f.verdict {
        Verdict::Unknown(reason) => Some(reason.details()),
        _ => None,
    };
    serde_json::json!({
        "rule":view.id,"source":view.source,"outcome":view.outcome.code(),
        "severity":severity_code(f.severity),"verdict":super::verdict(f.verdict),
        "claim":claim_code(f.claim),"reason":reason.map(|r|r.0),"needs":reason.map(|r|r.1),
        "basis":view.basis,"fix":f.fix,"suppressed":suppressed
    })
}

pub fn sarif_result(f: &Finding, suppressed: bool) -> serde_json::Value {
    let view = project_finding(f, suppressed);
    let level = match (f.verdict, f.severity) {
        (Verdict::Violation, Severity::High | Severity::Critical) => "error",
        (Verdict::Violation, _) => "warning",
        _ => "note",
    };
    let mut result = serde_json::json!({"ruleId":view.id,"level":level,
        "message":{"text":format!("{}: {}. {}",view.id,verdict_text(f.verdict),f.fix.unwrap_or(""))},
        "properties":{"outcome":view.outcome.code(),"severity":severity_code(f.severity),
        "claim":claim_code(f.claim),"basis":view.basis,"reportOnly":f.source!=FindingSource::General,
        "suppressed":suppressed}});
    if suppressed {
        result["suppressions"] = serde_json::json!([{"kind":"external","status":"accepted"}]);
    }
    result
}

pub fn severity_text(s: Severity) -> &'static str {
    match s {
        Severity::Info => "Info",
        Severity::Low => "Low",
        Severity::Medium => "Medium",
        Severity::High => "High",
        Severity::Critical => "Critical",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_codes() {
        assert_eq!(
            [
                BrowserReason::InvalidPrefix,
                BrowserReason::SameSite,
                BrowserReason::SecureOnly,
                BrowserReason::UserPreferences,
                BrowserReason::Other
            ]
            .each_ref()
            .map(browser_code),
            [
                "InvalidPrefix",
                "SameSite",
                "SecureOnly",
                "UserPreferences",
                "Other"
            ]
        );
        assert_eq!(
            [
                SiteSetting::Absent,
                SiteSetting::Invalid,
                SiteSetting::None,
                SiteSetting::Lax,
                SiteSetting::Strict
            ]
            .map(site_code),
            ["absent", "invalid", "none", "lax", "strict"]
        );
    }
}
