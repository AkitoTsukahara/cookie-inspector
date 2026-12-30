use crate::{CookieKey, EvidenceKind, Label, Origin, SameSite};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyMode {
    Discovery,
    ReportOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Purpose {
    Session,
    AuthRefresh,
    CsrfToken,
    Preference,
    Analytics,
    ThirdPartyEmbed,
    Other,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Requirements {
    pub secure: Option<bool>,
    pub http_only: Option<bool>,
    pub host_only: Option<bool>,
    pub partitioned: Option<bool>,
    pub domain: Option<Label>,
    pub path: Option<Label>,
    pub allowed_same_site: Option<Vec<SameSite>>,
    pub prefix: Option<Label>,
    pub max_lifetime_seconds: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRule {
    pub name_pattern: Label,
    pub origin: Option<Origin>,
    pub purpose: Purpose,
    pub require: Requirements,
    pub exceptions: Vec<crate::PolicyException>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub version: u32,
    pub mode: PolicyMode,
    pub rules: Vec<PolicyRule>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReasonCode {
    PurposeUndeclared,
    SchemeUnknown,
    OriginUnknown,
    TopLevelSiteUnknown,
    PslUnavailable,
    BrowserNotObserved,
    BrowserBehaviorUnverified,
    OutsideBaselineSpec,
    ServerParsingUnknown,
    ObservationScopeChanged,
    KeyIncomplete,
    SequenceUnknown,
    IncompleteFlow,
    CheckIncomplete,
    PolicyChanged,
    TimeUnknown,
    AttributesUnknown,
    InvalidExpiry,
    InvalidField,
}

impl ReasonCode {
    /// Stable machine code and the evidence required to resolve the unknown.
    pub fn details(self) -> (&'static str, &'static str) {
        match self {
            Self::PurposeUndeclared => ("purpose_undeclared", "declare cookie purpose"),
            Self::OriginUnknown => ("origin_unknown", "supply scheme, host and port"),
            Self::SchemeUnknown => ("scheme_unknown", "supply the request scheme"),
            Self::TopLevelSiteUnknown => ("top_level_site_unknown", "identify the top-level site"),
            Self::PslUnavailable => ("psl_unavailable", "provide a public suffix list"),
            Self::BrowserNotObserved => ("browser_not_observed", "capture browser evidence"),
            Self::BrowserBehaviorUnverified => {
                ("browser_behavior_unverified", "verify the browser version")
            }
            Self::OutsideBaselineSpec => (
                "outside_baseline_spec",
                "provide an extension specification",
            ),
            Self::ServerParsingUnknown => ("server_parsing_unknown", "verify server parsing"),
            Self::ObservationScopeChanged => {
                ("observation_scope_changed", "repeat with the same scope")
            }
            Self::KeyIncomplete => ("key_incomplete", "resolve the complete cookie key"),
            Self::CheckIncomplete => (
                "check_incomplete",
                "evaluate the same rule on every observation",
            ),
            Self::IncompleteFlow => (
                "incomplete_flow",
                "capture the entire login through logout flow",
            ),
            Self::SequenceUnknown => ("sequence_unknown", "supply ordered observations"),
            Self::PolicyChanged => ("policy_changed", "evaluate with the same policy"),
            Self::TimeUnknown => ("time_unknown", "supply the observation time"),
            Self::InvalidExpiry => ("invalid_expiry", "correct the invalid expiry attribute"),
            Self::InvalidField => ("invalid_field", "supply a single UTF-8 Set-Cookie field"),
            Self::AttributesUnknown => ("attributes_unknown", "capture issued attributes"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Ok,
    Violation,
    Unknown(ReasonCode),
    NotApplicable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    Static,
    Observed,
    Predicted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingSource {
    General,
    Policy { version: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: &'static str,
    pub source: FindingSource,
    pub verdict: Verdict,
    pub severity: Severity,
    pub claim: Claim,
    pub evidence: EvidenceKind,
    pub name: Option<Label>,
    pub key: Option<CookieKey>,
    pub basis: &'static str,
    pub browser_dependence: Option<&'static str>,
    pub fix: Option<&'static str>,
}
