#![doc = include_str!("../README.md")]
mod cookie;
mod date;
mod parser;
mod policy;
pub use parser::{ParseContext, ParsedCookie, parse_set_cookie, parse_set_cookies};
pub use policy::{Check, PolicyContext, PolicyException, PolicyResult};
mod diagnosis;
mod rules;
pub use rules::{
    DiagnosisContext, IssuedEvaluation, diagnose_issued, diagnose_response_scopes, diagnose_syntax,
    evaluate_issued, indexed_response_scopes,
};
mod history;
mod lifecycle;
pub use lifecycle::{
    Attributes, Coverage, FlowKind, FlowRecord, Lifetime, SiteSetting, inspect_lifecycle,
};
mod observation;

pub use cookie::{Attribute, CookieKey, CookieMetadata, Partition, SameSite};
pub use diagnosis::{
    Claim, Finding, FindingSource, Policy, PolicyMode, PolicyRule, Purpose, ReasonCode,
    Requirements, Severity, Verdict,
};
pub use history::{Change, Difference, LifecycleEvent, LifecycleStage, Snapshot};
pub use observation::{
    BrowserReason, Context, EvidenceKind, Observation, Origin, Scheme, SendOutcome, Source,
    StorageOutcome,
};

/// Version of persisted metadata, independent of the crate and policy versions.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreError {
    InvalidMetadata,
    InvalidPolicy,
    UnsupportedSchema { version: u32 },
    InvalidInput { offset: usize },
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMetadata => f.write_str("invalid metadata"),
            Self::InvalidPolicy => f.write_str("invalid policy"),
            Self::UnsupportedSchema { version } => {
                write!(f, "unsupported schema version {version}")
            }
            Self::InvalidInput { offset } => write!(f, "invalid input at byte {offset}"),
        }
    }
}

impl std::error::Error for CoreError {}

/// A single normalized metadata field. Never pass raw URLs, headers, or values.
/// Debug output hides identifiers even when they contain sensitive names.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(try_from = "String"))]
pub struct Label(String);

pub(crate) fn ipv6_literal(text: &str) -> bool {
    text.strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .is_some_and(|v| v.parse::<std::net::Ipv6Addr>().is_ok())
}

impl Label {
    pub fn new(text: &str) -> Result<Self, CoreError> {
        if text.is_empty()
            || text.contains(['=', ';', '?', '#', '@'])
            || (text.contains(':') && !ipv6_literal(text))
            || text.contains(char::is_control)
            || text.contains(char::is_whitespace)
        {
            return Err(CoreError::InvalidMetadata);
        }
        Ok(Self(text.to_owned()))
    }

    /// Name metadata only. Header detection belongs to the input adapter.
    pub fn cookie_name(text: &str) -> Result<Self, CoreError> {
        if text.is_empty()
            || text.contains(['=', ';', ',', '?', '#', '@'])
            || text.contains(char::is_control)
            || text.contains(char::is_whitespace)
        {
            return Err(CoreError::InvalidMetadata);
        }
        Ok(Self(text.to_owned()))
    }

    /// A cookie path may contain URL punctuation but never a query or fragment.
    pub fn cookie_path(text: &str) -> Result<Self, CoreError> {
        if !text.starts_with('/')
            || text.contains([';', '?', '#'])
            || text.contains(char::is_control)
            || text.contains(char::is_whitespace)
        {
            return Err(CoreError::InvalidMetadata);
        }
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Label {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

mod inventory;
pub use inventory::{Comparison, Delta, Entry, EvidenceLevel, Group, Inventory};

#[cfg(feature = "serde")]
impl TryFrom<String> for Label {
    type Error = CoreError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Label::new(&s)
    }
}

/// UTF-8 byte and count budgets shared by input adapters.
pub const MAX_FIELD_BYTES: usize = 16 * 1024;
pub const MAX_FIELDS: usize = 256;
pub const MAX_INPUT_BYTES: usize = 1024 * 1024;

mod catalog;
pub use catalog::{RULES, Rule, rule};
mod assessment;
pub use assessment::Assessment;

#[cfg(feature = "serde")]
pub use cookie::{optional_path, read_name};
