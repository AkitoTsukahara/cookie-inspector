use crate::{CookieKey, CookieMetadata, Label};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Scheme {
    Http,
    Https,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct Origin {
    pub scheme: Scheme,
    pub host: Label,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Source {
    pub name: Label,
    pub version: Label,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Context {
    pub scheme: Option<Scheme>,
    pub host: Option<Label>,
    pub port: Option<u16>,
    pub top_level_site: Option<Label>,
    pub method: Option<Label>,
    pub top_level_navigation: Option<bool>,
    /// Configured location identifier, never a raw request URL.
    pub location: Option<Label>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserReason {
    InvalidPrefix,
    SameSite,
    SecureOnly,
    UserPreferences,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageOutcome {
    Accepted,
    Blocked(Vec<BrowserReason>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendOutcome {
    Included,
    Excluded(Vec<BrowserReason>),
}

/// Browser outcomes always carry browser identity and cannot occur on Issued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceKind {
    Static,
    Issued,
    Stored {
        browser: Source,
        outcome: StorageOutcome,
    },
    Sent {
        browser: Source,
        outcome: SendOutcome,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub source: Source,
    pub context: Context,
    pub evidence: EvidenceKind,
    pub sequence: Option<u64>,
    pub observed_at_unix_seconds: Option<i64>,
    pub cookie: CookieMetadata,
    /// None when scope is unresolved. Never join two missing keys.
    pub key: Option<CookieKey>,
}
