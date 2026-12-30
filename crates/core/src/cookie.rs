use crate::Label;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

/// Attribute occurrences in input order, including duplicates. Invalid input
/// retains only its kind. Unknown attribute names and values are discarded.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Attribute {
    Secure,
    HttpOnly,
    Partitioned,
    SameSite(Option<SameSite>),
    Domain(Option<Label>),
    Path(Option<Label>),
    ExpiresUnixSeconds(Option<i64>),
    MaxAgeSeconds(Option<i64>),
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Partition {
    Unpartitioned,
    /// Complete normalized partition identity supplied by the adapter.
    Key(Label),
}

/// Only construct when every component is known.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct CookieKey {
    pub name: Label,
    pub domain: Label,
    pub host_only: bool,
    pub path: Label,
    pub partition: Partition,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct CookieMetadata {
    /// None denotes a nameless cookie.
    pub name: Option<Label>,
    /// None means unobserved. Zero represents an empty value.
    pub value_length_octets: Option<usize>,
    pub nameless_prefix_spoof: Option<bool>,
    /// None means unobserved. An empty list denotes no attributes.
    pub attributes: Option<Vec<Attribute>>,
    pub is_deletion: Option<bool>,
}
