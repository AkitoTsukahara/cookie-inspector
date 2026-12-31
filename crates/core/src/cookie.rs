use crate::Label;

#[cfg(feature = "serde")]
use serde::{Deserialize, Deserializer, de::Error};

#[cfg(feature = "serde")]
pub fn read_name<'de, D: Deserializer<'de>>(d: D) -> Result<Label, D::Error> {
    Label::cookie_name(&String::deserialize(d)?).map_err(D::Error::custom)
}
#[cfg(feature = "serde")]
fn optional_name<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Label>, D::Error> {
    Option::<String>::deserialize(d)?
        .as_deref()
        .map(Label::cookie_name)
        .transpose()
        .map_err(D::Error::custom)
}
#[cfg(feature = "serde")]
fn read_path<'de, D: Deserializer<'de>>(d: D) -> Result<Label, D::Error> {
    Label::cookie_path(&String::deserialize(d)?).map_err(D::Error::custom)
}
#[cfg(feature = "serde")]
pub fn optional_path<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Label>, D::Error> {
    Option::<String>::deserialize(d)?
        .as_deref()
        .map(Label::cookie_path)
        .transpose()
        .map_err(D::Error::custom)
}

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
    /// Explicit empty Domain. Unlike malformed text this selects host-only scope.
    EmptyDomain,
    Path(#[cfg_attr(feature = "serde", serde(deserialize_with = "optional_path"))] Option<Label>),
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
    #[cfg_attr(feature = "serde", serde(deserialize_with = "read_name"))]
    pub name: Label,
    pub domain: Label,
    pub host_only: bool,
    #[cfg_attr(feature = "serde", serde(deserialize_with = "read_path"))]
    pub path: Label,
    pub partition: Partition,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct CookieMetadata {
    /// None denotes a nameless cookie.
    #[cfg_attr(feature = "serde", serde(default, deserialize_with = "optional_name"))]
    pub name: Option<Label>,
    /// None means unobserved. Zero represents an empty value.
    pub value_length_octets: Option<usize>,
    pub nameless_prefix_spoof: Option<bool>,
    /// None means unobserved. An empty list denotes no attributes.
    pub attributes: Option<Vec<Attribute>>,
    pub is_deletion: Option<bool>,
}
