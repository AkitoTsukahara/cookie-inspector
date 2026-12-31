//! Versioned adapter for one value-free, ordered session flow.
use crate::{Error, Result};
use cookie_inspector_core::*;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Flow {
    schema_version: u32,
    target: CookieKey,
    coverage: Extent,
    purpose: Option<Use>,
    events: Vec<Event>,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Extent {
    Partial,
    Complete,
}
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Use {
    Session,
    AuthRefresh,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Stage {
    Login,
    Refresh,
    Logout,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    sequence: Option<u64>,
    stage: Stage,
    key: Identity,
    evidence: Evidence,
}
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Identity {
    Target(Target),
    Complete(CookieKey),
    Unresolved { unresolved: String },
}
#[derive(Deserialize)]
enum Target {
    #[serde(rename = "target")]
    Target,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Evidence {
    Issued {
        operation: Operation,
        attributes: Option<Flags>,
    },
    Stored {
        browser: Label,
        version: Label,
        outcome: Storage,
    },
    Sent {
        browser: Label,
        version: Label,
        outcome: Delivery,
    },
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Operation {
    Issue,
    Delete,
    Unknown,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Flags {
    secure: bool,
    http_only: bool,
    same_site: Site,
    max_age_seconds: Option<i64>,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Site {
    Absent,
    Invalid,
    Strict,
    Lax,
    None,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Storage {
    Accepted,
    Blocked(Vec<String>),
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Delivery {
    Included,
    Excluded(Vec<String>),
}

fn reasons(codes: Vec<String>) -> Result<Vec<BrowserReason>> {
    if codes.len() > MAX_FIELDS {
        return Err(Error::Snapshot);
    }
    codes
        .into_iter()
        .map(|code| {
            if code.is_empty()
                || code.len() > 128
                || !code
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
            {
                return Err(Error::Snapshot);
            }
            Ok(match code.as_str() {
                "InvalidPrefix" => BrowserReason::InvalidPrefix,
                "SameSite" => BrowserReason::SameSite,
                "UserPreferences" => BrowserReason::UserPreferences,
                "SecureOnly" => BrowserReason::SecureOnly,
                _ => BrowserReason::Other,
            })
        })
        .collect()
}
impl Flags {
    fn attributes(self, deletion: Option<bool>) -> Result<Vec<Attribute>> {
        let mut attrs = vec![];
        if self.secure {
            attrs.push(Attribute::Secure)
        }
        if self.http_only {
            attrs.push(Attribute::HttpOnly)
        }
        if let Some(age) = self.max_age_seconds {
            if !crate::safe_integer(age) || Some(age <= 0) != deletion {
                return Err(Error::Snapshot);
            }
            attrs.push(Attribute::MaxAgeSeconds(Some(age)));
        }
        match self.same_site {
            Site::Absent => {}
            Site::Strict => attrs.push(Attribute::SameSite(Some(SameSite::Strict))),
            Site::Lax => attrs.push(Attribute::SameSite(Some(SameSite::Lax))),
            Site::None => attrs.push(Attribute::SameSite(Some(SameSite::None))),
            Site::Invalid => attrs.push(Attribute::SameSite(None)),
        }
        Ok(attrs)
    }
}

// URL host parsing also recognizes shortened IPv4 and non-canonical IPv6.
// Require a round trip, never silently change an identity while joining rows.
fn validate_key(key: &CookieKey) -> Result<()> {
    let name = key.domain.as_str();
    let host = url::Host::parse(name).map_err(|_| Error::Snapshot)?;
    if host.to_string() != name
        || (matches!(host, url::Host::Domain(_))
            && (name.len() > 253
                || name.split('.').any(|part| {
                    part.is_empty()
                        || part.len() > 63
                        || part.starts_with('-')
                        || part.ends_with('-')
                        || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })))
    {
        return Err(Error::Snapshot);
    }
    Ok(())
}

impl Event {
    fn convert(self, target: &CookieKey) -> Result<LifecycleEvent> {
        let (name, key) = match self.key {
            Identity::Target(_) => (target.name.clone(), Some(target.clone())),
            Identity::Complete(k) => {
                validate_key(&k)?;
                (k.name.clone(), Some(k))
            }
            Identity::Unresolved { unresolved } => (
                Label::cookie_name(&unresolved).map_err(|_| Error::Snapshot)?,
                None,
            ),
        };
        let mut cookie = CookieMetadata {
            name: Some(name),
            attributes: None,
            is_deletion: None,
            value_length_octets: None,
            nameless_prefix_spoof: None,
        };
        let (source, evidence) = match self.evidence {
            Evidence::Issued {
                operation,
                attributes,
            } => {
                cookie.is_deletion = match operation {
                    Operation::Issue => Some(false),
                    Operation::Delete => Some(true),
                    Operation::Unknown => None,
                };
                cookie.attributes = attributes
                    .map(|a| a.attributes(cookie.is_deletion))
                    .transpose()?;
                (
                    Source {
                        name: Label::new("flow").unwrap(),
                        version: Label::new("1").unwrap(),
                    },
                    EvidenceKind::Issued,
                )
            }
            Evidence::Stored {
                browser,
                version,
                outcome,
            } => {
                let browser = Source {
                    name: browser,
                    version,
                };
                let outcome = match outcome {
                    Storage::Accepted => StorageOutcome::Accepted,
                    Storage::Blocked(c) => StorageOutcome::Blocked(reasons(c)?),
                };
                (browser.clone(), EvidenceKind::Stored { browser, outcome })
            }
            Evidence::Sent {
                browser,
                version,
                outcome,
            } => {
                let browser = Source {
                    name: browser,
                    version,
                };
                let outcome = match outcome {
                    Delivery::Included => SendOutcome::Included,
                    Delivery::Excluded(c) => SendOutcome::Excluded(reasons(c)?),
                };
                (browser.clone(), EvidenceKind::Sent { browser, outcome })
            }
        };
        Ok(LifecycleEvent {
            stage: match self.stage {
                Stage::Login => LifecycleStage::Login,
                Stage::Refresh => LifecycleStage::Refresh,
                Stage::Logout => LifecycleStage::Logout,
            },
            observation: Observation {
                source,
                evidence,
                key,
                cookie,
                sequence: self.sequence,
                observed_at_unix_seconds: None,
                context: Context::default(),
            },
        })
    }
}

/// Evaluate a schema 1 flow without retaining the input or reading the clock.
pub fn lifecycle(input: &str) -> Result<String> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(Error::Snapshot);
    }
    let flow: Flow = serde_json::from_str(input).map_err(|_| Error::Snapshot)?;
    if flow.schema_version != 1 || flow.events.len() > MAX_FIELDS {
        return Err(Error::Snapshot);
    }
    validate_key(&flow.target)?;
    if flow
        .events
        .iter()
        .any(|e| e.sequence.is_some_and(|n| n > crate::MAX_SAFE_INTEGER))
    {
        return Err(Error::Snapshot);
    }
    let events = flow
        .events
        .into_iter()
        .map(|e| e.convert(&flow.target))
        .collect::<Result<Vec<_>>>()?;
    let coverage = match flow.coverage {
        Extent::Complete => Coverage::Complete,
        Extent::Partial => Coverage::Partial,
    };
    let purpose = flow.purpose.map(|p| match p {
        Use::Session => Purpose::Session,
        Use::AuthRefresh => Purpose::AuthRefresh,
    });
    let mut report =
        cookie_inspector_report::lifecycle_json(&events, &flow.target, purpose, coverage);
    let browser: Vec<_> = events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| {
            if event.observation.key.as_ref() != Some(&flow.target) {
                return None;
            }
            let outcome = match &event.observation.evidence {
                EvidenceKind::Stored {
                    outcome: StorageOutcome::Accepted,
                    ..
                } => "accepted",
                EvidenceKind::Stored {
                    outcome: StorageOutcome::Blocked(_),
                    ..
                } => "blocked",
                EvidenceKind::Sent {
                    outcome: SendOutcome::Included,
                    ..
                } => "included",
                EvidenceKind::Sent {
                    outcome: SendOutcome::Excluded(_),
                    ..
                } => "excluded",
                _ => return None,
            };
            Some(json!({"index":index,"outcome":outcome}))
        })
        .collect();
    report["browser_events"] = json!(browser);
    report["server_revocation"] = json!("unknown");
    Ok(report.to_string())
}
