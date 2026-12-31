#![doc = include_str!("../README.md")]
use cookie_inspector_core::*;
use http::{Response, header::SET_COOKIE};
use serde_json::Value;

fn source(name: &str) -> Source {
    Source {
        name: Label::new(name).expect("constant"),
        version: Label::new(env!("CARGO_PKG_VERSION")).expect("version"),
    }
}

/// Call after the last response mutation. One result per header, in wire order.
/// No request header, response body or ambient clock is read.
pub fn observe_response<B>(
    response: &Response<B>,
    context: &Context,
    request_path: Option<&str>,
    now: Option<i64>,
) -> Vec<Result<Observation, CoreError>> {
    observe_response_detailed(response, context, request_path, now)
        .into_iter()
        .map(|r| r.map(|d| d.observation))
        .collect()
}

/// The parse and its observation always refer to the same response field.
pub struct ResponseField {
    parsed: ParsedCookie,
    observation: Observation,
}
impl ResponseField {
    pub fn parsed(&self) -> &ParsedCookie {
        &self.parsed
    }
    pub fn observation(&self) -> &Observation {
        &self.observation
    }
    pub fn assess(
        &self,
        policy: Option<&Policy>,
        suffix: impl Fn(&str) -> Option<bool>,
    ) -> Result<Assessment, CoreError> {
        self.observation.assess(Some(&self.parsed), policy, suffix)
    }
}

pub fn observe_response_detailed<B>(
    response: &Response<B>,
    context: &Context,
    request_path: Option<&str>,
    now: Option<i64>,
) -> Vec<Result<ResponseField, CoreError>> {
    let parse = ParseContext {
        host: context.host.as_ref().map(Label::as_str),
        request_path,
        partition_key: None,
        now_unix_seconds: now,
    };
    let mut total = 0;
    for (index, field) in response.headers().get_all(SET_COOKIE).iter().enumerate() {
        total += field.as_bytes().len();
        if index >= MAX_FIELDS || total > MAX_INPUT_BYTES {
            return vec![Err(CoreError::InvalidMetadata)];
        }
    }
    response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|h| {
            if h.as_bytes().len() > MAX_FIELD_BYTES {
                return Err(CoreError::InvalidMetadata);
            }
            let line = std::str::from_utf8(h.as_bytes()).map_err(|_| CoreError::InvalidMetadata)?;
            let parsed = parse_set_cookie(line, &parse)?;
            Ok(ResponseField {
                observation: Observation {
                    source: source("http-response"),
                    context: context.clone(),
                    evidence: EvidenceKind::Issued,
                    sequence: None,
                    observed_at_unix_seconds: now,
                    cookie: parsed.metadata.clone(),
                    key: parsed.key.clone(),
                },
                parsed,
            })
        })
        .collect()
}

fn reason(code: &str) -> BrowserReason {
    match code {
        "InvalidPrefix" => BrowserReason::InvalidPrefix,
        "SecureOnly" => BrowserReason::SecureOnly,
        "UserPreferences" => BrowserReason::UserPreferences,
        s if s.starts_with("SameSite") || s.starts_with("SchemefulSameSite") => {
            BrowserReason::SameSite
        }
        _ => BrowserReason::Other,
    }
}

/// Experimental projection of a single, already scoped Chromium Network event.
/// The collector owns and must discard the original event. No CDP connection
/// is opened here. Only explicit blocked or associated entries are projected.
pub fn observe_cdp(
    event: &Value,
    browser: &Source,
    context: &Context,
) -> Result<Vec<Observation>, CoreError> {
    let (field, storage) = match event["method"].as_str() {
        Some("Network.responseReceivedExtraInfo") => ("blockedCookies", true),
        Some("Network.requestWillBeSentExtraInfo") => ("associatedCookies", false),
        _ => return Ok(vec![]),
    };
    let entries = event["params"][field]
        .as_array()
        .ok_or(CoreError::InvalidMetadata)?;
    if entries.len() > MAX_FIELDS {
        return Err(CoreError::InvalidMetadata);
    }
    entries
        .iter()
        .map(|entry| {
            let reasons = entry["blockedReasons"]
                .as_array()
                .filter(|items| items.len() <= 64)
                .ok_or(CoreError::InvalidMetadata)?
                .iter()
                .map(|v| v.as_str().map(reason).ok_or(CoreError::InvalidMetadata))
                .collect::<Result<Vec<_>, _>>()?;
            let evidence = if storage {
                if reasons.is_empty() {
                    return Err(CoreError::InvalidMetadata);
                }
                EvidenceKind::Stored {
                    browser: browser.clone(),
                    outcome: StorageOutcome::Blocked(reasons),
                }
            } else {
                let outcome = if reasons.is_empty() {
                    SendOutcome::Included
                } else {
                    SendOutcome::Excluded(reasons)
                };
                EvidenceKind::Sent {
                    browser: browser.clone(),
                    outcome,
                }
            };
            // A rejected field may have no parsed cookie. Never copy cookieLine.
            if entry["cookieLine"]
                .as_str()
                .is_some_and(|line| line.len() > MAX_FIELD_BYTES)
                || ["name", "domain", "path", "value"].iter().any(|key| {
                    entry["cookie"][key]
                        .as_str()
                        .is_some_and(|v| v.len() > MAX_FIELD_BYTES)
                })
            {
                return Err(CoreError::InvalidMetadata);
            }
            let name = entry["cookie"]["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(Label::cookie_name)
                .transpose()?;
            if !storage && entry["cookie"]["name"].as_str().is_none() {
                return Err(CoreError::InvalidMetadata);
            }
            Ok(Observation {
                source: source("chromium-cdp"),
                context: context.clone(),
                evidence,
                cookie: CookieMetadata {
                    name,
                    value_length_octets: None,
                    nameless_prefix_spoof: None,
                    attributes: None,
                    is_deletion: None,
                },
                key: None,
                sequence: None,
                observed_at_unix_seconds: None,
            })
        })
        .collect()
}

/// Encode a confirmed schemeful site and ancestor bit without retaining a URL.
/// Opaque or incomplete partitions must stay unresolved.
pub fn cdp_partition(site: &str, cross_site_ancestor: bool) -> Result<Partition, CoreError> {
    let (scheme, host) = site.split_once("://").ok_or(CoreError::InvalidMetadata)?;
    if !matches!(scheme, "http" | "https")
        || host.is_empty()
        || host.len() > 253
        || !host.split('.').all(|part| {
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(CoreError::InvalidMetadata);
    }
    Ok(Partition::Key(Label::new(&format!(
        "{scheme}|{}|{cross_site_ancestor}",
        host.to_ascii_lowercase()
    ))?))
}

fn agrees(cookie: &Value, key: &CookieKey) -> bool {
    let Some(domain) = cookie["domain"].as_str() else {
        return false;
    };
    if cookie["name"].as_str() != Some(key.name.as_str())
        || cookie["path"].as_str() != Some(key.path.as_str())
        || !key.path.as_str().starts_with('/')
        || domain.starts_with('.') == key.host_only
        || !domain
            .strip_prefix('.')
            .unwrap_or(domain)
            .eq_ignore_ascii_case(key.domain.as_str())
        || cookie
            .get("partitionKeyOpaque")
            .is_some_and(|v| v.as_bool() != Some(false))
    {
        return false;
    }
    match cookie.get("partitionKey") {
        None => key.partition == Partition::Unpartitioned,
        Some(p) => match (
            p["topLevelSite"].as_str(),
            p["hasCrossSiteAncestor"].as_bool(),
        ) {
            (Some(site), Some(cross)) => cdp_partition(site, cross).as_ref() == Ok(&key.partition),
            _ => false,
        },
    }
}

/// Bind only when the collector independently confirms the request and each
/// entry's full key in wire order. A missing key is not an unpartitioned key.
/// Never retain the request ID or copy a rejected cookieLine.
pub fn observe_cdp_scoped(
    event: &Value,
    browser: &Source,
    context: &Context,
    request_id: &str,
    keys: &[Option<CookieKey>],
    sequence: u64,
) -> Result<Vec<Observation>, CoreError> {
    if request_id.is_empty() || event["params"]["requestId"].as_str() != Some(request_id) {
        return Err(CoreError::InvalidMetadata);
    }
    let mut rows = observe_cdp(event, browser, context)?;
    if rows.len() != keys.len() {
        return Err(CoreError::InvalidMetadata);
    }
    let field = match event["method"].as_str() {
        Some("Network.responseReceivedExtraInfo") => "blockedCookies",
        Some("Network.requestWillBeSentExtraInfo") => "associatedCookies",
        _ => return Err(CoreError::InvalidMetadata),
    };
    for (index, (row, key)) in rows.iter_mut().zip(keys).enumerate() {
        row.sequence = Some(sequence);
        row.key = key
            .as_ref()
            .filter(|k| agrees(&event["params"][field][index]["cookie"], k))
            .cloned();
    }
    Ok(rows)
}

/// Bound a serialized event before parsing. Keep raw event lifetimes local.
pub fn observe_cdp_json(
    input: &[u8],
    browser: &Source,
    context: &Context,
) -> Result<Vec<Observation>, CoreError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(CoreError::InvalidMetadata);
    }
    let event = serde_json::from_slice(input).map_err(|_| CoreError::InvalidMetadata)?;
    observe_cdp(&event, browser, context)
}

/// Convert collector events into ordered flow rows. One group is one known
/// event in wire order, with the same collector sequence on each observation.
/// Pass all groups together. Never infer the event boundary from the cookie name.
/// An ambiguous group retains its observations with unknown order.
pub fn lifecycle_rows(
    groups: impl IntoIterator<Item = (LifecycleStage, Vec<Observation>)>,
) -> Vec<LifecycleEvent> {
    let mut events = Vec::new();
    let mut previous = None;
    for (stage, group) in groups {
        let Some(first) = group.first() else { continue };
        let sequence = first.sequence;
        let ordered = sequence > previous && group.iter().all(|row| row.sequence == sequence);
        previous = previous.max(group.iter().filter_map(|row| row.sequence).max());
        for mut observation in group {
            observation.sequence = ordered.then_some(events.len() as u64);
            events.push(LifecycleEvent { stage, observation });
        }
    }
    events
}
