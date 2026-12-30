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
    let parse = ParseContext {
        host: context.host.as_ref().map(Label::as_str),
        request_path,
        partition_key: None,
        now_unix_seconds: now,
    };
    response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|h| {
            let line = std::str::from_utf8(h.as_bytes()).map_err(|_| CoreError::InvalidMetadata)?;
            let parsed = parse_set_cookie(line, &parse)?;
            Ok(Observation {
                source: source("http-response"),
                context: context.clone(),
                evidence: EvidenceKind::Issued,
                sequence: None,
                observed_at_unix_seconds: now,
                cookie: parsed.metadata,
                key: parsed.key,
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
    entries
        .iter()
        .map(|entry| {
            let reasons = entry["blockedReasons"]
                .as_array()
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
            let name = entry["cookie"]["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(Label::new)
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
