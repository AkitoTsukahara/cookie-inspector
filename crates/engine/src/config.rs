use super::{Error, Result, parse_url};
use cookie_inspector_core::*;
use serde::Deserialize;
use time::{Date, macros::format_description};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u32,
    default_mode: Option<String>,
    #[serde(default)]
    cookie: Vec<Declaration>,
    #[serde(default)]
    suppress: Vec<Suppression>,
    #[serde(default)]
    rule: Vec<Override>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Override {
    id: String,
    enabled: Option<bool>,
    severity: Option<toml::Spanned<String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    #[serde(rename = "match", deserialize_with = "read_name")]
    pattern: Label,
    origin: Option<toml::Spanned<String>>,
    purpose: String,
    #[serde(rename = "owner")]
    _owner: Option<String>,
    #[serde(default)]
    require: Require,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Require {
    secure: Option<bool>,
    http_only: Option<bool>,
    host_only: Option<bool>,
    partitioned: Option<bool>,
    same_site: Option<Vec<SameSite>>,
    domain: Option<Label>,
    #[serde(default, deserialize_with = "optional_path")]
    path: Option<Label>,
    prefix: Option<Label>,
    max_lifetime: Option<toml::Spanned<String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Suppression {
    rule: Label,
    #[serde(deserialize_with = "read_name")]
    cookie: Label,
    pub reason: String,
    expires: Option<toml::Spanned<String>>,
    #[serde(skip)]
    deadline: Option<i64>,
}

impl Suppression {
    pub fn status(&self, now: Option<i64>) -> &'static str {
        if self.active(now) {
            "active"
        } else if now.is_none() {
            "time_unknown"
        } else {
            "expired"
        }
    }
    pub fn id(&self) -> &'static str {
        rule(self.rule.as_str()).unwrap().id
    }
    pub fn matches(&self, f: &Finding) -> bool {
        if self.rule.as_str() != f.rule_id {
            return false;
        }
        let Some(name) = f.name.as_ref().map(Label::as_str) else {
            return false;
        };
        match self.cookie.as_str().split_once('*') {
            Some((a, b)) => name.strip_prefix(a).is_some_and(|s| s.ends_with(b)),
            None => self.cookie.as_str() == name,
        }
    }
    pub fn active(&self, now: Option<i64>) -> bool {
        self.deadline.is_none_or(|end| now.is_some_and(|t| t < end))
    }
}

fn seconds(s: &str) -> Result<u64> {
    let (v, n) = [('s', 1), ('m', 60), ('h', 3600), ('d', 86400)]
        .into_iter()
        .find_map(|(suffix, n)| s.strip_suffix(suffix).map(|v| (v, n)))
        .ok_or(Error::Policy)?;
    v.parse::<u64>()
        .ok()
        .and_then(|v| v.checked_mul(n))
        .ok_or(Error::Policy)
}

// Exact names and patterns with a single wildcard. Two glob languages
// intersect iff their fixed prefixes and their fixed suffixes are compatible.
fn overlaps(a: &str, b: &str) -> bool {
    match (a.split_once('*'), b.split_once('*')) {
        (None, None) => a == b,
        (Some((prefix, suffix)), None) => b
            .strip_prefix(prefix)
            .is_some_and(|tail| tail.ends_with(suffix)),
        (None, Some(_)) => overlaps(b, a),
        (Some((x, y)), Some((u, v))) => {
            (x.starts_with(u) || u.starts_with(x)) && (y.ends_with(v) || v.ends_with(y))
        }
    }
}

pub struct Settings {
    pub policy: Policy,
    pub(crate) suppress: Vec<Suppression>,
    overrides: std::collections::BTreeMap<&'static str, Option<Severity>>,
}
impl Settings {
    pub(crate) fn enabled(&self, id: &str) -> bool {
        self.overrides.get(id) != Some(&None)
    }
    pub(crate) fn severity(&self, id: &str) -> Option<Severity> {
        self.overrides.get(id).copied().flatten()
    }
}
pub fn validate(input: &str) -> Result<Settings> {
    validate_located(input).map_err(|_| Error::Policy)
}

/// One-based line and a closed diagnostic code. Parser messages may contain source.
pub fn validate_located(input: &str) -> std::result::Result<Settings, (usize, &'static str)> {
    let mut location = (1, "policy");
    validate_inner(input, &mut location).map_err(|_| location)
}

fn validate_inner(input: &str, location: &mut (usize, &'static str)) -> Result<Settings> {
    let line = |offset: usize| {
        input.as_bytes()[..offset.min(input.len())]
            .iter()
            .filter(|b| **b == b'\n')
            .count()
            + 1
    };

    if input.len() > MAX_INPUT_BYTES {
        *location = (1, "limit");
        return Err(Error::Policy);
    }
    let mut c: Config = toml::from_str(input).map_err(|err| {
        let code = if err.message().contains("duplicate") {
            "duplicate"
        } else if err.message().contains("unknown field") {
            "key"
        } else {
            "syntax"
        };
        *location = (line(err.span().map_or(0, |s| s.start)), code);
        Error::Policy
    })?;
    let mut positions = std::collections::BTreeMap::<_, Vec<usize>>::new();
    for (index, text) in input.lines().enumerate() {
        if let Some((key, _)) = text.split_once('=') {
            positions.entry(key.trim()).or_default().push(index + 1);
        }
    }
    let locate = |key: &'static str, index: usize| {
        (
            positions
                .get(key)
                .and_then(|v| v.get(index))
                .copied()
                .unwrap_or(1),
            key,
        )
    };
    *location = locate("version", 0);
    if c.cookie.len() > MAX_FIELDS || c.suppress.len() > MAX_FIELDS || c.rule.len() > MAX_FIELDS {
        *location = (1, "limit");
        return Err(Error::Policy);
    }
    if c.version == 0 {
        return Err(Error::Policy);
    }
    *location = locate("default_mode", 0);
    let mode = match c.default_mode.as_deref().unwrap_or("report-only") {
        "report-only" => PolicyMode::ReportOnly,
        "discovery" => PolicyMode::Discovery,
        _ => return Err(Error::Policy),
    };
    let mut rules: Vec<PolicyRule> = vec![];
    for (index, item) in c.cookie.into_iter().enumerate() {
        *location = locate("purpose", index);
        let purpose = match item.purpose.as_str() {
            "session" => Purpose::Session,
            "auth-refresh" => Purpose::AuthRefresh,
            "csrf-token" => Purpose::CsrfToken,
            "preference" => Purpose::Preference,
            "analytics" => Purpose::Analytics,
            "third-party-embed" => Purpose::ThirdPartyEmbed,
            "other" => Purpose::Other,
            _ => return Err(Error::Policy),
        };
        *location = locate("match", index);
        let origin = item
            .origin
            .as_ref()
            .map(|value| {
                *location = (line(value.span().start), "origin");
                let s = value.get_ref();
                let (origin, path) = parse_url(s).map_err(|_| Error::Policy)?;
                // A policy origin must not smuggle a path that normalizes to "/".
                if path != "/"
                    || s.split_once("://")
                        .and_then(|(_, rest)| rest.split_once('/'))
                        .is_some_and(|(_, tail)| !tail.is_empty())
                {
                    return Err(Error::Policy);
                }
                Ok(origin)
            })
            .transpose()?;
        let r = item.require;
        let rule = PolicyRule {
            name_pattern: item.pattern,
            origin,
            purpose,
            exceptions: vec![],
            require: Requirements {
                secure: r.secure,
                http_only: r.http_only,
                host_only: r.host_only,
                partitioned: r.partitioned,
                domain: r.domain,
                path: r.path,
                allowed_same_site: r.same_site,
                prefix: r.prefix,
                max_lifetime_seconds: r
                    .max_lifetime
                    .as_ref()
                    .map(|value| {
                        *location = (line(value.span().start), "max_lifetime");
                        seconds(value.get_ref())
                    })
                    .transpose()?,
            },
        };
        *location = locate("match", index);
        rule.validate().map_err(|_| Error::Policy)?;
        if rules.iter().any(|old| {
            overlaps(old.name_pattern.as_str(), rule.name_pattern.as_str())
                && (old.origin.is_none() || rule.origin.is_none() || old.origin == rule.origin)
        }) {
            return Err(Error::Policy);
        }
        rules.push(rule);
    }
    let mut overrides = std::collections::BTreeMap::new();
    for (index, item) in c.rule.iter().enumerate() {
        *location = locate("id", index);
        let id = rule(&item.id).ok_or(Error::Policy)?.id;
        let severity = match (
            item.enabled,
            item.severity.as_ref().map(|s| s.get_ref().as_str()),
        ) {
            (Some(false), None) => None,
            (Some(false), _) | (_, None) => return Err(Error::Policy),
            (_, Some(level)) => Some(match level {
                "info" => Severity::Info,
                "low" => Severity::Low,
                "medium" => Severity::Medium,
                "high" => Severity::High,
                "critical" => Severity::Critical,
                _ => {
                    *location = (
                        line(item.severity.as_ref().ok_or(Error::Policy)?.span().start),
                        "severity",
                    );
                    return Err(Error::Policy);
                }
            }),
        };
        if overrides.insert(id, severity).is_some() {
            return Err(Error::Policy);
        }
    }
    // Matching must be unambiguous even when a deadline passes or time is unknown.
    for (index, entry) in c.suppress.iter().enumerate() {
        *location = locate("rule", index);
        if rule(entry.rule.as_str()).is_none()
            || overrides.get(entry.rule.as_str()) == Some(&None)
            || c.suppress[..index].iter().any(|previous| {
                previous.rule == entry.rule
                    && overlaps(previous.cookie.as_str(), entry.cookie.as_str())
            })
        {
            return Err(Error::Policy);
        }
    }
    for (index, entry) in c.suppress.iter_mut().enumerate() {
        *location = locate("reason", index);
        if entry.reason.trim().is_empty() || entry.cookie.as_str().matches('*').count() > 1 {
            return Err(Error::Policy);
        }
        if let Some(day) = &entry.expires {
            *location = (line(day.span().start), "expires");
            let date = Date::parse(day.get_ref(), format_description!("[year]-[month]-[day]"))
                .map_err(|_| Error::Policy)?;
            entry.deadline = Some(date.midnight().assume_utc().unix_timestamp());
        }
    }
    Ok(Settings {
        policy: Policy {
            version: c.version,
            mode,
            rules,
        },
        suppress: c.suppress,
        overrides,
    })
}
