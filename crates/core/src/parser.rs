use crate::{Attribute, CookieKey, CookieMetadata, CoreError, Label, Partition, SameSite, date};

/// Supply normalized request components, never a complete URL or credentials.
#[derive(Default)]
pub struct ParseContext<'a> {
    pub host: Option<&'a str>,
    pub request_path: Option<&'a str>,
    pub partition_key: Option<&'a Label>,
    pub now_unix_seconds: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct ParsedCookie {
    pub metadata: CookieMetadata,
    /// Candidate scope only. No claim about browser acceptance.
    pub key: Option<CookieKey>,
    pub oversized_pair: bool,
    pub oversized_attributes: usize,
    pub max_age_seconds: Option<i64>,
    pub expires_unix_seconds: Option<i64>,
}

impl ParsedCookie {
    /// Check a response snapshot without inventing a request path or partition key.
    /// Schema 1 batches never supply a partition identity to the parser.
    pub fn consistent_with_response(&self, host: Option<&str>, now: Option<i64>) -> bool {
        let Some(attrs) = &self.metadata.attributes else {
            return false;
        };
        let mut domain_label = host.and_then(host_label);
        let mut host_only = true;
        let mut explicit_path = None;
        let (mut age, mut expires) = (None, None);
        let mut partitioned = false;
        for attr in attrs {
            match attr {
                Attribute::EmptyDomain => {
                    host_only = true;
                    domain_label = host.and_then(host_label);
                }
                Attribute::Domain(d) => {
                    if d.as_ref()
                        .is_some_and(|v| domain(v.as_str()).as_ref() != Some(v))
                    {
                        return false;
                    }
                    host_only = false;
                    domain_label = d.clone();
                }
                Attribute::Path(p) => {
                    if p.as_ref().is_some_and(|v| !v.as_str().starts_with('/')) {
                        return false;
                    }
                    explicit_path = p.as_ref();
                }
                Attribute::Partitioned => partitioned = true,
                Attribute::MaxAgeSeconds(Some(n)) => age = Some(*n),
                Attribute::ExpiresUnixSeconds(Some(t)) => expires = Some(*t),
                _ => {}
            }
        }
        if self.max_age_seconds != age
            || self.expires_unix_seconds != expires
            || self.metadata.is_deletion != deletion(age, expires, now)
        {
            return false;
        }
        let Some(key) = &self.key else {
            return partitioned
                || self.metadata.name.is_none()
                || domain_label.is_none()
                || explicit_path.is_none();
        };
        !partitioned
            && key.partition == Partition::Unpartitioned
            && Some(&key.name) == self.metadata.name.as_ref()
            && Some(&key.domain) == domain_label.as_ref()
            && key.host_only == host_only
            && key.path.as_str().starts_with('/')
            && explicit_path.is_none_or(|path| path == &key.path)
    }
}

fn deletion(age: Option<i64>, expires: Option<i64>, now: Option<i64>) -> Option<bool> {
    match (age, expires) {
        (Some(n), _) => Some(n <= 0),
        (_, Some(t)) => now.map(|now| t <= now),
        _ => Some(false),
    }
}

fn trim(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

fn host_label(s: &str) -> Option<Label> {
    if crate::ipv6_literal(s) {
        Label::new(s).ok()
    } else {
        domain(s)
    }
}

fn domain(s: &str) -> Option<Label> {
    if !s.split('.').all(|part| {
        !part.is_empty()
            && !part.starts_with('-')
            && !part.ends_with('-')
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return None;
    }
    Label::new(&s.to_ascii_lowercase()).ok()
}

fn default_path(path: &str) -> Option<Label> {
    if path.contains(['?', '#']) {
        return None;
    }
    let parent = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    Label::cookie_path(if parent.starts_with('/') { parent } else { "/" }).ok()
}

fn max_age(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(s.parse().unwrap_or(if s.starts_with('-') {
        i64::MIN
    } else {
        i64::MAX
    }))
}

fn attribute(name: &str, value: &str) -> Attribute {
    match name.to_ascii_lowercase().as_str() {
        "secure" => Attribute::Secure,
        "httponly" => Attribute::HttpOnly,
        "partitioned" => Attribute::Partitioned,
        "domain" if value.is_empty() => Attribute::EmptyDomain,
        "domain" => Attribute::Domain(domain(value.strip_prefix('.').unwrap_or(value))),
        "path" => Attribute::Path(if value.starts_with('/') {
            Label::cookie_path(value).ok()
        } else {
            None
        }),
        "max-age" => Attribute::MaxAgeSeconds(max_age(value)),
        "expires" => Attribute::ExpiresUnixSeconds(date::expires(value)),
        "samesite" => Attribute::SameSite(match value.to_ascii_lowercase().as_str() {
            "lax" => Some(SameSite::Lax),
            "strict" => Some(SameSite::Strict),
            "none" => Some(SameSite::None),
            _ => None,
        }),
        _ => Attribute::Unknown,
    }
}

/// Parse one Set-Cookie field value, without the header name. Never comma-split.
/// Errors contain byte offsets only. Unknown attributes retain no payload.
pub fn parse_set_cookie(input: &str, ctx: &ParseContext<'_>) -> Result<ParsedCookie, CoreError> {
    if let Some(offset) = input
        .bytes()
        .position(|b| b.is_ascii_control() && b != b'\t')
    {
        return Err(CoreError::InvalidInput { offset });
    }
    let mut fields = input.split(';');
    let pair = fields.next().unwrap_or_default();
    let (name, value) = pair.split_once('=').unwrap_or(("", pair));
    let (name, value) = (trim(name), trim(value));
    if name.is_empty() && value.is_empty() || name.contains(',') {
        return Err(CoreError::InvalidInput { offset: 0 });
    }
    let oversized_pair = name.len() + value.len() > 4096;
    let name = if name.is_empty() {
        None
    } else {
        Some(Label::cookie_name(name)?)
    };
    let spoof = name.is_none()
        && ["__Host-", "__Secure-"].iter().any(|p| {
            value
                .get(..p.len())
                .is_some_and(|v| v.eq_ignore_ascii_case(p))
        });
    let value_length_octets = Some(value.len());

    let mut attributes = Vec::new();
    let mut oversized_attributes = 0;
    let (mut age, mut expires) = (None, None);
    let mut host_only = true;
    let mut effective_domain = ctx.host.and_then(host_label);
    let mut path = ctx.request_path.and_then(default_path);
    let mut partition = Some(Partition::Unpartitioned);
    for field in fields.map(trim).filter(|s| !s.is_empty()) {
        let (k, v) = field.split_once('=').unwrap_or((field, ""));
        let v = trim(v);
        if v.len() > 1024 {
            oversized_attributes += 1;
            continue;
        }
        let attr = attribute(trim(k), v);
        match &attr {
            Attribute::EmptyDomain => {
                host_only = true;
                effective_domain = ctx.host.and_then(host_label);
            }
            Attribute::Domain(d) => {
                host_only = false;
                effective_domain = d.clone();
            }
            Attribute::Path(p) => {
                path = if v.starts_with('/') {
                    p.clone()
                } else {
                    ctx.request_path.and_then(default_path)
                }
            }
            Attribute::Partitioned => partition = ctx.partition_key.cloned().map(Partition::Key),
            Attribute::MaxAgeSeconds(Some(n)) => age = Some(*n),
            Attribute::ExpiresUnixSeconds(Some(t)) => expires = Some(*t),
            _ => {}
        }
        attributes.push(attr);
    }
    let is_deletion = deletion(age, expires, ctx.now_unix_seconds);
    let key = match (name.clone(), effective_domain, path, partition) {
        (Some(name), Some(domain), Some(path), Some(partition)) => Some(CookieKey {
            name,
            domain,
            path,
            partition,
            host_only,
        }),
        _ => None,
    };
    Ok(ParsedCookie {
        metadata: CookieMetadata {
            name,
            value_length_octets,
            nameless_prefix_spoof: Some(spoof),
            attributes: Some(attributes),
            is_deletion,
        },
        key,
        oversized_pair,
        oversized_attributes,
        max_age_seconds: age,
        expires_unix_seconds: expires,
    })
}

/// Each field has its own result, so a malformed line cannot discard its neighbors.
pub fn parse_set_cookies<'a>(
    fields: impl IntoIterator<Item = &'a str>,
    ctx: &ParseContext<'_>,
) -> Vec<Result<ParsedCookie, CoreError>> {
    fields
        .into_iter()
        .map(|s| parse_set_cookie(s, ctx))
        .collect()
}
