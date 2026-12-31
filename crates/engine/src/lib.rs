//! Shared offline inspection and report generation for CLI and JS.
mod flow;
pub use flow::lifecycle;
mod config;
mod render;
pub use config::{Settings, validate, validate_located};
use cookie_inspector_core::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Input,
    Policy,
    Snapshot,
    Usage,
    Fetch,
}
impl Error {
    pub fn message(self) -> &'static str {
        match self {
            Self::Input => "invalid Set-Cookie input",
            Self::Policy => "invalid or ambiguous policy",
            Self::Snapshot => "invalid or unsupported snapshot",
            Self::Usage => "invalid arguments; use --help",
            Self::Fetch => "HTTP request failed",
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// A single browser-normalized URL for both transport and cookie scope.
/// Do not log the request URL. Only the origin belongs in a snapshot.
pub struct ResponseUrl {
    url: url::Url,
    origin: Origin,
}

impl ResponseUrl {
    pub fn parse(input: &str) -> Result<Self> {
        if input.len() > MAX_FIELD_BYTES {
            return Err(Error::Input);
        }
        let (protocol, rest) = input.split_once("://").ok_or(Error::Input)?;
        let authority = rest.split('/').next().unwrap_or_default();
        if !matches!(protocol.to_ascii_lowercase().as_str(), "http" | "https")
            || authority.is_empty()
            || authority.ends_with(':')
            || authority.contains('@')
            || input.contains(['?', '#', '\\'])
            || input.contains(char::is_control)
            || input.contains(char::is_whitespace)
        {
            return Err(Error::Input);
        }
        let url = url::Url::parse(input).map_err(|_| Error::Input)?;
        let scheme = match url.scheme() {
            "https" => Scheme::Https,
            "http" => Scheme::Http,
            _ => return Err(Error::Input),
        };
        let host = Label::new(url.host_str().ok_or(Error::Input)?).map_err(|_| Error::Input)?;
        let port = url.port_or_known_default().ok_or(Error::Input)?;
        Ok(Self {
            url,
            origin: Origin { scheme, host, port },
        })
    }

    pub fn as_str(&self) -> &str {
        self.url.as_str()
    }
    pub fn path(&self) -> &str {
        self.url.path()
    }
}

pub fn parse_url(s: &str) -> Result<(Origin, String)> {
    let parsed = ResponseUrl::parse(s)?;
    Ok((parsed.origin, parsed.url.path().to_owned()))
}

/// Only positions and closed diagnostic codes survive a rejected field.
#[derive(Default)]
struct Rejected(Vec<(usize, Finding)>);
impl Rejected {
    fn empty(&self) -> bool {
        self.0.is_empty()
    }
}
impl Serialize for Rejected {
    fn serialize<S: serde::Serializer>(&self, _: S) -> std::result::Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom("incomplete response"))
    }
}

fn field_value(line: &str) -> Result<&str> {
    let line = line.trim_start_matches([' ', '\t']);
    if line
        .get(..11)
        .is_some_and(|s| s.eq_ignore_ascii_case("set-cookie:"))
    {
        return Ok(&line[11..]);
    }
    // Bare names can contain a colon. Reject request/credential headers,
    // whitespace after a header separator, and ambiguous nameless fields.
    if let Some((prefix, rest)) = line.split(['=', ';']).next().unwrap_or("").split_once(':')
        && (rest.is_empty()
            || rest.starts_with(char::is_whitespace)
            || !line.split(';').next().unwrap_or("").contains('=')
            || matches!(
                prefix.trim().to_ascii_lowercase().as_str(),
                "cookie" | "authorization" | "proxy-authorization" | "x-api-key" | "set-cookie"
            ))
    {
        return Err(Error::Input);
    }
    Ok(line)
}

/// One response, projected into value-free metadata before serialization.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    #[serde(skip_deserializing, skip_serializing_if = "Rejected::empty")]
    rejected: Rejected,
    #[serde(skip)]
    lines: Vec<usize>,
    #[serde(skip)]
    time_source: Option<&'static str>,
    schema_version: u32,
    pub origin: Option<Origin>,
    pub scope: Label,
    #[serde(serialize_with = "write_time")]
    pub now: Option<i64>,
    pub policy_version: Option<u32>,
    pub issued: bool,
    #[serde(serialize_with = "write_cookies")]
    pub cookies: Vec<ParsedCookie>,
}

const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

fn safe_integer(value: i64) -> bool {
    value.unsigned_abs() <= MAX_SAFE_INTEGER
}

// Check all occurrences, including values superseded by a later attribute.
fn safe_numbers(cookie: &ParsedCookie) -> bool {
    cookie.max_age_seconds.is_none_or(safe_integer)
        && cookie.expires_unix_seconds.is_none_or(safe_integer)
        && cookie
            .metadata
            .value_length_octets
            .is_none_or(|n| n as u64 <= MAX_SAFE_INTEGER)
        && cookie.oversized_attributes as u64 <= MAX_SAFE_INTEGER
        && cookie
            .metadata
            .attributes
            .iter()
            .flatten()
            .all(|a| match a {
                Attribute::MaxAgeSeconds(Some(n)) | Attribute::ExpiresUnixSeconds(Some(n)) => {
                    safe_integer(*n)
                }
                _ => true,
            })
}

fn write_time<S: serde::Serializer>(
    time: &Option<i64>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    if !time.is_none_or(safe_integer) {
        return Err(serde::ser::Error::custom("unsupported reference time"));
    }
    time.serialize(serializer)
}

fn write_cookies<S: serde::Serializer>(
    cookies: &[ParsedCookie],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    if !cookies.iter().all(safe_numbers) {
        return Err(serde::ser::Error::custom("unsupported metadata integer"));
    }
    cookies.serialize(serializer)
}

fn uses_empty_domain(c: &ParsedCookie) -> bool {
    c.metadata
        .attributes
        .as_ref()
        .is_some_and(|attrs| attrs.contains(&Attribute::EmptyDomain))
}

impl Batch {
    pub fn new(url: Option<&str>, scope: &str, now: Option<i64>, issued: bool) -> Result<Self> {
        let parsed = url.map(ResponseUrl::parse).transpose()?;
        Self::from_url(parsed.as_ref(), scope, now, issued)
    }

    pub fn from_url(
        url: Option<&ResponseUrl>,
        scope: &str,
        now: Option<i64>,
        issued: bool,
    ) -> Result<Self> {
        if !now.is_none_or(safe_integer) {
            return Err(Error::Input);
        }
        Ok(Self {
            rejected: Rejected::default(),
            lines: vec![],
            time_source: now.map(|_| "explicit"),
            schema_version: SCHEMA_VERSION,
            origin: url.map(|u| u.origin.clone()),
            scope: Label::new(scope).map_err(|_| Error::Usage)?,
            now,
            policy_version: None,
            issued,
            cookies: vec![],
        })
    }

    pub fn is_complete(&self) -> bool {
        self.rejected.empty()
    }

    /// Called at the transport boundary before reading any fields.
    pub fn received_at(&mut self, seconds: i64) -> Result<()> {
        if !safe_integer(seconds) || !self.cookies.is_empty() || !self.is_complete() {
            return Err(Error::Input);
        }
        if self.now.is_none() {
            self.now = Some(seconds);
            self.time_source = Some("response");
        }
        Ok(())
    }

    pub fn add_field(&mut self, line: &str, path: Option<&str>) -> Result<()> {
        if line.len() > MAX_FIELD_BYTES || self.cookies.len() + self.rejected.0.len() >= MAX_FIELDS
        {
            return Err(Error::Input);
        }
        let ctx = ParseContext {
            host: self.origin.as_ref().map(|o| o.host.as_str()),
            request_path: path,
            partition_key: None,
            now_unix_seconds: self.now,
        };
        let cookie = parse_set_cookie(field_value(line)?, &ctx).map_err(|_| Error::Input)?;
        if uses_empty_domain(&cookie) {
            self.schema_version = 2;
        }
        self.cookies.push(cookie);
        Ok(())
    }

    /// Retain the original nonblank field ordinal even when a neighbor is malformed.
    pub fn add_bytes(&mut self, bytes: &[u8], path: Option<&str>) -> Result<()> {
        let index = self.cookies.len() + self.rejected.0.len();
        if bytes.len() > MAX_FIELD_BYTES || index >= MAX_FIELDS {
            return Err(Error::Input);
        }
        let text = std::str::from_utf8(bytes).ok();
        if text.is_none_or(|s| self.add_field(s, path).is_err()) {
            let finding = text.and_then(diagnose_syntax).unwrap_or(Finding {
                rule_id: "unparseable-field",
                source: FindingSource::General,
                verdict: Verdict::Unknown(ReasonCode::InvalidField),
                severity: rule("unparseable-field").unwrap().severity,
                claim: Claim::Observed,
                evidence: EvidenceKind::Issued,
                name: None,
                key: None,
                basis: rule("unparseable-field").unwrap().basis,
                browser_dependence: None,
                fix: Some("Supply one UTF-8 Set-Cookie field per line."),
            });
            self.rejected.0.push((index, finding));
        }
        Ok(())
    }

    pub fn add_input(&mut self, input: &str, path: Option<&str>) -> Result<Vec<usize>> {
        self.add_input_bytes(input.as_bytes(), path)
    }

    pub fn add_input_bytes(&mut self, input: &[u8], path: Option<&str>) -> Result<Vec<usize>> {
        if input.len() > MAX_INPUT_BYTES || !self.cookies.is_empty() || !self.is_complete() {
            return Err(Error::Input);
        }
        let mut fields = Vec::new();
        for (i, raw) in input.split_inclusive(|b| *b == b'\n').enumerate() {
            let bytes = if let Some(line) = raw.strip_suffix(b"\n") {
                line.strip_suffix(b"\r").unwrap_or(line)
            } else {
                raw
            };
            if bytes.len() > MAX_FIELD_BYTES {
                return Err(Error::Input);
            }
            if bytes.iter().all(|b| matches!(b, b' ' | b'\t')) {
                continue;
            }
            if fields.len() >= MAX_FIELDS {
                return Err(Error::Input);
            }
            fields.push((i + 1, bytes));
        }
        for (line, bytes) in fields {
            self.add_bytes(bytes, path)?;
            self.lines.push(line);
        }
        if self.cookies.is_empty() {
            return Err(Error::Input);
        }
        Ok(self.lines.clone())
    }

    pub fn load(s: &str) -> Result<Self> {
        if s.len() > MAX_INPUT_BYTES {
            return Err(Error::Snapshot);
        }
        let mut batch: Self = serde_json::from_str(s).map_err(|_| Error::Snapshot)?;
        let host = batch.origin.as_ref().map(|origin| origin.host.as_str());
        if !batch.now.is_none_or(safe_integer)
            || batch.schema_version
                != (if batch.cookies.iter().any(uses_empty_domain) {
                    2
                } else {
                    SCHEMA_VERSION
                })
            || batch.cookies.len() > MAX_FIELDS
            || batch
                .cookies
                .iter()
                .any(|c| !safe_numbers(c) || !c.consistent_with_response(host, batch.now))
        {
            return Err(Error::Snapshot);
        }
        batch.time_source = batch.now.map(|_| "snapshot");
        Ok(batch)
    }

    pub fn evaluate(&self, settings: Option<&Settings>) -> Result<Analysis> {
        if !self.now.is_none_or(safe_integer) || !self.cookies.iter().all(safe_numbers) {
            return Err(Error::Input);
        }
        let origin = self.origin.as_ref();
        let mut inv = Inventory::new(
            self.scope.clone(),
            settings.map(|s| s.policy.version).or(self.policy_version),
        );
        let mut findings = Vec::new();
        let evidence = if self.issued {
            EvidenceKind::Issued
        } else {
            EvidenceKind::Static
        };
        for (index, c) in self.cookies.iter().enumerate() {
            let o = Observation {
                source: Source {
                    name: Label::new("inspector").unwrap(),
                    version: Label::new(env!("CARGO_PKG_VERSION")).unwrap(),
                },
                context: Context {
                    location: Some(self.scope.clone()),
                    scheme: origin.map(|o| o.scheme),
                    host: origin.map(|o| o.host.clone()),
                    port: origin.map(|o| o.port),
                    ..Default::default()
                },
                evidence: evidence.clone(),
                sequence: None,
                observed_at_unix_seconds: self.now,
                cookie: c.metadata.clone(),
                key: c.key.clone(),
            };
            let assessment = o
                .assess(Some(c), settings.map(|s| &s.policy), |domain| {
                    psl::suffix_str(domain).map(|suffix| domain == suffix)
                })
                .map_err(|_| Error::Policy)?;
            let items = assessment.findings().cloned();
            let mut checks = assessment.checks();
            checks.retain(|(id, _)| settings.is_none_or(|s| s.enabled(id)));
            inv.record(&o, assessment.purpose(), &checks);
            findings.extend(items.map(|item| (index, item)));
        }
        findings.extend(indexed_response_scopes(&self.cookies));
        let mut positions = Vec::with_capacity(self.cookies.len());
        let mut rejected = self.rejected.0.iter().peekable();
        for i in 0..self.cookies.len() + self.rejected.0.len() {
            if rejected.next_if(|r| r.0 == i).is_none() {
                positions.push(i);
            }
        }
        for (idx, _) in &mut findings {
            *idx = positions[*idx];
        }
        findings.extend(self.rejected.0.iter().cloned());
        findings.sort_by_key(|(i, _)| *i);
        let mut rows = Vec::new();
        let mut suppressions: Vec<_> = settings
            .iter()
            .flat_map(|s| &s.suppress)
            .map(|e| SuppressionStatus {
                rule: e.id(),
                status: e.status(self.now),
                matches: 0,
            })
            .collect();
        for (index, mut f) in findings {
            f.evidence = evidence.clone();
            if !self.issued && f.claim == Claim::Observed {
                f.claim = Claim::Static;
            }
            if let Some(s) = settings {
                if !s.enabled(f.rule_id) {
                    continue;
                }
                if let Some(level) = s.severity(f.rule_id) {
                    f.severity = level
                }
            }
            let exception_status = settings
                .and_then(|s| s.suppress.iter().position(|entry| entry.matches(&f)))
                .map(|i| {
                    suppressions[i].matches += 1;
                    suppressions[i].status
                });
            let suppressed = exception_status == Some("active");
            rows.push(Row {
                field_index: index + 1,
                finding: f,
                exception_status,
                suppressed,
                inactive_exception: exception_status.is_some() && !suppressed,
            });
        }
        Ok(Analysis {
            suppressions,
            positions,
            lines: self.lines.clone(),
            now: self.now,
            time_source: self.time_source.unwrap_or("unknown"),
            rejected: self.rejected.0.len(),
            rows,
            cookies: self.cookies.clone(),
            inventory: inv,
            issued: self.issued,
        })
    }
}

pub struct Row {
    /// One-based position in the batch, including fields without findings.
    pub field_index: usize,
    pub exception_status: Option<&'static str>,
    pub finding: Finding,
    pub suppressed: bool,
    pub inactive_exception: bool,
}
#[derive(Serialize)]
#[non_exhaustive]
pub struct SuppressionStatus {
    pub rule: &'static str,
    pub status: &'static str,
    pub matches: usize,
}
pub struct Analysis {
    pub suppressions: Vec<SuppressionStatus>,
    positions: Vec<usize>,
    lines: Vec<usize>,
    now: Option<i64>,
    time_source: &'static str,
    rejected: usize,
    pub cookies: Vec<ParsedCookie>,
    pub rows: Vec<Row>,
    pub inventory: Inventory,
    pub issued: bool,
}

pub fn inspect(input: &str, url: Option<&str>, policy: Option<&str>) -> Result<String> {
    inspect_with_options(input, url, policy, None, None)
}

/// The default preserves the original URL-based evidence convention.
pub fn issued(evidence: Option<&str>, has_url: bool) -> Result<bool> {
    match evidence {
        None => Ok(has_url),
        Some("static") => Ok(false),
        Some("issued") => Ok(true),
        _ => Err(Error::Usage),
    }
}

pub fn inspect_with_options(
    input: &str,
    url: Option<&str>,
    policy: Option<&str>,
    now: Option<i64>,
    evidence: Option<&str>,
) -> Result<String> {
    let settings = policy.map(validate).transpose()?;
    let parsed = url.map(ResponseUrl::parse).transpose()?;
    let mut batch = Batch::from_url(
        parsed.as_ref(),
        "default",
        now,
        issued(evidence, url.is_some())?,
    )?;
    batch.add_input(input, parsed.as_ref().map(ResponseUrl::path))?;
    Ok(batch.evaluate(settings.as_ref())?.json().to_string())
}

/// Re-evaluate both metadata collections with the same optional policy.
/// Different origins and evidence levels are never compared.
pub fn compare(old: &Batch, new: &Batch, settings: Option<&Settings>) -> Result<Comparison> {
    if !old.is_complete() || !new.is_complete() {
        return Err(Error::Snapshot);
    }
    let mut diff = old
        .evaluate(settings)?
        .inventory
        .compare(&new.evaluate(settings)?.inventory);
    if old.origin != new.origin || old.issued != new.issued {
        diff.changes.clear();
        if !diff.blockers.contains(&ReasonCode::ObservationScopeChanged) {
            diff.blockers.push(ReasonCode::ObservationScopeChanged);
        }
    }
    Ok(diff)
}

pub fn compare_json(before: &str, after: &str) -> Result<String> {
    let diff = compare(&Batch::load(before)?, &Batch::load(after)?, None)?;
    Ok(cookie_inspector_report::comparison_json(&diff).to_string())
}
