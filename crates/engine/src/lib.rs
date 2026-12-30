//! Shared offline inspection and report generation for CLI and JS.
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
            || input.contains(['@', '?', '#', '\\'])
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

/// One response, projected into value-free metadata before serialization.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    schema_version: u32,
    pub origin: Option<Origin>,
    pub scope: Label,
    pub now: Option<i64>,
    pub policy_version: Option<u32>,
    pub issued: bool,
    pub cookies: Vec<ParsedCookie>,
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
        Ok(Self {
            schema_version: SCHEMA_VERSION,
            origin: url.map(|u| u.origin.clone()),
            scope: Label::new(scope).map_err(|_| Error::Usage)?,
            now,
            policy_version: None,
            issued,
            cookies: vec![],
        })
    }

    pub fn add_field(&mut self, line: &str, path: Option<&str>) -> Result<()> {
        if line.len() > MAX_FIELD_BYTES || self.cookies.len() >= MAX_FIELDS {
            return Err(Error::Input);
        }
        let value = if line
            .get(..11)
            .is_some_and(|s| s.eq_ignore_ascii_case("set-cookie:"))
        {
            &line[11..]
        } else {
            line
        };
        if value
            .split(['=', ';'])
            .next()
            .is_some_and(|name| name.contains(':'))
        {
            return Err(Error::Input);
        }
        let ctx = ParseContext {
            host: self.origin.as_ref().map(|o| o.host.as_str()),
            request_path: path,
            partition_key: None,
            now_unix_seconds: self.now,
        };
        self.cookies
            .push(parse_set_cookie(value, &ctx).map_err(|_| Error::Input)?);
        Ok(())
    }

    /// Physical lines are transient. Never serialize the input or its file name.
    pub fn add_input(&mut self, input: &str, path: Option<&str>) -> Result<Vec<usize>> {
        if input.len() > MAX_INPUT_BYTES {
            return Err(Error::Input);
        }
        let mut lines = Vec::new();
        for (i, line) in input.lines().enumerate() {
            if line.len() > MAX_FIELD_BYTES {
                return Err(Error::Input);
            }
            if !line.trim().is_empty() {
                self.add_field(line, path)?;
                lines.push(i + 1);
            }
        }
        if lines.is_empty() {
            return Err(Error::Input);
        }
        Ok(lines)
    }

    pub fn load(s: &str) -> Result<Self> {
        if s.len() > MAX_INPUT_BYTES {
            return Err(Error::Snapshot);
        }
        let batch: Self = serde_json::from_str(s).map_err(|_| Error::Snapshot)?;
        let host = batch.origin.as_ref().map(|origin| origin.host.as_str());
        if batch.schema_version != SCHEMA_VERSION
            || batch.cookies.len() > MAX_FIELDS
            || batch
                .cookies
                .iter()
                .any(|c| !c.consistent_with_response(host, batch.now))
        {
            return Err(Error::Snapshot);
        }
        Ok(batch)
    }

    pub fn evaluate(&self, settings: Option<&Settings>) -> Result<Analysis> {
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
            let result = settings
                .map(|s| {
                    s.policy.evaluate_issued(
                        c,
                        &PolicyContext {
                            origin,
                            location: Some(&self.scope),
                            now_unix_seconds: self.now,
                        },
                    )
                })
                .transpose()
                .map_err(|_| Error::Policy)?;
            let purpose = result.as_ref().and_then(|r| r.purpose);
            let ctx = DiagnosisContext {
                host: origin.map(|o| o.host.as_str()),
                scheme: origin.map(|o| o.scheme),
                purpose,
                now_unix_seconds: self.now,
            };
            let IssuedEvaluation {
                findings: mut items,
                mut checks,
            } = evaluate_issued(c, &ctx, |domain| {
                psl::suffix_str(domain).map(|suffix| domain == suffix)
            });
            if let Some(result) = result {
                checks.extend(result.passed.iter().map(|check| (check.id(), Verdict::Ok)));
                checks.extend(result.findings.iter().map(|f| (f.rule_id, f.verdict)));
                items.extend(result.findings);
            }
            let o = Observation {
                source: Source {
                    name: Label::new("inspector").unwrap(),
                    version: Label::new(env!("CARGO_PKG_VERSION")).unwrap(),
                },
                context: Context {
                    location: Some(self.scope.clone()),
                    ..Default::default()
                },
                evidence: evidence.clone(),
                sequence: None,
                observed_at_unix_seconds: self.now,
                cookie: c.metadata.clone(),
                key: c.key.clone(),
            };
            inv.record(&o, purpose, &checks);
            findings.extend(items.into_iter().map(|item| (index, item)));
        }
        findings.extend(indexed_response_scopes(&self.cookies));
        let mut rows = Vec::new();
        for (index, mut f) in findings {
            f.evidence = evidence.clone();
            let suppression =
                settings.and_then(|s| s.suppress.iter().find(|entry| entry.matches(&f)));
            rows.push(Row {
                field_index: index + 1,
                finding: f,
                exception_status: suppression.map(|e| {
                    if e.active(self.now) {
                        "active"
                    } else if self.now.is_none() {
                        "time_unknown"
                    } else {
                        "expired"
                    }
                }),
                suppressed: suppression.is_some_and(|e| e.active(self.now)),
                inactive_exception: suppression.is_some_and(|e| !e.active(self.now)),
            });
        }
        Ok(Analysis {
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
pub struct Analysis {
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
