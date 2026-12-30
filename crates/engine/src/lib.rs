//! Shared offline inspection and report generation for CLI and JS.
mod config;
mod render;
pub use config::{Settings, validate};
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

pub fn parse_url(s: &str) -> Result<(Origin, &str)> {
    if s.contains(['@', '?', '#', '\\']) {
        return Err(Error::Input);
    }
    let uri = s.parse::<http::Uri>().map_err(|_| Error::Input)?;
    let (scheme, default_port) = match uri.scheme_str() {
        Some("https") => (Scheme::Https, 443),
        Some("http") => (Scheme::Http, 80),
        _ => return Err(Error::Input),
    };
    if uri.authority().is_some_and(|a| a.as_str().contains(':')) && uri.port_u16().is_none() {
        return Err(Error::Input);
    }
    let host = Label::new(&uri.host().ok_or(Error::Input)?.to_ascii_lowercase())
        .map_err(|_| Error::Input)?;
    let path = s
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|n| &rest[n..]))
        .unwrap_or("/");
    Ok((
        Origin {
            scheme,
            host,
            port: uri.port_u16().unwrap_or(default_port),
        },
        path,
    ))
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
        Ok(Self {
            schema_version: SCHEMA_VERSION,
            origin: url.map(parse_url).transpose()?.map(|p| p.0),
            scope: Label::new(scope).map_err(|_| Error::Usage)?,
            now,
            policy_version: None,
            issued,
            cookies: vec![],
        })
    }

    pub fn add_field(&mut self, line: &str, path: Option<&str>) -> Result<()> {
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

    pub fn load(s: &str) -> Result<Self> {
        let batch: Self = serde_json::from_str(s).map_err(|_| Error::Snapshot)?;
        let host = batch.origin.as_ref().map(|origin| origin.host.as_str());
        if batch.schema_version != SCHEMA_VERSION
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
            let mut items = diagnose_issued(c, &ctx);
            if let Some(result) = result {
                items.extend(result.findings);
            }
            let mut checks: Vec<_> = items.iter().map(|f| (f.rule_id, f.verdict)).collect();
            // Positive results require direct evidence, not the absence of findings.
            if let Some(a) = &c.metadata.attributes {
                if ctx.scheme == Some(Scheme::Https) && a.contains(&Attribute::Secure) {
                    checks.push(("secure-missing", Verdict::Ok));
                }
                if a.contains(&Attribute::HttpOnly) {
                    checks.push(("httponly-missing", Verdict::Ok));
                }
                if a.iter().any(|v| matches!(v, Attribute::SameSite(_))) {
                    checks.push(("samesite-absent", Verdict::Ok));
                }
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
    let settings = policy.map(validate).transpose()?;
    let mut batch = Batch::new(url, "default", None, url.is_some())?;
    let path = url.map(parse_url).transpose()?.map(|v| v.1);
    for line in input.lines().filter(|s| !s.trim().is_empty()) {
        batch.add_field(line, path)?;
    }
    if batch.cookies.is_empty() {
        return Err(Error::Input);
    }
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
