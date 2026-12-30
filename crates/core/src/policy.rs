use crate::{
    Attribute, CoreError, Finding, FindingSource, Label, Origin, ParsedCookie, Policy, PolicyMode,
    PolicyRule, Purpose, ReasonCode, Severity, Verdict, rules::finding,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Secure,
    HttpOnly,
    HostOnly,
    Partitioned,
    Domain,
    Path,
    SameSite,
    Prefix,
    Lifetime,
}

impl Check {
    pub fn id(self) -> &'static str {
        match self {
            Self::Secure => "policy-secure",
            Self::HttpOnly => "policy-httponly",
            Self::HostOnly => "policy-host-only",
            Self::Partitioned => "policy-partitioned",
            Self::Domain => "policy-domain",
            Self::Path => "policy-path",
            Self::SameSite => "policy-samesite",
            Self::Prefix => "policy-prefix",
            Self::Lifetime => "policy-lifetime",
        }
    }
}

/// Reason is a non-sensitive reference to an approved exception.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyException {
    pub check: Check,
    pub reason: Label,
    pub expires_unix_seconds: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyResult {
    pub version: u32,
    pub location: Option<Label>,
    pub name: Option<Label>,
    pub purpose: Option<Purpose>,
    pub findings: Vec<Finding>,
    /// Explicitly satisfied requirements. Suppressed failures are excluded.
    pub passed: Vec<Check>,
    pub suppressed: Vec<PolicyException>,
    pub expired: Vec<PolicyException>,
}

#[derive(Default)]
pub struct PolicyContext<'a> {
    pub origin: Option<&'a Origin>,
    pub location: Option<&'a Label>,
    pub now_unix_seconds: Option<i64>,
}

impl PolicyRule {
    fn matches_name(&self, name: &str) -> bool {
        let pattern = self.name_pattern.as_str();
        match pattern.split_once('*') {
            None => name == pattern,
            Some((prefix, suffix)) => name
                .strip_prefix(prefix)
                .is_some_and(|tail| tail.ends_with(suffix)),
        }
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        let req = &self.require;
        if self.name_pattern.as_str().matches('*').count() > 1
            || req.allowed_same_site.as_ref().is_some_and(Vec::is_empty)
            || (req.host_only == Some(true) && req.domain.is_some())
            || req
                .path
                .as_ref()
                .is_some_and(|p| !p.as_str().starts_with('/'))
            || self
                .exceptions
                .iter()
                .enumerate()
                .any(|(i, x)| self.exceptions[..i].iter().any(|e| e.check == x.check))
        {
            return Err(CoreError::InvalidPolicy);
        }
        Ok(())
    }
}

impl Policy {
    /// Evaluate an issued field without modifying it. Only one rule may apply.
    /// Discovery returns identity and purpose without evaluating requirements.
    pub fn evaluate_issued(
        &self,
        cookie: &ParsedCookie,
        ctx: &PolicyContext<'_>,
    ) -> Result<PolicyResult, CoreError> {
        if self.version == 0 {
            return Err(CoreError::InvalidPolicy);
        }
        let mut result = PolicyResult {
            version: self.version,
            location: ctx.location.cloned(),
            name: cookie.metadata.name.clone(),
            purpose: None,
            findings: vec![],
            passed: vec![],
            suppressed: vec![],
            expired: vec![],
        };
        let mut selected = None;
        let mut missing_origin = false;
        for rule in &self.rules {
            rule.validate()?;
            if !cookie
                .metadata
                .name
                .as_ref()
                .is_some_and(|n| rule.matches_name(n.as_str()))
            {
                continue;
            }
            if let Some(expected) = &rule.origin {
                let Some(actual) = ctx.origin else {
                    missing_origin = true;
                    continue;
                };
                if expected.scheme != actual.scheme
                    || expected.port != actual.port
                    || !expected
                        .host
                        .as_str()
                        .eq_ignore_ascii_case(actual.host.as_str())
                {
                    continue;
                }
            }
            if selected.replace(rule).is_some() {
                return Err(CoreError::InvalidPolicy);
            }
        }
        let make = |id, verdict| {
            let mut f = finding(
                cookie,
                id,
                Severity::Medium,
                verdict,
                "Declared cookie policy",
                "Review the declaration and intended authentication flow.",
            );
            f.source = FindingSource::Policy {
                version: self.version,
            };
            f
        };
        if missing_origin {
            result.findings.push(make(
                "policy-origin",
                Verdict::Unknown(ReasonCode::OriginUnknown),
            ));
            return Ok(result);
        }
        let Some(rule) = selected else {
            result.findings.push(make(
                "undeclared-cookie",
                Verdict::Unknown(ReasonCode::PurposeUndeclared),
            ));
            return Ok(result);
        };
        result.purpose = Some(rule.purpose);
        if self.mode == PolicyMode::Discovery {
            return Ok(result);
        }
        let Some(attrs) = cookie.metadata.attributes.as_deref() else {
            result.findings.push(make(
                "policy-attributes",
                Verdict::Unknown(ReasonCode::AttributesUnknown),
            ));
            return Ok(result);
        };
        let mut check = |kind: Check, ok: Result<bool, ReasonCode>| {
            if matches!(
                kind,
                Check::Secure | Check::HttpOnly | Check::SameSite | Check::Lifetime
            ) {
                match cookie.metadata.is_deletion {
                    Some(true) => return,
                    None => {
                        result
                            .findings
                            .push(make(kind.id(), Verdict::Unknown(ReasonCode::TimeUnknown)));
                        return;
                    }
                    Some(false) => {}
                }
            }
            let verdict = match ok {
                Ok(true) => {
                    result.passed.push(kind);
                    return;
                }
                Ok(false) => Verdict::Violation,
                Err(r) => Verdict::Unknown(r),
            };
            if verdict == Verdict::Violation
                && let Some(ex) = rule.exceptions.iter().find(|e| e.check == kind)
            {
                match (ex.expires_unix_seconds, ctx.now_unix_seconds) {
                    (Some(t), Some(now)) if t <= now => result.expired.push(ex.clone()),
                    (Some(_), None) => result.findings.push(make(
                        "policy-exception-expiry",
                        Verdict::Unknown(ReasonCode::TimeUnknown),
                    )),
                    _ => {
                        result.suppressed.push(ex.clone());
                        return;
                    }
                }
            }
            result.findings.push(make(kind.id(), verdict));
        };
        let req = &rule.require;
        let domain = attrs.iter().rev().find_map(|a| {
            if let Attribute::Domain(v) = a {
                Some(v.as_ref())
            } else {
                None
            }
        });
        for (kind, expected, actual) in [
            (
                Check::Secure,
                req.secure,
                attrs.contains(&Attribute::Secure),
            ),
            (
                Check::HttpOnly,
                req.http_only,
                attrs.contains(&Attribute::HttpOnly),
            ),
            (
                Check::Partitioned,
                req.partitioned,
                attrs.contains(&Attribute::Partitioned),
            ),
            (Check::HostOnly, req.host_only, domain.is_none()),
        ] {
            if let Some(expected) = expected {
                check(kind, Ok(actual == expected));
            }
        }
        if let Some(d) = &req.domain {
            check(
                Check::Domain,
                Ok(domain
                    .flatten()
                    .is_some_and(|v| v.as_str().eq_ignore_ascii_case(d.as_str()))),
            );
        }
        if let Some(p) = &req.path {
            let path = attrs.iter().rev().find_map(|a| {
                if let Attribute::Path(v) = a {
                    Some(v.as_ref())
                } else {
                    None
                }
            });
            check(Check::Path, Ok(path == Some(Some(p))));
        }
        if let Some(prefix) = &req.prefix {
            check(
                Check::Prefix,
                Ok(cookie
                    .metadata
                    .name
                    .as_ref()
                    .is_some_and(|n| n.as_str().starts_with(prefix.as_str()))),
            );
        }
        if let Some(allowed) = &req.allowed_same_site {
            let site = attrs.iter().rev().find_map(|a| {
                if let Attribute::SameSite(v) = a {
                    Some(*v)
                } else {
                    None
                }
            });
            check(
                Check::SameSite,
                Ok(site.flatten().is_some_and(|v| allowed.contains(&v))),
            );
        }
        if let Some(limit) = req.max_lifetime_seconds {
            let within_limit = match (cookie.max_age_seconds, cookie.expires_unix_seconds) {
                (Some(n), _) => Ok(n.max(0) as u64 <= limit),
                (_, Some(t)) => ctx
                    .now_unix_seconds
                    .map(|now| t.saturating_sub(now).max(0) as u64 <= limit)
                    .ok_or(ReasonCode::TimeUnknown),
                _ if attrs.iter().any(|a| {
                    matches!(
                        a,
                        Attribute::MaxAgeSeconds(None) | Attribute::ExpiresUnixSeconds(None)
                    )
                }) =>
                {
                    Err(ReasonCode::InvalidExpiry)
                }
                // Only persisted lifetimes have an explicit duration to cap.
                _ => Ok(true),
            };
            check(Check::Lifetime, within_limit);
        }
        Ok(result)
    }
}
