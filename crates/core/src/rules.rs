use crate::{
    Attribute, Claim, EvidenceKind, Finding, FindingSource, ParsedCookie, Purpose, ReasonCode,
    SameSite, Scheme, Severity, Verdict,
};
use Severity::{High, Info, Low, Medium};
use Verdict::{Unknown, Violation};

/// Context for one response field. Set purpose only from a declaration.
#[derive(Default)]
pub struct DiagnosisContext<'a> {
    pub host: Option<&'a str>,
    pub scheme: Option<Scheme>,
    pub purpose: Option<Purpose>,
    pub now_unix_seconds: Option<i64>,
}

pub(crate) fn finding(
    cookie: &ParsedCookie,
    rule_id: &'static str,
    severity: Severity,
    verdict: Verdict,
    basis: &'static str,
    fix: &'static str,
) -> Finding {
    Finding {
        rule_id,
        source: FindingSource::General,
        verdict,
        severity,
        claim: Claim::Observed,
        evidence: EvidenceKind::Issued,
        name: cookie.metadata.name.clone(),
        key: cookie.key.clone(),
        basis,
        browser_dependence: None,
        fix: Some(fix),
    }
}

fn predicted(mut f: Finding) -> Finding {
    f.claim = Claim::Predicted;
    f.browser_dependence = Some("Specification prediction only. Verify in the target browser.");
    f
}

/// Diagnose a Set-Cookie field from an observed response. Emits concerns,
/// informational notices and unresolved checks. Absence of findings is not a pass.
pub fn diagnose_issued(cookie: &ParsedCookie, ctx: &DiagnosisContext<'_>) -> Vec<Finding> {
    evaluate_issued(cookie, ctx, |_| None).findings
}

/// Rule outcomes for inventory and the subset worth showing as findings.
pub struct IssuedEvaluation {
    pub findings: Vec<Finding>,
    pub checks: Vec<(&'static str, Verdict)>,
}

/// The caller supplies a lookup for normalized ASCII domains. None means that
/// suffix data is unavailable, never that the candidate is registrable.
pub fn evaluate_issued(
    cookie: &ParsedCookie,
    ctx: &DiagnosisContext<'_>,
    is_public_suffix: impl Fn(&str) -> Option<bool>,
) -> IssuedEvaluation {
    let mut findings = Vec::new();
    let mut checks = Vec::new();
    if let Some(attrs) = cookie.metadata.attributes.as_deref() {
        check_flags(cookie, ctx, attrs, &mut findings, &mut checks);
        check_scope(cookie, ctx, attrs, &mut findings, is_public_suffix);
        check_limits(cookie, ctx, attrs, &mut findings);
    } else {
        findings.push(finding(
            cookie,
            "attributes-unknown",
            Info,
            Unknown(ReasonCode::AttributesUnknown),
            "rfc6265bis-22 §5.6",
            "Observe the response attributes.",
        ));
    }
    // Deletions can still be rejected for prefix, partition, scope, size
    // or SameSite=None constraints. Missing protection flags are irrelevant.
    if cookie.metadata.is_deletion == Some(true) {
        let skipped = [
            "secure-missing",
            "httponly-missing",
            "samesite-absent",
            "samesite-none",
            "lifetime-exceeds-cap",
        ];
        findings.retain(|f| !skipped.contains(&f.rule_id));
        checks.retain(|(id, _)| !skipped.contains(id));
        checks.extend(skipped.map(|id| (id, Verdict::NotApplicable)));
    }
    if cookie.metadata.is_deletion.is_none() && cookie.expires_unix_seconds.is_some() {
        for f in &mut findings {
            if matches!(
                f.rule_id,
                "secure-missing" | "httponly-missing" | "samesite-absent"
            ) && f.verdict == Violation
            {
                f.verdict = Unknown(ReasonCode::TimeUnknown);
                f.fix = Some("Supply observation time to distinguish issuance from deletion.");
            }
        }
    }
    checks.extend(findings.iter().map(|f| (f.rule_id, f.verdict)));
    IssuedEvaluation { findings, checks }
}

fn check_flags(
    cookie: &ParsedCookie,
    ctx: &DiagnosisContext,
    attrs: &[Attribute],
    out: &mut Vec<Finding>,
    checks: &mut Vec<(&'static str, Verdict)>,
) {
    let report = |id, level, verdict, basis, fix| finding(cookie, id, level, verdict, basis, fix);
    let issue = |id, level, basis, fix| report(id, level, Violation, basis, fix);
    let secure = attrs.contains(&Attribute::Secure);
    let http_only = attrs.contains(&Attribute::HttpOnly);
    let sensitive = matches!(ctx.purpose, Some(Purpose::Session | Purpose::AuthRefresh));
    match ctx.scheme {
        Some(Scheme::Http) => out.push(issue(
            "issued-over-insecure",
            Medium,
            "rfc6265bis-22 §8.6",
            "Issue over HTTPS.",
        )),
        Some(Scheme::Https) if !secure => out.push(issue(
            "secure-missing",
            if sensitive { High } else { Medium },
            "ASVS 3.3.1",
            "Set Secure over HTTPS.",
        )),
        None if !secure => out.push(report(
            "secure-missing",
            Medium,
            Unknown(ReasonCode::SchemeUnknown),
            "ASVS 3.3.1",
            "Supply the request scheme.",
        )),
        Some(Scheme::Https) => checks.push(("secure-missing", Verdict::Ok)),
        None => {}
    }
    if http_only {
        checks.push(("httponly-missing", Verdict::Ok));
    }
    if !http_only && (sensitive || ctx.purpose.is_none()) {
        out.push(report(
            "httponly-missing",
            High,
            if sensitive {
                Violation
            } else {
                Unknown(ReasonCode::PurposeUndeclared)
            },
            "ASVS 3.3.4",
            "Use HttpOnly when scripts do not need access.",
        ));
    }
    let same_site = attrs.iter().rev().find_map(|a| {
        if let Attribute::SameSite(v) = a {
            Some(*v)
        } else {
            None
        }
    });
    if same_site.is_some() {
        checks.push(("samesite-absent", Verdict::Ok));
    } else {
        out.push(issue(
            "samesite-absent",
            Low,
            "OWASP Session Management",
            "Choose SameSite explicitly after checking cross-site flows.",
        ));
    }
    if attrs.contains(&Attribute::SameSite(None)) {
        out.push(issue(
            "samesite-invalid",
            Medium,
            "rfc6265bis-22 §5.6.7",
            "Use Strict, Lax or None.",
        ));
    }
    if matches!(same_site, Some(Some(_))) && !attrs.contains(&Attribute::SameSite(None)) {
        checks.push(("samesite-invalid", Verdict::Ok));
    }
    if same_site == Some(Some(SameSite::None)) {
        out.push(report(
            "samesite-none",
            Info,
            Verdict::NotApplicable,
            "rfc6265bis-22 §8.8",
            "Confirm cross-site access is intended.",
        ));
        if secure {
            checks.push(("samesite-none-insecure", Verdict::Ok));
        } else {
            out.push(predicted(issue(
                "samesite-none-insecure",
                High,
                "rfc6265bis-22 §5.7 step 19",
                "Set Secure for SameSite=None.",
            )));
        }
    }
    if attrs.contains(&Attribute::Partitioned) && secure {
        checks.push(("partitioned-insecure", Verdict::Ok));
    } else if attrs.contains(&Attribute::Partitioned) {
        out.push(issue(
            "partitioned-insecure",
            Low,
            "MDN Set-Cookie (CHIPS extension)",
            "Set Secure for Partitioned.",
        ));
    }
}

fn check_scope(
    cookie: &ParsedCookie,
    ctx: &DiagnosisContext,
    attrs: &[Attribute],
    out: &mut Vec<Finding>,
    is_public_suffix: impl Fn(&str) -> Option<bool>,
) {
    let report = |id, level, verdict, basis, fix| finding(cookie, id, level, verdict, basis, fix);
    let issue = |id, level, basis, fix| report(id, level, Violation, basis, fix);
    let secure = attrs.contains(&Attribute::Secure);
    let http_only = attrs.contains(&Attribute::HttpOnly);
    let sensitive = matches!(ctx.purpose, Some(Purpose::Session | Purpose::AuthRefresh));
    let domain = attrs.iter().rev().find_map(|a| {
        if let Attribute::Domain(d) = a {
            Some(d.as_ref())
        } else {
            None
        }
    });
    let path = attrs.iter().rev().find_map(|a| {
        if let Attribute::Path(p) = a {
            Some(p.as_ref().map(|l| l.as_str()))
        } else {
            None
        }
    });
    if domain.is_some() && sensitive {
        out.push(issue(
            "domain-present",
            Low,
            "OWASP Session Management",
            "Omit Domain unless sharing is required.",
        ));
    }
    if attrs.contains(&Attribute::Domain(None)) {
        out.push(issue(
            "domain-invalid",
            Medium,
            "rfc6265bis-22 §5.6.3",
            "Check for empty, malformed or non-ASCII Domain attributes.",
        ));
    }
    if attrs
        .iter()
        .filter(|a| matches!(a, Attribute::Domain(_)))
        .count()
        > 1
    {
        out.push(issue(
            "domain-duplicate",
            Low,
            "rfc6265bis-22 §4.1.1",
            "Issue a single Domain attribute.",
        ));
    }
    if let Some(d) = domain {
        let basis = "rfc6265bis-22 §5.7 step 10";
        match (ctx.host, d) {
            (Some(host), Some(d)) => {
                let host = host.to_ascii_lowercase();
                let d = d.as_str();
                let exact = host == d;
                let ip = host.parse::<std::net::IpAddr>().is_ok() || crate::ipv6_literal(&host);
                let parent = !ip && host.strip_suffix(d).is_some_and(|s| s.ends_with('.'));
                if !exact && !parent {
                    out.push(predicted(issue(
                        "domain-mismatch",
                        Medium,
                        basis,
                        "Use a domain matching the issuing host.",
                    )));
                } else if !ip {
                    let psl_basis = "rfc6265bis-22 §5.7 step 9";
                    let suffix = is_public_suffix(d);
                    match suffix {
                        Some(true) => out.push(predicted(report(
                            "domain-public-suffix",
                            High,
                            if exact {
                                Verdict::NotApplicable
                            } else {
                                Violation
                            },
                            psl_basis,
                            "Omit Domain. At the suffix host the cookie may become host-only.",
                        ))),
                        None => out.push(predicted(report(
                            "domain-public-suffix",
                            High,
                            Unknown(ReasonCode::PslUnavailable),
                            psl_basis,
                            "Supply public suffix data.",
                        ))),
                        Some(false) => {}
                    }
                    if parent && suffix != Some(true) {
                        out.push(issue(
                            "domain-broad",
                            if sensitive { Medium } else { Low },
                            "rfc6265bis-22 §8.6",
                            "Limit the domain to the issuing host.",
                        ));
                    }
                }
            }
            _ => out.push(report(
                "domain-mismatch",
                Medium,
                Unknown(ReasonCode::KeyIncomplete),
                basis,
                "Supply a normalized Domain and host.",
            )),
        }
    }
    if sensitive && matches!(path,Some(Some(p)) if p!="/") {
        out.push(report(
            "path-not-boundary",
            Info,
            Verdict::NotApplicable,
            "rfc6265bis-22 §8.5",
            "Do not rely on Path for isolation.",
        ));
    }
    if let Some(name) = &cookie.metadata.name {
        let name = name.as_str();
        let lower = name.to_ascii_lowercase();
        let host = lower.starts_with("__host-");
        let http = lower.starts_with("__http-") || lower.starts_with("__host-http-");
        let prefixed = lower.starts_with("__secure-");
        if ["__Secure-", "__Host-", "__Http-", "__Host-Http-"]
            .iter()
            .any(|p| lower.starts_with(&p.to_ascii_lowercase()) && !name.starts_with(p))
        {
            out.push(issue(
                "prefix-case-mismatch",
                Medium,
                "rfc6265bis-22 §5.4",
                "Use canonical prefix capitalization.",
            ));
        }
        if host || http || prefixed {
            let (id, basis, fix) = if host {
                (
                    "prefix-host-violation",
                    "rfc6265bis-22 §4.1.3.2",
                    "Use HTTPS, Secure, explicit Path=/ and omit Domain.",
                )
            } else if prefixed {
                (
                    "prefix-secure-violation",
                    "rfc6265bis-22 §4.1.3.1",
                    "Use HTTPS and Secure.",
                )
            } else {
                (
                    "prefix-http-violation",
                    "layered-cookies §4.1.3.3",
                    "Use HTTPS, Secure and HttpOnly.",
                )
            };
            let invalid = !secure
                || ctx.scheme == Some(Scheme::Http)
                || (host && (domain.is_some() || path != Some(Some("/"))))
                || (http && !host && !http_only);
            if invalid || ctx.scheme.is_none() {
                out.push(report(
                    id,
                    if host || prefixed { High } else { Low },
                    if invalid {
                        Violation
                    } else {
                        Unknown(ReasonCode::SchemeUnknown)
                    },
                    basis,
                    fix,
                ));
            }
            if host && http && !http_only {
                out.push(issue(
                    "prefix-http-violation",
                    Low,
                    "layered-cookies §4.1.3.4",
                    "Add HttpOnly.",
                ));
            }
        }
    } else {
        out.push(issue(
            "nameless-cookie",
            Low,
            "rfc6265bis-22 §5.6",
            "Provide a cookie name.",
        ));
        if cookie.metadata.nameless_prefix_spoof == Some(true) {
            out.push(predicted(issue(
                "nameless-prefix-spoof",
                High,
                "rfc6265bis-22 §5.7 step 22",
                "Use a named cookie.",
            )));
        }
    }
}

fn check_limits(
    cookie: &ParsedCookie,
    ctx: &DiagnosisContext,
    attrs: &[Attribute],
    out: &mut Vec<Finding>,
) {
    let report = |id, level, verdict, basis, fix| finding(cookie, id, level, verdict, basis, fix);
    let issue = |id, level, basis, fix| report(id, level, Violation, basis, fix);
    let lifetime = cookie.max_age_seconds.or_else(|| {
        Some(
            cookie
                .expires_unix_seconds?
                .saturating_sub(ctx.now_unix_seconds?),
        )
    });
    if lifetime.is_some_and(|n| n > 400 * 86400) {
        out.push(predicted(issue(
            "lifetime-exceeds-cap",
            Low,
            "rfc6265bis-22 §5.5",
            "Choose a lifetime of at most 400 days.",
        )));
    } else if lifetime.is_none() && cookie.expires_unix_seconds.is_some() {
        out.push(report(
            "lifetime-exceeds-cap",
            Low,
            Unknown(ReasonCode::TimeUnknown),
            "rfc6265bis-22 §5.5",
            "Supply observation time.",
        ));
    }
    if attrs.contains(&Attribute::ExpiresUnixSeconds(None)) {
        out.push(issue(
            "expires-unparseable",
            Low,
            "rfc6265bis-22 §5.6.1",
            "Use a valid UTC cookie date.",
        ));
    }
    if cookie.oversized_pair {
        out.push(predicted(issue(
            "size-exceeds-limit",
            Medium,
            "rfc6265bis-22 §5.6",
            "Limit name and value to 4096 octets combined.",
        )));
    }
    if cookie.oversized_attributes > 0 {
        out.push(issue(
            "attribute-too-long",
            Low,
            "rfc6265bis-22 §5.6",
            "Limit each attribute value to 1024 octets.",
        ));
    }
}

/// Compare fields from a single response. Only compare complete, same-partition keys.
pub fn diagnose_response_scopes(cookies: &[ParsedCookie]) -> Vec<Finding> {
    indexed_response_scopes(cookies)
        .into_iter()
        .map(|(_, finding)| finding)
        .collect()
}

/// Pair each scope finding with the zero-based index of the triggering field.
pub fn indexed_response_scopes(cookies: &[ParsedCookie]) -> Vec<(usize, Finding)> {
    let mut seen = std::collections::BTreeSet::new();
    let mut groups = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for (index, cookie) in cookies.iter().enumerate() {
        let Some(key) = &cookie.key else { continue };
        if !seen.insert(key) {
            out.push((
                index,
                finding(
                    cookie,
                    "duplicate-in-response",
                    Low,
                    Violation,
                    "rfc6265bis-22 §5.7 step 23",
                    "Issue once per scope.",
                ),
            ));
        } else if !groups.insert((&key.name, &key.partition)) {
            out.push((
                index,
                finding(
                    cookie,
                    "scope-collision",
                    Medium,
                    Violation,
                    "rfc6265bis-22 §8.6",
                    "Check overlapping scopes for the same name.",
                ),
            ));
        }
    }
    out
}

/// Report forbidden control characters even when the parser rejects the field.
/// The caller supplies the field value without the trailing HTTP line ending.
pub fn diagnose_syntax(input: &str) -> Option<Finding> {
    input
        .bytes()
        .any(|b| b.is_ascii_control() && b != b'\t')
        .then_some(Finding {
            rule_id: "control-character",
            source: FindingSource::General,
            verdict: Violation,
            severity: Medium,
            claim: Claim::Observed,
            evidence: EvidenceKind::Issued,
            name: None,
            key: None,
            basis: "rfc6265bis-22 §5.6 step 1",
            browser_dependence: None,
            fix: Some("Remove control characters from the field."),
        })
}
