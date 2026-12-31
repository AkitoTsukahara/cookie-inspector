use crate::{
    Attribute, Claim, EvidenceKind, Finding, FindingSource, ParsedCookie, Purpose, ReasonCode,
    SameSite, Scheme, Severity, Verdict,
};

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
    verdict: Verdict,
    fix: &'static str,
) -> Finding {
    let rule = crate::rule(rule_id).expect("registered rule");
    Finding {
        rule_id,
        source: FindingSource::General,
        verdict,
        severity: rule.severity,
        claim: Claim::Observed,
        evidence: EvidenceKind::Issued,
        name: cookie.metadata.name.clone(),
        key: cookie.key.clone(),
        basis: rule.basis,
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
#[derive(Debug)]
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
        check_scope(
            cookie,
            ctx,
            attrs,
            &mut findings,
            &mut checks,
            is_public_suffix,
        );
        check_limits(cookie, ctx, attrs, &mut findings, &mut checks);
    } else {
        findings.push(finding(
            cookie,
            "attributes-unknown",
            Unknown(ReasonCode::AttributesUnknown),
            "Observe the response attributes.",
        ));
    }
    // Deletions can still be rejected for prefix, partition, scope, size
    // or SameSite=None constraints. Missing protection flags are irrelevant.
    if cookie.metadata.is_deletion == Some(true) {
        for rule in crate::RULES
            .iter()
            .filter(|r| r.issue_only && !r.id.starts_with("policy-"))
        {
            findings.retain(|f| f.rule_id != rule.id);
            checks.retain(|(id, _)| *id != rule.id);
            checks.push((rule.id, Verdict::NotApplicable));
        }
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

fn local_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host.eq_ignore_ascii_case("localhost")
        || host.to_ascii_lowercase().ends_with(".localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn check_flags(
    cookie: &ParsedCookie,
    ctx: &DiagnosisContext,
    attrs: &[Attribute],
    out: &mut Vec<Finding>,
    checks: &mut Vec<(&'static str, Verdict)>,
) {
    let report = |id, verdict, fix| finding(cookie, id, verdict, fix);
    let issue = |id, fix| report(id, Violation, fix);
    let secure = attrs.contains(&Attribute::Secure);
    let http_only = attrs.contains(&Attribute::HttpOnly);
    let sensitive = matches!(ctx.purpose, Some(Purpose::Session | Purpose::AuthRefresh));
    if secure && ctx.scheme == Some(Scheme::Http) {
        let verdict = if ctx.host.is_none_or(local_host) {
            Unknown(ReasonCode::BrowserBehaviorUnverified)
        } else {
            Violation
        };
        out.push(predicted(report(
            "secure-over-http",
            verdict,
            "Use HTTPS and verify storage and delivery in the target browser.",
        )));
    }
    match ctx.scheme {
        Some(Scheme::Http) => out.push(issue("issued-over-insecure", "Issue over HTTPS.")),
        Some(Scheme::Https) if !secure => {
            out.push(issue("secure-missing", "Set Secure over HTTPS."))
        }
        None if !secure => out.push(report(
            "secure-missing",
            Unknown(ReasonCode::SchemeUnknown),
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
            if sensitive {
                Violation
            } else {
                Unknown(ReasonCode::PurposeUndeclared)
            },
            "Use HttpOnly when scripts do not need access.",
        ));
    }
    if sensitive {
        for f in out
            .iter_mut()
            .filter(|f| f.rule_id == "secure-missing" && f.verdict == Violation)
        {
            f.severity = Severity::High;
        }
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
            "Choose SameSite explicitly after checking cross-site flows.",
        ));
    }
    if attrs.contains(&Attribute::SameSite(None)) {
        out.push(issue("samesite-invalid", "Use Strict, Lax or None."));
    }
    if matches!(same_site, Some(Some(_))) && !attrs.contains(&Attribute::SameSite(None)) {
        checks.push(("samesite-invalid", Verdict::Ok));
    }
    if same_site == Some(Some(SameSite::None)) {
        out.push(report(
            "samesite-none",
            Verdict::NotApplicable,
            "Confirm cross-site access is intended.",
        ));
        if secure {
            checks.push(("samesite-none-insecure", Verdict::Ok));
        } else {
            out.push(predicted(issue(
                "samesite-none-insecure",
                "Set Secure for SameSite=None.",
            )));
        }
    }
    if attrs.contains(&Attribute::Partitioned) && secure {
        checks.push(("partitioned-insecure", Verdict::Ok));
    } else if attrs.contains(&Attribute::Partitioned) {
        out.push(issue("partitioned-insecure", "Set Secure for Partitioned."));
    }
}

fn check_scope(
    cookie: &ParsedCookie,
    ctx: &DiagnosisContext,
    attrs: &[Attribute],
    out: &mut Vec<Finding>,
    checks: &mut Vec<(&'static str, Verdict)>,
    is_public_suffix: impl Fn(&str) -> Option<bool>,
) {
    let report = |id, verdict, fix| finding(cookie, id, verdict, fix);
    let issue = |id, fix| report(id, Violation, fix);
    let secure = attrs.contains(&Attribute::Secure);
    let http_only = attrs.contains(&Attribute::HttpOnly);
    let sensitive = matches!(ctx.purpose, Some(Purpose::Session | Purpose::AuthRefresh));
    let domains: Vec<_> = attrs
        .iter()
        .filter(|a| matches!(a, Attribute::Domain(_) | Attribute::EmptyDomain))
        .collect();
    let domain = match domains.last() {
        Some(Attribute::Domain(v)) => Some(v.as_ref()),
        _ => None,
    };
    if attrs.contains(&Attribute::EmptyDomain) {
        out.push(report(
            "domain-empty",
            Verdict::NotApplicable,
            "Omit empty Domain. The last empty Domain selects host-only scope.",
        ));
    }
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
            "Omit Domain unless sharing is required.",
        ));
    }
    if domain.is_none() {
        for id in [
            "domain-mismatch",
            "domain-broad",
            "domain-public-suffix",
            "domain-present",
        ] {
            checks.push((id, Verdict::NotApplicable));
        }
    }
    if attrs.contains(&Attribute::Domain(None)) {
        out.push(issue(
            "domain-invalid",
            "Check for malformed or non-ASCII Domain attributes.",
        ));
    } else {
        checks.push((
            "domain-invalid",
            if domain.is_some() {
                Verdict::Ok
            } else {
                Verdict::NotApplicable
            },
        ));
    }
    if domains.len() > 1 {
        out.push(issue(
            "domain-duplicate",
            "Issue a single Domain attribute.",
        ));
    } else {
        checks.push((
            "domain-duplicate",
            if domains.is_empty() {
                Verdict::NotApplicable
            } else {
                Verdict::Ok
            },
        ));
    }
    if let Some(d) = domain {
        match (ctx.host, d) {
            (Some(host), Some(d)) => {
                let host = host.to_ascii_lowercase();
                let d = d.as_str();
                let exact = host == d;
                let ip = host.parse::<std::net::IpAddr>().is_ok() || crate::ipv6_literal(&host);
                let parent = !ip && host.strip_suffix(d).is_some_and(|s| s.ends_with('.'));
                if exact || parent {
                    checks.push(("domain-mismatch", Verdict::Ok));
                }
                if exact {
                    checks.push(("domain-broad", Verdict::Ok));
                }
                if !exact && !parent {
                    out.push(predicted(issue(
                        "domain-mismatch",
                        "Use a domain matching the issuing host.",
                    )));
                } else if !ip {
                    let suffix = is_public_suffix(d);
                    match suffix {
                        Some(true) => out.push(predicted(report(
                            "domain-public-suffix",
                            if exact {
                                Verdict::NotApplicable
                            } else {
                                Violation
                            },
                            "Omit Domain. At the suffix host the cookie may become host-only.",
                        ))),
                        None => out.push(predicted(report(
                            "domain-public-suffix",
                            Unknown(ReasonCode::PslUnavailable),
                            "Supply public suffix data.",
                        ))),
                        Some(false) => checks.push(("domain-public-suffix", Verdict::Ok)),
                    }
                    if parent && suffix != Some(true) {
                        let mut f = issue("domain-broad", "Limit the domain to the issuing host.");
                        if sensitive {
                            f.severity = Severity::Medium;
                        }
                        out.push(f);
                    }
                }
            }
            _ => out.push(report(
                "domain-mismatch",
                Unknown(ReasonCode::KeyIncomplete),
                "Supply a normalized Domain and host.",
            )),
        }
    }
    if sensitive && matches!(path,Some(Some(p)) if p!="/") {
        out.push(report(
            "path-not-boundary",
            Verdict::NotApplicable,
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
                "Use canonical prefix capitalization.",
            ));
        } else if host || http || prefixed {
            checks.push(("prefix-case-mismatch", Verdict::Ok));
        }
        if host || http || prefixed {
            let (id, fix) = if host {
                (
                    "prefix-host-violation",
                    "Use HTTPS, Secure, explicit Path=/ and omit Domain.",
                )
            } else if prefixed {
                ("prefix-secure-violation", "Use HTTPS and Secure.")
            } else {
                ("prefix-http-violation", "Use HTTPS, Secure and HttpOnly.")
            };
            let local_http = ctx.scheme == Some(Scheme::Http) && ctx.host.is_none_or(local_host);
            let invalid = !secure
                || (ctx.scheme == Some(Scheme::Http) && !local_http)
                || (host && (domain.is_some() || path != Some(Some("/"))))
                || (http && !host && !http_only);
            if invalid || ctx.scheme.is_none() || local_http {
                out.push(report(
                    id,
                    if invalid {
                        Violation
                    } else if local_http {
                        Unknown(ReasonCode::BrowserBehaviorUnverified)
                    } else {
                        Unknown(ReasonCode::SchemeUnknown)
                    },
                    fix,
                ));
            } else {
                checks.push((id, Verdict::Ok));
            }
            if host && http && http_only && secure && ctx.scheme == Some(Scheme::Https) {
                checks.push(("prefix-http-violation", Verdict::Ok));
            }
            if host && http && !http_only {
                out.push(issue("prefix-http-violation", "Add HttpOnly."));
            }
        }
    } else {
        out.push(issue("nameless-cookie", "Provide a cookie name."));
        if cookie.metadata.nameless_prefix_spoof == Some(true) {
            out.push(predicted(issue(
                "nameless-prefix-spoof",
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
    checks: &mut Vec<(&'static str, Verdict)>,
) {
    let report = |id, verdict, fix| finding(cookie, id, verdict, fix);
    let issue = |id, fix| report(id, Violation, fix);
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
            "Choose a lifetime of at most 400 days.",
        )));
    } else if lifetime.is_none() && cookie.expires_unix_seconds.is_some() {
        out.push(report(
            "lifetime-exceeds-cap",
            Unknown(ReasonCode::TimeUnknown),
            "Supply observation time.",
        ));
    } else if lifetime.is_some() {
        checks.push(("lifetime-exceeds-cap", Verdict::Ok));
    } else {
        checks.push(("lifetime-exceeds-cap", Verdict::NotApplicable));
    }
    if attrs.contains(&Attribute::ExpiresUnixSeconds(None)) {
        out.push(issue("expires-unparseable", "Use a valid UTC cookie date."));
    } else if cookie.expires_unix_seconds.is_some() {
        checks.push(("expires-unparseable", Verdict::Ok));
    } else {
        checks.push(("expires-unparseable", Verdict::NotApplicable));
    }
    if cookie.oversized_pair {
        out.push(predicted(issue(
            "size-exceeds-limit",
            "Limit name and value to 4096 octets combined.",
        )));
    } else {
        checks.push(("size-exceeds-limit", Verdict::Ok));
    }
    if cookie.oversized_attributes > 0 {
        out.push(issue(
            "attribute-too-long",
            "Limit each attribute value to 1024 octets.",
        ));
    } else {
        checks.push(("attribute-too-long", Verdict::Ok));
    }
}

/// Compare fields within a response. Unresolved same-name pairs cannot establish a collision.
pub fn diagnose_response_scopes(cookies: &[ParsedCookie]) -> Vec<Finding> {
    indexed_response_scopes(cookies)
        .into_iter()
        .map(|(_, finding)| finding)
        .collect()
}

/// Pair each scope finding with the zero-based index of the triggering field.
pub fn indexed_response_scopes(cookies: &[ParsedCookie]) -> Vec<(usize, Finding)> {
    let mut out = Vec::new();
    for (index, cookie) in cookies.iter().enumerate() {
        let Some(name) = &cookie.metadata.name else {
            continue;
        };
        let mut outcome = None;
        for other in &cookies[..index] {
            if other.metadata.name.as_ref() != Some(name) {
                continue;
            }
            match (&other.key, &cookie.key) {
                (Some(a), Some(b)) if a.partition != b.partition => continue,
                (Some(a), Some(b)) if a == b => {
                    outcome = Some(("duplicate-in-response", Violation, "Issue once per scope."));
                    break;
                }
                (Some(_), Some(_)) => {
                    match (other.metadata.is_deletion, cookie.metadata.is_deletion) {
                        (Some(true), Some(true)) => continue,
                        (Some(false), _) | (_, Some(false)) => {
                            outcome = Some((
                                "scope-collision",
                                Violation,
                                "Check overlapping scopes for the same name.",
                            ))
                        }
                        _ => {
                            outcome.get_or_insert((
                                "scope-collision",
                                Unknown(ReasonCode::TimeUnknown),
                                "Supply observation time.",
                            ));
                        }
                    }
                }
                _ => {
                    outcome.get_or_insert((
                        "scope-collision",
                        Unknown(ReasonCode::KeyIncomplete),
                        "Resolve both keys.",
                    ));
                }
            }
        }
        if let Some((id, v, fix)) = outcome {
            out.push((index, finding(cookie, id, v, fix)))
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
            severity: crate::rule("control-character").unwrap().severity,
            claim: Claim::Observed,
            evidence: EvidenceKind::Issued,
            name: None,
            key: None,
            basis: crate::rule("control-character").unwrap().basis,
            browser_dependence: None,
            fix: Some("Remove control characters from the field."),
        })
}
