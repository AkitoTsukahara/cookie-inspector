use crate::Severity;

/// Defaults before purpose-specific escalation and local overrides.
#[derive(Debug)]
#[non_exhaustive]
pub struct Rule {
    pub id: &'static str,
    pub severity: Severity,
    pub basis: &'static str,
    pub issue_only: bool,
    pub subject: &'static str,
}

macro_rules! entry {
    ($id:literal,$severity:ident,$basis:literal,$issue_only:literal,$subject:literal) => {
        Rule {
            id: $id,
            severity: Severity::$severity,
            basis: $basis,
            issue_only: $issue_only,
            subject: $subject,
        }
    };
}

#[rustfmt::skip]
pub const RULES: &[Rule] = &[
    entry!("attribute-too-long", Low, "rfc6265bis-22 §5.6", false, "attribute-too-long"),
    entry!("attributes-unknown", Info, "rfc6265bis-22 §5.6", false, "attributes-unknown"),
    entry!("control-character", Medium, "rfc6265bis-22 §5.6 step 1", false, "control-character"),
    entry!("domain-broad", Low, "rfc6265bis-22 §8.6", false, "domain-broad"),
    entry!("domain-duplicate", Low, "rfc6265bis-22 §4.1.1", false, "domain-duplicate"),
    entry!("domain-empty", Info, "rfc6265bis-22 §5.6.3, §5.7 step 10", false, "domain-empty"),
    entry!("domain-invalid", Medium, "rfc6265bis-22 §5.6.3", false, "domain-invalid"),
    entry!("domain-mismatch", Medium, "rfc6265bis-22 §5.7 step 10", false, "domain"),
    entry!("domain-present", Low, "OWASP Session Management", false, "domain-present"),
    entry!("domain-public-suffix", High, "rfc6265bis-22 §5.7 step 9", false, "domain-public-suffix"),
    entry!("duplicate-in-response", Low, "rfc6265bis-22 §5.7 step 23", false, "duplicate-in-response"),
    entry!("expires-unparseable", Low, "rfc6265bis-22 §5.6.1", false, "expires-unparseable"),
    entry!("httponly-missing", High, "ASVS 3.3.4", true, "httponly"),
    entry!("issued-over-insecure", Medium, "rfc6265bis-22 §8.6", false, "issued-over-insecure"),
    entry!("lifetime-exceeds-cap", Low, "rfc6265bis-22 §5.5", true, "lifetime"),
    entry!("nameless-cookie", Low, "rfc6265bis-22 §5.6", false, "nameless-cookie"),
    entry!("nameless-prefix-spoof", High, "rfc6265bis-22 §5.7 step 22", false, "nameless-prefix-spoof"),
    entry!("partitioned-insecure", Low, "MDN Set-Cookie (CHIPS extension)", false, "partitioned"),
    entry!("path-not-boundary", Info, "rfc6265bis-22 §8.5", false, "path-not-boundary"),
    entry!("policy-attributes", Medium, "Declared cookie policy", false, "attributes"),
    entry!("policy-domain", Medium, "Declared cookie policy", false, "domain"),
    entry!("policy-exception-expiry", Medium, "Declared cookie policy", false, "exception-expiry"),
    entry!("policy-host-only", Medium, "Declared cookie policy", false, "host-only"),
    entry!("policy-httponly", Medium, "Declared cookie policy", true, "httponly"),
    entry!("policy-lifetime", Medium, "Declared cookie policy", true, "lifetime"),
    entry!("policy-origin", Medium, "Declared cookie policy", false, "origin"),
    entry!("policy-partitioned", Medium, "Declared cookie policy", false, "partitioned"),
    entry!("policy-path", Medium, "Declared cookie policy", false, "path"),
    entry!("policy-prefix", Medium, "Declared cookie policy", false, "prefix"),
    entry!("policy-samesite", Medium, "Declared cookie policy", true, "samesite"),
    entry!("policy-secure", Medium, "Declared cookie policy", true, "secure"),
    entry!("prefix-case-mismatch", Medium, "rfc6265bis-22 §5.4", false, "prefix-case-mismatch"),
    entry!("prefix-host-violation", High, "rfc6265bis-22 §4.1.3.2", false, "prefix-host-violation"),
    entry!("prefix-http-violation", Low, "layered-cookies §4.1.3.3–4", false, "prefix-http-violation"),
    entry!("prefix-secure-violation", High, "rfc6265bis-22 §4.1.3.1", false, "prefix-secure-violation"),
    entry!("samesite-absent", Low, "OWASP Session Management", true, "samesite"),
    entry!("samesite-invalid", Medium, "rfc6265bis-22 §5.6.7", false, "samesite"),
    entry!("samesite-none", Info, "rfc6265bis-22 §8.8", true, "samesite-none"),
    entry!("samesite-none-insecure", High, "rfc6265bis-22 §5.7 step 19", false, "samesite-none-insecure"),
    entry!("scope-collision", Medium, "rfc6265bis-22 §8.6", false, "scope-collision"),
    entry!("secure-missing", Medium, "ASVS 3.3.1", true, "secure"),
    entry!("secure-over-http", Medium, "rfc6265bis-22 §5.7 step 13", false, "secure-over-http"),
    entry!("size-exceeds-limit", Medium, "rfc6265bis-22 §5.6", false, "size-exceeds-limit"),
    entry!("undeclared-cookie", Medium, "Declared cookie policy", false, "undeclared-cookie"),
    entry!("unparseable-field", Low, "Set-Cookie", false, "unparseable-field"),
];

pub fn rule(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id == id)
}
