use crate::*;

/// One field. Cross-field scope checks require the entire response.
#[derive(Debug)]
#[non_exhaustive]
pub struct Assessment {
    pub general: IssuedEvaluation,
    pub policy: Option<PolicyResult>,
    /// Missing prerequisites for correlating and assessing this observation.
    pub unknown: Vec<ReasonCode>,
}

impl Assessment {
    pub fn purpose(&self) -> Option<Purpose> {
        self.policy.as_ref().and_then(|r| r.purpose)
    }
    pub fn checks(&self) -> Vec<(&'static str, Verdict)> {
        let mut checks = self.general.checks.clone();
        if let Some(r) = &self.policy {
            checks.extend(r.passed.iter().map(|check| (check.id(), Verdict::Ok)));
            checks.extend(r.findings.iter().map(|f| (f.rule_id, f.verdict)));
            checks.extend(
                r.suppressed
                    .iter()
                    .map(|e| (e.check.id(), Verdict::Violation)),
            );
        }
        checks
    }
    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.general
            .findings
            .iter()
            .chain(self.policy.iter().flat_map(|r| &r.findings))
    }
}

impl Observation {
    /// Supply the original parse only. Never reconstruct sizes or expiry from CDP.
    pub fn assess(
        &self,
        parsed: Option<&ParsedCookie>,
        policy: Option<&Policy>,
        suffix: impl Fn(&str) -> Option<bool>,
    ) -> Result<Assessment, CoreError> {
        let mut unknown = Vec::new();
        if self.key.is_none() {
            unknown.push(ReasonCode::KeyIncomplete)
        }
        if self.cookie.attributes.is_none()
            || !matches!(self.evidence, EvidenceKind::Static | EvidenceKind::Issued)
        {
            unknown.push(ReasonCode::AttributesUnknown);
        } else if parsed.is_none() {
            unknown.push(ReasonCode::CheckIncomplete)
        }
        if self.cookie.attributes.is_none()
            || parsed.is_none()
            || !matches!(self.evidence, EvidenceKind::Static | EvidenceKind::Issued)
        {
            return Ok(Assessment {
                unknown,
                general: IssuedEvaluation {
                    findings: vec![],
                    checks: vec![],
                },
                policy: None,
            });
        }
        let c = parsed.ok_or(CoreError::InvalidMetadata)?;
        if c.metadata != self.cookie
            || c.key != self.key
            || !c.consistent_with_response(
                self.context.host.as_ref().map(Label::as_str),
                self.observed_at_unix_seconds,
            )
        {
            return Err(CoreError::InvalidMetadata);
        }
        let ctx = &self.context;
        let origin = ctx
            .scheme
            .zip(ctx.host.clone())
            .zip(ctx.port)
            .map(|((scheme, host), port)| Origin { scheme, host, port });
        let mut policy = policy
            .map(|p| {
                p.evaluate_issued(
                    c,
                    &PolicyContext {
                        origin: origin.as_ref(),
                        location: ctx.location.as_ref(),
                        now_unix_seconds: self.observed_at_unix_seconds,
                    },
                )
            })
            .transpose()?;
        let mut general = evaluate_issued(
            c,
            &DiagnosisContext {
                host: ctx.host.as_ref().map(Label::as_str),
                scheme: ctx.scheme,
                purpose: policy.as_ref().and_then(|r| r.purpose),
                now_unix_seconds: self.observed_at_unix_seconds,
            },
            suffix,
        );
        if self.evidence == EvidenceKind::Static {
            for f in general
                .findings
                .iter_mut()
                .chain(policy.iter_mut().flat_map(|p| &mut p.findings))
            {
                f.evidence = EvidenceKind::Static;
                if f.claim == Claim::Observed {
                    f.claim = Claim::Static
                }
            }
        }
        Ok(Assessment {
            unknown,
            general,
            policy,
        })
    }
}
