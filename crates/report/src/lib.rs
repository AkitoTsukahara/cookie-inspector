#![doc = include_str!("../README.md")]
use cookie_inspector_core::{
    Attributes, Change, Comparison, EvidenceLevel, Group, Inventory, Lifetime, Partition, Purpose,
    SCHEMA_VERSION, Source, Verdict,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt::Write;

fn source(s: &Source) -> Value {
    json!({"name":s.name.as_str(),"version":s.version.as_str()})
}

fn purpose(p: Purpose) -> &'static str {
    match p {
        Purpose::Session => "session",
        Purpose::AuthRefresh => "auth-refresh",
        Purpose::CsrfToken => "csrf-token",
        Purpose::Analytics => "analytics",
        Purpose::Preference => "preference",
        Purpose::ThirdPartyEmbed => "third-party-embed",
        Purpose::Other => "other",
    }
}

fn group(g: &Group) -> Value {
    let k = &g.key;
    let (level, browser) = match &g.evidence {
        EvidenceLevel::Static => ("static", None),
        EvidenceLevel::Issued => ("issued", None),
        EvidenceLevel::Stored(s) => ("stored", Some(source(s))),
        EvidenceLevel::Sent(s) => ("sent", Some(source(s))),
    };
    let partition = match &k.partition {
        Partition::Key(v) => Some(v.as_str()),
        Partition::Unpartitioned => None,
    };
    json!({"name":k.name.as_str(),"domain":k.domain.as_str(),"host_only":k.host_only,"path":k.path.as_str(),
        "partition_key":partition,"purpose":g.purpose.map(purpose),"location":g.location.as_ref().map(|l|l.as_str()),
        "source":source(&g.source),"evidence":level,"browser":browser})
}

fn attrs(a: Attributes) -> Value {
    let lifetime = match a.lifetime {
        Lifetime::Session => json!("session"),
        Lifetime::Unknown => Value::Null,
        Lifetime::Seconds(n) => json!(n),
    };
    json!({"secure":a.secure,"http_only":a.http_only,"same_site":format!("{:?}",a.same_site).to_ascii_lowercase(),
        "lifetime_seconds":lifetime,"deletion":a.deletion})
}

fn verdict(v: Verdict) -> &'static str {
    match v {
        Verdict::Ok => "ok",
        Verdict::Violation => "violation",
        Verdict::NotApplicable => "not_applicable",
        Verdict::Unknown(_) => "unknown",
    }
}

fn change(c: Change) -> &'static str {
    match c {
        Change::Added => "added",
        Change::Unobserved => "unobserved",
        Change::Weakened => "weakened",
        Change::Strengthened => "strengthened",
        Change::AttributeChanged => "attribute_changed",
        Change::NewViolation => "new_violation",
        Change::ContinuingViolation => "continuing_violation",
        Change::ResolvedViolation => "resolved_violation",
        Change::Unknown(_) => "unknown",
    }
}

/// Serialize only normalized, explicitly selected fields.
pub fn inventory_json(inv: &Inventory) -> Value {
    let entries: Vec<_> = inv
        .entries
        .iter()
        .map(|(g, e)| {
            let mut checks = Vec::new();
            for (id, results) in &e.checks {
                for (&v, count) in results {
                    let reason = if let Verdict::Unknown(r) = v {
                        Some(r.details().0)
                    } else {
                        None
                    };
                    checks.push(
                        json!({"rule":id,"verdict":verdict(v),"reason":reason,"count":count}),
                    );
                }
            }
            let variants: Vec<_> = e.variants.iter().map(|a| a.map(attrs)).collect();
            json!({"group":group(g),"count":e.count,"variants":variants,"checks":checks})
        })
        .collect();
    let unresolved:Vec<_>=inv.unresolved.iter().map(|(name,n)|json!({"name":name.as_ref().map(|v|v.as_str()),"count":n,"reason":"key_incomplete"})).collect();
    json!({"schema_version":SCHEMA_VERSION,"scope":inv.scope.as_str(),"policy_version":inv.policy_version,
        "entries":entries,"unresolved":unresolved})
}

pub fn comparison_json(diff: &Comparison) -> Value {
    let blockers: Vec<_> = diff.blockers.iter().map(|r| r.details().0).collect();
    let mut entries = Vec::new();
    for (g, deltas) in &diff.changes {
        for d in deltas {
            let reason = if let Change::Unknown(r) = d.change {
                Some(r.details().0)
            } else {
                None
            };
            entries.push(json!({"group":group(g),"change":change(d.change),"subject":d.subject,"reason":reason}));
        }
    }
    json!({"schema_version":SCHEMA_VERSION,"blockers":blockers,"changes":entries,
        "before":{"scope":diff.scopes[0].as_str(),"policy_version":diff.policy_versions[0]},
        "after":{"scope":diff.scopes[1].as_str(),"policy_version":diff.policy_versions[1]}})
}

fn heading(g: &Group) -> String {
    let fields = group(g);
    format!(
        "{} {}{} host_only={} partition={} purpose={} location={} evidence={} source={} browser={}",
        g.key.name.as_str(),
        g.key.domain.as_str(),
        g.key.path.as_str(),
        g.key.host_only,
        fields["partition_key"],
        fields["purpose"],
        fields["location"],
        fields["evidence"],
        fields["source"],
        fields["browser"]
    )
}

pub fn inventory_text(inv: &Inventory) -> String {
    let mut out = format!(
        "scope={} policy_version={}\n",
        inv.scope.as_str(),
        json!(inv.policy_version)
    );
    for (g, e) in &inv.entries {
        writeln!(out, "{} count={}", heading(g), e.count).unwrap();
        for a in &e.variants {
            writeln!(out, "  attributes {}", a.map(attrs).unwrap_or(Value::Null)).unwrap();
        }
        for (rule, checks) in &e.checks {
            for (&v, n) in checks {
                write!(out, "  {rule} {} count={n}", verdict(v)).unwrap();
                if let Verdict::Unknown(r) = v {
                    write!(out, " {}", r.details().0).unwrap();
                }
                out.push('\n');
            }
        }
    }
    for (name, n) in &inv.unresolved {
        writeln!(
            out,
            "{} unknown key_incomplete count={n}",
            name.as_ref().map_or("(nameless)", |v| v.as_str())
        )
        .unwrap();
    }
    out
}

pub fn comparison_text(diff: &Comparison) -> String {
    let mut out = format!(
        "scope={} -> {} policy_version={} -> {}\n",
        diff.scopes[0].as_str(),
        diff.scopes[1].as_str(),
        json!(diff.policy_versions[0]),
        json!(diff.policy_versions[1])
    );
    for r in &diff.blockers {
        writeln!(out, "unknown {}", r.details().0).unwrap();
    }
    for (g, deltas) in &diff.changes {
        writeln!(out, "{}", heading(g)).unwrap();
        for d in deltas {
            write!(out, "  {}", change(d.change)).unwrap();
            if let Some(id) = d.subject {
                write!(out, " {id}").unwrap();
            }
            if let Change::Unknown(r) = d.change {
                write!(out, " {}", r.details().0).unwrap();
            }
            out.push('\n');
        }
    }
    if diff.blockers.is_empty() && diff.changes.is_empty() {
        out.push_str("No changes observed.\n");
    }
    out
}

/// Produce a review-only TOML draft. Never infer purpose or turn a literal
/// cookie name containing '*' into a wildcard policy.
pub fn policy_draft(inv: &Inventory) -> String {
    let mut out = String::from(
        "# Review each name, origin and requirement before use.\nversion = 1\ndefault_mode = \"report-only\"\n",
    );
    let names: BTreeSet<_> = inv
        .entries
        .keys()
        .map(|g| g.key.name.as_str())
        .chain(inv.unresolved.keys().flatten().map(|n| n.as_str()))
        .collect();
    for name in names {
        if name.contains('*') {
            writeln!(out, "# Manual literal match required for {}", json!(name)).unwrap();
            continue;
        }
        writeln!(
            out,
            "\n[[cookie]]\nmatch = {}\npurpose = \"TODO\"",
            json!(name)
        )
        .unwrap();
    }
    out
}

/// Render one expected key's flow. Keep unbound browser evidence separate,
/// including rejected fields with no parsed name. Indices refer to input order.
pub fn lifecycle_json(
    events: &[cookie_inspector_core::LifecycleEvent],
    target: &cookie_inspector_core::CookieKey,
    purpose: Option<Purpose>,
    coverage: cookie_inspector_core::Coverage,
) -> Value {
    use cookie_inspector_core::{
        EvidenceKind, FlowKind::*, SendOutcome, StorageOutcome, inspect_lifecycle,
    };
    let records: Vec<_> = inspect_lifecycle(events, target, purpose, coverage)
        .into_iter()
        .map(|r| {
            let kind = match r.kind {
                Issued => "issued",
                Reissued => "reissued",
                RepeatedInStage => "repeated_in_stage",
                Weakened(_) => "weakened",
                DeletionIssued => "deletion_issued",
                DeletionWithoutIssue => "deletion_without_issue",
                PossibleDeletionScopeMismatch => "possible_deletion_scope_mismatch",
                LoginIssueUnobserved => "login_issue_unobserved",
                LogoutDeletionUnobserved => "logout_deletion_unobserved",
                StorageBlocked(_) => "storage_blocked",
                SendExcluded(_) => "send_excluded",
                Unknown(_) => "unknown",
            };
            let mut item = json!({"index":r.index,"kind":kind});
            match r.kind {
                Unknown(reason) => item["reason"] = json!(reason.details().0),
                Weakened(fields) => item["attributes"] = json!(fields),
                StorageBlocked(reasons) | SendExcluded(reasons) => {
                    item["reasons"] =
                        json!(reasons.iter().map(|v| format!("{v:?}")).collect::<Vec<_>>());
                }
                _ => {}
            }
            item
        })
        .collect();
    let unresolved: Vec<_> = events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| {
            let obs = &event.observation;
            if obs.key.is_some() {
                return None;
            }
            let (evidence, outcome, reasons) = match &obs.evidence {
                EvidenceKind::Stored { outcome, .. } => match outcome {
                    StorageOutcome::Accepted => ("stored", "accepted", &[][..]),
                    StorageOutcome::Blocked(r) => ("stored", "blocked", r.as_slice()),
                },
                EvidenceKind::Sent { outcome, .. } => match outcome {
                    SendOutcome::Included => ("sent", "included", &[][..]),
                    SendOutcome::Excluded(r) => ("sent", "excluded", r.as_slice()),
                },
                _ => return None,
            };
            let codes: Vec<_> = reasons.iter().map(|v| format!("{v:?}")).collect();
            Some(
                json!({"index":index,"evidence":evidence,"reason":"key_incomplete",
                "outcome":outcome,"reasons":codes}),
            )
        })
        .collect();
    json!({"schema_version":SCHEMA_VERSION,"records":records,"unresolved":unresolved})
}
