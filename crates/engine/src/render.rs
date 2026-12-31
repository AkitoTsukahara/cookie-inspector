use super::Analysis;
use cookie_inspector_core::*;
use cookie_inspector_report::{
    Outcome, claim_text, finding_json, inventory_json, project_finding, sarif_result,
    severity_text, verdict_text,
};
use serde_json::{Value, json};
use std::fmt::Write;

impl Analysis {
    /// Count affected field/subject pairs once, preserving every row and origin.
    pub fn violation_count(&self) -> usize {
        self.rows
            .iter()
            .filter(|r| !r.suppressed && r.finding.verdict == Verdict::Violation)
            .map(|r| {
                let id = r.finding.rule_id;
                (r.field_index, rule(id).map_or(id, |d| d.subject))
            })
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }
    pub fn failed(&self, threshold: Option<Severity>, unknown: bool) -> bool {
        (unknown && self.rejected > 0)
            || self.rows.iter().any(|r| {
                let f = &r.finding;
                !r.suppressed
                    && f.source == FindingSource::General
                    && match f.verdict {
                        Verdict::Unknown(_) => unknown,
                        Verdict::Violation => threshold.is_some_and(|t| f.severity >= t),
                        _ => false,
                    }
            })
    }
    fn unknown_count(&self) -> usize {
        self.rows
            .iter()
            .filter(|r| matches!(r.finding.verdict, Verdict::Unknown(_)))
            .count()
    }
    pub fn json(&self) -> Value {
        let findings: Vec<_> = self
            .rows
            .iter()
            .map(|r| {
                let f = &r.finding;
                let mut row = finding_json(f, r.suppressed);
                row["field_index"] = json!(r.field_index);
                row["line"] = json!(self.lines.get(r.field_index - 1));
                row["exception_status"] = json!(r.exception_status);
                row["name"] = json!(f.name.as_ref().map(Label::as_str));
                row["inactive_exception"] = json!(r.inactive_exception);
                row
            })
            .collect();
        let mut cookies = vec![None; self.cookies.len() + self.rejected];
        for (&i, cookie) in self.positions.iter().zip(&self.cookies) {
            cookies[i] = Some(cookie);
        }
        json!({"schema_version":SCHEMA_VERSION,"complete":self.rejected==0,"rejected_count":self.rejected,
            "reference_time":self.now,"time_source":self.time_source,"evidence":if self.issued{"issued"}else{"static"},
            "violation_count":self.violation_count(),"suppressions":self.suppressions,"cookies":cookies,"findings":findings,"unknown_count":self.unknown_count(),"inventory":inventory_json(&self.inventory)})
    }
    pub fn text(&self) -> String {
        let mut output = format!(
            "{} UNKNOWN={}\n",
            if self.issued { "issued" } else { "static" },
            self.unknown_count()
        );
        writeln!(
            output,
            "time_source={} reference_time={} rejected={}",
            self.time_source,
            self.now.map_or_else(|| "unknown".into(), |n| n.to_string()),
            self.rejected
        )
        .unwrap();
        for (i, status) in self.suppressions.iter().enumerate() {
            writeln!(
                output,
                "suppression {} {} {} matches={}",
                i + 1,
                status.rule,
                status.status,
                status.matches
            )
            .unwrap();
        }
        for r in &self.rows {
            if let Some(line) = self.lines.get(r.field_index - 1) {
                write!(output, "line {line} ").unwrap();
            } else {
                write!(output, "field {} ", r.field_index).unwrap();
            }
            let f = &r.finding;
            write!(
                output,
                "{} {} {} {} {} {}",
                f.name.as_ref().map_or("-", Label::as_str),
                f.rule_id,
                match f.source {
                    FindingSource::General => "General".to_string(),
                    FindingSource::Policy { version } => format!("Policy {{ version: {version} }}"),
                },
                severity_text(f.severity),
                claim_text(f.claim),
                match project_finding(f, r.suppressed).outcome {
                    Outcome::Note => "Note".to_string(),
                    _ => verdict_text(f.verdict),
                }
            )
            .unwrap();
            if let Verdict::Unknown(code) = f.verdict {
                let (reason, needs) = code.details();
                write!(output, " {reason} ({needs})").unwrap();
            }
            if r.suppressed {
                output.push_str(" suppressed");
            }
            if r.inactive_exception {
                output.push_str(" inactive-exception");
            }
            writeln!(output, " [{}] {}", f.basis, f.fix.unwrap_or("")).unwrap();
        }
        output
    }

    pub fn sarif(&self) -> Value {
        self.render_sarif(None)
    }

    /// Keep only a URI-safe basename. Never embed full paths or source snippets.
    pub fn sarif_for_file(&self, path: &str, lines: &[usize]) -> Value {
        let name = path
            .rsplit(['/', '\\'])
            .next()
            .filter(|s| !matches!(*s, "" | "." | ".."))
            .filter(|s| {
                s.bytes()
                    .all(|v| v.is_ascii_alphanumeric() || b"-_.".contains(&v))
            })
            .unwrap_or("input.txt");
        self.render_sarif(Some((name, lines)))
    }

    fn render_sarif(&self, source: Option<(&str, &[usize])>) -> Value {
        let mut ids = std::collections::BTreeSet::new();
        let results:Vec<_>=self.rows.iter().map(|r|{
            let f=&r.finding;
            ids.insert(f.rule_id);
            let mut result=sarif_result(f,r.suppressed);
            result["properties"]["fieldIndex"]=json!(r.field_index);
            if let Some((uri,lines))=source
                && let Some(&line)=lines.get(r.field_index.saturating_sub(1))
                && line>0 {
                result["locations"]=json!([{"physicalLocation":{"artifactLocation":{"uri":uri},"region":{"startLine":line}}}]);
            }
            result
        }).collect();
        let rules: Vec<_> = ids
            .into_iter()
            .map(|id| json!({"id":id,"shortDescription":{"text":rule(id).map_or(id,|d|d.basis)}}))
            .collect();
        json!({"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"cookie-inspector","version":env!("CARGO_PKG_VERSION"),"rules":rules}},"results":results,
            "properties":{"suppressionStatus":self.suppressions,"complete":self.rejected==0,"rejectedCount":self.rejected,"timeSource":self.time_source,"unknownCount":self.unknown_count(),"evidence":if self.issued{"issued"}else{"static"}}}]})
    }
}
