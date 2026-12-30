use super::Analysis;
use cookie_inspector_core::*;
use cookie_inspector_report::inventory_json;
use serde_json::{Value, json};
use std::fmt::Write;

fn claim(c: Claim) -> &'static str {
    match c {
        Claim::Static => "static",
        Claim::Observed => "observed",
        Claim::Predicted => "predicted",
    }
}

impl Analysis {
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
                let (verdict, reason) = match f.verdict {
                    Verdict::Ok => ("ok", None),
                    Verdict::Violation => ("violation", None),
                    Verdict::NotApplicable => ("not_applicable", None),
                    Verdict::Unknown(reason) => ("unknown", Some(reason.details())),
                };
                json!({"field_index":r.field_index,"line":self.lines.get(r.field_index-1),"exception_status":r.exception_status,
                "rule":f.rule_id,"name":f.name.as_ref().map(Label::as_str),
                "source":if f.source==FindingSource::General{"general"}else{"policy"},
                "severity":match f.severity { Severity::Info=>"info", Severity::Low=>"low", Severity::Medium=>"medium", Severity::High=>"high", Severity::Critical=>"critical" },"verdict":verdict,
                "claim":claim(f.claim),
                "reason":reason.map(|r|r.0),"needs":reason.map(|r|r.1),"basis":f.basis,"fix":f.fix,
                "suppressed":r.suppressed,"inactive_exception":r.inactive_exception})
            })
            .collect();
        let mut cookies = vec![None; self.cookies.len() + self.rejected];
        for (&i, cookie) in self.positions.iter().zip(&self.cookies) {
            cookies[i] = Some(cookie);
        }
        json!({"schema_version":SCHEMA_VERSION,"complete":self.rejected==0,"rejected_count":self.rejected,
            "reference_time":self.now,"time_source":self.time_source,"evidence":if self.issued{"issued"}else{"static"},
            "cookies":cookies,"findings":findings,"unknown_count":self.unknown_count(),"inventory":inventory_json(&self.inventory)})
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
        for r in &self.rows {
            if let Some(line) = self.lines.get(r.field_index - 1) {
                write!(output, "line {line} ").unwrap();
            } else {
                write!(output, "field {} ", r.field_index).unwrap();
            }
            let f = &r.finding;
            write!(
                output,
                "{} {} {:?} {:?} {:?} {:?}",
                f.name.as_ref().map_or("-", Label::as_str),
                f.rule_id,
                f.source,
                f.severity,
                f.claim,
                f.verdict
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
            let level=match (f.verdict,f.severity){
                (Verdict::Violation,Severity::High|Severity::Critical)=>"error",
                (Verdict::Violation,_)=>"warning",_=>"note",
            };
            let mut result=json!({"ruleId":f.rule_id,"level":level,
                "message":{"text":format!("{}: {:?}. {}",f.rule_id,f.verdict,f.fix.unwrap_or(""))},
                "properties":{"claim":claim(f.claim),"basis":f.basis,"fieldIndex":r.field_index,"reportOnly":f.source!=FindingSource::General,"suppressed":r.suppressed}});
            if r.suppressed {
                result["suppressions"]=json!([{"kind":"external","status":"accepted"}]);
            }
            if let Some((uri,lines))=source
                && let Some(&line)=lines.get(r.field_index.saturating_sub(1))
                && line>0 {
                result["locations"]=json!([{"physicalLocation":{"artifactLocation":{"uri":uri},"region":{"startLine":line}}}]);
            }
            result
        }).collect();
        let rules: Vec<_> = ids.into_iter().map(|id| json!({"id":id})).collect();
        json!({"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"cookie-inspector","version":env!("CARGO_PKG_VERSION"),"rules":rules}},"results":results,
            "properties":{"complete":self.rejected==0,"rejectedCount":self.rejected,"timeSource":self.time_source,"unknownCount":self.unknown_count(),"evidence":if self.issued{"issued"}else{"static"}}}]})
    }
}
