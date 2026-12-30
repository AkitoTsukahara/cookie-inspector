use super::Analysis;
use cookie_inspector_core::*;
use cookie_inspector_report::inventory_json;
use serde_json::{Value, json};
use std::fmt::Write;

impl Analysis {
    pub fn failed(&self, threshold: Option<Severity>, unknown: bool) -> bool {
        self.rows.iter().any(|r| {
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
                json!({"field_index":r.field_index,"exception_status":r.exception_status,
                "rule":f.rule_id,"name":f.name.as_ref().map(Label::as_str),
                "source":if f.source==FindingSource::General{"general"}else{"policy"},
                "severity":format!("{:?}",f.severity).to_ascii_lowercase(),"verdict":verdict,
                "claim":if f.claim==Claim::Predicted{"predicted"}else{"observed"},
                "reason":reason.map(|r|r.0),"needs":reason.map(|r|r.1),"basis":f.basis,"fix":f.fix,
                "suppressed":r.suppressed,"inactive_exception":r.inactive_exception})
            })
            .collect();
        json!({"schema_version":SCHEMA_VERSION,"evidence":if self.issued{"issued"}else{"static"},
            "cookies":self.cookies,"findings":findings,"unknown_count":self.unknown_count(),"inventory":inventory_json(&self.inventory)})
    }
    pub fn text(&self) -> String {
        let mut output = format!(
            "{} UNKNOWN={}\n",
            if self.issued { "issued" } else { "static" },
            self.unknown_count()
        );
        for r in &self.rows {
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
        let results:Vec<_>=self.rows.iter().map(|r|{
            let f=&r.finding;
            let level=match (f.verdict,f.severity){
                (Verdict::Violation,Severity::High|Severity::Critical)=>"error",
                (Verdict::Violation,_)=>"warning",_=>"note",
            };
            json!({"ruleId":f.rule_id,"level":if r.suppressed{"none"}else{level},
                "message":{"text":format!("{}: {:?}. {}",f.rule_id,f.verdict,f.fix.unwrap_or(""))},
                "properties":{"basis":f.basis,"reportOnly":f.source!=FindingSource::General,"suppressed":r.suppressed}})
        }).collect();
        json!({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"cookie-inspector"}},"results":results,
            "properties":{"unknownCount":self.unknown_count(),"evidence":if self.issued{"issued"}else{"static"}}}]})
    }
}
