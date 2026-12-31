//! One local request per file. Never echo source text, header values or names.
use cookie_inspector_core::{MAX_FIELD_BYTES, MAX_FIELDS, MAX_INPUT_BYTES};
use cookie_inspector_engine::{Batch, validate_located};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, Read};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    protocol: Option<u32>,
    fields: Vec<String>,
    policy: Option<String>,
}

fn evaluate(request: Request) -> Option<Value> {
    let structured = match request.protocol {
        None | Some(1) => false,
        Some(2 | 3) => true,
        _ => return None,
    };
    let detailed = request.protocol == Some(3);
    if request.fields.len() > MAX_FIELDS || request.fields.iter().any(|s| s.len() > MAX_FIELD_BYTES)
    {
        return Some(json!({"error":"input_limit"}));
    }
    let policy = match request.policy.as_deref().map(validate_located).transpose() {
        Ok(p) => p,
        Err((line, code)) => {
            return Some(json!({"error":"invalid_policy","line":line,"code":code}));
        }
    };
    let mut results = Vec::new();
    for field in &request.fields {
        let mut batch = Batch::new(None, "editor", None, false).ok()?;
        if detailed {
            batch.add_bytes(field.as_bytes(), None).ok()?;
        } else if batch.add_field(field, None).is_err() {
            results.push(if structured {json!([{"rule":"invalid-field","severity":"low","verdict":"unknown","claim":"static","basis":"Set-Cookie","reason":"invalid_field"}])} else {json!(["static | UNKNOWN | invalid field"])});
            continue;
        }
        let analysis = match batch.evaluate(policy.as_ref()) {
            Ok(a) => a,
            Err(_) if detailed => {
                results.push(json!([{"rule":"invalid-field","severity":"low","verdict":"unknown","claim":"static","basis":"Set-Cookie","reason":"invalid_field","parsed":false}]));
                continue;
            }
            Err(_) => return None,
        };
        if structured {
            let findings: Vec<_> = analysis
                .rows
                .iter()
                .filter(|r| detailed || !r.suppressed)
                .map(|r| {
                    let mut row = cookie_inspector_report::finding_json(&r.finding, false);
                    row.as_object_mut().unwrap().retain(|key, _| {
                        matches!(
                            key.as_str(),
                            "rule"
                                | "severity"
                                | "claim"
                                | "verdict"
                                | "reason"
                                | "needs"
                                | "basis"
                                | "fix"
                                | "source"
                        )
                    });
                    if detailed {
                        row["parsed"] = json!(batch.is_complete());
                        row["suppressed"] = json!(r.suppressed);
                        row["exception_status"] = json!(r.exception_status);
                    }
                    row
                })
                .collect();
            results.push(json!(findings));
            continue;
        }
        let messages: Vec<_> = analysis
            .rows
            .iter()
            .filter(|row| !row.suppressed)
            .map(|row| {
                let f = &row.finding;
                format!(
                    "static | {} | {} | {} | {} | {}",
                    f.rule_id,
                    cookie_inspector_report::verdict_text(f.verdict),
                    cookie_inspector_report::claim_text(f.claim),
                    f.basis,
                    f.fix.unwrap_or("")
                )
            })
            .collect();
        results.push(json!(messages));
    }
    Some(json!({"rows":results}))
}

fn main() {
    let mut input = Vec::new();
    if io::stdin()
        .take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut input)
        .is_err()
        || input.len() > MAX_INPUT_BYTES
    {
        std::process::exit(2);
    }
    let Ok(request) = serde_json::from_slice::<Request>(&input) else {
        std::process::exit(2)
    };
    let version = request.protocol.unwrap_or(1);
    let Some(mut result) = evaluate(request) else {
        std::process::exit(2)
    };
    result["protocol"] = json!(version);
    println!("{result}");
}
