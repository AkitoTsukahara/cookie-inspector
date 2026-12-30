//! One local request per file. Never echo source text, header values or names.
use cookie_inspector_core::{MAX_FIELD_BYTES, MAX_FIELDS, MAX_INPUT_BYTES};
use cookie_inspector_engine::{Batch, validate};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, Read};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    fields: Vec<String>,
    policy: Option<String>,
}

fn evaluate(request: Request) -> Option<Value> {
    if request.fields.len() > MAX_FIELDS || request.fields.iter().any(|s| s.len() > MAX_FIELD_BYTES)
    {
        return Some(json!({"error":"input_limit"}));
    }
    let policy = match request.policy.as_deref().map(validate).transpose() {
        Ok(p) => p,
        Err(_) => return Some(json!({"error":"invalid_policy"})),
    };
    let mut results = Vec::new();
    for field in &request.fields {
        let mut batch = Batch::new(None, "editor", None, false).ok()?;
        if batch.add_field(field, None).is_err() {
            results.push(json!(["static | UNKNOWN | invalid field"]));
            continue;
        }
        let analysis = batch.evaluate(policy.as_ref()).ok()?;
        let messages: Vec<_> = analysis
            .rows
            .iter()
            .filter(|row| !row.suppressed)
            .map(|row| {
                let f = &row.finding;
                format!(
                    "static | {} | {:?} | {:?} | {} | {}",
                    f.rule_id,
                    f.verdict,
                    f.claim,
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
    let Some(result) = serde_json::from_slice(&input).ok().and_then(evaluate) else {
        std::process::exit(2)
    };
    println!("{result}");
}
