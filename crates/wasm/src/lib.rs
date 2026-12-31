//! Offline WebAssembly bindings. No browser or network access.
use wasm_bindgen::prelude::*;

/// Diagnose one response, one field per line. Returns a JSON string.
#[wasm_bindgen]
pub fn inspect(
    input: &str,
    url: Option<String>,
    policy: Option<String>,
) -> Result<String, JsError> {
    cookie_inspector_engine::inspect(input, url.as_deref(), policy.as_deref())
        .map_err(|e| JsError::new(e.message()))
}

/// Compare two trusted CLI metadata snapshots, returning a JSON report.
#[wasm_bindgen]
pub fn compare(before: &str, after: &str) -> Result<String, JsError> {
    cookie_inspector_engine::compare_json(before, after).map_err(|e| JsError::new(e.message()))
}

/// UNIX seconds must be an exact JavaScript integer. No ambient clock is read.
#[wasm_bindgen(js_name = inspectWithOptions)]
pub fn inspect_with_options(
    input: &str,
    url: Option<String>,
    policy: Option<String>,
    now: Option<f64>,
    evidence: Option<String>,
) -> Result<String, JsError> {
    if now.is_some_and(|v| v.fract() != 0.0 || v.abs() > 9_007_199_254_740_991.0) {
        return Err(JsError::new("invalid reference time"));
    }
    cookie_inspector_engine::inspect_with_options(
        input,
        url.as_deref(),
        policy.as_deref(),
        now.map(|v| v as i64),
        evidence.as_deref(),
    )
    .map_err(|e| JsError::new(e.message()))
}

/// Inspect one ordered, value-free lifecycle JSON document.
#[wasm_bindgen]
pub fn lifecycle(input: &str) -> Result<String, JsError> {
    cookie_inspector_engine::lifecycle(input).map_err(|e| JsError::new(e.message()))
}
