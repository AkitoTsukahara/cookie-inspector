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
