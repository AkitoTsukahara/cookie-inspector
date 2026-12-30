#![no_main]
use cookie_inspector_core::{DiagnosisContext, ParseContext, diagnose_issued, parse_set_cookie};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let text = String::from_utf8_lossy(bytes);
    let context = ParseContext {
        host: Some("app.example.org"),
        request_path: Some("/account/login"),
        now_unix_seconds: Some(0),
        partition_key: None,
    };
    let parsed = parse_set_cookie(&text, &context);
    assert_eq!(parsed, parse_set_cookie(&text, &context));
    if let Ok(cookie) = parsed {
        assert!(cookie.consistent_with_response(context.host, context.now_unix_seconds));
        if let Some(key) = &cookie.key {
            assert_eq!(Some(&key.name), cookie.metadata.name.as_ref());
        }
        let _ = diagnose_issued(&cookie, &DiagnosisContext::default());
    }
});
