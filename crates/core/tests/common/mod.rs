use cookie_inspector_core::*;

pub fn label(s: &str) -> Label {
    Label::new(s).unwrap()
}

pub fn issued(line: &str, seq: u64) -> Observation {
    let parsed = parse_set_cookie(
        line,
        &ParseContext {
            host: Some("app.example.org"),
            request_path: Some("/login"),
            partition_key: Some(&label("top-a")),
            now_unix_seconds: Some(0),
        },
    )
    .unwrap();
    Observation {
        source: Source {
            name: label("fixture"),
            version: label("1"),
        },
        context: Context {
            location: Some(label("auth")),
            scheme: Some(Scheme::Https),
            host: Some(label("app.example.org")),
            port: Some(443),
            ..Default::default()
        },
        evidence: EvidenceKind::Issued,
        sequence: Some(seq),
        observed_at_unix_seconds: Some(0),
        cookie: parsed.metadata,
        key: parsed.key,
    }
}
