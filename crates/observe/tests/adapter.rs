use axum::{
    Router,
    extract::Request,
    middleware::{self, Next},
    response::Response,
    routing::get,
};
use cookie_inspector_core::*;
use cookie_inspector_observe::*;
use http::header::SET_COOKIE;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn final_response_over_loopback() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let app = Router::new()
        .route(
            "/",
            get(|| async {
                let mut res = Response::new(axum::body::Body::empty());
                res.headers_mut().append(
                    SET_COOKIE,
                    "id=fixture-secret; Path=/; HttpOnly".parse().unwrap(),
                );
                res.headers_mut().append(
                    SET_COOKIE,
                    "a=; Expires=Thu, 01 Jan 1970 00:00:00 GMT".parse().unwrap(),
                );
                res
            }),
        )
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let tx = tx.clone();
            async move {
                let res = next.run(req).await;
                let ctx = Context {
                    scheme: Some(Scheme::Http),
                    host: Some(Label::new("localhost").unwrap()),
                    ..Default::default()
                };
                tx.send(observe_response(&res, &ctx, Some("/"), Some(1)))
                    .await
                    .unwrap();
                res
            }
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer fixture-secret\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    assert!(response.contains("id=fixture-secret"));
    let results = rx.try_recv().unwrap();
    assert_eq!(results.len(), 2);
    assert!(!format!("{results:?}").contains("fixture-secret"));
    let first = results[0].as_ref().unwrap();
    assert_eq!(first.evidence, EvidenceKind::Issued);
    assert!(first.key.is_some());
    assert_eq!(results[1].as_ref().unwrap().cookie.is_deletion, Some(true));
    server.abort();
}

#[test]
fn cdp_observations_are_explicit_and_value_free() {
    let browser = Source {
        name: Label::new("Chromium").unwrap(),
        version: Label::new("fixture").unwrap(),
    };
    let project = |v| observe_cdp(&v, &browser, &Context::default());
    let response = |entries| json!({"method":"Network.responseReceivedExtraInfo","params":{"blockedCookies":entries}});
    assert!(project(response(json!([]))).unwrap().is_empty());
    let blocked = project(response(
        json!([{"blockedReasons":["InvalidPrefix"],"cookieLine":"id=secret"}]),
    ))
    .unwrap();
    assert!(matches!(
        blocked[0].evidence,
        EvidenceKind::Stored {
            outcome: StorageOutcome::Blocked(_),
            ..
        }
    ));
    assert_eq!(blocked[0].cookie.name, None);
    let assessment = blocked[0].assess(None, None, |_| None).unwrap();
    assert_eq!(
        assessment.unknown,
        [ReasonCode::KeyIncomplete, ReasonCode::AttributesUnknown]
    );
    assert!(assessment.checks().is_empty());
    assert!(assessment.policy.is_none());
    let request = |entries| json!({"method":"Network.requestWillBeSentExtraInfo","params":{"associatedCookies":entries}});
    assert!(project(request(json!([{"cookie":{"name":"id"}}]))).is_err());
    let sent = project(request(json!([
        {"cookie":{"name":"id","value":"secret"},"blockedReasons":[]},
        {"cookie":{"name":"id","value":"secret"},"blockedReasons":["SameSiteLax"]}])))
    .unwrap();
    assert!(matches!(
        sent[0].evidence,
        EvidenceKind::Sent {
            outcome: SendOutcome::Included,
            ..
        }
    ));
    assert!(matches!(
        sent[1].evidence,
        EvidenceKind::Sent {
            outcome: SendOutcome::Excluded(_),
            ..
        }
    ));
    assert!(!format!("{blocked:?}{sent:?}").contains("secret"));
}

#[test]
fn scoped_browser_evidence_requires_every_identity_component() {
    let browser = Source {
        name: Label::new("Chromium").unwrap(),
        version: Label::new("fixture").unwrap(),
    };
    let ctx = Context::default();
    let key = CookieKey {
        name: Label::new("sid").unwrap(),
        domain: Label::new("app.example.org").unwrap(),
        host_only: true,
        path: Label::new("/").unwrap(),
        partition: Partition::Unpartitioned,
    };
    let raw = json!({"name":"sid","value":"fixture-secret","domain":"app.example.org","path":"/"});
    let response = json!({"method":"Network.responseReceivedExtraInfo","params":{"requestId":"fixture-secret","blockedCookies":[{"cookie":raw,"blockedReasons":["InvalidPrefix"]}]}});
    let request = json!({"method":"Network.requestWillBeSentExtraInfo","params":{"requestId":"fixture-secret","associatedCookies":[{"cookie":raw,"blockedReasons":["SameSiteLax"]}]}});
    let bind = |event: &serde_json::Value, candidate| {
        observe_cdp_scoped(event, &browser, &ctx, "fixture-secret", &[candidate], 1)
            .unwrap()
            .remove(0)
    };
    assert!(
        observe_cdp_scoped(&request, &browser, &ctx, "other", &[Some(key.clone())], 1).is_err()
    );
    let mut other = key.clone();
    other.path = Label::new("/other").unwrap();
    assert!(bind(&request, Some(other)).key.is_none());
    let mut shared = key.clone();
    shared.host_only = false;
    assert!(bind(&request, Some(shared)).key.is_none());
    let mut partitioned = request.clone();
    let c = &mut partitioned["params"]["associatedCookies"][0]["cookie"];
    c["partitionKey"] = json!({"topLevelSite":"https://top.test","hasCrossSiteAncestor":true});
    assert!(bind(&partitioned, Some(key.clone())).key.is_none());
    let mut part = key.clone();
    part.partition = cdp_partition("https://top.test", true).unwrap();
    assert_eq!(
        bind(&partitioned, Some(part.clone())).key,
        Some(part.clone())
    );
    partitioned["params"]["associatedCookies"][0]["cookie"]["partitionKeyOpaque"] = json!(true);
    assert!(bind(&partitioned, Some(part)).key.is_none());
    let missing = bind(&request, None);
    let rows = [
        bind(&response, Some(key.clone())),
        bind(&request, Some(key.clone())),
        missing,
    ];
    let events = rows
        .into_iter()
        .map(|observation| LifecycleEvent {
            stage: LifecycleStage::Login,
            observation,
        })
        .collect::<Vec<_>>();
    let report = cookie_inspector_report::lifecycle_json(
        &events,
        &key,
        Some(Purpose::Session),
        Coverage::Partial,
    );
    assert_eq!(report["records"][0]["kind"], "storage_blocked");
    assert_eq!(report["records"][1]["kind"], "send_excluded");
    assert_eq!(report["unresolved"][0]["index"], 2);
    assert_eq!(report["unresolved"][0]["outcome"], "excluded");
    assert_eq!(report["unresolved"][0]["reasons"][0], "SameSite");
    assert!(!report.to_string().contains("fixture-secret"));
}

#[test]
fn bounded_inputs_do_not_echo_headers_or_values() {
    let browser = Source {
        name: Label::new("Chromium").unwrap(),
        version: Label::new("test").unwrap(),
    };
    let ctx = Context::default();
    let header = "sid=fixture-secret";
    let field = format!(
        "{header}{}",
        "é".repeat((MAX_FIELD_BYTES - header.len()) / 2)
    );
    for (count, extra, valid) in [
        (1, "", true),
        (1, "x", false),
        (64, "", true),
        (65, "", false),
    ] {
        let mut response =
            http::Response::builder().header("Authorization", "Bearer fixture-secret");
        for _ in 0..count {
            response = response.header(
                SET_COOKIE,
                http::HeaderValue::from_bytes(format!("{field}{extra}").as_bytes()).unwrap(),
            );
        }
        let rows = observe_response(&response.body(()).unwrap(), &ctx, None, None);
        assert_eq!(rows.iter().all(Result::is_ok), valid);
        assert!(!format!("{rows:?}").contains("fixture-secret"));
    }
    for count in [MAX_FIELDS, MAX_FIELDS + 1] {
        let mut response = http::Response::builder();
        for _ in 0..count {
            response = response.header(SET_COOKIE, header);
        }
        let rows = observe_response(&response.body(()).unwrap(), &ctx, None, None);
        assert_eq!(rows.iter().all(Result::is_ok), count == MAX_FIELDS);
    }
    let mut event = br#"{"method":"Network.responseReceivedExtraInfo","params":{"headers":{"Authorization":"Bearer fixture-secret"},"blockedCookies":[]}}"#.to_vec();
    event.resize(MAX_INPUT_BYTES, b' ');
    assert!(observe_cdp_json(&event, &browser, &ctx).unwrap().is_empty());
    event.push(b' ');
    let error = observe_cdp_json(&event, &browser, &ctx).unwrap_err();
    assert!(!format!("{error:?}").contains("fixture-secret"));
}

#[test]
fn assessment_preserves_gaps_and_size_evidence() {
    let field = format!(
        "sid={}; HttpOnly; SameSite=Lax; Max-Age=12",
        "x".repeat(4096)
    );
    let response = http::Response::builder()
        .header(SET_COOKIE, field)
        .body(())
        .unwrap();
    let rows = observe_response_detailed(&response, &Context::default(), None, None);
    let row = rows[0].as_ref().unwrap();
    let result = row.assess(None, |_| None).unwrap();
    assert_eq!(result.unknown, [ReasonCode::KeyIncomplete]);
    assert!(result.findings().any(|f| f.rule_id == "size-exceeds-limit"));
    assert_eq!(row.parsed().max_age_seconds, Some(12));
    let mut missing = row.observation().clone();
    assert!(
        missing
            .assess(None, None, |_| None)
            .unwrap()
            .unknown
            .contains(&ReasonCode::CheckIncomplete)
    );
    missing.cookie.attributes = None;
    let assessment = missing.assess(None, None, |_| None).unwrap();
    assert!(assessment.unknown.contains(&ReasonCode::AttributesUnknown));
    assert!(assessment.checks().is_empty());
    assert!(!format!("{result:?}").contains("xxxxxxxx"));
}

#[test]
fn collector_event_order_and_wire_order_are_separate() {
    let key = CookieKey {
        name: Label::cookie_name("sid").unwrap(),
        domain: Label::new("app.example.org").unwrap(),
        host_only: true,
        path: Label::cookie_path("/").unwrap(),
        partition: Partition::Unpartitioned,
    };
    let row = json!({"cookie":{"name":"sid","domain":"app.example.org","path":"/","value":"fixture-secret"},"blockedReasons":["SameSiteLax"]});
    let event = json!({"method":"Network.requestWillBeSentExtraInfo","params":{"requestId":"test","associatedCookies":[row,row]}});
    let group = |name, sequence| {
        let browser = Source {
            name: Label::new(name).unwrap(),
            version: Label::new("test").unwrap(),
        };
        (
            LifecycleStage::Refresh,
            observe_cdp_scoped(
                &event,
                &browser,
                &Context::default(),
                "test",
                &[Some(key.clone()), Some(key.clone())],
                sequence,
            )
            .unwrap(),
        )
    };
    for (seq, ordered) in [(6, false), (7, false), (8, true)] {
        let events = lifecycle_rows([group("A", 7), group("B", seq)]);
        assert_eq!(events[0].observation.sequence, Some(0));
        assert_eq!(events[1].observation.sequence, Some(1));
        assert_eq!(events[2].observation.sequence, ordered.then_some(2));
        let report =
            cookie_inspector_report::lifecycle_json(&events, &key, None, Coverage::Partial);
        let text = report.to_string();
        assert_eq!(text.contains("sequence_unknown"), !ordered);
        assert_eq!(text.matches("send_excluded").count(), 4);
        assert_eq!(text.matches("SameSite").count(), 4);
        assert!(!text.contains("fixture-secret"));
    }
}
