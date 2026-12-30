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
