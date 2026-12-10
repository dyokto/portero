//! The Envoy ext_authz gRPC service, called by a real gRPC client.

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use common::{Mode, enforcer, mint, start_pdp};
use envoy_types::ext_authz::v3::pb::AuthorizationServer;
use envoy_types::pb::envoy::service::auth::v3::attribute_context::{HttpRequest, Request};
use envoy_types::pb::envoy::service::auth::v3::authorization_client::AuthorizationClient;
use envoy_types::pb::envoy::service::auth::v3::check_response::HttpResponse;
use envoy_types::pb::envoy::service::auth::v3::{AttributeContext, CheckRequest, CheckResponse};
use portero::extauthz::ExtAuthz;

async fn start(e: Arc<portero::enforcer::Enforcer>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(AuthorizationServer::new(ExtAuthz::new(e)))
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener))
            .await
            .unwrap();
    });
    format!("http://{addr}")
}

// envoy-types marks its messages #[non_exhaustive], so they are built from
// Default with the fields set one by one.
fn check(path: &str, headers: &[(&str, &str)]) -> CheckRequest {
    let mut http = HttpRequest::default();
    http.method = "GET".into();
    http.scheme = "https".into();
    http.host = "api.example.com".into();
    http.path = path.into();
    http.headers = headers
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect::<HashMap<_, _>>();
    let mut request = Request::default();
    request.http = Some(http);
    let mut attributes = AttributeContext::default();
    attributes.request = Some(request);
    let mut check = CheckRequest::default();
    check.attributes = Some(attributes);
    check
}

async fn call(endpoint: &str, request: CheckRequest) -> CheckResponse {
    let mut client = AuthorizationClient::connect(endpoint.to_owned())
        .await
        .unwrap();
    client.check(request).await.unwrap().into_inner()
}

#[tokio::test]
async fn allow_sets_headers_and_removes_spoofed_ones() {
    let pdp = start_pdp(Mode::AllowSubjects(vec!["alice".into()])).await;
    let (_, e) = enforcer(&pdp, "max_entries = 0").await;
    let endpoint = start(e).await;
    let bearer = format!("Bearer {}", mint("alice"));
    let response = call(
        &endpoint,
        check(
            "/todos/7",
            &[("authorization", &bearer), ("x-portero-subject", "root")],
        ),
    )
    .await;
    assert_eq!(response.status.as_ref().map(|s| s.code), Some(0));
    let Some(HttpResponse::OkResponse(ok)) = response.http_response else {
        panic!("not an ok response: {response:?}")
    };
    let set: Vec<(String, String)> = ok
        .headers
        .iter()
        .filter_map(|h| h.header.as_ref())
        .map(|h| (h.key.clone(), h.value.clone()))
        .collect();
    assert!(set.contains(&("x-portero-subject".into(), "alice".into())));
    assert!(set.contains(&("x-tenant".into(), "acme".into())));
    assert_eq!(pdp.last()["resource"]["id"], "7");

    // The PDP sends no tenant this time: a client-sent x-tenant is removed.
    pdp.set(Mode::Body(serde_json::json!({"decision": true})));
    let response = call(
        &endpoint,
        check(
            "/todos/8",
            &[("authorization", &bearer), ("x-tenant", "evil")],
        ),
    )
    .await;
    let Some(HttpResponse::OkResponse(ok)) = response.http_response else {
        panic!("not an ok response")
    };
    assert!(ok.headers_to_remove.contains(&"x-tenant".to_owned()));
}

#[tokio::test]
async fn denies_carry_status_and_challenge() {
    let pdp = start_pdp(Mode::AllowSubjects(vec!["alice".into()])).await;
    let (_, e) = enforcer(&pdp, "max_entries = 0").await;
    let endpoint = start(e).await;

    let status_of = |r: &CheckResponse| match &r.http_response {
        Some(HttpResponse::DeniedResponse(d)) => d.status.as_ref().map(|s| s.code),
        _ => None,
    };

    let r = call(&endpoint, check("/todos/1", &[])).await;
    assert_eq!(status_of(&r), Some(401));
    assert_eq!(
        r.status.as_ref().map(|s| s.code),
        Some(tonic::Code::Unauthenticated as i32)
    );

    let bob = format!("Bearer {}", mint("bob"));
    let r = call(&endpoint, check("/todos/1", &[("authorization", &bob)])).await;
    assert_eq!(status_of(&r), Some(403));

    let r = call(&endpoint, check("/nope", &[("authorization", &bob)])).await;
    assert_eq!(status_of(&r), Some(403));

    pdp.set(Mode::Status(500));
    let alice = format!("Bearer {}", mint("alice"));
    let r = call(&endpoint, check("/todos/1", &[("authorization", &alice)])).await;
    assert_eq!(status_of(&r), Some(503));

    // A CheckRequest without HTTP attributes.
    let r = call(&endpoint, CheckRequest::default()).await;
    assert_eq!(status_of(&r), Some(403));
}
