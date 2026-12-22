//! PDP metadata discovery (AuthZEN 1.0 §9.2).

use std::time::Duration;

use axum::routing::get;
use portero::pdp::{Tls, client, discover_endpoint};

fn http() -> reqwest::Client {
    client(Duration::from_secs(2), &Tls::default()).unwrap()
}

async fn serve(doc: Option<String>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut app = axum::Router::new();
    if let Some(doc) = doc {
        let doc = doc.replace("BASE", &base);
        app = app.route(
            "/.well-known/authzen-configuration",
            get(move || async move { ([("content-type", "application/json")], doc) }),
        );
    }
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    base
}

#[tokio::test]
async fn uses_the_advertised_endpoint() {
    let base = serve(Some(
        r#"{"policy_decision_point":"BASE","access_evaluation_endpoint":"BASE/custom/eval"}"#
            .into(),
    ))
    .await;
    let endpoint = discover_endpoint(&http(), &base).await.unwrap();
    assert_eq!(endpoint, format!("{base}/custom/eval"));
}

#[tokio::test]
async fn falls_back_to_the_default_path_without_metadata() {
    let base = serve(None).await;
    let endpoint = discover_endpoint(&http(), &base).await.unwrap();
    assert_eq!(endpoint, format!("{base}/access/v1/evaluation"));
}

#[tokio::test]
async fn refuses_metadata_for_another_pdp() {
    let base = serve(Some(
        r#"{"policy_decision_point":"https://other.example","access_evaluation_endpoint":"https://other.example/e"}"#.into(),
    ))
    .await;
    assert!(discover_endpoint(&http(), &base).await.is_err());
}

#[tokio::test]
async fn server_errors_do_not_select_the_default_path() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().route(
        "/.well-known/authzen-configuration",
        get(|| async { axum::http::StatusCode::SERVICE_UNAVAILABLE }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    assert!(matches!(
        discover_endpoint(&http(), &base).await,
        Err(visado_authzen::PdpError::Status(503))
    ));
}

#[tokio::test]
async fn invalid_documents_do_not_select_the_default_path() {
    for doc in ["{", r#"{"policy_decision_point":"BASE"}"#] {
        let base = serve(Some(doc.into())).await;
        assert!(matches!(
            discover_endpoint(&http(), &base).await,
            Err(visado_authzen::PdpError::InvalidResponse)
        ));
    }
}
