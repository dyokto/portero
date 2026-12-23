//! The forward-auth endpoint end to end: a real portero HTTP listener, a
//! fake AuthZEN PDP and JWKS endpoint, and signed tokens.

mod common;

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{Mode, claims, enforcer, mint, mint_with, signing_key, start_forward, start_pdp};
use serde_json::json;

const NO_CACHE: &str = "max_entries = 0";

fn http() -> reqwest::Client {
    portero::pdp::client(Duration::from_secs(5), &portero::pdp::Tls::default()).unwrap()
}

async fn ask(url: &str, method: &str, uri: &str, token: Option<&str>) -> reqwest::Response {
    let mut req = http()
        .get(url)
        .header("x-forwarded-method", method)
        .header("x-forwarded-uri", uri)
        .header("x-forwarded-host", "api.example.com")
        .header("x-forwarded-proto", "https")
        .header("x-tenant-id", "acme");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    req.send().await.unwrap()
}

async fn error_code(response: reqwest::Response) -> (u16, String) {
    let status = response.status().as_u16();
    let body: serde_json::Value = response.json().await.unwrap_or_default();
    (status, body["error"].as_str().unwrap_or("").to_owned())
}

#[tokio::test]
async fn allowed_request_gets_200_and_decision_headers() {
    let pdp = start_pdp(Mode::AllowSubjects(vec!["alice".into()])).await;
    let (config, e) = enforcer(&pdp, NO_CACHE).await;
    let url = start_forward(&config, e).await;
    let r = ask(&url, "GET", "/todos/42?view=full", Some(&mint("alice"))).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-portero-subject"], "alice");
    assert_eq!(r.headers()["x-tenant"], "acme");

    // The request the PDP saw: AuthZEN 1.0 §6.1 shaped by the route.
    let sent = pdp.last();
    assert_eq!(
        sent["subject"],
        json!({"type": "identity", "id": "alice", "properties": {"role": "reader"}})
    );
    assert_eq!(sent["action"], json!({"name": "can_read_todo"}));
    assert_eq!(sent["resource"]["type"], "todo");
    assert_eq!(sent["resource"]["id"], "42");
    assert_eq!(
        sent["resource"]["properties"]["uri"],
        "https://api.example.com/todos/42?view=full"
    );
    assert_eq!(sent["resource"]["properties"]["route"], "/todos/{id}");
    assert_eq!(
        sent["resource"]["properties"]["query"],
        json!({"view": "full"})
    );
    assert_eq!(sent["context"], json!({"headers": {"x-tenant-id": "acme"}}));
}

#[tokio::test]
async fn pdp_decision_false_is_403() {
    let pdp = start_pdp(Mode::AllowSubjects(vec!["alice".into()])).await;
    let (config, e) = enforcer(&pdp, NO_CACHE).await;
    let url = start_forward(&config, e).await;
    let r = ask(&url, "GET", "/todos/1", Some(&mint("mallory"))).await;
    assert_eq!(error_code(r).await, (403, "pdp.deny".into()));
}

#[tokio::test]
async fn token_failures_are_401_with_a_challenge() {
    let pdp = start_pdp(Mode::AllowSubjects(vec!["alice".into()])).await;
    let (config, e) = enforcer(&pdp, NO_CACHE).await;
    let url = start_forward(&config, e).await;

    let r = ask(&url, "GET", "/todos/1", None).await;
    assert_eq!(r.headers()["www-authenticate"], r#"Bearer realm="portero""#);
    assert_eq!(error_code(r).await, (401, "token.missing".into()));

    // Signed by a key the issuer does not publish.
    let forged = mint_with(&signing_key(8), &claims("alice"));
    let r = ask(&url, "GET", "/todos/1", Some(&forged)).await;
    assert!(
        r.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .contains("invalid_token")
    );
    assert_eq!(error_code(r).await, (401, "token.signature".into()));

    // alg none, with the payload of a valid token and no signature.
    let valid = mint("alice");
    let payload = valid.split('.').nth(1).unwrap();
    let none = format!(
        "{}.{payload}.",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none","kid":"k1"}"#)
    );
    let r = ask(&url, "GET", "/todos/1", Some(&none)).await;
    assert_eq!(error_code(r).await.0, 401);
    let none_sig = format!(
        "{}.{payload}.AAAA",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none","kid":"k1"}"#)
    );
    let r = ask(&url, "GET", "/todos/1", Some(&none_sig)).await;
    assert_eq!(error_code(r).await, (401, "token.algorithm".into()));

    let mut c = claims("alice");
    c["exp"] = json!(common::now() - 3600);
    let r = ask(
        &url,
        "GET",
        "/todos/1",
        Some(&mint_with(&signing_key(7), &c)),
    )
    .await;
    assert_eq!(error_code(r).await, (401, "token.expired".into()));

    let mut c = claims("alice");
    c["nbf"] = json!(common::now() + 3600);
    let r = ask(
        &url,
        "GET",
        "/todos/1",
        Some(&mint_with(&signing_key(7), &c)),
    )
    .await;
    assert_eq!(error_code(r).await, (401, "token.not_yet_valid".into()));

    let mut c = claims("alice");
    c["aud"] = json!("someone-else");
    let r = ask(
        &url,
        "GET",
        "/todos/1",
        Some(&mint_with(&signing_key(7), &c)),
    )
    .await;
    assert_eq!(error_code(r).await, (401, "token.audience".into()));

    let mut c = claims("alice");
    c["iss"] = json!("https://evil.test");
    let r = ask(
        &url,
        "GET",
        "/todos/1",
        Some(&mint_with(&signing_key(7), &c)),
    )
    .await;
    assert_eq!(error_code(r).await, (401, "token.issuer".into()));

    let r = ask(&url, "GET", "/todos/1", Some("not-a-jwt")).await;
    assert_eq!(error_code(r).await, (401, "token.malformed".into()));

    assert_eq!(pdp.calls(), 0, "no token failure reaches the PDP");
}

#[tokio::test]
async fn pdp_errors_deny_with_the_configured_status() {
    let pdp = start_pdp(Mode::Body(json!({"decision": "true"}))).await;
    let (config, e) = enforcer(&pdp, "max_entries = 100").await;
    let url = start_forward(&config, e).await;
    let token = mint("alice");

    let r = ask(&url, "GET", "/todos/1", Some(&token)).await;
    assert_eq!(error_code(r).await, (503, "pdp.invalid_response".into()));

    pdp.set(Mode::Body(json!({"context": {}})));
    let r = ask(&url, "GET", "/todos/1", Some(&token)).await;
    assert_eq!(error_code(r).await, (503, "pdp.invalid_response".into()));

    pdp.set(Mode::Status(500));
    let r = ask(&url, "GET", "/todos/1", Some(&token)).await;
    assert_eq!(error_code(r).await, (503, "pdp.status".into()));

    pdp.set(Mode::Slow(Duration::from_millis(800)));
    let r = ask(&url, "GET", "/todos/1", Some(&token)).await;
    assert_eq!(error_code(r).await, (503, "pdp.unavailable".into()));

    // None of the errors was cached: a healthy PDP is asked again.
    pdp.set(Mode::AllowSubjects(vec!["alice".into()]));
    let before = pdp.calls();
    let r = ask(&url, "GET", "/todos/1", Some(&token)).await;
    assert_eq!(r.status(), 200);
    assert_eq!(pdp.calls(), before + 1);
}

#[tokio::test]
async fn unmapped_route_is_denied_without_asking_the_pdp() {
    let pdp = start_pdp(Mode::AllowSubjects(vec!["alice".into()])).await;
    let (config, e) = enforcer(&pdp, NO_CACHE).await;
    let url = start_forward(&config, e).await;
    let token = mint("alice");
    for uri in [
        "/admin",
        "/todos/1/share",
        "/todos/../admin",
        "/todos/%2e%2e",
        "//todos/1",
    ] {
        let r = ask(&url, "GET", uri, Some(&token)).await;
        assert_eq!(error_code(r).await.0, 403, "{uri}");
    }
    let r = ask(&url, "GET", "/admin", Some(&token)).await;
    assert_eq!(error_code(r).await, (403, "route.unmapped".into()));
    assert_eq!(pdp.calls(), 0);
}

/// Each target reaches the backend as another resource than the one the PDP
/// would be asked about.
#[tokio::test]
async fn ambiguous_targets_are_denied_without_asking_the_pdp() {
    let pdp = start_pdp(Mode::AllowSubjects(vec!["alice".into()])).await;
    let (config, e) = enforcer(&pdp, NO_CACHE).await;
    let url = start_forward(&config, e).await;
    let token = mint("alice");
    for uri in [
        "/todos/%65xport",
        "/todos/export;x=1",
        "/todos/..;/admin",
        "/todos/1#/../../secret",
        "/todos/1?x=1#&admin=1",
    ] {
        let r = ask(&url, "GET", uri, Some(&token)).await;
        assert_eq!(
            error_code(r).await,
            (403, "request.bad_path".into()),
            "{uri}"
        );
    }
    assert_eq!(pdp.calls(), 0);
}

#[tokio::test]
async fn missing_forwarded_headers_are_denied() {
    let pdp = start_pdp(Mode::AllowSubjects(vec!["alice".into()])).await;
    let (config, e) = enforcer(&pdp, NO_CACHE).await;
    let url = start_forward(&config, e).await;
    let r = http()
        .get(&url)
        .header("x-forwarded-method", "GET")
        .header("x-forwarded-uri", "/todos/1")
        .header("authorization", format!("Bearer {}", mint("alice")))
        .send()
        .await
        .unwrap();
    assert_eq!(
        error_code(r).await,
        (403, "request.missing_forwarded_header".into())
    );
}

#[tokio::test]
async fn allow_is_not_served_after_its_ttl() {
    let pdp = start_pdp(Mode::AllowSubjects(vec!["alice".into()])).await;
    let (config, e) = enforcer(&pdp, "allow_ttl_s = 1\ndeny_ttl_s = 0").await;
    let url = start_forward(&config, e).await;
    let token = mint("alice");
    assert_eq!(
        ask(&url, "GET", "/todos/1", Some(&token)).await.status(),
        200
    );
    pdp.set(Mode::AllowSubjects(vec![]));
    // Within the TTL the cached allow answers, without the PDP.
    assert_eq!(
        ask(&url, "GET", "/todos/1", Some(&token)).await.status(),
        200
    );
    assert_eq!(pdp.calls(), 1);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        ask(&url, "GET", "/todos/1", Some(&token)).await.status(),
        403
    );
    assert_eq!(pdp.calls(), 2);
}

#[tokio::test]
async fn deny_is_cached_for_its_own_ttl() {
    let pdp = start_pdp(Mode::AllowSubjects(vec![])).await;
    let (config, e) = enforcer(&pdp, "allow_ttl_s = 60\ndeny_ttl_s = 60").await;
    let url = start_forward(&config, e).await;
    let token = mint("alice");
    assert_eq!(
        ask(&url, "GET", "/todos/1", Some(&token)).await.status(),
        403
    );
    pdp.set(Mode::AllowSubjects(vec!["alice".into()]));
    assert_eq!(
        ask(&url, "GET", "/todos/1", Some(&token)).await.status(),
        403
    );
    assert_eq!(pdp.calls(), 1, "the second deny came from the cache");
    // A different resource is a different question.
    assert_eq!(
        ask(&url, "GET", "/todos/2", Some(&token)).await.status(),
        200
    );
    assert_eq!(pdp.calls(), 2);
}

#[tokio::test]
async fn cache_key_differs_when_the_subject_differs() {
    let pdp = start_pdp(Mode::AllowSubjects(vec!["alice".into()])).await;
    let (config, e) = enforcer(&pdp, "allow_ttl_s = 60\ndeny_ttl_s = 60").await;
    let url = start_forward(&config, e).await;
    assert_eq!(
        ask(&url, "GET", "/todos/1", Some(&mint("alice")))
            .await
            .status(),
        200
    );
    assert_eq!(pdp.calls(), 1);
    // bob asks the same question; alice's cached allow must not answer it.
    assert_eq!(
        ask(&url, "GET", "/todos/1", Some(&mint("bob")))
            .await
            .status(),
        403
    );
    assert_eq!(pdp.calls(), 2);
    // A changed subject property is also a different key.
    let mut c = claims("alice");
    c["role"] = json!("admin");
    let admin = mint_with(&signing_key(7), &c);
    assert_eq!(
        ask(&url, "GET", "/todos/1", Some(&admin)).await.status(),
        200
    );
    assert_eq!(pdp.calls(), 3);
    // And alice again is served from the cache.
    assert_eq!(
        ask(&url, "GET", "/todos/1", Some(&mint("alice")))
            .await
            .status(),
        200
    );
    assert_eq!(pdp.calls(), 3);
}

#[tokio::test]
async fn unreachable_pdp_is_denied() {
    let pdp = start_pdp(Mode::AllowSubjects(vec!["alice".into()])).await;
    let mut config = common::config(&pdp, NO_CACHE);
    // Port 9 (discard) on loopback: nothing listens, the connect fails.
    config.pdp.url = "http://127.0.0.1:9".into();
    let e = std::sync::Arc::new(portero::server::build(&config).await.unwrap());
    let url = start_forward(&config, e).await;
    let r = ask(&url, "GET", "/todos/1", Some(&mint("alice"))).await;
    assert_eq!(error_code(r).await, (503, "pdp.unavailable".into()));
}

#[tokio::test]
async fn invalid_token_is_not_downgraded_to_anonymous() {
    let pdp = start_pdp(Mode::AllowSubjects(vec!["anonymous".into()])).await;
    let mut config = common::config(&pdp, NO_CACHE);
    config.auth.allow_anonymous = true;
    let e = std::sync::Arc::new(portero::server::build(&config).await.unwrap());
    let url = start_forward(&config, e).await;
    assert_eq!(ask(&url, "GET", "/todos/1", None).await.status(), 200);
    assert_eq!(
        pdp.last()["subject"],
        json!({"type": "anonymous", "id": "anonymous"})
    );
    let forged = mint_with(&signing_key(8), &claims("alice"));
    assert_eq!(
        ask(&url, "GET", "/todos/1", Some(&forged)).await.status(),
        401
    );
}

#[tokio::test]
async fn jwks_outage_beyond_max_stale_refuses_tokens() {
    let pdp = start_pdp(Mode::AllowSubjects(vec!["alice".into()])).await;
    *pdp.jwks.lock().unwrap() = None;
    let (config, e) = enforcer(&pdp, NO_CACHE).await;
    let url = start_forward(&config, e).await;
    let r = ask(&url, "GET", "/todos/1", Some(&mint("alice"))).await;
    assert_eq!(error_code(r).await, (503, "token.keys_unavailable".into()));
}
