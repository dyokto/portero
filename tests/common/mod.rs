//! Test fixtures: a signing key and its JWK Set, a fake AuthZEN PDP, and a
//! portero built against both.
#![allow(dead_code, clippy::missing_panics_doc)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};

use portero::config::Config;
use portero::enforcer::Enforcer;

pub const ISSUER: &str = "https://issuer.test";
pub const AUDIENCE: &str = "api.test";
pub const KID: &str = "k1";

pub fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn jwks_json(key: &SigningKey) -> String {
    let x = URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes());
    json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": KID, "alg": "EdDSA", "use": "sig"}]})
        .to_string()
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn claims(sub: &str) -> Value {
    json!({"iss": ISSUER, "aud": AUDIENCE, "sub": sub, "exp": now() + 300, "iat": now(), "role": "reader"})
}

pub fn mint_with(key: &SigningKey, claims: &Value) -> String {
    // RFC 8410 §7 PKCS#8 v1 wrapping of an Ed25519 seed.
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(key.as_bytes());
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(KID.into());
    jsonwebtoken::encode(&header, claims, &EncodingKey::from_ed_der(&der)).unwrap()
}

pub fn mint(sub: &str) -> String {
    mint_with(&signing_key(7), &claims(sub))
}

/// What the fake PDP answers.
#[derive(Debug, Clone)]
pub enum Mode {
    /// `decision` is `subject.id` in this list.
    AllowSubjects(Vec<String>),
    /// This exact body with 200.
    Body(Value),
    /// This status, empty body.
    Status(u16),
    /// Sleep, then allow.
    Slow(Duration),
}

#[derive(Debug)]
pub struct Pdp {
    pub addr: SocketAddr,
    pub mode: Mutex<Mode>,
    pub calls: AtomicUsize,
    pub last: Mutex<Option<Value>>,
    pub jwks: Mutex<Option<String>>,
    pub jwks_calls: AtomicUsize,
}

impl Pdp {
    pub fn set(&self, mode: Mode) {
        *self.mode.lock().unwrap() = mode;
    }
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
    pub fn last(&self) -> Value {
        self.last.lock().unwrap().clone().unwrap_or(Value::Null)
    }
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

async fn evaluate(
    State(pdp): State<Arc<Pdp>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    pdp.calls.fetch_add(1, Ordering::SeqCst);
    *pdp.last.lock().unwrap() = Some(body.clone());
    let mode = pdp.mode.lock().unwrap().clone();
    let echo = headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let reply = |v: Value| ([("x-request-id", echo.clone())], Json(v)).into_response();
    match mode {
        Mode::AllowSubjects(ids) => {
            let id = body["subject"]["id"].as_str().unwrap_or("");
            let allowed = ids.iter().any(|i| i == id);
            reply(json!({"decision": allowed, "context": {"tenant": "acme"}}))
        }
        Mode::Body(v) => reply(v),
        Mode::Status(s) => StatusCode::from_u16(s).unwrap().into_response(),
        Mode::Slow(d) => {
            tokio::time::sleep(d).await;
            reply(json!({"decision": true}))
        }
    }
}

async fn jwks(State(pdp): State<Arc<Pdp>>) -> Response {
    pdp.jwks_calls.fetch_add(1, Ordering::SeqCst);
    match pdp.jwks.lock().unwrap().clone() {
        Some(doc) => ([("content-type", "application/json")], doc).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Starts the fake PDP (and JWKS endpoint) on a free port.
pub async fn start_pdp(mode: Mode) -> Arc<Pdp> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pdp = Arc::new(Pdp {
        addr: listener.local_addr().unwrap(),
        mode: Mutex::new(mode),
        calls: AtomicUsize::new(0),
        last: Mutex::new(None),
        jwks: Mutex::new(Some(jwks_json(&signing_key(7)))),
        jwks_calls: AtomicUsize::new(0),
    });
    let app = axum::Router::new()
        .route("/access/v1/evaluation", post(evaluate))
        .route("/jwks", get(jwks))
        .with_state(Arc::clone(&pdp));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    pdp
}

/// A configuration against `pdp`, with `extra` TOML appended to `[cache]`.
pub fn config(pdp: &Pdp, cache: &str) -> Config {
    let text = format!(
        r#"
[server]
forward_headers = "forwarded"

[pdp]
url = "{url}"
discovery = true
timeout_ms = 300
connect_retries = 1

[auth]
mode = "jwt"
issuer = "{ISSUER}"
audiences = ["{AUDIENCE}"]
jwks_url = "{url}/jwks"
algorithms = ["EdDSA", "ES256"]
subject_properties = ["role"]

[cache]
{cache}

[mapping]
context_headers = ["x-tenant-id"]

[[mapping.routes]]
path = "/todos/{{id}}"
resource_type = "todo"
resource_id = "{{id}}"
actions = {{ GET = "can_read_todo", PUT = "can_update_todo" }}

[[mapping.routes]]
path = "/todos"

[headers]
subject = "x-portero-subject"
from_decision = {{ "x-tenant" = "tenant" }}
"#,
        url = pdp.url()
    );
    Config::parse(&text).unwrap()
}

pub async fn enforcer(pdp: &Pdp, cache: &str) -> (Config, Arc<Enforcer>) {
    let config = config(pdp, cache);
    let enforcer = portero::server::build(&config).await.unwrap();
    (config, Arc::new(enforcer))
}

/// Serves the forward-auth router on a free port.
pub async fn start_forward(config: &Config, enforcer: Arc<Enforcer>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = portero::server::http_router(config, enforcer).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/forward-auth")
}
