//! The JWK Set and PDP metadata fetched from a server that asks every
//! client for a certificate, as omega does with `--require-auth`, and the
//! JWK Set refreshed as its HTTP caching headers say.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use jsonwebtoken::Algorithm;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{RootCertStore, ServerConfig};

use portero::jwks::{Jwks, Timing};
use portero::jwt::TokenError;
use portero::pdp::{Tls, client, discover_endpoint};

mod common;

/// A CA and the certificates it issued, in PEM.
struct Pki {
    ca_pem: String,
    ca_der: CertificateDer<'static>,
    server: (CertificateDer<'static>, PrivateKeyDer<'static>),
    /// A client certificate followed by its key.
    client: String,
}

fn pki() -> Pki {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let server_key = KeyPair::generate().unwrap();
    let server = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&server_key, &ca)
        .unwrap();
    let client_key = KeyPair::generate().unwrap();
    let client = CertificateParams::new(vec!["client.test".to_owned()])
        .unwrap()
        .signed_by(&client_key, &ca)
        .unwrap();
    Pki {
        ca_pem: ca.pem(),
        ca_der: ca.der().clone(),
        server: (
            server.der().clone(),
            PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
        ),
        client: format!("{}\n{}", client.pem(), client_key.serialize_pem()),
    }
}

/// An HTTPS listener that refuses every client without a certificate from
/// `ca`. A refused handshake is dropped and the next one is accepted.
struct MtlsListener {
    tcp: tokio::net::TcpListener,
    acceptor: TlsAcceptor,
}

impl axum::serve::Listener for MtlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok((tcp, addr)) = self.tcp.accept().await else {
                continue;
            };
            if let Ok(tls) = self.acceptor.accept(tcp).await {
                return (tls, addr);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

/// Requests that reached the handlers, so a refused handshake shows as none.
#[derive(Default)]
struct Hits(AtomicUsize);

async fn serve_mtls(pki: &Pki, hits: Arc<Hits>) -> String {
    portero::pdp::install_crypto_provider();
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca_der.clone()).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![pki.server.0.clone()], pki.server.1.clone_key())
        .unwrap();
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let base = format!("https://localhost:{port}");
    let doc = format!(
        r#"{{"policy_decision_point":"{base}","access_evaluation_endpoint":"{base}/custom/eval"}}"#
    );
    let jwks = common::jwks_json(&common::signing_key(7));
    let count = |hits: &Arc<Hits>| {
        let hits = Arc::clone(hits);
        move || {
            hits.0.fetch_add(1, Ordering::SeqCst);
        }
    };
    let (on_jwks, on_meta) = (count(&hits), count(&hits));
    let app = Router::new()
        .route(
            "/jwks",
            get(move || async move {
                on_jwks();
                ([("content-type", "application/jwk-set+json")], jwks)
            }),
        )
        .route(
            "/.well-known/authzen-configuration",
            get(move || async move {
                on_meta();
                ([("content-type", "application/json")], doc)
            }),
        );
    let listener = MtlsListener {
        tcp,
        acceptor: TlsAcceptor::from(Arc::new(config)),
    };
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    base
}

fn timing() -> Timing {
    Timing {
        refresh: Duration::from_secs(300),
        max_stale: Duration::from_secs(3600),
        min_refetch: Duration::from_secs(30),
    }
}

async fn keys_from(base: &str, tls: &Tls) -> Result<(), TokenError> {
    let jwks = Jwks::remote(
        client(Duration::from_secs(2), tls).unwrap(),
        format!("{base}/jwks"),
        timing(),
    );
    jwks.current(Some(common::KID), Algorithm::EdDSA, Instant::now())
        .await
        .map(|_| ())
}

#[tokio::test]
async fn jwks_is_fetched_with_the_client_certificate() {
    let pki = pki();
    let hits = Arc::new(Hits::default());
    let base = serve_mtls(&pki, Arc::clone(&hits)).await;
    let tls = Tls {
        ca_pem: Some(pki.ca_pem.clone().into_bytes()),
        identity_pem: Some(pki.client.clone().into_bytes()),
    };
    keys_from(&base, &tls).await.unwrap();
    assert_eq!(hits.0.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn jwks_without_a_client_certificate_means_no_keys() {
    let pki = pki();
    let hits = Arc::new(Hits::default());
    let base = serve_mtls(&pki, Arc::clone(&hits)).await;
    let tls = Tls {
        ca_pem: Some(pki.ca_pem.clone().into_bytes()),
        identity_pem: None,
    };
    assert_eq!(
        keys_from(&base, &tls).await.err(),
        Some(TokenError::KeysUnavailable)
    );
    assert_eq!(hits.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn jwks_with_a_certificate_from_another_ca_means_no_keys() {
    let pki = pki();
    let stranger = self::pki();
    let hits = Arc::new(Hits::default());
    let base = serve_mtls(&pki, Arc::clone(&hits)).await;
    let tls = Tls {
        ca_pem: Some(pki.ca_pem.clone().into_bytes()),
        identity_pem: Some(stranger.client.into_bytes()),
    };
    assert_eq!(
        keys_from(&base, &tls).await.err(),
        Some(TokenError::KeysUnavailable)
    );
    assert_eq!(hits.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn jwks_from_an_untrusted_server_means_no_keys() {
    let pki = pki();
    let hits = Arc::new(Hits::default());
    let base = serve_mtls(&pki, Arc::clone(&hits)).await;
    // The client certificate is right, but the server's CA is not trusted.
    let tls = Tls {
        ca_pem: Some(self::pki().ca_pem.into_bytes()),
        identity_pem: Some(pki.client.clone().into_bytes()),
    };
    assert_eq!(
        keys_from(&base, &tls).await.err(),
        Some(TokenError::KeysUnavailable)
    );
    assert_eq!(hits.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn discovery_presents_the_client_certificate() {
    let pki = pki();
    let hits = Arc::new(Hits::default());
    let base = serve_mtls(&pki, Arc::clone(&hits)).await;
    let with = Tls {
        ca_pem: Some(pki.ca_pem.clone().into_bytes()),
        identity_pem: Some(pki.client.clone().into_bytes()),
    };
    let endpoint = discover_endpoint(&client(Duration::from_secs(2), &with).unwrap(), &base)
        .await
        .unwrap();
    assert_eq!(endpoint, format!("{base}/custom/eval"));
    assert_eq!(hits.0.load(Ordering::SeqCst), 1);
    // Without the certificate the handshake fails, the metadata is never
    // read, and portero falls back to the §10.1 default path.
    let without = Tls {
        ca_pem: Some(pki.ca_pem.clone().into_bytes()),
        identity_pem: None,
    };
    let endpoint = discover_endpoint(&client(Duration::from_secs(2), &without).unwrap(), &base)
        .await
        .unwrap();
    assert_eq!(endpoint, format!("{base}/access/v1/evaluation"));
    assert_eq!(hits.0.load(Ordering::SeqCst), 1);
}

/// What the plain-HTTP JWK Set server answers besides the document.
#[derive(Clone)]
struct Caching {
    cache_control: Option<&'static str>,
    etag: Option<&'static str>,
}

/// Counts full responses and 304s separately.
#[derive(Default)]
struct Served {
    full: AtomicUsize,
    not_modified: AtomicUsize,
}

async fn serve_jwks(caching: Caching, served: Arc<Served>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let jwks = common::jwks_json(&common::signing_key(7));
    let app = Router::new().route(
        "/jwks",
        get(move |headers: HeaderMap| {
            let (caching, served, jwks) = (caching.clone(), Arc::clone(&served), jwks.clone());
            async move {
                let mut response: Response = if caching.etag.is_some()
                    && headers.get("if-none-match").and_then(|v| v.to_str().ok()) == caching.etag
                {
                    served.not_modified.fetch_add(1, Ordering::SeqCst);
                    StatusCode::NOT_MODIFIED.into_response()
                } else {
                    served.full.fetch_add(1, Ordering::SeqCst);
                    jwks.into_response()
                };
                if let Some(cc) = caching.cache_control {
                    response
                        .headers_mut()
                        .insert("cache-control", HeaderValue::from_static(cc));
                }
                if let Some(etag) = caching.etag {
                    response
                        .headers_mut()
                        .insert("etag", HeaderValue::from_static(etag));
                }
                response
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    base
}

fn refreshing(base: &str, refresh: Duration) -> Arc<Jwks> {
    Arc::new(Jwks::remote(
        client(Duration::from_secs(2), &Tls::default()).unwrap(),
        format!("{base}/jwks"),
        Timing {
            refresh,
            max_stale: Duration::from_secs(3600),
            min_refetch: Duration::from_millis(200),
        },
    ))
}

fn run(jwks: &Arc<Jwks>) -> tokio::task::JoinHandle<()> {
    let jwks = Arc::clone(jwks);
    tokio::spawn(async move { jwks.keep_fresh().await })
}

#[tokio::test]
async fn refreshes_in_the_background_on_the_interval() {
    let served = Arc::new(Served::default());
    let base = serve_jwks(
        Caching {
            cache_control: None,
            etag: None,
        },
        Arc::clone(&served),
    )
    .await;
    let jwks = refreshing(&base, Duration::from_millis(300));
    let task = run(&jwks);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    task.abort();
    let full = served.full.load(Ordering::SeqCst);
    assert!((2..=5).contains(&full), "{full} fetches");
    // No request waited for a fetch: the set is already there.
    assert!(
        jwks.current(Some(common::KID), Algorithm::EdDSA, Instant::now())
            .await
            .is_ok()
    );
}

/// An issuer that withdraws every key is not an outage: the keys go.
#[tokio::test]
async fn withdrawn_keys_stop_working_at_the_next_refresh() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let served = Arc::new(AtomicUsize::new(0));
    let jwks = common::jwks_json(&common::signing_key(7));
    let app = Router::new().route(
        "/jwks",
        get(move || {
            let first = served.fetch_add(1, Ordering::SeqCst) == 0;
            let body = if first {
                jwks.clone()
            } else {
                r#"{"keys":[]}"#.to_owned()
            };
            async move { body }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let jwks = refreshing(&base, Duration::from_secs(300));
    jwks.refresh(Instant::now()).await.unwrap();
    let (kid, alg) = (Some(common::KID), Algorithm::EdDSA);
    let set = jwks.current(kid, alg, Instant::now()).await.unwrap();
    assert!(set.select(kid, alg).is_ok());
    jwks.refresh(Instant::now()).await.unwrap();
    let set = jwks.current(kid, alg, Instant::now()).await.unwrap();
    assert_eq!(set.select(kid, alg).err(), Some(TokenError::UnknownKey));
}

#[tokio::test]
async fn a_shorter_max_age_refreshes_sooner() {
    let served = Arc::new(Served::default());
    let base = serve_jwks(
        Caching {
            cache_control: Some("public, max-age=0"),
            etag: None,
        },
        Arc::clone(&served),
    )
    .await;
    // max-age=0 is held at min_refetch (200 ms), not taken as "fetch now".
    let jwks = refreshing(&base, Duration::from_secs(300));
    let task = run(&jwks);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    task.abort();
    let full = served.full.load(Ordering::SeqCst);
    // Without max-age this would be one fetch.
    assert!((3..=7).contains(&full), "{full} fetches");
}

#[tokio::test]
async fn a_longer_max_age_does_not_delay_the_refresh() {
    let served = Arc::new(Served::default());
    let base = serve_jwks(
        Caching {
            cache_control: Some("max-age=86400"),
            etag: None,
        },
        Arc::clone(&served),
    )
    .await;
    let jwks = refreshing(&base, Duration::from_millis(300));
    let task = run(&jwks);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    task.abort();
    let full = served.full.load(Ordering::SeqCst);
    assert!((2..=5).contains(&full), "{full} fetches");
}

#[tokio::test]
async fn revalidates_with_the_etag() {
    let served = Arc::new(Served::default());
    let base = serve_jwks(
        Caching {
            cache_control: None,
            etag: Some("\"v1\""),
        },
        Arc::clone(&served),
    )
    .await;
    let jwks = refreshing(&base, Duration::from_millis(300));
    let task = run(&jwks);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    task.abort();
    assert_eq!(served.full.load(Ordering::SeqCst), 1);
    assert!(served.not_modified.load(Ordering::SeqCst) >= 2);
    // A 304 keeps the set and counts as a fresh fetch.
    assert!(
        jwks.current(Some(common::KID), Algorithm::EdDSA, Instant::now())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_failing_refresh_is_retried_after_min_refetch() {
    // Nothing listens: every attempt fails, at most once per min_refetch.
    let jwks = refreshing("http://127.0.0.1:9", Duration::from_secs(300));
    let task = run(&jwks);
    tokio::time::sleep(Duration::from_millis(500)).await;
    task.abort();
    assert_eq!(
        jwks.current(Some(common::KID), Algorithm::EdDSA, Instant::now())
            .await
            .err(),
        Some(TokenError::KeysUnavailable)
    );
}

/// Writes the CA and the client certificate and key to a fresh directory.
fn write_pki(pki: &Pki, name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("portero-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = pki
        .client
        .split_once("-----BEGIN PRIVATE KEY-----")
        .unwrap();
    std::fs::write(dir.join("ca.pem"), &pki.ca_pem).unwrap();
    std::fs::write(dir.join("client.pem"), cert).unwrap();
    std::fs::write(
        dir.join("client-key.pem"),
        format!("-----BEGIN PRIVATE KEY-----{key}"),
    )
    .unwrap();
    dir
}

fn mtls_config(base: &str, dir: &std::path::Path, jwks_identity: bool) -> portero::config::Config {
    let d = dir.display();
    let identity = if jwks_identity {
        format!(
            "jwks_client_cert_file = \"{d}/client.pem\"\njwks_client_key_file = \"{d}/client-key.pem\""
        )
    } else {
        String::new()
    };
    portero::config::Config::parse(&format!(
        r#"
[pdp]
url = "{base}"
ca_file = "{d}/ca.pem"
client_cert_file = "{d}/client.pem"
client_key_file = "{d}/client-key.pem"

[auth]
mode = "jwt"
issuer = "{issuer}"
audiences = ["{audience}"]
jwks_url = "{base}/jwks"
jwks_ca_file = "{d}/ca.pem"
{identity}
algorithms = ["EdDSA"]

[[mapping.routes]]
path = "/todos"
"#,
        issuer = common::ISSUER,
        audience = common::AUDIENCE,
    ))
    .unwrap()
}

#[tokio::test]
async fn build_uses_the_certificates_for_discovery_and_the_jwks() {
    let pki = pki();
    let hits = Arc::new(Hits::default());
    let base = serve_mtls(&pki, Arc::clone(&hits)).await;
    let dir = write_pki(&pki, "build-ok");
    let enforcer = portero::server::build(&mtls_config(&base, &dir, true))
        .await
        .unwrap();
    // The metadata, then the JWK Set at startup.
    assert_eq!(hits.0.load(Ordering::SeqCst), 2);
    assert!(
        enforcer
            .jwks()
            .unwrap()
            .current(Some(common::KID), Algorithm::EdDSA, Instant::now())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn build_without_the_jwks_certificate_has_no_keys() {
    let pki = pki();
    let hits = Arc::new(Hits::default());
    let base = serve_mtls(&pki, Arc::clone(&hits)).await;
    let dir = write_pki(&pki, "build-no-jwks-cert");
    let enforcer = portero::server::build(&mtls_config(&base, &dir, false))
        .await
        .unwrap();
    // Only the metadata got through; the PDP's certificate is not lent to
    // the JWK Set fetch.
    assert_eq!(hits.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        enforcer
            .jwks()
            .unwrap()
            .current(Some(common::KID), Algorithm::EdDSA, Instant::now())
            .await
            .err(),
        Some(TokenError::KeysUnavailable)
    );
}
