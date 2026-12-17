//! Wiring: build the enforcer from a [`Config`] and serve both listeners.

use std::sync::Arc;
use std::time::{Duration, Instant};

use envoy_types::ext_authz::v3::pb::AuthorizationServer;

use crate::cache::DecisionCache;
use crate::config::Config;
use crate::enforcer::{Anonymous, Authn, Enforcer, Responses};
use crate::extauthz::ExtAuthz;
use crate::jwks::{Jwks, KeySet, Timing};
use crate::jwt::Rules;
use crate::pdp::{HttpPdp, Tls, client, discover_endpoint};

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

/// Reads a CA bundle and a client certificate with its key.
fn tls(ca: Option<&str>, cert: Option<&str>, key: Option<&str>) -> Result<Tls, String> {
    let mut identity = None;
    if let (Some(cert), Some(key)) = (cert, key) {
        let mut pem = read(cert)?;
        pem.push(b'\n');
        pem.extend(read(key)?);
        identity = Some(pem);
    }
    Ok(Tls {
        ca_pem: ca.map(read).transpose()?,
        identity_pem: identity,
    })
}

/// Builds the enforcer: reads key and TLS files, discovers the PDP
/// endpoint, and fetches the JWK Set once.
///
/// # Errors
///
/// If a file cannot be read or the PDP metadata is invalid.
pub async fn build(config: &Config) -> Result<Enforcer, String> {
    let timeout = Duration::from_millis(config.pdp.timeout_ms);
    let tls_pdp = tls(
        config.pdp.ca_file.as_deref(),
        config.pdp.client_cert_file.as_deref(),
        config.pdp.client_key_file.as_deref(),
    )?;
    let http = client(timeout, &tls_pdp)?;
    let endpoint = if config.pdp.discovery {
        discover_endpoint(&http, &config.pdp.url)
            .await
            .map_err(|e| format!("pdp discovery: {e}"))?
    } else {
        format!(
            "{}{}",
            config.pdp.url.trim_end_matches('/'),
            crate::pdp::EVALUATION_PATH
        )
    };
    let bearer = match &config.pdp.bearer_token_file {
        Some(path) => Some(
            String::from_utf8(read(path)?)
                .map_err(|_| format!("{path}: not UTF-8"))?
                .trim()
                .to_owned(),
        ),
        None => None,
    };
    tracing::info!(endpoint = %endpoint, "pdp access evaluation endpoint");
    let pdp = HttpPdp::new(http, endpoint)
        .with_bearer(bearer)
        .with_connect_retries(config.pdp.connect_retries);

    let anonymous = Anonymous {
        kind: config.auth.anonymous.kind.clone(),
        id: config.auth.anonymous.id.clone(),
    };
    let authn = if config.auth.mode == "anonymous" {
        Authn::Anonymous(anonymous)
    } else {
        let jwks = if let Some(file) = &config.auth.jwks_file {
            Jwks::fixed(KeySet::from_json(&read(file)?).map_err(|e| format!("{file}: {e}"))?)
        } else {
            let url = config.auth.jwks_url.clone().unwrap_or_default();
            let tls_jwks = tls(
                config.auth.jwks_ca_file.as_deref(),
                config.auth.jwks_client_cert_file.as_deref(),
                config.auth.jwks_client_key_file.as_deref(),
            )?;
            let jwks = Jwks::remote(
                client(Duration::from_secs(5), &tls_jwks)?,
                url,
                Timing {
                    refresh: Duration::from_secs(config.auth.jwks_refresh_s),
                    max_stale: Duration::from_secs(config.auth.jwks_max_stale_s),
                    min_refetch: Duration::from_secs(config.auth.jwks_min_refetch_s),
                },
            );
            if let Err(e) = jwks.refresh(Instant::now()).await {
                // Not fatal: tokens are refused until a fetch succeeds.
                tracing::warn!(error = %e, "initial jwks fetch failed");
            }
            jwks
        };
        Authn::Jwt {
            rules: Rules {
                algorithms: config.algorithms()?,
                issuer: config.auth.issuer.clone().unwrap_or_default(),
                audiences: config.auth.audiences.clone(),
                leeway: config.auth.leeway_s,
                subject_claim: config.auth.subject_claim.clone(),
                property_claims: config.auth.subject_properties.clone(),
                typ: config.auth.typ.clone(),
            },
            jwks,
            subject_type: config.auth.subject_type.clone(),
            anonymous: config.auth.allow_anonymous.then_some(anonymous),
        }
    };
    Ok(Enforcer::new(
        config.mapper()?,
        authn,
        pdp,
        DecisionCache::new(config.cache_settings()),
        Responses {
            on_error_status: config.pdp.on_error,
            subject_header: config.headers.subject.clone(),
            decision_headers: config
                .headers
                .from_decision
                .iter()
                .map(|(h, k)| (h.clone(), k.clone()))
                .collect(),
        },
    ))
}

/// The HTTP router: forward-auth plus `/healthz`.
///
/// # Errors
///
/// For invalid forward-auth header settings.
pub fn http_router(config: &Config, enforcer: Arc<Enforcer>) -> Result<axum::Router, String> {
    Ok(crate::forward::router(
        enforcer,
        config.forward_headers()?,
        &config.server.forward_auth_path,
    )
    .route("/healthz", axum::routing::get(|| async { "ok" })))
}

/// Serves until SIGINT or SIGTERM.
///
/// # Errors
///
/// If a listener cannot bind or a server fails.
pub async fn serve(config: &Config, enforcer: Enforcer) -> Result<(), String> {
    let enforcer = Arc::new(enforcer);
    let refresher = {
        let enforcer = Arc::clone(&enforcer);
        tokio::spawn(async move {
            if let Some(jwks) = enforcer.jwks() {
                jwks.keep_fresh().await;
            }
        })
    };
    let grpc = async {
        let Some(addr) = config.server.grpc_listen else {
            return Ok(());
        };
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("{addr}: {e}"))?;
        tracing::info!(%addr, "ext_authz gRPC listening");
        tonic::transport::Server::builder()
            .add_service(AuthorizationServer::new(ExtAuthz::new(Arc::clone(
                &enforcer,
            ))))
            .serve_with_incoming_shutdown(
                tonic::transport::server::TcpIncoming::from(listener),
                shutdown(),
            )
            .await
            .map_err(|e| format!("grpc: {e}"))
    };
    let http = async {
        let Some(addr) = config.server.http_listen else {
            return Ok(());
        };
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("{addr}: {e}"))?;
        tracing::info!(%addr, path = %config.server.forward_auth_path, "forward-auth HTTP listening");
        axum::serve(listener, http_router(config, Arc::clone(&enforcer))?)
            .with_graceful_shutdown(shutdown())
            .await
            .map_err(|e| format!("http: {e}"))
    };
    let served = tokio::try_join!(grpc, http);
    refresher.abort();
    served?;
    Ok(())
}

/// Resolves on SIGINT or SIGTERM.
async fn shutdown() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        else {
            let _ = interrupt.await;
            return;
        };
        tokio::select! {
            _ = interrupt => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = interrupt.await;
    }
}
