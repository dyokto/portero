//! The AuthZEN PDP client.
//!
//! - Access evaluation: `POST` the §6.1 request to the access evaluation
//!   endpoint (AuthZEN 1.0 §10.1, default path `/access/v1/evaluation`),
//!   with `X-Request-ID` (§10.1.3). The response must be 200 with a §6.2
//!   body whose `decision` (§5.5) is a JSON boolean; anything else is an
//!   error, and every error is a deny. The response parser, and the check
//!   that an echoed `X-Request-ID` matches, come from `visado-authzen`.
//! - Discovery: the PDP metadata document at
//!   `/.well-known/authzen-configuration` (§9.2), fetched with the same
//!   client and TLS material as the evaluations, whose
//!   `policy_decision_point` must equal the configured PDP identifier and
//!   whose `access_evaluation_endpoint` (§9.1.1) is used. If the document is
//!   absent (404) or the PDP is down at startup, the §10.1 default path is
//!   used.
//! - Retries happen only when the connection could not be established, so
//!   a request the PDP may have seen is never sent twice. A timeout is not
//!   retried.
//! - Optional bearer token and mTLS client certificate towards the PDP.

use std::time::Duration;

use visado_authzen::{Decision, MAX_RESPONSE_LEN, PdpError, parse_response};

/// The AuthZEN 1.0 §10.1 default path of the access evaluation endpoint.
pub const EVALUATION_PATH: &str = "/access/v1/evaluation";

/// TLS material for reaching the PDP.
#[derive(Debug, Clone, Default)]
pub struct Tls {
    /// PEM CA bundle to trust instead of the platform roots.
    pub ca_pem: Option<Vec<u8>>,
    /// PEM client certificate chain followed by its private key, for mTLS.
    pub identity_pem: Option<Vec<u8>>,
}

/// Installs aws-lc-rs as the process-wide rustls crypto provider, unless one
/// is already installed. reqwest is built without a bundled provider, and
/// visado-authzen installs whichever provider its features select when it
/// finds none, so this runs before any client is built, discovery included,
/// and the choice does not depend on visado's features. aws-lc-rs offers
/// post-quantum key exchange (X25519MLKEM768).
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// A reqwest builder with the aws-lc-rs crypto provider, no redirects, and
/// the given TLS material.
///
/// # Errors
///
/// If a PEM document does not parse.
pub fn client(timeout: Duration, tls: &Tls) -> Result<reqwest::Client, String> {
    install_crypto_provider();
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(ca) = &tls.ca_pem {
        let certs = reqwest::Certificate::from_pem_bundle(ca).map_err(|e| format!("ca: {e}"))?;
        builder = builder.tls_certs_only(certs);
    }
    if let Some(identity) = &tls.identity_pem {
        let identity = reqwest::Identity::from_pem(identity)
            .map_err(|e| format!("client certificate: {e}"))?;
        builder = builder.identity(identity);
    }
    builder.build().map_err(|e| e.to_string())
}

/// A PDP reached over HTTPS (or HTTP).
#[derive(Clone)]
pub struct HttpPdp {
    client: reqwest::Client,
    endpoint: String,
    bearer: Option<String>,
    connect_retries: u32,
}

impl std::fmt::Debug for HttpPdp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpPdp")
            .field("endpoint", &self.endpoint)
            .field("bearer", &self.bearer.as_ref().map(|_| "<redacted>"))
            .field("connect_retries", &self.connect_retries)
            .finish_non_exhaustive()
    }
}

impl HttpPdp {
    /// A client for the access evaluation endpoint `endpoint`.
    #[must_use]
    pub fn new(client: reqwest::Client, endpoint: String) -> Self {
        Self {
            client,
            endpoint,
            bearer: None,
            connect_retries: 0,
        }
    }

    /// Authenticates to the PDP with a bearer token.
    #[must_use]
    pub fn with_bearer(mut self, token: Option<String>) -> Self {
        self.bearer = token;
        self
    }

    /// Retries up to `n` times when the connection cannot be established.
    #[must_use]
    pub const fn with_connect_retries(mut self, n: u32) -> Self {
        self.connect_retries = n;
        self
    }

    /// The access evaluation endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Sends `body`, a serialized §6.1 request, and returns the decision.
    ///
    /// # Errors
    ///
    /// A [`PdpError`]; the caller denies on every one.
    pub async fn evaluate(&self, body: Vec<u8>, request_id: &str) -> Result<Decision, PdpError> {
        let mut attempt = 0;
        let mut body = Some(body);
        let response = loop {
            // Copy the body only while a retry is still possible.
            let payload = if attempt < self.connect_retries {
                body.clone()
            } else {
                body.take()
            }
            .unwrap_or_default();
            let mut http = self
                .client
                .post(&self.endpoint)
                .header("content-type", "application/json")
                .header("accept", "application/json")
                .header("x-request-id", request_id)
                .body(payload);
            if let Some(token) = &self.bearer {
                http = http.bearer_auth(token);
            }
            match http.send().await {
                Ok(response) => break response,
                Err(e) if e.is_connect() && !e.is_timeout() && attempt < self.connect_retries => {
                    attempt += 1;
                    tracing::debug!(attempt, error = %e, "pdp connect failed, retrying");
                    tokio::time::sleep(Duration::from_millis(10 * u64::from(attempt))).await;
                }
                Err(e) => return Err(PdpError::Unavailable(e.to_string())),
            }
        };
        if response.status() != reqwest::StatusCode::OK {
            return Err(PdpError::Status(response.status().as_u16()));
        }
        if let Some(echo) = response.headers().get("x-request-id")
            && echo.as_bytes() != request_id.as_bytes()
        {
            return Err(PdpError::RequestIdMismatch);
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_RESPONSE_LEN as u64)
        {
            return Err(PdpError::InvalidResponse);
        }
        let mut response = response;
        let mut buf = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| PdpError::Unavailable(e.to_string()))?
        {
            if buf.len() + chunk.len() > MAX_RESPONSE_LEN {
                return Err(PdpError::InvalidResponse);
            }
            buf.extend_from_slice(&chunk);
        }
        parse_response(&buf)
    }
}

/// The largest PDP metadata document read, in bytes.
pub const MAX_METADATA_LEN: usize = 64 * 1024;

/// The access evaluation endpoint of the PDP identified by `pdp`: the one
/// its metadata names (§9.2), or `{pdp}/access/v1/evaluation` if the PDP
/// publishes no metadata or cannot be reached yet.
///
/// The metadata is fetched with `client`, the same client that calls the
/// PDP, so a PDP that asks for a client certificate gets one here too.
/// The document's `policy_decision_point` must equal `pdp` exactly
/// (§9.2.3).
///
/// # Errors
///
/// If the metadata document exists but is invalid or names a different
/// PDP: that is a misconfiguration, and portero does not start.
pub async fn discover_endpoint(client: &reqwest::Client, pdp: &str) -> Result<String, PdpError> {
    install_crypto_provider();
    let fallback = format!("{}{EVALUATION_PATH}", pdp.trim_end_matches('/'));
    match discover(client, pdp).await {
        Ok(endpoint) => Ok(endpoint),
        Err(PdpError::Status(404)) => Ok(fallback),
        Err(PdpError::Unavailable(error)) => {
            // Also a refused certificate or an untrusted server: say so, since
            // the default path is then used until the next restart.
            tracing::warn!(%error, endpoint = %fallback, "pdp metadata unavailable, using the default path");
            Ok(fallback)
        }
        Err(e) => Err(e),
    }
}

async fn discover(client: &reqwest::Client, pdp: &str) -> Result<String, PdpError> {
    let url = visado_authzen::metadata_url(pdp).ok_or(PdpError::InvalidResponse)?;
    let mut response = client
        .get(url)
        .header("accept", "application/json")
        .send()
        .await
        .map_err(|e| PdpError::Unavailable(e.to_string()))?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(PdpError::Status(response.status().as_u16()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| PdpError::Unavailable(e.to_string()))?
    {
        if body.len() + chunk.len() > MAX_METADATA_LEN {
            return Err(PdpError::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    let metadata: serde_json::Value =
        serde_json::from_slice(&body).map_err(|_| PdpError::InvalidResponse)?;
    if metadata["policy_decision_point"].as_str() != Some(pdp) {
        return Err(PdpError::InvalidResponse);
    }
    metadata["access_evaluation_endpoint"]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or(PdpError::InvalidResponse)
}
