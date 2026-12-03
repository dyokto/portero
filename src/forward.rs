//! The forward-auth HTTP endpoint, for proxies that ask an authorization
//! service over HTTP and decide on the status code alone:
//!
//! - Traefik `ForwardAuth` middleware
//!   (<https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/forwardauth/>):
//!   sends `X-Forwarded-Method`, `X-Forwarded-Proto`, `X-Forwarded-Host`,
//!   `X-Forwarded-Uri` and `X-Forwarded-For`. "If the service answers with a
//!   2XX code, access is granted"; otherwise the response goes back to the
//!   client. `authResponseHeaders` copies headers from the response onto the
//!   forwarded request.
//! - Caddy `forward_auth`
//!   (<https://caddyserver.com/docs/caddyfile/directives/forward_auth>):
//!   sets `X-Forwarded-Method` and `X-Forwarded-Uri`, plus the
//!   `X-Forwarded-*` headers `reverse_proxy` sets (`-For`, `-Proto`,
//!   `-Host`). A `2xx` grants access and `copy_headers` copies response
//!   headers onto the request.
//! - nginx `auth_request`
//!   (<https://nginx.org/en/docs/http/ngx_http_auth_request_module.html>):
//!   "If the subrequest returns a 2xx response code, the access is allowed.
//!   If it returns 401 or 403, the access is denied with the corresponding
//!   error code. Any other response code returned by the subrequest is
//!   considered an error." The module sets no headers of its own; the
//!   configuration must send them, e.g.
//!   `proxy_set_header X-Original-URI $request_uri;`. The `nginx` preset
//!   reads `X-Original-Method`, `X-Original-URI`, `X-Original-Host` and
//!   `X-Original-Proto`, which `examples/` sets.
//!
//! AuthZEN answers 200 with `{"decision": false}` for a deny; these proxies
//! would read that 200 as an allow. This endpoint turns the decision into a
//! status: 200 allow, 401 no or bad token (with `WWW-Authenticate`), 403
//! deny, and 403 or 503 for a PDP error.
//!
//! All four request headers are required; a request missing one, or
//! carrying one twice, is a 403. These headers are trusted, so the
//! endpoint must be reachable only by the proxy.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;

use crate::enforcer::{Enforcer, Verdict};
use crate::mapping::{HeaderError, HeaderSource, RequestView};

/// Which request headers carry the original method, URI, host and scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardHeaders {
    /// The original method.
    pub method: String,
    /// The original request target (path and query).
    pub uri: String,
    /// The original host.
    pub host: String,
    /// The original scheme.
    pub proto: String,
}

impl ForwardHeaders {
    /// Traefik `ForwardAuth` and Caddy `forward_auth`: `X-Forwarded-*`.
    #[must_use]
    pub fn forwarded() -> Self {
        Self {
            method: "x-forwarded-method".into(),
            uri: "x-forwarded-uri".into(),
            host: "x-forwarded-host".into(),
            proto: "x-forwarded-proto".into(),
        }
    }

    /// nginx `auth_request` with `X-Original-*` set by the configuration.
    #[must_use]
    pub fn original() -> Self {
        Self {
            method: "x-original-method".into(),
            uri: "x-original-uri".into(),
            host: "x-original-host".into(),
            proto: "x-original-proto".into(),
        }
    }
}

struct HttpHeaders<'a>(&'a HeaderMap);

impl HeaderSource for HttpHeaders<'_> {
    fn one(&self, name: &str) -> Result<Option<&str>, HeaderError> {
        let mut values = self.0.get_all(name).iter();
        let Some(first) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() {
            return Err(HeaderError::Repeated);
        }
        first.to_str().map(Some).map_err(|_| HeaderError::Invalid)
    }
}

#[derive(Debug)]
struct Shared {
    enforcer: Arc<Enforcer>,
    names: ForwardHeaders,
}

/// A router serving the endpoint at `path`.
pub fn router(enforcer: Arc<Enforcer>, names: ForwardHeaders, path: &str) -> axum::Router {
    axum::Router::new()
        .route(path, any(check))
        .with_state(Arc::new(Shared { enforcer, names }))
}

fn deny(status: u16, code: &str, challenge: Option<&str>) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
    let mut response = (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        format!(r#"{{"error":"{code}"}}"#),
    )
        .into_response();
    if let Some(challenge) = challenge.and_then(|c| HeaderValue::from_str(c).ok()) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, challenge);
    }
    response
}

async fn check(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    let source = HttpHeaders(&headers);
    let names = &shared.names;
    let read = |name: &str| source.one(name).ok().flatten();
    let (Some(method), Some(uri), Some(host), Some(proto)) = (
        read(&names.method),
        read(&names.uri),
        read(&names.host),
        read(&names.proto),
    ) else {
        tracing::info!(target: "portero::decision", decision = "deny", status = 403, code = "request.missing_forwarded_header", cached = false);
        return deny(403, "request.missing_forwarded_header", None);
    };
    let view = RequestView {
        method,
        scheme: proto,
        host,
        target: uri,
    };
    match shared.enforcer.decide(view, &source).await {
        Verdict::Allow { headers: set } => {
            let mut response = StatusCode::OK.into_response();
            for (name, value) in set.iter() {
                if let (Ok(n), Ok(v)) = (
                    HeaderName::try_from(name.as_str()),
                    HeaderValue::from_str(value),
                ) {
                    response.headers_mut().insert(n, v);
                }
            }
            response
        }
        Verdict::Deny {
            status,
            code,
            challenge,
        } => deny(status, code, challenge),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_lookup_refuses_repeats_and_non_text() {
        let mut map = HeaderMap::new();
        map.append("x-a", HeaderValue::from_static("1"));
        map.append("x-a", HeaderValue::from_static("2"));
        map.insert("x-b", HeaderValue::from_bytes(&[0xff]).unwrap());
        map.insert("x-c", HeaderValue::from_static("ok"));
        let h = HttpHeaders(&map);
        assert_eq!(h.one("x-a"), Err(HeaderError::Repeated));
        assert_eq!(h.one("x-b"), Err(HeaderError::Invalid));
        assert_eq!(h.one("x-c"), Ok(Some("ok")));
        assert_eq!(h.one("x-d"), Ok(None));
    }
}
