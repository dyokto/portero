//! Envoy ext_authz v3 over gRPC: `envoy.service.auth.v3.Authorization/Check`
//! (`api/envoy/service/auth/v3/external_auth.proto`,
//! <https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/auth/v3/external_auth.proto>).
//!
//! The request is read from `CheckRequest.attributes.request.http`
//! (`AttributeContext.HttpRequest`): `method`, `scheme`, `host`, `path`
//! (which carries the query), and the headers, from `header_map` when Envoy
//! sends it (`encode_raw_headers: true`) and from `headers` otherwise.
//!
//! - Allow: `status` OK with an `OkHttpResponse` that sets the decision
//!   headers and removes every header portero manages but did not set.
//! - Deny: a non-OK `status` with a `DeniedHttpResponse` carrying the HTTP
//!   status (401, 403 or 503), a JSON body `{"error": <code>}`, and for a
//!   401 the RFC 6750 §3 `WWW-Authenticate` challenge.
//!
//! A refused request is answered with a deny, never with a gRPC error, so
//! Envoy's `failure_mode_allow` cannot turn it into an allow. A message
//! tonic cannot decode never reaches this code; Envoy's failure mode decides
//! it, and must be set to deny (`failure_mode_allow: false`, the default).

use std::sync::Arc;

use envoy_types::ext_authz::v3::pb::{
    Authorization, CheckRequest, CheckResponse, HeaderAppendAction, HttpStatusCode,
};
use envoy_types::ext_authz::v3::{
    CheckResponseExt, DeniedHttpResponseBuilder, OkHttpResponseBuilder,
};
use envoy_types::pb::envoy::service::auth::v3::attribute_context::HttpRequest;
use tonic::{Request, Response, Status};

use crate::enforcer::{Enforcer, Verdict};
use crate::mapping::{HeaderError, HeaderSource, RequestView};

/// The ext_authz service. Serve it with
/// `envoy_types::ext_authz::v3::pb::AuthorizationServer::new(ExtAuthz::new(enforcer))`.
#[derive(Debug, Clone)]
pub struct ExtAuthz {
    enforcer: Arc<Enforcer>,
}

impl ExtAuthz {
    /// Wraps `enforcer`.
    #[must_use]
    pub fn new(enforcer: Arc<Enforcer>) -> Self {
        Self { enforcer }
    }
}

/// The headers of an `AttributeContext.HttpRequest`.
struct EnvoyHeaders<'a>(&'a HttpRequest);

impl HeaderSource for EnvoyHeaders<'_> {
    fn one(&self, name: &str) -> Result<Option<&str>, HeaderError> {
        match &self.0.header_map {
            Some(map) if !map.headers.is_empty() => {
                let mut found = None;
                for h in &map.headers {
                    if !h.key.eq_ignore_ascii_case(name) {
                        continue;
                    }
                    if found.is_some() {
                        return Err(HeaderError::Repeated);
                    }
                    let value = if h.raw_value.is_empty() {
                        h.value.as_str()
                    } else {
                        std::str::from_utf8(&h.raw_value).map_err(|_| HeaderError::Invalid)?
                    };
                    found = Some(value);
                }
                found.map(checked).transpose()
            }
            // Envoy lowercases the keys of `headers` and joins repeated
            // headers with a comma.
            _ => self.0.headers.get(name).map(|v| checked(v)).transpose(),
        }
    }
}

/// A header value as text: visible ASCII, spaces and tabs only. A proxy
/// that decoded bytes lossily leaves U+FFFD, which is refused here.
fn checked(value: &str) -> Result<&str, HeaderError> {
    if value
        .bytes()
        .all(|b| b == b'\t' || b == b' ' || b.is_ascii_graphic())
    {
        Ok(value)
    } else {
        Err(HeaderError::Invalid)
    }
}

fn status_code(status: u16) -> HttpStatusCode {
    match status {
        401 => HttpStatusCode::Unauthorized,
        403 => HttpStatusCode::Forbidden,
        503 => HttpStatusCode::ServiceUnavailable,
        _ => HttpStatusCode::InternalServerError,
    }
}

/// The `CheckResponse` for a deny.
#[must_use]
pub fn denied(status: u16, code: &str, challenge: Option<&str>) -> CheckResponse {
    let mut denied = DeniedHttpResponseBuilder::new();
    denied
        .set_http_status(status_code(status))
        .add_header("content-type", "application/json", None, false)
        .set_body(format!(r#"{{"error":"{code}"}}"#));
    if let Some(challenge) = challenge {
        denied.add_header("www-authenticate", challenge, None, false);
    }
    let grpc = if status == 401 {
        Status::unauthenticated(code.to_owned())
    } else {
        Status::permission_denied(code.to_owned())
    };
    let mut response = CheckResponse::new();
    response.set_status(grpc).set_http_response(denied);
    response
}

impl ExtAuthz {
    /// The response to `request`.
    pub async fn respond(&self, request: &CheckRequest) -> CheckResponse {
        let Some(http) = request
            .attributes
            .as_ref()
            .and_then(|a| a.request.as_ref())
            .and_then(|r| r.http.as_ref())
        else {
            tracing::info!(target: "portero::decision", decision = "deny", status = 403, code = "request.no_http_attributes", cached = false);
            return denied(403, "request.no_http_attributes", None);
        };
        let headers = EnvoyHeaders(http);
        let view = RequestView {
            method: &http.method,
            scheme: &http.scheme,
            host: &http.host,
            target: &http.path,
        };
        match self.enforcer.decide(view, &headers).await {
            Verdict::Allow { headers: set } => {
                let mut ok = OkHttpResponseBuilder::new();
                for name in self.enforcer.managed_headers() {
                    if !set.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
                        ok.remove_header(name);
                    }
                }
                for (name, value) in set.iter() {
                    ok.add_header(
                        name,
                        value,
                        Some(HeaderAppendAction::OverwriteIfExistsOrAdd),
                        false,
                    );
                }
                let mut response = CheckResponse::new();
                response
                    .set_status(Status::ok("allowed"))
                    .set_http_response(ok);
                response
            }
            Verdict::Deny {
                status,
                code,
                challenge,
            } => denied(status, code, challenge),
        }
    }
}

#[tonic::async_trait]
impl Authorization for ExtAuthz {
    async fn check(
        &self,
        request: Request<CheckRequest>,
    ) -> Result<Response<CheckResponse>, Status> {
        Ok(Response::new(self.respond(request.get_ref()).await))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use envoy_types::pb::envoy::config::core::v3::{HeaderMap, HeaderValue};
    use envoy_types::pb::envoy::service::auth::v3::check_response::HttpResponse as Http;

    #[test]
    fn header_map_is_preferred_and_repeats_are_refused() {
        // envoy-types marks its messages #[non_exhaustive], so build them
        // from Default and set the fields.
        let hv = |k: &str, v: &str, raw: &[u8]| {
            let mut h = HeaderValue::default();
            h.key = k.into();
            h.value = v.into();
            h.raw_value = raw.to_vec();
            h
        };
        let with_map = |headers: Vec<HeaderValue>| {
            let mut map = HeaderMap::default();
            map.headers = headers;
            let mut http = HttpRequest::default();
            http.header_map = Some(map);
            http
        };
        let mut http = with_map(vec![
            hv("Authorization", "", b"Bearer x"),
            hv("x-a", "1", b""),
            hv("x-a", "2", b""),
        ]);
        http.headers
            .insert("authorization".into(), "ignored".into());
        let h = EnvoyHeaders(&http);
        assert_eq!(h.one("authorization"), Ok(Some("Bearer x")));
        assert_eq!(h.one("x-a"), Err(HeaderError::Repeated));
        assert_eq!(h.one("x-b"), Ok(None));

        let http = with_map(vec![hv("x-bad", "", &[0xff]), hv("x-ctl", "a\u{1}b", b"")]);
        let h = EnvoyHeaders(&http);
        assert_eq!(h.one("x-bad"), Err(HeaderError::Invalid));
        assert_eq!(h.one("x-ctl"), Err(HeaderError::Invalid));

        let mut http = HttpRequest::default();
        http.headers.insert("x-r".into(), "\u{FFFD}".into());
        assert_eq!(EnvoyHeaders(&http).one("x-r"), Err(HeaderError::Invalid));
    }

    #[test]
    fn denied_carries_status_body_and_challenge() {
        for status in [401u16, 403, 503] {
            let r = denied(status, "x.y", Some("Bearer"));
            let Some(Http::DeniedResponse(d)) = r.http_response else {
                panic!("denied")
            };
            assert_eq!(d.status.map(|s| s.code), Some(i32::from(status)));
            assert_eq!(d.body, r#"{"error":"x.y"}"#);
            assert!(
                d.headers
                    .iter()
                    .filter_map(|h| h.header.as_ref())
                    .any(|h| h.key == "www-authenticate")
            );
            assert_ne!(r.status.map(|s| s.code), Some(0));
        }
    }
}
