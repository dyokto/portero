//! The decision: map, authenticate, look up the cache, ask the PDP.
//!
//! Order of checks, each a deny on failure:
//!
//! 1. Map the request ([`crate::mapping`]): 403.
//! 2. Authenticate the caller ([`crate::jwt`]): 401 with an RFC 6750 §3
//!    `WWW-Authenticate` challenge. A request with a token that fails is
//!    never downgraded to the anonymous subject.
//! 3. Look up the cache ([`crate::cache`]).
//! 4. Ask the PDP ([`crate::pdp`]): `decision: false` is 403; a PDP error
//!    is the configured `on_error` status (403 or 503) and is not cached.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde_json::{Map, Value};
use tracing::Instrument as _;

use crate::cache::{Cached, DecisionCache, Headers};
use crate::jwks::Jwks;
use crate::jwt::{Identity, Rules, TokenError, bearer_token, inspect, verify};
use crate::mapping::{
    Evaluation, HeaderError, HeaderSource, Mapper, RequestView, ResourceId, SubjectRef,
};
use crate::pdp::HttpPdp;

/// RFC 6750 §3 challenge for a request without credentials.
pub const CHALLENGE_MISSING: &str = r#"Bearer realm="portero""#;
/// RFC 6750 §3.1 challenge for a token that failed verification.
pub const CHALLENGE_INVALID: &str = r#"Bearer realm="portero", error="invalid_token""#;

/// A fixed subject for requests without a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anonymous {
    /// `subject.type`.
    pub kind: String,
    /// `subject.id`.
    pub id: String,
}

/// How callers are identified.
// One value per process, so the size difference costs nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Authn {
    /// A bearer JWT is verified; without one, the request is denied, or
    /// gets `anonymous` if set.
    Jwt {
        /// Claim checks.
        rules: Rules,
        /// Verification keys.
        jwks: Jwks,
        /// `subject.type` for verified callers.
        subject_type: String,
        /// The subject for requests without an `Authorization` header.
        anonymous: Option<Anonymous>,
    },
    /// Every request is the anonymous subject; `Authorization` is ignored.
    Anonymous(Anonymous),
}

/// The answer for the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Let the request through, adding `headers`.
    Allow {
        /// Headers to set on the upstream request.
        headers: Headers,
    },
    /// Refuse it.
    Deny {
        /// HTTP status for the client.
        status: u16,
        /// Reason code.
        code: &'static str,
        /// `WWW-Authenticate` value, for a 401.
        challenge: Option<&'static str>,
    },
}

/// Settings that shape responses.
#[derive(Debug, Clone, Default)]
pub struct Responses {
    /// Status for a PDP error: 403 or 503.
    pub on_error_status: u16,
    /// If set, an allowed request gets the subject id in this header.
    pub subject_header: Option<String>,
    /// `(header, key)`: an allowed request gets the string value of
    /// `key` in the decision's `context` (AuthZEN 1.0 §5.5.1) as `header`.
    pub decision_headers: Vec<(String, String)>,
}

/// Decides requests.
#[derive(Debug)]
pub struct Enforcer {
    mapper: Mapper,
    authn: Authn,
    pdp: HttpPdp,
    cache: DecisionCache,
    responses: Responses,
}

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn request_id<H: HeaderSource + ?Sized>(headers: &H) -> String {
    if let Ok(Some(id)) = headers.one("x-request-id")
        && !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_graphic())
    {
        return id.to_owned();
    }
    let seq = REQUEST_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("portero-{:x}-{seq:x}", std::process::id())
}

/// Whether `value` can be sent as an HTTP field value (RFC 9110 §5.5)
/// without any proxy rewriting it: visible ASCII and inner spaces.
fn header_safe(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4096
        && value.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        && !value.starts_with(' ')
        && !value.ends_with(' ')
}

impl Enforcer {
    /// An enforcer.
    #[must_use]
    pub fn new(
        mapper: Mapper,
        authn: Authn,
        pdp: HttpPdp,
        cache: DecisionCache,
        responses: Responses,
    ) -> Self {
        Self {
            mapper,
            authn,
            pdp,
            cache,
            responses,
        }
    }

    /// The cache, for tests and metrics.
    #[must_use]
    pub fn cache(&self) -> &DecisionCache {
        &self.cache
    }

    /// Every header name an allow may set. A proxy that can remove request
    /// headers (Envoy) removes these first, so a client cannot send its own
    /// value for a header the PDP decided not to set.
    pub fn managed_headers(&self) -> impl Iterator<Item = &str> {
        self.responses
            .subject_header
            .iter()
            .map(String::as_str)
            .chain(
                self.responses
                    .decision_headers
                    .iter()
                    .map(|(h, _)| h.as_str()),
            )
    }

    /// The verification keys, when callers are identified by JWT.
    #[must_use]
    pub fn jwks(&self) -> Option<&Jwks> {
        match &self.authn {
            Authn::Jwt { jwks, .. } => Some(jwks),
            Authn::Anonymous(_) => None,
        }
    }

    async fn authenticate<H: HeaderSource + ?Sized>(
        &self,
        headers: &H,
        now: Instant,
    ) -> Result<Option<Identity>, TokenError> {
        let Authn::Jwt {
            rules,
            jwks,
            anonymous,
            ..
        } = &self.authn
        else {
            return Ok(None);
        };
        let value = match headers.one("authorization") {
            Ok(Some(v)) => v,
            Ok(None) if anonymous.is_some() => return Ok(None),
            Ok(None) => return Err(TokenError::Missing),
            Err(HeaderError::Repeated | HeaderError::Invalid) => return Err(TokenError::BadScheme),
        };
        let token = bearer_token(value)?;
        let header = inspect(token, &rules.algorithms)?;
        let keys = jwks.current(header.kid.as_deref(), header.alg, now).await?;
        let key = keys.select(header.kid.as_deref(), header.alg)?;
        verify(token, &header, key, rules).map(Some)
    }

    fn deny(&self, error: TokenError) -> Verdict {
        match error {
            TokenError::KeysUnavailable => Verdict::Deny {
                status: self.responses.on_error_status,
                code: error.code(),
                challenge: None,
            },
            TokenError::Missing => Verdict::Deny {
                status: 401,
                code: error.code(),
                challenge: Some(CHALLENGE_MISSING),
            },
            _ => Verdict::Deny {
                status: 401,
                code: error.code(),
                challenge: Some(CHALLENGE_INVALID),
            },
        }
    }

    fn allow_headers(
        &self,
        subject: &SubjectRef<'_>,
        context: Option<&Map<String, Value>>,
    ) -> Headers {
        let mut out = Vec::new();
        if let Some(name) = &self.responses.subject_header
            && header_safe(subject.id)
        {
            out.push((name.clone(), subject.id.to_owned()));
        }
        for (header, key) in &self.responses.decision_headers {
            if let Some(Value::String(v)) = context.and_then(|c| c.get(key))
                && header_safe(v)
            {
                out.push((header.clone(), v.clone()));
            }
        }
        Arc::from(out)
    }

    /// Decides `request`. Emits one `portero::decision` log line and one
    /// `portero.check` span.
    pub async fn decide<H: HeaderSource + ?Sized>(
        &self,
        request: RequestView<'_>,
        headers: &H,
    ) -> Verdict {
        let span = tracing::info_span!(
            "portero.check",
            http.request.method = request.method,
            url.path = tracing::field::Empty,
            portero.decision = tracing::field::Empty,
            portero.code = tracing::field::Empty,
            portero.cached = tracing::field::Empty,
        );
        self.decide_in_span(request, headers, &span)
            .instrument(span.clone())
            .await
    }

    #[allow(clippy::too_many_lines)]
    async fn decide_in_span<H: HeaderSource + ?Sized>(
        &self,
        request: RequestView<'_>,
        headers: &H,
        span: &tracing::Span,
    ) -> Verdict {
        let started = Instant::now();
        let log = |verdict: &Verdict,
                   cached: bool,
                   subject: Option<&SubjectRef<'_>>,
                   route: Option<&str>,
                   resource: Option<(&str, &str)>,
                   action: Option<&str>| {
            let (decision, status, code) = match verdict {
                Verdict::Allow { .. } => ("allow", 200, "allow"),
                Verdict::Deny { status, code, .. } => ("deny", *status, *code),
            };
            span.record("portero.decision", decision);
            span.record("portero.code", code);
            span.record("portero.cached", cached);
            tracing::info!(
                target: "portero::decision",
                decision,
                status,
                code,
                cached,
                method = request.method,
                host = request.host,
                target = request.target,
                route,
                subject_type = subject.map(|s| s.kind),
                subject_id = subject.map(|s| s.id),
                action,
                resource_type = resource.map(|r| r.0),
                resource_id = resource.map(|r| r.1),
                elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
            );
        };

        let mapped = match self.mapper.map(request, headers) {
            Ok(m) => m,
            Err(e) => {
                let v = Verdict::Deny {
                    status: 403,
                    code: e.code(),
                    challenge: None,
                };
                log(&v, false, None, None, None, None);
                return v;
            }
        };
        span.record("url.path", mapped.path);
        let resource_id: &str = match &mapped.resource_id {
            ResourceId::Text(t) => t,
            ResourceId::Uri => "<uri>",
        };

        let identity = match self.authenticate(headers, started).await {
            Ok(identity) => identity,
            Err(e) => {
                let v = self.deny(e);
                log(
                    &v,
                    false,
                    None,
                    mapped.route,
                    Some((mapped.resource_type, resource_id)),
                    Some(mapped.action),
                );
                return v;
            }
        };
        let subject = match (&identity, &self.authn) {
            (Some(i), Authn::Jwt { subject_type, .. }) => SubjectRef {
                kind: subject_type,
                id: &i.id,
                properties: i.properties.as_ref(),
            },
            (
                None,
                Authn::Jwt {
                    anonymous: Some(a), ..
                },
            )
            | (_, Authn::Anonymous(a)) => SubjectRef {
                kind: &a.kind,
                id: &a.id,
                properties: None,
            },
            (
                _,
                Authn::Jwt {
                    anonymous: None, ..
                },
            ) => {
                // authenticate() returns None only when anonymous is set.
                let v = self.deny(TokenError::Missing);
                log(&v, false, None, mapped.route, None, Some(mapped.action));
                return v;
            }
        };
        let evaluation = Evaluation {
            subject,
            mapped: &mapped,
        };
        let resource = || Some((mapped.resource_type, resource_id));

        let key = if self.cache.enabled() {
            crate::cache::key_of(&evaluation).ok()
        } else {
            None
        };
        if let Some(key) = &key
            && let Some(hit) = self.cache.get(key, Instant::now())
        {
            let v = if hit.allowed {
                Verdict::Allow {
                    headers: hit.headers,
                }
            } else {
                Verdict::Deny {
                    status: 403,
                    code: "pdp.deny",
                    challenge: None,
                }
            };
            log(
                &v,
                true,
                Some(&subject),
                mapped.route,
                resource(),
                Some(mapped.action),
            );
            return v;
        }

        let pdp_error = |code| Verdict::Deny {
            status: self.responses.on_error_status,
            code,
            challenge: None,
        };
        let Ok(body) = serde_json::to_vec(&evaluation) else {
            let v = pdp_error("internal.serialize");
            log(
                &v,
                false,
                Some(&subject),
                mapped.route,
                resource(),
                Some(mapped.action),
            );
            return v;
        };
        let id = request_id(headers);
        let v = match self.pdp.evaluate(body, &id).await {
            Ok(decision) => {
                let cached = Cached {
                    allowed: decision.allowed,
                    headers: if decision.allowed {
                        self.allow_headers(&subject, decision.context.as_ref())
                    } else {
                        Arc::from([])
                    },
                };
                let v = if cached.allowed {
                    Verdict::Allow {
                        headers: Arc::clone(&cached.headers),
                    }
                } else {
                    Verdict::Deny {
                        status: 403,
                        code: "pdp.deny",
                        challenge: None,
                    }
                };
                if let Some(key) = key {
                    self.cache.insert(key, cached, Instant::now());
                }
                v
            }
            Err(e) => {
                tracing::warn!(request_id = %id, error = %e, "pdp error");
                pdp_error(e.code())
            }
        };
        log(
            &v,
            false,
            Some(&subject),
            mapped.route,
            resource(),
            Some(mapped.action),
        );
        v
    }
}
