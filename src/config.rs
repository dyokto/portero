//! The configuration file (TOML).
//!
//! TOML rather than YAML: values have one type each (no YAML 1.1 `no` read
//! as `false`), the Rust TOML parser is maintained while `serde_yaml` is
//! archived, and it is what visado and the rest of dyokto use. Unknown keys
//! are errors, so a typo cannot silently turn a check off.
//!
//! Every value is checked at startup; a configuration that would weaken a
//! check (an HMAC or `none` algorithm, `authorization` in the context
//! headers, a route template that can never match) does not load.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use serde::Deserialize;

use crate::cache::Settings;
use crate::forward::ForwardHeaders;
use crate::jwt::parse_algorithm;
use crate::mapping::{
    FORBIDDEN_CONTEXT_HEADERS, IdSource, MAX_CONTEXT_HEADERS, Mapper, Route, Unmatched,
};
use crate::route::Template;

/// The whole file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Listeners.
    #[serde(default)]
    pub server: Server,
    /// The PDP.
    pub pdp: Pdp,
    /// Caller authentication.
    pub auth: Auth,
    /// The decision cache.
    #[serde(default)]
    pub cache: Cache,
    /// Request mapping.
    #[serde(default)]
    pub mapping: Mapping,
    /// Headers added to allowed requests.
    #[serde(default)]
    pub headers: Headers,
    /// Tracing export.
    #[serde(default)]
    pub telemetry: Telemetry,
}

/// `[server]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// Envoy ext_authz gRPC listener; `"off"` turns it off.
    #[serde(default = "default_grpc", deserialize_with = "listen")]
    pub grpc_listen: Option<SocketAddr>,
    /// Forward-auth and health HTTP listener; `"off"` turns it off.
    #[serde(default = "default_http", deserialize_with = "listen")]
    pub http_listen: Option<SocketAddr>,
    /// Path of the forward-auth endpoint.
    #[serde(default = "default_forward_path")]
    pub forward_auth_path: String,
    /// `"forwarded"` (Traefik, Caddy), `"original"` (nginx), or a table
    /// naming the four headers.
    #[serde(default)]
    pub forward_headers: ForwardHeadersConfig,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            grpc_listen: default_grpc(),
            http_listen: default_http(),
            forward_auth_path: default_forward_path(),
            forward_headers: ForwardHeadersConfig::default(),
        }
    }
}

#[allow(clippy::unnecessary_wraps)]
fn default_grpc() -> Option<SocketAddr> {
    Some(SocketAddr::from(([0, 0, 0, 0], 9191)))
}
#[allow(clippy::unnecessary_wraps)]
fn default_http() -> Option<SocketAddr> {
    Some(SocketAddr::from(([0, 0, 0, 0], 8080)))
}
fn listen<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<SocketAddr>, D::Error> {
    let s = String::deserialize(d)?;
    if s == "off" {
        return Ok(None);
    }
    s.parse().map(Some).map_err(serde::de::Error::custom)
}
fn default_forward_path() -> String {
    "/forward-auth".into()
}

/// Which headers the forward-auth endpoint reads.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum ForwardHeadersConfig {
    /// `"forwarded"` or `"original"`.
    Preset(String),
    /// Explicit names.
    Custom {
        /// Method header.
        method: String,
        /// Request target header.
        uri: String,
        /// Host header.
        host: String,
        /// Scheme header.
        proto: String,
    },
}

impl Default for ForwardHeadersConfig {
    fn default() -> Self {
        Self::Preset("forwarded".into())
    }
}

/// `[pdp]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pdp {
    /// The PDP identifier (AuthZEN 1.0 §9.1.1 `policy_decision_point`), e.g.
    /// `https://pdp.example`.
    pub url: String,
    /// Read the endpoint from `/.well-known/authzen-configuration` (§9.2).
    #[serde(default = "yes")]
    pub discovery: bool,
    /// Per-attempt timeout, in milliseconds.
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    /// Retries when the connection cannot be established.
    #[serde(default = "one")]
    pub connect_retries: u32,
    /// Status for a PDP error: 403 or 503.
    #[serde(default = "default_on_error")]
    pub on_error: u16,
    /// File holding a bearer token for the PDP.
    pub bearer_token_file: Option<String>,
    /// PEM CA bundle that replaces the platform roots.
    pub ca_file: Option<String>,
    /// PEM client certificate chain, for mTLS.
    pub client_cert_file: Option<String>,
    /// PEM client private key, for mTLS.
    pub client_key_file: Option<String>,
}

const fn yes() -> bool {
    true
}
const fn one() -> u32 {
    1
}
const fn default_timeout() -> u64 {
    500
}
const fn default_on_error() -> u16 {
    503
}

/// `[auth]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    /// `"jwt"` or `"anonymous"`.
    pub mode: String,
    /// Required `iss`.
    pub issuer: Option<String>,
    /// Accepted `aud` values.
    #[serde(default)]
    pub audiences: Vec<String>,
    /// JWK Set URL.
    pub jwks_url: Option<String>,
    /// JWK Set file, instead of a URL.
    pub jwks_file: Option<String>,
    /// PEM CA bundle that replaces the platform roots for `jwks_url`.
    pub jwks_ca_file: Option<String>,
    /// PEM client certificate chain presented to `jwks_url`, for mTLS.
    pub jwks_client_cert_file: Option<String>,
    /// PEM client private key for `jwks_client_cert_file`.
    pub jwks_client_key_file: Option<String>,
    /// Accepted `alg` values.
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<String>,
    /// Clock skew on `exp` and `nbf`, seconds.
    #[serde(default = "default_leeway")]
    pub leeway_s: u64,
    /// Required header `typ`, e.g. `at+jwt`.
    pub typ: Option<String>,
    /// `subject.type` for verified callers.
    #[serde(default = "default_subject_type")]
    pub subject_type: String,
    /// The claim that is `subject.id`.
    #[serde(default = "default_subject_claim")]
    pub subject_claim: String,
    /// Claims copied into `subject.properties`.
    #[serde(default)]
    pub subject_properties: Vec<String>,
    /// Requests without `Authorization` get the anonymous subject.
    #[serde(default)]
    pub allow_anonymous: bool,
    /// The anonymous subject.
    #[serde(default)]
    pub anonymous: AnonymousSubject,
    /// Refresh the JWK Set after this many seconds.
    #[serde(default = "default_refresh")]
    pub jwks_refresh_s: u64,
    /// Refuse all tokens once the last good JWK Set is this old.
    #[serde(default = "default_max_stale")]
    pub jwks_max_stale_s: u64,
    /// Fetch the JWK Set at most once per this many seconds.
    #[serde(default = "default_min_refetch")]
    pub jwks_min_refetch_s: u64,
}

fn default_algorithms() -> Vec<String> {
    vec!["RS256".into(), "ES256".into(), "EdDSA".into()]
}
const fn default_leeway() -> u64 {
    30
}
fn default_subject_type() -> String {
    "identity".into()
}
fn default_subject_claim() -> String {
    "sub".into()
}
const fn default_refresh() -> u64 {
    300
}
const fn default_max_stale() -> u64 {
    3600
}
const fn default_min_refetch() -> u64 {
    30
}

/// `[auth.anonymous]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnonymousSubject {
    /// `subject.type`.
    #[serde(rename = "type", default = "anon")]
    pub kind: String,
    /// `subject.id`.
    #[serde(default = "anon")]
    pub id: String,
}

impl Default for AnonymousSubject {
    fn default() -> Self {
        Self {
            kind: anon(),
            id: anon(),
        }
    }
}

fn anon() -> String {
    "anonymous".into()
}

/// `[cache]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cache {
    /// The most entries; 0 turns the cache off.
    #[serde(default = "default_entries")]
    pub max_entries: usize,
    /// Seconds an allow is reused; 0 to never cache allows.
    #[serde(default = "default_allow_ttl")]
    pub allow_ttl_s: u64,
    /// Seconds a deny is reused; 0 to never cache denies.
    #[serde(default = "default_deny_ttl")]
    pub deny_ttl_s: u64,
}

impl Default for Cache {
    fn default() -> Self {
        Self {
            max_entries: default_entries(),
            allow_ttl_s: default_allow_ttl(),
            deny_ttl_s: default_deny_ttl(),
        }
    }
}

const fn default_entries() -> usize {
    10_000
}
const fn default_allow_ttl() -> u64 {
    30
}
const fn default_deny_ttl() -> u64 {
    5
}

/// `[mapping]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    /// `"deny"` (default) or `"uri"`.
    #[serde(default)]
    pub unmatched: Option<String>,
    /// Lowercase header names copied into `context.headers`.
    #[serde(default)]
    pub context_headers: Vec<String>,
    /// Routes, tried in order.
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
}

/// `[[mapping.routes]]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Path template, e.g. `/todos/{id}`.
    pub path: String,
    /// Methods it applies to; all when absent.
    pub methods: Option<Vec<String>>,
    /// Host it applies to; all when absent.
    pub host: Option<String>,
    /// `resource.type`; `route` when absent.
    pub resource_type: Option<String>,
    /// `resource.id`: `{param}`, fixed text, or the template when absent.
    pub resource_id: Option<String>,
    /// `action.name` for every method.
    pub action: Option<String>,
    /// `action.name` per method.
    #[serde(default)]
    pub actions: BTreeMap<String, String>,
}

/// `[headers]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Headers {
    /// Header carrying the subject id to the upstream.
    pub subject: Option<String>,
    /// Header name to decision `context` key.
    #[serde(default)]
    pub from_decision: BTreeMap<String, String>,
}

/// `[telemetry]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Telemetry {
    /// OTLP/gRPC endpoint; spans are not exported when absent.
    pub otlp_endpoint: Option<String>,
    /// `service.name`.
    pub service_name: Option<String>,
}

/// Headers an allow may never set.
const RESERVED_RESPONSE_HEADERS: [&str; 12] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
];

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Config {
    /// Parses and checks a configuration.
    ///
    /// # Errors
    ///
    /// A message naming the first problem.
    pub fn parse(text: &str) -> Result<Self, String> {
        let config: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> Result<(), String> {
        let url = &self.pdp.url;
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err("pdp.url must be an http(s) URL".into());
        }
        if !matches!(self.pdp.on_error, 403 | 503) {
            return Err("pdp.on_error must be 403 or 503".into());
        }
        if self.pdp.timeout_ms == 0 || self.pdp.timeout_ms > 60_000 {
            return Err("pdp.timeout_ms must be 1..=60000".into());
        }
        if self.pdp.connect_retries > 5 {
            return Err("pdp.connect_retries must be at most 5".into());
        }
        if self.pdp.client_cert_file.is_some() != self.pdp.client_key_file.is_some() {
            return Err("pdp.client_cert_file and pdp.client_key_file go together".into());
        }
        if self.server.grpc_listen.is_none() && self.server.http_listen.is_none() {
            return Err("server.grpc_listen and server.http_listen are both off".into());
        }
        self.algorithms()?;
        match self.auth.mode.as_str() {
            "anonymous" => {}
            "jwt" => {
                if self.auth.issuer.as_deref().is_none_or(str::is_empty) {
                    return Err("auth.issuer is required with mode = \"jwt\"".into());
                }
                if self.auth.audiences.is_empty()
                    || self.auth.audiences.iter().any(String::is_empty)
                {
                    return Err("auth.audiences is required with mode = \"jwt\"".into());
                }
                if self.auth.jwks_url.is_some() == self.auth.jwks_file.is_some() {
                    return Err("set exactly one of auth.jwks_url and auth.jwks_file".into());
                }
                if self.auth.jwks_file.is_some()
                    && (self.auth.jwks_ca_file.is_some()
                        || self.auth.jwks_client_cert_file.is_some()
                        || self.auth.jwks_client_key_file.is_some())
                {
                    return Err(
                        "auth.jwks_ca_file and auth.jwks_client_* apply to auth.jwks_url only"
                            .into(),
                    );
                }
                if self.auth.jwks_client_cert_file.is_some()
                    != self.auth.jwks_client_key_file.is_some()
                {
                    return Err(
                        "auth.jwks_client_cert_file and auth.jwks_client_key_file go together"
                            .into(),
                    );
                }
                if self.auth.leeway_s > 300 {
                    return Err("auth.leeway_s must be at most 300".into());
                }
                // A zero floor would let a max-age=0 or no-cache response
                // make the background refresh fetch in a loop.
                if self.auth.jwks_min_refetch_s == 0 {
                    return Err("auth.jwks_min_refetch_s must be at least 1".into());
                }
                if self.auth.jwks_max_stale_s < self.auth.jwks_refresh_s {
                    return Err("auth.jwks_max_stale_s must be at least auth.jwks_refresh_s".into());
                }
            }
            other => return Err(format!("auth.mode {other:?}: use \"jwt\" or \"anonymous\"")),
        }
        if !matches!(
            self.mapping.unmatched.as_deref(),
            None | Some("deny" | "uri")
        ) {
            return Err("mapping.unmatched must be \"deny\" or \"uri\"".into());
        }
        self.mapper()?;
        self.forward_headers()?;
        if !self.server.forward_auth_path.starts_with('/') {
            return Err("server.forward_auth_path must start with '/'".into());
        }
        for name in self
            .headers
            .subject
            .iter()
            .chain(self.headers.from_decision.keys())
        {
            if !valid_header_name(name) || RESERVED_RESPONSE_HEADERS.contains(&name.as_str()) {
                return Err(format!("headers: {name:?} cannot be set by portero"));
            }
        }
        Ok(())
    }

    /// The `alg` allowlist.
    ///
    /// # Errors
    ///
    /// For an empty list or a name that is not an asymmetric JWS algorithm.
    pub fn algorithms(&self) -> Result<Vec<jsonwebtoken::Algorithm>, String> {
        if self.auth.algorithms.is_empty() {
            return Err("auth.algorithms is empty".into());
        }
        self.auth
            .algorithms
            .iter()
            .map(|a| {
                parse_algorithm(a).ok_or_else(|| {
                    format!("auth.algorithms: {a:?} is not allowed (asymmetric JWS algorithms only; never none or HS*)")
                })
            })
            .collect()
    }

    /// The cache settings.
    #[must_use]
    pub fn cache_settings(&self) -> Settings {
        Settings {
            capacity: self.cache.max_entries,
            allow_ttl: Duration::from_secs(self.cache.allow_ttl_s),
            deny_ttl: Duration::from_secs(self.cache.deny_ttl_s),
        }
    }

    /// The forward-auth header names.
    ///
    /// # Errors
    ///
    /// For an unknown preset or an invalid name.
    pub fn forward_headers(&self) -> Result<ForwardHeaders, String> {
        let headers = match &self.server.forward_headers {
            ForwardHeadersConfig::Preset(p) if p == "forwarded" => ForwardHeaders::forwarded(),
            ForwardHeadersConfig::Preset(p) if p == "original" => ForwardHeaders::original(),
            ForwardHeadersConfig::Preset(p) => {
                return Err(format!(
                    "server.forward_headers {p:?}: use \"forwarded\", \"original\" or a table"
                ));
            }
            ForwardHeadersConfig::Custom {
                method,
                uri,
                host,
                proto,
            } => ForwardHeaders {
                method: method.to_ascii_lowercase(),
                uri: uri.to_ascii_lowercase(),
                host: host.to_ascii_lowercase(),
                proto: proto.to_ascii_lowercase(),
            },
        };
        for name in [&headers.method, &headers.uri, &headers.host, &headers.proto] {
            if !valid_header_name(name) {
                return Err(format!(
                    "server.forward_headers: {name:?} is not a header name"
                ));
            }
        }
        Ok(headers)
    }

    /// The request mapper.
    ///
    /// # Errors
    ///
    /// For a bad template, method, header or `resource_id`.
    pub fn mapper(&self) -> Result<Mapper, String> {
        let mut routes = Vec::new();
        for r in &self.mapping.routes {
            let template = Template::parse(&r.path).map_err(|e| e.to_string())?;
            let token = |m: &str| !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase());
            if let Some(methods) = &r.methods
                && (methods.is_empty() || !methods.iter().all(|m| token(m)))
            {
                return Err(format!(
                    "route {}: methods must be uppercase, e.g. GET",
                    r.path
                ));
            }
            if r.actions.keys().any(|m| !token(m)) {
                return Err(format!(
                    "route {}: actions keys must be uppercase methods",
                    r.path
                ));
            }
            let resource_id = match r.resource_id.as_deref() {
                None => IdSource::Template,
                Some(id) => match id.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    Some(name) => IdSource::Param(template.param_index(name).ok_or_else(|| {
                        format!("route {}: resource_id {id} names no parameter", r.path)
                    })?),
                    None if id.contains(['{', '}']) => {
                        return Err(format!(
                            "route {}: resource_id is either one {{param}} or fixed text",
                            r.path
                        ));
                    }
                    None if id.is_empty() => {
                        return Err(format!("route {}: empty resource_id", r.path));
                    }
                    None => IdSource::Literal(id.into()),
                },
            };
            if r.resource_type.as_deref() == Some("") || r.action.as_deref() == Some("") {
                return Err(format!("route {}: empty resource_type or action", r.path));
            }
            routes.push(Route {
                template,
                methods: r
                    .methods
                    .as_ref()
                    .map(|m| m.iter().map(|s| s.as_str().into()).collect()),
                host: r.host.as_deref().map(Into::into),
                resource_type: r.resource_type.as_deref().unwrap_or("route").into(),
                resource_id,
                action: r.action.as_deref().map(Into::into),
                actions: r
                    .actions
                    .iter()
                    .map(|(m, a)| (m.as_str().into(), a.as_str().into()))
                    .collect(),
            });
        }
        if self.mapping.context_headers.len() > MAX_CONTEXT_HEADERS {
            return Err(format!(
                "mapping.context_headers: at most {MAX_CONTEXT_HEADERS}"
            ));
        }
        for name in &self.mapping.context_headers {
            if !valid_header_name(name) {
                return Err(format!(
                    "mapping.context_headers: {name:?} must be a lowercase header name"
                ));
            }
            if FORBIDDEN_CONTEXT_HEADERS.contains(&name.as_str()) {
                return Err(format!(
                    "mapping.context_headers: {name:?} carries credentials"
                ));
            }
        }
        let unmatched = if self.mapping.unmatched.as_deref() == Some("uri") {
            Unmatched::Uri
        } else {
            Unmatched::Deny
        };
        Ok(Mapper::new(
            routes,
            unmatched,
            self.mapping
                .context_headers
                .iter()
                .map(|s| s.as_str().into())
                .collect(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
[pdp]
url = "http://pdp.example"
[auth]
mode = "jwt"
issuer = "https://issuer.example"
audiences = ["api"]
jwks_url = "https://issuer.example/jwks"
[[mapping.routes]]
path = "/todos/{id}"
resource_type = "todo"
resource_id = "{id}"
actions = { GET = "can_read_todo" }
"#;

    #[test]
    fn a_full_config_loads() {
        let c = Config::parse(BASE).unwrap();
        assert_eq!(c.pdp.on_error, 503);
        assert_eq!(c.cache.allow_ttl_s, 30);
        assert!(c.mapper().is_ok());
        assert_eq!(c.forward_headers().unwrap(), ForwardHeaders::forwarded());
    }

    #[test]
    fn weakening_settings_do_not_load() {
        let bad = [
            (r#"algorithms = ["HS256"]"#, "auth"),
            (r#"algorithms = ["none"]"#, "auth"),
            ("algorithms = []", "auth"),
            ("on_error = 200", "pdp"),
            ("typo = 1", "pdp"),
        ];
        for (line, table) in bad {
            let text = BASE.replace(&format!("[{table}]\n"), &format!("[{table}]\n{line}\n"));
            assert!(Config::parse(&text).is_err(), "{line}");
        }
        let extra = [
            "[mapping]\ncontext_headers = [\"authorization\"]",
            "[mapping]\ncontext_headers = [\"Cookie\"]",
            "[mapping]\nunmatched = \"allow\"",
            "[headers]\nsubject = \"host\"",
            "[server]\nforward_headers = \"envoy\"",
        ];
        for e in extra {
            let text = format!("{e}\n{BASE}");
            assert!(Config::parse(&text).is_err(), "{e}");
        }
        for (from, to) in [
            ("path = \"/todos/{id}\"", "path = \"/todos/{id\""),
            ("resource_id = \"{id}\"", "resource_id = \"{nope}\""),
            ("resource_id = \"{id}\"", "resource_id = \"x{id}\""),
            ("actions = { GET", "actions = { get"),
            ("audiences = [\"api\"]", "audiences = []"),
            ("jwks_url", "jwks_file = \"x\"\njwks_url"),
            ("jwks_url", "jwks_min_refetch_s = 0\njwks_url"),
        ] {
            assert!(Config::parse(&BASE.replace(from, to)).is_err(), "{to}");
        }
    }

    #[test]
    fn jwks_tls_settings_go_with_a_url() {
        let url = "jwks_url = \"https://issuer.example/jwks\"";
        let with = |lines: &str| BASE.replace(url, &format!("{url}\n{lines}"));
        let c = Config::parse(&with(
            "jwks_ca_file = \"ca.pem\"\njwks_client_cert_file = \"c.pem\"\njwks_client_key_file = \"k.pem\"",
        ))
        .unwrap();
        assert_eq!(c.auth.jwks_client_cert_file.as_deref(), Some("c.pem"));
        assert!(Config::parse(&with("jwks_client_cert_file = \"c.pem\"")).is_err());
        assert!(Config::parse(&with("jwks_client_key_file = \"k.pem\"")).is_err());
        for line in [
            "jwks_ca_file = \"ca.pem\"",
            "jwks_client_cert_file = \"c.pem\"\njwks_client_key_file = \"k.pem\"",
        ] {
            let file = BASE.replace(url, &format!("jwks_file = \"x\"\n{line}"));
            assert!(Config::parse(&file).is_err(), "{line}");
        }
    }

    #[test]
    fn a_listener_can_be_turned_off() {
        let c = Config::parse(&format!("[server]\ngrpc_listen = \"off\"\n{BASE}")).unwrap();
        assert_eq!(c.server.grpc_listen, None);
        assert_eq!(c.server.http_listen, default_http());
        let c = Config::parse(&format!("[server]\nhttp_listen = \"off\"\n{BASE}")).unwrap();
        assert_eq!(c.server.grpc_listen, default_grpc());
        assert_eq!(c.server.http_listen, None);
        let both = format!("[server]\ngrpc_listen = \"off\"\nhttp_listen = \"off\"\n{BASE}");
        assert!(Config::parse(&both).is_err());
        let bad = format!("[server]\ngrpc_listen = \"9191\"\n{BASE}");
        assert!(Config::parse(&bad).is_err());
    }

    #[test]
    fn custom_forward_headers() {
        let text = format!(
            "[server]\nforward_headers = {{ method = \"X-M\", uri = \"x-u\", host = \"x-h\", proto = \"x-p\" }}\n{BASE}"
        );
        let c = Config::parse(&text).unwrap();
        assert_eq!(c.forward_headers().unwrap().method, "x-m");
        let typo = text.replace("proto = \"x-p\"", "proto = \"x-p\", prot = \"x-q\"");
        assert!(Config::parse(&typo).is_err());
    }

    /// Every key of the v1 configuration, as docs/stability.md promises.
    /// Renaming or removing one is a breaking change and fails here.
    #[test]
    fn every_v1_key_loads() {
        let c = Config::parse(include_str!("../tests/config-v1.toml")).unwrap();
        assert_eq!(c.server.forward_auth_path, "/check");
        assert_eq!(c.pdp.timeout_ms, 250);
        assert_eq!(c.auth.anonymous.id, "nobody");
        assert_eq!(c.cache.deny_ttl_s, 2);
        assert_eq!(c.mapping.routes[0].actions["PUT"], "can_update_todo");
        assert_eq!(c.headers.from_decision["x-portero-tier"], "tier");
        assert_eq!(c.telemetry.service_name.as_deref(), Some("edge"));
    }

    #[test]
    fn v1_defaults() {
        let c = Config::parse(BASE).unwrap();
        assert_eq!(c.server.forward_auth_path, "/forward-auth");
        assert!(c.pdp.discovery);
        assert_eq!((c.pdp.timeout_ms, c.pdp.connect_retries), (500, 1));
        assert_eq!(c.auth.algorithms, ["RS256", "ES256", "EdDSA"]);
        assert_eq!(c.auth.leeway_s, 30);
        assert_eq!(
            (c.auth.subject_type.as_str(), c.auth.subject_claim.as_str()),
            ("identity", "sub")
        );
        assert!(!c.auth.allow_anonymous);
        assert_eq!(
            (
                c.auth.jwks_refresh_s,
                c.auth.jwks_max_stale_s,
                c.auth.jwks_min_refetch_s
            ),
            (300, 3600, 30)
        );
        assert_eq!((c.cache.max_entries, c.cache.deny_ttl_s), (10_000, 5));
        assert_eq!(c.mapping.unmatched, None);
        assert_eq!(c.headers.subject, None);
        assert_eq!(c.telemetry.otlp_endpoint, None);
    }
}
