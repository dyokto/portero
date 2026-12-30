//! Mapping an HTTP request to an AuthZEN access evaluation request.
//!
//! The wire format is the OpenID AuthZEN Authorization API 1.0 (Final,
//! 2026-01-11) §6.1 access evaluation request, built from §5.1 Subject,
//! §5.2 Resource, §5.3 Action and §5.4 Context.
//!
//! The default mapping follows the "AuthZEN REST API Gateway Profile
//! proposal" (hackmd.io/@oidf-wg-authzen/apigateway, revision of
//! 2025-02-22, read 2026-12-03). That document is a proposal by a working
//! group member, not a working group draft. Per the proposal:
//!
//! - `subject` is `{"type": "identity", "id": <JWT sub>}`.
//! - `action.name` is the HTTP method, verbatim.
//! - `resource` is `{"type": "route", "id": <route template>}` with
//!   `properties` `uri`, `scheme`, `hostname`, `path`, `route`, `params`
//!   and `query`. Without a matching route it may be
//!   `{"type": "uri", "id": <uri>}`.
//! - `context.headers` holds request headers.
//!
//! Where portero departs from the proposal (docs/scope.md, "Deviations"):
//! `context.headers` holds only an allowlist of headers, never
//! `authorization` or `cookie`, so that the cache key does not include every
//! header; an unmatched route is denied unless `unmatched = "uri"`; no `ip`
//! and no `action.properties.body`; a route may override `resource.type`,
//! `resource.id` and `action.name`.

use std::borrow::Cow;
use std::fmt;

use serde::Serialize;
use serde::ser::{SerializeMap, Serializer};
use serde_json::{Map, Value};

use crate::bounded::Bounded;
use crate::path::{Query, TargetError, decode, parse_query, split_target};
use crate::route::{MAX_PARAMS, Params, Template};

/// The most headers that may be copied into `context.headers`.
pub const MAX_CONTEXT_HEADERS: usize = 16;

/// Headers that may never be copied into the evaluation request.
pub const FORBIDDEN_CONTEXT_HEADERS: [&str; 4] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];

/// What the proxy told portero about the request.
#[derive(Debug, Clone, Copy)]
pub struct RequestView<'a> {
    /// The method, e.g. `GET`.
    pub method: &'a str,
    /// `http` or `https`.
    pub scheme: &'a str,
    /// The `Host` (authority) of the request.
    pub host: &'a str,
    /// The origin-form request target: path and query.
    pub target: &'a str,
}

/// Why a header could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// The header appears more than once.
    Repeated,
    /// The value is not visible ASCII text.
    Invalid,
}

/// Request headers as the proxy sent them.
pub trait HeaderSource {
    /// The single value of header `name` (lowercase).
    ///
    /// # Errors
    ///
    /// [`HeaderError`] if it is repeated or not text.
    fn one(&self, name: &str) -> Result<Option<&str>, HeaderError>;
}

/// Why a request could not be mapped. Every variant is a deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MapError {
    /// The request target was refused.
    #[error(transparent)]
    Target(#[from] TargetError),
    /// The method is not an RFC 9110 §9.1 token.
    #[error("bad method")]
    BadMethod,
    /// The scheme is not `http` or `https`.
    #[error("bad scheme")]
    BadScheme,
    /// The host is empty or not an authority.
    #[error("bad host")]
    BadHost,
    /// A path parameter does not decode to text.
    #[error("bad path parameter")]
    BadParam,
    /// No route matched and `unmatched` is `deny`.
    #[error("no route matched")]
    Unmapped,
    /// A context header is repeated.
    #[error("repeated header")]
    RepeatedHeader,
    /// A context header is not text.
    #[error("bad header")]
    BadHeader,
}

impl MapError {
    /// Stable reason code for the decision log.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Target(t) => t.code(),
            Self::BadMethod => "request.bad_method",
            Self::BadScheme => "request.bad_scheme",
            Self::BadHost => "request.bad_host",
            Self::BadParam => "request.bad_param",
            Self::Unmapped => "route.unmapped",
            Self::RepeatedHeader => "request.repeated_header",
            Self::BadHeader => "request.bad_header",
        }
    }
}

impl From<HeaderError> for MapError {
    fn from(e: HeaderError) -> Self {
        match e {
            HeaderError::Repeated => Self::RepeatedHeader,
            HeaderError::Invalid => Self::BadHeader,
        }
    }
}

/// Where `resource.id` comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdSource {
    /// The route template (the profile default).
    Template,
    /// One path parameter, decoded.
    Param(usize),
    /// Fixed text.
    Literal(Box<str>),
}

/// One configured route.
#[derive(Debug, Clone)]
pub struct Route {
    /// The path template.
    pub template: Template,
    /// Methods this route applies to; `None` for all.
    pub methods: Option<Box<[Box<str>]>>,
    /// The host this route applies to (case-insensitive); `None` for all.
    pub host: Option<Box<str>>,
    /// `resource.type`.
    pub resource_type: Box<str>,
    /// `resource.id`.
    pub resource_id: IdSource,
    /// `action.name` for every method, if set.
    pub action: Option<Box<str>>,
    /// `action.name` per method, consulted before `action`.
    pub actions: Box<[(Box<str>, Box<str>)]>,
}

/// What to do with a request no route matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unmatched {
    /// Deny it (the default).
    Deny,
    /// Ask the PDP with `{"type": "uri", "id": <uri>}`.
    Uri,
}

/// The configured mapping.
#[derive(Debug, Clone)]
pub struct Mapper {
    routes: Box<[Route]>,
    unmatched: Unmatched,
    context_headers: Box<[Box<str>]>,
}

/// The resource identifier of a mapped request.
#[derive(Debug, Clone)]
pub enum ResourceId<'a> {
    /// Text.
    Text(Cow<'a, str>),
    /// The full request URI.
    Uri,
}

/// A request mapped to everything but the subject.
#[derive(Debug)]
pub struct Mapped<'a> {
    /// `action.name`.
    pub action: &'a str,
    /// `resource.type`.
    pub resource_type: &'a str,
    /// `resource.id`.
    pub resource_id: ResourceId<'a>,
    /// The matched template, if any.
    pub route: Option<&'a str>,
    /// `http` or `https`.
    pub scheme: &'a str,
    /// The authority as received, port included.
    pub host: &'a str,
    /// The host without the port.
    pub hostname: &'a str,
    /// The path, still percent-encoded.
    pub path: &'a str,
    /// The raw query, if any.
    pub raw_query: Option<&'a str>,
    /// Decoded path parameters, in template order.
    pub params: Bounded<(&'a str, Cow<'a, str>), MAX_PARAMS>,
    /// Decoded query parameters, sorted by name.
    pub query: Query<'a>,
    /// Allowlisted headers, in configuration order.
    pub headers: Bounded<(&'a str, &'a str), MAX_CONTEXT_HEADERS>,
}

/// RFC 9110 §5.6.2 `tchar`.
const fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// `example.com.` and `example.com` name the same host (RFC 1034 §3.1).
fn without_root_dot(host: &str) -> &str {
    host.strip_suffix('.').unwrap_or(host)
}

/// The host part of an authority (RFC 3986 §3.2.2): `host[:port]` with an
/// optional bracketed IPv6 literal, without the trailing dot of a fully
/// qualified name. Returns `None` for anything else.
fn hostname(authority: &str) -> Option<&str> {
    if authority.is_empty() || authority.len() > 255 {
        return None;
    }
    if !authority
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'[' | b']' | b'_'))
    {
        return None;
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let (host, rest) = authority.split_at(end + 1);
        (
            host,
            if rest.is_empty() {
                None
            } else {
                Some(rest.strip_prefix(':')?)
            },
        )
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let host = without_root_dot(host);
    if host.is_empty()
        || host.ends_with('.')
        || (!host.starts_with('[') && host.contains(['[', ']', ':']))
    {
        return None;
    }
    if let Some(port) = port
        && (port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(host)
}

impl Mapper {
    /// A mapper over `routes`, tried in order.
    #[must_use]
    pub fn new(routes: Vec<Route>, unmatched: Unmatched, context_headers: Vec<Box<str>>) -> Self {
        Self {
            routes: routes.into_boxed_slice(),
            unmatched,
            context_headers: context_headers.into_boxed_slice(),
        }
    }

    /// Maps `request`.
    ///
    /// # Errors
    ///
    /// A [`MapError`]; every one is a deny.
    pub fn map<'a, H: HeaderSource + ?Sized>(
        &'a self,
        request: RequestView<'a>,
        headers: &'a H,
    ) -> Result<Mapped<'a>, MapError> {
        if request.method.is_empty() || !request.method.bytes().all(is_tchar) {
            return Err(MapError::BadMethod);
        }
        if request.scheme != "http" && request.scheme != "https" {
            return Err(MapError::BadScheme);
        }
        let hostname = hostname(request.host).ok_or(MapError::BadHost)?;
        let (path, raw_query) = split_target(request.target)?;
        let mut query = Query::new();
        if let Some(q) = raw_query {
            parse_query(q, &mut query)?;
        }

        let mut params = Params::new();
        let route = self.routes.iter().find(|route| {
            route
                .methods
                .as_ref()
                .is_none_or(|m| m.iter().any(|m| **m == *request.method))
                && route
                    .host
                    .as_ref()
                    .is_none_or(|h| without_root_dot(h).eq_ignore_ascii_case(hostname))
                && route.template.matches(path, &mut params)
        });

        let mut decoded = Bounded::new();
        let (action, resource_type, resource_id, template) = match route {
            Some(route) => {
                for (name, raw) in params.iter() {
                    let value = decode(raw, false).ok_or(MapError::BadParam)?;
                    // At most MAX_PARAMS, which is also `decoded`'s capacity.
                    decoded
                        .push((*name, value))
                        .map_err(|_| MapError::BadParam)?;
                }
                let action = route
                    .actions
                    .iter()
                    .find(|(m, _)| **m == *request.method)
                    .map(|(_, a)| &**a)
                    .or(route.action.as_deref())
                    .unwrap_or(request.method);
                let id = match &route.resource_id {
                    IdSource::Template => ResourceId::Text(Cow::Borrowed(route.template.as_str())),
                    IdSource::Literal(text) => ResourceId::Text(Cow::Borrowed(text)),
                    IdSource::Param(index) => {
                        let (_, value) = decoded.get(*index).ok_or(MapError::BadParam)?;
                        ResourceId::Text(value.clone())
                    }
                };
                (
                    action,
                    &*route.resource_type,
                    id,
                    Some(route.template.as_str()),
                )
            }
            None if self.unmatched == Unmatched::Uri => {
                (request.method, "uri", ResourceId::Uri, None)
            }
            None => return Err(MapError::Unmapped),
        };

        let mut context = Bounded::new();
        for name in &*self.context_headers {
            if let Some(value) = headers.one(name)? {
                context
                    .push((&**name, value))
                    .map_err(|_| MapError::BadHeader)?;
            }
        }

        Ok(Mapped {
            action,
            resource_type,
            resource_id,
            route: template,
            scheme: request.scheme,
            host: request.host,
            hostname,
            path,
            raw_query,
            params: decoded,
            query,
            headers: context,
        })
    }
}

/// The subject of an evaluation, borrowed from a verified identity or the
/// configured anonymous subject.
#[derive(Debug, Clone, Copy)]
pub struct SubjectRef<'a> {
    /// `subject.type`.
    pub kind: &'a str,
    /// `subject.id`.
    pub id: &'a str,
    /// `subject.properties`.
    pub properties: Option<&'a Map<String, Value>>,
}

/// A complete AuthZEN access evaluation request (AuthZEN 1.0 §6.1). Its
/// JSON serialization is both the body sent to the PDP and the input of the
/// cache key, so the two cannot drift apart.
#[derive(Debug, Clone, Copy)]
pub struct Evaluation<'a> {
    /// Who.
    pub subject: SubjectRef<'a>,
    /// What and where.
    pub mapped: &'a Mapped<'a>,
}

struct Uri<'a>(&'a Mapped<'a>);

impl fmt::Display for Uri<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}{}", self.0.scheme, self.0.host, self.0.path)?;
        if let Some(q) = self.0.raw_query {
            write!(f, "?{q}")?;
        }
        Ok(())
    }
}

struct DisplayStr<T: fmt::Display>(T);

impl<T: fmt::Display> Serialize for DisplayStr<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}

struct Pairs<'b, K, V, I>(&'b I, std::marker::PhantomData<(K, V)>);

fn pairs<K, V, I>(items: &I) -> Pairs<'_, K, V, I> {
    Pairs(items, std::marker::PhantomData)
}

impl<K: AsRef<str>, V: AsRef<str>, const N: usize> Serialize
    for Pairs<'_, K, V, Bounded<(K, V), N>>
{
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.0.len()))?;
        for (k, v) in self.0.iter() {
            map.serialize_entry(k.as_ref(), v.as_ref())?;
        }
        map.end()
    }
}

struct Subject<'a>(SubjectRef<'a>);

impl Serialize for Subject<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let n = if self.0.properties.is_some() { 3 } else { 2 };
        let mut map = s.serialize_map(Some(n))?;
        map.serialize_entry("type", self.0.kind)?;
        map.serialize_entry("id", self.0.id)?;
        if let Some(p) = self.0.properties {
            map.serialize_entry("properties", p)?;
        }
        map.end()
    }
}

struct Action<'a>(&'a str);

impl Serialize for Action<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(1))?;
        map.serialize_entry("name", self.0)?;
        map.end()
    }
}

struct ResourceProperties<'a>(&'a Mapped<'a>);

impl Serialize for ResourceProperties<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let m = self.0;
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("uri", &DisplayStr(Uri(m)))?;
        map.serialize_entry("scheme", m.scheme)?;
        map.serialize_entry("hostname", m.hostname)?;
        map.serialize_entry("path", m.path)?;
        if let Some(route) = m.route {
            map.serialize_entry("route", route)?;
        }
        map.serialize_entry("params", &pairs(&m.params))?;
        map.serialize_entry("query", &pairs(&m.query))?;
        map.end()
    }
}

struct Resource<'a>(&'a Mapped<'a>);

impl Serialize for Resource<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let m = self.0;
        let mut map = s.serialize_map(Some(3))?;
        map.serialize_entry("type", m.resource_type)?;
        match &m.resource_id {
            ResourceId::Text(id) => map.serialize_entry("id", id.as_ref())?,
            ResourceId::Uri => map.serialize_entry("id", &DisplayStr(Uri(m)))?,
        }
        map.serialize_entry("properties", &ResourceProperties(m))?;
        map.end()
    }
}

struct Context<'a>(&'a Mapped<'a>);

impl Serialize for Context<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(1))?;
        map.serialize_entry("headers", &pairs(&self.0.headers))?;
        map.end()
    }
}

impl Serialize for Evaluation<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let has_context = !self.mapped.headers.is_empty();
        let mut map = s.serialize_map(Some(if has_context { 4 } else { 3 }))?;
        map.serialize_entry("subject", &Subject(self.subject))?;
        map.serialize_entry("action", &Action(self.mapped.action))?;
        map.serialize_entry("resource", &Resource(self.mapped))?;
        if has_context {
            map.serialize_entry("context", &Context(self.mapped))?;
        }
        map.end()
    }
}

/// Header lookups over a slice of `(lowercase name, value)` pairs.
impl HeaderSource for [(&str, &str)] {
    fn one(&self, name: &str) -> Result<Option<&str>, HeaderError> {
        let mut found = None;
        for (k, v) in self {
            if k.eq_ignore_ascii_case(name) {
                if found.is_some() {
                    return Err(HeaderError::Repeated);
                }
                found = Some(*v);
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn route(path: &str) -> Route {
        Route {
            template: Template::parse(path).unwrap(),
            methods: None,
            host: None,
            resource_type: "route".into(),
            resource_id: IdSource::Template,
            action: None,
            actions: Box::new([]),
        }
    }

    fn view<'a>(method: &'a str, target: &'a str) -> RequestView<'a> {
        RequestView {
            method,
            scheme: "https",
            host: "example.com",
            target,
        }
    }

    fn json_of(m: &Mapped<'_>, id: &str) -> Value {
        let eval = Evaluation {
            subject: SubjectRef {
                kind: "identity",
                id,
                properties: None,
            },
            mapped: m,
        };
        serde_json::to_value(eval).unwrap()
    }

    /// The proposal's own example, minus the parts portero leaves out (`ip`,
    /// `action.properties.body`) and with an allowlist of one header.
    #[test]
    fn matches_the_gateway_profile_example() {
        let mapper = Mapper::new(
            vec![route("/api/v1/pets/{id}")],
            Unmatched::Deny,
            vec!["x-tenant-id".into()],
        );
        let headers: &[(&str, &str)] = &[
            ("content-type", "application/json"),
            ("x-tenant-id", "acmecorp"),
        ];
        let m = mapper
            .map(view("POST", "/api/v1/pets/123?format=json"), headers)
            .unwrap();
        assert_eq!(
            json_of(&m, "1234567890"),
            json!({
                "subject": {"type": "identity", "id": "1234567890"},
                "action": {"name": "POST"},
                "resource": {
                    "type": "route",
                    "id": "/api/v1/pets/{id}",
                    "properties": {
                        "uri": "https://example.com/api/v1/pets/123?format=json",
                        "scheme": "https",
                        "hostname": "example.com",
                        "path": "/api/v1/pets/123",
                        "route": "/api/v1/pets/{id}",
                        "params": {"id": "123"},
                        "query": {"format": "json"}
                    }
                },
                "context": {"headers": {"x-tenant-id": "acmecorp"}}
            })
        );
    }

    #[test]
    fn route_overrides() {
        let mut r = route("/todos/{id}");
        r.resource_type = "todo".into();
        r.resource_id = IdSource::Param(0);
        r.actions = Box::new([("GET".into(), "can_read_todo".into())]);
        r.action = Some("can_write_todo".into());
        r.methods = Some(Box::new(["GET".into(), "PUT".into()]));
        let mapper = Mapper::new(vec![r], Unmatched::Deny, vec![]);
        let none: &[(&str, &str)] = &[];
        let m = mapper.map(view("GET", "/todos/a%20b"), none).unwrap();
        let v = json_of(&m, "alice");
        assert_eq!(v["resource"]["type"], "todo");
        assert_eq!(v["resource"]["id"], "a b");
        assert_eq!(v["action"]["name"], "can_read_todo");
        assert!(v.get("context").is_none());
        let m = mapper.map(view("PUT", "/todos/1"), none).unwrap();
        assert_eq!(m.action, "can_write_todo");
        assert_eq!(
            mapper.map(view("DELETE", "/todos/1"), none).err(),
            Some(MapError::Unmapped)
        );
    }

    #[test]
    fn unmatched_is_denied_or_mapped_to_the_uri() {
        let none: &[(&str, &str)] = &[];
        let deny = Mapper::new(vec![route("/a")], Unmatched::Deny, vec![]);
        assert_eq!(
            deny.map(view("GET", "/b"), none).err(),
            Some(MapError::Unmapped)
        );
        let uri = Mapper::new(vec![route("/a")], Unmatched::Uri, vec![]);
        let m = uri.map(view("GET", "/b?x=1"), none).unwrap();
        let v = json_of(&m, "alice");
        assert_eq!(v["resource"]["type"], "uri");
        assert_eq!(v["resource"]["id"], "https://example.com/b?x=1");
        assert!(v["resource"]["properties"].get("route").is_none());
    }

    #[test]
    fn refuses_bad_requests() {
        let mapper = Mapper::new(
            vec![route("/todos/{id}")],
            Unmatched::Deny,
            vec!["x-t".into()],
        );
        let none: &[(&str, &str)] = &[];
        let bad = |method, scheme, host, target| {
            mapper
                .map(
                    RequestView {
                        method,
                        scheme,
                        host,
                        target,
                    },
                    none,
                )
                .err()
        };
        assert_eq!(
            bad("G T", "https", "h", "/todos/1"),
            Some(MapError::BadMethod)
        );
        assert_eq!(bad("", "https", "h", "/todos/1"), Some(MapError::BadMethod));
        assert_eq!(
            bad("GET", "ftp", "h", "/todos/1"),
            Some(MapError::BadScheme)
        );
        assert_eq!(bad("GET", "https", "", "/todos/1"), Some(MapError::BadHost));
        assert_eq!(
            bad("GET", "https", "h/x", "/todos/1"),
            Some(MapError::BadHost)
        );
        assert_eq!(
            bad("GET", "https", "h:x", "/todos/1"),
            Some(MapError::BadHost)
        );
        assert_eq!(
            bad("GET", "https", "h", "/todos/%ff"),
            Some(MapError::BadParam)
        );
        assert_eq!(
            bad("GET", "https", "h", "/todos/../x"),
            Some(MapError::Target(TargetError::BadPath))
        );
        let twice: &[(&str, &str)] = &[("x-t", "1"), ("X-T", "2")];
        assert_eq!(
            mapper.map(view("GET", "/todos/1"), twice).err(),
            Some(MapError::RepeatedHeader)
        );
    }

    #[test]
    fn hostnames() {
        assert_eq!(hostname("example.com"), Some("example.com"));
        assert_eq!(hostname("example.com:8443"), Some("example.com"));
        assert_eq!(hostname("example.com.:8443"), Some("example.com"));
        assert_eq!(hostname("[::1]:80"), Some("[::1]"));
        assert_eq!(hostname("[::1]"), Some("[::1]"));
        for bad in [
            "", ".", "a..", ":80", "a:", "a:b", "a:123456", "[::1", "[::1]x", "a b", "a@b",
        ] {
            assert_eq!(hostname(bad), None, "{bad}");
        }
    }

    #[test]
    fn host_filter_is_case_insensitive() {
        let mut r = route("/a");
        r.host = Some("API.example.com".into());
        let mapper = Mapper::new(vec![r], Unmatched::Deny, vec![]);
        let none: &[(&str, &str)] = &[];
        let req = |host| RequestView {
            method: "GET",
            scheme: "https",
            host,
            target: "/a",
        };
        assert!(mapper.map(req("api.example.com:443"), none).is_ok());
        assert!(mapper.map(req("api.example.com."), none).is_ok());
        assert_eq!(
            mapper.map(req("other.example.com"), none).err(),
            Some(MapError::Unmapped)
        );
    }
}
