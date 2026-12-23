//! Request-target parsing: the path and query of the request the proxy is
//! asking about.
//!
//! The grammar is RFC 3986 §3.3 (path) and §3.4 (query). portero matches
//! routes on the path as received, so anything that a backend could read as
//! a different path is refused rather than normalized: empty segments
//! (`//`), dot segments (`.`, `..`), percent-encoded `/`, `\` or `.`,
//! a percent-encoded unreserved character (`%65` is `e`, RFC 3986 §2.3) or
//! control character, a path parameter (`;`, §3.3), and any byte outside
//! `pchar`.
//! Refusing is a deny, never a guess at what the backend will route to.

use std::borrow::Cow;

use crate::bounded::Bounded;

/// The longest request target accepted, in bytes.
pub const MAX_TARGET_LEN: usize = 8 * 1024;

/// The most query parameters a request may carry.
pub const MAX_QUERY_PARAMS: usize = 32;

/// Decoded query parameters, sorted by name.
pub type Query<'a> = Bounded<(Cow<'a, str>, Cow<'a, str>), MAX_QUERY_PARAMS>;

/// Why a request target was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    /// Not an origin-form target, too long, or a byte outside the grammar.
    #[error("request target is not a canonical origin-form path")]
    BadPath,
    /// A query that does not decode to UTF-8 text.
    #[error("request query does not decode")]
    BadQuery,
    /// More than [`MAX_QUERY_PARAMS`] query parameters.
    #[error("too many query parameters")]
    TooManyQueryParams,
    /// The same query parameter twice. Backends disagree on which one wins,
    /// so the policy could see a different value than the backend.
    #[error("repeated query parameter")]
    DuplicateQueryParam,
}

impl TargetError {
    /// Stable reason code for the decision log.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::BadPath => "request.bad_path",
            Self::BadQuery => "request.bad_query",
            Self::TooManyQueryParams => "request.too_many_query_params",
            Self::DuplicateQueryParam => "request.duplicate_query_param",
        }
    }
}

/// Splits an origin-form request target (RFC 9112 §3.2.1) into its path and
/// query. The path is checked with [`check_path`].
///
/// # Errors
///
/// [`TargetError::BadPath`] if the path is not canonical, or for a `#`:
/// origin-form has no fragment, and some proxies and backends keep it.
pub fn split_target(target: &str) -> Result<(&str, Option<&str>), TargetError> {
    if target.len() > MAX_TARGET_LEN || target.contains('#') {
        return Err(TargetError::BadPath);
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    check_path(path)?;
    Ok((path, query))
}

/// RFC 3986 §2.3 unreserved.
const fn is_unreserved(byte: u8) -> bool {
    matches!(byte,
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~')
}

/// RFC 3986 §2.3 unreserved, §2.2 sub-delims, and `:` `@` (§3.3 pchar).
const fn is_pchar(byte: u8) -> bool {
    is_unreserved(byte)
        || matches!(
            byte,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
}

const fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Checks that `path` is an absolute path in the canonical form described in
/// the module documentation.
///
/// # Errors
///
/// [`TargetError::BadPath`] otherwise.
pub fn check_path(path: &str) -> Result<(), TargetError> {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'/') || bytes.len() > MAX_TARGET_LEN {
        return Err(TargetError::BadPath);
    }
    if path == "/" {
        return Ok(());
    }
    let mut segments = path[1..].split('/').peekable();
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        // An empty segment is allowed only as a trailing slash.
        if segment.is_empty() && !last {
            return Err(TargetError::BadPath);
        }
        if segment == "." || segment == ".." {
            return Err(TargetError::BadPath);
        }
        let seg = segment.as_bytes();
        let mut i = 0;
        while i < seg.len() {
            let byte = seg[i];
            if byte == b'%' {
                let (Some(hi), Some(lo)) = (
                    seg.get(i + 1).copied().and_then(hex),
                    seg.get(i + 2).copied().and_then(hex),
                ) else {
                    return Err(TargetError::BadPath);
                };
                let decoded = hi << 4 | lo;
                if matches!(decoded, b'/' | b'\\')
                    || is_unreserved(decoded)
                    || decoded < 0x20
                    || decoded == 0x7f
                {
                    return Err(TargetError::BadPath);
                }
                i += 3;
            } else if byte != b';' && is_pchar(byte) {
                i += 1;
            } else {
                return Err(TargetError::BadPath);
            }
        }
    }
    Ok(())
}

/// Percent-decodes one path segment or query component (RFC 3986 §2.1).
/// With `plus_as_space`, `+` decodes to a space, as in
/// `application/x-www-form-urlencoded` query strings. Borrows when there is
/// nothing to decode.
///
/// # Errors
///
/// `None` if an escape is malformed, or the result is not UTF-8 or holds a
/// control character.
#[must_use]
pub fn decode(component: &str, plus_as_space: bool) -> Option<Cow<'_, str>> {
    let bytes = component.as_bytes();
    if !bytes
        .iter()
        .any(|&b| b == b'%' || (plus_as_space && b == b'+'))
    {
        if bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
            return None;
        }
        return Some(Cow::Borrowed(component));
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hi = hex(*bytes.get(i + 1)?)?;
                let lo = hex(*bytes.get(i + 2)?)?;
                out.push(hi << 4 | lo);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    if out.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return None;
    }
    String::from_utf8(out).ok().map(Cow::Owned)
}

/// Parses `query` (RFC 3986 §3.4, `name=value` pairs joined by `&`) into
/// `out`, decoded and sorted by name. A pair without `=` has an empty value;
/// empty pairs (`a=1&&b=2`) are skipped.
///
/// # Errors
///
/// [`TargetError::BadQuery`] for a byte outside the grammar or a component
/// that does not decode, [`TargetError::TooManyQueryParams`] past
/// [`MAX_QUERY_PARAMS`], [`TargetError::DuplicateQueryParam`] for a name seen
/// twice.
pub fn parse_query<'a>(query: &'a str, out: &mut Query<'a>) -> Result<(), TargetError> {
    if query
        .bytes()
        .any(|b| !(is_pchar(b) || b == b'/' || b == b'?' || b == b'%'))
    {
        return Err(TargetError::BadQuery);
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = decode(name, true).ok_or(TargetError::BadQuery)?;
        let value = decode(value, true).ok_or(TargetError::BadQuery)?;
        out.push((name, value))
            .map_err(|_| TargetError::TooManyQueryParams)?;
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    let mut previous: Option<&str> = None;
    for (name, _) in out.iter() {
        if previous == Some(name.as_ref()) {
            return Err(TargetError::DuplicateQueryParam);
        }
        previous = Some(name.as_ref());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_paths_pass() {
        for path in [
            "/",
            "/todos",
            "/todos/",
            "/todos/42",
            "/a/b%20c",
            "/x:y@z",
            "/~u/!$&'()*+,=",
        ] {
            assert_eq!(check_path(path), Ok(()), "{path}");
        }
    }

    #[test]
    fn ambiguous_paths_are_refused() {
        for path in [
            "",
            "todos",
            "//todos",
            "/todos//1",
            "/todos/./1",
            "/todos/../admin",
            "/todos/..",
            "/todos/%2e%2e/admin",
            "/todos/%2E",
            "/a%2fb",
            "/a%2Fb",
            "/a%5cb",
            "/a\\b",
            "/a%00",
            "/a%1f",
            "/a%7F",
            "/a%zz",
            "/a%4",
            "/a b",
            "/a\"b",
            "/é",
            "/a|b",
            "/todos/%65xport",
            "/todos/a%7Eb",
            "/todos/export;x=1",
            "/todos/..;/comments",
        ] {
            assert_eq!(check_path(path), Err(TargetError::BadPath), "{path:?}");
        }
    }

    #[test]
    fn split_refuses_a_fragment_and_bounds_length() {
        assert_eq!(split_target("/a?b=1"), Ok(("/a", Some("b=1"))));
        for target in ["/a?b=1#f", "/a#f?x", "/a#", "/a?#"] {
            assert_eq!(split_target(target), Err(TargetError::BadPath), "{target}");
        }
        assert_eq!(split_target("/a"), Ok(("/a", None)));
        let long = format!("/{}", "a".repeat(MAX_TARGET_LEN));
        assert_eq!(split_target(&long), Err(TargetError::BadPath));
    }

    #[test]
    fn decode_borrows_when_it_can() {
        assert!(matches!(decode("abc", false), Some(Cow::Borrowed("abc"))));
        assert_eq!(decode("a%20b", false).as_deref(), Some("a b"));
        assert_eq!(decode("a+b", true).as_deref(), Some("a b"));
        assert_eq!(decode("a+b", false).as_deref(), Some("a+b"));
        assert_eq!(decode("%e2%82%ac", false).as_deref(), Some("€"));
        assert_eq!(decode("%ff", false), None);
        assert_eq!(decode("%0a", false), None);
        assert_eq!(decode("%", false), None);
    }

    #[test]
    fn query_is_decoded_sorted_and_unique() {
        let mut q = Query::new();
        parse_query("b=2&a=x+y&&c", &mut q).unwrap();
        let pairs: Vec<(&str, &str)> = q.iter().map(|(k, v)| (k.as_ref(), v.as_ref())).collect();
        assert_eq!(pairs, [("a", "x y"), ("b", "2"), ("c", "")]);

        let mut q = Query::new();
        assert_eq!(
            parse_query("a=1&a=2", &mut q),
            Err(TargetError::DuplicateQueryParam)
        );
        let mut q = Query::new();
        assert_eq!(
            parse_query("a=1&%61=2", &mut q),
            Err(TargetError::DuplicateQueryParam)
        );
        let mut q = Query::new();
        assert_eq!(parse_query("a=%ff", &mut q), Err(TargetError::BadQuery));
        let mut q = Query::new();
        assert_eq!(parse_query("a=<", &mut q), Err(TargetError::BadQuery));
        let many = (0..=MAX_QUERY_PARAMS)
            .map(|i| format!("p{i}=1"))
            .collect::<Vec<_>>()
            .join("&");
        let mut q = Query::new();
        assert_eq!(
            parse_query(&many, &mut q),
            Err(TargetError::TooManyQueryParams)
        );
    }
}
