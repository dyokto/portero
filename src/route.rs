//! Route templates: `/todos/{id}`.
//!
//! A template is an absolute path whose segments are either literal text or
//! one `{name}` parameter that matches one whole, non-empty segment. This is
//! the subset of `OpenAPI` 3.1.0 "Path Templating"
//! that the AuthZEN REST API Gateway Profile proposal uses for
//! `resource.id` (see SPEC-MAP.md). A parameter never spans a `/`, and
//! there are no wildcards, so a template matches a fixed number of segments.
//!
//! Matching runs on a path that [`crate::path::check_path`] accepted. It
//! compares raw (still percent-encoded) segments, and writes the parameters
//! into a [`Bounded`] list without allocating.

use crate::bounded::Bounded;

/// The most parameters one template may have.
pub const MAX_PARAMS: usize = 8;

/// Matched parameters: `(name, raw segment)`.
pub type Params<'t, 'p> = Bounded<(&'t str, &'p str), MAX_PARAMS>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(Box<str>),
    Param(Box<str>),
}

/// A parsed route template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    raw: Box<str>,
    segments: Box<[Segment]>,
}

/// Why a template was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("route template {template:?}: {reason}")]
pub struct TemplateError {
    template: String,
    reason: &'static str,
}

fn valid_param_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

impl Template {
    /// Parses a template.
    ///
    /// # Errors
    ///
    /// If it does not start with `/`, has an empty segment other than a
    /// trailing slash, a segment that mixes literal text and a parameter, a
    /// literal that [`crate::path::check_path`] would refuse, a parameter
    /// name that is not `[A-Za-z_][A-Za-z0-9_]*`, a repeated name, or more
    /// than [`MAX_PARAMS`] parameters.
    pub fn parse(template: &str) -> Result<Self, TemplateError> {
        let fail = |reason| TemplateError {
            template: template.to_owned(),
            reason,
        };
        if !template.starts_with('/') {
            return Err(fail("must start with '/'"));
        }
        if template == "/" {
            return Ok(Self {
                raw: template.into(),
                segments: Box::new([Segment::Literal("".into())]),
            });
        }
        let mut segments = Vec::new();
        let mut names: Vec<&str> = Vec::new();
        let parts: Vec<&str> = template[1..].split('/').collect();
        for (index, part) in parts.iter().enumerate() {
            if let Some(name) = part.strip_prefix('{').and_then(|p| p.strip_suffix('}')) {
                if !valid_param_name(name) {
                    return Err(fail("parameter name must be [A-Za-z_][A-Za-z0-9_]*"));
                }
                if names.contains(&name) {
                    return Err(fail("repeated parameter name"));
                }
                names.push(name);
                segments.push(Segment::Param(name.into()));
            } else {
                if part.contains(['{', '}']) {
                    return Err(fail("a segment is either literal or one whole {parameter}"));
                }
                if part.is_empty() && index + 1 != parts.len() {
                    return Err(fail("empty segment"));
                }
                // Kept decoded, so `/@all` and `/%40all` are the same route.
                let text = crate::path::decode(part, false)
                    .ok_or_else(|| fail("literal text does not decode"))?;
                segments.push(Segment::Literal(text.into()));
            }
        }
        if names.len() > MAX_PARAMS {
            return Err(fail("too many parameters"));
        }
        // The literal parts must themselves be a canonical path, or the
        // template could never match a request that passed the path check.
        let literal_only: String = parts
            .iter()
            .map(|p| if p.starts_with('{') { "x" } else { p })
            .fold(String::new(), |mut acc, p| {
                acc.push('/');
                acc.push_str(p);
                acc
            });
        if crate::path::check_path(&literal_only).is_err() {
            return Err(fail("literal text is not a canonical path"));
        }
        Ok(Self {
            raw: template.into(),
            segments: segments.into_boxed_slice(),
        })
    }

    /// The template as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// The position of parameter `name` among the parameters, if any.
    #[must_use]
    pub fn param_index(&self, name: &str) -> Option<usize> {
        self.segments
            .iter()
            .filter_map(|s| match s {
                Segment::Param(p) => Some(p),
                Segment::Literal(_) => None,
            })
            .position(|p| &**p == name)
    }

    /// Matches `path` and writes the parameters into `params` (cleared
    /// first). Returns whether it matched; on `false`, `params` is
    /// unspecified.
    pub fn matches<'t, 'p>(&'t self, path: &'p str, params: &mut Params<'t, 'p>) -> bool {
        params.clear();
        let Some(rest) = path.strip_prefix('/') else {
            return false;
        };
        let mut parts = rest.split('/');
        for segment in &*self.segments {
            let Some(part) = parts.next() else {
                return false;
            };
            match segment {
                Segment::Literal(lit) => {
                    if crate::path::decode(part, false).as_deref() != Some(&**lit) {
                        return false;
                    }
                }
                Segment::Param(name) => {
                    if part.is_empty() || params.push((name, part)).is_err() {
                        return false;
                    }
                }
            }
        }
        parts.next().is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matched<'t>(t: &'t Template, path: &'t str) -> Option<Vec<(&'t str, &'t str)>> {
        let mut params = Params::new();
        t.matches(path, &mut params)
            .then(|| params.iter().copied().collect())
    }

    #[test]
    fn matches_literals_and_params() {
        let t = Template::parse("/todos/{id}").unwrap();
        assert_eq!(matched(&t, "/todos/42"), Some(vec![("id", "42")]));
        assert_eq!(matched(&t, "/todos/a%20b"), Some(vec![("id", "a%20b")]));
        assert_eq!(matched(&t, "/todos"), None);
        assert_eq!(matched(&t, "/todos/"), None);
        assert_eq!(matched(&t, "/todos/42/x"), None);
        assert_eq!(matched(&t, "/Todos/42"), None);
        assert_eq!(t.param_index("id"), Some(0));

        let encoded = Template::parse("/users/@all").unwrap();
        assert_eq!(matched(&encoded, "/users/%40all"), Some(vec![]));
        let encoded = Template::parse("/users/%40all").unwrap();
        assert_eq!(matched(&encoded, "/users/@all"), Some(vec![]));
        assert_eq!(t.param_index("nope"), None);

        let t = Template::parse("/orgs/{org}/repos/{repo}").unwrap();
        assert_eq!(
            matched(&t, "/orgs/a/repos/b"),
            Some(vec![("org", "a"), ("repo", "b")])
        );
        let root = Template::parse("/").unwrap();
        assert_eq!(matched(&root, "/"), Some(vec![]));
        assert_eq!(matched(&root, "/a"), None);
        let trailing = Template::parse("/todos/").unwrap();
        assert_eq!(matched(&trailing, "/todos/"), Some(vec![]));
        assert_eq!(matched(&trailing, "/todos"), None);
    }

    #[test]
    fn bad_templates_are_refused() {
        for t in [
            "todos",
            "/todos//x",
            "/todos/{id",
            "/todos/x{id}",
            "/todos/{1d}",
            "/todos/{}",
            "/a/{x}/b/{x}",
            "/a/../b",
            "/a b",
            "/{a}/{b}/{c}/{d}/{e}/{f}/{g}/{h}/{i}",
        ] {
            assert!(Template::parse(t).is_err(), "{t}");
        }
    }
}
