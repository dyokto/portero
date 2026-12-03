//! Bearer JWT verification.
//!
//! - The token comes from the `Authorization: Bearer` header (RFC 6750
//!   §2.1). Nothing else is read: no query parameter, no cookie.
//! - The JOSE header (RFC 7515 §4) is parsed here before any key is chosen.
//!   `alg` (§4.1.1) must be in the configured allowlist, which never holds
//!   `none` or an HMAC algorithm (RFC 8725 §3.1, §3.2). A `crit` parameter
//!   (§4.1.11) is refused, since portero understands no extension. `kid`
//!   (§4.1.4) selects the key.
//! - The signature, `exp` and `nbf` (RFC 7519 §4.1.4, §4.1.5), `iss`
//!   (§4.1.1, RFC 8725 §3.8) and `aud` (§4.1.3, RFC 8725 §3.9) are checked
//!   by `jsonwebtoken` against the key [`crate::jwks`] selected. `exp`,
//!   `iss`, `aud` and `sub` are required.
//! - With `typ` configured, the header `typ` must equal it (RFC 8725 §3.11).
//!
//! A token that fails any check is never used, not even to name the caller
//! in a log line.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::{Map, Value};

/// The longest token accepted, in bytes.
pub const MAX_TOKEN_LEN: usize = 16 * 1024;

/// Why a token was refused. Every variant is a deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// No `Authorization` header.
    #[error("no bearer token")]
    Missing,
    /// An `Authorization` header that is not one `Bearer` credential.
    #[error("authorization header is not a bearer credential")]
    BadScheme,
    /// Not three base64url segments, a header that is not a JSON object, or
    /// too long.
    #[error("token is malformed")]
    Malformed,
    /// `alg` is not in the allowlist.
    #[error("token algorithm is not allowed")]
    Algorithm,
    /// The header has `crit`, `b64`, or a `typ` other than the configured one.
    #[error("token header is not accepted")]
    Header,
    /// No key, or more than one, fits the `kid` and `alg`.
    #[error("no key for the token")]
    UnknownKey,
    /// The key set could not be fetched recently enough.
    #[error("keys unavailable")]
    KeysUnavailable,
    /// The signature does not verify.
    #[error("signature does not verify")]
    Signature,
    /// `exp` has passed.
    #[error("token expired")]
    Expired,
    /// `nbf` is in the future.
    #[error("token not yet valid")]
    NotYetValid,
    /// `iss` does not match.
    #[error("token issuer does not match")]
    Issuer,
    /// `aud` does not include an accepted audience.
    #[error("token audience does not match")]
    Audience,
    /// A required claim is missing or has the wrong type.
    #[error("token claims are invalid")]
    Claims,
}

impl TokenError {
    /// Stable reason code for the decision log and the error body.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Missing => "token.missing",
            Self::BadScheme => "token.bad_scheme",
            Self::Malformed => "token.malformed",
            Self::Algorithm => "token.algorithm",
            Self::Header => "token.header",
            Self::UnknownKey => "token.unknown_key",
            Self::KeysUnavailable => "token.keys_unavailable",
            Self::Signature => "token.signature",
            Self::Expired => "token.expired",
            Self::NotYetValid => "token.not_yet_valid",
            Self::Issuer => "token.issuer",
            Self::Audience => "token.audience",
            Self::Claims => "token.claims",
        }
    }
}

/// Parses an `alg` value from the allowlist. HMAC and `none` are not
/// representable, so a configuration cannot name them.
#[must_use]
pub fn parse_algorithm(name: &str) -> Option<Algorithm> {
    Some(match name {
        "RS256" => Algorithm::RS256,
        "RS384" => Algorithm::RS384,
        "RS512" => Algorithm::RS512,
        "PS256" => Algorithm::PS256,
        "PS384" => Algorithm::PS384,
        "PS512" => Algorithm::PS512,
        "ES256" => Algorithm::ES256,
        "ES384" => Algorithm::ES384,
        "EdDSA" => Algorithm::EdDSA,
        _ => return None,
    })
}

/// The credential of an `Authorization: Bearer <token>` header value
/// (RFC 6750 §2.1: `"Bearer" 1*SP b64token`). The scheme is matched without
/// regard to case (RFC 9110 §11.1).
///
/// # Errors
///
/// [`TokenError::BadScheme`] for another scheme, an empty credential, or a
/// byte outside `b64token`. A comma, which a proxy uses to join repeated
/// headers, is outside it.
pub fn bearer_token(value: &str) -> Result<&str, TokenError> {
    let (scheme, rest) = value.split_once(' ').ok_or(TokenError::BadScheme)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(TokenError::BadScheme);
    }
    let token = rest.trim_start_matches(' ');
    let b64token =
        |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/');
    let body = token.trim_end_matches('=');
    if body.is_empty() || !body.bytes().all(b64token) {
        return Err(TokenError::BadScheme);
    }
    Ok(token)
}

/// The JOSE header members portero reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoseHeader {
    /// `alg`, already checked against the allowlist.
    pub alg: Algorithm,
    /// `kid`, if present.
    pub kid: Option<String>,
    /// `typ`, if present.
    pub typ: Option<String>,
}

#[derive(Deserialize)]
struct RawHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    crit: Option<Value>,
    #[serde(default)]
    b64: Option<Value>,
}

/// Parses and checks the JOSE header of a compact JWS (RFC 7515 §7.1)
/// without touching the payload or the signature.
///
/// # Errors
///
/// [`TokenError::Malformed`] if `token` is not three base64url segments with
/// a JSON object header, [`TokenError::Algorithm`] if `alg` is not in
/// `allowed`, [`TokenError::Header`] if `crit` or `b64` is present.
pub fn inspect(token: &str, allowed: &[Algorithm]) -> Result<JoseHeader, TokenError> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(TokenError::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(TokenError::Malformed);
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(TokenError::Malformed);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| TokenError::Malformed)?;
    // A duplicate member makes serde_json fail ("duplicate field"), so a
    // header cannot say one `alg` to us and another to a different parser.
    let raw: RawHeader = serde_json::from_slice(&bytes).map_err(|_| TokenError::Malformed)?;
    let alg = parse_algorithm(&raw.alg).ok_or(TokenError::Algorithm)?;
    if !allowed.contains(&alg) {
        return Err(TokenError::Algorithm);
    }
    if raw.crit.is_some() || raw.b64.is_some() {
        return Err(TokenError::Header);
    }
    Ok(JoseHeader {
        alg,
        kid: raw.kid,
        typ: raw.typ,
    })
}

/// What the verifier checks besides the signature.
#[derive(Debug, Clone)]
pub struct Rules {
    /// Accepted `alg` values.
    pub algorithms: Vec<Algorithm>,
    /// The one accepted `iss`.
    pub issuer: String,
    /// Accepted audiences; `aud` must contain at least one.
    pub audiences: Vec<String>,
    /// Clock skew allowed on `exp` and `nbf`, in seconds.
    pub leeway: u64,
    /// The claim that names the subject (`sub` by default).
    pub subject_claim: String,
    /// Claims copied into `subject.properties`, when present.
    pub property_claims: Vec<String>,
    /// If set, the header `typ` must equal it.
    pub typ: Option<String>,
}

/// A verified caller.
#[derive(Debug, Clone, PartialEq)]
pub struct Identity {
    /// The subject identifier.
    pub id: String,
    /// The selected claims, if any were present.
    pub properties: Option<Map<String, Value>>,
}

/// Verifies `token` (whose header `inspect` already returned) with `key`.
///
/// # Errors
///
/// A [`TokenError`] naming the first check that failed.
pub fn verify(
    token: &str,
    header: &JoseHeader,
    key: &DecodingKey,
    rules: &Rules,
) -> Result<Identity, TokenError> {
    use jsonwebtoken::errors::ErrorKind;

    if let Some(want) = &rules.typ
        && !header
            .typ
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case(want))
    {
        return Err(TokenError::Header);
    }
    let mut validation = Validation::new(header.alg);
    validation.algorithms = vec![header.alg];
    validation.set_issuer(&[&rules.issuer]);
    validation.set_audience(&rules.audiences);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.validate_aud = true;
    validation.leeway = rules.leeway;
    let data =
        jsonwebtoken::decode::<Map<String, Value>>(token, key, &validation).map_err(|e| match e
            .kind()
        {
            ErrorKind::InvalidSignature => TokenError::Signature,
            ErrorKind::ExpiredSignature => TokenError::Expired,
            ErrorKind::ImmatureSignature => TokenError::NotYetValid,
            ErrorKind::InvalidIssuer => TokenError::Issuer,
            ErrorKind::InvalidAudience => TokenError::Audience,
            ErrorKind::InvalidAlgorithm | ErrorKind::InvalidAlgorithmName => TokenError::Algorithm,
            ErrorKind::InvalidToken | ErrorKind::Base64(_) | ErrorKind::Utf8(_) => {
                TokenError::Malformed
            }
            ErrorKind::InvalidKeyFormat
            | ErrorKind::InvalidEcdsaKey
            | ErrorKind::InvalidEddsaKey
            | ErrorKind::InvalidRsaKey(_) => TokenError::UnknownKey,
            _ => TokenError::Claims,
        })?;
    let claims = data.claims;
    let id = claims
        .get(&rules.subject_claim)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(TokenError::Claims)?
        .to_owned();
    let mut properties = Map::new();
    for name in &rules.property_claims {
        if let Some(value) = claims.get(name) {
            properties.insert(name.clone(), value.clone());
        }
    }
    Ok(Identity {
        id,
        properties: (!properties.is_empty()).then_some(properties),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(s: &str) -> String {
        URL_SAFE_NO_PAD.encode(s)
    }

    #[test]
    fn bearer_scheme_and_charset() {
        assert_eq!(bearer_token("Bearer abc.def-_~+/="), Ok("abc.def-_~+/="));
        assert_eq!(bearer_token("bearer   abc"), Ok("abc"));
        for bad in [
            "Basic abc",
            "Bearer",
            "Bearer ",
            "Bearer a,b",
            "Bearer a b",
            "Bearerabc",
            "Bearer ===",
            "Bearer a\"b",
        ] {
            assert_eq!(bearer_token(bad), Err(TokenError::BadScheme), "{bad}");
        }
    }

    #[test]
    fn header_checks() {
        let allowed = [Algorithm::EdDSA, Algorithm::ES256];
        let tok = |h: &str| format!("{}.{}.sig", b64(h), b64("{}"));
        let ok = inspect(&tok(r#"{"alg":"EdDSA","kid":"k1","typ":"JWT"}"#), &allowed).unwrap();
        assert_eq!(ok.alg, Algorithm::EdDSA);
        assert_eq!(ok.kid.as_deref(), Some("k1"));

        assert_eq!(
            inspect(&tok(r#"{"alg":"none"}"#), &allowed),
            Err(TokenError::Algorithm)
        );
        assert_eq!(
            inspect(&tok(r#"{"alg":"HS256"}"#), &allowed),
            Err(TokenError::Algorithm)
        );
        assert_eq!(
            inspect(&tok(r#"{"alg":"RS256"}"#), &allowed),
            Err(TokenError::Algorithm)
        );
        assert_eq!(
            inspect(&tok(r#"{"alg":"EdDSA","crit":["exp"]}"#), &allowed),
            Err(TokenError::Header)
        );
        assert_eq!(
            inspect(&tok(r#"{"alg":"EdDSA","b64":false}"#), &allowed),
            Err(TokenError::Header)
        );
        assert_eq!(
            inspect(&tok(r#"{"alg":"EdDSA","alg":"none"}"#), &allowed),
            Err(TokenError::Malformed)
        );
        assert_eq!(inspect(&tok("[]"), &allowed), Err(TokenError::Malformed));
        assert_eq!(inspect("a.b", &allowed), Err(TokenError::Malformed));
        assert_eq!(inspect("a.b.c.d", &allowed), Err(TokenError::Malformed));
        assert_eq!(inspect("..", &allowed), Err(TokenError::Malformed));
        assert_eq!(inspect("!!!.b.c", &allowed), Err(TokenError::Malformed));
    }

    #[test]
    fn algorithm_allowlist_has_no_hmac_or_none() {
        for name in ["none", "HS256", "HS384", "HS512", "", "eddsa"] {
            assert_eq!(parse_algorithm(name), None);
        }
        assert_eq!(parse_algorithm("ES256"), Some(Algorithm::ES256));
    }
}
