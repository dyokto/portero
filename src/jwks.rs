//! The issuer's verification keys: a JWK Set (RFC 7517 §5) read from a file
//! or fetched over HTTPS and cached.
//!
//! A fetched set is refreshed when it is older than `refresh`, and again
//! when a token names a `kid` the set lacks (at most once per
//! `min_refetch`, so unknown `kid`s cannot make portero hammer the issuer).
//! When refreshing fails the last good set stays in use until it is
//! `max_stale` old; after that every token is refused with
//! [`TokenError::KeysUnavailable`] until a fetch succeeds.
//!
//! Each key is used with one algorithm family (RFC 8725 §3.1): RSA keys
//! with RS*/PS*, EC keys with ES*, OKP keys with `EdDSA`. A key whose `alg`
//! (RFC 7517 §4.4) is set is used with that algorithm only. A key whose
//! `use` (§4.2) is not `sig` is skipped, as is an `oct` (symmetric) key and
//! any key `jsonwebtoken` cannot load.

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey};
use serde::Deserialize;
use serde_json::Value;

use crate::jwt::{TokenError, parse_algorithm};

/// The largest JWK Set document read, in bytes.
pub const MAX_JWKS_LEN: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Rsa,
    Ec,
    Ed,
}

fn family_of(alg: Algorithm) -> Option<Family> {
    match alg {
        Algorithm::RS256
        | Algorithm::RS384
        | Algorithm::RS512
        | Algorithm::PS256
        | Algorithm::PS384
        | Algorithm::PS512 => Some(Family::Rsa),
        Algorithm::ES256 | Algorithm::ES384 => Some(Family::Ec),
        Algorithm::EdDSA => Some(Family::Ed),
        _ => None,
    }
}

struct Key {
    kid: Option<String>,
    alg: Option<Algorithm>,
    family: Family,
    decoding: DecodingKey,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key")
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .field("family", &self.family)
            .finish_non_exhaustive()
    }
}

/// A set of verification keys.
#[derive(Debug, Default)]
pub struct KeySet {
    keys: Vec<Key>,
}

/// Why a JWK Set document was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwksError {
    /// Not JSON, no `keys` array, or too large.
    #[error("not a JWK Set document")]
    Malformed,
    /// No key in the set can verify a signature.
    #[error("no usable verification key in the set")]
    Empty,
    /// The document could not be fetched.
    #[error("fetch failed: {0}")]
    Fetch(String),
}

#[derive(Deserialize)]
struct RawSet {
    keys: Vec<Value>,
}

impl KeySet {
    /// Parses a JWK Set document (RFC 7517 §5, a JSON object with a `keys`
    /// array). Keys that cannot verify signatures are skipped.
    ///
    /// # Errors
    ///
    /// [`JwksError::Malformed`] if the document is not a JWK Set,
    /// [`JwksError::Empty`] if no key is usable.
    pub fn from_json(document: &[u8]) -> Result<Self, JwksError> {
        if document.len() > MAX_JWKS_LEN {
            return Err(JwksError::Malformed);
        }
        let raw: RawSet = serde_json::from_slice(document).map_err(|_| JwksError::Malformed)?;
        let mut keys = Vec::new();
        for value in raw.keys {
            let Ok(jwk) = serde_json::from_value::<Jwk>(value) else {
                continue;
            };
            if let Some(key) = usable(&jwk) {
                keys.push(key);
            }
        }
        if keys.is_empty() {
            return Err(JwksError::Empty);
        }
        Ok(Self { keys })
    }

    /// The number of usable keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the set has no usable key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The key for a token with header `kid` and `alg`. With a `kid`,
    /// exactly one key with that `kid` must fit `alg`. Without one, exactly
    /// one key in the whole set must fit `alg`.
    ///
    /// # Errors
    ///
    /// [`TokenError::UnknownKey`] when no key, or more than one, fits.
    pub fn select(&self, kid: Option<&str>, alg: Algorithm) -> Result<&DecodingKey, TokenError> {
        let family = family_of(alg).ok_or(TokenError::Algorithm)?;
        let mut found = None;
        for key in &self.keys {
            if key.family != family || key.alg.is_some_and(|a| a != alg) {
                continue;
            }
            if kid.is_some() && key.kid.as_deref() != kid {
                continue;
            }
            if found.is_some() {
                return Err(TokenError::UnknownKey);
            }
            found = Some(&key.decoding);
        }
        found.ok_or(TokenError::UnknownKey)
    }
}

fn usable(jwk: &Jwk) -> Option<Key> {
    if let Some(usage) = &jwk.common.public_key_use
        && *usage != PublicKeyUse::Signature
    {
        return None;
    }
    let family = match &jwk.algorithm {
        AlgorithmParameters::RSA(_) => Family::Rsa,
        AlgorithmParameters::EllipticCurve(_) => Family::Ec,
        AlgorithmParameters::OctetKeyPair(_) => Family::Ed,
        _ => return None,
    };
    let alg = match &jwk.common.key_algorithm {
        None => None,
        Some(declared) => {
            let name = serde_json::to_value(declared).ok()?;
            let alg = parse_algorithm(name.as_str()?)?;
            if family_of(alg) != Some(family) {
                return None;
            }
            Some(alg)
        }
    };
    let decoding = DecodingKey::from_jwk(jwk).ok()?;
    Some(Key {
        kid: jwk.common.key_id.clone(),
        alg,
        family,
        decoding,
    })
}

/// When a fetched set is refreshed and how long it may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// Refresh a set older than this.
    pub refresh: Duration,
    /// Refuse every token once the last good set is older than this.
    pub max_stale: Duration,
    /// Fetch at most once per this interval.
    pub min_refetch: Duration,
}

struct State {
    set: Arc<KeySet>,
    fetched: Option<Instant>,
    attempted: Option<Instant>,
}

/// Where the keys come from.
pub struct Jwks {
    remote: Option<(reqwest::Client, String)>,
    timing: Timing,
    state: RwLock<State>,
    fetch: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for Jwks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Jwks")
            .field("url", &self.remote.as_ref().map(|(_, u)| u))
            .field("timing", &self.timing)
            .finish_non_exhaustive()
    }
}

impl Jwks {
    /// A fixed set, read once from a file, that never goes stale.
    #[must_use]
    pub fn fixed(set: KeySet) -> Self {
        Self {
            remote: None,
            timing: Timing {
                refresh: Duration::MAX,
                max_stale: Duration::MAX,
                min_refetch: Duration::MAX,
            },
            state: RwLock::new(State {
                set: Arc::new(set),
                fetched: Some(Instant::now()),
                attempted: None,
            }),
            fetch: tokio::sync::Mutex::new(()),
        }
    }

    /// A set fetched from `url` with `client`. Nothing is fetched until the
    /// first token arrives or [`Jwks::refresh`] is called.
    #[must_use]
    pub fn remote(client: reqwest::Client, url: String, timing: Timing) -> Self {
        Self {
            remote: Some((client, url)),
            timing,
            state: RwLock::new(State {
                set: Arc::new(KeySet::default()),
                fetched: None,
                attempted: None,
            }),
            fetch: tokio::sync::Mutex::new(()),
        }
    }

    fn snapshot(&self) -> (Arc<KeySet>, Option<Instant>, Option<Instant>) {
        match self.state.read() {
            Ok(state) => (Arc::clone(&state.set), state.fetched, state.attempted),
            // A writer panicked mid-update: treat the keys as unavailable.
            Err(_) => (Arc::new(KeySet::default()), None, None),
        }
    }

    /// The current set for a token with `kid` and `alg` at `now`, refreshed
    /// first if it is old or lacks `kid`.
    ///
    /// # Errors
    ///
    /// [`TokenError::KeysUnavailable`] if no set was fetched within
    /// `max_stale` of `now`.
    pub async fn current(
        &self,
        kid: Option<&str>,
        alg: Algorithm,
        now: Instant,
    ) -> Result<Arc<KeySet>, TokenError> {
        if self.remote.is_none() {
            return Ok(self.snapshot().0);
        }
        let (mut set, mut fetched, attempted) = self.snapshot();
        let can_fetch =
            attempted.is_none_or(|t| now.saturating_duration_since(t) >= self.timing.min_refetch);
        let old = fetched.is_none_or(|t| now.saturating_duration_since(t) >= self.timing.refresh);
        let missing = kid.is_some() && set.select(kid, alg).err() == Some(TokenError::UnknownKey);
        if can_fetch && (old || missing) {
            if let Err(error) = self.refresh(now).await {
                tracing::warn!(%error, "jwks refresh failed");
            }
            (set, fetched, _) = self.snapshot();
        }
        match fetched {
            Some(t) if now.saturating_duration_since(t) <= self.timing.max_stale => Ok(set),
            _ => Err(TokenError::KeysUnavailable),
        }
    }

    /// Fetches the set now. Concurrent callers share one fetch.
    ///
    /// # Errors
    ///
    /// [`JwksError`] if the fetch or the document fails; the previous set
    /// stays in use.
    pub async fn refresh(&self, now: Instant) -> Result<(), JwksError> {
        let Some((client, url)) = &self.remote else {
            return Ok(());
        };
        let _single = self.fetch.lock().await;
        // Another caller started a fetch at or after `now` while this one
        // waited for the lock: its result is as fresh as ours would be.
        if self.snapshot().2.is_some_and(|t| t >= now) {
            return Ok(());
        }
        if let Ok(mut state) = self.state.write() {
            state.attempted = Some(now);
        }
        let set = fetch(client, url).await?;
        if let Ok(mut state) = self.state.write() {
            state.set = Arc::new(set);
            state.fetched = Some(now);
        }
        Ok(())
    }
}

async fn fetch(client: &reqwest::Client, url: &str) -> Result<KeySet, JwksError> {
    let mut response = client
        .get(url)
        .header("accept", "application/json")
        .send()
        .await
        .map_err(|e| JwksError::Fetch(e.to_string()))?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(JwksError::Fetch(format!(
            "status {}",
            response.status().as_u16()
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| JwksError::Fetch(e.to_string()))?
    {
        if body.len() + chunk.len() > MAX_JWKS_LEN {
            return Err(JwksError::Malformed);
        }
        body.extend_from_slice(&chunk);
    }
    KeySet::from_json(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

    fn set(json: &str) -> Result<KeySet, JwksError> {
        KeySet::from_json(json.as_bytes())
    }

    #[test]
    fn skips_unusable_keys() {
        let s = set(&format!(
            r#"{{"keys":[
                {{"kty":"oct","k":"c2VjcmV0"}},
                {{"kty":"OKP","crv":"Ed25519","x":"{ED_X}","use":"enc"}},
                {{"kty":"OKP","crv":"Ed25519","x":"{ED_X}","alg":"RS256"}},
                {{"kty":"weird"}},
                {{"kty":"OKP","crv":"Ed25519","x":"{ED_X}","kid":"a"}}
            ]}}"#
        ))
        .unwrap();
        assert_eq!(s.len(), 1);
        assert!(s.select(Some("a"), Algorithm::EdDSA).is_ok());
        assert!(s.select(None, Algorithm::EdDSA).is_ok());
        assert_eq!(
            s.select(Some("b"), Algorithm::EdDSA).err(),
            Some(TokenError::UnknownKey)
        );
        assert_eq!(
            s.select(None, Algorithm::ES256).err(),
            Some(TokenError::UnknownKey)
        );
    }

    #[test]
    fn ambiguous_selection_is_refused() {
        let s = set(&format!(
            r#"{{"keys":[
                {{"kty":"OKP","crv":"Ed25519","x":"{ED_X}","kid":"a"}},
                {{"kty":"OKP","crv":"Ed25519","x":"{ED_X}","kid":"b"}}
            ]}}"#
        ))
        .unwrap();
        assert!(s.select(Some("a"), Algorithm::EdDSA).is_ok());
        assert_eq!(
            s.select(None, Algorithm::EdDSA).err(),
            Some(TokenError::UnknownKey)
        );
    }

    #[test]
    fn refuses_documents_without_keys() {
        assert_eq!(set("{}").err(), Some(JwksError::Malformed));
        assert_eq!(set("[]").err(), Some(JwksError::Malformed));
        assert_eq!(set(r#"{"keys":[]}"#).err(), Some(JwksError::Empty));
        assert_eq!(
            set(r#"{"keys":[{"kty":"oct","k":"AA"}]}"#).err(),
            Some(JwksError::Empty)
        );
    }

    #[tokio::test]
    async fn unreachable_issuer_means_no_keys() {
        let jwks = Jwks::remote(
            crate::pdp::client(Duration::from_secs(1), &crate::pdp::Tls::default()).unwrap(),
            "http://127.0.0.1:9/jwks".into(),
            Timing {
                refresh: Duration::from_secs(60),
                max_stale: Duration::from_secs(600),
                min_refetch: Duration::from_secs(1),
            },
        );
        let err = jwks
            .current(Some("a"), Algorithm::EdDSA, Instant::now())
            .await;
        assert_eq!(err.err(), Some(TokenError::KeysUnavailable));
    }
}
