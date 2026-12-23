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
    /// Refresh a set older than this. A response whose HTTP caching
    /// headers give it a shorter lifetime is refreshed sooner.
    pub refresh: Duration,
    /// Refuse every token once the last good set is older than this.
    pub max_stale: Duration,
    /// Fetch at most once per this interval.
    pub min_refetch: Duration,
}

impl Timing {
    /// How long a response stays fresh: its HTTP freshness lifetime, if it
    /// has one, held between `min_refetch` and `refresh`; `refresh`
    /// otherwise. A server can ask for earlier refreshes, not later ones.
    fn lifetime(&self, freshness: Option<Duration>) -> Duration {
        freshness.map_or(self.refresh, |f| f.min(self.refresh).max(self.min_refetch))
    }
}

struct State {
    set: Arc<KeySet>,
    fetched: Option<Instant>,
    attempted: Option<Instant>,
    /// How long after `fetched` the set is refreshed.
    lifetime: Duration,
    /// The `ETag` of the current set, for `If-None-Match`.
    etag: Option<String>,
}

struct Snapshot {
    set: Arc<KeySet>,
    fetched: Option<Instant>,
    attempted: Option<Instant>,
    lifetime: Duration,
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
                lifetime: Duration::MAX,
                etag: None,
            }),
            fetch: tokio::sync::Mutex::new(()),
        }
    }

    /// A set fetched from `url` with `client`. Nothing is fetched until the
    /// first token arrives, [`Jwks::refresh`] is called or
    /// [`Jwks::keep_fresh`] runs.
    #[must_use]
    pub fn remote(client: reqwest::Client, url: String, timing: Timing) -> Self {
        Self {
            remote: Some((client, url)),
            timing,
            state: RwLock::new(State {
                set: Arc::new(KeySet::default()),
                fetched: None,
                attempted: None,
                lifetime: timing.refresh,
                etag: None,
            }),
            fetch: tokio::sync::Mutex::new(()),
        }
    }

    fn snapshot(&self) -> Snapshot {
        match self.state.read() {
            Ok(state) => Snapshot {
                set: Arc::clone(&state.set),
                fetched: state.fetched,
                attempted: state.attempted,
                lifetime: state.lifetime,
            },
            // A writer panicked mid-update: treat the keys as unavailable.
            Err(_) => Snapshot {
                set: Arc::new(KeySet::default()),
                fetched: None,
                attempted: None,
                lifetime: self.timing.refresh,
            },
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
            return Ok(self.snapshot().set);
        }
        let mut snap = self.snapshot();
        let can_fetch = snap
            .attempted
            .is_none_or(|t| now.saturating_duration_since(t) >= self.timing.min_refetch);
        let old = snap
            .fetched
            .is_none_or(|t| now.saturating_duration_since(t) >= snap.lifetime);
        let missing =
            kid.is_some() && snap.set.select(kid, alg).err() == Some(TokenError::UnknownKey);
        if can_fetch && (old || missing) {
            if let Err(error) = self.refresh(now).await {
                tracing::warn!(%error, "jwks refresh failed");
            }
            snap = self.snapshot();
        }
        match snap.fetched {
            Some(t) if now.saturating_duration_since(t) <= self.timing.max_stale => Ok(snap.set),
            _ => Err(TokenError::KeysUnavailable),
        }
    }

    /// When the next background refresh is due: `min_refetch` after a
    /// failed attempt, otherwise when the current set's lifetime ends.
    fn next_due(&self) -> Option<Instant> {
        self.remote.as_ref()?;
        let snap = self.snapshot();
        match (snap.fetched, snap.attempted) {
            (Some(fetched), Some(attempted)) if attempted <= fetched => {
                fetched.checked_add(snap.lifetime)
            }
            (_, Some(attempted)) => attempted.checked_add(self.timing.min_refetch),
            (Some(fetched), None) => fetched.checked_add(snap.lifetime),
            (None, None) => Some(Instant::now()),
        }
    }

    /// Refreshes the set whenever it is due, so requests rarely wait for a
    /// fetch. Returns at once for a fixed set; otherwise never returns.
    pub async fn keep_fresh(&self) {
        while let Some(due) = self.next_due() {
            tokio::time::sleep(due.saturating_duration_since(Instant::now())).await;
            if let Err(error) = self.refresh(Instant::now()).await {
                tracing::warn!(%error, "jwks refresh failed");
            }
        }
    }

    /// Fetches the set now, revalidating with `If-None-Match` when the
    /// current set has an `ETag`. Concurrent callers share one fetch.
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
        let snap = self.snapshot();
        if snap.attempted.is_some_and(|t| t >= now) {
            return Ok(());
        }
        // Without a set there is nothing a 304 could confirm.
        let etag = match self.state.write() {
            Ok(mut state) => {
                state.attempted = Some(now);
                state.fetched.and(state.etag.clone())
            }
            Err(_) => None,
        };
        let fetched = fetch(client, url, etag.as_deref()).await?;
        if let Ok(mut state) = self.state.write() {
            state.fetched = Some(now);
            state.lifetime = self.timing.lifetime(fetched.freshness);
            if let Some(set) = fetched.set {
                state.set = Arc::new(set);
                state.etag = fetched.etag;
            }
        }
        Ok(())
    }
}

/// A fetched document: a new set, or `None` when the server answered
/// 304 Not Modified to `If-None-Match`.
struct Fetched {
    set: Option<KeySet>,
    etag: Option<String>,
    freshness: Option<Duration>,
}

async fn fetch(
    client: &reqwest::Client,
    url: &str,
    etag: Option<&str>,
) -> Result<Fetched, JwksError> {
    let mut request = client.get(url).header("accept", "application/json");
    if let Some(etag) = etag {
        request = request.header("if-none-match", etag);
    }
    let mut response = request
        .send()
        .await
        .map_err(|e| JwksError::Fetch(error_chain(&e)))?;
    let freshness = freshness(response.headers());
    if etag.is_some() && response.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(Fetched {
            set: None,
            etag: None,
            freshness,
        });
    }
    if response.status() != reqwest::StatusCode::OK {
        return Err(JwksError::Fetch(format!(
            "status {}",
            response.status().as_u16()
        )));
    }
    let etag = response
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| JwksError::Fetch(error_chain(&e)))?
    {
        if body.len() + chunk.len() > MAX_JWKS_LEN {
            return Err(JwksError::Malformed);
        }
        body.extend_from_slice(&chunk);
    }
    let set = match KeySet::from_json(&body) {
        // The issuer withdrew every key. Keeping the last set, as for an
        // outage, would go on accepting tokens signed with them.
        Err(JwksError::Empty) => KeySet { keys: Vec::new() },
        parsed => parsed?,
    };
    Ok(Fetched {
        set: Some(set),
        etag,
        freshness,
    })
}

/// reqwest's `Display` leaves out the cause (a refused certificate, a
/// handshake alert), which is in the source chain.
fn error_chain(error: &reqwest::Error) -> String {
    let mut message = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

/// The freshness lifetime of a response (RFC 9111 §4.2.1) from its
/// `max-age` (§5.2.2.1), less its current age (§4.2.3, from `Age` only).
/// `no-cache` (§5.2.2.4) and `no-store` (§5.2.2.5) make it zero. `None`
/// when `Cache-Control` says nothing about freshness. `Expires` is not
/// read: parsing an HTTP-date would add a runtime dependency, and a set
/// without `max-age` is still refreshed after `jwks_refresh_s`.
fn freshness(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let age = headers
        .get("age")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map_or(Duration::ZERO, Duration::from_secs);
    let mut max_age = None;
    for value in headers.get_all("cache-control") {
        let Ok(value) = value.to_str() else {
            return Some(Duration::ZERO);
        };
        for directive in value.split(',') {
            let (name, argument) = directive
                .split_once('=')
                .map_or((directive, None), |(n, a)| (n, Some(a)));
            let name = name.trim();
            if name.eq_ignore_ascii_case("no-cache") || name.eq_ignore_ascii_case("no-store") {
                return Some(Duration::ZERO);
            }
            if name.eq_ignore_ascii_case("max-age") {
                // §4.2.1: a max-age that is not an integer is invalid freshness
                // information; treat the response as stale.
                let seconds = argument
                    .map(|a| a.trim().trim_matches('"'))
                    .and_then(|a| a.parse::<u64>().ok());
                let Some(seconds) = seconds else {
                    return Some(Duration::ZERO);
                };
                max_age = Some(Duration::from_secs(seconds));
            }
        }
    }
    max_age.map(|m| m.saturating_sub(age))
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

    type Pairs<'a> = &'a [(&'static str, &'static str)];

    fn headers(pairs: Pairs<'_>) -> reqwest::header::HeaderMap {
        let mut map = reqwest::header::HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, reqwest::header::HeaderValue::from_static(value));
        }
        map
    }

    #[test]
    fn freshness_follows_cache_control() {
        let secs = |s| Some(Duration::from_secs(s));
        let cases: [(Pairs<'_>, Option<Duration>); 11] = [
            (&[], None),
            (&[("cache-control", "public")], None),
            (&[("cache-control", "public, max-age=600")], secs(600)),
            (&[("cache-control", "Max-Age = 600")], secs(600)),
            (
                &[("cache-control", "max-age=600"), ("age", "100")],
                secs(500),
            ),
            (&[("cache-control", "max-age=60"), ("age", "100")], secs(0)),
            (&[("cache-control", "max-age=600, no-cache")], secs(0)),
            (
                &[
                    ("cache-control", "no-store"),
                    ("cache-control", "max-age=600"),
                ],
                secs(0),
            ),
            (&[("cache-control", "max-age=ten")], secs(0)),
            (&[("cache-control", "max-age")], secs(0)),
            // Expires is not read.
            (&[("expires", "Thu, 01 Jan 1970 00:00:00 GMT")], None),
        ];
        for (pairs, want) in cases {
            assert_eq!(freshness(&headers(pairs)), want, "{pairs:?}");
        }
    }

    #[test]
    fn lifetime_is_held_between_min_refetch_and_refresh() {
        let timing = Timing {
            refresh: Duration::from_secs(300),
            max_stale: Duration::from_secs(3600),
            min_refetch: Duration::from_secs(30),
        };
        let secs = Duration::from_secs;
        assert_eq!(timing.lifetime(None), secs(300));
        assert_eq!(timing.lifetime(Some(secs(0))), secs(30));
        assert_eq!(timing.lifetime(Some(secs(120))), secs(120));
        assert_eq!(timing.lifetime(Some(secs(86_400))), secs(300));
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
