//! Full verification of an attacker-chosen token against a fixed Ed25519
//! key: header, payload and claims parsing must never panic, and nothing
//! without the key's signature may verify.
#![no_main]

use std::sync::LazyLock;

use jsonwebtoken::Algorithm;
use libfuzzer_sys::fuzz_target;
use portero::jwks::KeySet;
use portero::jwt::{Rules, inspect, verify};

// The RFC 8037 Appendix A.2 public key.
static KEYS: LazyLock<KeySet> = LazyLock::new(|| {
    KeySet::from_json(
        br#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#,
    )
    .unwrap_or_default()
});

static RULES: LazyLock<Rules> = LazyLock::new(|| Rules {
    algorithms: vec![Algorithm::EdDSA, Algorithm::ES256],
    issuer: "https://issuer.test".into(),
    audiences: vec!["api".into()],
    leeway: 30,
    subject_claim: "sub".into(),
    property_claims: vec!["role".into()],
    typ: None,
});

fuzz_target!(|data: &[u8]| {
    let Ok(token) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(header) = inspect(token, &RULES.algorithms) else {
        return;
    };
    let Ok(key) = KEYS.select(header.kid.as_deref(), header.alg) else {
        return;
    };
    // Nobody but the RFC's example signer has the private key, and the
    // fuzzer does not produce Ed25519 signatures by chance.
    assert!(verify(token, &header, key, &RULES).is_err());
});
