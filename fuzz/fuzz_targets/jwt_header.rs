//! A bearer credential and its JOSE header come from the client, so they are
//! parsed before anything about them is known to be sane.
#![no_main]

use jsonwebtoken::Algorithm;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(token) = portero::jwt::bearer_token(text) {
        let allowed = [Algorithm::EdDSA, Algorithm::ES256, Algorithm::RS256];
        if let Ok(header) = portero::jwt::inspect(token, &allowed) {
            assert!(allowed.contains(&header.alg));
        }
    }
});
