//! The process-wide rustls provider is aws-lc-rs with post-quantum key
//! exchange first after discovery. visado-authzen's features pick the
//! provider it installs when it finds none, so portero installs its own
//! before anything else runs. Its own test binary, so no other test
//! installs one first.

use std::time::Duration;

#[tokio::test]
async fn discovery_installs_aws_lc_rs_first() {
    // Nothing listens on port 9 here; discovery falls back to the default path.
    let http = portero::pdp::client(Duration::from_millis(200), &portero::pdp::Tls::default())
        .expect("client");
    let _ = portero::pdp::discover_endpoint(&http, "http://127.0.0.1:9").await;
    let provider = rustls::crypto::CryptoProvider::get_default().expect("a provider is installed");
    let first = provider
        .kx_groups
        .first()
        .expect("key exchange groups")
        .name();
    assert_eq!(first, rustls::NamedGroup::X25519MLKEM768);
}
