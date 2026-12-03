//! The per-request hot path, measured with criterion.
//!
//! - `map_and_key`: map an HTTP request to an AuthZEN request and hash it
//!   into a cache key.
//! - `decide_cache_hit/anonymous`: a whole decision answered from the cache.
//! - `decide_cache_hit/jwt`: the same with an `EdDSA` bearer JWT to verify.
//! - `jwt_verify`: header inspection and signature and claim checks alone.
//!
//! Run with `cargo bench --bench hot_path`. README "Measured numbers" lists
//! the results and the commit they were measured on.

// A benchmark is not request handling: a failed setup step should stop it.
#![allow(clippy::unwrap_used, clippy::missing_panics_doc)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::hint::black_box;
use std::sync::Arc;

use common::{Mode, mint, start_pdp};
use criterion::{Criterion, criterion_group, criterion_main};
use jsonwebtoken::Algorithm;
use portero::cache::key_of;
use portero::mapping::{Evaluation, RequestView, SubjectRef};

const HEADERS: &[(&str, &str)] = &[("x-tenant-id", "acme"), ("accept", "*/*")];

fn view() -> RequestView<'static> {
    RequestView {
        method: "GET",
        scheme: "https",
        host: "api.example.com",
        target: "/todos/42?view=full&page=2",
    }
}

fn benches(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let pdp = rt.block_on(start_pdp(Mode::AllowSubjects(vec![
        "alice".into(),
        "anonymous".into(),
    ])));
    let config = common::config(&pdp, "allow_ttl_s = 3600");
    let route_mapper = config.mapper().unwrap();

    c.bench_function("map_and_key", |b| {
        b.iter(|| {
            let mapped = route_mapper.map(black_box(view()), HEADERS).unwrap();
            let eval = Evaluation {
                subject: SubjectRef {
                    kind: "identity",
                    id: "alice",
                    properties: None,
                },
                mapped: &mapped,
            };
            black_box(key_of(&eval).unwrap())
        });
    });

    let mut anon_config = config.clone();
    anon_config.auth.mode = "anonymous".into();
    let anon = Arc::new(rt.block_on(portero::server::build(&anon_config)).unwrap());
    let jwt = Arc::new(rt.block_on(portero::server::build(&config)).unwrap());
    let bearer = format!("Bearer {}", mint("alice"));
    let with_token: Vec<(&str, &str)> = vec![("x-tenant-id", "acme"), ("authorization", &bearer)];
    // Warm both caches.
    rt.block_on(anon.decide(view(), HEADERS));
    rt.block_on(jwt.decide(view(), with_token.as_slice()));
    let calls = pdp.calls();

    let mut group = c.benchmark_group("decide_cache_hit");
    group.bench_function("anonymous", |b| {
        b.to_async(&rt)
            .iter(|| async { black_box(anon.decide(view(), HEADERS).await) });
    });
    group.bench_function("jwt", |b| {
        b.to_async(&rt)
            .iter(|| async { black_box(jwt.decide(view(), with_token.as_slice()).await) });
    });
    group.finish();
    assert_eq!(
        pdp.calls(),
        calls,
        "every benchmarked decision was a cache hit"
    );

    let token = mint("alice");
    let keys =
        portero::jwks::KeySet::from_json(common::jwks_json(&common::signing_key(7)).as_bytes())
            .unwrap();
    let rules = portero::jwt::Rules {
        algorithms: vec![Algorithm::EdDSA],
        issuer: common::ISSUER.into(),
        audiences: vec![common::AUDIENCE.into()],
        leeway: 30,
        subject_claim: "sub".into(),
        property_claims: vec!["role".into()],
        typ: None,
    };
    c.bench_function("jwt_verify", |b| {
        b.iter(|| {
            let header = portero::jwt::inspect(black_box(&token), &rules.algorithms).unwrap();
            let key = keys.select(header.kid.as_deref(), header.alg).unwrap();
            black_box(portero::jwt::verify(&token, &header, key, &rules).unwrap())
        });
    });
}

criterion_group!(hot_path, benches);
criterion_main!(hot_path);
