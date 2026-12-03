//! Heap allocations on the hot path, counted with dhat. One test per binary:
//! the global allocator is process-wide.

#[path = "common/mod.rs"]
mod common;

use common::{Mode, mint, start_pdp};
use portero::cache::key_of;
use portero::enforcer::Verdict;
use portero::mapping::{Evaluation, RequestView, SubjectRef};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const HEADERS: &[(&str, &str)] = &[("x-tenant-id", "acme"), ("accept", "*/*")];

fn view() -> RequestView<'static> {
    RequestView {
        method: "GET",
        scheme: "https",
        host: "api.example.com",
        target: "/todos/42?view=full&page=2",
    }
}

/// Polls `future` once with a no-op waker. A cache hit never waits, so it
/// completes on the first poll. Polling directly, rather than with a
/// runtime's `block_on`, keeps the runtime's own allocations (tokio boxes
/// large futures) out of the count.
fn poll_once<F: std::future::Future>(future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => Some(v),
        std::task::Poll::Pending => None,
    }
}

/// Iterations per measurement.
const N: u64 = 1000;

fn blocks() -> u64 {
    dhat::HeapStats::get().total_blocks
}

#[test]
fn hot_path_allocations() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let pdp = rt.block_on(start_pdp(Mode::AllowSubjects(vec![
        "alice".into(),
        "anonymous".into(),
    ])));
    let config = common::config(&pdp, "allow_ttl_s = 3600");
    let route_mapper = config.mapper().unwrap();
    let cache = portero::cache::DecisionCache::new(config.cache_settings());
    let mut anon_config = config.clone();
    anon_config.auth.mode = "anonymous".into();
    let anon = rt.block_on(portero::server::build(&anon_config)).unwrap();
    let jwt = rt.block_on(portero::server::build(&config)).unwrap();
    let bearer = format!("Bearer {}", mint("alice"));
    let with_token: Vec<(&str, &str)> = vec![("x-tenant-id", "acme"), ("authorization", &bearer)];
    // Warm both caches through the fake PDP.
    rt.block_on(anon.decide(view(), HEADERS));
    rt.block_on(jwt.decide(view(), with_token.as_slice()));
    let calls = pdp.calls();
    // Stop the runtime and its threads: from here on, every allocation the
    // profiler sees is the code under test.
    drop(rt);

    // Mapping, hashing and the cache lookup do not allocate.
    let now = std::time::Instant::now();
    let before = blocks();
    for _ in 0..N {
        let mapped = route_mapper.map(view(), HEADERS).unwrap();
        let eval = Evaluation {
            subject: SubjectRef {
                kind: "identity",
                id: "alice",
                properties: None,
            },
            mapped: &mapped,
        };
        let key = key_of(&eval).unwrap();
        assert!(cache.get(&key, now).is_none());
    }
    let map_key_lookup = (blocks() - before) / N;

    let before = blocks();
    for _ in 0..N {
        assert!(matches!(
            poll_once(anon.decide(view(), HEADERS)),
            Some(Verdict::Allow { .. })
        ));
    }
    let anon_hit = (blocks() - before) / N;

    let before = blocks();
    for _ in 0..N {
        assert!(matches!(
            poll_once(jwt.decide(view(), with_token.as_slice())),
            Some(Verdict::Allow { .. })
        ));
    }
    let jwt_hit = (blocks() - before) / N;
    assert_eq!(pdp.calls(), calls, "all hits");

    println!(
        "allocations per request: map+key+lookup {map_key_lookup}, cache-hit decision anonymous {anon_hit}, with EdDSA JWT {jwt_hit}"
    );
    assert_eq!(map_key_lookup, 0, "map + key + lookup must not allocate");
    // The anonymous hit path allocates nothing; the JWT path allocates in
    // jsonwebtoken (base64 decoding, the claims map). Regression bound.
    assert_eq!(anon_hit, 0, "anonymous cache hit must not allocate");
    assert!(jwt_hit <= 40, "jwt cache hit allocated {jwt_hit} blocks");
}
