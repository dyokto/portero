# Measured numbers

`cargo bench --bench hot_path` (criterion, release profile) and `cargo test --test allocations` (dhat), on an Apple M1 MacBook Pro, macOS, Rust 1.100.1, at commit `1969801` (2026-12-04). Other builds were competing for the CPU during the run, so treat the times as an upper bound: an earlier run on the same `src/`, under less load, gave medians of 2.0 µs, 2.4 µs, 47.5 µs and 45.0 µs for the four rows. Allocation counts do not depend on load.

| Path | Time per request (criterion median) | Heap allocations per request |
| --- | --- | --- |
| Map a request and compute its cache key (`map_and_key`) | 5.65 µs | 0 (map, key and cache lookup) |
| Whole decision answered from the cache, anonymous subject (`decide_cache_hit/anonymous`) | 9.62 µs | 0 |
| Whole decision answered from the cache, EdDSA bearer JWT (`decide_cache_hit/jwt`) | 202.8 µs | 39 |
| JWT inspection and verification alone (`jwt_verify`) | 164.1 µs | not measured separately |

The JWT path's allocations are in `jsonwebtoken` (base64 decoding, the claims map); a verified-token cache would remove them and is not in v0. A PDP round trip is not in these numbers.

Reproduce:

```sh
cargo bench --bench hot_path
cargo test --test allocations -- --nocapture
```
