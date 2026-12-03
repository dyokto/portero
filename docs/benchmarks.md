# Measured numbers

`cargo bench --bench hot_path` (criterion, release profile) and `cargo test --test allocations` (dhat), on an Apple M1 MacBook Pro, macOS, Rust 1.100.1, at commit `COMMIT`. Other builds were running on the machine; treat these as an order of magnitude.

| Path | Time per request (criterion median) | Heap allocations per request |
| --- | --- | --- |
| Map a request and compute its cache key (`map_and_key`) | MAP_KEY | 0 (map, key and cache lookup) |
| Whole decision answered from the cache, anonymous subject (`decide_cache_hit/anonymous`) | HIT_ANON | 0 |
| Whole decision answered from the cache, EdDSA bearer JWT (`decide_cache_hit/jwt`) | HIT_JWT | 39 |
| JWT inspection and verification alone (`jwt_verify`) | JWT_VERIFY | |

The JWT path's allocations are in `jsonwebtoken` (base64 decoding, the claims map); a verified-token cache would remove them and is not in v0. A PDP round trip is not in these numbers.
