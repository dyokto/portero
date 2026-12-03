# Fuzzing

cargo-fuzz targets for every parser of bytes from outside the process:

| Target | Input | Code |
| --- | --- | --- |
| `jwt_header` | `Authorization` value | `jwt::bearer_token`, `jwt::inspect` (RFC 6750 §2.1, RFC 7515 §4) |
| `jwt_verify` | compact JWS | `jwt::inspect`, `jwks::KeySet::select`, `jwt::verify` (RFC 7519 §7.2) |
| `route_match` | template, then path | `route::Template::parse`, `path::check_path`, `Template::matches` |
| `forward_request` | method, target, host, scheme, header | `mapping::Mapper::map` and the AuthZEN request serialization |

Run them with nightly:

```sh
./fuzz/seed-corpus.sh
cargo +nightly fuzz run jwt_verify -- -max_total_time=60
```

CI runs each target for 30 seconds on every push and pull request. That is a regression gate, not a hunt; run longer locally after changing a parser.
