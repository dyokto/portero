# Dependencies

One sentence per dependency: what it replaces and why the standard library is not enough.

## Runtime

| Crate | Why |
| --- | --- |
| `visado-authzen` 0.6 | dyokto's own AuthZEN 1.0 client: the strict `decision` parser (`parse_response`), `PdpError` codes and the §9.2 metadata URL are reused instead of written twice; portero keeps its own HTTP transport, for evaluations and the metadata document, because it needs mTLS and connect-only retries, which `HttpPdp` and `discover` do not offer. |
| `tokio` | The async runtime tonic, axum and reqwest are built on; the standard library has none. |
| `tonic` | gRPC server for Envoy's `Authorization/Check`; HTTP/2 framing and protobuf transport are far beyond 200 lines. |
| `envoy-types` | Generated protobuf types for `envoy.service.auth.v3`, the same crate visado uses, instead of vendoring and compiling Envoy's protos. |
| `axum` (`http1`, `tokio` only) | The forward-auth HTTP server; hand-writing HTTP/1.1 parsing would be a new attack surface. |
| `reqwest` (`rustls-no-provider`) | HTTP client for the PDP and the JWKS endpoint, with timeouts, mTLS client identity and a custom CA; the standard library has no HTTP or TLS. |
| `rustls` (`aws_lc_rs`, `prefer-post-quantum`) | Installs the aws-lc-rs crypto provider for reqwest, which offers post-quantum key exchange (X25519MLKEM768); audited TLS rather than anything hand-rolled. |
| `jsonwebtoken` (`rust_crypto`) | JWS signature verification and claim checks (RFC 7519, 7515) on audited RustCrypto primitives; the rules forbid hand-rolled crypto. |
| `base64` | base64url decoding of the JOSE header before any key is chosen (RFC 7515 §2); same crate and version as visado. |
| `sha2` | SHA-256 for decision cache keys, so a caller cannot craft a collision with another subject's cached allow; `std`'s hasher is not collision resistant. |
| `serde`, `serde_json` | JSON for AuthZEN requests and responses and JWT claims; the standard library has no JSON. |
| `toml` | Parses the configuration file; TOML over YAML because `serde_yaml` is archived and YAML 1.1 implicit typing is a footgun. |
| `thiserror` | `Error` impls for the error enums without boilerplate; compile-time only. |
| `tracing`, `tracing-subscriber` (`json`, `env-filter`) | Structured decision log and spans; JSON output and `RUST_LOG` filtering. |
| `opentelemetry`, `opentelemetry_sdk`, `opentelemetry-otlp` (`grpc-tonic`, `trace`), `tracing-opentelemetry` | Optional OTLP span export (off unless `telemetry.otlp_endpoint` is set); same versions as visado. |

## Development only

| Crate | Why |
| --- | --- |
| `criterion` (`cargo_bench_support`, `async_tokio`) | Benchmarks behind the numbers in [benchmarks.md](benchmarks.md); `std` has no stable bench harness. |
| `dhat` | Counts heap allocations on the hot path in a test, without writing an `unsafe` global allocator. |
| `ed25519-dalek` 3 | Derives the Ed25519 test public keys for the JWK `x`; the same major version is already in the tree through `jsonwebtoken`. |
| `axum` (`json`) | The fake AuthZEN PDP in the integration tests. |
| `rcgen` (`aws_lc_rs`, `pem`) | Issues a throwaway CA, server and client certificates per test run for the mTLS tests, so no key is committed. |
| `tokio-rustls` (`aws_lc_rs`) | The TLS server side of the mTLS tests, which requires a client certificate as omega does; already in the tree through reqwest. |
| `libfuzzer-sys` (fuzz crate) | cargo-fuzz's libFuzzer bindings. |
