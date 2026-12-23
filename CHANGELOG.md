# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Breaking changes are listed first.

## [Unreleased]

## [1.0.0] - 2026-12-24

### Security

- A request could be checked as one resource and served as another. A path with an encoded unreserved character (`/todos/%65xport`), a path parameter (`/todos/export;x=1`, `/todos/..;/admin`) or a `#` is now a 403 `request.bad_path`, and a literal route segment matches its percent-encoded form.
- `Host: admin.example.com.` now matches a route with `host = "admin.example.com"`.
- An issuer that starts serving a JWK Set with no usable key has withdrawn its keys. portero kept the old ones for up to `jwks_max_stale_s`; they now stop working at the next refresh.

### Changed

- An unknown key in a `server.forward_headers` table is an error, like an unknown key anywhere else. It was ignored.

### Fixed

- The Linux release binaries run on glibc 2.36 (Debian 12). v0.2.0 needed glibc 2.38, because aws-lc was compiled on an Ubuntu 24.04 runner. The container image was not affected.

### Added

- A [stability policy](docs/stability.md) for the configuration, the request mapping and the deny codes.
- `examples/nginx-caddy`: portero behind nginx `auth_request` and Caddy `forward_auth`, run in CI, with forged `X-Forwarded-*` and `X-Original-*` headers and with portero stopped.

## [0.2.0] - 2026-12-18

### Changed

- `auth.jwks_min_refetch_s = 0` is refused at startup. With a zero floor, a `max-age=0` or `no-cache` response would make the background refresh fetch in a loop.
- TLS to the PDP and the issuer uses aws-lc-rs and offers X25519MLKEM768 first, instead of ring (#28).
- `visado-authzen` 0.6.0, and ring is no longer in the build (#29). `envoy-types` 0.8 (#24).

### Added

- `auth.jwks_ca_file`, `auth.jwks_client_cert_file` and `auth.jwks_client_key_file`: fetch the JWK Set from an issuer that asks for a client certificate (#37).
- The JWK Set is refreshed in the background. `Cache-Control: max-age` can make the refresh come sooner than `jwks_refresh_s`, never sooner than `jwks_min_refetch_s`, and an `ETag` is revalidated with `If-None-Match` (#37).

### Fixed

- PDP discovery presents `pdp.client_cert_file` and trusts `pdp.ca_file`. It went through a client without them, so a PDP that asks for a client certificate failed the handshake and portero used the default evaluation path. A metadata fetch that fails now logs a warning (#37).
- `ecdsa` moved off the yanked 0.17.0, `serde` off the yanked 1.0.229 (#26, #18).

## [0.1.1] - 2026-12-05

### Added

- A container image at `ghcr.io/dyokto/portero` for linux/amd64 and linux/arm64, signed with cosign and with SLSA build provenance.
- `examples/envoy`: Envoy's ext_authz filter in front of portero and the OPA AuthZEN plugin, run in CI.

### Changed

- `visado-authzen` 0.5.0. The crate itself did not change.

### Fixed

- `server.grpc_listen` and `server.http_listen` can be set to `"off"`. The docs said to omit a listener to turn it off, but an omitted listener took its default address.

## [0.1.0] - 2026-12-04

### Added

- Envoy ext_authz v3 gRPC service and a forward-auth HTTP endpoint for Traefik, Caddy and nginx.
- Bearer JWT verification against a JWK Set (file or URL, cached with bounded staleness), or an anonymous subject.
- Request mapping to AuthZEN 1.0 access evaluation requests, following the REST API Gateway Profile proposal by default.
- AuthZEN PDP client with metadata discovery, timeouts, connect-only retries, bearer and mTLS authentication.
- Bounded in-memory decision cache with separate allow and deny TTLs.
- Structured decision log and optional OTLP spans.
