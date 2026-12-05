# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, breaking changes bump the minor version and are listed first.

## [Unreleased]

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
