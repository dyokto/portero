<!-- site:skip -->
<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/portero.png" alt="" width="150" align="right">
<!-- /site:skip -->

# portero

[![CI](https://github.com/dyokto/portero/actions/workflows/ci.yml/badge.svg)](https://github.com/dyokto/portero/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/dyokto/portero/badge)](https://scorecard.dev/viewer/?uri=github.com/dyokto/portero)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

portero is a policy enforcement point that lets a proxy ask any OpenID AuthZEN 1.0 policy decision point (PDP) whether a request may pass, and caches the answers. It is one binary with two front doors: the Envoy ext_authz v3 gRPC API, and one forward-auth HTTP endpoint for Traefik `ForwardAuth`, nginx `auth_request` and Caddy `forward_auth`. It verifies the caller's bearer JWT against a JWK Set, maps the HTTP request to an AuthZEN access evaluation request (by default as the AuthZEN REST API Gateway Profile proposal describes), asks the PDP or its decision cache, and fails closed on anything it cannot parse, verify or reach.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="demo/demo-dark.gif">
  <img alt="curl plays a forward-auth proxy against portero and a stand-in AuthZEN PDP on loopback, three times for PUT /todos/1: with no token portero answers 401 token.missing without asking the PDP; with alice's reader token the PDP says no and portero answers 403 pdp.deny; with bob's editor token the same request gets 200" src="demo/demo-light.gif" width="800">
</picture>

The configuration, the request mapping and the deny codes follow the [stability policy](docs/stability.md).

Documentation: <https://dyokto.github.io/portero/>. The [quick start](docs/quickstart.md) runs portero and a PDP on your machine, without Docker, and shows a `401`, a `403` and a `200`.

## How it fits

Forward-auth proxies decide on the HTTP status alone: 2xx lets the request through. An AuthZEN PDP answers a deny with `200 OK` and `{"decision": false}` (AuthZEN 1.0 §5.5, §10.1.2), so pointing Traefik, nginx or Caddy straight at a PDP allows everything. portero turns the decision into a status (200, 401, 403, or 503 when the PDP fails), and gives Envoy, Traefik, nginx and Caddy one mapping, one token check and one decision cache in front of whichever AuthZEN PDP you run.

```text
client -> Envoy / Traefik / nginx / Caddy -> backend
                    |
                    | ext_authz gRPC or forward-auth HTTP
                    v
                 portero -- JWT check, mapping, cache
                    |
                    | POST /access/v1/evaluation
                    v
               any AuthZEN 1.0 PDP
```

portero checks who is calling, not who they act for. If your callers are AI agents with a delegation chain behind them, use [visado](https://github.com/dyokto/visado), which verifies the chain as well.

Not supported: HAProxy SPOE, Envoy ext_authz HTTP service mode, AuthZEN evaluations (batch), and trusting identity headers set by an upstream. [docs/scope.md](docs/scope.md) lists everything portero does and does not do.

## Install

Release archives for Linux and macOS (x86_64 and arm64) are on the [releases page](https://github.com/dyokto/portero/releases), signed with cosign and with SLSA build provenance; [docs/releases.md](docs/releases.md) shows how to verify them.

The container image is `ghcr.io/dyokto/portero` (linux/amd64 and linux/arm64), signed the same way. It reads `/etc/portero/portero.toml` unless given another path:

```sh
docker run --rm -v "$PWD/portero.toml:/etc/portero/portero.toml:ro" ghcr.io/dyokto/portero:v1.0.0
```

Or build from source with the toolchain in `rust-toolchain.toml`:

```sh
cargo build --release --locked
./target/release/portero --check examples/traefik/portero.toml
./target/release/portero path/to/portero.toml
```

The `Dockerfile` builds the same image from source.

## Try it

The Traefik example runs Traefik, portero, the [OPA AuthZEN plugin](https://github.com/dyokto/opa-authzen-plugin) and a backend, and sends allowed and denied requests through it. It needs Docker and OpenSSL 3 (for the demo signing key):

```sh
./examples/traefik/setup.sh
docker compose -f examples/traefik/compose.yaml up -d --build --wait
./examples/traefik/check.sh
```

`examples/envoy` is the same setup behind Envoy's ext_authz filter, which calls portero over gRPC (`./examples/envoy/setup.sh`, then the same two commands with `envoy` in place of `traefik`). `examples/nginx-caddy` runs the same requests through nginx and Caddy, with the key from `./examples/traefik/setup.sh`.

## Documentation

The same pages, with search, are at <https://dyokto.github.io/portero/>.

- [docs/quickstart.md](docs/quickstart.md): portero and the OPA AuthZEN plugin on localhost, one denied and one allowed request.
- [docs/configuration.md](docs/configuration.md): the configuration file, the default mapping, and every deny.
- [docs/proxies.md](docs/proxies.md): Envoy, Traefik, Caddy and nginx settings.
- [docs/scope.md](docs/scope.md): what portero does, what it does not do, and its deviations.
- [docs/stability.md](docs/stability.md): what stays the same in 1.x.
- [docs/benchmarks.md](docs/benchmarks.md): measured latency and allocations, with the commit they were measured on.
- [docs/releases.md](docs/releases.md): verifying release signatures and provenance.
- [SPEC-MAP.md](SPEC-MAP.md): pinned specification revisions and where portero departs from them.
- [docs/dependencies.md](docs/dependencies.md): why each dependency is there.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Every commit is signed off (`git commit -s`).

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE).
