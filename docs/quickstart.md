# Quick start

Run portero in front of the [OPA AuthZEN plugin](https://github.com/dyokto/opa-authzen-plugin) on your machine, then play the proxy with `curl`: a request without a token gets `401`, a request the policy refuses gets `403`, and the same request from a caller the policy allows gets `200`. Everything listens on `127.0.0.1`; there is no Docker, proxy or identity provider. You need a clone of this repository, `curl`, OpenSSL 3 (for the demo signing key) and either a release binary or Rust.

## Install

<!-- tabs -->

### Release binary

Archives for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin` and `aarch64-apple-darwin` are on the [releases page](https://github.com/dyokto/portero/releases).

```sh
gh release download v0.1.1 -R dyokto/portero -p 'portero-v0.1.1-x86_64-unknown-linux-gnu.tar.gz'
tar xzf portero-v0.1.1-x86_64-unknown-linux-gnu.tar.gz
sudo install portero-v0.1.1-x86_64-unknown-linux-gnu/portero /usr/local/bin/
```

### Container image

`ghcr.io/dyokto/portero:v0.1.1` for linux/amd64 and linux/arm64. The steps below run `portero` with paths relative to the clone and talk to the PDP on `127.0.0.1`, so the function mounts the current directory at the same path and uses the host network (on Docker Desktop, turn on host networking in the settings):

```sh
docker pull ghcr.io/dyokto/portero:v0.1.1
portero() { docker run --rm --network host -v "$PWD:$PWD" -w "$PWD" ghcr.io/dyokto/portero:v0.1.1 "$@"; }
```

### From source

Needs Rust 1.88 or later; `rust-toolchain.toml` pins the channel.

```sh
git clone https://github.com/dyokto/portero
cd portero
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"
```

<!-- /tabs -->

Check it is on your `PATH`:

```console
$ portero --version
portero 0.1.1
```

The rest of the page runs from the root of a clone of this repository (`git clone https://github.com/dyokto/portero && cd portero`), and writes only to `quickstart/` and `examples/traefik/generated/`, both ignored by git.

## Get a PDP

portero works with any AuthZEN 1.0 PDP. This page uses the OPA AuthZEN plugin v0.13.0, the same PDP as the [Traefik example](../examples/traefik/compose.yaml), as a single binary. Its `checksums.txt` lists the SHA-256 of every release binary:

```console
$ mkdir -p quickstart
$ cd quickstart
$ curl -sSfLO https://github.com/dyokto/opa-authzen-plugin/releases/download/v0.13.0/checksums.txt
$ curl -sSfLO "https://github.com/dyokto/opa-authzen-plugin/releases/download/v0.13.0/opa_authzen_$(uname -s | tr '[:upper:]' '[:lower:]')_$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
$ sha256sum --check --ignore-missing checksums.txt
opa_authzen_[..]: OK
$ mv opa_authzen_* opa-authzen-plugin
$ chmod +x opa-authzen-plugin
$ cd ..
```

`checksums.txt` itself is signed with cosign; the plugin's [quick start](https://dyokto.github.io/opa-authzen-plugin/quickstart/#verify-a-release) shows how to verify it.

The policy is the Traefik example's [policy.rego](../examples/traefik/policy.rego): any signed-in caller may list and read todos, and only a caller whose `role` is `editor` may change or delete one.

## Make a signing key and a token

[setup.sh](../examples/traefik/setup.sh) generates an Ed25519 key and its JWK Set, which portero reads to verify tokens. A new key is made on every run and stays in `examples/traefik/generated/`:

```console
$ ./examples/traefik/setup.sh
wrote generated/jwks.json
```

[mint.sh](../examples/traefik/mint.sh) signs a JWT for a subject and a role with that key, issued by `https://issuer.example` for the audience `todo-api` and valid for five minutes:

```console
$ ./examples/traefik/mint.sh alice reader
eyJhbGciOiJFZERTQSIsImtpZCI6ImRlbW8iLCJ0eXAiOiJKV1QifQ.[..]
```

## Start the PDP and portero

[examples/local/portero.toml](../examples/local/portero.toml) points portero at the PDP on `127.0.0.1:28181`, trusts the JWK Set from the previous step, and maps two routes: `GET /todos`, and `/todos/{id}`, where `GET` becomes the action `can_read_todo` and `PUT` becomes `can_update_todo` on a resource of type `todo`. Check it first:

```console
$ portero --check examples/local/portero.toml
examples/local/portero.toml: ok
```

Start both in the background and wait until each answers. portero reads the PDP's evaluation endpoint from its `/.well-known/authzen-configuration` at startup, so the PDP goes first. portero's decision log goes to `quickstart/portero.log`, one JSON line per request.

<!-- test: run -->
```sh
quickstart/opa-authzen-plugin run --server --log-level error --addr 127.0.0.1:28181 \
  --config-file examples/traefik/opa.yaml examples/traefik/policy.rego &
until curl -sf -o /dev/null http://127.0.0.1:28181/health; do sleep 0.2; done
portero examples/local/portero.toml > quickstart/portero.log 2>&1 &
until curl -sf -o /dev/null http://127.0.0.1:28080/healthz; do sleep 0.2; done
```

## A request without a token

A forward-auth proxy (Traefik `ForwardAuth`, nginx `auth_request`, Caddy `forward_auth`) sends portero the client's `Authorization` header and the original request in `X-Forwarded-*` headers, then lets the request through only on a `2xx`. Here `curl` sends what Traefik would for `GET https://todo.example/todos/1` with no `Authorization` header:

```console
$ curl -si http://127.0.0.1:28080/forward-auth \
    -H 'X-Forwarded-Method: GET' -H 'X-Forwarded-Proto: https' \
    -H 'X-Forwarded-Host: todo.example' -H 'X-Forwarded-Uri: /todos/1'
HTTP/1.1 401 Unauthorized
content-type: application/json
www-authenticate: Bearer realm="portero"
content-length: 25
date: [..]

{"error":"token.missing"}
```

portero refuses before asking the PDP. The body carries the reason code; [Fail closed](configuration.md#fail-closed) lists every one.

## A request the policy refuses

Alice has a valid token with the role `reader` and tries to change the todo:

```console
$ curl -si http://127.0.0.1:28080/forward-auth \
    -H 'X-Forwarded-Method: PUT' -H 'X-Forwarded-Proto: https' \
    -H 'X-Forwarded-Host: todo.example' -H 'X-Forwarded-Uri: /todos/1' \
    -H "Authorization: Bearer $(./examples/traefik/mint.sh alice reader)"
HTTP/1.1 403 Forbidden
content-type: application/json
content-length: 20
date: [..]

{"error":"pdp.deny"}
```

The token verifies, so portero asks the PDP whether the subject `alice` with `properties.role` `reader` may `can_update_todo` the `todo` `1`. The PDP answers `200 OK` with `{"decision": false}`, and portero turns that into a `403` the proxy acts on.

## The same request from an editor

Bob's token carries the role `editor`, which the policy allows to update a todo. An allow has an empty body, so this time `curl` prints only the status and the header portero adds:

```console
$ curl -s -o /dev/null http://127.0.0.1:28080/forward-auth \
    -H 'X-Forwarded-Method: PUT' -H 'X-Forwarded-Proto: https' \
    -H 'X-Forwarded-Host: todo.example' -H 'X-Forwarded-Uri: /todos/1' \
    -H "Authorization: Bearer $(./examples/traefik/mint.sh bob editor)" \
    -w '%{http_code} x-portero-subject: %header{x-portero-subject}\n'
200 x-portero-subject: bob
```

The proxy forwards the request and copies `X-Portero-Subject`, the subject portero verified, to the backend.

## A route that is not mapped

A path that no route in the configuration matches is refused without asking the PDP, even with a valid token:

```console
$ curl -si http://127.0.0.1:28080/forward-auth \
    -H 'X-Forwarded-Method: GET' -H 'X-Forwarded-Proto: https' \
    -H 'X-Forwarded-Host: todo.example' -H 'X-Forwarded-Uri: /admin' \
    -H "Authorization: Bearer $(./examples/traefik/mint.sh bob editor)"
HTTP/1.1 403 Forbidden
content-type: application/json
content-length: 26
date: [..]

{"error":"route.unmapped"}
```

Stop both servers when you are done:

```sh
kill %1 %2
```

## Verify a release

Each release has a `SHA256SUMS` file signed keylessly with cosign, a Sigstore bundle per asset, an SPDX SBOM, and SLSA build provenance for the archives. Start with `SHA256SUMS`, then let it vouch for the archive; [docs/releases.md](releases.md) has the details.

<!-- test: skip -->
```console
$ gh release download v0.1.1 -R dyokto/portero \
    -p SHA256SUMS -p SHA256SUMS.sigstore.json -p 'portero-v0.1.1-x86_64-unknown-linux-gnu.tar.gz'
$ cosign verify-blob SHA256SUMS \
    --bundle SHA256SUMS.sigstore.json \
    --certificate-identity "https://github.com/dyokto/portero/.github/workflows/release.yml@refs/tags/v0.1.1" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
Verified OK
$ sha256sum --check --ignore-missing SHA256SUMS
./portero-v0.1.1-x86_64-unknown-linux-gnu.tar.gz: OK
$ gh attestation verify portero-v0.1.1-x86_64-unknown-linux-gnu.tar.gz --repo dyokto/portero
```

## Next

- [Configuration](configuration.md): every key, the default mapping, and every deny with its status and code
- [Proxy settings](proxies.md): Envoy, Traefik, Caddy and nginx
- [Scope](scope.md): what portero does and does not do, and where it departs from the specs
- [Spec map](../SPEC-MAP.md): the pinned specification revisions
