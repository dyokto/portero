# What portero does and does not do

## Does

- **Envoy ext_authz v3 over gRPC** (`envoy.service.auth.v3.Authorization/Check`). Allow is an `OkHttpResponse` that sets the configured headers and removes any client-sent copy of them; deny is a `DeniedHttpResponse` with 401, 403 or 503 and a JSON body.
- **Forward-auth over HTTP** at `/forward-auth`: 200 allow, 401 no or bad token (with an RFC 6750 `WWW-Authenticate` challenge), 403 deny, 503 (or 403) when the PDP fails. Reads the original method, URI, host and scheme from `X-Forwarded-*` (Traefik, Caddy) or `X-Original-*` (nginx, set in its configuration), or any four header names you configure.
- **Bearer JWT verification** (RFC 7519, 7515, 7517, 8725): an `alg` allowlist that cannot hold `none` or `HS*`, key family checked against `alg`, `crit` refused, `iss`, `aud`, `exp`, `nbf` checked, `sub` required. The JWK Set comes from a file or a URL; a fetched set is refreshed in the background on a schedule that follows the response's `Cache-Control: max-age` within `jwks_min_refetch_s` and `jwks_refresh_s`, and on an unknown `kid`, and refused once it is older than `jwks_max_stale_s`. The JWK Set URL can be fetched with its own CA bundle and client certificate. Optionally, requests without `Authorization` get a fixed anonymous subject. An invalid token is never downgraded to anonymous.
- **Request mapping** from TOML: route templates (`/todos/{id}`) to `resource.type` and `resource.id`, `action.name` from the method or overridden per route and method, and an allowlist of headers copied into `context.headers`. A request no route matches is denied.
- **AuthZEN PDP client**: `POST /access/v1/evaluation` with `X-Request-ID`, endpoint discovery from `/.well-known/authzen-configuration` (with the same TLS material; a PDP that cannot be reached at startup leaves portero on the default path until it restarts, with a warning), a per-attempt timeout, retries only when the connection could not be established, an optional bearer token and mTLS client certificate. A response whose `decision` is not a JSON boolean is a deny.
- **Decision cache**: in memory, bounded by entry count, separate TTLs for allows and denies. The key is the SHA-256 of the exact AuthZEN request portero would send, so two requests share an entry only if the PDP would have been asked the same question. PDP errors are never cached.
- **Observability**: one structured `portero::decision` log line per request (decision, status, reason code, cached or not, subject, action, resource, latency) and one `portero.check` span, exported over OTLP/gRPC when `telemetry.otlp_endpoint` is set (off by default).

## Does not (v0)

- HAProxy SPOE.
- Envoy ext_authz in HTTP service mode (only gRPC).
- AuthZEN evaluations (batch, §7) and the search APIs.
- Trusting identity headers set by an upstream (`X-User`, `X-Forwarded-User`). The only identity source is a verified bearer JWT, or the configured anonymous subject.
- Tokens in cookies or query parameters, opaque tokens, introspection (RFC 7662), DPoP, mTLS-bound tokens.
- A shared cache across replicas, or a negative cache keyed on anything but the full request.
- Request bodies (`action.properties.body` in the profile).

## Deviations

From AuthZEN 1.0 and the Gateway Profile proposal (details in [SPEC-MAP.md](../SPEC-MAP.md)):

- `context.headers` carries only an allowlist of headers (lowercase names), never credentials, not "the full set of headers".
- No `resource.properties.ip` and no `action.properties.body`.
- A request no route matches is denied, unless `mapping.unmatched = "uri"` turns on the profile's `{"type": "uri"}` fallback.
- A repeated query parameter is denied; non-canonical paths are denied rather than normalized.
- A PDP response without an `X-Request-ID` echo is accepted (§10.1.3 says the PDP must echo it); a different echo is a deny.
- An `http://` PDP identifier is accepted (§9.1.1 says `https`).
