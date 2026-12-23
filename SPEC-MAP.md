# Spec map

Pinned revisions, the code that implements each, and where portero departs from them. Checked 2026-12-04.

## Pinned revisions

| Spec | Revision | Code | Status |
| --- | --- | --- | --- |
| [OpenID AuthZEN Authorization API](https://openid.net/specs/authorization-api-1_0.html) | 1.0 Final (2026-01-11) | `mapping`, `pdp`, `visado-authzen` 0.6.0 | §5.1 to §5.4 information model, §6.1 and §6.2 access evaluation, §5.5 boolean `decision` and §5.5.1 decision `context`, §9.2 metadata discovery (§9.1.1 `policy_decision_point`, `access_evaluation_endpoint`, §9.2.3 validation), fetched with the PDP's TLS material, §10.1 HTTPS binding (`/access/v1/evaluation`), §10.1.2 a deny is a 200 response, not an error status, §10.1.3 `X-Request-ID`. No §7 evaluations (batch), no search APIs |
| [AuthZEN REST API Gateway Profile proposal](https://hackmd.io/@oidf-wg-authzen/apigateway) | Revision of 2025-02-22 (read 2026-12-03) | `mapping` | A proposal by a working group member, not a working group draft. Default mapping; deviations below |
| [Envoy ext_authz v3](https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/auth/v3/external_auth.proto) | `api/envoy/service/auth/v3/external_auth.proto`, through `envoy-types` 0.8 | `extauthz` | `Authorization/Check` over gRPC: `CheckResponse.status`, `ok_response` (headers to set and remove), `denied_response` (status, headers, body). Envoy's HTTP service mode is not implemented |
| [Traefik ForwardAuth](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/forwardauth/) | Traefik v3 reference (read 2026-12-03) | `forward` | `X-Forwarded-Method`, `-Proto`, `-Host`, `-Uri`; 2XX grants access; `authResponseHeaders` |
| [Caddy `forward_auth`](https://caddyserver.com/docs/caddyfile/directives/forward_auth) | Caddy 2 docs (read 2026-12-03) | `forward` | `X-Forwarded-Method`, `X-Forwarded-Uri` plus `reverse_proxy`'s `X-Forwarded-*`; 2xx grants access; `copy_headers` |
| [nginx `ngx_http_auth_request_module`](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html) | nginx docs (read 2026-12-03) | `forward` | 2xx allows, 401 and 403 deny with that code, anything else is an error. The module sets no headers; the `X-Original-*` names are portero's convention, set by the nginx configuration |
| [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) JSON Web Token | RFC | `jwt` | §4.1.1 `iss`, §4.1.2 `sub`, §4.1.3 `aud`, §4.1.4 `exp`, §4.1.5 `nbf`, §7.2 validation. `exp`, `iss`, `aud`, `sub` required |
| [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) JSON Web Signature | RFC | `jwt` | §7.1 compact serialization, §4.1.1 `alg`, §4.1.4 `kid`, §4.1.11 `crit` (refused) |
| [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) JSON Web Key | RFC | `jwks` | §5 JWK Set, §4.2 `use`, §4.4 `alg`, §4.5 `kid` |
| [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) JWT Best Current Practices | RFC (BCP 225) | `jwt`, `jwks` | §3.1 algorithm verification (allowlist, no `none`, no HMAC, key family must match `alg`), §3.2 appropriate algorithms, §3.8 issuer, §3.9 audience, §3.11 explicit typing (optional `typ`) |
| [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) Bearer Token Usage | RFC | `jwt`, `enforcer` | §2.1 `Authorization: Bearer` only (no form or query parameter), §3 and §3.1 `WWW-Authenticate` with `invalid_token` |
| [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111) HTTP Caching | RFC | `jwks` | For a fetched JWK Set: §4.2.1 freshness lifetime from §5.2.2.1 `max-age` (one that is not an integer is stale); §4.2.3 `Age` subtracted; §5.2.2.4 `no-cache` and §5.2.2.5 `no-store` mean refresh soon; §4.3.1 revalidation with `If-None-Match`, where a 304 keeps the set. The lifetime is held between `jwks_min_refetch_s` and `jwks_refresh_s` |
| [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986) URI | RFC | `path` | §3.3 path (`pchar`), §3.4 query, §2.1 percent-encoding |
| [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) HTTP Semantics | RFC | `mapping`, `enforcer` | §9.1 method token, §5.6.2 `tchar`, §5.5 field values |
| [OpenAPI 3.1.0](https://spec.openapis.org/oas/v3.1.0) | 3.1.0 | `route` | "Path Templating": `{name}` matches one whole segment |

## AuthZEN 1.0 and the Gateway Profile: deviations and choices

| Topic | Spec | portero |
| --- | --- | --- |
| `context.headers` | Profile: "the full set of headers" (its examples leave out `Authorization`) | Only the headers in `mapping.context_headers`, lowercase names, at most 16. `authorization`, `proxy-authorization`, `cookie` and `set-cookie` cannot be listed. Sending every header would put credentials in the PDP request and make every cache key unique |
| `resource.properties.ip`, `action.properties.body` | Profile: MAY | Not sent |
| No matching route | Profile: MAY use `{"type": "uri", "id": <uri>}` | Denied (`route.unmapped`) unless `mapping.unmatched = "uri"` |
| Route overrides | Not in the profile | A route may set `resource_type`, `resource_id` (one `{param}` or fixed text) and `action` / `actions` per method |
| Query parameters | Profile: `resource.properties.query` object | Decoded (`+` is a space), sorted by name. A repeated name is denied (`request.duplicate_query_param`): backends disagree on which value wins. More than 32 parameters is denied |
| Path normalization | Not specified | None. A path with `//`, `.` or `..` segments, an encoded `/`, `\`, unreserved character (RFC 3986 §2.3) or control character, a `;`, a `#`, or a byte outside RFC 3986 `pchar` is denied (`request.bad_path`). A literal route segment matches its percent-encoded form |
| `X-Request-ID` echo | §10.1.3: the PDP MUST echo it | A different echoed value is an error (deny). A missing echo is accepted |
| `policy_decision_point` scheme | §9.1.1: `https` | `http` is accepted, for local and in-cluster PDPs |
| Metadata absent | §9.2 | A 404, or a PDP unreachable at startup, falls back to the §10.1 default path. A document for a different `policy_decision_point` stops startup |
| `decision` | §5.5: boolean, REQUIRED | Anything but a JSON boolean is an error, and every error is a deny |
| Decision `context` | §5.5.1: MAY | Only used to fill `[headers.from_decision]`: string values of top-level keys |

## JWT: choices

| Topic | portero |
| --- | --- |
| Algorithms | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `EdDSA`, from `auth.algorithms` (default `RS256`, `ES256`, `EdDSA`). `none` and `HS*` cannot be configured |
| Key choice | With `kid`, exactly one key with that `kid` must fit `alg`; without, exactly one key in the set. A JWK with `alg` is used with that algorithm only; a JWK without `alg` with any allowed algorithm of its family. RFC 8725 §3.1 wants one algorithm per key, so publish `alg` in the JWK Set |
| `crit`, `b64` | Refused |
| Duplicate header members | Refused (`token.malformed`) |
| Unknown `kid` | Refetches the JWK Set, at most once per `jwks_min_refetch_s` |
| JWK Set refresh | In the background when the set's lifetime ends: `jwks_refresh_s`, or sooner if the response's caching headers say so, never sooner than `jwks_min_refetch_s`. After a failed fetch, again after `jwks_min_refetch_s` |
| JWK Set `Expires` | Not read (RFC 9111 §5.3). Parsing an HTTP-date would add a runtime dependency; a set without `max-age` is refreshed after `jwks_refresh_s` |
| JWKS outage | The last good set is used until `jwks_max_stale_s`; then every token is refused (`token.keys_unavailable`, the `on_error` status) |
| Invalid token with `allow_anonymous` | 401. A request is anonymous only when it has no `Authorization` header |
