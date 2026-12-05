# Configuration

A minimal configuration, in TOML:

```toml
[server]
grpc_listen = "0.0.0.0:9191"     # Envoy ext_authz
http_listen = "0.0.0.0:8080"     # forward-auth at /forward-auth, and /healthz
forward_headers = "forwarded"    # "forwarded" (Traefik, Caddy), "original" (nginx), or a table

[pdp]
url = "https://pdp.example"      # AuthZEN policy_decision_point
on_error = 503                   # status when the PDP fails: 403 or 503

[auth]
mode = "jwt"
issuer = "https://issuer.example"
audiences = ["todo-api"]
jwks_url = "https://issuer.example/.well-known/jwks.json"
algorithms = ["ES256"]
subject_properties = ["role"]    # claims copied into subject.properties

[cache]
max_entries = 10000
allow_ttl_s = 30
deny_ttl_s = 5

[mapping]
context_headers = ["x-tenant-id"]

[[mapping.routes]]
path = "/todos/{id}"
resource_type = "todo"
resource_id = "{id}"
actions = { GET = "can_read_todo", PUT = "can_update_todo" }

[headers]
subject = "x-portero-subject"    # verified subject id, sent upstream on allow
```

[src/config.rs](../src/config.rs) documents every key. Unknown keys are errors.

Set `grpc_listen` or `http_listen` to `"off"` to run only one of the two listeners.

## The default mapping

Per the [AuthZEN REST API Gateway Profile proposal](https://hackmd.io/@oidf-wg-authzen/apigateway) (revision of 2025-02-22, read 2026-12-03; a proposal, not an AuthZEN working group draft), `GET https://api.example.com/todos/42?view=full` by `alice` on a route `path = "/todos/{id}"` with no overrides becomes:

```json
{
  "subject": {"type": "identity", "id": "alice"},
  "action": {"name": "GET"},
  "resource": {
    "type": "route",
    "id": "/todos/{id}",
    "properties": {
      "uri": "https://api.example.com/todos/42?view=full",
      "scheme": "https",
      "hostname": "api.example.com",
      "path": "/todos/42",
      "route": "/todos/{id}",
      "params": {"id": "42"},
      "query": {"view": "full"}
    }
  }
}
```

## Fail closed

Every condition below is a deny.

| Condition | Result | Code |
| --- | --- | --- |
| Path not canonical (`//`, `..`, encoded `/`), bad method, host or scheme | 403 | `request.*` |
| No route matches | 403 | `route.unmapped` |
| No `Authorization` header (and no anonymous subject) | 401 | `token.missing` |
| Token not a bearer JWT, bad signature, `alg` not allowed, expired, wrong `iss` or `aud` | 401 | `token.*` |
| JWK Set older than `jwks_max_stale_s` | `on_error` | `token.keys_unavailable` |
| PDP `decision: false` | 403 | `pdp.deny` |
| PDP non-200, `decision` missing or not boolean, timeout, unreachable | `on_error` (503 or 403) | `pdp.*` |
| A forward-auth header missing or repeated | 403 | `request.missing_forwarded_header` |
