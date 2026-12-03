# Proxy settings

Envoy (`envoy.filters.http.ext_authz`): `grpc_service` pointing at portero's gRPC listener, `transport_api_version: V3`, and keep `failure_mode_allow: false` (the default), so a portero that cannot be reached is a deny.

Traefik:

```yaml
http:
  middlewares:
    portero:
      forwardAuth:
        address: "http://portero:8080/forward-auth"
        authResponseHeaders: ["X-Portero-Subject"]
```

Caddy:

```caddyfile
forward_auth portero:8080 {
    uri /forward-auth
    copy_headers X-Portero-Subject
}
```

nginx (`forward_headers = "original"`):

```nginx
location = /_portero {
    internal;
    proxy_pass http://portero:8080/forward-auth;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Original-Host $host;
    proxy_set_header X-Original-Proto $scheme;
}
location / {
    auth_request /_portero;
    auth_request_set $portero_subject $upstream_http_x_portero_subject;
    proxy_set_header X-Portero-Subject $portero_subject;
    proxy_pass http://backend;
}
```

The forward-auth endpoint trusts these headers, so only the proxy may reach it.
