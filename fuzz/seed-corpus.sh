#!/usr/bin/env bash
# Seeds each fuzz target's corpus with a few valid and near-valid inputs, so
# a short CI run starts from inputs that reach past the first checks.
set -euo pipefail
cd "$(dirname "$0")"

b64() { printf '%s' "$1" | base64 | tr '+/' '-_' | tr -d '=\n'; }

seed() {
  local target=$1 name=$2 value=$3
  mkdir -p "corpus/$target"
  printf '%s' "$value" > "corpus/$target/$name"
}

header=$(b64 '{"alg":"EdDSA","kid":"k1","typ":"JWT"}')
payload=$(b64 '{"iss":"https://issuer.test","aud":"api","sub":"alice","exp":4102444800}')
token="$header.$payload.c2ln"

seed jwt_header bearer "Bearer $token"
seed jwt_header none "Bearer $(b64 '{"alg":"none"}').$payload."
seed jwt_header crit "Bearer $(b64 '{"alg":"EdDSA","crit":["b64"],"b64":false}').$payload.c2ln"
seed jwt_verify token "$token"
seed jwt_verify es256 "$(b64 '{"alg":"ES256","kid":"k1"}').$payload.c2ln"
seed route_match param "/todos/{id}
/todos/42"
seed route_match nested "/orgs/{org}/repos/{repo}
/orgs/a%20b/repos/c"
seed route_match root "/
/"
seed forward_request todo "GET
/todos/42?view=full&page=2
api.example.com:8443
https
acme"
seed forward_request unmatched "POST
/a/b?x=1&x=2
[::1]:80
http
"
# serde_json's RawValue marker as a query parameter name, with a value that
# is not JSON (see Sent in forward_request.rs).
# shellcheck disable=SC2016 # the $ is literal
seed forward_request raw_value_key 'GET
/x?$serde_json::private::RawValue=x
api.example.com
https
'
