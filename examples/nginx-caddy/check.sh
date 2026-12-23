#!/usr/bin/env bash
# Runs the Traefik example's scenarios through nginx and Caddy, then the cases
# where a client forges the headers portero reads or portero is down.
set -euo pipefail
cd "$(dirname "$0")"
reader=$(../traefik/mint.sh alice reader)
fail=0

expect() {
  local want=$1 desc=$2; shift 2
  local got
  got=$(curl -s -o /dev/null -w '%{http_code}' "$@")
  if [ "$got" = "$want" ]; then
    echo "ok   $want $desc"
  else
    echo "FAIL $desc: want $want, got $got"
    fail=1
  fi
}

for proxy in nginx=http://127.0.0.1:8001 caddy=http://127.0.0.1:8002; do
  name=${proxy%%=*} base=${proxy#*=}
  echo "== $name"
  BASE=$base ../traefik/check.sh || fail=1

  # The reader may GET /todos/1. Forged headers must not turn a PUT or an
  # unmapped path into that request.
  forged=(-H "Authorization: Bearer $reader")
  for prefix in X-Forwarded X-Original; do
    forged+=(-H "$prefix-Method: GET" -H "$prefix-Uri: /todos/1")
  done
  expect 403 "forged method and URI headers, PUT" "${forged[@]}" -X PUT "$base/todos/1"
  expect 403 "forged method and URI headers, unmapped route" "${forged[@]}" "$base/admin"

  # Paths the backend could read as another resource.
  for target in '/todos/%31' '/todos/1;x=1' '/todos/..;/admin' '/todos/1?x=1#y'; do
    expect 403 "$target" -H "Authorization: Bearer $reader" --request-target "$target" "$base/"
  done

  challenge=$(curl -s -o /dev/null -D - "$base/todos" | tr -d '\r' | grep -ic '^WWW-Authenticate: Bearer' || true)
  if [ "$challenge" = 1 ]; then
    echo "ok   401 carries the Bearer challenge"
  else
    echo "FAIL 401 has $challenge Bearer challenges, want 1"
    fail=1
  fi
done

# With portero gone, neither proxy lets a request through.
docker compose stop portero-nginx portero-caddy >/dev/null 2>&1
echo "== portero stopped"
expect 500 "nginx" -H "Authorization: Bearer $reader" http://127.0.0.1:8001/todos/1
expect 502 "caddy" -H "Authorization: Bearer $reader" http://127.0.0.1:8002/todos/1
docker compose start portero-nginx portero-caddy >/dev/null 2>&1
exit "$fail"
