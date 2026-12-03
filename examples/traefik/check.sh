#!/usr/bin/env bash
# Sends allowed and denied requests through Traefik and checks the status.
set -euo pipefail
cd "$(dirname "$0")"
base=${BASE:-http://127.0.0.1:8000}
reader=$(./mint.sh alice reader)
editor=$(./mint.sh bob editor)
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

expect 200 "reader lists todos"        -H "Authorization: Bearer $reader" "$base/todos"
expect 200 "reader reads a todo"       -H "Authorization: Bearer $reader" "$base/todos/1"
expect 403 "reader updates a todo"     -H "Authorization: Bearer $reader" -X PUT "$base/todos/1"
expect 200 "editor updates a todo"     -H "Authorization: Bearer $editor" -X PUT "$base/todos/1"
expect 401 "no token"                  "$base/todos"
expect 401 "garbage token"             -H "Authorization: Bearer x.y.z" "$base/todos"
expect 403 "unmapped route"            -H "Authorization: Bearer $reader" "$base/admin"
expect 403 "dot segment"               -H "Authorization: Bearer $reader" --path-as-is "$base/todos/../admin"

# The upstream sees the subject portero verified, not one the client sent.
seen=$(curl -s -H "Authorization: Bearer $reader" -H "X-Portero-Subject: root" "$base/todos/1" | tr -d '\r' | grep -i '^X-Portero-Subject:' || true)
if [ "$seen" = "X-Portero-Subject: alice" ]; then
  echo "ok   upstream sees X-Portero-Subject: alice"
else
  echo "FAIL upstream saw: ${seen:-nothing}"
  fail=1
fi
exit "$fail"
