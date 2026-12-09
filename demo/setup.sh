# shellcheck shell=bash
# Sourced, hidden, at the start of demo/demo.tape. Builds portero and the
# stand-in PDP from examples/demo, makes a signing key with the Traefik
# example's setup.sh, starts both servers on loopback with the quick start's
# examples/local/portero.toml, and leaves the shell in their throwaway
# directory. A .curlrc there adds the forwarded proto and host and prints the
# status after the body, so the tape only types what differs per request.
# The servers stay jobs of this shell, so they get SIGHUP if the recording
# ends before demo_cleanup runs.
# Build output goes to build.log: cargo's progress lines would scroll the
# SETUP_OK marker out of what the tape waits on.
demo_root=$PWD
demo_dir=$(mktemp -d "${TMPDIR:-/tmp}/portero-demo.XXXXXX")
demo_pids=()
demo_cleanup() {
  kill "${demo_pids[@]}" 2>/dev/null
  cd "$demo_root" 2>/dev/null || :
  rm -rf "$demo_dir"
}
demo_fail() { tail -20 "$demo_dir"/*.log >&2; demo_cleanup; return 1; }
cargo build --locked --bin portero --example demo >>"$demo_dir/build.log" 2>&1 || { demo_fail; return 1; }
cp examples/traefik/setup.sh examples/traefik/mint.sh "$demo_dir/"
"$demo_dir/setup.sh" >/dev/null 2>"$demo_dir/setup.log" || { demo_fail; return 1; }
sed 's|^jwks_file = .*|jwks_file = "generated/jwks.json"|' examples/local/portero.toml >"$demo_dir/portero.toml"
cd "$demo_dir" || { demo_cleanup; return 1; }
"$demo_root/target/debug/examples/demo" 127.0.0.1:28181 2>pdp.log &
demo_pids+=($!)
for _ in $(seq 100); do curl -sf -o /dev/null http://127.0.0.1:28181/.well-known/authzen-configuration && break; sleep 0.1; done
"$demo_root/target/debug/portero" portero.toml >portero.log 2>&1 &
demo_pids+=($!)
for _ in $(seq 100); do curl -sf -o /dev/null http://127.0.0.1:28080/healthz && break; sleep 0.1; done
curl -sf -o /dev/null http://127.0.0.1:28080/healthz || { demo_fail; return 1; }
cat >.curlrc <<'CURLRC'
silent
show-error
max-time = 10
header = "X-Forwarded-Proto: https"
header = "X-Forwarded-Host: todo.example"
write-out = "\nHTTP %{http_code}\n"
CURLRC
export CURL_HOME="$demo_dir"
# vhs starts bash with history off; the tape recalls the last request with Up.
set -o history
export PS1='\[\e[38;2;255;91;20m\]$\[\e[0m\] '
