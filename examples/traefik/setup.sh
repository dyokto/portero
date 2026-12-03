#!/usr/bin/env bash
# Generates a demo Ed25519 signing key and its JWK Set under generated/.
# Demo only: the key never leaves this directory and is not a real issuer.
# Needs OpenSSL 3 (Ed25519 raw signing).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p generated
openssl genpkey -algorithm ed25519 -out generated/demo-signing-key.pem 2>/dev/null
x=$(openssl pkey -in generated/demo-signing-key.pem -pubout -outform DER | tail -c 32 | base64 | tr '+/' '-_' | tr -d '=\n')
printf '{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"demo","alg":"EdDSA","use":"sig","x":"%s"}]}\n' "$x" > generated/jwks.json
echo "wrote generated/jwks.json"
