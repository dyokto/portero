#!/usr/bin/env bash
# Prints a demo EdDSA JWT for subject $1 with role $2, valid for 5 minutes,
# signed with generated/demo-signing-key.pem (RFC 7515 §7.1 compact form).
set -euo pipefail
cd "$(dirname "$0")"
b64() { base64 | tr '+/' '-_' | tr -d '=\n'; }
now=$(date +%s)
header=$(printf '{"alg":"EdDSA","kid":"demo","typ":"JWT"}' | b64)
payload=$(printf '{"iss":"https://issuer.example","aud":"todo-api","sub":"%s","role":"%s","iat":%d,"exp":%d}' "$1" "$2" "$now" "$((now + 300))" | b64)
printf '%s.%s' "$header" "$payload" > generated/signing-input
sig=$(openssl pkeyutl -sign -rawin -inkey generated/demo-signing-key.pem -in generated/signing-input | b64)
printf '%s.%s.%s\n' "$header" "$payload" "$sig"
