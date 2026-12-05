# Verifying a release

Releases are built in CI. Each release has archives for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin` and `aarch64-apple-darwin`, a `SHA256SUMS` file, an SPDX SBOM, and SLSA build provenance for the archives. Every asset is signed with cosign keyless and has a `<name>.sigstore.json` bundle. The release notes carry the exact commands; for v0.1.0:

```sh
gh release download v0.1.0 -R dyokto/portero \
  -p SHA256SUMS -p SHA256SUMS.sigstore.json -p 'portero-v0.1.0-x86_64-unknown-linux-gnu.tar.gz'
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/dyokto/portero/.github/workflows/release.yml@refs/tags/v0.1.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify portero-v0.1.0-x86_64-unknown-linux-gnu.tar.gz --repo dyokto/portero
```

The provenance is also attached as `portero-vX.Y.Z-provenance.intoto.jsonl`, for checking without a call to GitHub's attestation API:

```sh
gh attestation verify portero-v0.1.0-x86_64-unknown-linux-gnu.tar.gz --repo dyokto/portero \
  --bundle portero-v0.1.0-provenance.intoto.jsonl
```
