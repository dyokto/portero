# Verifying a release

Releases are built in CI. Each release has archives for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin` and `aarch64-apple-darwin`, a `SHA256SUMS` file, an SPDX SBOM, and SLSA build provenance for the archives. Every asset is signed with cosign keyless and has a `<name>.sigstore.json` bundle. The release notes carry the exact commands; for v0.1.1:

```sh
gh release download v0.1.1 -R dyokto/portero \
  -p SHA256SUMS -p SHA256SUMS.sigstore.json -p 'portero-v0.1.1-x86_64-unknown-linux-gnu.tar.gz'
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/dyokto/portero/.github/workflows/release.yml@refs/tags/v0.1.1" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify portero-v0.1.1-x86_64-unknown-linux-gnu.tar.gz --repo dyokto/portero
```

The provenance is also attached as `portero-vX.Y.Z-provenance.intoto.jsonl`, for checking without a call to GitHub's attestation API:

```sh
gh attestation verify portero-v0.1.1-x86_64-unknown-linux-gnu.tar.gz --repo dyokto/portero \
  --bundle portero-v0.1.1-provenance.intoto.jsonl
```

## Container image

`ghcr.io/dyokto/portero` has an image per release (`:v0.1.1`, and `:latest` for the newest stable one) and `:edge` from `main`, for linux/amd64 and linux/arm64. `.github/workflows/oci.yml` builds it from the `Dockerfile`, signs the manifest with cosign keyless and attests SLSA build provenance to the registry.

```sh
cosign verify ghcr.io/dyokto/portero:v0.1.1 \
  --certificate-identity-regexp '^https://github\.com/dyokto/portero/\.github/workflows/oci\.yml@refs/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/dyokto/portero:v0.1.1 --repo dyokto/portero
```

The v0.1.0 image was published after the release, by running `oci.yml` from `main` for the tag, so its signing identity ends in `@refs/heads/main`. Images for later tags are signed from the tag push and end in `@refs/tags/v<version>`.
