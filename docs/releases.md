# Verifying a release

There is no release yet. Releases are built in CI and every asset is signed with cosign keyless; the release notes carry the exact command, of this form:

```sh
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/dyokto/portero/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify portero-vX.Y.Z-<target>.tar.gz --repo dyokto/portero
```
