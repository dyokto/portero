# Stability

portero follows [Semantic Versioning](https://semver.org/). This covers the binary and the container image, not the Rust library.

## Kept in 1.x

- Configuration keys, their meaning and their defaults.
- The command line, the forward-auth endpoint, `/healthz` and the ext_authz service.
- The AuthZEN request built for a given configuration and HTTP request.
- The status of each deny, the codes under [Fail closed](configuration.md#fail-closed), and the fields of the `portero::decision` log line.

## Can change in a minor release

- New configuration keys, log fields and deny codes.
- The text of log messages and startup errors.
- The minimum Rust version.

A security fix can refuse requests that were allowed before, also in a patch release.
