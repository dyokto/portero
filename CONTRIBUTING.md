# Contributing

## Sign-off

Every commit needs a [Developer Certificate of Origin](https://developercertificate.org/) sign-off. `git commit -s` adds it. CI rejects pull requests with unsigned commits.

## Checks

CI runs these. Run them before opening a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
cargo deny check
npx markdownlint-cli2 "**/*.md"
actionlint
```

The parsers have cargo-fuzz targets; [fuzz/README.md](fuzz/README.md) shows how to seed and run them (`cargo +nightly fuzz run <target>`).

## Coding style

- `rustfmt` with no configuration. Clippy `all` and `pedantic` at `-D warnings`; `unsafe` is forbidden; `missing_docs` is denied. A lint is allowed only locally, with a comment saying why.
- No `unwrap()` or `expect()` on values derived from a request. Parse paths take borrowed `&str` and `&[u8]`.
- Every wire format cites the spec section it implements in a doc comment, and [SPEC-MAP.md](SPEC-MAP.md) pins the revision.
- Anything that cannot be parsed, verified or resolved is a deny. There is no flag that skips a check.

## Tests

- Behaviour changes come with tests, including at least one request that must be denied.
- A bug fix comes with a regression test that fails without the fix.
- A new allocation on the request path comes with the benchmark (`cargo bench --bench hot_path`) and the allocation test (`tests/allocations.rs`) updated in the same pull request.
- A new parser of bytes from outside the process gets a fuzz target.

## Dependencies

A new dependency needs one sentence in [docs/dependencies.md](docs/dependencies.md): what it replaces and why the standard library is not enough.

## Security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).
