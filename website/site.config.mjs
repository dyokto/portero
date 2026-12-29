// Project-specific settings for the docs site. The rest of website/ is the shared
// template from dyokto/.github docs-site/; see site.config.example.mjs there.
export default {
  owner: 'dyokto',
  name: 'portero',
  license: 'Apache-2.0',
  css: './src/styles/site.css',
  description:
    'Policy enforcement point for Envoy, Traefik, nginx and Caddy that asks any OpenID AuthZEN 1.0 PDP.',
  tagline: ['Your proxy asks,', 'any AuthZEN PDP decides.'],
  pitch:
    'portero verifies the caller\'s bearer JWT, maps the HTTP request to an AuthZEN access evaluation request, asks the PDP or its decision cache, and answers the proxy with a status it acts on: 200, 401, 403, or 503 when the PDP fails. One binary serves the Envoy ext_authz v3 gRPC API and a forward-auth endpoint for Traefik, nginx and Caddy.',
  facts: ['Rust', 'one static binary', 'Envoy ext_authz + forward-auth', 'Apache-2.0'],
  status: {
    label: 'v1.0.0.',
    text: 'The configuration, the request mapping and the deny codes follow the stability policy.',
  },
  primaryDoc: { slug: 'configuration', label: 'Configuration' },
  verify:
    'Each release has a cosign-signed SHA256SUMS, a Sigstore bundle per asset, an SPDX SBOM and SLSA build provenance for the archives.',
  pages: [
    { src: 'docs/quickstart.md', slug: 'quickstart' },
    { src: 'README.md', slug: 'overview', title: 'Overview' },
    { src: 'docs/configuration.md', slug: 'configuration', group: 'Guides' },
    { src: 'docs/proxies.md', slug: 'proxies', title: 'Proxy settings', group: 'Guides' },
    { src: 'docs/scope.md', slug: 'scope', title: 'Scope and deviations', group: 'Reference' },
    { src: 'SPEC-MAP.md', slug: 'spec-map', title: 'Spec map', group: 'Reference' },
    { src: 'docs/stability.md', slug: 'stability', group: 'Reference' },
    { src: 'docs/benchmarks.md', slug: 'benchmarks', title: 'Benchmarks', group: 'Reference' },
    { src: 'docs/dependencies.md', slug: 'dependencies', group: 'Reference' },
    { src: 'fuzz/README.md', slug: 'fuzzing', title: 'Fuzzing', group: 'Reference' },
    { src: 'CHANGELOG.md', slug: 'changelog', group: 'Project' },
    { src: 'docs/releases.md', slug: 'releases', title: 'Verifying a release', group: 'Project' },
    { src: 'SECURITY.md', slug: 'security', title: 'Security policy', group: 'Project' },
    { src: 'CONTRIBUTING.md', slug: 'contributing', title: 'Contributing', group: 'Project' },
  ],
  collapsed: ['Project'],
  quickstart: {
    setup: 'cargo build --release --locked',
    path: ['target/release'],
    replace: [[/\b\d+\.\d+\.\d+\S*/g, 'VERSION']],
  },
};
