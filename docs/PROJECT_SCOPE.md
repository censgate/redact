# Project scope

Read this before investing time in a contribution. Pull requests that
implement out-of-scope work will not be merged.

If a proposal might sit on the boundary, [open an issue](https://github.com/censgate/redact/issues)
first.

## In scope

This Apache-2.0 repository accepts contributions to:

| Crate | Role |
| --- | --- |
| `redact-core` | Pattern-based detection and anonymization engine |
| `redact-ner` | ONNX-based named entity recognition |
| `redact-api` | Analysis and anonymization REST API |
| `redact-cli` | Command-line interface |
| `redact-wasm` | WebAssembly bindings |
| `redact-gateway` | Privacy operations, inference proxy and Redact audit publisher |
| `redact-token-store` | Indexed storage for reversible tokens |
| `redact-scan` | Read-only Postgres PII discovery scanner |
| `redact-verify` | Offline verifier for legacy evidence packs and signed operator attestations (no ledger storage) |

Also in scope: documentation, tests, examples, packaging, and CI for those
crates.

## Out of scope

The following are **not accepted** in this repository:

- Immutable / attested audit storage
- Hosted control plane
- Tenant administration
- Support or indemnity commitments

Those capabilities are outside the Apache-2.0 project. Please do not open
pull requests that implement them here.
