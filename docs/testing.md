# Testing

```bash
# Run all tests
cargo test --workspace

# Run with output
cargo test --workspace -- --nocapture

# Run benchmarks
cargo bench --package redact-core

# Run NER E2E tests (requires ONNX model)
cargo test --package redact-ner --test ner_e2e -- --ignored

# Run specific test suites
cargo test --package redact-core --test pattern_coverage
cargo test --package redact-core --test error_scenarios
cargo test --package redact-core --test concurrent_operations
```

See [TEST_COVERAGE.md](../TEST_COVERAGE.md) for the coverage report.

Host-only compiled-type facts (must match `redact --format json list-entities`).
The same script also checks CLI `--help` flags, crate versions in `README.md`,
`docs/install.md`, and `crates/*/README.md`, and the `SECURITY.md` support table:

```bash
cargo build -p redact-cli
node scripts/extract-facts.mjs --check --bin ./target/debug/redact
```

Documented `redact` CLI examples (`README.md` and `docs/`). Opt out of an
illustrative fence with `<!-- redact-doc-examples: skip -->` immediately
before the block:

```bash
node scripts/run-doc-examples.mjs --bin ./target/debug/redact
```

Multilingual redaction coverage (emails, cards, AWS keys, 16–17 digit bank
numbers):

```bash
./scripts/ci/check-multilingual-coverage.sh ./target/debug/redact
```

Public-hygiene gate. Deny regexes come from `PUBLIC_HYGIENE_PATTERNS`
(newline-separated). The job skips when that variable is unset. Optional
path allowlist: `data/public-hygiene-allowlist.txt`.

```bash
node scripts/check-public-hygiene.mjs
```

## Wire goldens and API compatibility

Wire goldens pin the HTTP contract of the redact-api endpoints and the
gateway `/v1/redact` and `/v1/restore` endpoints. Each test drives the real
router with representative requests (minimal bodies, common optional fields,
and JSON error cases) and infers a JSON Schema subset (`type`, `properties`,
`required`, `items`, `additionalProperties` for entity-keyed maps) from the
request and response bodies. A renamed, removed or retyped field, or a new
required field among those samples, fails the test until the golden is
regenerated and the diff is reviewed.

`required` is the intersection of keys present in every recorded sample, not
the serde-required set. Optional fields appear only when a sample included
them. Goldens live in `testdata/wire/` with sorted object keys and a
`version` field so other repositories can pin a copy. Comparison is on
parsed JSON, so CRLF checkouts pass.

```bash
cargo test -p redact-api --test wire_golden
cargo test -p redact-gateway --test wire_golden
# after an intended contract change:
REDACT_UPDATE_GOLDENS=1 cargo test -p redact-api -p redact-gateway --test wire_golden
```

Before publishing, both release workflows (`release.yml` and
`publish-crates.yml`) run `scripts/semver-check.sh`, which runs
`cargo semver-checks check-release` for the published library crates against
their latest crates.io release. A breaking public API change fails the
release unless the version bump allows it. Binary-only and unpublished crates
are skipped. The script runs from the tree being published. Run it locally
after installing `cargo-semver-checks`:

```bash
scripts/semver-check.sh                  # every library crate
scripts/semver-check.sh redact-gateway   # one crate
```
