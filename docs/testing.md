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

## Fuzzing

`fuzz/` holds [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for
the `redact-core` entry points that take untrusted input:

| Target | Entry point | Checks |
|--------|-------------|--------|
| `analyze` | `AnalyzerEngine::analyze` | no panic; every span is inside the text on char boundaries |
| `anonymize` | `AnalyzerEngine::analyze_and_anonymize` | no panic or hang under every strategy and arbitrary mask, hash and encrypt config |
| `anonymize_spans` | `AnonymizerRegistry::anonymize` | no panic with unsorted, overlapping, empty or nested caller spans |

The nightly workflow (`.github/workflows/nightly.yml`, job `fuzz`) runs each
target for 10 minutes. A crash, a 10-second timeout or an RSS over 2 GiB fails
the job and uploads the reproducing input as the `fuzz-artifacts-<target>`
artifact. `fuzz/` is its own Cargo workspace because it needs a nightly
toolchain and libFuzzer, so workspace builds and tests never compile it. It
has no committed lockfile: CI copies the workspace `Cargo.lock` into `fuzz/`
first, so shared dependencies match the workspace versions. Seed inputs in
`fuzz/seeds/` are synthetic.

```bash
rustup toolchain install nightly
cargo install cargo-fuzz --locked
cp Cargo.lock fuzz/Cargo.lock
cd fuzz
cargo +nightly fuzz run analyze corpus/analyze seeds -- -max_total_time=60
# Reproduce a crash from a downloaded artifact
cargo +nightly fuzz run anonymize path/to/crash-<hash>
```
