# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `redact analyze --pattern-pack <file or directory>` loads YAML pattern packs in the
  command line program, as the gateway does. Their types work with `--entities`,
  `--disable` and `list-entities`. Unlike the gateway, it stops if a pack can't be
  used in full, because a check that lacks a rule looks like one that found nothing.
  Write the option after the command, once for each pack. A pack type with the name
  of a compiled one adds to it. `redact_core::packs::load_packs_in_full` is the
  strict loader.
- Optional pack `patterns/optional/infrastructure-v1.yaml`: NATS seeds, Vault and
  OpenBao tokens without the `hv` prefix, Cloudflare API, Access and tunnel tokens,
  webhook signing secrets, Azure keys and signed links, Teams and Discord webhooks.

### Changed

- The pack loader moved from `redact-gateway` to `redact-core`, behind the feature
  `packs`, which is off by default. `redact_gateway::packs` still works.
- `redact-cli` no longer depends on `redact-ner`, which it never used.
- The compiled `DATABASE_CONNECTION_STRING` rule skips a database link whose password
  uses substitution syntax, such as `${DB_PASSWORD}`, unless a default inside the
  variable or the query may hold a secret. Literal values like `PASSWORD` are still
  reported. A loaded pack's own rule can still report those links.

### Fixed

- The optional infrastructure pack finds webhooks and Azure Functions keys before
  encoded URL delimiters, and legacy Vault tokens before sentence punctuation.
- The optional infrastructure pack also finds escaped webhook links, signing secrets and signatures
  in JSON and nested URLs, slash-escaped Base64 credentials in JSON, and legacy
  Vault and OpenBao batch tokens with bodies up to 2,048 characters.
- Of two values side by side, a pack rule with `value_group` found only the first
  when it takes the delimiter after its value. This needs a rule with a longest length.

## [0.14.1] - 2026-12-31

### Fixed

- **Surnames could stay visible after an introduction.** After a phrase such as
  "My name is", only the first name was replaced when the phrase match and the
  NER model disagreed on where the name ended. The longer name is now used. More
  hyphenated names are kept whole, when the model labels both parts.
- **Numbers next to Chinese, Japanese, Korean and other scripts written without
  spaces were missed.** More phone, Social Security, card and similar numbers are
  now found when they touch such text.
- **A number next to another number could stay visible.** When two findings
  overlapped, the part covered only by the weaker one was left as it was. Those
  parts are now handled too, as the policy says for their type, and more card
  numbers beside other numbers are found.
- **Restored text could gain or lose spaces** around a name used more than once.
  Spaces now stay outside the token. Mappings stored by earlier versions are
  unchanged and can still restore an extra space.
- An IBAN-like value with non-ASCII digits made the validator panic. The panic
  message could quote the value. Such values are now rejected.
- In incremental streaming, a segment in which the gateway finds a blocked type is
  sent as `[REDACTION_BLOCKED]`. Segments already sent can't be taken back. Use
  buffered mode when the whole response must be refused.

### Changed

- More text is redacted than before. Reference numbers that look like a phone,
  Social Security or card number can now be replaced in more places.

### Known limits

- Name detection depends on the model. Part of a name can still be missed, for
  example in "Name:" lines or after a hyphen.
- With a policy that allows one type and removes another, digits shared by both
  findings can stay visible, such as a card number directly after a short number
  when phone numbers are allowed.
- Some 14-digit card layouts are not detected.
- Full-width digits attached to other text are not covered by the new matching.

Upgrading from 0.14.0 needs no change to settings, HTTP API calls, policies or databases.
`redact-core` gains public functions for policy-aware overlap handling.

## [0.14.0] - 2026-12-22

### Changed

- New installations can select [standalone PostgreSQL](crates/redact-token-store/README.md#standalone-postgresql)
  for indexed tokens and encrypted credential lineage. Remote PostgreSQL now
  requires `sslmode=verify-full`. Existing indexed KV migrations keep their source.
- Breaking: indexed storage and explicit tenant mappings require a
  [JetStream audit export](docs/gateway/jetstream.md). Configure the broker
  before upgrading. Explicit OIDC tenant claims no longer fall back. Public
  settings and gateway state have new fields; use defaults or the server builder.
- **OIDC upgrade:** If you already set `auth.oidc.tenant_claim`, stdout and
  OTLP audit exports no longer start. Before upgrading, provision a JetStream
  stream for each tenant, set `audit.export: ledger`, configure `audit.ledger.url`,
  and enable audience validation. List tenants in `audit.ledger.tenants` or set
  `audit.ledger.tenants_from_token: true` if the issuer controls tenant admission.
  Tokens must carry the configured `tenant_claim` or, when unset, `tenant_id`,
  `tid`, or `tenant`. Missing or conflicting tenant identities are refused.
- Preserve the [privacy API](crates/redact-gateway/openapi.yaml) routes. Bound multi-tenant
  work before storage and run scalar redaction on a bounded blocking pool.

### Fixed

- **Names in long text were missed.** The NER model reads 512 tokens at a time,
  and everything after that was silently skipped, so people, places and
  organizations later in the text were left in clear. All of it is now scanned.
  Long text therefore takes longer, and text over `CENSGATE_NER_MAX_TOKENS`
  (default 32768) is refused. Email addresses, card numbers and other
  pattern-based types were not affected.
- OIDC tenant mapping now reads `tenant_id` when `auth.oidc.tenant_claim`
  is unset. Tokens that omit a tenant, or that carry disagreeing tenant claims,
  are refused instead of sharing the `default` partition.
- OIDC now verifies EdDSA JWTs with OKP Ed25519 keys from the issuer's JWKS.
- Mask anonymizer: `mask_start_chars + mask_end_chars` no longer overflows.
  Reveal counts whose sum exceeds `usize::MAX` (for example a redact-api
  request with `mask_start_chars: 18446744073709551615`) hung release builds;
  they now show the value unmasked, as any count at or above its length does.

### Added

- `redact-gateway token-store-commitment` prints the value to install in each
  indexed token shard, so the released image can prepare new databases.
  `--output` writes it to a file.
- `audit.ledger.tenants_from_token` admits every tenant named by a verified OIDC
  `tenant_claim`, so a new tenant needs no configuration change or restart.
  It is off by default and cannot be combined with `audit.ledger.tenants`.
- Redact-only deterministic CBOR publisher, test vectors and loss accounting.
- `redact-verify attestation` checks detached operator signatures and evidence
  file hashes independently of the legacy pack verifier.
- cargo-fuzz targets for the analyzer and anonymizers (`fuzz/`), run for a
  fixed time per target by the nightly workflow. See `docs/testing.md#fuzzing`.

## [0.13.1] - 2026-11-29

### Fixed

- Gateway pre-import legacy KV v2 history guards return HTTP 409 with the
  distinct `token_store_legacy_history` error type and content-free message.
  No unverifiable history is imported or written; indexed integrity and
  frozen-source cleanup failures retain `token_store_integrity`. Indexed RED
  telemetry and fatal maintenance classification use `legacy_history`.
  Only pruned or incomplete history and a dropped or rebound label are
  classified this way; a deleted latest version keeps its existing outcome.
  Concurrent first access re-reads instead of misclassifying a context whose
  version moved between the snapshot and metadata reads.

### Added

- `redact-gateway maintain-token-store`: bounded expiry-maintenance worker for
  indexed token storage. It purges expired ciphertext of already imported
  contexts from an authorized inventory, keeps identity reservations, never
  migrates never-imported contexts, persists an identifier-free durable cursor,
  fails closed on non-retryable errors and emits RED metrics and spans.

### Documentation

- Kubernetes and operator examples use generic token-map service names and
  secret paths.

### Changed

- `IndexedStore::purge_expired` no longer runs request-path migration; it
  rejects contexts that are not imported with cleanup complete and returns zero
  for retired contexts. `IndexedStore::maintenance_state` exposes eligibility.

## [0.13.0] - 2026-11-09

### Added

- `redact-token-store`: scoped encrypted token interning with PostgreSQL and
  OpenBao backends, selective resolution, and fenced migration. The gateway
  can use it as optional indexed token storage (`vault.indexed`). Nothing
  selects that configuration automatically. Release publishing uploads
  `redact-token-store` before `redact-gateway` and does not publish the
  gateway until that exact version is on the crates.io index and is not
  yanked. (#207)

### Changed

- Workspace Cargo resolver is 3, so `cargo update` (including the weekly
  lockfile workflow) prefers dependency versions compatible with
  rust-version 1.88 and does not pass `--ignore-rust-version`. The root
  `redact-examples` package inherits that rust-version. `aes` 0.9.3
  requires rustc 1.89 and is not locked. Workspace `uuid` stays
  `>=1.23, <1.27`. Resolver 3 only protects this repo's lockfile.
  `redact-core`, `redact-gateway`, and `redact-scan` are published and
  inherit that requirement, so a downstream resolver-2 user on Rust 1.88
  would otherwise pull uuid 1.29. Dependabot still ignores `uuid` 1.27+
  because `cargo update --precise` can select an MSRV-incompatible version.
- `redact-core`, `redact-ner`, `redact-api`, `redact-gateway`, `redact-scan`,
  and `redact-verify` set docs.rs metadata (`all-features`, `--cfg docsrs`).
  `redact-core`, `redact-ner`, `redact-api`, and `redact-cli` use their own
  keywords and categories. `redact-cli` documentation points at the
  repository source, because docs.rs does not build a binary-only crate.
  The unused workspace `tokenizers` dependency is removed. (#204)
- Lockfile-only updates: `cc` 1.10.0 → 1.11.0, `openssl` 0.10.81 → 0.10.82,
  `openssl-sys` 0.9.117 → 0.9.118. (#203)

### Fixed

- Adjacent email addresses are all detected. The pattern no longer consumes
  the separator between addresses, and a trailing ASCII letter or digit still
  rejects the match. (#207)
- Gateway OTLP export uses the blocking reqwest client so the SDK batch
  processors can export from their own threads. (#207)
- Prepare Release and `scripts/update-version.sh` take workspace-internal
  path dependency versions from the manifests. A pin that is not moved to
  the release version fails the bump. The 0.13.0 dry run had left
  `redact-gateway`'s `redact-token-store` requirement at 0.12.7.

## [0.12.7] - 2026-11-01

### Added

- Nightly workflow on `main` (Ubuntu test matrix, `cargo audit`, MSRV, beta).
- Markdown link check on pull requests and nightly (`lychee` over README and `docs/`).
- CI job that runs documented `redact` CLI examples from README and docs.
- Multilingual redaction coverage job over per-locale fixtures.
- Public-hygiene gate driven by `PUBLIC_HYGIENE_PATTERNS` (skipped when unset).
- Weekly lockfile-only `cargo update` workflow.
- Bug and feature issue templates.
- Stale workflow for Dependabot and this repository's automation pull requests only.

### Changed

- Lockfile update and Prepare Release dispatch the full CI workflow on the
  pull request head after opening a pull request with `GITHUB_TOKEN`. Tests,
  the MSRV check, and `cargo audit` run on those pull requests. No extra
  token is required (`workflow_dispatch` is started by `GITHUB_TOKEN`).
- Facts check also verifies CLI `--help` flags, documented crate versions, and the `SECURITY.md` support table.
- Dependabot ignores `uuid` 1.27+ (MSRV above the workspace 1.88 pin).
  Workspace `uuid` is capped at `<1.27` so a grouped lockfile update cannot
  resolve 1.27+.

### Fixed

- Gateway `POST /v1/redact`: parallel requests on one session no longer fail
  with 503 `token map write failed` when they mint the same token label. The
  handler now re-reads the session and re-mints on a merge conflict, within a
  bounded number of attempts. When the attempts are exhausted the request
  still fails closed and the gateway logs a warning that carries no token
  labels or values.

## [0.12.6] - 2026-10-23

### Fixed

- Pattern, secret, and pack recognizers now apply across languages. The CLI
  `-l` / `--language` flag, the REST `language` field, and
  `AnalyzerEngine::analyze(..., Some(language))` take that hint. NER stays
  language-specific.
- Card patterns accept 13–19 digit numbers, including groups separated by
  spaces or dashes. Luhn runs on the stripped digits. A spaced Amex
  (4-6-5) is masked as one span.
- IBANs match the spaced form (groups of 4) as well as the compact form.
- Bank account numbers require a strong account phrase near the number
  (`account number`, `acct`, `account no`, `Kontonummer`,
  `número de cuenta`, `số tài khoản`, `账号`, `口座番号`) and consume the
  whole 8–19 digit run, so a 16–19 digit value is not truncated.
- Email and card patterns use explicit start/end classes so a value
  directly next to CJK text (for example `邮箱maria@example.com`) keeps
  its full local part or digit run.
- NER entity spans widen to the surrounding word so subword pieces are
  not emitted as a truncated label. Latin, Greek, and Cyrillic letters
  and digits count as word characters; unspaced scripts are left as
  labelled. (#186)
- Gateway restore treats a token inside a markdown link label
  (`[[TYPE_n]](url)`) as the last `[` before `]`, so the token is
  restored. (#186)

### Security

- Lockfile-only updates: `rustls` 0.23.45 → 0.23.46,
  `quinn-proto` 0.11.16 → 0.11.19, `rustls-webpki` 0.103.14 → 0.103.16,
  `webpki-roots` 1.0.9 → 1.0.11, `webpki-root-certs` 1.0.9 → 1.0.11,
  `ctutils` 0.4.2 → 0.4.5, `chacha20` 0.10.1 → 0.10.2 (yanked).

### Changed

- Documented CLI `-l` / `--language` and the REST `language` field.
- `SECURITY.md` supported-versions table lists 0.12.x.
- Install docs list a GNU C++ compiler, OpenSSL development headers, and
  `pkg-config` as from-source prerequisites.

## [0.12.5] - 2026-09-26

### Security

- `rustls` 0.23.43 → 0.23.45 (RUSTSEC-2026-0285). TLS 1.3 handshake
  messages were accepted across encryption-level boundaries.

### Fixed

- Context boosting no longer panics when a multi-byte character (Vietnamese
  diacritics, emoji, CJK) straddles the window around a match. The window is
  50 Unicode characters, which is identical to the previous 50-byte window on
  ASCII text. A recognizer panic in the gateway is now an HTTP 500 with an
  audit record (`outcome: error`) instead of a dropped connection and no
  audit line.

## [0.12.4] - 2026-09-12

### Added

- Optional `vault.context_id` on `POST /v1/redact` and `POST /v1/restore` as an
  alias of `session_id`. If both are set and differ the request is **400**.
  Responses still echo `session_id`. Storage keying is unchanged.
- `TokenMapStore::purge` permanently deletes a session (KV v2 metadata + all
  versions; memory hard-delete). `DELETE /v1/vault/context` and
  `POST /v1/vault/context/verify` iterate the current subject plus durable
  predecessor closure. `POST /v1/credentials/predecessors` records a previous
  credential via `X-Predecessor-Authorization`. Lineage is process-local for
  `memory` and durable on `vault_kv2`; `off` returns **503**.
  Verify uses backend metadata presence (not an empty live mapping list).
  Predecessor register CAS-updates a tenant-scoped graph so concurrent
  rotations cannot drop a subject. Stored edges are direct; erase/verify walk
  the live closure so a later child rotation is visible to existing parents.
  Lineage lives at `{prefix}/_lineage/{tenant}/graph`. New erase/verify/
  predecessor bodies reject unknown fields.

## [0.12.3] - 2026-09-06

### Fixed

- Contextual identity no longer treats interrogative pronouns (`who`,
  `what`, `when`, `where`, `why`, `how`, and `whom` / `whose`) as PERSON
  in `Name runs the …` cues. `Who runs the front desk?` stays a question;
  `Sorrel runs the front desk` still tokenizes Sorrel.

## [0.12.2] - 2026-09-06

### Fixed

- Contextual identity now treats `mascot is`, `neighbors are` lists, and
  `Name runs the …` as identity context, and re-hits the same person
  surface later in the document (including `'s`). The synthetic lab-roster
  golden tokenizes Nimbus / Reed / Sable / Quill / Sorrel without
  capitalization heuristics.

## [0.12.1] - 2026-09-06

### Fixed

- PERSON spans from hybrid identity no longer keep a trailing `'s` / `’s`,
  and adjacent same-type fragments of one word (ONNX split names) merge
  before tokenize. The vault reuses one PERSON token for the same
  normalized surface (`Nimbus` / `Nimbus's` / `nimbus`) in a session.

## [0.12.0] - 2026-09-05

Crate/image release of the NER serving-path and `vault_kv2` Kubernetes-auth
work merged in #168. Notes also appear under 0.11.2 (changelog merge during
that patch). This heading unblocks `scripts/ci/changelog-notes.sh`.

## [0.11.2] - 2026-09-04

### Added

- `vault_kv2` Kubernetes auth (`CENSGATE_VAULT_AUTH=kubernetes`) against
  a dedicated KV v2 token-map service, with in-process token cache/renew. Static
  `CENSGATE_VAULT_TOKEN` is local-dev only. Role `external-secrets` is
  refused. CAS retries are jittered (8 attempts); empty puts are skipped;
  `/readyz` caches OpenBao health for 2s. Kubernetes-auth KV calls share a
  read lock so login refresh does not serialize every OpenBao request.
- Sample `deploy/kubernetes/redact-gateway.yaml`: min 2 replicas, HPA,
  PDB, startupProbe, ServiceAccount, Guaranteed 2 CPU / 4Gi, NetworkPolicy
  to the token-map service. ESO ExternalSecret owns `redact-gateway-dek`; API
  keys live in a separately provisioned Secret this manifest never applies.
- `scripts/bench-gateway-ner.sh`
  (do not quote the 32× Presidio redact-api number on the NER gateway).
- `scripts/validate-distilbert-ner.sh` (gated; default model unchanged).
- `export_ner_model.py --quantize` now runs dynamic INT8.
- `CENSGATE_NER_INTRA_THREADS` (default 1). Gateway/API analyze and
  anonymize use `block_in_place` on multi-thread tokio.
- Standalone `POST /v1/redact` emits the same detect / policy / tokenmap
  child spans as the proxy path, plus stage spans for patterns,
  contextual identity, tokenizer, ONNX lock wait, ONNX exec, and decode.
  No text attributes. Detection and token bytes are unchanged from 0.11.1.

### Changed

- Same exported ONNX model: when `input_ids` sequence dim is dynamic, pad
  to 32/64/128/256/512 instead of always 512. A bounded session pool
  (`CENSGATE_NER_SESSION_POOL`, default 2, cap 4) acquires with try_lock
  round-robin then block. Detection and token bytes stay 0.11.1-identical.

## [0.11.1] - 2026-09-02

### Fixed

- Identity detection skips spans that already sit inside a vault token
  (`[PERSON_1]`, `[LOCATION_2]`, `[EMAIL_ADDRESS_3]`, and the same shape
  for other uppercase types). Re-redacting tokenized text no longer mints
  nested placeholders such as `[[PERSON_3]_1]`.

## [0.11.0] - 2026-09-01

### Added

- Hybrid identity detection in `redact-ner` / `redact-gateway`: a contextual
  parser plus optional ONNX NER. Pet-context names emit `PERSON`. Location
  cues emit `LOCATION`. Capitalization alone never creates an entity.
- Gateway image (`Dockerfile.gateway`) bakes the NER model and ONNX Runtime
  and sets `CENSGATE_NER_REQUIRED=true`. Local and tests stay contextual-only
  when no model is present.
- Config: `CENSGATE_NER_MODEL_PATH`, `CENSGATE_NER_REQUIRED`, YAML `ner:`.
  NER load is restart-required.

### Changed

- Removed the Title-case `global_full_name` regex from `global_pii.yaml`
  (false positives on multi-word places; missed single-token given names).
- Shipped pack pattern count is 81 (enabled 70).
- Default policy names `PERSON` / `LOCATION` / `ORGANIZATION` (replace).
  The `reversible` profile tokenizes those types.

### Changed

- README leads with CI secrets, Postgres discovery, and offline evidence
  verification instead of the gateway-as-headline framing. Project structure,
  testing, roadmap, and acknowledgments moved under `docs/`.
- `redact-scan` and `redact-verify` 0.10.0 are on crates.io. Workspace crate
  keywords/homepage aligned for crates.io discovery. Subsequent tags publish
  both crates in the Release workflow.

## [0.10.0] - 2026-08-16

### Added

- `GENERIC_SECRET`: charset-aware Shannon entropy over assignment-like values
  only (length-aware floor, segment keyword allow/deny, value-only spans).
  It will catch `api_key=…` / `export SERVICE_SECRET=…` that pass the
  charset, length, and keyword gates. It will not catch arbitrary
  high-entropy blobs, hashes or UUIDs on a digest LHS, lockfile
  `integrity=` lines, placeholders, or prefixed types (those stay named
  types). Independently disableable via CLI `--disable`, WASM
  `analyze_excluding`, or gateway `{ action: allow }`. See
  `docs/secrets-detection.md`. Phase 2 of #101 (#138).
- Named secret types: `HUGGINGFACE_TOKEN`, `DATABRICKS_TOKEN`,
  `DIGITALOCEAN_TOKEN`, `NOTION_API_KEY`, `PERPLEXITY_API_KEY`,
  `HTTP_BASIC_AUTH` (decode-validated). GitLab length-closed shapes and AWS
  Bedrock under `AWS_ACCESS_KEY`. Compiled entity count is 61 (60 pattern +
  `GENERIC_SECRET`) (#138).
- Optional long-tail pack `patterns/optional/providers-v1.yaml` (gitleaks MIT,
  pinned commit). Opt-in only: not on the Docker / compose / Kubernetes
  default path, and not compiled into WASM. This is not gitleaks parity
  (#138).
- CLI `--disable` (subtracts from `--entities`, or from the full compiled
  set when `--entities` is omitted; empty remaining set is an error),
  `redact --format json list-entities`, and host-only
  `scripts/extract-facts.mjs` → `data/facts.json` (#138).
- `redact-scan`: new workspace crate and `redact-scan` binary for read-only
  Postgres PII discovery. Report types, credential scrubber, CLI preflight,
  a read-only safety session (refuse superuser and write grants), and
  layers 0 / 0.5 / 1 / 2 (catalog, `pg_stats`, bounded `TABLESAMPLE`,
  JSON paths). Optional `--report-url` POSTs the report JSON; `--fail-on`
  exits 1 on matching findings. Reports contain locations and counts
  only — never sample values. See `docs/scanning-model.md` (#131).
- `redact-verify`: new workspace crate and `redact-verify` binary for
  independent offline verification of Censgate ledger evidence packs.
  No `redact-core` dependency; default path does not dial the network
  (#132).
- Contributor License Agreement and Code of Conduct, with a CLA GitHub
  Action (#119, #120).

### Changed

- **Gateway default pattern-pack path (migration).** 0.9.x images set
  `CENSGATE_PATTERN_PACKS=/app/patterns`, which loaded the whole tree
  including `patterns/security`. Images now set
  `/app/patterns/compliance:/app/patterns/pii`. Existing gateway users
  lose `patterns/security` on the default path (including the now-disabled
  credentials catch-alls). Directories named `optional/` and `quarantine/`
  are never auto-walked. Restore the old tree with
  `CENSGATE_PATTERN_PACKS=/app/patterns` only if you accept the catch-all
  risk; the supported opt-in for long-tail prefixes is
  `patterns/optional/providers-v1.yaml` (#138).
- Release: GitHub Release publication waits for all three image jobs and a
  post-push digest smoke on `linux/amd64` and `linux/arm64` (the load-then-push
  split is what let #114 ship). Gateway image smoke asserts `/v1/redact`
  (email replace + AWS key block on the default profile), not only
  `--version`. crates.io publish is checked against the index after the
  `continue-on-error` publish steps. A no-checkout stranger-path job
  installs from crates.io and pulls the published gateway image (#137).
  `publish-crates` now waits for `verify-pushed-images`. Hyphenated
  (prerelease) versions push only the exact version tag so `:latest` /
  `:MAJOR` / `:MINOR` / `:full` are not rewritten.

### Fixed

- `GENERIC_SECRET` rejects SCREAMING_SNAKE and path-shaped values instead of
  scoring them as alphanumeric. HTTP Basic auth requires canonical base64
  (decode + re-encode), so unused padding bits are rejected. AGE keeps its
  full labelled span. AWS Bedrock and Grafana Cloud tokens use a trailing
  delimiter instead of `\\b` after `=`. Pack `entropy: generic` requires
  capture group 1 at analyze time. Non-entropy pack rules keep the full
  match unless they set `value_group`. HTTP Basic matching is
  case-insensitive (#138).
- Removed the `api_key` → `PRIVATE_KEY` alias (#138).
- Encrypt nonces adapted for `aes-gcm` 0.11 (`Nonce::from` instead of
  deprecated `Nonce::from_slice`); envelope layout unchanged (#135).
- Pin `ort` to `=2.0.0-rc.12` so the full image matches
  `redact-ner-base:v2` (ONNX Runtime 1.24.4). `^2.0.0-rc.12` had
  resolved to `rc.13`, which requires ONNX Runtime 1.28 and panicked
  on startup (`BadVersion`). Caught by the `v0.10.0-rc.1` NER smoke.
- Published images no longer compile the native-arch path with
  `target-cpu=native`. That baked the builder runner's µarch and
  SIGILL'd `verify-pushed-images` on a different GitHub Actions
  runner (empty logs, ~1s exit). Native amd64 now uses `x86-64-v3`
  and native arm64 uses `neoverse-n1`, matching the existing
  cross-compile flags.
- `create-release` downloads only `redact-*` binary artifacts so
  buildx `*-dockerbuild` cache uploads cannot flake the GitHub
  Release step after images already verified.
- Stranger-path crate install uses a non-login shell (Cargo stays
  on `PATH`) and `cargo install --version` so a prerelease tag is
  what gets installed.
- `redact-scan`: upgrade `testcontainers-modules` so CI `cargo audit` is not
  failed by `astral-tokio-tar` advisories in the Postgres acceptance-test
  tree. Ignore unfixed `RUSTSEC-2023-0071` (`rsa` / Marvin) which is pulled
  only by unused optional `sqlx-mysql` — this crate enables Postgres only
  (#131).
- `redact-scan`: retry testcontainer start and pre-pull `postgres:16-alpine`
  in CI so Hub `bytes remaining on stream` flakes do not fail the job
  (#131).

### Security

- `patterns/security/credentials.yaml` catch-alls are disabled. In
  particular `sec_aws_secret_key` was `\b[A-Za-z0-9/+=]{40}\b`, which
  matched any 40-character blob — including every SHA-1. Combined with
  the default pack-path change above, those rules are no longer on the
  Docker path (#138).

## [0.9.1] - 2026-08-08

### Fixed

- Docker images: pin Rust builders to `rust:1.93-slim-bookworm` so binaries
  match `gcr.io/distroless/cc-debian12` glibc (fixes
  `GLIBC_2.38 not found` on `redact-gateway` / API images; #114).
- CI/release: reject floating `rust:*-slim` builders and enforce that the
  builder's Debian release matches the distroless runtime; smoke-test
  gateway (`--version`) and slim API (`/healthz`) before publish.
- Publish `redact-gateway` to crates.io (was incorrectly `publish = false` in the
  0.9.0 tag). Release automation now publishes it after `redact-cli`.

## [0.9.0] - 2026-07-27

### Added

- `redact-gateway`: policy profiles with per-entity actions (`allow`, `block`,
  `mask`, `replace`, `hash`, `tokenize`), confidence floors, scan targets, and
  bundled `default` / `reversible` / `strict` / `secrets_only` / `permissive`
  profiles (fail-closed by default on traffic-handling profiles).
- `redact-gateway`: resolved configuration from YAML and/or `CENSGATE_*`
  environment variables (`env` / `file` / `layered`), `deny_unknown_fields`
  schema, `SIGHUP` reload that keeps the last good snapshot, and
  `validate-config` / `print-config` / `print-policy` subcommands.
- `redact-gateway`: reversible tokenization with AES-256-GCM sealed mappings
  (`CENSGATE_TOKEN_DEK`) and token map backends `off`, process-local `memory`,
  and shared `vault_kv2` (HashiCorp Vault or OpenBao KV v2).
- `redact-gateway`: inbound authentication modes `none`, static `api_key`, and
  OIDC/JWT resource-server validation with JWKS refresh and tenant/profile
  claim mapping.
- `redact-gateway`: OpenTelemetry traces, metrics, and logs (`OTEL_*`),
  gateway operation spans (`CENSGATE_TRACE_OPERATIONS`), opt-in development-stage
  `gen_ai.*` attributes, and audit records via `stdout` / `file` / `otlp` sinks.
- `redact-gateway`: runtime YAML pattern packs (`CENSGATE_PATTERN_PACKS` /
  `packs.paths`) loaded alongside or instead of built-in patterns.
- `redact-gateway`: expanded HTTP surface — `/v1/chat/completions`,
  `/v1/completions`, `/v1/embeddings`, `/v1/models`, `/v1/redact`, `/v1/restore`,
  `/v1/compliance/status`, `/v1/compliance/check`, plus `/health`/`/livez`/
  `/readyz`/`/metrics` outside the auth layer.
- `redact-gateway`: streaming redaction modes `buffered` (default, full-stream
  detection with in-place SSE rewrite of content and tool-call argument deltas)
  and `incremental` (hold-back window).
- `redact-gateway`: deployment assets — `Dockerfile.gateway`,
  `docker-compose.gateway.yml`, an audit-grade OpenTelemetry Collector config
  and Kubernetes manifests under `deploy/`, and example configurations under
  `crates/redact-gateway/examples/` validated in CI.
- Docs: operator guide under `docs/gateway/` (including
  `docs/gateway/getting-started.md`) and rewritten
  `crates/redact-gateway/README.md`.
- `redact-core`: 18 new secret/credential entity types (`PRIVATE_KEY`, `JWT_TOKEN`,
  `AWS_ACCESS_KEY`, `GITHUB_TOKEN`, `GITLAB_TOKEN`, `SLACK_TOKEN`, `SLACK_WEBHOOK`,
  `STRIPE_API_KEY`, `GOOGLE_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`,
  `NPM_TOKEN`, `PYPI_TOKEN`, `SENDGRID_API_KEY`, `TWILIO_API_KEY`,
  `TELEGRAM_BOT_TOKEN`, `HASHICORP_VAULT_TOKEN`, `DATABASE_CONNECTION_STRING`),
  bringing the pattern-based entity count to 54. Detection uses anchored,
  high-precision prefix regexes (e.g. `AKIA...`, `ghp_...`, `sk-ant-...`,
  `-----BEGIN ... PRIVATE KEY-----` blocks); generic `key=...` / `password=...`
  catch-alls are deliberately excluded pending entropy scoring. Available via
  `--entities` in the CLI. Phase 1 of #101.
- CLI: `redact analyze --fail-on-detect` opt-in flag exits with code 1 when PII is
  detected, for CI gates and pre-commit hooks. Default behavior (exit 0 on success)
  is unchanged (#95).
- CLI: `redact analyze -i`/`--file` now accepts multiple paths (`-i f1 f2` or repeated
  `-i f1 -i f2`). Text output prints a `--- <path> ---` header per file; JSON output
  for multiple files is a single array of `{ "file", "result" }` objects. Single-file
  and inline-text output are unchanged (#94).
- WASM: `redact-wasm` now exposes a real `RedactEngine` backed by `redact-core`'s
  pattern engine (54 entity types, including secrets/credentials) via
  `wasm-bindgen`, with `analyze`, `anonymize` (replace/mask),
  `anonymize_with_hash` (required non-empty salt), and `supported_entities`
  bindings. Compiles for `wasm32-unknown-unknown`; CI runs `cargo check` plus
  Node `wasm-pack test` runtime coverage. `redact-wasm` is the only supported
  WASM entry point (standalone `redact-core` wasm32 builds are not supported).

### Changed

- `redact-gateway`: the inference destination is called a **provider**
  throughout, matching the OpenTelemetry GenAI conventions the gateway emits
  (`gen_ai.provider.name`). `backend` refers only to token map storage and
  `upstream` only to direction. Settings are `CENSGATE_PROVIDER_*`, the YAML
  section is `provider:`, and the flags are `--provider-base-url` /
  `--provider-api-key`. Each setting has exactly one name; `VAULT_ADDR` /
  `VAULT_TOKEN` (and the OpenBao `BAO_` spellings) are the only unprefixed
  variables read, since they configure the token map server rather than the
  gateway.
- `redact-gateway`: `redaction.allow_profile_header` defaults to `false`; the
  profile header is ignored unless enabled. Startup refuses
  `forward_client_authorization` with inbound auth, non-32-byte sealing keys,
  and all-zero sealing keys; warns for tokenize without a durable token map and
  for profile-header-with-auth-off. `/v1/restore` requires authentication;
  authenticated token-map keys are subject-bound. KV v2 writes use check-and-set
  with bounded retries. SIGHUP reload applies a documented subset of settings
  and logs restart-required field names.
- `redact-gateway`: `gen_ai.operation.name` is derived from the surface being
  called (`chat`, `embeddings`, `text_completion`), `gen_ai.request.stream`
  marks streamed requests, streamed provider calls now get a client span, and
  `gen_ai.provider.name` is configurable with `CENSGATE_PROVIDER_NAME` for
  deployments whose provider is not OpenAI.
- `redact-core`: `Instant::now()` (which panics on `wasm32-unknown-unknown`) is now
  gated behind a `Timer` helper so the engine is WASM-safe; native timing behavior is
  unchanged.
- `chrono` workspace dependency now disables default `clock` feature (only the
  `DateTime<Utc>` type and `serde` are used); no behavior change for native builds.
- WASM scope: NER (`PERSON`, `ORGANIZATION`, `LOCATION` in prose) is not available in
  the WASM build because the ONNX model + runtime do not fit browser/Cloudflare Workers
  limits. See the README "WebAssembly" section for the hybrid alternative.

### Fixed

- `patterns/security/credentials.yaml`: the password-field pattern escaped a
  quote with a backslash inside a single-quoted YAML scalar, which made the
  whole pack unparseable. Pattern packs are now parsed strictly rather than
  repaired by the loader.

### Security

- WASM: `anonymize(..., "hash")` is rejected; unsalted hashing of low-entropy PII
  is enumerable. Callers must use `anonymize_with_hash(text, salt)` with
  non-empty caller-provided salt for deterministic pseudonymization (no random
  salt is generated).
- Bump `openssl` to 0.10.80 to fix CVE-2026-45784 (GHSA-phqj-4mhp-q6mq, out-of-bounds write in AES-KW-PAD cipher path)
- Bump `rand` to 0.9.3 to fix GHSA-cq8v-f236-94qc (unsoundness UB when custom logger accesses ThreadRng during reseeding)
  - Updated transitive dependencies in `quinn-proto` and `tokenizers` that also depended on `rand 0.9.2`

## [0.8.3] - 2026-04-19

### Changed

- Docs: crates.io metadata, benchmarks, and release documentation updates (#54).

## [0.8.2] - 2026-04-17

### Fixed

- Replace stale BUSL-1.1 per-file copyright headers with Apache-2.0 across all source files (fixes #50)

## [0.5.0] - 2026-01-31

### Added

This is the first release of the Rust rewrite, replacing the previous Go implementation (v0.1.0-v0.4.1).

#### Core Engine
- **Pattern-based PII detection** with 36+ entity types (emails, SSNs, credit cards, phone numbers, etc.)
- **ML-powered NER** using ONNX Runtime for transformer models (BERT, RoBERTa, DistilBERT)
- **Four anonymization strategies**: replace, mask, hash, encrypt
- **Policy-aware processing** with configurable rules and thresholds

#### Crates
- `redact-core` - Core detection and anonymization engine
- `redact-ner` - ONNX-based Named Entity Recognition
- `redact-api` - REST API service (Axum-based)
- `redact-cli` - Command-line tool
- `redact-wasm` - WebAssembly bindings (placeholder)

#### Infrastructure
- Multi-architecture Docker images (AMD64/ARM64)
- Distroless container runtime for minimal attack surface
- GitHub Actions CI/CD with automated releases
- Automated publishing to crates.io and GHCR

### Performance

Benchmarked against Microsoft Presidio:

| Metric | Redact (Rust) | Presidio (Python) | Speedup |
|--------|---------------|-------------------|---------|
| p50 Latency | 0.20 ms | 6.96 ms | **34x** |
| p99 Latency | 0.96 ms | 22.50 ms | **23x** |
| Throughput | 16,223 req/s | 171 req/s | **95x** |

### Changed

- Complete rewrite from Go to Rust
- License changed from Apache-2.0 to BUSL-1.1

### Migration from Go (v0.4.x)

The Rust version is a complete rewrite with a different API. Key differences:

| Go (v0.4.x) | Rust (v0.8.2) |
|-------------|---------------|
| `redactctl` CLI | `redact` CLI |
| Go library import | Rust crate dependency |
| In-process only | REST API + CLI + WASM |
| Pattern-based only | Pattern + ML-based NER |

See [README.md](README.md) for usage examples.

---

## Previous Releases (Go Implementation)

For historical reference, versions v0.1.0 through v0.4.1 were the Go implementation.
Those versions are no longer maintained. Please upgrade to v0.14.1 or later.
