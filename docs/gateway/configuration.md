# Gateway configuration

Configuration reaches the request path as a single [`ResolvedConfig`](../../crates/redact-gateway/src/config/mod.rs). File documents and environment variables are mapped into it by adapters; handlers read an immutable snapshot through `ConfigHandle`, which can be swapped atomically on reload.

Related: [getting started](getting-started.md) · [policy](policy.md) · [tokenization](tokenization.md) · [authentication](authentication.md) · [telemetry](telemetry.md) · [audit](audit.md) · [deployment](deployment.md) · [streaming](streaming.md)

## Sources and precedence

| Source | Behavior |
|--------|----------|
| `env` | Environment variables and CLI flags only |
| `file` | YAML file only |
| `layered` | YAML file, then environment overlay |

Selection:

1. If `CENSGATE_CONFIG_SOURCE` is set, use that value (`env`, `file` / `local` / `yaml`, or `layered`).
2. Otherwise, if `CENSGATE_CONFIG_FILE` is set, use `layered`.
3. Otherwise use `env`.

CLI flags (`--config`, `--host`, `--provider-base-url`, `--profile`, `--policy`, `--pattern-pack`, …) are written into the corresponding environment variables before load, so precedence is identical whether you launch via flags or env.

In `layered` mode, every non-empty environment value replaces the file value for that field. Secrets such as API keys are never printed by `print-config` (they appear as `"<set>"` or a count).

## Subcommands

```bash
# Load and validate without serving
cargo run -p redact-gateway -- validate-config
# configuration is valid: 5 profiles, default `default`, source `env`

# Resolved settings with secrets redacted (JSON)
cargo run -p redact-gateway -- print-config

# Effective policy as YAML
cargo run -p redact-gateway -- print-policy

# Serve (default when no subcommand is given)
cargo run -p redact-gateway -- serve
cargo run -p redact-gateway -- --config crates/redact-gateway/examples/minimal.yaml
```

With a config file:

```bash
cargo run -p redact-gateway -- \
  --config crates/redact-gateway/examples/reversible.yaml \
  validate-config
# configuration is valid: 1 profiles, default `reversible`, source `layered`
```

## Reload on SIGHUP

On Unix, the binary listens for `SIGHUP` and reloads configuration from the same source. A failed reload keeps the last known good snapshot so a typo in a policy file does not take a running gateway offline. Handlers call `ConfigHandle::load` once per request and work from that snapshot, so a reload never changes behavior mid-request.

[`ResolvedConfig::restart_required_changes`](../../crates/redact-gateway/src/config/mod.rs) decides which differences a reload can apply. Changed restart-required fields are logged by name; the running process keeps its current values for those fields until you restart.

| Applies on SIGHUP | Requires restart (retained from the pre-reload snapshot) |
|-------------------|----------------------------------------------------------|
| Policy profiles (`policy` / `policy_file` / `CENSGATE_POLICY_FILE` / `CENSGATE_DEFAULT_PROFILE`) | Bind host and port (`server.host`, `server.port`) |
| Everything under `redaction` (stream mode, hold-back, session/profile headers, `allow_profile_header`) | HTTP request trace layer (`server.enable_http_trace`) |
| `server.metrics_endpoint` | Provider client settings (`provider.base_url`, `provider.api_key`, timeouts, `max_body_bytes`, `forward_client_authorization`, `name`) |
| `telemetry.operations` | Pattern packs (`packs.paths`, `packs.disable_builtin`) |
| `telemetry.genai_attributes` | All token map settings (`vault.*`, including the sealing key) |
| `audit.include_entity_types` | All auth settings (`auth.mode`, `auth.api_keys`, `auth.tenant_key_files`, `auth.oidc.*`) |
| | Audit sink and queue (`audit.export`, `audit.ledger.*`, `audit.file_path`, `audit.queue_capacity`) |
| | Telemetry span filter (`telemetry.filter`) |
| | NER model load (`ner.model_path`, `ner.required`, `CENSGATE_NER_MODEL_PATH`, `CENSGATE_NER_REQUIRED`) |

Reload installs an **effective** snapshot: hot fields from the new document, startup-only fields forced from the running process. That keeps `/readyz` auth mode and `forward_client_authorization` aligned with the frozen authenticator and provider client. Treat sealing-key rotation and token-map address changes as a rolling restart when you need a hard cutover.

## YAML schema

Documents use `deny_unknown_fields`. Unknown keys fail parse at startup. Relative `policy_file` and pack paths resolve against the document's directory.

```yaml
server:
  host: 0.0.0.0
  port: 8080
  enable_http_trace: true
  metrics_endpoint: true

provider:
  name: openai                     # gen_ai.provider.name value
  base_url: http://127.0.0.1:11434
  api_key: null                    # prefer CENSGATE_PROVIDER_API_KEY
  connect_timeout_secs: 10
  request_timeout_secs: 600
  max_body_bytes: 33554432
  forward_client_authorization: false

redaction:
  stream_mode: buffered            # buffered | incremental
  stream_holdback_bytes: 256
  session_header: x-censgate-session-id
  profile_header: x-censgate-profile
  allow_profile_header: false      # off by default — see below

packs:
  paths: []                        # files or directories
  disable_builtin: false

vault:                             # token map settings (name is historical)
  backend: "off"                   # off | memory | postgres | vault_kv2  (quote "off")
  address: null                    # dedicated token-map service URL
  auth: token                      # token (local-dev) | kubernetes (HPA)
  token: null                      # static token; local-dev only
  kubernetes_role: null            # redact-gateway; never external-secrets
  kubernetes_mount: kubernetes
  jwt_path: /var/run/secrets/kubernetes.io/serviceaccount/token
  mount: secret                    # tokens mount on the token-map service
  path_prefix: redact-gateway
  namespace: null
  ttl_secs: 3600
  data_encryption_key: null        # base64 32-byte key; all-zero refused

auth:
  mode: none                       # none | api_key | oidc
  api_keys: []
  tenant_key_files: {}
  oidc:
    issuer: null
    audience: null                 # required for oidc unless allow_missing_audience
    jwks_url: null
    required_scopes: []
    tenant_claim: null
    profile_claim: null
    jwks_refresh_secs: 300
    leeway_secs: 60
    allow_missing_audience: false  # unsafe opt-out

audit:
  export: "off"                    # off | stdout | file | otlp | ledger
  ledger: {url: "", tenants: [], tenants_from_token: false, nkey_file: null, mesh_mtls: false, ca_file: null}
  file_path: null
  queue_capacity: 4096
  include_entity_types: true

telemetry:
  operations: basic                # off | basic | detailed
  filter: null
  genai_attributes: false

ner:
  model_path: null                 # or CENSGATE_NER_MODEL_PATH; restart-required
  required: false                  # CENSGATE_NER_REQUIRED; fail startup if model missing

# Choose one of:
policy:                            # inline PolicySet
  default_profile: default
  profiles: { … }

policy_file: ./policy.yaml         # mutually exclusive with policy
```

Quote `backend: "off"` and `export: "off"` so YAML does not parse them as booleans.

`redaction.allow_profile_header` defaults to `false`. The `x-censgate-profile` header is ignored unless you enable it. A profile claim in an OIDC token still selects a profile regardless of this flag. Enabling the header while `auth.mode` is `none` lets any caller choose any configured profile (including weaker ones); the gateway logs a warning for that combination.

Example documents:

- [`crates/redact-gateway/examples/minimal.yaml`](../../crates/redact-gateway/examples/minimal.yaml)
- [`crates/redact-gateway/examples/reversible.yaml`](../../crates/redact-gateway/examples/reversible.yaml)
- [`crates/redact-gateway/examples/oidc.yaml`](../../crates/redact-gateway/examples/oidc.yaml)
- [`crates/redact-gateway/examples/observability.yaml`](../../crates/redact-gateway/examples/observability.yaml)
- [`crates/redact-gateway/examples/policy-healthcare.yaml`](../../crates/redact-gateway/examples/policy-healthcare.yaml)

## Naming

The inference destination is called the **provider** throughout: configuration, documentation, telemetry and audit records all use that one word. It matches how comparable AI gateways name the concept, and it matches the OpenTelemetry GenAI conventions this gateway emits, where the attribute is `gen_ai.provider.name`.

Three neighbouring words mean different things. **Inference** is the operation performed against a provider, reported as `gen_ai.operation.name`, not a name for the destination. **Backend** means the token map storage backend (`vault.backend` / `CENSGATE_VAULT_BACKEND`) and nothing else — `memory` and `off` are not HashiCorp Vault; `vault_kv2` is the option that speaks the Vault KV v2 HTTP API. **Upstream** appears only as directional English in prose, never as the name of a setting. [Gateway telemetry](telemetry.md#vocabulary-gen_ai-provider-inference-backend) sets this out in full alongside the conventions it follows.

Each setting has exactly one environment name under the `CENSGATE_` prefix. The only unprefixed variables read anywhere are `VAULT_ADDR` / `VAULT_TOKEN` and their OpenBao `BAO_` spellings, because those are the canonical configuration of the token map server rather than gateway settings. Unprefixed aliases such as `HOST`, `PORT`, or `ENABLE_TRACING` are not read.

## Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `CENSGATE_CONFIG_SOURCE` | `env` or `layered` | Source kind |
| `CENSGATE_CONFIG_FILE` | unset | YAML path |
| `CENSGATE_POLICY_FILE` | unset | Standalone policy YAML |
| `CENSGATE_DEFAULT_PROFILE` | `default` | Default profile name |
| `CENSGATE_HOST` | `0.0.0.0` | Bind address |
| `CENSGATE_PORT` | `8080` | Bind port |
| `CENSGATE_PROVIDER_NAME` | `openai` | Provider identity reported as `gen_ai.provider.name` |
| `CENSGATE_PROVIDER_BASE_URL` | `http://127.0.0.1:11434` | Provider base URL |
| `CENSGATE_PROVIDER_API_KEY` | unset | Provider bearer token |
| `CENSGATE_PROVIDER_FORWARD_CLIENT_AUTHORIZATION` | `false` | Forward the caller's `Authorization` to the provider |
| `CENSGATE_ENABLE_TRACING` | `true` | HTTP tracing |
| `CENSGATE_METRICS_ENDPOINT` | `true` | Serve `/metrics` |
| `CENSGATE_PROVIDER_CONNECT_TIMEOUT_SECS` | `10` | Provider connect timeout |
| `CENSGATE_PROVIDER_REQUEST_TIMEOUT_SECS` | `600` | Provider request timeout |
| `CENSGATE_PROVIDER_MAX_BODY_BYTES` | `33554432` | Buffered body cap |
| `CENSGATE_STREAM_MODE` | `buffered` | Streaming mode |
| `CENSGATE_STREAM_HOLDBACK_BYTES` | `256` | Incremental hold-back |
| `CENSGATE_SESSION_HEADER` | `x-censgate-session-id` | Session header name |
| `CENSGATE_PROFILE_HEADER` | `x-censgate-profile` | Profile header name |
| `CENSGATE_ALLOW_PROFILE_HEADER` | `false` | Honor profile header |
| `CENSGATE_PATTERN_PACKS` | unset | Pack paths (`:` / `,` / `;`) |
| `CENSGATE_DISABLE_BUILTIN_PATTERNS` | `false` | Skip built-in patterns |
| `CENSGATE_NER_MODEL_PATH` | unset | Path to ONNX `model.onnx` (tokenizer beside it) |
| `CENSGATE_NER_REQUIRED` | `false` | Fail startup if NER cannot load |
| `CENSGATE_NER_SESSION_POOL` | `2` | ONNX session pool (cap 4) |
| `CENSGATE_NER_INTRA_THREADS` | `1` | ORT intra-op threads per session (cap 8). `pool × intra ≈` pod CPUs |
| `CENSGATE_VAULT_BACKEND` | `off` | Token map backend (`off`, `memory`, `postgres`, `vault_kv2`) |
| `CENSGATE_VAULT_ADDR` / `VAULT_ADDR` / `BAO_ADDR` | unset | KV v2 address (dedicated token-map service) |
| `CENSGATE_VAULT_AUTH` | `token` | `token` (local-dev) or `kubernetes` (HPA) |
| `CENSGATE_VAULT_TOKEN` / `VAULT_TOKEN` / `BAO_TOKEN` | unset | Static KV token (local-dev only) |
| `CENSGATE_VAULT_K8S_ROLE` | unset | Kubernetes auth role (`redact-gateway`; never `external-secrets`) |
| `CENSGATE_VAULT_K8S_MOUNT` | `kubernetes` | Kubernetes auth mount |
| `CENSGATE_VAULT_JWT_PATH` | SA token path | Projected ServiceAccount JWT |
| `CENSGATE_VAULT_MOUNT` | `secret` | KV v2 mount (`tokens` on the token-map service) |
| `CENSGATE_VAULT_PATH_PREFIX` | `redact-gateway` | Path prefix |
| `CENSGATE_VAULT_NAMESPACE` / `VAULT_NAMESPACE` | unset | Namespace header |
| `CENSGATE_TOKEN_TTL_SECS` | `3600` | Mapping TTL |
| `CENSGATE_TOKEN_DEK` | ephemeral | Base64 32-byte sealing key |
| `CENSGATE_AUTH_MODE` | `none` | Auth mode |
| `CENSGATE_API_KEYS` | unset | Static API keys |
| `CENSGATE_OIDC_ENABLED` | unset | Legacy: `true` → OIDC mode |
| `CENSGATE_OIDC_ISSUER` | unset | Issuer URL |
| `CENSGATE_OIDC_AUDIENCE` | unset | Expected audience (required for `auth.mode=oidc` unless allow-missing is set) |
| `CENSGATE_OIDC_ALLOW_MISSING_AUDIENCE` | `false` | Unsafe: allow OIDC without `aud` validation |
| `CENSGATE_OIDC_JWKS_URL` | unset | Explicit JWKS |
| `CENSGATE_OIDC_REQUIRED_SCOPES` | unset | Required scopes |
| `CENSGATE_OIDC_TENANT_CLAIM` | unset | Tenant claim |
| `CENSGATE_OIDC_PROFILE_CLAIM` | unset | Profile claim |
| `CENSGATE_OIDC_JWKS_REFRESH_SECS` | `300` | JWKS refresh |
| `CENSGATE_OIDC_LEEWAY_SECS` | `60` | Clock skew |
| `CENSGATE_AUDIT_EXPORT` | `off` | Audit sink |
| `CENSGATE_LEDGER_URL` | unset | Broker URL; see [JetStream](jetstream.md) for required YAML tenant list |
| `CENSGATE_LEDGER_NKEY_FILE` | unset | Read-only Redact workload user seed file |
| `CENSGATE_LEDGER_CA_FILE` | unset | Optional broker CA file |
| `CENSGATE_AUDIT_FILE` | unset | File sink path |
| `CENSGATE_AUDIT_QUEUE_CAPACITY` | `4096` | Audit queue capacity |
| `CENSGATE_TRACE_OPERATIONS` | `basic` | Operation span detail |
| `CENSGATE_TRACE_FILTER` | unset | Span filter directive |
| `CENSGATE_GENAI_ATTRIBUTES` | `false` | Opt-in `gen_ai.*` |
| `OTEL_SEMCONV_STABILITY_OPT_IN` | unset | Enables `gen_ai.*` when it contains `gen_ai_latest_experimental` |

Boolean env values accept `1` / `true` / `yes` / `on` / `enabled` and `0` / `false` / `no` / `off` / `disabled`.

Telemetry **transport** (exporters, endpoints, protocol, sampling, resource attributes) is configured only with standard `OTEL_*` variables — see [telemetry.md](telemetry.md).

## Validation rules

`ResolvedConfig::validate` rejects combinations that would silently weaken protection:

| Severity | Rule |
|----------|------|
| Refuse | Provider URL must be non-empty and start with `http://` or `https://` |
| Refuse | `auth.mode = api_key` requires at least one key |
| Refuse | `auth.mode = oidc` requires an issuer |
| Refuse | `vault.backend = vault_kv2` requires an address |
| Refuse | `postgres` needs [indexed routing](../../crates/redact-token-store/README.md#standalone-postgresql), auth, durable DEK and positive TTL. The writer-drain flag is only for indexed `vault_kv2` migration. |
| Refuse | `audit.export = file` requires a path |
| Refuse | Indexed storage, tenant key files or explicit OIDC tenant mapping without `audit.export: ledger` and either `tenants` or `tenants_from_token` |
| Refuse | `audit.ledger.tenants_from_token` together with a `tenants` list, or without OIDC, an audience and an explicit `tenant_claim` |
| Refuse | `stream_holdback_bytes` must be greater than zero |
| Refuse | `provider.forward_client_authorization` together with any auth mode other than `none` (the caller's `Authorization` header carries the gateway credential and would be forwarded to the provider) |
| Refuse | Sealing key that is not valid base64, or that does not decode to exactly 32 bytes |
| Refuse | Sealing key of all zero bytes (placeholder detection); generate one with `openssl rand -base64 32` |
| Warn | Profile header enabled while `auth.mode` is `none` (any caller can choose any profile) |
| Warn | Any profile uses `tokenize` while the token map backend is `off`: tokens are restored within the request that minted them, but cannot be resumed by a later request, recovered through `/v1/restore`, or shared with another replica |
| Warn | Tokenize with backend `memory` and no configured sealing key (generated key: tokens do not survive a restart and cannot be restored by another replica) |

## Pattern packs

`CENSGATE_PATTERN_PACKS` / `packs.paths` / `--pattern-pack` load additional
YAML pattern packs at startup (same schema as `/patterns/**/*.yaml`). A
single bad third-party regex is skipped and reported rather than taking
the process down. Set `disable_builtin: true` only when your packs fully
replace the compiled engine patterns.

### How to load

```bash
# Colon / comma / semicolon-separated files or directories
export CENSGATE_PATTERN_PACKS=/app/patterns/compliance:/app/patterns/pii

# CLI (written into the same env before load)
redact-gateway --pattern-pack ./patterns/optional/providers-v1.yaml
```

The command line program takes the same option, after the command and once for each
pack. It stops with an error if a pack or one of its rules can't be used, or if a
rule has a setting that is not known or may take an empty value:

<!-- redact-doc-examples: skip -->
```bash
redact analyze --pattern-pack ./patterns/optional/providers-v1.yaml -i notes.md
```

Default Docker / Compose / Kubernetes images set
`CENSGATE_PATTERN_PACKS=/app/patterns/compliance:/app/patterns/pii`.
The loader skips directories named `optional/` and `quarantine/` even
when you point `ENV` at `/app/patterns`.

### How to write one

A pack is a YAML document with a `patterns:` list. Required per rule:
`id` and `regex`. Optional: `name`, `entity_type`, `confidence`
(default 0.5), `enabled` (default true), `description`, `examples`,
`replacement`, `value_group`, `entropy`.

```yaml
version: "1.0"
name: "example-pack"
patterns:
  - id: "ex_vendor_token"
    name: "Vendor token"
    entity_type: "VENDOR_TOKEN"
    regex: '\bven_[A-Za-z0-9]{32}\b'
    confidence: 0.95
    enabled: true
```

`entropy: generic` is the only accepted entropy gate. Those rules **must**
expose capture group 1 (the value) and go through
`evaluate_generic_candidate` — they cannot score a bare value and skip
the keyword / denylist / exclusion checks. Other rules keep the full
match unless they set `value_group`.

The command line loader rejects unknown rule settings, conflicting capture settings,
enabled rules that don't compile, and selected value groups that may be unset, empty,
or repeated. A supplied path must contain at least one pack, and each pack must have
an enabled rule.
It also rejects a consuming suffix after the value unless the regex has a finite
maximum length and the suffix takes at most 4 bytes, or the regex requires a line
or text start and neither the value nor its suffix can consume a line break.

These checks do not prove that a rule finds every value or searches quickly.
Keep a shared delimiter outside the value group: `(?:^|%)([A-Z]{4}%)` can miss
the next value because it takes the `%` that the next match needs. Bound
repetitions (for example `{1,500}` instead of `+`), including optional tails:
`(X[^\n]*Z|X)` can repeatedly search the rest of a long line for `Z`.

### Opt-in packs

`patterns/optional/infrastructure-v1.yaml` holds credentials of messaging, secret
stores, clouds and webhooks. Load it the same way as the one below.

`patterns/optional/providers-v1.yaml` holds prefixed provider tokens
that are not compiled into `redact-core` (gitleaks MIT, pinned commit).
It is **not** on the Docker default path and is **not** compiled into
WASM. This is not gitleaks parity; further provider coverage belongs in
pattern-pack PRs (see [CONTRIBUTING.md](../../CONTRIBUTING.md)).
