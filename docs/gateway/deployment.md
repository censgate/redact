# Gateway deployment

Run `redact-gateway` with Docker, Compose, or Kubernetes. Harden before exposing the service beyond a trusted network.

Related: [getting started](getting-started.md) · [configuration](configuration.md) · [authentication](authentication.md) · [tokenization](tokenization.md) · [telemetry](telemetry.md) · [audit](audit.md)

## Docker

Image build (multi-arch capable):

```bash
docker build -f Dockerfile.gateway -t redact-gateway .
```

The image is distroless (`gcr.io/distroless/cc-debian12`), runs as UID `65532`, and has no shell. There is no `HEALTHCHECK` instruction — probe `/livez` and `/readyz` from the orchestrator.

```bash
docker run --rm -p 8080:8080 \
  -e CENSGATE_PROVIDER_BASE_URL=http://host.docker.internal:11434 \
  -e CENSGATE_PROVIDER_API_KEY \
  -e CENSGATE_AUTH_MODE=api_key \
  -e CENSGATE_API_KEYS=dev-key \
  -e CENSGATE_TOKEN_DEK="$(openssl rand -base64 32)" \
  redact-gateway
```

Repository pattern packs are copied to `/app/patterns`. `CENSGATE_PATTERN_PACKS` defaults to `/app/patterns/compliance:/app/patterns/pii` in the image (security and optional packs are opt-in).

## Docker Compose

[`docker-compose.gateway.yml`](../../docker-compose.gateway.yml) starts the gateway, Ollama, and an OpenTelemetry Collector. Optional OpenBao for the KV v2 **token map** (`CENSGATE_VAULT_BACKEND=vault_kv2` — the `vault` name is the backend option, not a requirement to run HashiCorp Vault for every deployment).

```bash
# Base stack
docker compose -f docker-compose.gateway.yml up --build

# With OpenBao token map
CENSGATE_VAULT_BACKEND=vault_kv2 \
  docker compose -f docker-compose.gateway.yml --profile vault up --build

# Point at a different OpenAI-compatible provider
PROVIDER_BASE_URL=https://api.openai.com \
CENSGATE_PROVIDER_API_KEY=sk-… \
  docker compose -f docker-compose.gateway.yml up --build
```

Ollama starts with an empty model store. The first chat request fails until you pull a model into the `ollama` service:

```bash
docker compose -f docker-compose.gateway.yml exec ollama ollama pull llama3.2
# Wait until the pull finishes, then confirm:
docker compose -f docker-compose.gateway.yml exec ollama ollama list
curl -s http://localhost:11434/api/tags
```

Probe the gateway from the host:

```bash
curl -s http://localhost:8080/livez
curl -s http://localhost:8080/readyz
```

Collector config: [`deploy/otel-collector.yaml`](../../deploy/otel-collector.yaml).

The optional KV profile is for legacy testing only. Do not expose development
services outside the local machine.

## Kubernetes

The [existing manifest](../../deploy/kubernetes/redact-gateway.yaml) illustrates the
legacy KV backend. For new installations use [standalone PostgreSQL](../../crates/redact-token-store/README.md#standalone-postgresql)
and [JetStream](jetstream.md). Supply credentials as secrets. The gateway needs
no runtime access to a secrets manager. A service mesh can provide mutual TLS
for internal HTTP; PostgreSQL still requires certificate and hostname verification.

## Hardening checklist

| Item | Guidance |
|------|----------|
| Enable auth | Set `CENSGATE_AUTH_MODE` to `api_key` or `oidc` before any untrusted edge. Mode `none` is only for trusted networks. |
| Sealing key | Set `CENSGATE_TOKEN_DEK` (base64 32 bytes) whenever tokenization is used. Share the same value across replicas. |
| Shared token map | Reversible operations across replicas require shared token storage and a shared `CENSGATE_TOKEN_DEK`. Follow the [indexed migration and writer fence](../../crates/redact-token-store/README.md) if enabling `vault.indexed`. Do not use a cluster secrets manager for token traffic. |
| Fail-closed profiles | Keep `fail_closed: true` on production profiles so dependency failures reject rather than forward unprotected content. |
| Audit sink | Configure [JetStream](jetstream.md) for indexed storage or explicit tenant mappings. Monitor delivery losses. |
| Resource limits | Guaranteed QoS: integer CPU request = limit (sample is 2/2 CPU, 4Gi; choose nodes that can allocate that request). Cap bodies with `CENSGATE_PROVIDER_MAX_BODY_BYTES`. Set `CENSGATE_NER_SESSION_POOL` × `CENSGATE_NER_INTRA_THREADS` to match those cores. |
| Upstream TLS | Use HTTPS for external providers. Inject keys via secrets, not ConfigMaps. |
| Profile selection | `allow_profile_header` defaults to `false`. Leave it off when profiles come from JWT claims; enabling it without inbound auth lets any caller choose any profile. |
| Session restore | `/v1/restore` requires `api_key` or `oidc`. With `auth.mode = none`, chat-surface session resumption keys only on `x-censgate-session-id` — safe only on a trusted network. |
| Metrics / health | Leave `/livez` and `/readyz` unauthenticated (they already are). Protect `/metrics` at the network layer if scrape labels are sensitive in your environment. |
| Pattern packs | Pin `CENSGATE_PATTERN_PACKS` to known paths; review third-party pack regexes before load. |

## Example configs

| File | Use |
|------|-----|
| [`examples/minimal.yaml`](../../crates/redact-gateway/examples/minimal.yaml) | Smallest useful proxy |
| [`examples/reversible.yaml`](../../crates/redact-gateway/examples/reversible.yaml) | Memory token map + tokenize |
| [`examples/oidc.yaml`](../../crates/redact-gateway/examples/oidc.yaml) | OIDC resource server |
| [`examples/observability.yaml`](../../crates/redact-gateway/examples/observability.yaml) | OTLP audit + detailed traces |
| [`examples/policy-healthcare.yaml`](../../crates/redact-gateway/examples/policy-healthcare.yaml) | Custom PHI-oriented policy |
