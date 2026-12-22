# Stream Redact records to local NATS

Use a dedicated, empty NATS server with JetStream enabled. In one terminal:

```sh
nats-server -js -a 127.0.0.1 -p 14222 -sd "$(mktemp -d)"
```

From the repository root in another terminal:

```sh
OTEL_SDK_DISABLED=true cargo run -p redact-gateway --example jetstream
```

The [example](../../crates/redact-gateway/examples/jetstream.rs) sends a synthetic
`POST /v1/redact` through the in-process gateway, reads the CBOR decision from
an in-memory stream, prints it and removes the stream. Expect `action: redact`
and `outcome: blocked`. No model provider, database or hosted service is needed.
Stop NATS with Ctrl-C. Never expose this unauthenticated server to the network.

## Provisioning

For a running gateway, create a stream covering `ledger.default.redact.request.processed`
on your own server first. The local `default` tenant uses:

```yaml
audit:
  export: ledger
  ledger:
    url: nats://127.0.0.1:14222
    tenants: [default]
```

Indexed storage and explicit tenant mappings require this export. Match each
tenant to its authenticated identity and stream subject. For multiple tenants,
set `auth.tenant_key_files` to a map of tenant names to files containing one
API key per line, instead of shared keys. Grant the publisher access to its
tenant subjects and subscribe permission on `_INBOX.producer.redact.>` for replies.

With OIDC and an explicit `tenant_claim`, set `tenants_from_token: true` instead
of listing tenants. Every tenant the issuer names is then admitted without a
restart, so use it only when the issuer signs that claim for real tenants alone.
Each tenant still gets its own delivery queue and at most a quarter of the
privacy capacity. A claim that is not a single subject token is refused with
403. The broker still decides which tenants the publisher may write for: until it
grants one, that tenant's records are dropped and counted.

For remote NATS use `tls://`, a user seed in `nkey_file` and, if needed,
`ca_file`. Use the standard NATS `INFO`-then-TLS handshake. The publisher
reconnects only to the configured endpoint, with randomized exponential backoff
capped at one second. Keep credentials out of YAML.

A publish permission denial leaves other tenants' acknowledgements in flight.
The broker names the denied subject, not a message ID. If several messages
share that subject, each waits for its own acknowledgement or timeout.
Delivery is best effort. Monitor `redact.gateway.audit.records_acknowledged`
and `redact.gateway.audit.records_dropped`;
neither HTTP success nor a broker acknowledgement proves completeness.

## Redact CBOR

Each message is one deterministic CBOR map, at most 16 KiB. Compare the
[minimal](../../crates/redact-gateway/testvectors/minimal.cbor.hex) and
[full](../../crates/redact-gateway/testvectors/full.cbor.hex) synthetic vectors
after hex decoding. The record schema version is independent of the transport.

| Field | Encoding |
|---|---|
| `specversion`, `source`, `type` | `censgate.ledger/v1`, `redact`, `redact.request.processed` |
| `id`, `tenant`, `time` | UUID text, authenticated tenant token, positive integer Unix nanoseconds |
| `attrs.action`, `attrs.outcome` | Matched route without `/v1/`, slashes replaced by dots; decision string, each at most 32 bytes |
| `attrs.redactions` | Unsigned count of request rewrites only, not response rewrites, detections, or tokens restored |
| `attrs.entity_types`, `attrs.provider_status` | Optional nonempty array of up to 64 type names (1–64 bytes each) found in the request only; optional unsigned provider HTTP status |
| `trace_id` | Optional nonzero 32-hex-digit trace ID |
| `digests["sha256:request"]` | Optional 32-byte SHA-256 byte string of the serialized redacted chat request |
