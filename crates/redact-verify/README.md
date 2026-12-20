# redact-verify

Offline verifier for legacy JSON evidence packs and detached, operator-signed control attestations.

Apache-2.0. **No `redact-core` dependency.** Verification runs offline.

```bash
cargo install redact-verify
redact-verify --pack <file> --pubkey <file> [--online] [--format json]
```

## Checks

| Check | Result |
|-------|--------|
| Chain internal consistency | pass / fail |
| Tip signature fields present | pass / fail |
| `body_hash` recomputation | pass / fail |
| `body_signature` | pass / fail (`builder_signed` only) |
| R1 — `events_anchored` | pass / fail |
| R2 — `pack_anchored` | pass / fail / **unproven** + `pack_anchored_reason` |
| `complete_within_range` | true / false |
| `range_covers_tip` | true / false |

Exit: **0** if the first six checks pass, **1** if one fails or R2 is unproven, **2** for malformed input. The two range flags are informational. This legacy JSON format is distinct from Redact CBOR.

The legacy pack report evaluates the supplied pack and receipts with local checks. A passing result is not a compliance finding and does not establish ledger-wide completeness. `attestation.status` is a hint. `pack_anchored` is computed. Stripped attestation is `unproven` (`r2_stripped`), never pass.

Trust behavior in the legacy verifier is limited: `src/trust.rs` recognizes an anchor key ID but has no production public-key anchor, and its EUTL qualification check always returns false. The `trust/eutl-2026-08-15/` directory name is a snapshot label, not proof that this verifier validates a production trust list. Pack-supplied keys cannot establish qualification.

`--online` is accepted and unused. It does not dial the network and is never required for a pass.

## Detached control attestations

The `attestation` subcommand is independent of the legacy `--pack` mode:

```bash
redact-verify attestation \
  --manifest control-manifest.json \
  --signature control-manifest.sig \
  --pubkey operator.hex \
  --evidence-dir ./evidence \
  --format json
```

The public key is a 32-byte Ed25519 key pinned out of band by the verifier operator; it is not read from the manifest. The signature file contains a 64-byte Ed25519 signature encoded as 128 hexadecimal characters (optional trailing whitespace is ignored). The signature covers the exact manifest file bytes, including whitespace and line endings. Verification uses Ed25519 `verify_strict`.

### Manifest schema

The JSON object has exactly these fields; unknown fields are rejected:

```json
{
  "format": "redact-control-attestation-v1",
  "tenant_id": "tenant-123",
  "reporting_window": {"start": "2026-01-01", "end": "2026-12-31"},
  "controls": [
    {"framework": "GDPR", "control_id": "Art. 5(2)", "result": "effective", "exceptions": []},
    {"framework": "CCPA", "control_id": "operator-defined-ccpa-1", "result": "not_assessed", "exceptions": ["Evidence review pending"]},
    {"framework": "SOC_2_TYPE_2", "control_id": "CC6.1", "result": "effective", "exceptions": []},
    {"framework": "HIPAA", "control_id": "164.312(a)(1)", "result": "effective", "exceptions": []},
    {"framework": "EU_AI_ACT", "control_id": "operator-defined-eu-ai-1", "result": "effective", "exceptions": []},
    {"framework": "NIST_AI_RMF", "control_id": "operator-defined-nist-ai-1", "result": "effective", "exceptions": []},
    {"framework": "ISO_42001", "control_id": "operator-defined-iso-ai-1", "result": "effective", "exceptions": []},
    {"framework": "SEC_REG_S_P", "control_id": "incident_response", "result": "effective", "exceptions": []},
    {"framework": "SEC_REG_S_P", "control_id": "vendor_oversight", "result": "effective", "exceptions": []},
    {"framework": "SEC_FY2027_EVIDENCE", "control_id": "operator-defined-evidence-1", "result": "effective", "exceptions": []}
  ],
  "evidence": [
    {"file": "redact-records.cbor", "sha256": "<64 hex characters>", "role": "redact_records"},
    {"file": "control-review.pdf", "sha256": "<64 hex characters>", "role": "supporting"}
  ]
}
```

Choose only applicable controls (1–256 distinct framework/control pairs). Framework labels are 1–64 ASCII uppercase letters, digits or underscores, not a claim of satisfying a control. `SEC_REG_S_P` or `SEC_FY2027_EVIDENCE` requires both `SEC_REG_S_P` IDs `incident_response` and `vendor_oversight`. Results must be `effective`, `ineffective`, `not_assessed`, or `not_applicable`; `exceptions` is a required array of strings. Dates are ordered calendar dates in `YYYY-MM-DD` form.

`tenant_id` starts with a lowercase ASCII letter or digit followed by up to 63 lowercase ASCII letters, digits, `_` or `-`. At least one `redact_records` file is required. Include `supporting` files for reviews and exceptions, such as incident timelines and vendor assessments. Independently check their tenant, scope, dates and gaps.

Evidence is resolved only as a basename beneath `--evidence-dir`. Names must be at most 128 bytes and use ASCII letters, digits, `.`, `_`, or `-`; they cannot begin with `.`, contain separators, or refer to a symlink, and each named item must be a regular file. Limits: 1 MiB manifest, 4 KiB signature and public key files, 128 evidence files, 16 MiB per file, 64 MiB combined evidence, 128-byte control IDs, 64 exceptions per control, and 1,024 bytes per exception. SHA-256 values are 64 hexadecimal characters.

Exit: **0** if the signature and every evidence hash match, **1** if the signature or a hash does not match, **2** for malformed input, invalid schema, or unsafe/missing evidence. A successful result proves only that the pinned operator signed these exact manifest bytes and that the named local files match their declared hashes. Control results remain operator assertions. It does not determine compliance or prove that records are included in a ledger.

### Offline signing example

Keep the private key on the offline operator workstation. Generate a key once, publish/pin its raw public-key hex out of band, compute each evidence hash, then sign the final manifest bytes:

```bash
openssl genpkey -algorithm ED25519 -out operator-private.pem
openssl pkey -in operator-private.pem -pubout -outform DER | tail -c 32 | xxd -p -c 64 > operator.hex
sha256sum evidence/redact-records.cbor evidence/control-review.pdf
openssl pkeyutl -sign -rawin -inkey operator-private.pem \
  -in control-manifest.json -out control-manifest.sig.bin
xxd -p -c 256 control-manifest.sig.bin > control-manifest.sig
```

Do not edit or reserialize the manifest after signing. Copy only the public-key hex, manifest, detached signature, and evidence files to the offline verification host; never copy the private key into an evidence bundle.
