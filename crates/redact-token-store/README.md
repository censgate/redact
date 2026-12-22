# Indexed token storage

Atomic token allocation, selective resolution, permanent retirement and bounded
expiry cleanup are implemented with PostgreSQL and an OpenBao KV v2 reference
adapter. For new deployments use `vault.backend: postgres`. Existing KV users
must follow the separate migration protocol. No configuration switches a live
generation automatically.

Review registry prerequisites, rollout, preflight checks and the irreversible
source-fence rollback boundary before enabling this integration in a live
environment.

Gateway deployments with `vault.indexed` require [JetStream](../../docs/gateway/jetstream.md).
The token store itself does not publish records or depend on the broker.

## Contract and access patterns

`Vault::intern` accepts up to 256 `(entity type, original value)` pairs and commits
atomically. Concurrent replicas reuse the winning identity; retrying after a lost
response preserves it. `resolve` fetches/decrypts distinct requested references,
then preserves input order and duplicates. Foreign, missing and expired references
are absent. No raw-data fallback exists. Crypto input and expanded response bytes
are bounded independently to 1 MiB. Deadlines include crypto and result construction;
content-free tracing spans use the gateway's existing OTel subscriber. Admission
uses a bounded semaphore and returns `Busy` without an unbounded queue.

Scope derives from authenticated tenant, principal and caller context. Gateway
integration preserves the existing subject-bound context derivation, including
a principal-wide context that a consuming application may share across
conversations. Tokens do not authorize reads. A consuming application selects
which values to restore; model, tool and agent data can stay tokenized.

The gateway builds request-local random placeholders, atomically interns only new
values, and replaces placeholders before provider or owner release. Proxy restoration
loads references from the outbound request; standalone restore loads references
from its input. Neither path enumerates a migrated context. Storage failures always
fail closed, even for a profile with `fail_closed: false`. Unknown references stay
unchanged. Legacy aliases preserve existing cross-kind and PERSON-normalization
reuse. Native values use entity-type-scoped equality and UUID-based numeric labels.

Backends receive keyed BLAKE3 equality indexes and AES-256-GCM ciphertext only.
Separate keys derive from a durable root; AAD binds scope, fingerprint, token and
expiry. Traces contain operation/backend/count, never identifiers, values, tokens,
credentials or ciphertext. Retention is absolute: reuse does not extend it.

## PostgreSQL partitioning and horizontal operation

Apply `src/schema.sql`, then every file under `migrations/` in order (see Schema
changes), with a migration role to a dedicated database. Runtime uses
NOSUPERUSER NOBYPASSRLS, owns no tables, receives schema USAGE and
SELECT/INSERT/UPDATE/DELETE on `contexts`, `entries`, `aliases` only, plus SELECT
on `configuration`. Standalone deployments also need SELECT/INSERT/UPDATE on
`lineage` (no DELETE or TRUNCATE). Do not grant child-partition access, schema CREATE or migration
rights. Startup and readiness reject privileged/owner roles, unsafe grants, direct
partition access, disabled/altered RLS and extra policies. Every operation binds scope and
sets the tenant transaction-locally for forced RLS. This defends missing predicates;
it does not authorize a compromised trusted service role.

Privilege validation includes the complete direct/indirect membership closure of
both login and effective identities. A non-inheriting role can still use `SET ROLE`
([PostgreSQL membership semantics](https://www.postgresql.org/docs/16/role-membership.html)).
Every member role is checked for privileged attributes, ownership, schema CREATE,
parent TRUNCATE, child-partition access and configuration writes (including column
grants). CREATEROLE, REPLICATION and the predefined server-file/program roles are
also forbidden; their native capabilities bypass SQL object ACLs
([PostgreSQL predefined roles](https://www.postgresql.org/docs/16/predefined-roles.html)).
The closure conservatively
includes PostgreSQL 16+ `SET FALSE` edges; dedicated runtime identities must not
belong to privileged groups even if an edge currently blocks switching. The query
uses version-stable catalog columns, not PostgreSQL 16-only grant-option fields.

Sixteen hash partitions use tenant/context. Fingerprint/token-leading indexes and
parameterized lateral queries keep point reads independent of context size.
Retirement's scope-leading expression index avoids unrelated tenants in a partition.
Real plans visit one mapping for resolve/reuse in 10,000 entries and eight rows for
a small retirement scope among 512 unrelated contexts.

`ShardedPostgres` routes 256 immutable virtual buckets to independent bounded pools.
Service replicas share the root key and explicit map; adding replicas requires no
storage rewrite. Startup validates an operator-installed key/routing commitment
and logical shard ID on each database. Wrong keys/maps/IDs or absent configuration
fail closed. A two-database test verifies replica routing, cross-shard absence and
that one unavailable pool does not reroute requests into another namespace.
Readiness probes every configured shard, even one with no current bucket ownership.
The gateway's `check-token-store` command validates candidate configuration and
dependencies without migrating or creating contexts; it cannot prove writer drain.
This is functional isolation evidence, not a linear-throughput claim. Online
rebalance, automatic database failover and replica reads are not implemented.

## Schema changes

`src/schema.sql` is the frozen v1 baseline. Never edit, rename or delete it, or a
merged migration; fix mistakes with a new one. Each change is a new
`migrations/NNNNNN_snake_case.sql` with the next number, applied after the baseline
with `psql --single-transaction -v ON_ERROR_STOP=1 -f <file>`. First run every
script the file names in `-- migration-lint: prebuilt-by <script>` to completion;
otherwise the migration builds the index inline and blocks writes. The
`Token store backends / migration-safety` CI job blocks merge when:

- the number is already used on, or does not sort after the newest file on, the
  live base branch (refetched on every run, so a rerun fails once a competing
  number lands) (`scripts/token-store/check-migrations-immutable.sh`);
- a new file breaks a lock rule (`scripts/token-store/check-migration-safety.py`):
  `SET LOCAL lock_timeout` and `statement_timeout` (non-zero) first (MIG001/002);
  indexes on existing tables prebuilt `CONCURRENTLY` by a script named in
  `-- migration-lint: prebuilt-by <script>`, never inline (MIG003/004). The
  token-store tables are hash-partitioned and a parent cannot be built
  concurrently, so the script builds `<index>_<partition>` on each partition and
  the migration's `CREATE INDEX IF NOT EXISTS <index>` on the parent attaches them;
  `SET NOT NULL` only after an earlier validated `CHECK (col IS NOT NULL) NOT VALID`
  (MIG005); `ADD COLUMN ... NOT NULL` only with a constant default (MIG006/007).

Run both with `--self-test` after changing them; the pass and fail fixtures live in
`scripts/token-store/testdata/migration-safety/`.

## Standalone PostgreSQL

Use fresh databases, `vault.backend: postgres`, `vault.indexed`, authentication,
a shared 32-byte base64 DEK, positive `ttl_secs` and [JetStream](../../docs/gateway/jetstream.md).
Omit `legacy_writers_drained`. No KV service is needed.

The [single-shard deployment](../../deploy/kubernetes/postgres/) uses a
`redact-runtime` Secret provisioned by an operator such as External Secrets
Operator and a `redact-postgres` ConfigMap containing `gateway.yaml`. Set the
release image and broker DNS name. Use
`mesh_mtls: true` only where the network enforces mutual TLS for service
traffic, including NATS. Otherwise use [native TLS](../../docs/gateway/jetstream.md).
Supply `api-keys`, `dek`, `database-url`, `ca.crt` and `user.seed` at startup
and restart replicas after credential changes. Shared keys represent one
tenant; use tenant key files and matching stream subjects for multiple tenants.
The Secret must include `ca.crt` even with `mesh_mtls: true`. It verifies
PostgreSQL, not NATS. Set `sslmode=verify-full&sslrootcert=/run/redact/ca.crt`
in the `database-url` query string.

1. Apply the baseline and numbered migrations as described above, including
   `000001_lineage.sql`. Grant only the runtime permissions listed above.
2. For each replica provide the same ordered logical `shard_ids` and 256-entry
   `ownership` map. Each value indexes `shard_ids`. Provide the corresponding
   URLs through `connection_env`, not through the configuration document.
   Remote connections require `sslmode=verify-full` with a trusted CA and the
   matching DNS name. Only literal loopback addresses allow insecure local tests.
3. Compute the non-secret generation commitment offline. For the single-shard
   example, with `TOKEN_STORE_ROOT_KEY_FILE` pointing to the base64 DEK file:

   ```sh
   python3 -c 'import json; print(json.dumps([["primary"], [0]*256]))' | \
     cargo run --quiet -p redact-token-store --example configuration -- --greenfield
   ```

   For multiple shards supply `[shard_ids, ownership]` as JSON instead. The
   gateway image can do the same from `gateway.yaml` and its sealing key, without
   connecting to anything. `redact-gateway --config gateway.yaml
   token-store-commitment` prints one `{"shard_id":…,"commitment":…}` line per
   shard, or writes them to a file with `--output`. As the
   migration role, insert the result and each database's own logical ID once:

   ```sql
   INSERT INTO redact_tokens_v1.configuration (singleton,commitment,shard_id)
   VALUES (true, :'commitment', :'shard_id');
   ```

4. Run `redact-gateway --config gateway.yaml check-token-store` with runtime
   credentials before serving. Startup and readiness check every shard's
   configuration, forced RLS, policy and grants. Verify broker access separately.
   No request populates a missing generation or falls back to KV or memory.

### Transaction pooling

Use a maintained PgBouncer release with protocol-level prepared statement
tracking (introduced in 1.21). Set `pool_mode = transaction` and explicitly
set `max_prepared_statements = 200` (nonzero required). SQLx uses named
statements even with its cache disabled. The gateway omits `extra_float_digits`
at startup; no `ignore_startup_parameters` exception is needed. Tenant scope
is transaction-local. Budget up to 16 client connections per replica per shard.

Use `sslmode=verify-full&sslrootcert=/run/redact/ca.crt` on the runtime URL
with the pooler's certificate name. Set `client_tls_sslmode = require` with
the pooler's certificate and key, and `server_tls_sslmode = verify-full` with
`server_tls_ca_file` and the database's certificate name. Run schema changes
directly against the database, not through the transaction pool.

### Retention and recovery

Credential lineage is encrypted and tenant-scoped (1 MiB per graph). Erase
and verify follow up to 32 predecessors. Rotation never grants restore rights.

Keep lineage for as long as predecessor contexts must remain discoverable.
Expiry clears token ciphertext, not credential edges or identity reservations.
Schedule `maintain-token-store` with an authorized, subject-bound inventory and
durable cursor. Rehearse coordinated point-in-time recovery across shards with
the original DEK, map, graph, configuration, aliases, reservations and retirement
fences. Replay later erasures and rotations before reopening traffic. A valid
old snapshot alone cannot prove freshness. Roll back only to a binary supporting
the same generation. **Never rewrite a commitment to switch modes.** There is no
automatic export of an existing KV graph into a standalone generation.

## Migration protocol

Configuration is startup-only under `vault.indexed`:

- `shard_ids`: ordered stable logical names.
- `connection_env`: matching environment-variable names holding runtime URLs.
- `ownership`: exactly 256 shard indices, immutable across replicas.
- `legacy_writers_drained`: explicit operator acknowledgement of the barrier below.

Only this mode requires a `vault_kv2` source and `legacy_writers_drained: true`,
in addition to authentication and the durable existing DEK.
The source keeps renewable Kubernetes authentication and credential lineage.
The indexed backend does not replace the predecessor graph; erasure still walks it.

1. Upgrade legacy writers to the freeze-aware code, then drain
   all old binaries and in-flight legacy mutations before enabling indexed traffic.
   Old binaries ignore the new field; a CAS fence cannot protect against them.
   Restrict old credentials as necessary. Never run legacy erase/write routes after
   migration begins. No mixed old/new writer deployment is supported.
2. Apply schema and privileges on every dedicated shard. Compute the configuration
   commitment using `cargo run -p redact-token-store --example configuration` with
   `TOKEN_STORE_ROOT_KEY_FILE` and stdin JSON `[shard_ids, ownership]`. It prints
   only the non-secret commitment. With the migration role, insert one configuration
   row per shard containing `singleton=true`, that commitment and its logical ID.
   Runtime must never insert/update this row. Back up keys and maps securely.
3. On first authorized access, freeze the source with CAS. Validate all available
   historical labels against the current cumulative map, preserving every label,
   exact alias, PERSON alias and original expiry. Import atomically into the target.
   A stable keyed source digest makes retries idempotent despite new encryption nonces.
4. Destroy source ciphertext and older versions, preserving a permanent empty
   frozen record. Persist cleanup progress after bounded version batches. Mark target
   cleanup complete only after destruction succeeds. Timeout/restart retries resume
   the durable checkpoint; normal accesses after completion read no source mappings.
5. Verify authorized restore parity, foreign-scope denial, concurrent reuse, expiry,
   erasure and provider tokenization before considering rollout complete.

Automatic import intentionally rejects pruned/deleted/unreadable history, more than
2,048 source versions, historical label drops/rebinding, conflicting imports and
oversized snapshots (16,384 entries/16 MiB). These require offline identity recovery
from authoritative history/backups. If history was destroyed, the importer cannot
prove identities; do not invent replacements or silently start a fresh namespace.
The task did not inspect production history, so compatibility of actual existing
contexts remains a deployment gate. A new empty context imports an empty frozen
source and still receives the same permanent lifecycle protection.

## Cleanup and recovery

`retire` commits the context write fence before physical PostgreSQL cleanup, then
commits batches of at most 256 entries (eight batches per call). Alias deletion uses
an indexed FK cascade. `Busy` means retry: the fence already prevents reuse/restore.
Erase verification retries cleanup and never reports physical completion merely
because the context is fenced. OpenBao destruction records a durable version cursor;
repeated calls make progress without restarting from version one.

In migration mode erasure uses a separate CAS source fence, not the strict identity-import freeze.
Pruned, destroyed, malformed, rebound or over-limit legacy histories can therefore
be erased without proving safe import. Target retirement commits first; the source
then receives an empty permanent fence using its metadata revision, and all earlier
versions are destroyed in bounded batches. Retries preserve the destruction cursor,
including after restart or a lost fence acknowledgement. Verification of a retired
context finishes source fencing/cleanup before reporting absence. Verification of
an absent target only reads legacy existence and never creates a source record.
Source metadata, write and destruction privileges are still required; failures
remain errors until cleanup can be verified. Tests cover interrupted HTTP erasure,
both target backends and a 2,090-version source requiring multiple cleanup calls.

`Vault::purge_expired` and `IndexedStore::purge_expired` clear expired ciphertext in
bounded batches while retaining fingerprint/token reservations. PostgreSQL uses a
partial expiry index; OpenBao rewrites the bounded document and destroys prior
versions. Retry until zero. An authorized maintenance worker must supply subject-bound
contexts from its inventory; no global tenant-enumerating API or automatic scheduler
is installed here. The gateway's `maintain-token-store` command is that worker: it
purges active standalone or fully imported contexts listed in an operator-supplied inventory,
with a durable cursor, bounded batches/retries and RED telemetry.
Backups, WAL, replicas and storage-level remnants require their
own retention/erasure procedures; row updates are not physical-media zeroization.

On uncertain commit, retry the same operation. On interrupted migration, retain both
fences and retry cleanup; never fall back to legacy writes. On lost root key, stop:
restoration requires the backed-up key. Key rotation and bucket moves require an
explicit offline, fenced migration with restore parity; no automatic key ring or
online mover is provided. Database restore must restore mappings, reservations,
aliases, lineage, tombstones and configuration together. Restoring an older snapshot without
replaying subsequent retirement fences can resurrect data and is prohibited.

## OpenBao reference adapter

OpenBao implements the same atomic contract with KV v2 CAS, eight jittered retries
and a 512-KiB document limit. Its whole-document cost is measured, not hidden by the
contract. Gateway integration tests exercise it through the adapter constructor;
production configuration selects PostgreSQL. The reference adapter accepts a supplied
credential and does not renew it; production use would need renewable authentication
and HTTPS. The legacy migration/lineage client already supports Kubernetes renewal.
Never use harness dev-server credentials outside disposable tests.

## Evidence and release gates

Gateway errors preserve typed storage outcomes: invalid requests return 400,
integrity failures 409, retired identities 410, capacity limits 413, contention or
admission exhaustion 429, and unavailable dependencies 503. Bodies expose only
static error categories. The 256-reference/mapping limit is a terminal response;
the gateway does not partially release a request or retry it as an outage.
Integration tests ensure terminal statuses do not retry or advance legacy shards. OpenBao's
non-CAS HTTP 400 rejection is terminal; HTTP 413 and 429 retain capacity/busy semantics.

Native UUID-u128 numeric labels are not machine-sized counters. Consuming
applications that retain mixed native, legacy and enveloped labels must restore
through the matching context after restart. Application-level routing envelopes
must not change the target's token identity or principal-wide scope.

Contract tests cover concurrency, lost acknowledgements, principal/tenant isolation,
legacy alias preservation, expiry reservations, ciphertext integrity, response/crypto
budgets and deadlines. Real gateway tests migrate an OpenBao source into both targets,
restore through a second replica, race eight requests, protect a foreign principal,
verify provider tokenization and reject rebinding after erasure. See the measured
[storage comparison](../../docs/benchmarks/token-store-20261107.md); proposed production
SLOs, actual traffic traces and availability claims are not measurements.

Remaining operational gates: production history recovery where automatic import
refuses evidence gaps; scheduled expiry maintenance and backup retention; online
rebalance/key rotation/failover; end-to-end production-shaped load/OTel exporter
validation. The draft makes this crate publishable to crates.io and orders its
future publication before `redact-gateway`. An exact-version, non-yanked sparse
index check gates the gateway step and the final release verification includes
this crate. Registry ownership/trusted-publisher setup and the actual release
remain separate operational actions. Local package validation does not publish
anything. No package was published and no live resource or feature flag was changed.

## Reproduce

`cargo fmt --all -- --check`,
`cargo clippy -p redact-token-store -p redact-gateway --all-targets -- -D warnings`,
and `cargo test -p redact-token-store` run dependency-free checks. Real-backend tests
are ignored by default in ordinary Cargo runs, but `.github/workflows/token-store.yml`
runs them on every pull request against actual PostgreSQL and checksum-pinned OpenBao.
The following harness creates disposable local PostgreSQL
and OpenBao instances, two databases, restricted roles and synthetic data:

```sh
TOKEN_STORE_PG_BIN=/path/to/postgresql/bin \
TOKEN_STORE_PG_SHARE=/path/to/postgresql/share \
TOKEN_STORE_BAO_BIN=/path/to/bao \
python3 scripts/token-store/test-local.py
```

For standalone acceptance, omit `TOKEN_STORE_BAO_BIN`, put OpenSSL 3 and
`nats-server` on `PATH` and set `TOKEN_STORE_RUN_GREENFIELD_ACCEPTANCE=1`.
This starts no KV server. It exercises two gateway processes with verified
database TLS, concurrent rotation, restart, isolation, readiness failures,
expiry cleanup, tamper rejection, erasure and JetStream reconciliation.

To test the packaged gateway instead, use Docker, Cargo, Python 3 and OpenSSL 3:

```sh
docker build -f Dockerfile.gateway -t redact-gateway:test .
IMAGE=redact-gateway:test python3 scripts/token-store/test-image.py
```

This uses an isolated Docker network with no KV service. It exercises the
example configuration against transaction-pooled PostgreSQL and NKey-authenticated
JetStream. It does not install or test a service mesh.

For the two-process migration acceptance run, put `nats-server` on `PATH` and set
`TOKEN_STORE_RUN_BETA_ACCEPTANCE=1`. The harness starts a disposable loopback
JetStream server, runs the publisher tests and reconciles the number of HTTP
decisions against published records after graceful shutdown. This tests broker
delivery, not downstream validation or signed inclusion.

For an optional cross-repository mixed-shard client contract, also set
`TOKEN_STORE_PLATFORM_TEST_DIR` to a consuming application's checkout that
provides a compatible client, and put Go 1.26 on `PATH`. The gateway integration
tests start disposable legacy/indexed loopback HTTP routers and run that client
against both backends. CI in this repository runs the backend and HTTP migration
contracts without that extra checkout.

For benchmarks build `cargo build --release -p redact-token-store --example compare`
and add `TOKEN_STORE_RUN_BENCH=1`, `TOKEN_STORE_BENCH_OUTPUT=/tmp/token-store-results`
and `TOKEN_STORE_BAO_JSON_STRINGS=100000` for the documented tuned listener.
The harness uses ephemeral loopback ports and checks child liveness, postmaster PID
and the temporary data directory before setup mutations. `test_harness.py` covers
readiness/identity failures. Do not run the trust-auth disposable cluster on a host
with untrusted local users. No deployed service is contacted.
