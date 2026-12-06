#!/usr/bin/env bash
# Fails at runtime: Postgres cannot build a partitioned parent CONCURRENTLY.
set -euo pipefail
psql -X -v ON_ERROR_STOP=1 -c "CREATE INDEX CONCURRENTLY IF NOT EXISTS entries_token_idx ON redact_tokens_v1.entries (token, tenant, context)"
