#!/usr/bin/env bash
# Operator-run prebuild. A partitioned parent cannot be built CONCURRENTLY, so
# build each partition; the migration's CREATE INDEX on the parent attaches them.
set -euo pipefail
for i in 0 1; do
    psql -X -v ON_ERROR_STOP=1 -c "CREATE INDEX CONCURRENTLY IF NOT EXISTS \"entries_token_idx_p$i\" ON redact_tokens_v1.entries_p$i (token, tenant, context)"
done
