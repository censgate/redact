#!/usr/bin/env bash
# Builds a different index than the migration declares.
set -euo pipefail
psql -X -v ON_ERROR_STOP=1 -c "CREATE INDEX CONCURRENTLY IF NOT EXISTS widgets_tenant_idx ON widgets (tenant_id)"
