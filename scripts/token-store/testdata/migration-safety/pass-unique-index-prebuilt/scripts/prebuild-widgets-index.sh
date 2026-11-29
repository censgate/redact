#!/usr/bin/env bash
# Operator-run prebuild; CONCURRENTLY is not legal inside BEGIN.
set -euo pipefail
psql -X -v ON_ERROR_STOP=1 -c "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS widgets_label_idx ON widgets (label)"
