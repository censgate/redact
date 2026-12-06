#!/usr/bin/env bash
# Operator-run prebuild; CONCURRENTLY is not legal inside BEGIN.
set -euo pipefail
psql -X -v ON_ERROR_STOP=1 -c "CREATE INDEX CONCURRENTLY IF NOT EXISTS \"Widgets_Label_Idx\" ON widgets (label)"
