-- migration-lint: prebuilt-by scripts/prebuild-widgets-index.sh
SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

CREATE UNIQUE INDEX IF NOT EXISTS widgets_label_idx ON widgets (label);
