SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

CREATE INDEX CONCURRENTLY IF NOT EXISTS widgets_label_idx ON widgets (label);
