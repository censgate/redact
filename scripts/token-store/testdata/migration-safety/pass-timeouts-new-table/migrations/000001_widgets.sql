-- New tables are empty: NOT NULL columns and plain indexes are safe.
SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

CREATE TABLE IF NOT EXISTS widgets (
    id text PRIMARY KEY,
    tenant_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX widgets_tenant_idx ON widgets (tenant_id);
ALTER TABLE widgets ADD COLUMN state text NOT NULL;
