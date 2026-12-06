-- Session-level SET leaks onto the pooled connection after commit.
SET lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';
CREATE TABLE widgets (id text PRIMARY KEY, tenant_id text NOT NULL, label text);
