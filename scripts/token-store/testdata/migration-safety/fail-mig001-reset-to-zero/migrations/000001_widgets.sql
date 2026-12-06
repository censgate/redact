SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';
SET LOCAL lock_timeout = 0;
CREATE TABLE widgets (id text PRIMARY KEY, tenant_id text NOT NULL, label text);
