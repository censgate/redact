SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';
CREATE TABLE widgets (id text PRIMARY KEY, tenant_id text NOT NULL, label text);
RESET statement_timeout;
