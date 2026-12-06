SET LOCAL lock_timeout = '500ms';
CREATE TABLE widgets (id text PRIMARY KEY, tenant_id text NOT NULL, label text);
