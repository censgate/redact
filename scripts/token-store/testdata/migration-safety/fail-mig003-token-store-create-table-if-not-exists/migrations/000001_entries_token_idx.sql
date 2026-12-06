SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

CREATE TABLE IF NOT EXISTS redact_tokens_v1.entries (tenant text NOT NULL, context text NOT NULL, fingerprint text NOT NULL, token text NOT NULL, expires_ms bigint NOT NULL, PRIMARY KEY (fingerprint, tenant, context)) PARTITION BY HASH (tenant, context);
CREATE INDEX IF NOT EXISTS entries_token_idx ON redact_tokens_v1.entries (token, tenant, context);
