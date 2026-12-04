SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

CREATE INDEX IF NOT EXISTS entries_token_idx ON redact_tokens_v1.entries (token, tenant, context);
