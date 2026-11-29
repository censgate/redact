SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

-- migration-lint: prebuilt-by scripts/prebuild-entries-token-idx.sh
CREATE INDEX IF NOT EXISTS entries_token_idx ON redact_tokens_v1.entries (token, tenant, context);
