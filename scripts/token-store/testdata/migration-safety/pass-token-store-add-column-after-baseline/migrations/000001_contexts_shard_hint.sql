SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

ALTER TABLE redact_tokens_v1.contexts ADD COLUMN IF NOT EXISTS shard_hint text NOT NULL DEFAULT '';
