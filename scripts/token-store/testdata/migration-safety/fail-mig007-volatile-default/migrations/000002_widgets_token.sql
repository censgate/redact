SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

ALTER TABLE widgets ADD COLUMN token uuid NOT NULL DEFAULT gen_random_uuid();
