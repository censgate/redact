SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

ALTER TABLE widgets ALTER COLUMN label SET NOT NULL;
