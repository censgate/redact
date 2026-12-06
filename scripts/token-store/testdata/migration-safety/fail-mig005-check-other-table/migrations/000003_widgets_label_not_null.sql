SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

ALTER TABLE gadgets VALIDATE CONSTRAINT label_not_null;
ALTER TABLE widgets ALTER COLUMN label SET NOT NULL;
