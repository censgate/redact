SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

ALTER TABLE gadgets ADD CONSTRAINT label_not_null CHECK (label IS NOT NULL) NOT VALID;
ALTER TABLE widgets ADD CONSTRAINT label_not_null CHECK (label IS NOT NULL) NOT VALID;
