-- Adding the check in the same transaction holds ACCESS EXCLUSIVE through VALIDATE.
SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

ALTER TABLE widgets ADD CONSTRAINT widgets_label_not_null CHECK (label IS NOT NULL) NOT VALID;
ALTER TABLE widgets VALIDATE CONSTRAINT widgets_label_not_null;
ALTER TABLE widgets ALTER COLUMN label SET NOT NULL;
