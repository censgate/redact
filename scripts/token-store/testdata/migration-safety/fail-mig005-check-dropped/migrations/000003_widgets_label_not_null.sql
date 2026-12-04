SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

ALTER TABLE widgets VALIDATE CONSTRAINT widgets_label_not_null;
ALTER TABLE widgets DROP CONSTRAINT widgets_label_not_null;
ALTER TABLE widgets ALTER COLUMN label SET NOT NULL;
