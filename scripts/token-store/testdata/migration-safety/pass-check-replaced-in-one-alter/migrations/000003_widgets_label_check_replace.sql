SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

ALTER TABLE widgets ADD CONSTRAINT widgets_label_not_null CHECK (label IS NOT NULL) NOT VALID, DROP CONSTRAINT widgets_label_not_null;
