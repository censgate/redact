SET LOCAL lock_timeout = '500ms';
SET LOCAL statement_timeout = '2s';

ALTER TABLE widgets
    ADD COLUMN IF NOT EXISTS archived boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS seen_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN IF NOT EXISTS note text,
    ADD CONSTRAINT widgets_label_len CHECK (char_length(label) < 200) NOT VALID;
