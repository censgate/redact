CREATE SCHEMA IF NOT EXISTS redact_tokens_v1;
CREATE TABLE IF NOT EXISTS redact_tokens_v1.contexts (
    tenant text NOT NULL, context text NOT NULL, import_source text,
    PRIMARY KEY (tenant, context)
) PARTITION BY HASH (tenant, context);
CREATE TABLE IF NOT EXISTS redact_tokens_v1.entries (
    tenant text NOT NULL, context text NOT NULL, fingerprint text NOT NULL,
    token text NOT NULL, expires_ms bigint NOT NULL,
    PRIMARY KEY (fingerprint, tenant, context)
) PARTITION BY HASH (tenant, context);
DO $$
BEGIN
    FOR i IN 0..1 LOOP
        EXECUTE format('CREATE TABLE IF NOT EXISTS redact_tokens_v1.entries_p%s PARTITION OF redact_tokens_v1.entries FOR VALUES WITH (MODULUS 2, REMAINDER %s)', i, i);
    END LOOP;
END $$;
