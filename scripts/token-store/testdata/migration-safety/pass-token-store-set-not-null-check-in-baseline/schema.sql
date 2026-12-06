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
ALTER TABLE redact_tokens_v1.contexts ADD CONSTRAINT contexts_import_source_nn CHECK (import_source IS NOT NULL) NOT VALID;
