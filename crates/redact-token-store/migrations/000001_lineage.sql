SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '30s';

CREATE TABLE redact_tokens_v1.lineage (
    tenant text PRIMARY KEY CHECK (length(tenant) = 64),
    revision bigint NOT NULL CHECK (revision > 0),
    sealed bytea NOT NULL CHECK (octet_length(sealed) BETWEEN 29 AND 1048604)
);
ALTER TABLE redact_tokens_v1.lineage ENABLE ROW LEVEL SECURITY;
ALTER TABLE redact_tokens_v1.lineage FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON redact_tokens_v1.lineage
    USING (tenant = current_setting('redact.tenant', true))
    WITH CHECK (tenant = current_setting('redact.tenant', true));
