WITH RECURSIVE runtime_roles(oid) AS (
    SELECT oid FROM pg_roles WHERE rolname IN (current_user,session_user)
    UNION
    SELECT m.roleid FROM pg_auth_members m JOIN runtime_roles r ON m.member=r.oid
), target AS (
    SELECT * FROM pg_class WHERE oid='redact_tokens_v1.lineage'::regclass AND relkind='r'
)
SELECT EXISTS (
    SELECT 1 FROM target WHERE relrowsecurity AND relforcerowsecurity
    AND has_table_privilege(oid,'SELECT') AND has_table_privilege(oid,'INSERT')
    AND has_table_privilege(oid,'UPDATE')
    AND NOT EXISTS (SELECT 1 FROM runtime_roles r
        WHERE has_table_privilege(r.oid,target.oid,'DELETE,TRUNCATE'))
    AND (SELECT count(*)=1 AND bool_and(
        polname='tenant_isolation' AND polcmd='*' AND polpermissive AND polroles='{0}'::oid[]
        AND pg_get_expr(polqual,polrelid)='(tenant = current_setting(''redact.tenant''::text, true))'
        AND pg_get_expr(polwithcheck,polrelid)='(tenant = current_setting(''redact.tenant''::text, true))'
    ) FROM pg_policy WHERE polrelid=target.oid)
)
