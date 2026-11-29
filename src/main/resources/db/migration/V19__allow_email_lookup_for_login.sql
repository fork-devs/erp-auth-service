-- Allow unauthenticated login lookup by email when app.tenant_id is not yet set.
-- Writes (INSERT/UPDATE/DELETE) still strictly require app.tenant_id.
DROP POLICY IF EXISTS users_tenant_isolation_policy ON users;

CREATE POLICY users_tenant_isolation_policy ON users
    FOR ALL
    USING (
        tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
        OR (
            nullif(current_setting('app.tenant_id', true), '') IS NULL
            AND LOWER(email) = LOWER(nullif(current_setting('app.lookup_email', true), ''))
        )
    )
    WITH CHECK (
        tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    );
