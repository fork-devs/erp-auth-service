package com.erp.auth.support;

import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.port.UserRepositoryPort;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import com.erp.auth.infrastructure.persistence.rls.TenantContextHolder;
import com.erp.auth.infrastructure.persistence.rls.TenantContextScope;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The Row-Level Security aspect must execute SET LOCAL WITHIN the transaction.
 * Outside a transaction, SET LOCAL has no session scope effect and queries would execute
 * without the tenant isolation filter.
 *
 * <p>The test does NOT manually execute SQL session variables: the aspect itself applies
 * them based on application tenant context. If advice ordering were incorrect,
 * subsequent reads would fail to find matching rows.
 */
class TenantRlsAspectOrderTest extends AbstractPostgresIntegrationTest {

    private static final UUID OWN_TENANT = UUID.fromString("44444444-4444-4444-4444-444444444444");
    private static final UUID OTHER_TENANT = UUID.fromString("55555555-5555-5555-5555-555555555555");

    @Autowired
    private UserRepositoryPort userRepositoryPort;

    @Autowired
    private com.erp.auth.domain.port.RoleRepositoryPort roleRepositoryPort;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @AfterEach
    void tearDown() {
        TenantContextHolder.clear();
    }

    @Test
    void aspectSetsContextWithinTransaction() throws Exception {
        Role advisor = roleRepositoryPort.findByCode(RoleCode.SERVICE_ADVISOR)
                .orElseThrow(() -> new AssertionError("SERVICE_ADVISOR role should be seeded"));

        UUID userId = UUID.randomUUID();
        createUser(advisor.getId(), userId, OWN_TENANT, "order@driveos.pe");

        // Only application tenant context is explicitly set; the aspect sets the SQL session
        // variable, which can only take effect inside the active transaction.
        Optional<?> found = withTenant(OWN_TENANT,
                () -> userRepositoryPort.findByIdAndTenantId(userId, new TenantId(OWN_TENANT)));

        assertTrue(found.isPresent(),
                "User must be visible: the aspect must have set the context inside the transaction");
    }

    @Test
    void rowIsNotVisibleWithOtherTenant() throws Exception {
        Role advisor = roleRepositoryPort.findByCode(RoleCode.SERVICE_ADVISOR)
                .orElseThrow(() -> new AssertionError("SERVICE_ADVISOR role should be seeded"));

        UUID userId = UUID.randomUUID();
        createUser(advisor.getId(), userId, OWN_TENANT, "other@driveos.pe");

        Optional<?> found = withTenant(OTHER_TENANT,
                () -> userRepositoryPort.findByIdAndTenantId(userId, new TenantId(OTHER_TENANT)));

        assertTrue(found.isEmpty(),
                "With another workshop's context the row must not be visible");
    }

    private void createUser(UUID roleId, UUID userId, UUID tenantId, String email) throws Exception {
        try (var connection = EmbeddedPostgresSupport.openOwnerConnection();
             var statement = connection.createStatement()) {
            statement.execute("INSERT INTO users (id, tenant_id, email, password_hash, created_at) VALUES ('"
                    + userId + "', '" + tenantId + "', '" + email + "', 'hash', now())");
            statement.execute("INSERT INTO user_roles (user_id, role_id, tenant_id) VALUES ('"
                    + userId + "', '" + roleId + "', '" + tenantId + "')");
        }
    }

    private <T> T withTenant(UUID tenantId, java.util.function.Supplier<T> operation) {
        try (TenantContextScope scope = TenantContextScope.forTenant(tenantId)) {
            TransactionTemplate template = new TransactionTemplate(transactionManager);
            return template.execute(status -> operation.get());
        }
    }
}
