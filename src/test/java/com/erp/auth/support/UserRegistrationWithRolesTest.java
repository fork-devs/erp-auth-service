package com.erp.auth.support;

import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.port.UserRepositoryPort;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies that registering a user with roles persists correctly against real PostgreSQL.
 *
 * <p>With previous entity mappings, the {@code user_roles} table was mapped using a
 * two-column {@code @JoinTable}, causing the {@code tenant_id} column to be omitted
 * and violating NOT NULL constraints.
 *
 * <p>Writes execute with the tenant context configured, matching Row-Level Security
 * production behavior where missing tenant context fails closed on writes.
 */
class UserRegistrationWithRolesTest extends AbstractPostgresIntegrationTest {

    private static final UUID TENANT_ID = UUID.fromString("33333333-3333-3333-3333-333333333333");

    @Autowired
    private UserRepositoryPort userRepositoryPort;

    @Autowired
    private com.erp.auth.domain.port.RoleRepositoryPort roleRepositoryPort;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Autowired
    private org.springframework.jdbc.core.JdbcTemplate jdbcTemplate;

    @Test
    void joinTableRowContainsCorrectTenant() throws Exception {
        Role advisor = roleRepositoryPort.findByCode(RoleCode.SERVICE_ADVISOR)
                .orElseThrow(() -> new AssertionError("SERVICE_ADVISOR role should be seeded"));

        UUID emailSuffix = UUID.randomUUID();
        User saved = withTenantContext(() -> userRepositoryPort.save(User.create(
                new TenantId(TENANT_ID),
                Email.of("technician-" + emailSuffix + "@driveos.pe"),
                PasswordHash.of("test-hash"),
                "Juan Perez",
                Set.of(advisor))));

        // The join table maintains its own tenant_id, which cannot be represented
        // with a two-column @JoinTable. Without it, INSERT violates NOT NULL constraints.
        //
        // Reading is performed with the owner connection: the application role is
        // subject to the isolation policy, and without the tenant context the row
        // would not be visible.
        try (var connection = EmbeddedPostgresSupport.openOwnerConnection();
             var statement = connection.createStatement();
             var rs = statement.executeQuery(
                     "SELECT count(*) FROM user_roles WHERE user_id = '" + saved.getId()
                             + "' AND tenant_id = '" + TENANT_ID + "'")) {
            rs.next();
            assertEquals(1, rs.getInt(1),
                    "Join table row must carry the user's tenant");
        }
    }

    @Test
    void registeringUserWithRolesPersistsAssignment() {
        Role advisor = roleRepositoryPort.findByCode(RoleCode.SERVICE_ADVISOR)
                .orElseThrow(() -> new AssertionError("SERVICE_ADVISOR role should be seeded"));

        User saved = withTenantContext(() -> userRepositoryPort.save(User.create(
                new TenantId(TENANT_ID),
                Email.of("technician@driveos.pe"),
                PasswordHash.of("test-hash"),
                "Juan Perez",
                Set.of(advisor))));

        assertNotNull(saved.getId());
        assertEquals(1, saved.getRoles().size(), "User must have one assigned role");
        assertEquals(RoleCode.SERVICE_ADVISOR, saved.getRoles().iterator().next().getCode());
        assertEquals(TENANT_ID, saved.getTenantId().value());
    }

    @Test
    void writeIsRejectedWithoutTenantContext() {
        Role advisor = roleRepositoryPort.findByCode(RoleCode.SERVICE_ADVISOR)
                .orElseThrow(() -> new AssertionError("SERVICE_ADVISOR role should be seeded"));

        User user = User.create(
                new TenantId(TENANT_ID),
                Email.of("technician3@driveos.pe"),
                PasswordHash.of("test-hash"),
                "Carlos Ruiz",
                Set.of(advisor));

        org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class,
                () -> userRepositoryPort.save(user),
                "Without tenant context the write must be rejected");
    }

    @Test
    void roleAssignmentRemainsLinkedToUserTenant() throws Exception {
        Role advisor = roleRepositoryPort.findByCode(RoleCode.SERVICE_ADVISOR)
                .orElseThrow(() -> new AssertionError("SERVICE_ADVISOR role should be seeded"));

        User user = User.create(
                new TenantId(TENANT_ID),
                Email.of("technician2@driveos.pe"),
                PasswordHash.of("test-hash"),
                "Maria Lopez",
                Set.of(advisor));

        withTenantContext(() -> userRepositoryPort.save(user));

        try (var connection = EmbeddedPostgresSupport.openOwnerConnection();
             var statement = connection.createStatement();
             var rs = statement.executeQuery(
                     "SELECT tenant_id, role_id FROM user_roles WHERE user_id = '" + user.getId() + "'")) {
            assertTrue(rs.next(), "A role assignment must exist for the user");
            assertEquals(TENANT_ID, rs.getObject("tenant_id", UUID.class),
                    "Role assignment must carry the user's tenant");
            assertEquals(advisor.getId(), rs.getObject("role_id", UUID.class),
                    "Role assignment must carry the correct role");
        }
    }

    /**
     * Tenant context is established matching production flow: the context scope
     * sets the session variable consumed by the Row-Level Security aspect.
     */
    private <T> T withTenantContext(java.util.function.Supplier<T> operation) {
        try (var scope = com.erp.auth.infrastructure.persistence.rls.TenantContextScope.forTenant(TENANT_ID)) {
            TransactionTemplate template = new TransactionTemplate(transactionManager);
            return template.execute(status -> {
                jdbcTemplate.execute("SET LOCAL app.tenant_id = '" + TENANT_ID + "'");
                return operation.get();
            });
        }
    }
}
