package com.erp.auth.support;

import com.erp.auth.application.dto.command.RegisterUserCommand;
import com.erp.auth.application.service.RegisterUserService;
import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.port.RoleRepositoryPort;
import com.erp.auth.domain.port.UserRepositoryPort;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import com.erp.auth.infrastructure.persistence.rls.TenantContextScope;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies that user account identity and email uniqueness are scoped per tenant.
 *
 * <p>See docs/doc-estado-implementacion.md, finding P1 6.22.
 */
class EmailUniquenessPerTenantTest extends AbstractPostgresIntegrationTest {

    private static final UUID WORKSHOP_A = UUID.fromString("bbbb1111-2222-3333-4444-555555555555");
    private static final UUID WORKSHOP_B = UUID.fromString("cccc1111-2222-3333-4444-555555555555");

    @Autowired
    private UserRepositoryPort userRepositoryPort;

    @Autowired
    private RoleRepositoryPort roleRepositoryPort;

    @Autowired
    private com.erp.auth.domain.port.UnitOfWork unitOfWork;

    @Test
    @DisplayName("Same email can be registered in two different workshops")
    void sameEmailCanBeRegisteredInTwoWorkshops() {
        String email = "shared-" + UUID.randomUUID() + "@workshop.pe";

        createUser(email, WORKSHOP_A);
        createUser(email, WORKSHOP_B);

        assertEquals(2, usersWithEmail(email).size(),
                "The same email may exist in two different workshops");
    }

    @Test
    @DisplayName("Within the same workshop, a duplicate email is rejected")
    void withinSameWorkshopDuplicateEmailIsRejected() {
        String email = "duplicate-" + UUID.randomUUID() + "@workshop.pe";
        createUser(email, WORKSHOP_A);

        assertThrows(RuntimeException.class, () -> createUser(email, WORKSHOP_A),
                "Two accounts with the same email in the same workshop cannot exist");
    }

    @Test
    @DisplayName("Unique index is per workshop, not global")
    void uniqueIndexIsPerWorkshop() throws Exception {
        try (var connection = EmbeddedPostgresSupport.openOwnerConnection();
             var statement = connection.createStatement();
             var rs = statement.executeQuery(
                     "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                     + "WHERE n.nspname = 'public' AND c.relname = 'uk_users_tenant_email'")) {
            rs.next();
            assertEquals(1, rs.getInt(1), "Per-workshop unique index must exist");
        }

        try (var connection = EmbeddedPostgresSupport.openOwnerConnection();
             var statement = connection.createStatement();
             var rs = statement.executeQuery(
                     "SELECT count(*) FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid "
                     + "WHERE t.relname = 'users' AND c.contype = 'u' AND c.conname = 'users_email_key'")) {
            rs.next();
            assertEquals(0, rs.getInt(1), "Global email uniqueness constraint must have been dropped");
        }
    }

    @Test
    @DisplayName("Registration response does not distinguish an email existing in another workshop")
    void responseDoesNotDistinguishEmailFromAnotherWorkshop() {
        RegisterUserService service = registrationService();
        String email = "other-" + UUID.randomUUID() + "@workshop.pe";

        // Email exists in another workshop tenant.
        createUser(email, WORKSHOP_B);

        // In caller's own workshop, email is available: registration succeeds without leaking cross-tenant existence.
        assertDoesNotThrow(() -> {
            try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_A)) {
                service.register(new RegisterUserCommand(
                        new TenantId(WORKSHOP_A),
                        email,
                        "LongPassword1!",
                        "User",
                        java.util.EnumSet.of(RoleCode.TECHNICIAN),
                        RoleCode.WORKSHOP_ADMIN));
            }
        }, "An available email in this workshop must be registerable even if it exists in another");
    }

    private RegisterUserService registrationService() {
        return new RegisterUserService(
                userRepositoryPort,
                roleRepositoryPort,
                new com.erp.auth.infrastructure.security.crypto.BCryptPasswordEncoderAdapter(12),
                new com.erp.auth.domain.model.PasswordPolicy(14),
                unitOfWork);
    }

    private void createUser(String email, UUID workshopId) {
        Role advisor = roleRepositoryPort.findByCode(RoleCode.SERVICE_ADVISOR)
                .orElseThrow(() -> new AssertionError("SERVICE_ADVISOR role should be seeded"));
        User user = User.create(
                new TenantId(workshopId),
                Email.of(email),
                PasswordHash.of("$2a$12$hash"),
                "User",
                Set.of(advisor));

        try (TenantContextScope scope = TenantContextScope.forTenant(workshopId)) {
            unitOfWork.runInTransaction(() -> userRepositoryPort.save(user));
        }
    }

    private java.util.List<User> usersWithEmail(String email) {
        java.util.List<User> users = new java.util.ArrayList<>();
        for (UUID workshopId : new UUID[]{WORKSHOP_A, WORKSHOP_B}) {
            try (TenantContextScope scope = TenantContextScope.forTenant(workshopId)) {
                userRepositoryPort.findByEmailAndTenantId(Email.of(email), new TenantId(workshopId))
                        .ifPresent(users::add);
            }
        }
        return users;
    }
}
