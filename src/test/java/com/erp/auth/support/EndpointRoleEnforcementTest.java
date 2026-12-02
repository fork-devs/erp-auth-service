package com.erp.auth.support;

import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.port.PasswordEncoderPort;
import com.erp.auth.domain.port.RoleRepositoryPort;
import com.erp.auth.domain.port.UnitOfWork;
import com.erp.auth.domain.port.UserRepositoryPort;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import com.erp.auth.infrastructure.persistence.rls.TenantContextScope;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.util.Set;
import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Endpoints declare their required role, and authorization rules are enforced.
 *
 * <p>An endpoint without an explicit role declaration is accessible to any
 * authenticated principal, and potentially to unauthenticated callers. Explicit
 * declaration ensures that the contract is visible and omissions are caught.
 */
@SpringBootTest
class EndpointRoleEnforcementTest extends AbstractPostgresIntegrationTest {

    private static final UUID WORKSHOP_ID = UUID.fromString("11112222-3333-4444-5555-666677778888");

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private UserRepositoryPort userRepositoryPort;

    @Autowired
    private RoleRepositoryPort roleRepositoryPort;

    @Autowired
    private UnitOfWork unitOfWork;

    @Autowired
    private PasswordEncoderPort passwordEncoderPort;

    @Autowired
    private com.erp.auth.domain.port.TokenSignerPort tokenSignerPort;

    private MockMvc mockMvc;
    private String technicianToken;
    private String adminToken;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context)
                .apply(org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers
                        .springSecurity())
                .build();
        // Email must be unique per tenant, so each test generates a unique one
        // against the shared database.
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        technicianToken = createUser("technician-" + suffix + "@workshop.pe", RoleCode.TECHNICIAN);
        adminToken = createUser("admin-" + suffix + "@workshop.pe", RoleCode.WORKSHOP_ADMIN);
    }

    @Test
    @DisplayName("TECHNICIAN receives 403 when invoking user registration")
    void technicianReceives403WhenInvokingUserRegistration() throws Exception {
        mockMvc.perform(post("/api/v1/users")
                        .header("Authorization", "Bearer " + technicianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registrationBody()))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("WORKSHOP_ADMIN executes user registration")
    void workshopAdminExecutesUserRegistration() throws Exception {
        mockMvc.perform(post("/api/v1/users")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registrationBody()))
                .andExpect(status().isCreated());
    }

    private String registrationBody() {
        return """
                {
                  "email": "new-%s@workshop.pe",
                  "password": "LongPassword1!",
                  "fullName": "New User",
                  "role": "TECHNICIAN"
                }
                """.formatted(UUID.randomUUID().toString().substring(0, 8));
    }

    private String createUser(String email, RoleCode role) {
        Role catalogRole = roleRepositoryPort.findByCode(role)
                .orElseThrow(() -> new AssertionError("Role " + role + " should be seeded"));
        User user = User.create(
                new TenantId(WORKSHOP_ID),
                Email.of(email),
                PasswordHash.of(passwordEncoderPort.encode("LongPassword1!")),
                "User",
                Set.of(catalogRole));

        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            unitOfWork.runInTransaction(() -> userRepositoryPort.save(user));
        }
        return tokenSignerPort.generateAccessToken(user);
    }
}
