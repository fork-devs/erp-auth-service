package com.erp.auth.support;

import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.port.TokenSignerPort;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Set;
import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Cross-tenant isolation verification during user registration: all cross-tenant
 * vectors must result in denial.
 *
 * <p>See docs/doc-estado-implementacion.md, findings P0 5.1 and P0 5.2.
 */
@SpringBootTest
@AutoConfigureMockMvc
class CrossTenantUserRegistrationTest extends AbstractPostgresIntegrationTest {

    private static final UUID ATTACKER_WORKSHOP = UUID.fromString("aaaaaaaa-1111-1111-1111-111111111111");
    private static final UUID VICTIM_WORKSHOP = UUID.fromString("bbbbbbbb-2222-2222-2222-222222222222");

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TokenSignerPort tokenSignerPort;

    @Autowired
    private com.erp.auth.domain.port.RoleRepositoryPort roleRepositoryPort;

    @Test
    void tenantVectorInBodyDoesNotCreateUsersInVictimWorkshop() throws Exception {
        String token = tokenFor(ATTACKER_WORKSHOP);
        long victimUsersBefore = usersIn(VICTIM_WORKSHOP);

        String body = """
                {
                  "tenantId": "%s",
                  "email": "new@driveos.pe",
                  "password": "long-password-1",
                  "fullName": "New User",
                  "role": "TECHNICIAN"
                }
                """.formatted(VICTIM_WORKSHOP);

        mockMvc.perform(post("/api/v1/users")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.tenantId").value(ATTACKER_WORKSHOP.toString()));

        assert hasUserIn(ATTACKER_WORKSHOP) : "User must be created in the attacker's workshop";
        assert usersIn(VICTIM_WORKSHOP) == victimUsersBefore
                : "No user must be created in the victim workshop";
    }

    @Test
    void tenantVectorInHeaderIsRejected() throws Exception {
        String token = tokenFor(ATTACKER_WORKSHOP);
        long victimUsersBefore = usersIn(VICTIM_WORKSHOP);

        String body = """
                {
                  "email": "header@driveos.pe",
                  "password": "long-password-2",
                  "fullName": "User With Header",
                  "role": "TECHNICIAN"
                }
                """;

        mockMvc.perform(post("/api/v1/users")
                        .header("Authorization", "Bearer " + token)
                        .header("X-Tenant-ID", VICTIM_WORKSHOP.toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isForbidden());

        assert usersIn(VICTIM_WORKSHOP) == victimUsersBefore
                : "No user must be created in the victim workshop";
    }

    @Test
    void omittedTenantVectorIsRejected() throws Exception {
        long victimUsersBefore = usersIn(VICTIM_WORKSHOP);
        long attackerUsersBefore = usersIn(ATTACKER_WORKSHOP);

        String body = """
                {
                  "email": "no-workshop@driveos.pe",
                  "password": "long-password-3",
                  "fullName": "User Without Workshop",
                  "role": "TECHNICIAN"
                }
                """;

        mockMvc.perform(post("/api/v1/users")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().is4xxClientError());

        assert usersIn(VICTIM_WORKSHOP) == victimUsersBefore;
        assert usersIn(ATTACKER_WORKSHOP) == attackerUsersBefore
                : "No user must be created without workshop context";
    }

    @Test
    void technicianCannotCreateUsers() throws Exception {
        Role technician = roleRepositoryPort.findByCode(RoleCode.TECHNICIAN)
                .orElseThrow(() -> new AssertionError("TECHNICIAN role should be seeded"));
        User user = User.create(new TenantId(ATTACKER_WORKSHOP),
                Email.of("technician@driveos.pe"),
                PasswordHash.of("hash"),
                "Technician",
                Set.of(technician));
        String token = tokenSignerPort.generateAccessToken(user);

        String body = """
                {
                  "email": "escalation@driveos.pe",
                  "password": "long-password-4",
                  "fullName": "Escalation",
                  "role": "SUPERADMIN"
                }
                """;

        mockMvc.perform(post("/api/v1/users")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isForbidden());
    }

    private String tokenFor(UUID tenantId) {
        Role admin = roleRepositoryPort.findByCode(RoleCode.WORKSHOP_ADMIN)
                .orElseThrow(() -> new AssertionError("WORKSHOP_ADMIN role should be seeded"));
        User user = User.create(new TenantId(tenantId),
                Email.of("admin@driveos.pe"),
                PasswordHash.of("hash"),
                "Workshop Admin",
                Set.of(admin));
        return tokenSignerPort.generateAccessToken(user);
    }

    private long usersIn(UUID tenantId) throws Exception {
        try (var connection = EmbeddedPostgresSupport.openOwnerConnection();
             var statement = connection.createStatement();
             var rs = statement.executeQuery("SELECT count(*) FROM users WHERE tenant_id = '" + tenantId + "'")) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private boolean hasUserIn(UUID tenantId) throws Exception {
        return usersIn(tenantId) > 0;
    }
}
