package com.erp.auth.support;

import com.erp.auth.application.service.AccessTokenRevocationService;
import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.TokenIdentity;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.port.RevokedTokenRepositoryPort;
import com.erp.auth.domain.port.TokenSignerPort;
import com.erp.auth.domain.port.UnitOfWork;
import com.erp.auth.domain.port.RoleRepositoryPort;
import com.erp.auth.domain.port.UserRepositoryPort;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import com.erp.auth.infrastructure.security.RevokedTokenCleanupTask;
import com.erp.auth.infrastructure.security.filter.JwtAuthenticationFilter;
import com.erp.auth.infrastructure.security.crypto.RsaKeyPairManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies effective revocation of access tokens.
 *
 * <p>Without token blacklisting, logging out would only revoke the refresh token,
 * leaving access tokens valid until expiration.
 *
 * <p>See docs/doc-estado-implementacion.md, finding P1 6.20.
 */
class AccessTokenRevocationTest extends AbstractPostgresIntegrationTest {

    private static final UUID WORKSHOP_ID = UUID.fromString("dddd1111-2222-3333-4444-555555555555");
    private static final String ISSUER = "https://auth.test.erp-automotriz.com";
    private static final String AUDIENCE = "erp-api-gateway";

    @Autowired
    private RevokedTokenRepositoryPort revokedTokenRepositoryPort;

    @Autowired
    private AccessTokenRevocationService accessTokenRevocationService;

    @Autowired
    private RevokedTokenCleanupTask revokedTokenCleanupTask;

    @Autowired
    private TokenSignerPort tokenSignerPort;

    @Autowired
    private UserRepositoryPort userRepositoryPort;

    @Autowired
    private RoleRepositoryPort roleRepositoryPort;

    @Autowired
    private UnitOfWork unitOfWork;

    @Autowired
    private RsaKeyPairManager keyPairManager;

    private User user;

    @BeforeEach
    void setUp() {
        Role admin = roleRepositoryPort.findByCode(RoleCode.WORKSHOP_ADMIN)
                .orElseThrow(() -> new AssertionError("WORKSHOP_ADMIN role should be seeded"));
        user = User.create(
                new TenantId(WORKSHOP_ID),
                Email.of("revocation-" + UUID.randomUUID() + "@workshop.pe"),
                PasswordHash.of("$2a$12$hash"),
                "User",
                Set.of(admin));

        try (com.erp.auth.infrastructure.persistence.rls.TenantContextScope scope =
                     com.erp.auth.infrastructure.persistence.rls.TenantContextScope.forTenant(WORKSHOP_ID)) {
            unitOfWork.runInTransaction(() -> userRepositoryPort.save(user));
        }
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("Migration creates the table with its expiration-date index")
    void migrationCreatesTableWithIndex() throws Exception {
        try (var connection = EmbeddedPostgresSupport.openOwnerConnection();
             var statement = connection.createStatement();
             var rs = statement.executeQuery(
                     "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                     + "WHERE n.nspname = 'public' AND c.relname = 'idx_revoked_tokens_expires_at'")) {
            rs.next();
            assertEquals(1, rs.getInt(1), "Index on expires_at must exist");
        }
    }

    @Test
    @DisplayName("A token recorded as revoked is found, and one that is not is absent")
    void revokedTokenIsFoundAndNonRevokedIsNot() {
        UUID revoked = UUID.randomUUID();
        UUID notRevoked = UUID.randomUUID();

        try (com.erp.auth.infrastructure.persistence.rls.TenantContextScope scope =
                     com.erp.auth.infrastructure.persistence.rls.TenantContextScope.forTenant(WORKSHOP_ID)) {
            unitOfWork.runInTransaction(() -> revokedTokenRepositoryPort.revoke(
                    revoked, new com.erp.auth.domain.valueobject.UserId(user.getId()), user.getTenantId(), Instant.now().plusSeconds(900)));

            assertTrue(revokedTokenRepositoryPort.isRevoked(revoked),
                    "Token recorded as revoked must be found");
            assertFalse(revokedTokenRepositoryPort.isRevoked(notRevoked),
                    "A non-revoked token must not appear");
        }
    }

    @Test
    @DisplayName("A revoked token is rejected by the authentication service itself")
    void revokedTokenIsRejected() throws Exception {
        String token = tokenSignerPort.generateAccessToken(user);
        TokenIdentity identity = tokenSignerPort.extractIdentity(token);

        // Before revocation, token is valid and accepted.
        filterRequest(token);
        assertNotNull(SecurityContextHolder.getContext().getAuthentication(),
                "Token must be accepted while not revoked");

        try (com.erp.auth.infrastructure.persistence.rls.TenantContextScope scope =
                     com.erp.auth.infrastructure.persistence.rls.TenantContextScope.forTenant(WORKSHOP_ID)) {
            unitOfWork.runInTransaction(() -> revokedTokenRepositoryPort.revoke(
                    identity.tokenId(), new com.erp.auth.domain.valueobject.UserId(user.getId()), user.getTenantId(), identity.expiresAt()));
        }

        SecurityContextHolder.clearContext();
        MockHttpServletResponse response = filterRequest(token);

        assertEquals(401, response.getStatus(),
                "A revoked token must be rejected even if not expired");
        assertNull(SecurityContextHolder.getContext().getAuthentication(),
                "A revoked token cannot authenticate the request");
    }

    @Test
    @DisplayName("After logout, the user's access token is rejected")
    void afterLogoutAccessTokenIsRejected() throws Exception {
        String token = tokenSignerPort.generateAccessToken(user);
        TokenIdentity identity = tokenSignerPort.extractIdentity(token);

        try (com.erp.auth.infrastructure.persistence.rls.TenantContextScope scope =
                     com.erp.auth.infrastructure.persistence.rls.TenantContextScope.forTenant(WORKSHOP_ID)) {
            accessTokenRevocationService.revokeAccessToken(token);

            assertTrue(revokedTokenRepositoryPort.isRevoked(identity.tokenId()),
                    "Logout must leave the access token revoked");
        }

        SecurityContextHolder.clearContext();
        MockHttpServletResponse response = filterRequest(token);

        assertEquals(401, response.getStatus(),
                "After logout, the access token must be rejected");
    }

    @Test
    @DisplayName("Cleanup removes revocations of already-expired tokens")
    void cleanupRemovesExpiredRevocations() {
        UUID expired = UUID.randomUUID();
        UUID active = UUID.randomUUID();

        try (com.erp.auth.infrastructure.persistence.rls.TenantContextScope scope =
                     com.erp.auth.infrastructure.persistence.rls.TenantContextScope.forTenant(WORKSHOP_ID)) {
            unitOfWork.runInTransaction(() -> {
                revokedTokenRepositoryPort.revoke(expired, new com.erp.auth.domain.valueobject.UserId(user.getId()), user.getTenantId(), Instant.now().minusSeconds(60));
                revokedTokenRepositoryPort.revoke(active, new com.erp.auth.domain.valueobject.UserId(user.getId()), user.getTenantId(), Instant.now().plusSeconds(900));
            });

            revokedTokenCleanupTask.eliminarRevocacionesVencidas();

            assertFalse(revokedTokenRepositoryPort.isRevoked(expired),
                    "Revocation of an expired token must be deleted");
            assertTrue(revokedTokenRepositoryPort.isRevoked(active),
                    "Revocation of an active token must be retained");
        }
    }

    private MockHttpServletResponse filterRequest(String token) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader("Authorization", "Bearer " + token);
        MockHttpServletResponse response = new MockHttpServletResponse();

        JwtAuthenticationFilter filter = new JwtAuthenticationFilter(
                keyPairManager, revokedTokenRepositoryPort, ISSUER, AUDIENCE);
        filter.doFilter(request, response, (req, res) -> {
        });

        return response;
    }
}
