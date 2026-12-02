package com.erp.auth.infrastructure.security.jwt;

import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import com.erp.auth.infrastructure.security.crypto.RsaKeyPairManager;
import com.erp.auth.support.TestKeyMaterial;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Contract test for JWT claims structure, type validation, and zero-PII enforcement.
 */
class TokenClaimsContractTest {

    private static final String ISSUER = "https://auth.test.erp-automotriz.com";
    private static final String AUDIENCE = "erp-api-gateway";

    private NimbusJwtTokenSignerAdapter signer;
    private User user;

    @BeforeEach
    void setUp() {
        RsaKeyPairManager manager = new RsaKeyPairManager(
                TestKeyMaterial.privateKeyPem(), TestKeyMaterial.publicKeyPem(), "", "");
        signer = new NimbusJwtTokenSignerAdapter(manager, ISSUER, AUDIENCE, 15, 7, 30);

        user = User.create(
                new TenantId(UUID.fromString("aaaaaaaa-1111-1111-1111-111111111111")),
                Email.of("contract@workshop.pe"),
                PasswordHash.of("$2a$12$hash"),
                "Contract User",
                Set.of(
                        new Role(UUID.randomUUID(), RoleCode.WORKSHOP_ADMIN, "Administrator"),
                        new Role(UUID.randomUUID(), RoleCode.SERVICE_ADVISOR, "Advisor"),
                        new Role(UUID.randomUUID(), RoleCode.TECHNICIAN, "Technician")));
    }

    @Test
    @DisplayName("Access token carries roles as array, claim type: access, and no PII (email, fullName)")
    void accessTokenCarriesRolesAndTypeAccessWithoutPii() throws Exception {
        SignedJWT token = SignedJWT.parse(signer.generateAccessToken(user));

        Object roles = token.getJWTClaimsSet().getClaim("roles");
        assertTrue(roles instanceof List, "Roles claim must be an array");
        assertEquals(3, ((List<?>) roles).size());
        assertTrue(((List<?>) roles).contains("WORKSHOP_ADMIN"));

        assertEquals("access", token.getJWTClaimsSet().getStringClaim("type"));
        assertNull(token.getJWTClaimsSet().getClaim("email"), "Access token must not leak email (PII)");
        assertNull(token.getJWTClaimsSet().getClaim("name"), "Access token must not leak full name (PII)");
    }

    @Test
    @DisplayName("Token carries the audience claim")
    void tokenCarriesAudienceClaim() throws Exception {
        SignedJWT token = SignedJWT.parse(signer.generateAccessToken(user));

        List<String> audiences = token.getJWTClaimsSet().getAudience();

        assertNotNull(audiences);
        assertTrue(audiences.contains(AUDIENCE));
    }

    @Test
    @DisplayName("Each issuance produces a unique identifier, and it is carried in the token")
    void eachIssuanceProducesUniqueId() throws Exception {
        String first = signer.generateAccessToken(user);
        String second = signer.generateAccessToken(user);

        String firstId = SignedJWT.parse(first).getJWTClaimsSet().getJWTID();
        String secondId = SignedJWT.parse(second).getJWTClaimsSet().getJWTID();

        assertNotNull(firstId);
        assertNotNull(secondId);
        assertNotEquals(firstId, secondId);
        assertEquals(firstId, signer.extractTokenId(first));
    }

    @Test
    @DisplayName("Refresh token carries claim type: refresh and does NOT carry roles (avoids stale privileges)")
    void refreshTokenCarriesTypeRefreshAndNoRoles() throws Exception {
        SignedJWT token = SignedJWT.parse(signer.generateRefreshToken(user));

        assertEquals(ISSUER, token.getJWTClaimsSet().getIssuer());
        assertTrue(token.getJWTClaimsSet().getAudience().contains(AUDIENCE));
        assertNotNull(token.getJWTClaimsSet().getJWTID());
        assertNotNull(token.getJWTClaimsSet().getExpirationTime());
        assertNotNull(token.getJWTClaimsSet().getIssueTime());
        assertEquals(user.getId().toString(), token.getJWTClaimsSet().getSubject());
        assertEquals("refresh", token.getJWTClaimsSet().getStringClaim("type"));
        assertNull(token.getJWTClaimsSet().getClaim("roles"), "Refresh token must never carry roles");
    }

    @Test
    @DisplayName("Password reset token binds userId and carries type: password_reset")
    void passwordResetTokenBindsUserIdAndCarriesType() throws Exception {
        SignedJWT token = SignedJWT.parse(signer.generatePasswordResetToken(user.getId()));

        assertEquals(ISSUER, token.getJWTClaimsSet().getIssuer());
        assertTrue(token.getJWTClaimsSet().getAudience().contains(AUDIENCE));
        assertNotNull(token.getJWTClaimsSet().getJWTID());
        assertEquals(user.getId().toString(), token.getJWTClaimsSet().getSubject());
        assertEquals("password_reset", token.getJWTClaimsSet().getStringClaim("type"));
    }
}
