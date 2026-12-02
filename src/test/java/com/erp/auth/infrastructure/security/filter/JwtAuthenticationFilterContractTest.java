package com.erp.auth.infrastructure.security.filter;

import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import com.erp.auth.domain.port.RevokedTokenRepositoryPort;
import com.erp.auth.infrastructure.security.crypto.RsaKeyPairManager;
import com.erp.auth.support.TestKeyMaterial;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.mockito.Mockito.mock;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

class JwtAuthenticationFilterContractTest {

    private static final String ISSUER = "https://auth.test.erp-automotriz.com";
    private static final String AUDIENCE = "erp-api-gateway";

    private RsaKeyPairManager keyPairManager;
    private JwtAuthenticationFilter filter;
    private final RevokedTokenRepositoryPort revokedTokenRepository = mock(RevokedTokenRepositoryPort.class);

    @BeforeEach
    void setUp() {
        keyPairManager = new RsaKeyPairManager(
                TestKeyMaterial.privateKeyPem(), TestKeyMaterial.publicKeyPem(), "", "");
        filter = new JwtAuthenticationFilter(keyPairManager, revokedTokenRepository, ISSUER, AUDIENCE);
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("A token with a different issuer is rejected")
    void tokenWithDifferentIssuerIsRejected() throws Exception {
        String token = sign("https://other-issuer.example", AUDIENCE, List.of("WORKSHOP_ADMIN"), "access");

        MockHttpServletResponse response = filterRequest(token);

        assertNull(SecurityContextHolder.getContext().getAuthentication());
        assertNotEquals(HttpServletResponse.SC_CREATED, response.getStatus());
    }

    @Test
    @DisplayName("A token with a different audience is rejected")
    void tokenWithDifferentAudienceIsRejected() throws Exception {
        String token = sign(ISSUER, "other-service", List.of("WORKSHOP_ADMIN"), "access");

        MockHttpServletResponse response = filterRequest(token);

        assertNull(SecurityContextHolder.getContext().getAuthentication());
        assertNotEquals(HttpServletResponse.SC_CREATED, response.getStatus());
    }

    @Test
    @DisplayName("A token without roles claim is rejected")
    void tokenWithoutRolesIsRejected() throws Exception {
        String token = sign(ISSUER, AUDIENCE, null, "access");

        MockHttpServletResponse response = filterRequest(token);

        assertEquals(HttpServletResponse.SC_UNAUTHORIZED, response.getStatus());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    @DisplayName("A refresh token (type: refresh) is rejected with 401 (Token Confusion Prevention)")
    void refreshTokenIsRejectedWith401() throws Exception {
        String token = sign(ISSUER, AUDIENCE, List.of("WORKSHOP_ADMIN"), "refresh");

        MockHttpServletResponse response = filterRequest(token);

        assertEquals(HttpServletResponse.SC_UNAUTHORIZED, response.getStatus());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    @DisplayName("A token without type claim is rejected with 401")
    void tokenWithoutTypeClaimIsRejectedWith401() throws Exception {
        String token = sign(ISSUER, AUDIENCE, List.of("WORKSHOP_ADMIN"), null);

        MockHttpServletResponse response = filterRequest(token);

        assertEquals(HttpServletResponse.SC_UNAUTHORIZED, response.getStatus());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    @DisplayName("A coherent token with type access is accepted and provides its roles")
    void coherentTokenIsAccepted() throws Exception {
        String token = sign(ISSUER, AUDIENCE, List.of("WORKSHOP_ADMIN", "TECHNICIAN"), "access");

        MockHttpServletResponse response = filterRequest(token);

        assertEquals(200, response.getStatus());
        assertNotNull(SecurityContextHolder.getContext().getAuthentication());
        assertEquals(2, SecurityContextHolder.getContext().getAuthentication().getAuthorities().size());
    }

    private MockHttpServletResponse filterRequest(String token) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader("Authorization", "Bearer " + token);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, (req, res) -> {});
        return response;
    }

    private String sign(String issuer, String audience, List<String> roles, String type) throws Exception {
        User user = User.create(
                new TenantId(UUID.fromString("aaaaaaaa-1111-1111-1111-111111111111")),
                Email.of("filter@workshop.pe"),
                PasswordHash.of("$2a$12$hash"),
                "User",
                Set.of(new Role(UUID.randomUUID(), RoleCode.WORKSHOP_ADMIN, "Administrator")));

        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .audience(audience)
                .jwtID(UUID.randomUUID().toString())
                .subject(user.getId().toString())
                .claim("tenant_id", user.getTenantId().value().toString())
                .issueTime(new Date())
                .expirationTime(new Date(System.currentTimeMillis() + 600_000));

        if (roles != null) {
            claims.claim("roles", roles);
        }
        if (type != null) {
            claims.claim("type", type);
        }

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(keyPairManager.getKeyId())
                .build();

        SignedJWT jwt = new SignedJWT(header, claims.build());
        jwt.sign(new RSASSASigner(keyPairManager.getPrivateKey()));
        return jwt.serialize();
    }
}
