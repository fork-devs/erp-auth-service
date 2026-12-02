package com.erp.auth.infrastructure.security.filter;

import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import com.erp.auth.infrastructure.persistence.rls.TenantContextHolder;
import com.erp.auth.domain.port.RevokedTokenRepositoryPort;
import com.erp.auth.infrastructure.security.crypto.RsaKeyPairManager;
import com.erp.auth.support.TestKeyMaterial;
import com.erp.auth.infrastructure.security.jwt.NimbusJwtTokenSignerAdapter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;

import static org.mockito.Mockito.mock;

import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Verifies that effective tenant ID is derived strictly from verified tokens,
 * never from untrusted client headers. See docs/doc-estado-implementacion.md, finding P0 5.2.
 */
class JwtAuthenticationFilterTenantSourceTest {

    private static final UUID TENANT_A = UUID.fromString("aaaaaaaa-1111-1111-1111-111111111111");
    private static final UUID TENANT_B = UUID.fromString("bbbbbbbb-2222-2222-2222-222222222222");

    private UUID tenantSeenDuringChain;

    private RsaKeyPairManager keyPairManager;
    private NimbusJwtTokenSignerAdapter signer;
    private JwtAuthenticationFilter filter;

    /**
     * Filter chain interceptor capturing the tenant bound during request execution
     * before thread-local cleanup.
     */
    private jakarta.servlet.FilterChain capturingChain() {
        return (request, response) -> tenantSeenDuringChain = TenantContextHolder.getTenantId();
    }

    @BeforeEach
    void setUp() {
        // Persistent signing key material: loaded from configuration, never generated on the fly.
        keyPairManager = new RsaKeyPairManager(
                TestKeyMaterial.privateKeyPem(), TestKeyMaterial.publicKeyPem(), "", "");
        signer = new NimbusJwtTokenSignerAdapter(
                keyPairManager, "https://auth.test.erp", "erp-api-gateway", 15, 7, 30);
        filter = new JwtAuthenticationFilter(keyPairManager, mock(RevokedTokenRepositoryPort.class),
                "https://auth.test.erp", "erp-api-gateway");
        TenantContextHolder.clear();
        SecurityContextHolder.clearContext();
    }

    @AfterEach
    void tearDown() {
        TenantContextHolder.clear();
        SecurityContextHolder.clearContext();
        tenantSeenDuringChain = null;
    }

    @Test
    void withoutTokenNoTenantIsSetEvenIfHeaderIsPresent() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader("X-Tenant-ID", TENANT_B.toString());
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, capturingChain());

        assertNull(tenantSeenDuringChain,
                "Without a verified token there must be no tenant context");
        assertEquals(200, response.getStatus(), "Request continues down the filter chain unauthenticated");
    }

    @Test
    void withValidTokenTenantComesFromClaim() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader("Authorization", "Bearer " + tokenFor(TENANT_A));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, capturingChain());

        assertEquals(TENANT_A, tenantSeenDuringChain,
                "Tenant must come from the verified token claim");
        assertNotNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    void withValidTokenAndMismatchedHeaderRequestIsRejected() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader("Authorization", "Bearer " + tokenFor(TENANT_A));
        request.addHeader("X-Tenant-ID", TENANT_B.toString());
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, capturingChain());

        assertEquals(403, response.getStatus(),
                "A tenant header that does not match the token must be rejected");
    }

    @Test
    void withValidTokenAndMatchingHeaderRequestIsAccepted() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader("Authorization", "Bearer " + tokenFor(TENANT_A));
        request.addHeader("X-Tenant-ID", TENANT_A.toString());
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, capturingChain());

        assertEquals(200, response.getStatus(), "status=" + response.getStatus() + " err=" + response.getErrorMessage());
        assertEquals(TENANT_A, tenantSeenDuringChain, "tenant during chain=" + tenantSeenDuringChain);
    }

    @Test
    void withInvalidTokenNoTenantIsSetEvenIfHeaderIsPresent() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/users");
        request.addHeader("Authorization", "Bearer invalid.token");
        request.addHeader("X-Tenant-ID", TENANT_B.toString());
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, capturingChain());

        assertNull(tenantSeenDuringChain,
                "An invalid token must not leave a tenant context");
    }

    private String tokenFor(UUID tenantId) {
        User user = User.create(
                new TenantId(tenantId),
                Email.of("user@driveos.pe"),
                PasswordHash.of("hash"),
                "Test User",
                Set.of(new Role(UUID.randomUUID(), RoleCode.SERVICE_ADVISOR, "Advisor")));
        return signer.generateAccessToken(user);
    }
}
