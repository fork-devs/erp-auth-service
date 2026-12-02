package com.erp.auth.support;

import com.erp.auth.interfaces.rest.controller.UserController;
import com.erp.auth.interfaces.rest.dto.request.RegisterUserRequest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Second-factor enrollment responses do not expose secrets or recovery codes.
 *
 * <p>These are sensitive credentials: exposing the secret in the HTTP response
 * would allow generating valid TOTP tokens without access to the user's authenticator app.
 */
class SecondFactorEnrollmentResponseTest {

    @Test
    @DisplayName("Enrollment response does not contain the secret or recovery codes")
    void responseDoesNotContainSecretOrCodes() throws Exception {
        UUID userId = UUID.randomUUID();
        java.util.List<String> delivered = new java.util.ArrayList<>();

        // The use case does not return secrets in response: the secret and recovery codes
        // are dispatched out-of-band via notification.
        UserController controller = new UserController(
                null,
                null,
                null,
                (uId, tenantId) -> delivered.add("notification"),
                (uId, tenantId, code) -> {
                });

        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(controller).build();

        Authentication authentication = new UsernamePasswordAuthenticationToken(
                userId.toString(), null, List.of(new SimpleGrantedAuthority("ROLE_TECHNICIAN")));

        String response;
        try (com.erp.auth.infrastructure.persistence.rls.TenantContextScope scope =
                     com.erp.auth.infrastructure.persistence.rls.TenantContextScope
                             .forTenant(UUID.randomUUID())) {
            response = mockMvc.perform(post("/api/v1/users/me/second-factor")
                            .contentType(MediaType.APPLICATION_JSON)
                            .principal(authentication))
                    .andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsString();
        }

        assertFalse(response.contains("otpauth://"),
                "Response must not contain the enrollment link: " + response);
        // The secret is a 32-character Base32 string; ensure the response does not contain it.
        assertFalse(response.matches(".*[A-Z2-7]{16,}.*"),
                "Response must not contain the secret: " + response);
        assertFalse(response.matches(".*[0-9A-F]{10}-[0-9A-F]{10}.*"),
                "Response must not contain recovery codes: " + response);
    }
}
