package com.erp.auth.support;

import com.erp.auth.application.service.AuthenticateUserService;
import com.erp.auth.application.service.PasswordResetService;
import com.erp.auth.application.service.RefreshTokenService;
import com.erp.auth.application.usecase.PasswordResetUseCase;
import com.erp.auth.domain.model.NotificationMessage;
import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.port.NotificationPort;
import com.erp.auth.domain.port.RefreshTokenRepositoryPort;
import com.erp.auth.domain.port.TokenSignerPort;
import com.erp.auth.domain.port.UnitOfWork;
import com.erp.auth.domain.port.UserRepositoryPort;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import com.erp.auth.interfaces.rest.controller.AuthController;
import com.erp.auth.interfaces.rest.dto.request.ForgotPasswordRequest;
import com.erp.auth.interfaces.rest.dto.request.LoginRequest;
import com.erp.auth.interfaces.rest.dto.request.RefreshTokenRequest;
import com.erp.auth.interfaces.rest.dto.request.ResetPasswordRequest;
import com.erp.auth.infrastructure.persistence.rls.TenantContextScope;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Password reset tokens are delivered exclusively to the account owner via notification,
 * never directly in the HTTP response.
 *
 * <p>Returning tokens in the HTTP response would allow arbitrary users to reset
 * passwords of other accounts.
 */
class PasswordResetNotificationTest extends AbstractPostgresIntegrationTest {

    private static final UUID WORKSHOP_ID = UUID.fromString("eeee1111-2222-3333-4444-555555555555");

    @Autowired
    private PasswordResetService passwordResetService;

    @Autowired
    private TokenSignerPort tokenSignerPort;

    @Autowired
    private UserRepositoryPort userRepositoryPort;

    /** Notifications delivered during the test. */
    private List<NotificationMessage> delivered;

    @Autowired
    private com.erp.auth.domain.port.RoleRepositoryPort roleRepositoryPort;

    @Autowired
    private UnitOfWork unitOfWork;

    @Autowired
    private com.erp.auth.domain.port.PasswordResetTokenRepositoryPort passwordResetTokenRepositoryPort;

    @Autowired
    private com.erp.auth.domain.port.RefreshTokenRepositoryPort refreshTokenRepositoryPort;

    @Autowired
    private com.erp.auth.domain.port.PasswordEncoderPort passwordEncoderPort;

    @Autowired
    private AuthenticateUserService authenticateUserService;

    @Autowired
    private RefreshTokenService refreshTokenService;

    @BeforeEach
    void setUp() {
        delivered = new ArrayList<>();
    }

    @Test
    @DisplayName("Response is identical whether the account exists or not, and the token is omitted")
    void responseIsIdenticalAndTokenIsOmitted() throws Exception {
        String email = "reset-" + UUID.randomUUID() + "@workshop.pe";
        createUser(email);

        MockMvc mockMvc = mockMvc();

        String existingResponse = mockMvc.perform(post("/api/v1/auth/forgot-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(email)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        int deliveredForExistingAccount = delivered.size();

        String nonexistentResponse = mockMvc.perform(post("/api/v1/auth/forgot-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body("nonexistent-" + UUID.randomUUID() + "@workshop.pe")))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        assertEquals(existingResponse, nonexistentResponse,
                "Response must be identical whether the account exists or not: differing responses allow user enumeration");
        assertFalse(existingResponse.contains("eyJ"),
                "Response must not contain the password reset token");
        assertEquals(1, deliveredForExistingAccount,
                "One notification must be delivered for an existing account");
        assertEquals(1, delivered.size(),
                "No notification must be delivered for a nonexistent account");
    }

    @Test
    @DisplayName("Notification carries the token and recipient")
    void notificationCarriesTokenAndRecipient() throws Exception {
        String email = "notification-" + UUID.randomUUID() + "@workshop.pe";
        createUser(email);

        mockMvc().perform(post("/api/v1/auth/forgot-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(email)))
                .andExpect(status().isOk());

        assertEquals(1, delivered.size());
        NotificationMessage notification = delivered.get(0);
        assertEquals(email, notification.recipient(), "Notification must be sent to the account owner");
        assertTrue(notification.body().contains("."),
                "Notification body must carry the password reset token");
    }

    private void createUser(String email) {
        Role admin = roleRepositoryPort.findByCode(RoleCode.WORKSHOP_ADMIN)
                .orElseThrow(() -> new AssertionError("WORKSHOP_ADMIN role should be seeded"));
        User user = User.create(
                new TenantId(WORKSHOP_ID),
                Email.of(email),
                PasswordHash.of(passwordEncoderPort.encode("LongPassword1!")),
                "User",
                Set.of(admin));

        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            unitOfWork.runInTransaction(() -> userRepositoryPort.save(user));
        }
    }

    private String body(String email) {
        return """
                {
                  "email": "%s",
                  "tenantId": "%s"
                }
                """.formatted(email, WORKSHOP_ID);
    }

    /**
     * Controller instance configured with an in-memory notification port that captures deliveries.
     */
    private MockMvc mockMvc() {
        NotificationPort recorder = delivered::add;

        PasswordResetUseCase passwordReset = new PasswordResetService(
                userRepositoryPort,
                passwordResetTokenRepositoryPort,
                refreshTokenRepositoryPort,
                passwordEncoderPort,
                tokenSignerPort,
                recorder,
                unitOfWork);

        AuthController controller = new AuthController(
                authenticateUserService,
                refreshTokenService,
                token -> {
                },
                new com.erp.auth.application.usecase.RevokeTokenUseCase() {
                    @Override
                    public void revokeToken(String refreshToken) {
                    }

                    @Override
                    public void revokeAllUserTokens(UUID userId) {
                    }
                },
                passwordReset);

        return MockMvcBuilders.standaloneSetup(controller).build();
    }
}
