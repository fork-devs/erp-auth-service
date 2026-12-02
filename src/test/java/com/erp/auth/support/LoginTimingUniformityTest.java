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
import com.erp.auth.interfaces.rest.controller.AuthController;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Login response times and HTTP status codes do not leak whether an account exists or is locked out.
 *
 * <p>Without password verification along the non-existent account path, the response
 * time leaks whether the account exists: searching for a non-existent account returns
 * immediately, whereas searching for an existing account incurs the cost of hashing.
 * Likewise, responding with a distinct status code for locked accounts leaks account state.
 */
class LoginTimingUniformityTest extends AbstractPostgresIntegrationTest {

    private static final UUID WORKSHOP_ID = UUID.fromString("dddd2222-3333-4444-5555-666677778888");
    private static final String PASSWORD = "LongPassword1!";

    /**
     * Permissible margin: the fastest case cannot take less than half the time of the slowest case.
     * This is generous to accommodate hash cost variations across runs while ruling out extreme anomalies
     * where a non-existent account returns in a fraction of the time.
     */
    private static final double PERMISSIBLE_MARGIN = 0.5;

    @Autowired
    private com.erp.auth.application.service.AuthenticateUserService authenticateUserService;

    @Autowired
    private com.erp.auth.application.service.RefreshTokenService refreshTokenService;

    @Autowired
    private com.erp.auth.application.service.PasswordResetService passwordResetService;

    @Autowired
    private UserRepositoryPort userRepositoryPort;

    @Autowired
    private RoleRepositoryPort roleRepositoryPort;

    @Autowired
    private UnitOfWork unitOfWork;

    @Autowired
    private PasswordEncoderPort passwordEncoderPort;

    private MockMvc mockMvc;
    private String email;

    @BeforeEach
    void setUp() {
        email = "timer-" + UUID.randomUUID() + "@workshop.pe";

        Role advisor = roleRepositoryPort.findByCode(RoleCode.SERVICE_ADVISOR)
                .orElseThrow(() -> new AssertionError("SERVICE_ADVISOR role should be seeded"));
        User user = User.create(
                new TenantId(WORKSHOP_ID),
                Email.of(email),
                PasswordHash.of(passwordEncoderPort.encode(PASSWORD)),
                "User",
                Set.of(advisor));

        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            unitOfWork.runInTransaction(() -> userRepositoryPort.save(user));
        }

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
                passwordResetService);

        this.mockMvc = MockMvcBuilders.standaloneSetup(controller)
                // The global handler is part of the response pipeline: it translates
                // exceptions into the client-facing HTTP status code.
                .setControllerAdvice(new com.erp.auth.interfaces.rest.advice.GlobalRestExceptionHandler())
                .build();
    }

    @Test
    @DisplayName("All three cases take similar time and respond with the same status code")
    void allThreeCasesTakeSimilarTimeAndRespondWithSameStatusCode() throws Exception {
        // Lock out the account with five consecutive failed attempts.
        for (int i = 0; i < 5; i++) {
            login(email, "WrongPassword1!");
        }

        Measurement nonexistent = measure("nonexistent-" + UUID.randomUUID() + "@workshop.pe", PASSWORD);
        Measurement wrongPassword = measure(email, "WrongPassword1!");
        Measurement lockedAccount = measure(email, PASSWORD);

        long fastest = Math.min(nonexistent.millis(),
                Math.min(wrongPassword.millis(), lockedAccount.millis()));
        long slowest = Math.max(nonexistent.millis(),
                Math.max(wrongPassword.millis(), lockedAccount.millis()));

        assertTrue(slowest > 0, "Measurements must be valid");
        assertTrue((double) fastest >= (double) slowest * PERMISSIBLE_MARGIN,
                "Response time leaks account state. Measurements (ms): nonexistent="
                        + nonexistent.millis() + ", wrongPassword=" + wrongPassword.millis()
                        + ", lockedAccount=" + lockedAccount.millis());

        // The error code must also remain identical: if a locked account returned a distinct
        // status code, account state would be revealed even if timing were uniform.
        assertEquals(nonexistent.statusCode(), wrongPassword.statusCode(),
                "Response must not distinguish nonexistent account from wrong password");
        assertEquals(nonexistent.statusCode(), lockedAccount.statusCode(),
                "Response must not distinguish locked account");
    }

    private Measurement measure(String email, String password) throws Exception {
        long start = System.nanoTime();
        int statusCode = login(email, password);
        long millis = (System.nanoTime() - start) / 1_000_000;
        return new Measurement(millis, statusCode);
    }

    private int login(String email, String password) throws Exception {
        String body = """
                {
                  "email": "%s",
                  "password": "%s",
                  "tenantId": "%s"
                }
                """.formatted(email, password, WORKSHOP_ID);

        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            return mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(body))
                    .andReturn().getResponse().getStatus();
        }
    }

    private record Measurement(long millis, int statusCode) {
    }
}
