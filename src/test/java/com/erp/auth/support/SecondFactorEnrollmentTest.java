package com.erp.auth.support;

import com.erp.auth.application.dto.command.LoginCommand;
import com.erp.auth.application.dto.result.AuthResult;
import com.erp.auth.application.service.AuthenticateUserService;
import com.erp.auth.application.service.SecondFactorEnrollmentService;
import com.erp.auth.domain.model.NotificationMessage;
import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.port.NotificationPort;
import com.erp.auth.domain.port.PasswordEncoderPort;
import com.erp.auth.domain.port.RoleRepositoryPort;
import com.erp.auth.domain.port.SecondFactorPort;
import com.erp.auth.domain.port.SecondFactorRepositoryPort;
import com.erp.auth.domain.port.TokenSignerPort;
import com.erp.auth.domain.port.UnitOfWork;
import com.erp.auth.domain.port.UserRepositoryPort;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import com.erp.auth.infrastructure.persistence.rls.TenantContextScope;
import com.erp.auth.infrastructure.security.crypto.SecretCipher;
import com.erp.auth.infrastructure.security.mfa.TotpSecondFactorAdapter;
import com.warrenstrange.googleauth.GoogleAuthenticator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Second-factor authentication enrollment, confirmation, and enforcement during login.
 *
 * <p>Enrollment does NOT expose secrets or recovery codes in HTTP responses;
 * they are delivered out-of-band via notification channels.
 */
class SecondFactorEnrollmentTest extends AbstractPostgresIntegrationTest {

    private static final UUID WORKSHOP_ID = UUID.fromString("aaaa1111-2222-3333-4444-555555555555");
    private static final String PASSWORD = "LongPassword1!";

    @Autowired
    private SecondFactorEnrollmentService enrollmentService;

    @Autowired
    private AuthenticateUserService authenticateUserService;

    @Autowired
    private UserRepositoryPort userRepositoryPort;

    @Autowired
    private RoleRepositoryPort roleRepositoryPort;

    @Autowired
    private SecondFactorRepositoryPort secondFactorRepositoryPort;

    @Autowired
    private UnitOfWork unitOfWork;

    @Autowired
    private TokenSignerPort tokenSignerPort;

    @Autowired
    private SecretCipher secretCipher;

    @Autowired
    private PasswordEncoderPort passwordEncoderPort;

    /** Notifications delivered during the test. */
    private List<NotificationMessage> delivered;

    private User user;

    @BeforeEach
    void setUp() {
        delivered = new ArrayList<>();

        Role admin = roleRepositoryPort.findByCode(RoleCode.WORKSHOP_ADMIN)
                .orElseThrow(() -> new AssertionError("WORKSHOP_ADMIN role should be seeded"));
        user = User.create(
                new TenantId(WORKSHOP_ID),
                Email.of("mfa-" + UUID.randomUUID() + "@workshop.pe"),
                PasswordHash.of(passwordEncoderPort.encode(PASSWORD)),
                "User",
                Set.of(admin));

        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            unitOfWork.runInTransaction(() -> userRepositoryPort.save(user));
        }
    }

    @Test
    @DisplayName("Enrollment delivers secret and recovery codes via notification, not in the response")
    void enrollmentDeliversSecretAndCodes() {
        NotificationPort recorder = delivered::add;
        SecondFactorEnrollmentService service = serviceWith(recorder);

        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            service.enroll(user.getId(), WORKSHOP_ID);
        }

        assertEquals(1, delivered.size(), "Enrollment must deliver one notification");
        NotificationMessage notification = delivered.get(0);
        assertEquals(user.getEmail().value(), notification.recipient());
        assertTrue(notification.body().contains("otpauth://"),
                "Notification must contain the enrollment link");
        assertTrue(notification.body().contains("-"),
                "Notification must contain the recovery codes");
    }

    @Test
    @DisplayName("Confirmation with a valid code enables the second factor")
    void confirmationWithValidCodeEnablesSecondFactor() {
        SecondFactorEnrollmentService service = serviceWith(delivered::add);

        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            service.enroll(user.getId(), WORKSHOP_ID);
        }

        String secret;
        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            secret = secondFactorRepositoryPort.findSecret(user.getId()).orElseThrow();
        }
        // Use the code from the PREVIOUS interval: the tolerance window accepts it,
        // leaving the current interval code available for login.
        String code = codeAtInterval(secret, -30_000L);

        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            service.confirm(user.getId(), WORKSHOP_ID, code);
        }

        assertTrue(userInDatabase().isMfaEnabled(),
                "With a valid code, the second factor becomes enabled");
    }

    @Test
    @DisplayName("Confirmation with an invalid code does not enable the second factor")
    void confirmationWithInvalidCodeDoesNotEnable() {
        SecondFactorEnrollmentService service = serviceWith(delivered::add);

        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            service.enroll(user.getId(), WORKSHOP_ID);
        }

        assertThrows(RuntimeException.class, () -> {
            try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
                service.confirm(user.getId(), WORKSHOP_ID, "000000");
            }
        });

        assertFalse(userInDatabase().isMfaEnabled(),
                "An invalid code cannot enable the second factor");
    }

    @Test
    @DisplayName("Login without a code for a user with MFA enabled does not issue credentials")
    void loginWithoutCodeDoesNotIssueCredentials() {
        SecondFactorEnrollmentService service = serviceWith(delivered::add);

        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            service.enroll(user.getId(), WORKSHOP_ID);
            String secret = secondFactorRepositoryPort.findSecret(user.getId()).orElseThrow();
            service.confirm(user.getId(), WORKSHOP_ID, codeAtInterval(secret, 0L));
        }

        assertThrows(RuntimeException.class, () -> {
            try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
                authenticateUserService.authenticate(new LoginCommand(
                        user.getEmail().value(), PASSWORD, WORKSHOP_ID));
            }
        }, "Login without a second-factor code cannot issue credentials");
    }

    @Test
    @DisplayName("Login with a valid code issues credentials")
    void loginWithValidCodeIssuesCredentials() {
        SecondFactorEnrollmentService service = serviceWith(delivered::add);
        String code;
        String loginSecret;

        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            service.enroll(user.getId(), WORKSHOP_ID);
            String secret = secondFactorRepositoryPort.findSecret(user.getId()).orElseThrow();
            code = codeAtInterval(secret, -30_000L);
            service.confirm(user.getId(), WORKSHOP_ID, code);
            loginSecret = secret;
        }

        // The code for the current interval: the previous one was consumed during
        // confirmation, and OTP codes cannot be reused.
        String loginCode = codeAtInterval(loginSecret, 0L);

        AuthResult result;
        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            result = authenticateUserService.authenticate(new LoginCommand(
                    user.getEmail().value(), PASSWORD, WORKSHOP_ID, loginCode));
        }

        assertNotNull(result.accessToken());
        assertNotNull(result.refreshToken());
    }

    private String codeAtInterval(String secret, long offsetMillis) {
        GoogleAuthenticator reference = new GoogleAuthenticator();
        return String.format("%06d", reference.getTotpPassword(
                secret, Instant.now().toEpochMilli() + offsetMillis));
    }

    private User userInDatabase() {
        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            return userRepositoryPort.findByIdAndTenantId(user.getId(), new TenantId(WORKSHOP_ID)).orElseThrow();
        }
    }

    /**
     * Service instance configured with an in-memory notification port capturing deliveries.
     */
    private SecondFactorEnrollmentService serviceWith(NotificationPort recorder) {
        return new SecondFactorEnrollmentService(
                new TotpSecondFactorAdapter(),
                secondFactorRepositoryPort,
                userRepositoryPort,
                recorder,
                new TotpSecondFactorAdapter(),
                tokenSignerPort,
                unitOfWork);
    }
}
