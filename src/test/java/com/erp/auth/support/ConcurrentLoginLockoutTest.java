package com.erp.auth.support;

import com.erp.auth.application.dto.command.LoginCommand;
import com.erp.auth.application.service.AuthenticateUserService;
import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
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

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies that account lockout under concurrent failed login attempts is atomic and reliable.
 *
 * <p>Atomic database-level increments prevent lost updates from concurrent attempts.
 *
 * <p>See docs/doc-estado-implementacion.md, finding P1 6.23.
 */
class ConcurrentLoginLockoutTest extends AbstractPostgresIntegrationTest {

    private static final UUID WORKSHOP_ID = UUID.fromString("cccc2222-3333-4444-5555-666677778888");
    private static final String PASSWORD = "LongPassword1!";

    @Autowired
    private AuthenticateUserService authenticateUserService;

    @Autowired
    private UserRepositoryPort userRepositoryPort;

    @Autowired
    private RoleRepositoryPort roleRepositoryPort;

    @Autowired
    private UnitOfWork unitOfWork;

    @Autowired
    private com.erp.auth.domain.port.PasswordEncoderPort passwordEncoderPort;

    private String email;

    @BeforeEach
    void setUp() {
        email = "concurrent-" + UUID.randomUUID() + "@workshop.pe";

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
    }

    @Test
    @DisplayName("Ten concurrent failed attempts leave the counter at ten and the account locked")
    void tenConcurrentAttemptsLeaveCounterAtTen() throws Exception {
        int attempts = 10;
        ExecutorService executor = Executors.newFixedThreadPool(attempts);
        CountDownLatch allReady = new CountDownLatch(1);
        List<Throwable> failures = java.util.Collections.synchronizedList(new ArrayList<>());

        try {
            for (int i = 0; i < attempts; i++) {
                executor.submit(() -> {
                    try {
                        allReady.await(5, TimeUnit.SECONDS);
                        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
                            authenticateUserService.authenticate(
                                    new LoginCommand(email, "WrongPassword1!", WORKSHOP_ID));
                        }
                    } catch (Throwable t) {
                        failures.add(t);
                    }
                });
            }
            allReady.countDown();
            executor.shutdown();
            assertTrue(executor.awaitTermination(60, TimeUnit.SECONDS), "Attempts must finish");
        } finally {
            executor.shutdownNow();
        }

        User after = userInDatabase();

        assertEquals(attempts, after.getFailedAttempts(),
                "No increment may be lost: all ten concurrent attempts must be counted");
        assertTrue(after.isAccountLocked(),
                "With ten failed attempts, the account must be locked");
    }

    private User userInDatabase() {
        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            return userRepositoryPort.findByEmailAndTenantId(Email.of(email), new TenantId(WORKSHOP_ID)).orElseThrow();
        }
    }
}
