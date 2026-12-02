package com.erp.auth.support;

import com.erp.auth.application.dto.command.LoginCommand;
import com.erp.auth.application.service.AuthenticateUserService;
import com.erp.auth.infrastructure.persistence.rls.TenantContextScope;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * User login is atomic.
 *
 * <p>Resetting the failed attempts counter and issuing the refresh token
 * are two writes. Without a common transaction boundary, a failure between
 * them would leave the counter reset to zero without issuing the token,
 * potentially resetting lockout limits inappropriately.
 */
class LoginAtomicityTest extends AbstractAuthAtomicityTest {

    @Autowired
    private AuthenticateUserService authenticateUserService;

    @Test
    void failureWhenPersistingRefreshTokenDoesNotLeaveFailedAttemptsReset() {
        // A failed attempt leaves the counter at 1.
        assertThrows(RuntimeException.class, () -> login("WrongPassword1!"));
        assertEquals(1, user().getFailedAttempts(), "Failed attempt must remain recorded");

        // Now a successful login whose token fails to be persisted.
        // The counter must NOT be reset: the authentication did not complete.
        failOnTokenWrite(new RuntimeException("cannot write token"));

        assertThrows(RuntimeException.class, () -> login(PASSWORD));

        assertEquals(1, user().getFailedAttempts(),
                "Attempt counter must not remain reset if the operation did not commit");
    }

    private void login(String password) {
        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            authenticateUserService.authenticate(new LoginCommand(email, password, WORKSHOP_ID));
        }
    }
}
