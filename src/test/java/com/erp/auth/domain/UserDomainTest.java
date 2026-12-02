package com.erp.auth.domain;

import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class UserDomainTest {

    @Test
    @DisplayName("Should lock account after reaching 5 failed attempts (QA-5)")
    void shouldLockAccountAfterFiveFailedAttempts() {
        TenantId tenantId = TenantId.generate();
        Email email = Email.of("technician@workshop.pe");
        PasswordHash passwordHash = PasswordHash.of("$2a$12$hashedPasswordExample");
        Role role = Role.create(RoleCode.TECHNICIAN, "Technician");

        User user = User.create(tenantId, email, passwordHash, "Carlos Mendez", Set.of(role));

        assertFalse(user.isAccountLocked(), "Account must start unlocked");
        assertEquals(0, user.getFailedAttempts());

        // Simulate 4 failed attempts
        for (int i = 1; i <= 4; i++) {
            user.recordFailedAttempt(5, Duration.ofMinutes(15));
            assertEquals(i, user.getFailedAttempts());
            assertFalse(user.isAccountLocked(), "Must not lock before the 5th attempt");
        }

        // 5th failed attempt
        user.recordFailedAttempt(5, Duration.ofMinutes(15));
        assertEquals(5, user.getFailedAttempts());
        assertTrue(user.isAccountLocked(), "Account must be locked on the 5th attempt");
        assertNotNull(user.getLockedUntil());
    }

    @Test
    @DisplayName("Successful login must reset the failed attempts counter to zero")
    void shouldResetFailedAttemptsOnSuccessfulLogin() {
        TenantId tenantId = TenantId.generate();
        Email email = Email.of("advisor@workshop.pe");
        PasswordHash passwordHash = PasswordHash.of("$2a$12$hashedPasswordExample");

        User user = User.create(tenantId, email, passwordHash, "Ana Rojas", Set.of());
        user.recordFailedAttempt(5, Duration.ofMinutes(15));
        user.recordFailedAttempt(5, Duration.ofMinutes(15));
        assertEquals(2, user.getFailedAttempts());

        user.recordSuccessfulLogin();
        assertEquals(0, user.getFailedAttempts());
        assertNull(user.getLockedUntil());
        assertFalse(user.isAccountLocked());
    }

    @Test
    @DisplayName("Should validate correct Email format and reject invalid ones")
    void shouldValidateEmailFormat() {
        assertDoesNotThrow(() -> Email.of("contact@autoworkshop.com"));
        assertThrows(IllegalArgumentException.class, () -> Email.of("invalid-email-without-at"));
        assertThrows(IllegalArgumentException.class, () -> Email.of(""));
    }
}
