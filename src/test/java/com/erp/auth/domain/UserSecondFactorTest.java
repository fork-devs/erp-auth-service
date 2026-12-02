package com.erp.auth.domain;

import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies enabling and disabling second-factor authentication in the domain aggregate.
 */
class UserSecondFactorTest {

    @Test
    @DisplayName("A newly created user has the second factor disabled")
    void newUserHasSecondFactorDisabled() {
        User user = createUser();

        assertFalse(user.isMfaEnabled(),
                "Second factor is not enabled automatically: it requires confirmed enrollment");
    }

    @Test
    @DisplayName("Enable operation activates it")
    void enableOperationActivatesIt() {
        User user = createUser();

        user.enableSecondFactor();

        assertTrue(user.isMfaEnabled());
    }

    @Test
    @DisplayName("Second factor can be disabled")
    void secondFactorCanBeDisabled() {
        User user = createUser();
        user.enableSecondFactor();

        user.disableSecondFactor();

        assertFalse(user.isMfaEnabled());
    }

    private User createUser() {
        return User.create(
                new TenantId(UUID.randomUUID()),
                Email.of("mfa@workshop.pe"),
                PasswordHash.of("$2a$12$hash"),
                "User",
                Set.of(new Role(UUID.randomUUID(), RoleCode.SERVICE_ADVISOR, "Advisor")));
    }
}
