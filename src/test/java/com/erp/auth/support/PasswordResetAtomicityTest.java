package com.erp.auth.support;

import com.erp.auth.application.dto.command.ResetPasswordCommand;
import com.erp.auth.application.service.PasswordResetService;
import com.erp.auth.domain.model.PasswordResetToken;
import com.erp.auth.infrastructure.persistence.rls.TenantContextScope;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Password reset operations are atomic.
 *
 * <p>Marking the token as used, updating the password hash, and revoking
 * existing sessions constitute three distinct writes. Without a common transaction
 * boundary, a failure between them leaves the token consumed while the password
 * remains unchanged, requiring the user to request a new token.
 */
class PasswordResetAtomicityTest extends AbstractAuthAtomicityTest {

    @Autowired
    private PasswordResetService passwordResetService;

    @Test
    void failureWhenChangingPasswordDoesNotLeaveTokenConsumed() {
        String rawToken = createResetToken();
        String hash = tokenSignerPort.hashToken(rawToken);

        failOnUserWrite(new RuntimeException("cannot write user"));

        assertThrows(RuntimeException.class, () -> resetPassword(rawToken));

        PasswordResetToken token = findResetToken(hash);
        assertTrue(token.isValid(),
                "Reset token must not remain consumed if the password was not changed");
    }

    private void resetPassword(String rawToken) {
        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            passwordResetService.resetPassword(new ResetPasswordCommand(rawToken, "NewPassword1!", WORKSHOP_ID));
        }
    }

    private String createResetToken() {
        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            String raw = tokenSignerPort.generatePasswordResetToken(user().getId());
            String hash = tokenSignerPort.hashToken(raw);
            unitOfWork.runInTransaction(() -> passwordResetTokenRepositoryPort.save(
                    PasswordResetToken.create(user().getId(), WORKSHOP_ID, hash, Instant.now().plusSeconds(3600))));
            return raw;
        }
    }

    private PasswordResetToken findResetToken(String hash) {
        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            return passwordResetTokenRepositoryPort.findByTokenHashAndTenantId(hash, WORKSHOP_ID).orElseThrow();
        }
    }
}
