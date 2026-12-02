package com.erp.auth.support;

import com.erp.auth.application.dto.command.RefreshTokenCommand;
import com.erp.auth.application.service.RefreshTokenService;
import com.erp.auth.domain.model.RefreshToken;
import com.erp.auth.infrastructure.persistence.rls.TenantContextScope;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Refresh token rotation is atomic.
 *
 * <p>Revoking the previous token and issuing a new one are two writes. Without
 * a shared transaction boundary, a failure between them leaves the user stranded:
 * the old token is revoked while the replacement is never created.
 */
class RefreshTokenRotationAtomicityTest extends AbstractAuthAtomicityTest {

    @Autowired
    private RefreshTokenService refreshTokenService;

    @Test
    void failureWhenIssuingNewTokenRevertsRevocationOfPreviousToken() {
        String rawToken = createRefreshToken();
        String hash = tokenSignerPort.hashToken(rawToken);

        failOnTokenWrite(new RuntimeException("cannot write token"));

        assertThrows(RuntimeException.class, () -> refresh(rawToken));

        RefreshToken previous = findToken(hash);
        assertFalse(previous.isRevoked(),
                "Revocation of the previous token must be rolled back with it: the user keeps their session");
    }

    private void refresh(String rawToken) {
        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            refreshTokenService.refreshToken(new RefreshTokenCommand(rawToken, WORKSHOP_ID));
        }
    }

    private String createRefreshToken() {
        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            String raw = tokenSignerPort.generateRefreshToken(user());
            String hash = tokenSignerPort.hashToken(raw);
            unitOfWork.runInTransaction(() -> refreshTokenRepositoryPort.save(
                    RefreshToken.create(user().getId(), WORKSHOP_ID, hash, Instant.now().plusSeconds(3600))));
            return raw;
        }
    }

    private RefreshToken findToken(String hash) {
        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            return refreshTokenRepositoryPort.findByTokenHashAndTenantId(hash, WORKSHOP_ID).orElseThrow();
        }
    }
}
