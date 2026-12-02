package com.erp.auth.application;

import com.erp.auth.application.dto.command.RefreshTokenCommand;
import com.erp.auth.application.dto.result.AuthResult;
import com.erp.auth.application.service.RefreshTokenService;
import com.erp.auth.domain.exception.TokenExpiredException;
import com.erp.auth.domain.exception.TokenRevokedException;
import com.erp.auth.domain.model.RefreshToken;
import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.port.RefreshTokenRepositoryPort;
import com.erp.auth.domain.port.TokenSignerPort;
import com.erp.auth.domain.port.UserRepositoryPort;
import com.erp.auth.support.DirectUnitOfWork;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RefreshTokenServiceTest {

    @Mock
    private RefreshTokenRepositoryPort refreshTokenRepositoryPort;

    @Mock
    private UserRepositoryPort userRepositoryPort;

    @Mock
    private TokenSignerPort tokenSignerPort;

    private RefreshTokenService refreshTokenService;
    private TenantId tenantId;
    private User sampleUser;
    private RefreshToken activeToken;
    private final String rawToken = "sampleRawRefreshToken";
    private final String tokenHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    @BeforeEach
    void setUp() {
        refreshTokenService = new RefreshTokenService(
                refreshTokenRepositoryPort,
                userRepositoryPort,
                tokenSignerPort,
                DirectUnitOfWork.INSTANCE
        );

        tenantId = TenantId.generate();
        Email email = Email.of("advisor@workshop.pe");
        PasswordHash passwordHash = PasswordHash.of("$2a$12$hashedPasswordExample");
        Role role = Role.create(RoleCode.SERVICE_ADVISOR, "Advisor");

        sampleUser = User.create(tenantId, email, passwordHash, "Juan Advisor", Set.of(role));
        activeToken = RefreshToken.create(sampleUser.getId(), tenantId.value(), tokenHash, Instant.now().plus(Duration.ofDays(7)));
    }

    @Test
    @DisplayName("Should rotate refresh token: revoke the previous one and issue a new token pair")
    void shouldRotateRefreshTokenSuccessfully() {
        RefreshTokenCommand command = new RefreshTokenCommand(rawToken, tenantId.value());

        when(tokenSignerPort.hashToken(rawToken)).thenReturn(tokenHash);
        when(refreshTokenRepositoryPort.findByTokenHashAndTenantId(tokenHash, tenantId.value())).thenReturn(Optional.of(activeToken));
        when(userRepositoryPort.findByIdAndTenantId(sampleUser.getId(), tenantId)).thenReturn(Optional.of(sampleUser));
        when(tokenSignerPort.generateAccessToken(sampleUser)).thenReturn("newSignedJwtToken");
        when(tokenSignerPort.generateRefreshToken(any(User.class))).thenReturn("newRawRefreshToken");
        when(tokenSignerPort.extractTokenId(anyString())).thenReturn("test-token-id");
        when(tokenSignerPort.hashToken("newRawRefreshToken")).thenReturn("f4c8996fb92427ae41e4649b934ca495991b7852b855e3b0c44298fc1c149afb");
        when(tokenSignerPort.getAccessTokenDuration()).thenReturn(Duration.ofMinutes(15));
        when(tokenSignerPort.getRefreshTokenDuration()).thenReturn(Duration.ofDays(7));

        AuthResult result = refreshTokenService.refreshToken(command);

        assertNotNull(result);
        assertEquals("newSignedJwtToken", result.accessToken());
        assertEquals("newRawRefreshToken", result.refreshToken());
        assertTrue(activeToken.isRevoked(), "The previous token must be revoked after use");

        verify(refreshTokenRepositoryPort, times(2)).save(any(RefreshToken.class));
    }

    @Test
    @DisplayName("Should throw TokenRevokedException when reusing a revoked refresh token and revoke all user sessions")
    void shouldThrowTokenRevokedWhenReusingToken() {
        activeToken.revoke();
        RefreshTokenCommand command = new RefreshTokenCommand(rawToken, tenantId.value());

        when(tokenSignerPort.hashToken(rawToken)).thenReturn(tokenHash);
        when(refreshTokenRepositoryPort.findByTokenHashAndTenantId(tokenHash, tenantId.value())).thenReturn(Optional.of(activeToken));

        assertThrows(TokenRevokedException.class, () -> refreshTokenService.refreshToken(command));

        // RFC 6749 / 6819: cascade revocation of all active user sessions upon detected reuse
        verify(refreshTokenRepositoryPort).revokeAllByUserId(new com.erp.auth.domain.valueobject.UserId(sampleUser.getId()), tenantId);
    }

    @Test
    @DisplayName("Should throw TokenExpiredException if the refresh token has expired")
    void shouldThrowTokenExpiredWhenTokenIsPastExpiry() {
        RefreshToken expiredToken = new RefreshToken(
                UUID.randomUUID(),
                sampleUser.getId(),
                tenantId.value(),
                tokenHash,
                Instant.now().minus(Duration.ofDays(1)),
                false,
                Instant.now().minus(Duration.ofDays(8))
        );

        RefreshTokenCommand command = new RefreshTokenCommand(rawToken, tenantId.value());

        when(tokenSignerPort.hashToken(rawToken)).thenReturn(tokenHash);
        when(refreshTokenRepositoryPort.findByTokenHashAndTenantId(tokenHash, tenantId.value())).thenReturn(Optional.of(expiredToken));

        assertThrows(TokenExpiredException.class, () -> refreshTokenService.refreshToken(command));
    }
}
