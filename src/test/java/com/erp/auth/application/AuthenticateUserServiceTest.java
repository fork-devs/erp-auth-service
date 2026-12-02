package com.erp.auth.application;

import com.erp.auth.application.dto.command.LoginCommand;
import com.erp.auth.application.dto.result.AuthResult;
import com.erp.auth.application.service.AuthenticateUserService;
import com.erp.auth.domain.exception.AccountLockedException;
import com.erp.auth.domain.exception.InvalidCredentialsException;
import com.erp.auth.domain.model.RefreshToken;
import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.port.PasswordEncoderPort;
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
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthenticateUserServiceTest {

    @Mock
    private UserRepositoryPort userRepositoryPort;

    @Mock
    private RefreshTokenRepositoryPort refreshTokenRepositoryPort;

    @Mock
    private PasswordEncoderPort passwordEncoderPort;

    @Mock
    private TokenSignerPort tokenSignerPort;

    @Mock
    private com.erp.auth.domain.port.SecondFactorPort secondFactorPort;

    @Mock
    private com.erp.auth.domain.port.SecondFactorRepositoryPort secondFactorRepositoryPort;

    private AuthenticateUserService authenticateUserService;
    private TenantId tenantId;

    private User sampleUser;
    private final String rawPassword = "SecurePassword123!";

    @BeforeEach
    void setUp() {
        authenticateUserService = new AuthenticateUserService(
                userRepositoryPort,
                refreshTokenRepositoryPort,
                passwordEncoderPort,
                tokenSignerPort,
                5,
                Duration.ofMinutes(15),
                secondFactorPort,
                secondFactorRepositoryPort,
                DirectUnitOfWork.INSTANCE
        );

        tenantId = TenantId.generate();
        Email email = Email.of("admin@workshop.pe");
        PasswordHash passwordHash = PasswordHash.of("$2a$12$hashedPasswordExample");
        Role role = Role.create(RoleCode.WORKSHOP_ADMIN, "Administrator");

        sampleUser = User.create(tenantId, email, passwordHash, "General Admin", Set.of(role));
    }

    @Test
    @DisplayName("Should authenticate successfully and return Access Token and Refresh Token")
    void shouldAuthenticateSuccessfully() {
        LoginCommand command = new LoginCommand("admin@workshop.pe", rawPassword, tenantId.value());

        when(userRepositoryPort.findByEmailAndTenantId(Email.of("admin@workshop.pe"), tenantId)).thenReturn(Optional.of(sampleUser));
        when(passwordEncoderPort.matches(rawPassword, sampleUser.getPasswordHash().value())).thenReturn(true);
        when(tokenSignerPort.generateAccessToken(sampleUser)).thenReturn("eyJhbGciOiJSUzI1NiJ9.mockToken");
        when(tokenSignerPort.generateRefreshToken(any(User.class))).thenReturn("mockRefreshTokenRaw");
        when(tokenSignerPort.extractTokenId(anyString())).thenReturn("test-token-id");
        when(tokenSignerPort.hashToken("mockRefreshTokenRaw")).thenReturn("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        when(tokenSignerPort.getAccessTokenDuration()).thenReturn(Duration.ofMinutes(15));
        when(tokenSignerPort.getRefreshTokenDuration()).thenReturn(Duration.ofDays(7));

        AuthResult result = authenticateUserService.authenticate(command);

        assertNotNull(result);
        assertEquals("eyJhbGciOiJSUzI1NiJ9.mockToken", result.accessToken());
        assertEquals("mockRefreshTokenRaw", result.refreshToken());
        assertEquals("Bearer", result.tokenType());
        assertEquals(sampleUser.getEmail().value(), result.email());
        assertTrue(result.roles().contains("WORKSHOP_ADMIN"));

        verify(userRepositoryPort, times(1)).save(sampleUser);
        verify(refreshTokenRepositoryPort, times(1)).save(any(RefreshToken.class));
    }

    @Test
    @DisplayName("Should increment failed attempts and throw InvalidCredentialsException on wrong password")
    void shouldFailAndIncrementAttemptsOnWrongPassword() {
        LoginCommand command = new LoginCommand("admin@workshop.pe", "WrongPassword", tenantId.value());

        when(userRepositoryPort.findByEmailAndTenantId(Email.of("admin@workshop.pe"), tenantId)).thenReturn(Optional.of(sampleUser));
        when(passwordEncoderPort.matches("WrongPassword", sampleUser.getPasswordHash().value())).thenReturn(false);

        assertThrows(InvalidCredentialsException.class, () -> authenticateUserService.authenticate(command));

        // The counter is incremented ATOMICALLY IN THE DATABASE: two concurrent
        // attempts cannot start from the same value. The test verifies that the
        // atomic increment method is invoked rather than an in-memory update.
        verify(userRepositoryPort, times(1)).incrementFailedAttempts(
                eq(sampleUser.getId()), eq(5), eq(Duration.ofMinutes(15)));
        verify(userRepositoryPort, never()).save(sampleUser);
    }

    @Test
    @DisplayName("Should throw AccountLockedException when the account is locked")
    void shouldThrowAccountLockedWhenAlreadyLocked() {
        sampleUser.recordFailedAttempt(1, Duration.ofMinutes(15));
        LoginCommand command = new LoginCommand("admin@workshop.pe", rawPassword, tenantId.value());

        when(userRepositoryPort.findByEmailAndTenantId(Email.of("admin@workshop.pe"), tenantId)).thenReturn(Optional.of(sampleUser));

        assertThrows(AccountLockedException.class, () -> authenticateUserService.authenticate(command));

        // The password is ALSO verified when the account is locked. If not verified,
        // response time differences would reveal account state, allowing attackers
        // to distinguish "locked" from "nonexistent".
        verify(passwordEncoderPort, times(1)).matches(rawPassword, sampleUser.getPasswordHash().value());
    }

    @Test
    @DisplayName("Should authenticate without tenantId by resolving tenant from email")
    void shouldAuthenticateWithoutTenantIdByResolvingEmail() {
        LoginCommand command = new LoginCommand("admin@workshop.pe", rawPassword, null);

        when(userRepositoryPort.findByEmail(Email.of("admin@workshop.pe"))).thenReturn(Optional.of(sampleUser));
        when(userRepositoryPort.findByEmailAndTenantId(Email.of("admin@workshop.pe"), tenantId)).thenReturn(Optional.of(sampleUser));
        when(passwordEncoderPort.matches(rawPassword, sampleUser.getPasswordHash().value())).thenReturn(true);
        when(tokenSignerPort.generateAccessToken(sampleUser)).thenReturn("jwt-access-token");
        when(tokenSignerPort.extractTokenId("jwt-access-token")).thenReturn("jti-123");
        when(tokenSignerPort.generateRefreshToken(sampleUser)).thenReturn("raw-refresh-token");
        when(tokenSignerPort.hashToken("raw-refresh-token")).thenReturn("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        when(tokenSignerPort.getAccessTokenDuration()).thenReturn(Duration.ofMinutes(15));
        when(tokenSignerPort.getRefreshTokenDuration()).thenReturn(Duration.ofDays(7));

        AuthResult result = authenticateUserService.authenticate(command);

        assertNotNull(result);
        assertEquals(tenantId.value(), result.tenantId());
        assertEquals("jwt-access-token", result.accessToken());
        verify(userRepositoryPort, times(1)).findByEmail(Email.of("admin@workshop.pe"));
    }
}
