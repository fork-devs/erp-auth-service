package com.erp.auth.application.service;

import com.erp.auth.application.dto.command.RefreshTokenCommand;
import com.erp.auth.application.logging.AuthEventLogger;
import com.erp.auth.application.dto.result.AuthResult;
import com.erp.auth.application.usecase.RefreshTokenUseCase;
import com.erp.auth.application.usecase.RevokeTokenUseCase;
import com.erp.auth.domain.exception.AccountLockedException;
import com.erp.auth.domain.exception.InvalidTokenException;
import com.erp.auth.domain.exception.TokenExpiredException;
import com.erp.auth.domain.exception.TokenRevokedException;
import com.erp.auth.domain.exception.UserNotFoundException;
import com.erp.auth.domain.model.RefreshToken;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.port.RefreshTokenRepositoryPort;
import com.erp.auth.domain.port.TokenSignerPort;
import com.erp.auth.domain.port.UnitOfWork;
import com.erp.auth.domain.port.UserRepositoryPort;
import com.erp.auth.domain.valueobject.TenantId;
import com.erp.auth.domain.valueobject.UserId;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class RefreshTokenService implements RefreshTokenUseCase, RevokeTokenUseCase {

    private static final Logger log = LoggerFactory.getLogger(RefreshTokenService.class);

    private final RefreshTokenRepositoryPort refreshTokenRepositoryPort;
    private final UserRepositoryPort userRepositoryPort;
    private final TokenSignerPort tokenSignerPort;
    private final UnitOfWork unitOfWork;

    public RefreshTokenService(
            RefreshTokenRepositoryPort refreshTokenRepositoryPort,
            UserRepositoryPort userRepositoryPort,
            TokenSignerPort tokenSignerPort,
            UnitOfWork unitOfWork) {
        this.refreshTokenRepositoryPort = refreshTokenRepositoryPort;
        this.userRepositoryPort = userRepositoryPort;
        this.tokenSignerPort = tokenSignerPort;
        this.unitOfWork = unitOfWork;
    }

    @Override
    public AuthResult refreshToken(RefreshTokenCommand command) {
        if (command.refreshToken() == null || command.refreshToken().trim().isEmpty()) {
            throw new InvalidTokenException("Refresh token is required");
        }

        if (command.tenantId() == null) {
            throw new IllegalArgumentException("Tenant ID is required to refresh the token");
        }

        String tokenHash = tokenSignerPort.hashToken(command.refreshToken().trim());
        Optional<RefreshToken> tokenOpt =
                refreshTokenRepositoryPort.findByTokenHashAndTenantId(tokenHash, command.tenantId());

        if (tokenOpt.isEmpty()) {
            throw new InvalidTokenException("Refresh token not found");
        }

        RefreshToken token = tokenOpt.get();

        if (token.isRevoked()) {
            // Refresh Token reuse detection (RFC 6749 / RFC 6819)
            // If a previously rotated/revoked token is presented, assume compromise and revoke all sessions
            unitOfWork.runInTransaction(() -> {
                refreshTokenRepositoryPort.revokeAllByUserId(new UserId(token.getUserId()), new TenantId(token.getTenantId()));
            });
            AuthEventLogger.registrar("alerta_reuso_refresh_token", token.getTenantId(), token.getUserId(), null, "fallo",
                    Map.of("motivo", "deteccion_reuso_token_rotado"));
            log.error("SECURITY ALERT: Refresh Token reuse detected for user {} in tenant {}. All sessions have been revoked.",
                    token.getUserId(), token.getTenantId());
            throw new TokenRevokedException();
        }

        if (Instant.now().isAfter(token.getExpiresAt())) {
            throw new TokenExpiredException();
        }

        // Rotation is committed as a single atomic operation: revoking the
        // previous token and issuing the new token must succeed together.
        return unitOfWork.callInTransaction(() -> {
            // Strict rotation: revoke previous token
            token.revoke();
            refreshTokenRepositoryPort.save(token);

            User user = userRepositoryPort.findByIdAndTenantId(token.getUserId(), new TenantId(token.getTenantId()))
                    .orElseThrow(() -> new UserNotFoundException(token.getUserId().toString()));

            if (user.isAccountLocked()) {
                throw new AccountLockedException(user.getLockedUntil());
            }

            // Generate new Access Token and Refresh Token
            String newAccessToken = tokenSignerPort.generateAccessToken(user);
            String newRawRefreshToken = tokenSignerPort.generateRefreshToken(user);
            String newRefreshTokenHash = tokenSignerPort.hashToken(newRawRefreshToken);
            Instant newRefreshTokenExpiry = Instant.now().plus(tokenSignerPort.getRefreshTokenDuration());

            RefreshToken newRefreshTokenEntity = RefreshToken.create(user.getId(), user.getTenantId().value(),
                    newRefreshTokenHash, newRefreshTokenExpiry);
            refreshTokenRepositoryPort.save(newRefreshTokenEntity);

            Set<String> roleCodes = user.getRoles().stream()
                    .map(r -> r.getCode().name())
                    .collect(Collectors.toSet());

            AuthEventLogger.registrar("token_refresco_rotado", user.getTenantId().value(), user.getId(), null,
                    "ok", Map.of());
            return new AuthResult(
                    newAccessToken,
                    tokenSignerPort.extractTokenId(newAccessToken),
                    newRawRefreshToken,
                    "Bearer",
                    tokenSignerPort.getAccessTokenDuration().toSeconds(),
                    user.getId(),
                    user.getTenantId().value(),
                    user.getEmail().value(),
                    user.getFullName(),
                    roleCodes
            );
        });
    }

    @Override
    public void revokeToken(String refreshToken) {
        if (refreshToken != null && !refreshToken.trim().isEmpty()) {
            String tokenHash = tokenSignerPort.hashToken(refreshToken.trim());
            unitOfWork.runInTransaction(() -> refreshTokenRepositoryPort.revokeByTokenHash(tokenHash));
        }
    }

    @Override
    public void revokeAllByUserId(UserId userId, TenantId tenantId) {
        if (userId == null || tenantId == null) {
            throw new IllegalArgumentException("UserId and TenantId cannot be null for global user session revocation");
        }
        unitOfWork.runInTransaction(() -> {
            refreshTokenRepositoryPort.revokeAllByUserId(userId, tenantId);
        });
        AuthEventLogger.registrar("sesiones_usuario_revocadas", tenantId.value(), userId.value(), null, "ok", Map.of());
        log.info("All sessions for user {} in tenant {} have been revoked", userId, tenantId);
    }

    @Override
    public void revokeAllUserTokens(UUID userId) {
        throw new UnsupportedOperationException("Multi-tenant safety: revokeAllUserTokens requires TenantId");
    }
}
