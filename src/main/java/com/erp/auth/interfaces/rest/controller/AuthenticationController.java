package com.erp.auth.interfaces.rest.controller;

import com.erp.auth.application.dto.command.AcceptInvitationCommand;
import com.erp.auth.application.dto.command.ForgotPasswordCommand;
import com.erp.auth.application.dto.command.GoogleLoginCommand;
import com.erp.auth.application.dto.command.LoginCommand;
import com.erp.auth.application.dto.command.RefreshTokenCommand;
import com.erp.auth.application.dto.command.RegisterUserCommand;
import com.erp.auth.application.dto.command.ResetPasswordCommand;
import com.erp.auth.application.dto.command.SendOtpCommand;
import com.erp.auth.application.dto.command.VerifyOtpCommand;
import com.erp.auth.application.dto.result.AuthResult;
import com.erp.auth.application.dto.result.InvitationDetailsResult;
import com.erp.auth.application.usecase.AcceptInvitationUseCase;
import com.erp.auth.application.usecase.AuthenticateUserUseCase;
import com.erp.auth.application.usecase.GetInvitationUseCase;
import com.erp.auth.application.usecase.GoogleLoginUseCase;
import com.erp.auth.application.usecase.PasswordResetUseCase;
import com.erp.auth.application.usecase.RefreshTokenUseCase;
import com.erp.auth.application.usecase.RegisterUserUseCase;
import com.erp.auth.application.usecase.RevokeAccessTokenUseCase;
import com.erp.auth.application.usecase.RevokeTokenUseCase;
import com.erp.auth.application.usecase.SendOtpUseCase;
import com.erp.auth.application.usecase.VerifyOtpUseCase;
import com.erp.auth.application.verification.VerificationAttempt;
import com.erp.auth.application.verification.VerificationChallengeRequest;
import com.erp.auth.application.verification.VerificationMethod;
import com.erp.auth.application.verification.VerificationStrategyRegistry;
import com.erp.auth.interfaces.rest.dto.request.SendVerificationRequest;
import com.erp.auth.interfaces.rest.dto.request.VerifyChallengeRequest;
import com.erp.auth.domain.exception.InvalidOtpException;
import com.erp.auth.domain.model.OtpVerification;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.port.DniVerificationPort;
import com.erp.auth.domain.port.OtpVerificationRepositoryPort;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.TenantId;
import com.erp.auth.infrastructure.persistence.rls.TenantContextScope;
import com.erp.auth.interfaces.rest.dto.request.AcceptInvitationRequest;
import com.erp.auth.interfaces.rest.dto.request.ForgotPasswordRequest;
import com.erp.auth.interfaces.rest.dto.request.GoogleLoginRequest;
import com.erp.auth.interfaces.rest.dto.request.LoginRequest;
import com.erp.auth.interfaces.rest.dto.request.PublicRegistrationRequest;
import com.erp.auth.interfaces.rest.dto.request.RefreshTokenRequest;
import com.erp.auth.interfaces.rest.dto.request.ResetPasswordRequest;
import com.erp.auth.interfaces.rest.dto.request.SendOtpRequest;
import com.erp.auth.interfaces.rest.dto.request.VerifyOtpRequest;
import com.erp.auth.interfaces.rest.dto.response.AuthResponse;
import com.erp.auth.interfaces.rest.dto.response.InvitationDetailsResponse;
import com.erp.auth.interfaces.rest.dto.response.MessageResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/authentication")
@Tag(name = "Authentication Canonical", description = "Canonical authentication and session management endpoints")
public class AuthenticationController {

    private final AuthenticateUserUseCase authenticateUserUseCase;
    private final GoogleLoginUseCase googleLoginUseCase;
    private final RefreshTokenUseCase refreshTokenUseCase;
    private final RevokeAccessTokenUseCase revokeAccessTokenUseCase;
    private final RevokeTokenUseCase revokeTokenUseCase;
    private final PasswordResetUseCase passwordResetUseCase;
    private final SendOtpUseCase sendOtpUseCase;
    private final VerifyOtpUseCase verifyOtpUseCase;
    private final AcceptInvitationUseCase acceptInvitationUseCase;
    private final GetInvitationUseCase getInvitationUseCase;
    private final RegisterUserUseCase registerUserUseCase;
    private final OtpVerificationRepositoryPort otpVerificationRepositoryPort;
    private final DniVerificationPort dniVerificationPort;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private VerificationStrategyRegistry verificationStrategyRegistry;

    public AuthenticationController(
            AuthenticateUserUseCase authenticateUserUseCase,
            GoogleLoginUseCase googleLoginUseCase,
            RefreshTokenUseCase refreshTokenUseCase,
            RevokeAccessTokenUseCase revokeAccessTokenUseCase,
            RevokeTokenUseCase revokeTokenUseCase,
            PasswordResetUseCase passwordResetUseCase,
            SendOtpUseCase sendOtpUseCase,
            VerifyOtpUseCase verifyOtpUseCase) {
        this(authenticateUserUseCase, googleLoginUseCase, refreshTokenUseCase,
                revokeAccessTokenUseCase, revokeTokenUseCase, passwordResetUseCase,
                sendOtpUseCase, verifyOtpUseCase, null, null, null, null, null);
    }

    public AuthenticationController(
            AuthenticateUserUseCase authenticateUserUseCase,
            GoogleLoginUseCase googleLoginUseCase,
            RefreshTokenUseCase refreshTokenUseCase,
            RevokeAccessTokenUseCase revokeAccessTokenUseCase,
            RevokeTokenUseCase revokeTokenUseCase,
            PasswordResetUseCase passwordResetUseCase,
            SendOtpUseCase sendOtpUseCase,
            VerifyOtpUseCase verifyOtpUseCase,
            AcceptInvitationUseCase acceptInvitationUseCase,
            GetInvitationUseCase getInvitationUseCase) {
        this(authenticateUserUseCase, googleLoginUseCase, refreshTokenUseCase,
                revokeAccessTokenUseCase, revokeTokenUseCase, passwordResetUseCase,
                sendOtpUseCase, verifyOtpUseCase, acceptInvitationUseCase, getInvitationUseCase, null, null, null);
    }

    public AuthenticationController(
            AuthenticateUserUseCase authenticateUserUseCase,
            GoogleLoginUseCase googleLoginUseCase,
            RefreshTokenUseCase refreshTokenUseCase,
            RevokeAccessTokenUseCase revokeAccessTokenUseCase,
            RevokeTokenUseCase revokeTokenUseCase,
            PasswordResetUseCase passwordResetUseCase,
            SendOtpUseCase sendOtpUseCase,
            VerifyOtpUseCase verifyOtpUseCase,
            AcceptInvitationUseCase acceptInvitationUseCase,
            GetInvitationUseCase getInvitationUseCase,
            RegisterUserUseCase registerUserUseCase,
            OtpVerificationRepositoryPort otpVerificationRepositoryPort) {
        this(authenticateUserUseCase, googleLoginUseCase, refreshTokenUseCase,
                revokeAccessTokenUseCase, revokeTokenUseCase, passwordResetUseCase,
                sendOtpUseCase, verifyOtpUseCase, acceptInvitationUseCase, getInvitationUseCase,
                registerUserUseCase, otpVerificationRepositoryPort, null);
    }

    @org.springframework.beans.factory.annotation.Autowired
    public AuthenticationController(
            AuthenticateUserUseCase authenticateUserUseCase,
            GoogleLoginUseCase googleLoginUseCase,
            RefreshTokenUseCase refreshTokenUseCase,
            RevokeAccessTokenUseCase revokeAccessTokenUseCase,
            RevokeTokenUseCase revokeTokenUseCase,
            PasswordResetUseCase passwordResetUseCase,
            SendOtpUseCase sendOtpUseCase,
            VerifyOtpUseCase verifyOtpUseCase,
            @org.springframework.beans.factory.annotation.Autowired(required = false) AcceptInvitationUseCase acceptInvitationUseCase,
            @org.springframework.beans.factory.annotation.Autowired(required = false) GetInvitationUseCase getInvitationUseCase,
            @org.springframework.beans.factory.annotation.Autowired(required = false) RegisterUserUseCase registerUserUseCase,
            @org.springframework.beans.factory.annotation.Autowired(required = false) OtpVerificationRepositoryPort otpVerificationRepositoryPort,
            @org.springframework.beans.factory.annotation.Autowired(required = false) DniVerificationPort dniVerificationPort) {
        this.authenticateUserUseCase = authenticateUserUseCase;
        this.googleLoginUseCase = googleLoginUseCase;
        this.refreshTokenUseCase = refreshTokenUseCase;
        this.revokeAccessTokenUseCase = revokeAccessTokenUseCase;
        this.revokeTokenUseCase = revokeTokenUseCase;
        this.passwordResetUseCase = passwordResetUseCase;
        this.sendOtpUseCase = sendOtpUseCase;
        this.verifyOtpUseCase = verifyOtpUseCase;
        this.acceptInvitationUseCase = acceptInvitationUseCase;
        this.getInvitationUseCase = getInvitationUseCase;
        this.registerUserUseCase = registerUserUseCase;
        this.otpVerificationRepositoryPort = otpVerificationRepositoryPort;
        this.dniVerificationPort = dniVerificationPort;
    }

    @PostMapping("/sessions")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Sign in (Sessions)", description = "Authenticates a user with credentials, issuing Access Token + Refresh Token")
    public ResponseEntity<AuthResponse> createSession(@Valid @RequestBody LoginRequest request) {
        LoginCommand command = new LoginCommand(request.email(), request.password(), request.tenantId());
        AuthResult result;
        try (TenantContextScope scope = TenantContextScope.forTenant(request.tenantId())) {
            result = authenticateUserUseCase.authenticate(command);
        }

        return ResponseEntity.ok(toAuthResponse(result));
    }

    @PostMapping("/sessions/google")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Google OAuth login", description = "Authenticates a user with a Google ID Token and auto-provisions the account if new")
    public ResponseEntity<AuthResponse> loginWithGoogle(@Valid @RequestBody GoogleLoginRequest request) {
        GoogleLoginCommand command = new GoogleLoginCommand(request.idToken(), request.tenantId());
        AuthResult result;
        try (TenantContextScope scope = TenantContextScope.forTenant(request.tenantId())) {
            result = googleLoginUseCase.loginWithGoogle(command);
        }

        return ResponseEntity.ok(toAuthResponse(result));
    }

    @PostMapping("/sessions/refresh")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Refresh session", description = "Exchanges a refresh token for a new credential pair with single-use rotation")
    public ResponseEntity<AuthResponse> refreshSession(@Valid @RequestBody RefreshTokenRequest request) {
        RefreshTokenCommand command = new RefreshTokenCommand(request.refreshToken(), request.tenantId());
        AuthResult result;
        try (TenantContextScope scope = TenantContextScope.forTenant(request.tenantId())) {
            result = refreshTokenUseCase.refreshToken(command);
        }

        return ResponseEntity.ok(toAuthResponse(result));
    }

    @DeleteMapping("/sessions")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Sign out (Logout)", description = "Revokes the refresh token and optional access token sent")
    public ResponseEntity<Void> logoutSession(
            @RequestBody(required = false) RefreshTokenRequest request,
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization) {
        if (request != null && request.refreshToken() != null && !request.refreshToken().isBlank()) {
            try (TenantContextScope scope = TenantContextScope.forTenant(request.tenantId())) {
                revokeTokenUseCase.revokeToken(request.refreshToken());
            }
        }

        if (authorization != null && authorization.startsWith("Bearer ")) {
            revokeAccessTokenUseCase.revokeAccessToken(authorization.substring(7).trim());
        }

        return ResponseEntity.noContent().build();
    }

    @PostMapping("/password-recoveries")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Request password recovery", description = "Sends a recovery link email with an anti-enumeration response")
    public ResponseEntity<MessageResponse> requestPasswordRecovery(@Valid @RequestBody ForgotPasswordRequest request) {
        try (TenantContextScope scope = TenantContextScope.forTenant(request.tenantId())) {
            passwordResetUseCase.requestPasswordReset(new ForgotPasswordCommand(request.email(), request.tenantId()));
        }
        return ResponseEntity.ok(MessageResponse.of("If the email is registered, a recovery link has been sent"));
    }

    @PostMapping("/password-resets")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Reset password", description = "Applies a new password with a recovery token and revokes previous sessions")
    public ResponseEntity<MessageResponse> resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
        try (TenantContextScope scope = TenantContextScope.forTenant(request.tenantId())) {
            passwordResetUseCase.resetPassword(
                    new ResetPasswordCommand(request.token(), request.newPassword(), request.tenantId()));
        }
        return ResponseEntity.ok(MessageResponse.of("Password updated successfully"));
    }

    @PostMapping("/otp/send")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Send OTP code", description = "Generates and sends a temporary 6-digit numeric code to the specified email")
    public ResponseEntity<MessageResponse> sendOtp(@Valid @RequestBody SendOtpRequest request) {
        if (verificationStrategyRegistry != null) {
            verificationStrategyRegistry.sendChallenge(
                    new VerificationChallengeRequest(request.email(), VerificationMethod.EMAIL_OTP));
        } else {
            sendOtpUseCase.sendOtp(new SendOtpCommand(request.email()));
        }
        return ResponseEntity.ok(MessageResponse.of("OTP code sent successfully"));
    }

    @PostMapping("/otp/verify")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Verify OTP code", description = "Validates the temporary 6-digit code submitted by the user")
    public ResponseEntity<MessageResponse> verifyOtp(@Valid @RequestBody VerifyOtpRequest request) {
        if (verificationStrategyRegistry != null) {
            verificationStrategyRegistry.verifyChallenge(
                    new VerificationAttempt(request.email(), request.code(), VerificationMethod.EMAIL_OTP));
        } else {
            verifyOtpUseCase.verifyOtp(new VerifyOtpCommand(request.email(), request.code()));
        }
        return ResponseEntity.ok(MessageResponse.of("OTP code verified successfully"));
    }

    @PostMapping("/verifications/send")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Send verification challenge", description = "Dispatches a verification challenge using the selected strategy (EMAIL_OTP or EMAIL_MAGIC_LINK)")
    public ResponseEntity<MessageResponse> sendVerification(@Valid @RequestBody SendVerificationRequest request) {
        VerificationMethod method = request.method() != null ? request.method() : VerificationMethod.EMAIL_OTP;
        if (verificationStrategyRegistry != null) {
            verificationStrategyRegistry.sendChallenge(
                    new VerificationChallengeRequest(request.email(), method, request.metadata()));
        } else if (method == VerificationMethod.EMAIL_OTP) {
            sendOtpUseCase.sendOtp(new SendOtpCommand(request.email()));
        } else {
            throw new IllegalStateException("VerificationStrategyRegistry is not configured");
        }
        return ResponseEntity.ok(MessageResponse.of("Verification challenge sent successfully"));
    }

    @PostMapping("/verifications/verify")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Verify challenge proof", description = "Validates the verification proof using the selected strategy (EMAIL_OTP or EMAIL_MAGIC_LINK)")
    public ResponseEntity<MessageResponse> verifyChallenge(@Valid @RequestBody VerifyChallengeRequest request) {
        VerificationMethod method = request.method() != null ? request.method() : VerificationMethod.EMAIL_OTP;
        if (verificationStrategyRegistry != null) {
            verificationStrategyRegistry.verifyChallenge(
                    new VerificationAttempt(request.email(), request.proof(), method));
        } else if (method == VerificationMethod.EMAIL_OTP) {
            verifyOtpUseCase.verifyOtp(new VerifyOtpCommand(request.email(), request.proof()));
        } else {
            throw new IllegalStateException("VerificationStrategyRegistry is not configured");
        }
        return ResponseEntity.ok(MessageResponse.of("Verification completed successfully"));
    }

    @GetMapping("/invitations/{token}")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Get invitation by token", description = "Validates and returns details of an active invitation")
    public ResponseEntity<InvitationDetailsResponse> getInvitation(@PathVariable String token) {
        if (getInvitationUseCase == null) {
            throw new IllegalStateException("GetInvitationUseCase is not configured");
        }
        InvitationDetailsResult result = getInvitationUseCase.getInvitation(token);
        return ResponseEntity.ok(new InvitationDetailsResponse(
                result.id(),
                result.tenantId(),
                result.email(),
                result.fullName(),
                result.role(),
                result.valid(),
                result.expiresAt()
        ));
    }

    @PostMapping("/invitations/accept")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Accept invitation and set password", description = "Activates the collaborator account and issues session credentials")
    public ResponseEntity<AuthResponse> acceptInvitation(@Valid @RequestBody AcceptInvitationRequest request) {
        if (acceptInvitationUseCase == null) {
            throw new IllegalStateException("AcceptInvitationUseCase is not configured");
        }
        InvitationDetailsResult details = getInvitationUseCase.getInvitation(request.token());
        AuthResult result;
        try (TenantContextScope scope = TenantContextScope.forTenant(details.tenantId())) {
            result = acceptInvitationUseCase.accept(
                    new AcceptInvitationCommand(request.token(), request.password()));
        }
        return ResponseEntity.ok(toAuthResponse(result));
    }

    @PostMapping("/registrations")
    @PreAuthorize("permitAll()")
    @Operation(summary = "Public self-registration with verified OTP", description = "Registers a workshop owner (WORKSHOP_ADMIN) or customer (CUSTOMER) after verifying their email via OTP and issues session credentials")
    public ResponseEntity<AuthResponse> registerPublic(@Valid @RequestBody PublicRegistrationRequest request) {
        if (registerUserUseCase == null || otpVerificationRepositoryPort == null || dniVerificationPort == null) {
            throw new IllegalStateException("Public registration dependencies are not configured");
        }
        String normalizedType = request.accountType().trim().toUpperCase();
        RoleCode targetRole = switch (normalizedType) {
            case "OWNER", "WORKSHOP_ADMIN" -> RoleCode.WORKSHOP_ADMIN;
            case "CUSTOMER" -> RoleCode.CUSTOMER;
            default -> throw new IllegalArgumentException("Unsupported accountType. Allowed values: OWNER, CUSTOMER");
        };

        // Step 1: Verify email OTP before any persistence
        OtpVerification latestOtp = otpVerificationRepositoryPort.findLatestByEmail(Email.of(request.email()))
                .orElseThrow(() -> new InvalidOtpException("Email must be verified with OTP before registering"));
        if (!latestOtp.isVerified() || latestOtp.isExpired(java.time.Clock.systemUTC())) {
            throw new InvalidOtpException("OTP verification is missing, unverified, or expired");
        }

        // Step 2: Verify DNI against integration hub (RENIEC) before any persistence
        DniVerificationPort.DniVerificationResult dniResult = dniVerificationPort.verifyDni(request.documentNumber());
        if (dniResult == null || !dniResult.valid()) {
            throw new IllegalArgumentException("DNI could not be verified: " + request.documentNumber());
        }

        String resolvedFullName = (dniResult.fullName() != null && !dniResult.fullName().isBlank())
                ? dniResult.fullName()
                : request.fullName();

        java.util.UUID resolvedTenantId = request.tenantId() != null
                ? request.tenantId()
                : java.util.UUID.randomUUID();

        AuthResult authResult;
        try (TenantContextScope scope = TenantContextScope.forTenant(resolvedTenantId)) {
            registerUserUseCase.register(new RegisterUserCommand(
                    new TenantId(resolvedTenantId),
                    request.email(),
                    request.password(),
                    resolvedFullName,
                    java.util.Set.of(targetRole),
                    RoleCode.SUPERADMIN
            ));
            authResult = authenticateUserUseCase.authenticate(
                    new LoginCommand(request.email(), request.password(), resolvedTenantId));
        }
        return ResponseEntity.status(HttpStatus.CREATED).body(toAuthResponse(authResult));
    }

    private AuthResponse toAuthResponse(AuthResult result) {
        return new AuthResponse(
                result.accessToken(),
                result.accessTokenId(),
                result.refreshToken(),
                result.tokenType(),
                result.expiresInSeconds(),
                result.userId(),
                result.tenantId(),
                result.email(),
                result.fullName(),
                result.roles()
        );
    }
}
