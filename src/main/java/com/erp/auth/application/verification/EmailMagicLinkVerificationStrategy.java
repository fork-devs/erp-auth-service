package com.erp.auth.application.verification;

import com.erp.auth.domain.exception.InvalidOtpException;
import com.erp.auth.domain.exception.OtpMaxAttemptsExceededException;
import com.erp.auth.domain.exception.OtpRateLimitExceededException;
import com.erp.auth.domain.model.NotificationMessage;
import com.erp.auth.domain.model.OtpPurpose;
import com.erp.auth.domain.model.OtpVerification;
import com.erp.auth.domain.port.NotificationPort;
import com.erp.auth.domain.port.OtpCodeHasher;
import com.erp.auth.domain.port.OtpVerificationRepositoryPort;
import com.erp.auth.domain.port.UnitOfWork;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.OtpCodeHash;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;

/**
 * Verification strategy that issues single-use magic links via email.
 */
public class EmailMagicLinkVerificationStrategy implements VerificationStrategy {

    private static final Duration LINK_VALIDITY = Duration.ofMinutes(15);
    private static final Duration COOLDOWN_PERIOD = Duration.ofSeconds(60);
    private static final Duration LOCKOUT_PERIOD = Duration.ofMinutes(15);

    private final OtpVerificationRepositoryPort repositoryPort;
    private final NotificationPort notificationPort;
    private final UnitOfWork unitOfWork;
    private final OtpCodeHasher otpCodeHasher;
    private final Clock clock;
    private final String baseVerifyUrl;
    private final SecureRandom secureRandom = new SecureRandom();

    public EmailMagicLinkVerificationStrategy(OtpVerificationRepositoryPort repositoryPort,
                                              NotificationPort notificationPort,
                                              UnitOfWork unitOfWork,
                                              OtpCodeHasher otpCodeHasher,
                                              Clock clock,
                                              String baseVerifyUrl) {
        this.repositoryPort = Objects.requireNonNull(repositoryPort, "repositoryPort cannot be null");
        this.notificationPort = Objects.requireNonNull(notificationPort, "notificationPort cannot be null");
        this.unitOfWork = Objects.requireNonNull(unitOfWork, "unitOfWork cannot be null");
        this.otpCodeHasher = Objects.requireNonNull(otpCodeHasher, "otpCodeHasher cannot be null");
        this.clock = clock != null ? clock : Clock.systemUTC();
        this.baseVerifyUrl = (baseVerifyUrl != null && !baseVerifyUrl.isBlank())
                ? baseVerifyUrl.trim()
                : "https://app.driveos.pe/verify-email";
    }

    @Override
    public VerificationMethod supports() {
        return VerificationMethod.EMAIL_MAGIC_LINK;
    }

    @Override
    public void sendChallenge(VerificationChallengeRequest request) {
        Email email = new Email(request.recipient());
        Instant now = clock.instant();

        Optional<OtpVerification> latestOpt = repositoryPort.findLatestByEmail(email);
        if (latestOpt.isPresent()) {
            OtpVerification existing = latestOpt.get();
            if (existing.getAttempts() >= OtpVerification.MAX_ATTEMPTS
                    && now.isBefore(existing.getCreatedAt().plus(LOCKOUT_PERIOD))) {
                throw new OtpMaxAttemptsExceededException(
                        "Maximum verification attempts exceeded. Please try again in 15 minutes.");
            }
            if (!existing.isVerified() && now.isBefore(existing.getCreatedAt().plus(COOLDOWN_PERIOD))) {
                throw new OtpRateLimitExceededException(
                        "Please wait at least 60 seconds before requesting a new verification link.");
            }
        }

        byte[] tokenBytes = new byte[32];
        secureRandom.nextBytes(tokenBytes);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes);
        OtpCodeHash tokenHash = otpCodeHasher.hash(rawToken);

        OtpVerification verification = OtpVerification.create(
                null,
                null,
                email,
                OtpPurpose.EMAIL_VERIFICATION,
                tokenHash,
                LINK_VALIDITY,
                clock
        );

        unitOfWork.runInTransaction(() -> {
            repositoryPort.invalidateAllPendingByEmail(email);
            repositoryPort.save(verification);
        });

        String callbackBase = request.metadata().getOrDefault("callbackUrl", baseVerifyUrl);
        String separator = callbackBase.contains("?") ? "&" : "?";
        String link = callbackBase + separator
                + "email=" + URLEncoder.encode(request.recipient(), StandardCharsets.UTF_8)
                + "&token=" + URLEncoder.encode(rawToken, StandardCharsets.UTF_8);

        notificationPort.deliver(NotificationMessage.of(
                request.recipient(),
                "Verify your DriveOS email address",
                "Open this single-use link to verify your email (valid for 15 minutes): " + link
        ));
    }

    @Override
    public void verifyChallenge(VerificationAttempt attempt) {
        Email email = new Email(attempt.recipient());
        unitOfWork.runInTransaction(() -> {
            OtpVerification verification = repositoryPort.findLatestByEmail(email)
                    .orElseThrow(() -> new InvalidOtpException("No active verification link found for " + attempt.recipient()));
            try {
                verification.verify(attempt.proof(), otpCodeHasher, clock);
                repositoryPort.save(verification);
            } catch (InvalidOtpException e) {
                repositoryPort.incrementAttempts(verification.getId());
                throw e;
            }
        });
    }
}
