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

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Shared lifecycle base for email verification strategies (cooldown, lockout, hashing, and verification).
 */
public abstract class AbstractEmailChallengeStrategy implements VerificationStrategy {

    private static final Duration COOLDOWN_PERIOD = Duration.ofSeconds(60);
    private static final Duration LOCKOUT_PERIOD = Duration.ofMinutes(15);

    private final OtpVerificationRepositoryPort repositoryPort;
    private final NotificationPort notificationPort;
    private final UnitOfWork unitOfWork;
    private final OtpCodeHasher otpCodeHasher;
    private final Clock clock;
    private final Duration validity;

    protected AbstractEmailChallengeStrategy(OtpVerificationRepositoryPort repositoryPort,
                                             NotificationPort notificationPort,
                                             UnitOfWork unitOfWork,
                                             OtpCodeHasher otpCodeHasher,
                                             Clock clock,
                                             Duration validity) {
        this.repositoryPort = Objects.requireNonNull(repositoryPort, "repositoryPort cannot be null");
        this.notificationPort = Objects.requireNonNull(notificationPort, "notificationPort cannot be null");
        this.unitOfWork = Objects.requireNonNull(unitOfWork, "unitOfWork cannot be null");
        this.otpCodeHasher = Objects.requireNonNull(otpCodeHasher, "otpCodeHasher cannot be null");
        this.clock = clock != null ? clock : Clock.systemUTC();
        this.validity = Objects.requireNonNull(validity, "validity cannot be null");
    }

    protected void enforceRateLimits(Email email) {
        Instant now = clock.instant();
        Optional<OtpVerification> latestOpt = repositoryPort.findLatestByEmail(email);
        if (latestOpt.isEmpty()) {
            return;
        }
        OtpVerification existing = latestOpt.get();
        if (existing.getAttempts() >= OtpVerification.MAX_ATTEMPTS
                && now.isBefore(existing.getCreatedAt().plus(LOCKOUT_PERIOD))) {
            throw new OtpMaxAttemptsExceededException(
                    "Maximum verification attempts exceeded. Please try again in 15 minutes.");
        }
        if (!existing.isVerified() && now.isBefore(existing.getCreatedAt().plus(COOLDOWN_PERIOD))) {
            throw new OtpRateLimitExceededException(
                    "Please wait at least 60 seconds before requesting a new verification challenge");
        }
    }

    protected void persistAndDeliver(String rawEmail, String rawProof, String subject, String body) {
        Email email = new Email(rawEmail);
        OtpCodeHash proofHash = otpCodeHasher.hash(rawProof);
        OtpVerification verification = OtpVerification.create(
                null,
                null,
                email,
                OtpPurpose.EMAIL_VERIFICATION,
                proofHash,
                validity,
                clock
        );

        unitOfWork.runInTransaction(() -> {
            repositoryPort.invalidateAllPendingByEmail(email);
            repositoryPort.save(verification);
        });

        notificationPort.deliver(NotificationMessage.of(rawEmail, subject, body));
    }

    @Override
    public void verifyChallenge(VerificationAttempt attempt) {
        Email email = new Email(attempt.recipient());
        unitOfWork.runInTransaction(() -> {
            OtpVerification verification = repositoryPort.findLatestByEmail(email)
                    .orElseThrow(() -> new InvalidOtpException(
                            "No active verification challenge found for " + attempt.recipient()));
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
