package com.erp.auth.application.verification;

import com.erp.auth.domain.port.NotificationPort;
import com.erp.auth.domain.port.OtpCodeHasher;
import com.erp.auth.domain.port.OtpVerificationRepositoryPort;
import com.erp.auth.domain.port.UnitOfWork;
import com.erp.auth.domain.valueobject.Email;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;

/**
 * Verification strategy backed by 6-digit numeric email OTP codes.
 */
public class EmailOtpVerificationStrategy extends AbstractEmailChallengeStrategy {

    private static final Duration OTP_VALIDITY = Duration.ofMinutes(10);
    private final SecureRandom secureRandom = new SecureRandom();

    public EmailOtpVerificationStrategy(OtpVerificationRepositoryPort repositoryPort,
                                        NotificationPort notificationPort,
                                        UnitOfWork unitOfWork,
                                        OtpCodeHasher otpCodeHasher,
                                        Clock clock) {
        super(repositoryPort, notificationPort, unitOfWork, otpCodeHasher, clock, OTP_VALIDITY);
    }

    @Override
    public VerificationMethod supports() {
        return VerificationMethod.EMAIL_OTP;
    }

    @Override
    public void sendChallenge(VerificationChallengeRequest request) {
        enforceRateLimits(new Email(request.recipient()));
        String code = String.format("%06d", secureRandom.nextInt(1_000_000));
        persistAndDeliver(
                request.recipient(),
                code,
                "Your DriveOS Verification Code",
                "Your verification code is: " + code + ". It expires in 10 minutes."
        );
    }
}
