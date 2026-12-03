package com.erp.auth.application.verification;

import com.erp.auth.domain.port.NotificationPort;
import com.erp.auth.domain.port.OtpCodeHasher;
import com.erp.auth.domain.port.OtpVerificationRepositoryPort;
import com.erp.auth.domain.port.UnitOfWork;
import com.erp.auth.domain.valueobject.Email;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;

/**
 * Verification strategy that issues single-use magic links via email.
 */
public class EmailMagicLinkVerificationStrategy extends AbstractEmailChallengeStrategy {

    private static final Duration LINK_VALIDITY = Duration.ofMinutes(15);
    private final String baseVerifyUrl;
    private final SecureRandom secureRandom = new SecureRandom();

    public EmailMagicLinkVerificationStrategy(OtpVerificationRepositoryPort repositoryPort,
                                              NotificationPort notificationPort,
                                              UnitOfWork unitOfWork,
                                              OtpCodeHasher otpCodeHasher,
                                              Clock clock,
                                              String baseVerifyUrl) {
        super(repositoryPort, notificationPort, unitOfWork, otpCodeHasher, clock, LINK_VALIDITY);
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
        enforceRateLimits(new Email(request.recipient()));

        byte[] tokenBytes = new byte[32];
        secureRandom.nextBytes(tokenBytes);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes);

        String callbackBase = request.metadata().getOrDefault("callbackUrl", baseVerifyUrl);
        String separator = callbackBase.contains("?") ? "&" : "?";
        String link = callbackBase + separator
                + "email=" + URLEncoder.encode(request.recipient(), StandardCharsets.UTF_8)
                + "&token=" + URLEncoder.encode(rawToken, StandardCharsets.UTF_8);

        persistAndDeliver(
                request.recipient(),
                rawToken,
                "Verify your DriveOS email address",
                "Open this single-use link to verify your email (valid for 15 minutes): " + link
        );
    }
}
