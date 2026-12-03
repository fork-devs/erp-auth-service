package com.erp.auth.application.verification;

import com.erp.auth.application.usecase.SendOtpUseCase;
import com.erp.auth.application.usecase.VerifyOtpUseCase;
import com.erp.auth.domain.model.NotificationMessage;
import com.erp.auth.domain.model.OtpVerification;
import com.erp.auth.domain.port.NotificationPort;
import com.erp.auth.domain.port.OtpCodeHasher;
import com.erp.auth.domain.port.OtpVerificationRepositoryPort;
import com.erp.auth.domain.valueobject.OtpCodeHash;
import com.erp.auth.support.DirectUnitOfWork;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@DisplayName("Application - Verification Strategy & Registry Test")
class VerificationStrategyRegistryTest {

    @Test
    @DisplayName("Should resolve registered strategies and default null method to EMAIL_OTP")
    void shouldResolveRegisteredStrategiesAndDefaultNullMethod() {
        SendOtpUseCase sendOtp = mock(SendOtpUseCase.class);
        VerifyOtpUseCase verifyOtp = mock(VerifyOtpUseCase.class);
        EmailOtpVerificationStrategy otpStrategy = new EmailOtpVerificationStrategy(sendOtp, verifyOtp);

        VerificationStrategyRegistry registry = new VerificationStrategyRegistry(List.of(otpStrategy));

        assertEquals(otpStrategy, registry.resolve(VerificationMethod.EMAIL_OTP));
        assertEquals(otpStrategy, registry.resolve(null));
        assertThrows(IllegalArgumentException.class, () -> registry.resolve(VerificationMethod.EMAIL_MAGIC_LINK));
    }

    @Test
    @DisplayName("Should dispatch and verify EMAIL_MAGIC_LINK challenge through registry")
    void shouldDispatchAndVerifyMagicLinkStrategy() {
        OtpVerificationRepositoryPort repository = mock(OtpVerificationRepositoryPort.class);
        NotificationPort notification = mock(NotificationPort.class);
        OtpCodeHasher hasher = raw -> {
            try {
                byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8));
                return new OtpCodeHash(HexFormat.of().formatHex(digest));
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
        Clock fixedClock = Clock.fixed(Instant.parse("2026-12-03T12:00:00Z"), ZoneOffset.UTC);

        when(repository.findLatestByEmail(any())).thenReturn(Optional.empty());

        EmailMagicLinkVerificationStrategy magicLinkStrategy = new EmailMagicLinkVerificationStrategy(
                repository,
                notification,
                DirectUnitOfWork.INSTANCE,
                hasher,
                fixedClock,
                "https://app.driveos.pe/verify"
        );
        VerificationStrategyRegistry registry = new VerificationStrategyRegistry(List.of(magicLinkStrategy));

        registry.sendChallenge(new VerificationChallengeRequest("user@driveos.pe", VerificationMethod.EMAIL_MAGIC_LINK));

        ArgumentCaptor<OtpVerification> savedCaptor = ArgumentCaptor.forClass(OtpVerification.class);
        verify(repository).save(savedCaptor.capture());

        ArgumentCaptor<NotificationMessage> msgCaptor = ArgumentCaptor.forClass(NotificationMessage.class);
        verify(notification).deliver(msgCaptor.capture());
        String body = msgCaptor.getValue().body();
        assertTrue(body.contains("https://app.driveos.pe/verify?email=user%40driveos.pe&token="));

        String rawToken = body.substring(body.indexOf("&token=") + 7).trim();
        when(repository.findLatestByEmail(any())).thenReturn(Optional.of(savedCaptor.getValue()));

        registry.verifyChallenge(new VerificationAttempt("user@driveos.pe", rawToken, VerificationMethod.EMAIL_MAGIC_LINK));
        assertTrue(savedCaptor.getValue().isVerified());
    }
}
