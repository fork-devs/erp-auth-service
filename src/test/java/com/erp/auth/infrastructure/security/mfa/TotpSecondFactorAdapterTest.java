package com.erp.auth.infrastructure.security.mfa;

import com.erp.auth.domain.port.SecondFactorPort;
import com.warrenstrange.googleauth.GoogleAuthenticator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("Infrastructure - TotpSecondFactorAdapter Hardening Test")
class TotpSecondFactorAdapterTest {

    private static final long INTERVAL_MILLIS = 30_000L;

    private TotpSecondFactorAdapter adapter;
    private GoogleAuthenticator reference;
    private String secret;

    @BeforeEach
    void setUp() {
        adapter = new TotpSecondFactorAdapter();
        reference = new GoogleAuthenticator();
        secret = adapter.enroll().secret();
    }

    @Test
    @DisplayName("Enrollment produces secret and URI with issuer DriveOS and user account (without leaking secret in label)")
    void enrollmentProducesSecretAndSecureUri() {
        String email = "advisor@workshop.pe";
        SecondFactorPort.SecondFactorSecret enrolled = adapter.enroll(email);

        assertNotNull(enrolled.secret());
        assertFalse(enrolled.secret().isBlank());
        assertNotNull(enrolled.uri());
        assertTrue(enrolled.uri().startsWith("otpauth://totp/"));
        assertTrue(enrolled.uri().contains("issuer=DriveOS") || enrolled.uri().contains("DriveOS"));
        assertTrue(enrolled.uri().contains(email), "Account must be the user's email: " + enrolled.uri());
        // The secret must NOT be the account or label
        assertFalse(enrolled.uri().startsWith("otpauth://totp/" + enrolled.secret()),
                "Secret must not be the account label in the QR URI: " + enrolled.uri());
    }

    @Test
    @DisplayName("Code from the current interval is accepted")
    void currentIntervalCodeIsAccepted() {
        Instant instant = Instant.ofEpochSecond(1_700_000_000L);
        String code = codeAt(instant);

        assertTrue(adapter.verify(secret, code, instant).isPresent());
    }

    @Test
    @DisplayName("Same code is rejected outside the tolerance window (+/- 1)")
    void sameCodeIsRejectedOutsideWindow() {
        Instant instant = Instant.ofEpochSecond(1_700_000_000L);
        String code = codeAt(instant);

        Instant twoIntervalsLater = instant.plusMillis(2 * INTERVAL_MILLIS);
        assertFalse(adapter.verify(secret, code, twoIntervalsLater).isPresent());
    }

    @Test
    @DisplayName("Code from the next interval is accepted in its own interval")
    void nextIntervalCodeIsAccepted() {
        Instant instant = Instant.ofEpochSecond(1_700_000_000L);
        Instant next = instant.plusMillis(INTERVAL_MILLIS);

        assertTrue(adapter.verify(secret, codeAt(next), next).isPresent());
    }

    @Test
    @DisplayName("Codes with length other than 6 digits (7 digits or 5 digits) are rejected")
    void codesWithInvalidLengthAreRejected() {
        Instant instant = Instant.ofEpochSecond(1_700_000_000L);

        assertFalse(adapter.verify(secret, "0123456", instant).isPresent(), "7 digits must be rejected");
        assertFalse(adapter.verify(secret, "12345", instant).isPresent(), "5 digits must be rejected");
        assertFalse(adapter.verify(secret, "+12345", instant).isPresent(), "Signs must be rejected");
        assertFalse(adapter.verify(secret, "not-num", instant).isPresent());
        assertFalse(adapter.verify(secret, "", instant).isPresent());
        assertFalse(adapter.verify("", "123456", instant).isPresent());
    }

    @Test
    @DisplayName("verify with null instant returns empty without throwing NullPointerException")
    void verifyWithNullInstantReturnsEmpty() {
        assertFalse(adapter.verify(secret, "123456", null).isPresent());
    }

    @Test
    @DisplayName("Verification returns the accepted interval counter")
    void verificationReturnsIntervalCounter() {
        Instant instant = Instant.ofEpochSecond(1_700_000_000L);
        long expectedInterval = instant.toEpochMilli() / INTERVAL_MILLIS;

        assertEquals(expectedInterval, adapter.verify(secret, codeAt(instant), instant).orElseThrow());
    }

    @Test
    @DisplayName("Recovery code has exactly 10 hex - 10 hex (21 characters) and handles negative bytes")
    void recoveryCodeHasExpectedFormat() {
        for (int i = 0; i < 50; i++) {
            String code = adapter.generarCodigoDeRecuperacion();

            assertNotNull(code);
            assertEquals(21, code.length(), "Must have exact length of 21 characters: " + code);
            assertTrue(code.matches("^[0-9A-F]{10}-[0-9A-F]{10}$"),
                    "Format of 10 hex - 10 hex: " + code);
        }
    }

    private String codeAt(Instant instant) {
        return String.format("%06d", reference.getTotpPassword(secret, instant.toEpochMilli()));
    }
}
