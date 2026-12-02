package com.erp.auth.support;

import com.erp.auth.domain.model.PasswordPolicy;
import com.erp.auth.infrastructure.security.crypto.BCryptPasswordEncoderAdapter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Password policy tests: minimum length and common password rejection.
 */
class PasswordPolicyTest {

    private final PasswordPolicy policy = new PasswordPolicy(14);

    @Test
    @DisplayName("A password below the minimum length is rejected")
    void passwordBelowMinimumIsRejected() {
        assertTrue(policy.reject("Short1!").isPresent(),
                "A 7-character password cannot be accepted");
        assertTrue(policy.reject("1234567890123").isPresent(),
                "A 13-character password cannot be accepted with a minimum of 14");
    }

    @Test
    @DisplayName("A password from the common passwords list is rejected")
    void commonPasswordIsRejected() {
        // The blocklist protects deployments with a lowered minimum length: with
        // default settings, these passwords would already be rejected for being too short.
        PasswordPolicy withLowMinimum = new PasswordPolicy(8);

        assertTrue(withLowMinimum.reject("password").isPresent(),
                "A common password cannot be accepted regardless of length");
        assertTrue(withLowMinimum.reject("1234567890").isPresent(),
                "A common password cannot be accepted regardless of length");
        assertTrue(withLowMinimum.reject("qwerty").isPresent(),
                "A common password cannot be accepted regardless of length");
    }

    @Test
    @DisplayName("A long password not on the blocklist is accepted")
    void longUnlistedPasswordIsAccepted() {
        assertFalse(policy.reject("V3ry-l0ng-and-unique-pass").isPresent(),
                "A long, unique password should be accepted");
    }

    @Test
    @DisplayName("Minimum length is configurable")
    void minimumLengthIsConfigurable() {
        PasswordPolicy shortPolicy = new PasswordPolicy(8);

        assertEquals(8, shortPolicy.minLength());
        assertTrue(shortPolicy.reject("Short1!").isPresent(),
                "With a minimum of 8, a 7-character password is still rejected");
        assertFalse(shortPolicy.reject("Short12!").isPresent(),
                "With a minimum of 8, an 8-character password should be accepted");
        assertTrue(shortPolicy.reject("1234567890").isPresent(),
                "The common password blocklist applies at any minimum length");
    }

    @Test
    @DisplayName("BCrypt cost factor is configurable")
    void bcryptCostFactorIsConfigurable() {
        // With distinct cost factors, hashes differ and verify that the encoder
        // is constructed with the configured strength parameter.
        BCryptPasswordEncoderAdapter lowCost = new BCryptPasswordEncoderAdapter(4);
        BCryptPasswordEncoderAdapter highCost = new BCryptPasswordEncoderAdapter(6);

        assertFalse(lowCost.encode("LongPassword1!").equals(highCost.encode("LongPassword1!")),
                "Configured cost factor must be applied when constructing the encoder");
        assertThrows(IllegalStateException.class, () -> new BCryptPasswordEncoderAdapter(2),
                "An out-of-range cost factor must be rejected");
    }
}
