package com.erp.auth.application.verification;

/**
 * Input payload for validating a verification challenge response.
 */
public record VerificationAttempt(
        String recipient,
        String proof,
        VerificationMethod method
) {
    public VerificationAttempt {
        if (recipient == null || recipient.isBlank()) {
            throw new IllegalArgumentException("Recipient is required");
        }
        if (proof == null || proof.isBlank()) {
            throw new IllegalArgumentException("Verification proof is required");
        }
        if (method == null) {
            method = VerificationMethod.EMAIL_OTP;
        }
    }
}
