package com.erp.auth.application.verification;

import java.util.Map;

/**
 * Input payload for dispatching a verification challenge.
 */
public record VerificationChallengeRequest(
        String recipient,
        VerificationMethod method,
        Map<String, String> metadata
) {
    public VerificationChallengeRequest {
        if (recipient == null || recipient.isBlank()) {
            throw new IllegalArgumentException("Recipient is required");
        }
        if (method == null) {
            method = VerificationMethod.EMAIL_OTP;
        }
        metadata = metadata != null ? Map.copyOf(metadata) : Map.of();
    }

    public VerificationChallengeRequest(String recipient, VerificationMethod method) {
        this(recipient, method, Map.of());
    }
}
