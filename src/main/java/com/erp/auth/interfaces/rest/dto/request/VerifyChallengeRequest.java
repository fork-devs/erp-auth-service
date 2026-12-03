package com.erp.auth.interfaces.rest.dto.request;

import com.erp.auth.application.verification.VerificationMethod;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

/**
 * Request DTO for validating a verification challenge proof (OTP code or magic-link token).
 */
public record VerifyChallengeRequest(
        @NotBlank(message = "Email is required")
        @Email(message = "Invalid email format")
        String email,

        @NotBlank(message = "Verification proof is required")
        String proof,

        VerificationMethod method
) {
}
