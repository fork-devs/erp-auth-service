package com.erp.auth.interfaces.rest.dto.request;

import com.erp.auth.application.verification.VerificationMethod;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

import java.util.Map;

/**
 * Request DTO for dispatching a verification challenge via a chosen strategy.
 */
public record SendVerificationRequest(
        @NotBlank(message = "Email is required")
        @Email(message = "Invalid email format")
        String email,

        VerificationMethod method,

        Map<String, String> metadata
) {
    public SendVerificationRequest(String email, VerificationMethod method) {
        this(email, method, Map.of());
    }
}
