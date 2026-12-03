package com.erp.auth.application.verification;

import com.erp.auth.application.dto.command.SendOtpCommand;
import com.erp.auth.application.dto.command.VerifyOtpCommand;
import com.erp.auth.application.usecase.SendOtpUseCase;
import com.erp.auth.application.usecase.VerifyOtpUseCase;

import java.util.Objects;

/**
 * Verification strategy backed by 6-digit numeric email OTP codes.
 */
public class EmailOtpVerificationStrategy implements VerificationStrategy {

    private final SendOtpUseCase sendOtpUseCase;
    private final VerifyOtpUseCase verifyOtpUseCase;

    public EmailOtpVerificationStrategy(SendOtpUseCase sendOtpUseCase, VerifyOtpUseCase verifyOtpUseCase) {
        this.sendOtpUseCase = Objects.requireNonNull(sendOtpUseCase, "sendOtpUseCase cannot be null");
        this.verifyOtpUseCase = Objects.requireNonNull(verifyOtpUseCase, "verifyOtpUseCase cannot be null");
    }

    @Override
    public VerificationMethod supports() {
        return VerificationMethod.EMAIL_OTP;
    }

    @Override
    public void sendChallenge(VerificationChallengeRequest request) {
        sendOtpUseCase.sendOtp(new SendOtpCommand(request.recipient()));
    }

    @Override
    public void verifyChallenge(VerificationAttempt attempt) {
        verifyOtpUseCase.verifyOtp(new VerifyOtpCommand(attempt.recipient(), attempt.proof()));
    }
}
