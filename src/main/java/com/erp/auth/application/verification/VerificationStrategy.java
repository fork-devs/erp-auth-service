package com.erp.auth.application.verification;

/**
 * Strategy contract for dispatching and validating email/identity verification challenges.
 */
public interface VerificationStrategy {

    VerificationMethod supports();

    void sendChallenge(VerificationChallengeRequest request);

    void verifyChallenge(VerificationAttempt attempt);
}
