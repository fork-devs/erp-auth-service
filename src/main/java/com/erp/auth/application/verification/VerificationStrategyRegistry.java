package com.erp.auth.application.verification;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Registry that resolves the active {@link VerificationStrategy} by {@link VerificationMethod}.
 */
public class VerificationStrategyRegistry {

    private final Map<VerificationMethod, VerificationStrategy> strategies;

    public VerificationStrategyRegistry(List<VerificationStrategy> strategyList) {
        Objects.requireNonNull(strategyList, "strategyList cannot be null");
        Map<VerificationMethod, VerificationStrategy> map = new EnumMap<>(VerificationMethod.class);
        for (VerificationStrategy strategy : strategyList) {
            if (strategy != null && strategy.supports() != null) {
                map.put(strategy.supports(), strategy);
            }
        }
        this.strategies = Map.copyOf(map);
    }

    public VerificationStrategy resolve(VerificationMethod method) {
        VerificationMethod target = method != null ? method : VerificationMethod.EMAIL_OTP;
        VerificationStrategy strategy = strategies.get(target);
        if (strategy == null) {
            throw new IllegalArgumentException("Unsupported verification method: " + target);
        }
        return strategy;
    }

    public void sendChallenge(VerificationChallengeRequest request) {
        resolve(request.method()).sendChallenge(request);
    }

    public void verifyChallenge(VerificationAttempt attempt) {
        resolve(attempt.method()).verifyChallenge(attempt);
    }
}
