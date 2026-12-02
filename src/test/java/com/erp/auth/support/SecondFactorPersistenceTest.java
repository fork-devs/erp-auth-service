package com.erp.auth.support;

import com.erp.auth.domain.model.Role;
import com.erp.auth.domain.model.RoleCode;
import com.erp.auth.domain.model.User;
import com.erp.auth.domain.port.RoleRepositoryPort;
import com.erp.auth.domain.port.SecondFactorRepositoryPort;
import com.erp.auth.domain.port.UserRepositoryPort;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import com.erp.auth.infrastructure.persistence.rls.TenantContextScope;
import com.erp.auth.infrastructure.security.crypto.SecretCipher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Second-factor secrets are persisted encrypted, and recovery codes are single-use.
 *
 * <p>TOTP secrets are verified from shared material: exposing the plaintext allows
 * generating valid codes. Recovery codes are sensitive credentials: their hashes are
 * stored and invalidated immediately upon first use.
 */
class SecondFactorPersistenceTest extends AbstractPostgresIntegrationTest {

    private static final UUID WORKSHOP_ID = UUID.fromString("ffff1111-2222-3333-4444-555555555555");
    private static final String SECRET = "JBSWY3DPEHPK3PXP";
    private static final String HASH = "recovery-code-hash";

    @Autowired
    private SecondFactorRepositoryPort secondFactorRepositoryPort;

    @Autowired
    private SecretCipher secretCipher;

    @Autowired
    private com.erp.auth.domain.port.UnitOfWork unitOfWork;

    @Autowired
    private UserRepositoryPort userRepositoryPort;

    @Autowired
    private RoleRepositoryPort roleRepositoryPort;

    private UUID userId;

    /**
     * Executes the operation within tenant context and an active transaction,
     * mirroring production application execution.
     */
    private <T> T inTransaction(java.util.function.Supplier<T> operation) {
        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            return unitOfWork.callInTransaction(operation);
        }
    }

    private void inTransaction(Runnable operation) {
        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            unitOfWork.runInTransaction(operation);
        }
    }

    @BeforeEach
    void setUp() {
        // Second factor belongs to a user: foreign key constraint requires it,
        // and an orphaned row would not be representative.
        Role admin = roleRepositoryPort.findByCode(RoleCode.WORKSHOP_ADMIN)
                .orElseThrow(() -> new AssertionError("WORKSHOP_ADMIN role should be seeded"));
        User user = User.create(
                new TenantId(WORKSHOP_ID),
                Email.of("mfa-" + UUID.randomUUID() + "@workshop.pe"),
                PasswordHash.of("$2a$12$hash"),
                "User",
                Set.of(admin));

        try (TenantContextScope scope = TenantContextScope.forTenant(WORKSHOP_ID)) {
            unitOfWork.runInTransaction(() -> userRepositoryPort.save(user));
        }
        userId = user.getId();
    }

    @Test
    @DisplayName("Secret is stored encrypted: direct table read does not show plaintext")
    void secretIsStoredEncrypted() throws Exception {
        // The port receives plaintext secret: encryption is handled by infrastructure.
        inTransaction(() -> secondFactorRepositoryPort.storeSecret(userId, SECRET));

        // Direct read from the table as the database owner.
        try (var connection = EmbeddedPostgresSupport.openOwnerConnection();
             var statement = connection.createStatement();
             var rs = statement.executeQuery(
                     "SELECT mfa_secret_ciphertext FROM users WHERE id = '" + userId + "'")) {
            assertTrue(rs.next(), "User must exist");
            String tableValue = rs.getString(1);
            assertNotEquals(SECRET, tableValue,
                    "Secret must not be stored in plaintext in the table");
            assertFalse(tableValue.contains(SECRET));
            assertEquals(SECRET, secretCipher.decrypt(tableValue),
                    "Table value must decrypt back to the secret");
        }
    }

    @Test
    @DisplayName("Encryption does not produce the same ciphertext twice")
    void encryptionDoesNotProduceSameCiphertextTwice() {
        String first = secretCipher.encrypt(SECRET);
        String second = secretCipher.encrypt(SECRET);

        assertNotEquals(first, second,
                "If encryption were deterministic, two identical secrets would produce the same ciphertext, "
                        + "allowing ciphertext comparison to guess the secret");
        assertEquals(SECRET, secretCipher.decrypt(first));
        assertEquals(SECRET, secretCipher.decrypt(second));
    }

    @Test
    @DisplayName("Last accepted code counter is recorded and preserved")
    void lastAcceptedCodeCounterIsRecorded() {
        assertFalse(inTransaction(() -> secondFactorRepositoryPort.findLastAcceptedCounter(userId)).isPresent(),
                "A user who has not accepted any code has no counter");

        inTransaction(() -> secondFactorRepositoryPort.recordAcceptedCounter(userId, 42L));

        assertEquals(42L, inTransaction(() -> secondFactorRepositoryPort.findLastAcceptedCounter(userId)).orElseThrow());
    }

    @Test
    @DisplayName("Recovery code is accepted once and rejected on second use")
    void recoveryCodeIsAcceptedOnce() {
        Instant expiration = Instant.now().plusSeconds(3600);

        inTransaction(() ->
                secondFactorRepositoryPort.storeRecoveryCodes(userId, List.of(HASH), expiration));

        assertTrue(inTransaction(() -> secondFactorRepositoryPort.consumeRecoveryCode(userId, HASH)).isPresent(),
                "First use of the code must be accepted");
        assertFalse(inTransaction(() -> secondFactorRepositoryPort.consumeRecoveryCode(userId, HASH)).isPresent(),
                "Second use of the code must be rejected: it is single-use");
    }

    @Test
    @DisplayName("Expired recovery code is not accepted")
    void expiredRecoveryCodeIsNotAccepted() {
        inTransaction(() -> secondFactorRepositoryPort.storeRecoveryCodes(
                userId, List.of("expired-hash"), Instant.now().minusSeconds(60)));

        assertFalse(inTransaction(() -> secondFactorRepositoryPort.consumeRecoveryCode(userId, "expired-hash"))
                .isPresent(), "An expired code cannot be used");
    }
}
