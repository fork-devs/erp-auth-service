package com.erp.auth.support;

import com.erp.auth.domain.model.User;
import com.erp.auth.domain.valueobject.Email;
import com.erp.auth.domain.valueobject.PasswordHash;
import com.erp.auth.domain.valueobject.TenantId;
import com.erp.auth.infrastructure.persistence.MissingTransactionBoundaryException;
import com.erp.auth.infrastructure.persistence.TransactionGuard;
import com.erp.auth.infrastructure.persistence.adapter.UserPersistenceAdapter;
import com.erp.auth.infrastructure.persistence.repository.SpringDataRoleRepository;
import com.erp.auth.infrastructure.persistence.repository.SpringDataUserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * Write adapters join an ongoing transaction rather than initiating their own.
 *
 * <p>Invoking them outside an active transaction boundary or inside a read-only transaction fails explicitly,
 * rather than committing writes in an implicit transaction that breaks
 * use-case atomicity guarantees.
 */
class TransactionGuardTest {

    private UserPersistenceAdapter adapter;
    private TransactionGuard guard;

    @BeforeEach
    void setUp() {
        guard = new TransactionGuard();
        adapter = new UserPersistenceAdapter(
                mock(SpringDataUserRepository.class),
                mock(SpringDataRoleRepository.class),
                guard);
    }

    @AfterEach
    void tearDown() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.clearSynchronization();
        }
        TransactionSynchronizationManager.setActualTransactionActive(false);
        TransactionSynchronizationManager.setCurrentTransactionReadOnly(false);
    }

    @Test
    void savingOutsideTransactionBoundaryFailsExplicitly() {
        MissingTransactionBoundaryException exception = assertThrows(
                MissingTransactionBoundaryException.class,
                () -> adapter.save(user()));

        assertTrue(exception.getMessage().contains("saveUser"),
                "Message must identify the operation missing demarcation: " + exception.getMessage());
        assertTrue(exception.getMessage().contains("transaction boundary"),
                "Message must identify the missing demarcation: " + exception.getMessage());
    }

    @Test
    void deletingOutsideTransactionBoundaryFailsExplicitly() {
        MissingTransactionBoundaryException exception = assertThrows(
                MissingTransactionBoundaryException.class,
                () -> adapter.deleteById(UUID.randomUUID()));

        assertTrue(exception.getMessage().contains("deleteUser"));
    }

    @Test
    @DisplayName("Executing write operation inside a readOnly transaction should throw IllegalStateException")
    void executingInReadOnlyTransactionFailsExplicitly() {
        TransactionSynchronizationManager.initSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(true);
        TransactionSynchronizationManager.setCurrentTransactionReadOnly(true);

        IllegalStateException ex = assertThrows(
                IllegalStateException.class,
                () -> guard.requireActiveTransaction("saveUser")
        );

        assertTrue(ex.getMessage().contains("read-only"));
    }

    private User user() {
        return User.create(
                TenantId.generate(),
                Email.of("guard@workshop.pe"),
                PasswordHash.of("$2a$12$hash"),
                "User",
                Set.of());
    }
}
