package com.erp.auth.domain.exception;

import java.time.Instant;

public class AccountLockedException extends DomainException {
    private static final long serialVersionUID = 1L;
    private final Instant lockedUntil;

    public AccountLockedException(Instant lockedUntil) {
        super("AUTH_ACCOUNT_LOCKED", "Account is temporarily locked due to multiple failed attempts.");
        this.lockedUntil = lockedUntil;
    }

    public AccountLockedException(Instant lockedUntil, Throwable cause) {
        super("AUTH_ACCOUNT_LOCKED", "Account is temporarily locked due to multiple failed attempts.", cause);
        this.lockedUntil = lockedUntil;
    }

    public Instant getLockedUntil() {
        return lockedUntil;
    }
}
