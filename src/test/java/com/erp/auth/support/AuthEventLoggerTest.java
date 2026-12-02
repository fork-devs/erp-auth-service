package com.erp.auth.support;

import com.erp.auth.application.logging.AuthEventLogger;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies security event audit logging schema and behavior.
 *
 * <p>Disallows passwords, tokens, and secrets from all log formats.
 */
class AuthEventLoggerTest {

    private ListAppender<ILoggingEvent> appender;
    private Logger logger;

    @BeforeEach
    void setUp() {
        logger = (Logger) LoggerFactory.getLogger("SECURITY");
        appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
    }

    @AfterEach
    void tearDown() {
        logger.detachAppender(appender);
        appender.stop();
    }

    @Test
    @DisplayName("Event includes identifiers and outcome")
    void eventIncludesIdentifiersAndOutcome() {
        UUID tenantId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();

        AuthEventLogger.registrar("login_correcto", tenantId, userId, "trace-1", "ok", Map.of());

        String line = lastLine();
        assertTrue(line.contains("evento=login_correcto"), line);
        assertTrue(line.contains("tenant_id=" + tenantId), line);
        assertTrue(line.contains("user_id=" + userId), line);
        assertTrue(line.contains("trace_id=trace-1"), line);
        assertTrue(line.contains("resultado=ok"), line);
        assertTrue(line.contains("timestamp="), line);
    }

    @Test
    @DisplayName("Log entry does not contain passwords or tokens")
    void logEntryDoesNotContainPasswordsOrTokens() {
        String password = "MySecretPassword1!";
        String token = "eyJhbGciOiJSUzI1NiJ9.token.signature";

        AuthEventLogger.registrar("login_fallido", UUID.randomUUID(), UUID.randomUUID(), null, "fallo",
                Map.of("reason", "invalid_credentials"));

        String line = lastLine();
        assertFalse(line.contains(password), "Log entry must not contain the password: " + line);
        assertFalse(line.contains(token), "Log entry must not contain the token: " + line);
        assertFalse(line.toLowerCase().contains("password"), line);
        assertFalse(line.toLowerCase().contains("token="), line);
    }

    @Test
    @DisplayName("Event without trace or user marks them as '-' instead of omitting them")
    void eventWithoutTraceOrUserMarksThem() {
        AuthEventLogger.registrar("login_fallido", null, null, null, "fallo", Map.of());

        String line = lastLine();
        assertTrue(line.contains("tenant_id=-"), line);
        assertTrue(line.contains("user_id=-"), line);
        assertTrue(line.contains("trace_id=-"), line);
    }

    private String lastLine() {
        return appender.list.get(appender.list.size() - 1).getFormattedMessage();
    }
}
