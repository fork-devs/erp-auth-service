package com.erp.auth.domain;

import com.erp.auth.domain.port.SecondFactorPort;
import com.erp.auth.domain.port.SecondFactorRepositoryPort;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies that the second-factor domain port does not leak infrastructure dependencies.
 *
 * <p>The domain remains decoupled from frameworks and concrete TOTP libraries,
 * ensuring implementations can be swapped without modifying use cases.
 */
class SecondFactorPortPurityTest {

    @Test
    @DisplayName("Second-factor port does not import framework or concrete library")
    void portDoesNotImportFrameworkOrLibrary() throws IOException {
        Path port = Paths.get("src/main/java/com/erp/auth/domain/port/SecondFactorPort.java");
        Path persistence = Paths.get("src/main/java/com/erp/auth/domain/port/SecondFactorRepositoryPort.java");

        assertTrue(Files.exists(port), "Second-factor port file not found");
        assertFalse(contains(port, "org.springframework"),
                "Port must not depend on Spring");
        assertFalse(contains(port, "com.warrenstrange"),
                "Port must not depend on the concrete verification library");
        assertFalse(contains(persistence, "org.springframework"),
                "Persistence port must not depend on Spring");
        assertFalse(contains(persistence, "com.warrenstrange"),
                "Persistence port must not depend on the concrete library");
    }

    @Test
    @DisplayName("Domain package does not import Spring in any file")
    void domainPackageDoesNotImportSpring() throws IOException {
        Path domain = Paths.get("src/main/java/com/erp/auth/domain");

        try (Stream<Path> files = Files.walk(domain)) {
            boolean hasSpringImport = files
                    .filter(p -> p.toString().endsWith(".java"))
                    .anyMatch(p -> {
                        try {
                            return contains(p, "import org.springframework");
                        } catch (IOException e) {
                            throw new IllegalStateException(e);
                        }
                    });
            assertFalse(hasSpringImport,
                    "Domain must not import Spring: the rule is that application and domain layers "
                            + "must not depend on the framework");
        }
    }

    private boolean contains(Path file, String text) throws IOException {
        return Files.readString(file, StandardCharsets.UTF_8).contains(text);
    }
}
