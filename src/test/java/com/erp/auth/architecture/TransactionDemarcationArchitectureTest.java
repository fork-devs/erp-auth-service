package com.erp.auth.architecture;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Automated architectural test for transactional demarcation rules.
 *
 * <p>Verifies two key design invariants:
 *
 * <ol>
 *   <li>No persistence adapter declares its own transaction boundary. Only
 *       {@code @Transactional(readOnly = true)} is permitted on queries.</li>
 *   <li>No use case writes to a repository without going through the
 *       {@code UnitOfWork} port.</li>
 * </ol>
 *
 * <p>Executed against SOURCE CODE directly rather than Spring context, allowing fast
 * verification without booting the application container.
 *
 * <p>See docs/doc-estado-implementacion.md, findings P0 5.3 and P0 5.8.
 */
class TransactionDemarcationArchitectureTest {

    private static final Path ADAPTERS = Paths.get(
            "src/main/java/com/erp/auth/infrastructure/persistence/adapter");
    private static final Path APPLICATION = Paths.get(
            "src/main/java/com/erp/auth/application");

    /** Transactional demarcation that is not read-only. */
    private static final Pattern TRANSACTIONAL = Pattern.compile("@Transactional\\b");

    /** Permitted transactional demarcation: read-only queries or mandatory propagation. */
    private static final Pattern PERMITTED = Pattern.compile(
            "@Transactional\\s*\\(\\s*(readOnly\\s*=\\s*true|propagation\\s*=\\s*Propagation\\.MANDATORY)\\s*\\)");

    /** A write invocation to a repository port. */
    private static final Pattern WRITE_INVOCATION = Pattern.compile(
            "\\b(\\w+RepositoryPort)\\s*\\.\\s*(save|deleteById|revoke\\w*|invalidate\\w*|update\\w*|mark\\w*)\\s*\\(");

    @Test
    @DisplayName("No persistence adapter declares its own transaction boundary")
    void noAdapterDeclaresOwnBoundary() throws IOException {
        List<String> violations = new ArrayList<>();

        for (Path file : javaFiles(ADAPTERS)) {
            List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            for (int i = 0; i < lines.size(); i++) {
                String line = lines.get(i);
                if (!TRANSACTIONAL.matcher(line).find()) {
                    continue;
                }
                if (PERMITTED.matcher(line).find()) {
                    continue;
                }
                violations.add(relativePath(file) + ":" + (i + 1) + "  " + line.trim());
            }
        }

        if (!violations.isEmpty()) {
            fail("Persistence adapters must not declare their own transaction boundary: "
                    + "they join the transaction opened by the application layer.\n"
                    + "A @Transactional on an adapter causes each write to commit separately, "
                    + "breaking atomicity for multi-step operations.\n"
                    + String.join("\n", violations));
        }
    }

    @Test
    @DisplayName("No use case writes without going through the transaction boundary")
    void noUseCaseWritesOutsideBoundary() throws IOException {
        List<String> violations = new ArrayList<>();

        for (Path file : javaFiles(APPLICATION)) {
            String content = Files.readString(file, StandardCharsets.UTF_8);

            Set<String> writtenPorts = new LinkedHashSet<>();
            Matcher matcher = WRITE_INVOCATION.matcher(content);
            while (matcher.find()) {
                writtenPorts.add(matcher.group(1));
            }

            if (writtenPorts.isEmpty()) {
                continue;
            }
            if (content.contains("unitOfWork")) {
                continue;
            }

            violations.add(relativePath(file) + "  writes to " + String.join(", ", writtenPorts)
                    + " without using the transaction boundary");
        }

        if (!violations.isEmpty()) {
            fail("Every use case that writes must use the UnitOfWork port: "
                    + "adapters join the ongoing transaction and do not open their own.\n"
                    + String.join("\n", violations));
        }
    }

    private List<Path> javaFiles(Path directory) throws IOException {
        if (!Files.isDirectory(directory)) {
            fail("Directory not found: " + directory.toAbsolutePath()
                    + ". Test must be run from the module root.");
        }
        try (Stream<Path> files = Files.walk(directory)) {
            return files
                    .filter(p -> p.toString().endsWith(".java"))
                    .sorted()
                    .toList();
        }
    }

    private String relativePath(Path file) {
        return rootDirectory().relativize(file.toAbsolutePath()).toString();
    }

    private Path rootDirectory() {
        return Paths.get("").toAbsolutePath();
    }
}
