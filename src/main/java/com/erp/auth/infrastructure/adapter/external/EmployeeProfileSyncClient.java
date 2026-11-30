package com.erp.auth.infrastructure.adapter.external;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Synchronizes verified staff employee profiles into erp-tenant-service upon user creation.
 */
@Component
public class EmployeeProfileSyncClient {

    private static final Logger log = LoggerFactory.getLogger(EmployeeProfileSyncClient.class);

    private final String tenantServiceBaseUrl;
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;

    @Autowired
    public EmployeeProfileSyncClient(
            @Value("${erp.tenant-service.base-url:http://localhost:8082}") String tenantServiceBaseUrl) {
        this.tenantServiceBaseUrl = (tenantServiceBaseUrl != null && !tenantServiceBaseUrl.isBlank())
                ? tenantServiceBaseUrl.trim().replaceAll("/+$", "")
                : "http://localhost:8082";
        this.httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_2)
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        this.objectMapper = new ObjectMapper();
    }

    public void syncEmployeeProfile(String bearerHeader,
                                    UUID userId,
                                    String firstName,
                                    String lastName,
                                    String documentType,
                                    String documentNumber,
                                    String phone) {
        if (bearerHeader == null || bearerHeader.isBlank() || userId == null || documentNumber == null || documentNumber.isBlank()) {
            return;
        }
        try {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("userId", userId.toString());
            payload.put("firstName", firstName != null && !firstName.isBlank() ? firstName : "EMPLOYEE");
            payload.put("lastName", lastName != null && !lastName.isBlank() ? lastName : "-");
            payload.put("documentType", (documentType != null && !documentType.isBlank()) ? documentType.trim().toUpperCase() : "DNI");
            payload.put("documentNumber", documentNumber.trim());
            if (phone != null && !phone.isBlank()) {
                payload.put("phone", phone.trim());
            }

            String json = objectMapper.writeValueAsString(payload);
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(tenantServiceBaseUrl + "/api/v1/employees"))
                    .timeout(Duration.ofSeconds(8))
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .header("Authorization", bearerHeader)
                    .POST(HttpRequest.BodyPublishers.ofString(json))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                log.warn("[TENANT SYNC] Failed syncing employee profile for user {} (status {}): {}",
                        userId, response.statusCode(), response.body());
            }
        } catch (Exception e) {
            log.warn("[TENANT SYNC] Error syncing employee profile for user {}: {}", userId, e.getMessage());
        }
    }
}
