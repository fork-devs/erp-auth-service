package com.erp.auth.support;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The service exposes health and readiness probes, detailing the status
 * of verified components.
 *
 * <p>Without these endpoints, an orchestrator cannot determine whether the
 * service is responding or if its database is reachable to route traffic properly.
 */
@SpringBootTest
@AutoConfigureMockMvc
class HealthAndReadinessTest extends AbstractPostgresIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    @DisplayName("Health check reports database status")
    void healthReportsDatabaseStatus() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.components").exists());
        System.out.println("DEBUG health: " + mockMvc.perform(get("/actuator/health"))
                .andReturn().getResponse().getContentAsString());
    }

    @Test
    @DisplayName("Readiness check reports whether the database is reachable")
    void readinessReportsDatabaseReachability() throws Exception {
        mockMvc.perform(get("/actuator/health/readiness"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.components.database.status").value("UP"));
    }

    @Test
    @DisplayName("Liveness check responds UP")
    void livenessResponds() throws Exception {
        mockMvc.perform(get("/actuator/health/liveness"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }
}
