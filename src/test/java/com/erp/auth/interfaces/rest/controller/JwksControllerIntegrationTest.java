package com.erp.auth.interfaces.rest.controller;

import com.erp.auth.infrastructure.security.crypto.RsaKeyPairManager;
import com.erp.auth.infrastructure.security.jwt.NimbusJwtTokenSignerAdapter;
import com.erp.auth.support.TestKeyMaterial;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class JwksControllerIntegrationTest {

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        // Persistent signing key material: loaded from configuration, never generated on the fly.
        mockMvc = MockMvcBuilders.standaloneSetup(
                new JwksController(adapterWith(activeKey(), ""))).build();
    }

    @Test
    @DisplayName("GET /.well-known/jwks.json should return RSA public key set")
    void shouldReturnJwksKeys() throws Exception {
        mockMvc.perform(get("/.well-known/jwks.json")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys").isArray())
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].use").value("sig"))
                .andExpect(jsonPath("$.keys[0].alg").value("RS256"))
                .andExpect(jsonPath("$.keys[0].n").exists())
                .andExpect(jsonPath("$.keys[0].e").value("AQAB"));
    }

    @Test
    @DisplayName("Published key identifier matches the key material")
    void publishedKeyIdMatchesMaterial() throws Exception {
        RsaKeyPairManager manager = new RsaKeyPairManager(
                TestKeyMaterial.privateKeyPem(), TestKeyMaterial.publicKeyPem(), "", "");

        String expected = RsaKeyPairManager.deriveKeyId((RSAPublicKey) manager.getPublicKey());

        mockMvc.perform(get("/.well-known/jwks.json").contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kid").value(expected));
    }

    @Test
    @DisplayName("With two keys loaded, both are published with distinct identifiers")
    void withTwoKeysBothArePublished() throws Exception {
        KeyPair previous = RsaKeyPairManager.Generator.generate();

        mockMvc = MockMvcBuilders.standaloneSetup(new JwksController(adapterWith(
                RsaKeyPairManager.Generator.toPem("PUBLIC KEY", previous.getPublic().getEncoded()),
                RsaKeyPairManager.Generator.toPem("PRIVATE KEY", previous.getPrivate().getEncoded()))))
                .build();

        String response = mockMvc.perform(get("/.well-known/jwks.json")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys.length()").value(2))
                .andReturn().getResponse().getContentAsString();

        String firstKid = valueAt(response, 0);
        String secondKid = valueAt(response, 1);

        assertNotEquals(firstKid, secondKid, "Both keys must have distinct identifiers");
    }

    @Test
    @DisplayName("GET /.well-known/openid-configuration should return standard OIDC metadata")
    void shouldReturnOpenIdConfiguration() throws Exception {
        mockMvc.perform(get("/.well-known/openid-configuration")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issuer").value("https://auth.erp-automotriz.com"))
                .andExpect(jsonPath("$.jwks_uri").value("https://auth.erp-automotriz.com/.well-known/jwks.json"))
                .andExpect(jsonPath("$.id_token_signing_alg_values_supported[0]").value("RS256"));
    }

    private static String valueAt(String json, int index) {
        com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        try {
            com.fasterxml.jackson.databind.JsonNode root = mapper.readTree(json);
            return root.get("keys").get(index).get("kid").asText();
        } catch (Exception e) {
            throw new IllegalStateException("Could not read key set", e);
        }
    }

    /**
     * Test adapter providing active key and optionally previous key.
     */
    private NimbusJwtTokenSignerAdapter adapterWith(String previousPublic, String previousPrivate) {
        RsaKeyPairManager manager = previousPrivate.isEmpty()
                ? new RsaKeyPairManager(
                        TestKeyMaterial.privateKeyPem(), TestKeyMaterial.publicKeyPem(), "", "")
                : new RsaKeyPairManager(
                        TestKeyMaterial.privateKeyPem(), TestKeyMaterial.publicKeyPem(),
                        previousPrivate, previousPublic);
        return new NimbusJwtTokenSignerAdapter(
                manager, "https://auth.test.erp-automotriz.com", "erp-api-gateway", 15, 7, 30);
    }

    private String activeKey() {
        return TestKeyMaterial.publicKeyPem();
    }
}
