package com.erp.auth.infrastructure.security.crypto;

import com.erp.auth.support.TestKeyMaterial;
import com.nimbusds.jose.jwk.RSAKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies that RSA signing keys persist and key IDs derive deterministically from key material.
 *
 * <p>Ephemeral keys invalidate tokens on restart and break horizontal scaling across replicas.
 *
 * <p>See docs/doc-estado-implementacion.md, findings P0 5.6 and P1 6.1.
 */
class RsaKeyPairManagerTest {

    @Test
    @DisplayName("Without signing material, startup fails with a message identifying it")
    void withoutMaterialStartupFailsExplicitly() {
        IllegalStateException exception = assertThrows(IllegalStateException.class,
                () -> new RsaKeyPairManager("", "", "", ""));

        assertTrue(exception.getMessage().contains("erp.security.jwt.private-key-pem"),
                "Message must indicate the missing property: " + exception.getMessage());
        assertTrue(exception.getMessage().contains("does not generate keys in memory"),
                "Message must explain the reason: " + exception.getMessage());
    }

    @Test
    @DisplayName("Identifier is stable for the same material")
    void identifierIsStableForSameMaterial() {
        RsaKeyPairManager first = new RsaKeyPairManager(
                TestKeyMaterial.privateKeyPem(), TestKeyMaterial.publicKeyPem(), "", "");
        RsaKeyPairManager second = new RsaKeyPairManager(
                TestKeyMaterial.privateKeyPem(), TestKeyMaterial.publicKeyPem(), "", "");

        assertEquals(first.getKeyId(), second.getKeyId(),
                "The same material must always produce the same identifier");
    }

    @Test
    @DisplayName("Two distinct materials produce distinct identifiers")
    void distinctMaterialsProduceDistinctIdentifiers() {
        RsaKeyPairManager first = new RsaKeyPairManager(
                TestKeyMaterial.privateKeyPem(), TestKeyMaterial.publicKeyPem(), "", "");

        KeyPair other = RsaKeyPairManager.Generator.generate();
        RsaKeyPairManager second = new RsaKeyPairManager(
                RsaKeyPairManager.Generator.toPem("PRIVATE KEY", other.getPrivate().getEncoded()),
                RsaKeyPairManager.Generator.toPem("PUBLIC KEY", other.getPublic().getEncoded()),
                "", "");

        assertNotEquals(first.getKeyId(), second.getKeyId(),
                "Two distinct materials cannot share an identifier");
    }

    @Test
    @DisplayName("Identifier is derived from the public modulus")
    void identifierIsDerivedFromPublicModulus() {
        RsaKeyPairManager manager = new RsaKeyPairManager(
                TestKeyMaterial.privateKeyPem(), TestKeyMaterial.publicKeyPem(), "", "");

        String expected = RsaKeyPairManager.deriveKeyId((RSAPublicKey) manager.getPublicKey());

        assertEquals(expected, manager.getKeyId());
    }

    @Test
    @DisplayName("Public and private keys must match")
    void publicAndPrivateKeyMustMatch() {
        KeyPair other = RsaKeyPairManager.Generator.generate();

        IllegalStateException exception = assertThrows(IllegalStateException.class,
                () -> new RsaKeyPairManager(
                        RsaKeyPairManager.Generator.toPem("PRIVATE KEY", other.getPrivate().getEncoded()),
                        TestKeyMaterial.publicKeyPem(),
                        "", ""));

        assertTrue(exception.getMessage().contains("do not match"),
                "Message must indicate the pair does not match: " + exception.getMessage());
    }

    @Test
    @DisplayName("With two keys loaded, the published set contains both")
    void withTwoKeysLoadedBothArePublished() {
        KeyPair previous = RsaKeyPairManager.Generator.generate();

        RsaKeyPairManager manager = new RsaKeyPairManager(
                TestKeyMaterial.privateKeyPem(),
                TestKeyMaterial.publicKeyPem(),
                RsaKeyPairManager.Generator.toPem("PRIVATE KEY", previous.getPrivate().getEncoded()),
                RsaKeyPairManager.Generator.toPem("PUBLIC KEY", previous.getPublic().getEncoded()));

        Map<String, Object> jwks = manager.getJwksPublicKeySet();
        @SuppressWarnings("unchecked")
        java.util.List<Map<String, Object>> keys = (java.util.List<Map<String, Object>>) jwks.get("keys");

        assertEquals(2, keys.size(), "Key set must contain both keys");
        assertNotEquals(keys.get(0).get("kid"), keys.get(1).get("kid"),
                "Both keys must have distinct identifiers");
        assertEquals(manager.getKeyId(), keys.get(0).get("kid"),
                "Active key is the first in the set");
    }

    @Test
    @DisplayName("CLI generator produces a key pair that the service loads")
    void cliGeneratorProducesLoadableKeyPair() {
        KeyPair generated = RsaKeyPairManager.Generator.generate();

        RsaKeyPairManager manager = new RsaKeyPairManager(
                RsaKeyPairManager.Generator.toPem("PRIVATE KEY", generated.getPrivate().getEncoded()),
                RsaKeyPairManager.Generator.toPem("PUBLIC KEY", generated.getPublic().getEncoded()),
                "", "");

        RSAKey jwk = manager.getRsaJwk();
        assertNotNull(jwk);
        assertEquals(RsaKeyPairManager.deriveKeyId((RSAPublicKey) generated.getPublic()), manager.getKeyId(),
                "Derived identifier must match what the service computes");
    }

    @Test
    @DisplayName("Incomplete previous key is rejected with an explicit message")
    void incompletePreviousKeyIsRejected() {
        KeyPair previous = RsaKeyPairManager.Generator.generate();

        IllegalStateException exception = assertThrows(IllegalStateException.class,
                () -> new RsaKeyPairManager(
                        TestKeyMaterial.privateKeyPem(),
                        TestKeyMaterial.publicKeyPem(),
                        RsaKeyPairManager.Generator.toPem("PRIVATE KEY", previous.getPrivate().getEncoded()),
                        ""));

        assertTrue(exception.getMessage().contains("incomplete"),
                "Message must indicate half of the material is missing: " + exception.getMessage());
    }
}
