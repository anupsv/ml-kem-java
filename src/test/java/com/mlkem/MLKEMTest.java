package com.mlkem;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Integration tests for ML-KEM.
 */
class MLKEMTest {

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    void testKeyGeneration(ParameterSet params) {
        MLKEM kem = MLKEMFactory.create(params);
        KeyPair keyPair = kem.generateKeyPair();

        assertNotNull(keyPair);
        assertNotNull(keyPair.getEncapsulationKey());
        assertNotNull(keyPair.getDecapsulationKey());

        // Verify key sizes
        assertEquals(params.getEncapsulationKeySize(),
            keyPair.getEncapsulationKey().getEncoded().length);
        assertEquals(params.getDecapsulationKeySize(),
            keyPair.getDecapsulationKey().getEncoded().length);
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    void testEncapsulateDecapsulate(ParameterSet params) {
        MLKEM kem = MLKEMFactory.create(params);

        // Generate key pair
        KeyPair keyPair = kem.generateKeyPair();

        // Encapsulate
        Encapsulation encapsulation = kem.encapsulate(keyPair.getEncapsulationKey());
        assertNotNull(encapsulation);

        byte[] sharedSecretSender = encapsulation.getSharedSecret();
        byte[] ciphertext = encapsulation.getCiphertext();

        // Verify shared secret size
        assertEquals(32, sharedSecretSender.length);

        // Verify ciphertext size
        assertEquals(params.getCiphertextSize(), ciphertext.length);

        // Decapsulate
        byte[] sharedSecretReceiver = kem.decapsulate(keyPair.getDecapsulationKey(), ciphertext);

        // Shared secrets must match
        assertArrayEquals(sharedSecretSender, sharedSecretReceiver,
            "Shared secrets must match after encapsulate/decapsulate");
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    void testDeterministicKeyGeneration(ParameterSet params) {
        MLKEM kem = MLKEMFactory.create(params);

        // Create a deterministic seed
        byte[] seed = new byte[64];
        for (int i = 0; i < 64; i++) {
            seed[i] = (byte) i;
        }

        // Generate two key pairs from the same seed
        KeyPair keyPair1 = kem.generateKeyPair(seed);
        KeyPair keyPair2 = kem.generateKeyPair(seed);

        // Keys should be identical
        assertArrayEquals(keyPair1.getEncapsulationKey().getEncoded(),
            keyPair2.getEncapsulationKey().getEncoded());
        assertArrayEquals(keyPair1.getDecapsulationKey().getEncoded(),
            keyPair2.getDecapsulationKey().getEncoded());
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    void testDeterministicEncapsulation(ParameterSet params) {
        MLKEM kem = MLKEMFactory.create(params);

        // Generate key pair
        byte[] seed = new byte[64];
        for (int i = 0; i < 64; i++) {
            seed[i] = (byte) i;
        }
        KeyPair keyPair = kem.generateKeyPair(seed);

        // Create deterministic randomness
        byte[] randomness = new byte[32];
        for (int i = 0; i < 32; i++) {
            randomness[i] = (byte) (i + 100);
        }

        // Encapsulate twice with same randomness
        Encapsulation enc1 = kem.encapsulate(keyPair.getEncapsulationKey(), randomness);
        Encapsulation enc2 = kem.encapsulate(keyPair.getEncapsulationKey(), randomness);

        // Results should be identical
        assertArrayEquals(enc1.getSharedSecret(), enc2.getSharedSecret());
        assertArrayEquals(enc1.getCiphertext(), enc2.getCiphertext());
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    void testImplicitRejection(ParameterSet params) {
        MLKEM kem = MLKEMFactory.create(params);

        // Generate key pair
        KeyPair keyPair = kem.generateKeyPair();

        // Encapsulate
        Encapsulation encapsulation = kem.encapsulate(keyPair.getEncapsulationKey());
        byte[] sharedSecretOriginal = encapsulation.getSharedSecret();
        byte[] ciphertext = encapsulation.getCiphertext();

        // Modify ciphertext (simulate attack)
        byte[] modifiedCiphertext = ciphertext.clone();
        modifiedCiphertext[0] ^= 0xFF;

        // Decapsulate modified ciphertext
        byte[] sharedSecretModified = kem.decapsulate(keyPair.getDecapsulationKey(), modifiedCiphertext);

        // Should return a different (pseudorandom) shared secret, not the original
        assertFalse(Arrays.equals(sharedSecretOriginal, sharedSecretModified),
            "Modified ciphertext should produce different shared secret (implicit rejection)");

        // Shared secret should still be 32 bytes
        assertEquals(32, sharedSecretModified.length);
    }

    @Test
    void testMLKEM512Specific() {
        MLKEM kem = MLKEMFactory.createMLKEM512();
        assertEquals(ParameterSet.ML_KEM_512, kem.getParameterSet());

        KeyPair keyPair = kem.generateKeyPair();
        assertEquals(800, keyPair.getEncapsulationKey().getEncoded().length);
        assertEquals(1632, keyPair.getDecapsulationKey().getEncoded().length);

        Encapsulation enc = kem.encapsulate(keyPair.getEncapsulationKey());
        assertEquals(768, enc.getCiphertext().length);
    }

    @Test
    void testMLKEM768Specific() {
        MLKEM kem = MLKEMFactory.createMLKEM768();
        assertEquals(ParameterSet.ML_KEM_768, kem.getParameterSet());

        KeyPair keyPair = kem.generateKeyPair();
        assertEquals(1184, keyPair.getEncapsulationKey().getEncoded().length);
        assertEquals(2400, keyPair.getDecapsulationKey().getEncoded().length);

        Encapsulation enc = kem.encapsulate(keyPair.getEncapsulationKey());
        assertEquals(1088, enc.getCiphertext().length);
    }

    @Test
    void testMLKEM1024Specific() {
        MLKEM kem = MLKEMFactory.createMLKEM1024();
        assertEquals(ParameterSet.ML_KEM_1024, kem.getParameterSet());

        KeyPair keyPair = kem.generateKeyPair();
        assertEquals(1568, keyPair.getEncapsulationKey().getEncoded().length);
        assertEquals(3168, keyPair.getDecapsulationKey().getEncoded().length);

        Encapsulation enc = kem.encapsulate(keyPair.getEncapsulationKey());
        assertEquals(1568, enc.getCiphertext().length);
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    void testMultipleRoundTrips(ParameterSet params) {
        MLKEM kem = MLKEMFactory.create(params);
        KeyPair keyPair = kem.generateKeyPair();

        // Run multiple encapsulate/decapsulate cycles
        for (int i = 0; i < 10; i++) {
            Encapsulation enc = kem.encapsulate(keyPair.getEncapsulationKey());
            byte[] decapsulated = kem.decapsulate(keyPair.getDecapsulationKey(), enc.getCiphertext());
            assertArrayEquals(enc.getSharedSecret(), decapsulated,
                "Round trip " + i + " failed");
        }
    }
}
