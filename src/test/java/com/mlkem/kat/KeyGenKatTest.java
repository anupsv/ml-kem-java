package com.mlkem.kat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.mlkem.*;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Known Answer Tests (KAT) for ML-KEM key generation.
 * Test vectors from NIST ACVP.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class KeyGenKatTest {

    private List<KeyGenTestCase> mlkem512Tests;
    private List<KeyGenTestCase> mlkem768Tests;
    private List<KeyGenTestCase> mlkem1024Tests;

    @BeforeAll
    void loadTestVectors() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        InputStream is = getClass().getResourceAsStream("/key-gen.json");
        assertNotNull(is, "Could not find key-gen.json test vectors");

        JsonNode root = mapper.readTree(is);
        JsonNode testGroups = root.get("testGroups");

        mlkem512Tests = new ArrayList<>();
        mlkem768Tests = new ArrayList<>();
        mlkem1024Tests = new ArrayList<>();

        for (JsonNode group : testGroups) {
            String parameterSet = group.get("parameterSet").asText();
            List<KeyGenTestCase> targetList;

            switch (parameterSet) {
                case "ML-KEM-512" -> targetList = mlkem512Tests;
                case "ML-KEM-768" -> targetList = mlkem768Tests;
                case "ML-KEM-1024" -> targetList = mlkem1024Tests;
                default -> throw new IllegalArgumentException("Unknown parameter set: " + parameterSet);
            }

            for (JsonNode test : group.get("tests")) {
                KeyGenTestCase tc = new KeyGenTestCase(
                    test.get("tcId").asInt(),
                    hexToBytes(test.get("z").asText()),
                    hexToBytes(test.get("d").asText()),
                    hexToBytes(test.get("ek").asText()),
                    hexToBytes(test.get("dk").asText())
                );
                targetList.add(tc);
            }
        }

        System.out.println("Loaded KeyGen test vectors: " +
            mlkem512Tests.size() + " ML-KEM-512, " +
            mlkem768Tests.size() + " ML-KEM-768, " +
            mlkem1024Tests.size() + " ML-KEM-1024");
    }

    @Test
    void testMLKEM512KeyGeneration() {
        runKeyGenTests(ParameterSet.ML_KEM_512, mlkem512Tests);
    }

    @Test
    void testMLKEM768KeyGeneration() {
        runKeyGenTests(ParameterSet.ML_KEM_768, mlkem768Tests);
    }

    @Test
    void testMLKEM1024KeyGeneration() {
        runKeyGenTests(ParameterSet.ML_KEM_1024, mlkem1024Tests);
    }

    private void runKeyGenTests(ParameterSet params, List<KeyGenTestCase> testCases) {
        MLKEM kem = MLKEMFactory.create(params);

        for (KeyGenTestCase tc : testCases) {
            // Create seed from d || z (as per FIPS 203)
            byte[] seed = new byte[64];
            System.arraycopy(tc.d, 0, seed, 0, 32);
            System.arraycopy(tc.z, 0, seed, 32, 32);

            // Generate key pair
            KeyPair keyPair = kem.generateKeyPair(seed);

            // Verify encapsulation key
            assertArrayEquals(tc.expectedEk, keyPair.getEncapsulationKey().getEncoded(),
                "Test case " + tc.tcId + ": Encapsulation key mismatch");

            // Verify decapsulation key
            assertArrayEquals(tc.expectedDk, keyPair.getDecapsulationKey().getEncoded(),
                "Test case " + tc.tcId + ": Decapsulation key mismatch");
        }
    }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }

    private record KeyGenTestCase(
        int tcId,
        byte[] z,
        byte[] d,
        byte[] expectedEk,
        byte[] expectedDk
    ) {}
}
