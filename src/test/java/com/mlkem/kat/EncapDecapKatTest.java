package com.mlkem.kat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.mlkem.*;
import com.mlkem.internal.MLKEMImpl;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Known Answer Tests (KAT) for ML-KEM encapsulation and decapsulation.
 * Test vectors from NIST ACVP.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class EncapDecapKatTest {

    private List<EncapTestCase> mlkem512EncapTests;
    private List<EncapTestCase> mlkem768EncapTests;
    private List<EncapTestCase> mlkem1024EncapTests;

    private List<DecapTestCase> mlkem512DecapTests;
    private List<DecapTestCase> mlkem768DecapTests;
    private List<DecapTestCase> mlkem1024DecapTests;

    @BeforeAll
    void loadTestVectors() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        InputStream is = getClass().getResourceAsStream("/encap-decap.json");
        assertNotNull(is, "Could not find encap-decap.json test vectors");

        JsonNode root = mapper.readTree(is);
        JsonNode testGroups = root.get("testGroups");

        mlkem512EncapTests = new ArrayList<>();
        mlkem768EncapTests = new ArrayList<>();
        mlkem1024EncapTests = new ArrayList<>();
        mlkem512DecapTests = new ArrayList<>();
        mlkem768DecapTests = new ArrayList<>();
        mlkem1024DecapTests = new ArrayList<>();

        for (JsonNode group : testGroups) {
            String parameterSet = group.get("parameterSet").asText();
            String function = group.get("function").asText();

            if (function.equals("encapsulation")) {
                List<EncapTestCase> targetList = switch (parameterSet) {
                    case "ML-KEM-512" -> mlkem512EncapTests;
                    case "ML-KEM-768" -> mlkem768EncapTests;
                    case "ML-KEM-1024" -> mlkem1024EncapTests;
                    default -> throw new IllegalArgumentException("Unknown parameter set: " + parameterSet);
                };

                for (JsonNode test : group.get("tests")) {
                    EncapTestCase tc = new EncapTestCase(
                        test.get("tcId").asInt(),
                        hexToBytes(test.get("ek").asText()),
                        hexToBytes(test.get("m").asText()),
                        hexToBytes(test.get("c").asText()),
                        hexToBytes(test.get("k").asText())
                    );
                    targetList.add(tc);
                }
            } else if (function.equals("decapsulation")) {
                // Group-level keys
                byte[] groupDk = hexToBytes(group.get("dk").asText());
                byte[] groupEk = hexToBytes(group.get("ek").asText());

                List<DecapTestCase> targetList = switch (parameterSet) {
                    case "ML-KEM-512" -> mlkem512DecapTests;
                    case "ML-KEM-768" -> mlkem768DecapTests;
                    case "ML-KEM-1024" -> mlkem1024DecapTests;
                    default -> throw new IllegalArgumentException("Unknown parameter set: " + parameterSet);
                };

                for (JsonNode test : group.get("tests")) {
                    DecapTestCase tc = new DecapTestCase(
                        test.get("tcId").asInt(),
                        groupDk,
                        groupEk,
                        hexToBytes(test.get("c").asText()),
                        hexToBytes(test.get("k").asText())
                    );
                    targetList.add(tc);
                }
            }
        }

        System.out.println("Loaded Encapsulation test vectors: " +
            mlkem512EncapTests.size() + " ML-KEM-512, " +
            mlkem768EncapTests.size() + " ML-KEM-768, " +
            mlkem1024EncapTests.size() + " ML-KEM-1024");
        System.out.println("Loaded Decapsulation test vectors: " +
            mlkem512DecapTests.size() + " ML-KEM-512, " +
            mlkem768DecapTests.size() + " ML-KEM-768, " +
            mlkem1024DecapTests.size() + " ML-KEM-1024");
    }

    // Encapsulation tests

    @Test
    void testMLKEM512Encapsulation() {
        runEncapTests(ParameterSet.ML_KEM_512, mlkem512EncapTests);
    }

    @Test
    void testMLKEM768Encapsulation() {
        runEncapTests(ParameterSet.ML_KEM_768, mlkem768EncapTests);
    }

    @Test
    void testMLKEM1024Encapsulation() {
        runEncapTests(ParameterSet.ML_KEM_1024, mlkem1024EncapTests);
    }

    // Decapsulation tests

    @Test
    void testMLKEM512Decapsulation() {
        runDecapTests(ParameterSet.ML_KEM_512, mlkem512DecapTests);
    }

    @Test
    void testMLKEM768Decapsulation() {
        runDecapTests(ParameterSet.ML_KEM_768, mlkem768DecapTests);
    }

    @Test
    void testMLKEM1024Decapsulation() {
        runDecapTests(ParameterSet.ML_KEM_1024, mlkem1024DecapTests);
    }

    private void runEncapTests(ParameterSet params, List<EncapTestCase> testCases) {
        MLKEM kem = MLKEMFactory.create(params);

        for (EncapTestCase tc : testCases) {
            // Create encapsulation key from bytes
            EncapsulationKey ek = new TestEncapsulationKey(params, tc.ek);

            // Encapsulate with deterministic randomness (m)
            Encapsulation result = kem.encapsulate(ek, tc.m);

            // Verify ciphertext
            assertArrayEquals(tc.expectedC, result.getCiphertext(),
                "Test case " + tc.tcId + ": Ciphertext mismatch");

            // Verify shared secret
            assertArrayEquals(tc.expectedK, result.getSharedSecret(),
                "Test case " + tc.tcId + ": Shared secret mismatch");
        }
    }

    private void runDecapTests(ParameterSet params, List<DecapTestCase> testCases) {
        MLKEM kem = MLKEMFactory.create(params);

        for (DecapTestCase tc : testCases) {
            // Create decapsulation key from bytes
            DecapsulationKey dk = new TestDecapsulationKey(params, tc.dk, tc.ek);

            // Decapsulate
            byte[] result = kem.decapsulate(dk, tc.c);

            // Verify shared secret
            assertArrayEquals(tc.expectedK, result,
                "Test case " + tc.tcId + ": Shared secret mismatch");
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

    // Test key implementations for loading from test vectors

    private record TestEncapsulationKey(ParameterSet params, byte[] encoded) implements EncapsulationKey {
        @Override
        public byte[] getEncoded() {
            return encoded.clone();
        }

        @Override
        public ParameterSet getParameterSet() {
            return params;
        }
    }

    private record TestDecapsulationKey(ParameterSet params, byte[] dk, byte[] ek) implements DecapsulationKey {
        @Override
        public byte[] getEncoded() {
            return dk.clone();
        }

        @Override
        public ParameterSet getParameterSet() {
            return params;
        }

        @Override
        public EncapsulationKey getEncapsulationKey() {
            return new TestEncapsulationKey(params, ek);
        }
    }

    private record EncapTestCase(
        int tcId,
        byte[] ek,
        byte[] m,
        byte[] expectedC,
        byte[] expectedK
    ) {}

    private record DecapTestCase(
        int tcId,
        byte[] dk,
        byte[] ek,
        byte[] c,
        byte[] expectedK
    ) {}
}
