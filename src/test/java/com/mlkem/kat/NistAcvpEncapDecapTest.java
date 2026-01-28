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
 * Official NIST ACVP test vectors for ML-KEM Encapsulation and Decapsulation.
 * Test vectors are from the NIST ACVP-Server repository:
 * https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203
 *
 * This tests:
 * - Algorithm 17 (ML-KEM.Encaps) from FIPS 203 - AFT tests
 * - Algorithm 18 (ML-KEM.Decaps) from FIPS 203 - VAL tests (including implicit rejection)
 * - Encapsulation key validation (encapsulationKeyCheck) - VAL tests
 * - Decapsulation key validation (decapsulationKeyCheck) - VAL tests
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class NistAcvpEncapDecapTest {

    // Encapsulation AFT tests
    private List<EncapTestCase> mlkem512EncapTests;
    private List<EncapTestCase> mlkem768EncapTests;
    private List<EncapTestCase> mlkem1024EncapTests;

    // Decapsulation VAL tests
    private List<DecapTestCase> mlkem512DecapTests;
    private List<DecapTestCase> mlkem768DecapTests;
    private List<DecapTestCase> mlkem1024DecapTests;

    // Key validation tests
    private List<KeyCheckTestCase> mlkem512EkCheckTests;
    private List<KeyCheckTestCase> mlkem768EkCheckTests;
    private List<KeyCheckTestCase> mlkem1024EkCheckTests;
    private List<KeyCheckTestCase> mlkem512DkCheckTests;
    private List<KeyCheckTestCase> mlkem768DkCheckTests;
    private List<KeyCheckTestCase> mlkem1024DkCheckTests;

    @BeforeAll
    void loadTestVectors() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        InputStream is = getClass().getResourceAsStream("/nist-acvp/encapDecap-internalProjection.json");
        assertNotNull(is, "Could not find official NIST ACVP encapDecap test vectors");

        JsonNode root = mapper.readTree(is);

        // Validate this is the official NIST format
        assertEquals("ML-KEM", root.get("algorithm").asText());
        assertEquals("encapDecap", root.get("mode").asText());
        assertEquals("FIPS203", root.get("revision").asText());

        // Initialize all lists
        mlkem512EncapTests = new ArrayList<>();
        mlkem768EncapTests = new ArrayList<>();
        mlkem1024EncapTests = new ArrayList<>();
        mlkem512DecapTests = new ArrayList<>();
        mlkem768DecapTests = new ArrayList<>();
        mlkem1024DecapTests = new ArrayList<>();
        mlkem512EkCheckTests = new ArrayList<>();
        mlkem768EkCheckTests = new ArrayList<>();
        mlkem1024EkCheckTests = new ArrayList<>();
        mlkem512DkCheckTests = new ArrayList<>();
        mlkem768DkCheckTests = new ArrayList<>();
        mlkem1024DkCheckTests = new ArrayList<>();

        JsonNode testGroups = root.get("testGroups");

        for (JsonNode group : testGroups) {
            String parameterSet = group.get("parameterSet").asText();
            String function = group.get("function").asText();
            String testType = group.get("testType").asText();

            switch (function) {
                case "encapsulation" -> {
                    assertEquals("AFT", testType, "Expected AFT test type for encapsulation");
                    List<EncapTestCase> targetList = switch (parameterSet) {
                        case "ML-KEM-512" -> mlkem512EncapTests;
                        case "ML-KEM-768" -> mlkem768EncapTests;
                        case "ML-KEM-1024" -> mlkem1024EncapTests;
                        default -> throw new IllegalArgumentException("Unknown parameter set: " + parameterSet);
                    };

                    for (JsonNode test : group.get("tests")) {
                        targetList.add(new EncapTestCase(
                            test.get("tcId").asInt(),
                            hexToBytes(test.get("ek").asText()),
                            hexToBytes(test.get("m").asText()),
                            hexToBytes(test.get("c").asText()),
                            hexToBytes(test.get("k").asText())
                        ));
                    }
                }
                case "decapsulation" -> {
                    assertEquals("VAL", testType, "Expected VAL test type for decapsulation");
                    List<DecapTestCase> targetList = switch (parameterSet) {
                        case "ML-KEM-512" -> mlkem512DecapTests;
                        case "ML-KEM-768" -> mlkem768DecapTests;
                        case "ML-KEM-1024" -> mlkem1024DecapTests;
                        default -> throw new IllegalArgumentException("Unknown parameter set: " + parameterSet);
                    };

                    for (JsonNode test : group.get("tests")) {
                        targetList.add(new DecapTestCase(
                            test.get("tcId").asInt(),
                            hexToBytes(test.get("dk").asText()),
                            hexToBytes(test.get("c").asText()),
                            hexToBytes(test.get("k").asText())
                        ));
                    }
                }
                case "encapsulationKeyCheck" -> {
                    assertEquals("VAL", testType, "Expected VAL test type for encapsulationKeyCheck");
                    List<KeyCheckTestCase> targetList = switch (parameterSet) {
                        case "ML-KEM-512" -> mlkem512EkCheckTests;
                        case "ML-KEM-768" -> mlkem768EkCheckTests;
                        case "ML-KEM-1024" -> mlkem1024EkCheckTests;
                        default -> throw new IllegalArgumentException("Unknown parameter set: " + parameterSet);
                    };

                    for (JsonNode test : group.get("tests")) {
                        targetList.add(new KeyCheckTestCase(
                            test.get("tcId").asInt(),
                            hexToBytes(test.get("ek").asText()),
                            test.get("testPassed").asBoolean()
                        ));
                    }
                }
                case "decapsulationKeyCheck" -> {
                    assertEquals("VAL", testType, "Expected VAL test type for decapsulationKeyCheck");
                    List<KeyCheckTestCase> targetList = switch (parameterSet) {
                        case "ML-KEM-512" -> mlkem512DkCheckTests;
                        case "ML-KEM-768" -> mlkem768DkCheckTests;
                        case "ML-KEM-1024" -> mlkem1024DkCheckTests;
                        default -> throw new IllegalArgumentException("Unknown parameter set: " + parameterSet);
                    };

                    for (JsonNode test : group.get("tests")) {
                        targetList.add(new KeyCheckTestCase(
                            test.get("tcId").asInt(),
                            hexToBytes(test.get("dk").asText()),
                            test.get("testPassed").asBoolean()
                        ));
                    }
                }
                default -> throw new IllegalArgumentException("Unknown function: " + function);
            }
        }

        System.out.println("Loaded official NIST ACVP EncapDecap test vectors:");
        System.out.println("  Encapsulation AFT:");
        System.out.println("    ML-KEM-512: " + mlkem512EncapTests.size() + " tests");
        System.out.println("    ML-KEM-768: " + mlkem768EncapTests.size() + " tests");
        System.out.println("    ML-KEM-1024: " + mlkem1024EncapTests.size() + " tests");
        System.out.println("  Decapsulation VAL:");
        System.out.println("    ML-KEM-512: " + mlkem512DecapTests.size() + " tests");
        System.out.println("    ML-KEM-768: " + mlkem768DecapTests.size() + " tests");
        System.out.println("    ML-KEM-1024: " + mlkem1024DecapTests.size() + " tests");
        System.out.println("  EncapsulationKeyCheck VAL:");
        System.out.println("    ML-KEM-512: " + mlkem512EkCheckTests.size() + " tests");
        System.out.println("    ML-KEM-768: " + mlkem768EkCheckTests.size() + " tests");
        System.out.println("    ML-KEM-1024: " + mlkem1024EkCheckTests.size() + " tests");
        System.out.println("  DecapsulationKeyCheck VAL:");
        System.out.println("    ML-KEM-512: " + mlkem512DkCheckTests.size() + " tests");
        System.out.println("    ML-KEM-768: " + mlkem768DkCheckTests.size() + " tests");
        System.out.println("    ML-KEM-1024: " + mlkem1024DkCheckTests.size() + " tests");
    }

    // ==================== Encapsulation AFT Tests ====================

    @Test
    void testMLKEM512Encapsulation() {
        assertFalse(mlkem512EncapTests.isEmpty(), "No ML-KEM-512 encapsulation tests loaded");
        runEncapTests(ParameterSet.ML_KEM_512, mlkem512EncapTests);
    }

    @Test
    void testMLKEM768Encapsulation() {
        assertFalse(mlkem768EncapTests.isEmpty(), "No ML-KEM-768 encapsulation tests loaded");
        runEncapTests(ParameterSet.ML_KEM_768, mlkem768EncapTests);
    }

    @Test
    void testMLKEM1024Encapsulation() {
        assertFalse(mlkem1024EncapTests.isEmpty(), "No ML-KEM-1024 encapsulation tests loaded");
        runEncapTests(ParameterSet.ML_KEM_1024, mlkem1024EncapTests);
    }

    // ==================== Decapsulation VAL Tests ====================

    @Test
    void testMLKEM512Decapsulation() {
        assertFalse(mlkem512DecapTests.isEmpty(), "No ML-KEM-512 decapsulation tests loaded");
        runDecapTests(ParameterSet.ML_KEM_512, mlkem512DecapTests);
    }

    @Test
    void testMLKEM768Decapsulation() {
        assertFalse(mlkem768DecapTests.isEmpty(), "No ML-KEM-768 decapsulation tests loaded");
        runDecapTests(ParameterSet.ML_KEM_768, mlkem768DecapTests);
    }

    @Test
    void testMLKEM1024Decapsulation() {
        assertFalse(mlkem1024DecapTests.isEmpty(), "No ML-KEM-1024 decapsulation tests loaded");
        runDecapTests(ParameterSet.ML_KEM_1024, mlkem1024DecapTests);
    }

    // ==================== Encapsulation Key Check VAL Tests ====================

    @Test
    void testMLKEM512EncapsulationKeyCheck() {
        assertFalse(mlkem512EkCheckTests.isEmpty(), "No ML-KEM-512 EK check tests loaded");
        runEkCheckTests(ParameterSet.ML_KEM_512, mlkem512EkCheckTests);
    }

    @Test
    void testMLKEM768EncapsulationKeyCheck() {
        assertFalse(mlkem768EkCheckTests.isEmpty(), "No ML-KEM-768 EK check tests loaded");
        runEkCheckTests(ParameterSet.ML_KEM_768, mlkem768EkCheckTests);
    }

    @Test
    void testMLKEM1024EncapsulationKeyCheck() {
        assertFalse(mlkem1024EkCheckTests.isEmpty(), "No ML-KEM-1024 EK check tests loaded");
        runEkCheckTests(ParameterSet.ML_KEM_1024, mlkem1024EkCheckTests);
    }

    // ==================== Decapsulation Key Check VAL Tests ====================

    @Test
    void testMLKEM512DecapsulationKeyCheck() {
        assertFalse(mlkem512DkCheckTests.isEmpty(), "No ML-KEM-512 DK check tests loaded");
        runDkCheckTests(ParameterSet.ML_KEM_512, mlkem512DkCheckTests);
    }

    @Test
    void testMLKEM768DecapsulationKeyCheck() {
        assertFalse(mlkem768DkCheckTests.isEmpty(), "No ML-KEM-768 DK check tests loaded");
        runDkCheckTests(ParameterSet.ML_KEM_768, mlkem768DkCheckTests);
    }

    @Test
    void testMLKEM1024DecapsulationKeyCheck() {
        assertFalse(mlkem1024DkCheckTests.isEmpty(), "No ML-KEM-1024 DK check tests loaded");
        runDkCheckTests(ParameterSet.ML_KEM_1024, mlkem1024DkCheckTests);
    }

    // ==================== Test Runner Methods ====================

    private void runEncapTests(ParameterSet params, List<EncapTestCase> testCases) {
        MLKEM kem = MLKEMFactory.create(params);

        for (EncapTestCase tc : testCases) {
            // Create encapsulation key from test vector
            EncapsulationKey ek = new TestEncapsulationKey(params, tc.ek);

            // Encapsulate with deterministic randomness (m)
            Encapsulation result = kem.encapsulate(ek, tc.m);

            // Verify ciphertext
            assertArrayEquals(tc.expectedC, result.getCiphertext(),
                "NIST ACVP tcId " + tc.tcId + ": Ciphertext mismatch");

            // Verify shared secret
            assertArrayEquals(tc.expectedK, result.getSharedSecret(),
                "NIST ACVP tcId " + tc.tcId + ": Shared secret mismatch");
        }

        System.out.println("  " + params.name() + " Encapsulation: All " + testCases.size() + " NIST ACVP tests passed");
    }

    private void runDecapTests(ParameterSet params, List<DecapTestCase> testCases) {
        MLKEM kem = MLKEMFactory.create(params);

        for (DecapTestCase tc : testCases) {
            // Create decapsulation key from test vector
            // Extract embedded ek from dk for the TestDecapsulationKey
            int dkPkeLen = (params.getK() * 256 * 12) / 8;
            int ekPkeLen = params.getEncapsulationKeySize();
            byte[] ekBytes = new byte[ekPkeLen];
            System.arraycopy(tc.dk, dkPkeLen, ekBytes, 0, ekPkeLen);

            DecapsulationKey dk = new TestDecapsulationKey(params, tc.dk, ekBytes);

            // Decapsulate
            byte[] result = kem.decapsulate(dk, tc.c);

            // Verify shared secret (this tests both valid decapsulation and implicit rejection)
            assertArrayEquals(tc.expectedK, result,
                "NIST ACVP tcId " + tc.tcId + ": Shared secret mismatch");
        }

        System.out.println("  " + params.name() + " Decapsulation: All " + testCases.size() + " NIST ACVP tests passed");
    }

    private void runEkCheckTests(ParameterSet params, List<KeyCheckTestCase> testCases) {
        MLKEM kem = MLKEMFactory.create(params);

        for (KeyCheckTestCase tc : testCases) {
            boolean result = kem.validateEncapsulationKey(tc.keyBytes);
            assertEquals(tc.expectedPass, result,
                "NIST ACVP tcId " + tc.tcId + ": Encapsulation key validation mismatch " +
                "(expected " + tc.expectedPass + ", got " + result + ")");
        }

        System.out.println("  " + params.name() + " EK Check: All " + testCases.size() + " NIST ACVP tests passed");
    }

    private void runDkCheckTests(ParameterSet params, List<KeyCheckTestCase> testCases) {
        MLKEM kem = MLKEMFactory.create(params);

        for (KeyCheckTestCase tc : testCases) {
            boolean result = kem.validateDecapsulationKey(tc.keyBytes);
            assertEquals(tc.expectedPass, result,
                "NIST ACVP tcId " + tc.tcId + ": Decapsulation key validation mismatch " +
                "(expected " + tc.expectedPass + ", got " + result + ")");
        }

        System.out.println("  " + params.name() + " DK Check: All " + testCases.size() + " NIST ACVP tests passed");
    }

    // ==================== Test Helper Classes ====================

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }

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
        byte[] c,
        byte[] expectedK
    ) {}

    private record KeyCheckTestCase(
        int tcId,
        byte[] keyBytes,
        boolean expectedPass
    ) {}
}
