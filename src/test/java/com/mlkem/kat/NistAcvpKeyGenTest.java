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
 * Official NIST ACVP test vectors for ML-KEM Key Generation.
 * Test vectors are from the NIST ACVP-Server repository:
 * https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-keyGen-FIPS203
 *
 * This tests Algorithm 16 (ML-KEM.KeyGen) from FIPS 203.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class NistAcvpKeyGenTest {

    private List<KeyGenTestCase> mlkem512Tests;
    private List<KeyGenTestCase> mlkem768Tests;
    private List<KeyGenTestCase> mlkem1024Tests;

    @BeforeAll
    void loadTestVectors() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        InputStream is = getClass().getResourceAsStream("/nist-acvp/keyGen-internalProjection.json");
        assertNotNull(is, "Could not find official NIST ACVP keyGen test vectors");

        JsonNode root = mapper.readTree(is);

        // Validate this is the official NIST format
        assertEquals("ML-KEM", root.get("algorithm").asText());
        assertEquals("keyGen", root.get("mode").asText());
        assertEquals("FIPS203", root.get("revision").asText());

        JsonNode testGroups = root.get("testGroups");

        mlkem512Tests = new ArrayList<>();
        mlkem768Tests = new ArrayList<>();
        mlkem1024Tests = new ArrayList<>();

        for (JsonNode group : testGroups) {
            String parameterSet = group.get("parameterSet").asText();
            String testType = group.get("testType").asText();

            // AFT = Algorithm Functional Test
            assertEquals("AFT", testType, "Expected AFT test type for keyGen");

            List<KeyGenTestCase> targetList = switch (parameterSet) {
                case "ML-KEM-512" -> mlkem512Tests;
                case "ML-KEM-768" -> mlkem768Tests;
                case "ML-KEM-1024" -> mlkem1024Tests;
                default -> throw new IllegalArgumentException("Unknown parameter set: " + parameterSet);
            };

            for (JsonNode test : group.get("tests")) {
                KeyGenTestCase tc = new KeyGenTestCase(
                    test.get("tcId").asInt(),
                    hexToBytes(test.get("d").asText()),
                    hexToBytes(test.get("z").asText()),
                    hexToBytes(test.get("ek").asText()),
                    hexToBytes(test.get("dk").asText())
                );
                targetList.add(tc);
            }
        }

        System.out.println("Loaded official NIST ACVP KeyGen test vectors:");
        System.out.println("  ML-KEM-512: " + mlkem512Tests.size() + " tests");
        System.out.println("  ML-KEM-768: " + mlkem768Tests.size() + " tests");
        System.out.println("  ML-KEM-1024: " + mlkem1024Tests.size() + " tests");
    }

    @Test
    void testMLKEM512KeyGen() {
        assertFalse(mlkem512Tests.isEmpty(), "No ML-KEM-512 test vectors loaded");
        runKeyGenTests(ParameterSet.ML_KEM_512, mlkem512Tests);
    }

    @Test
    void testMLKEM768KeyGen() {
        assertFalse(mlkem768Tests.isEmpty(), "No ML-KEM-768 test vectors loaded");
        runKeyGenTests(ParameterSet.ML_KEM_768, mlkem768Tests);
    }

    @Test
    void testMLKEM1024KeyGen() {
        assertFalse(mlkem1024Tests.isEmpty(), "No ML-KEM-1024 test vectors loaded");
        runKeyGenTests(ParameterSet.ML_KEM_1024, mlkem1024Tests);
    }

    private void runKeyGenTests(ParameterSet params, List<KeyGenTestCase> testCases) {
        MLKEM kem = MLKEMFactory.create(params);
        int passedCount = 0;

        for (KeyGenTestCase tc : testCases) {
            // Create seed from d || z (as per FIPS 203)
            byte[] seed = new byte[64];
            System.arraycopy(tc.d, 0, seed, 0, 32);
            System.arraycopy(tc.z, 0, seed, 32, 32);

            // Generate key pair deterministically
            KeyPair keyPair = kem.generateKeyPair(seed);

            // Verify encapsulation key
            assertArrayEquals(tc.expectedEk, keyPair.getEncapsulationKey().getEncoded(),
                "NIST ACVP tcId " + tc.tcId + ": Encapsulation key mismatch");

            // Verify decapsulation key
            assertArrayEquals(tc.expectedDk, keyPair.getDecapsulationKey().getEncoded(),
                "NIST ACVP tcId " + tc.tcId + ": Decapsulation key mismatch");

            passedCount++;
        }

        System.out.println("  " + params.name() + ": All " + testCases.size() + " NIST ACVP tests passed");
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
        byte[] d,
        byte[] z,
        byte[] expectedEk,
        byte[] expectedDk
    ) {}
}
