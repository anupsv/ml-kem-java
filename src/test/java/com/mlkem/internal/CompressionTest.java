package com.mlkem.internal;

import com.mlkem.internal.algebra.FieldElement;
import com.mlkem.internal.compress.Compression;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Random;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for compression and decompression.
 */
class CompressionTest {

    @Test
    void testCompressDecompressRoundTrip() {
        Random random = new Random(42);

        for (int d : new int[]{1, 4, 5, 10, 11}) {
            for (int i = 0; i < 100; i++) {
                int x = random.nextInt(FieldElement.Q);
                int compressed = Compression.compress(x, d);
                int decompressed = Compression.decompress(compressed, d);

                // Decompressed value should be close to original
                // Error bound is q / 2^(d+1)
                int maxError = FieldElement.Q / (1 << (d + 1)) + 1;
                int diff = Math.abs(x - decompressed);
                diff = Math.min(diff, FieldElement.Q - diff); // Handle wrap-around

                assertTrue(diff <= maxError,
                    String.format("d=%d: compress(%d) -> %d -> decompress -> %d, error %d > %d",
                        d, x, compressed, decompressed, diff, maxError));
            }
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 4, 5, 10, 11})
    void testCompressRange(int d) {
        int maxCompressed = (1 << d) - 1;

        for (int x = 0; x < FieldElement.Q; x++) {
            int compressed = Compression.compress(x, d);
            assertTrue(compressed >= 0, "Compressed value should be non-negative");
            assertTrue(compressed <= maxCompressed,
                String.format("Compressed value %d exceeds max %d for d=%d", compressed, maxCompressed, d));
        }
    }

    @Test
    void testCompressBoundaryValues() {
        // Test boundary values
        assertEquals(0, Compression.compress(0, 1));

        // For d=1, values close to q/2 should compress to 1
        int midPoint = FieldElement.Q / 2;
        assertEquals(1, Compression.compress(midPoint, 1));

        // Values close to 0 or q should compress to 0
        assertEquals(0, Compression.compress(0, 1));
        assertEquals(0, Compression.compress(FieldElement.Q - 1, 1));
    }

    @Test
    void testDecompressBoundaryValues() {
        // For d=1, decompress(0) should be close to 0
        // decompress(1) should be close to q/2
        int dec0 = Compression.decompress(0, 1);
        int dec1 = Compression.decompress(1, 1);

        assertEquals(0, dec0);
        // dec1 should be approximately q/2 = 1664 or 1665
        assertTrue(Math.abs(dec1 - FieldElement.Q / 2) <= 1,
            "decompress(1, 1) = " + dec1 + " should be close to " + (FieldElement.Q / 2));
    }

    @Test
    void testPolynomialCompression() {
        Random random = new Random(42);
        int[] coefficients = new int[256];
        for (int i = 0; i < 256; i++) {
            coefficients[i] = random.nextInt(FieldElement.Q);
        }

        for (int d : new int[]{4, 10, 11}) {
            int[] compressed = Compression.compressPolynomial(coefficients, d);
            int[] decompressed = Compression.decompressPolynomial(compressed, d);

            assertEquals(256, compressed.length);
            assertEquals(256, decompressed.length);

            // Check error bound for each coefficient
            int maxError = FieldElement.Q / (1 << (d + 1)) + 1;
            for (int i = 0; i < 256; i++) {
                int diff = Math.abs(coefficients[i] - decompressed[i]);
                diff = Math.min(diff, FieldElement.Q - diff);
                assertTrue(diff <= maxError,
                    String.format("Coefficient %d: error %d > %d", i, diff, maxError));
            }
        }
    }
}
