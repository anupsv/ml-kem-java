package com.mlkem.internal.compress;

import com.mlkem.internal.algebra.FieldElement;

/**
 * Compression and decompression functions for ML-KEM.
 * Implements Compress and Decompress operations from FIPS 203.
 */
public final class Compression {

    private static final int Q = FieldElement.Q;

    private Compression() {
        // Utility class
    }

    /**
     * Compresses a field element to d bits (Algorithm 4.5 in FIPS 203).
     * compress_d(x) = round((2^d / q) * x) mod 2^d
     *
     * @param x the field element in [0, q-1]
     * @param d the number of bits
     * @return compressed value in [0, 2^d - 1]
     */
    public static int compress(int x, int d) {
        // Using: round((2^d * x) / q) = floor((2^d * x + q/2) / q)
        // Use long to avoid overflow
        long numerator = ((long) x << d) + (Q / 2);
        int result = (int) (numerator / Q);
        return result & ((1 << d) - 1);
    }

    /**
     * Decompresses a d-bit value back to Z_q (Algorithm 4.6 in FIPS 203).
     * decompress_d(y) = round((q / 2^d) * y)
     *
     * @param y the compressed value in [0, 2^d - 1]
     * @param d the number of bits
     * @return decompressed value in [0, q-1]
     */
    public static int decompress(int y, int d) {
        // Using: round((q * y) / 2^d) = floor((q * y + 2^(d-1)) / 2^d)
        long numerator = (long) Q * y + (1L << (d - 1));
        return (int) (numerator >> d);
    }

    /**
     * Compresses a polynomial coefficient-wise.
     *
     * @param coefficients the polynomial coefficients
     * @param d the number of bits
     * @return compressed coefficients
     */
    public static int[] compressPolynomial(int[] coefficients, int d) {
        int[] result = new int[coefficients.length];
        for (int i = 0; i < coefficients.length; i++) {
            result[i] = compress(coefficients[i], d);
        }
        return result;
    }

    /**
     * Decompresses a polynomial coefficient-wise.
     *
     * @param compressed the compressed coefficients
     * @param d the number of bits
     * @return decompressed coefficients
     */
    public static int[] decompressPolynomial(int[] compressed, int d) {
        int[] result = new int[compressed.length];
        for (int i = 0; i < compressed.length; i++) {
            result[i] = decompress(compressed[i], d);
        }
        return result;
    }
}
