package com.mlkem.internal.algebra;

import com.mlkem.internal.crypto.XOF;
import static com.mlkem.internal.algebra.FieldElement.*;

/**
 * Represents a polynomial in R_q = Z_q[X]/(X^256 + 1).
 * Polynomial in coefficient representation (time domain).
 */
public final class Polynomial {

    /** Polynomial degree */
    public static final int N = 256;

    private final int[] coefficients;

    /**
     * Creates a zero polynomial.
     */
    public Polynomial() {
        this.coefficients = new int[N];
    }

    /**
     * Creates a polynomial from coefficients.
     *
     * @param coefficients array of N coefficients in [0, q-1]
     */
    public Polynomial(int[] coefficients) {
        if (coefficients.length != N) {
            throw new IllegalArgumentException("Polynomial must have " + N + " coefficients");
        }
        this.coefficients = coefficients.clone();
    }

    /**
     * Creates a polynomial from coefficients (no copy, for internal use).
     */
    static Polynomial wrap(int[] coefficients) {
        Polynomial p = new Polynomial();
        System.arraycopy(coefficients, 0, p.coefficients, 0, N);
        return p;
    }

    /**
     * Returns the coefficients (copy).
     */
    public int[] getCoefficients() {
        return coefficients.clone();
    }

    /**
     * Returns a coefficient by index.
     */
    public int get(int index) {
        return coefficients[index];
    }

    /**
     * Adds two polynomials.
     *
     * @param other the polynomial to add
     * @return this + other
     */
    public Polynomial add(Polynomial other) {
        int[] result = new int[N];
        for (int i = 0; i < N; i++) {
            result[i] = FieldElement.add(this.coefficients[i], other.coefficients[i]);
        }
        return new Polynomial(result);
    }

    /**
     * Subtracts two polynomials.
     *
     * @param other the polynomial to subtract
     * @return this - other
     */
    public Polynomial subtract(Polynomial other) {
        int[] result = new int[N];
        for (int i = 0; i < N; i++) {
            result[i] = FieldElement.sub(this.coefficients[i], other.coefficients[i]);
        }
        return new Polynomial(result);
    }

    /**
     * Converts this polynomial to NTT representation.
     *
     * @return NTT representation of this polynomial
     */
    public NttPolynomial toNtt() {
        return new NttPolynomial(NttTransform.ntt(coefficients));
    }

    /**
     * Samples a polynomial from the Centered Binomial Distribution (Algorithm 7 in FIPS 203).
     * Each coefficient is sampled as sum of eta bits minus sum of eta bits.
     *
     * @param bytes random bytes (must have length 64 * eta)
     * @param eta the CBD parameter (2 or 3)
     * @return sampled polynomial
     */
    public static Polynomial sampleCBD(byte[] bytes, int eta) {
        int[] coefficients = new int[N];

        if (eta == 2) {
            // Each coefficient uses 4 bits (2 for x, 2 for y)
            // Coefficient = (sum of 2 bits) - (sum of 2 bits)
            for (int i = 0; i < N; i++) {
                int byteIndex = i / 2;
                int b = bytes[byteIndex] & 0xFF;

                int x, y;
                if (i % 2 == 0) {
                    // Lower nibble
                    x = (b & 1) + ((b >> 1) & 1);
                    y = ((b >> 2) & 1) + ((b >> 3) & 1);
                } else {
                    // Upper nibble
                    x = ((b >> 4) & 1) + ((b >> 5) & 1);
                    y = ((b >> 6) & 1) + ((b >> 7) & 1);
                }

                coefficients[i] = reduceSigned(x - y);
            }
        } else if (eta == 3) {
            // Each coefficient uses 6 bits (3 for x, 3 for y)
            // Process 4 coefficients per 3 bytes
            for (int i = 0; i < N / 4; i++) {
                int b0 = bytes[3 * i] & 0xFF;
                int b1 = bytes[3 * i + 1] & 0xFF;
                int b2 = bytes[3 * i + 2] & 0xFF;

                // Combine into 24 bits
                int bits = b0 | (b1 << 8) | (b2 << 16);

                for (int j = 0; j < 4; j++) {
                    int x = 0, y = 0;
                    for (int k = 0; k < 3; k++) {
                        x += (bits >> (6 * j + k)) & 1;
                        y += (bits >> (6 * j + k + 3)) & 1;
                    }
                    coefficients[4 * i + j] = reduceSigned(x - y);
                }
            }
        } else {
            throw new IllegalArgumentException("Unsupported eta: " + eta);
        }

        return new Polynomial(coefficients);
    }

    /**
     * Samples a uniform polynomial from XOF output (Algorithm 6 in FIPS 203).
     * Uses rejection sampling to produce uniform coefficients in [0, q-1].
     *
     * @param xof the XOF instance to sample from
     * @return uniformly sampled polynomial
     */
    public static Polynomial sampleUniform(XOF xof) {
        int[] coefficients = new int[N];
        int count = 0;

        while (count < N) {
            byte[] bytes = xof.squeeze3();
            int d1 = (bytes[0] & 0xFF) | ((bytes[1] & 0x0F) << 8);
            int d2 = ((bytes[1] & 0xFF) >> 4) | ((bytes[2] & 0xFF) << 4);

            if (d1 < Q && count < N) {
                coefficients[count++] = d1;
            }
            if (d2 < Q && count < N) {
                coefficients[count++] = d2;
            }
        }

        return new Polynomial(coefficients);
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("Polynomial[");
        for (int i = 0; i < Math.min(5, N); i++) {
            if (i > 0) sb.append(", ");
            sb.append(coefficients[i]);
        }
        if (N > 5) sb.append(", ...");
        sb.append("]");
        return sb.toString();
    }
}
