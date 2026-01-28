package com.mlkem.internal.algebra;

import static com.mlkem.internal.algebra.FieldElement.*;

import com.mlkem.internal.crypto.XOF;

/**
 * Represents a polynomial in NTT (Number-Theoretic Transform) domain.
 * Operations in NTT domain are more efficient for multiplication.
 */
public final class NttPolynomial {

    /** Polynomial degree */
    public static final int N = 256;

    private final int[] coefficients;

    /**
     * Creates a zero NTT polynomial.
     */
    public NttPolynomial() {
        this.coefficients = new int[N];
    }

    /**
     * Creates an NTT polynomial from coefficients.
     *
     * @param coefficients array of N coefficients in [0, q-1]
     */
    public NttPolynomial(int[] coefficients) {
        if (coefficients.length != N) {
            throw new IllegalArgumentException("NttPolynomial must have " + N + " coefficients");
        }
        this.coefficients = coefficients.clone();
    }

    /**
     * Creates an NTT polynomial wrapping the given array (no copy).
     */
    static NttPolynomial wrap(int[] coefficients) {
        NttPolynomial p = new NttPolynomial();
        System.arraycopy(coefficients, 0, p.coefficients, 0, N);
        return p;
    }

    /**
     * Samples an NTT polynomial uniformly from XOF output (Algorithm 7 in FIPS 203).
     * The sampled coefficients ARE the NTT representation directly - no NTT
     * transform is applied.
     *
     * @param xof the XOF instance to sample from
     * @return polynomial with uniformly sampled coefficients in NTT domain
     */
    public static NttPolynomial sampleNTT(XOF xof) {
        int[] coefficients = new int[N];
        int count = 0;

        while (count < N) {
            byte[] bytes = xof.squeeze3();
            int d1 = (bytes[0] & 0xFF) | ((bytes[1] & 0x0F) << 8);
            int d2 = ((bytes[1] & 0xFF) >> 4) | ((bytes[2] & 0xFF) << 4);

            if (d1 < FieldElement.Q && count < N) {
                coefficients[count++] = d1;
            }
            if (d2 < FieldElement.Q && count < N) {
                coefficients[count++] = d2;
            }
        }

        return new NttPolynomial(coefficients);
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
     * Adds two NTT polynomials.
     *
     * @param other the polynomial to add
     * @return this + other in NTT domain
     */
    public NttPolynomial add(NttPolynomial other) {
        int[] result = new int[N];
        for (int i = 0; i < N; i++) {
            result[i] = FieldElement.add(this.coefficients[i], other.coefficients[i]);
        }
        return new NttPolynomial(result);
    }

    /**
     * Subtracts two NTT polynomials.
     *
     * @param other the polynomial to subtract
     * @return this - other in NTT domain
     */
    public NttPolynomial subtract(NttPolynomial other) {
        int[] result = new int[N];
        for (int i = 0; i < N; i++) {
            result[i] = FieldElement.sub(this.coefficients[i], other.coefficients[i]);
        }
        return new NttPolynomial(result);
    }

    /**
     * Multiplies two NTT polynomials (component-wise in NTT domain).
     * This corresponds to polynomial multiplication in the time domain.
     *
     * @param other the polynomial to multiply
     * @return this * other in NTT domain
     */
    public NttPolynomial multiply(NttPolynomial other) {
        return new NttPolynomial(NttTransform.nttMul(this.coefficients, other.coefficients));
    }

    /**
     * Converts this NTT polynomial back to coefficient representation.
     *
     * @return coefficient representation
     */
    public Polynomial fromNtt() {
        return new Polynomial(NttTransform.invNtt(coefficients));
    }

    /**
     * Multiplies this polynomial by a scalar.
     *
     * @param scalar the scalar value
     * @return this * scalar
     */
    public NttPolynomial scalarMul(int scalar) {
        int[] result = new int[N];
        for (int i = 0; i < N; i++) {
            result[i] = FieldElement.mul(this.coefficients[i], scalar);
        }
        return new NttPolynomial(result);
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("NttPolynomial[");
        for (int i = 0; i < Math.min(5, N); i++) {
            if (i > 0) sb.append(", ");
            sb.append(coefficients[i]);
        }
        if (N > 5) sb.append(", ...");
        sb.append("]");
        return sb.toString();
    }
}
