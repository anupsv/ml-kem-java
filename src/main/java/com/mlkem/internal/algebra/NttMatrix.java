package com.mlkem.internal.algebra;

import com.mlkem.internal.crypto.XOF;

/**
 * Matrix of NTT polynomials (k x k matrix).
 * Used for the public matrix A in ML-KEM.
 */
public final class NttMatrix {

    private final NttPolynomial[][] elements;
    private final int k;

    /**
     * Creates a zero matrix of the specified size.
     *
     * @param k the dimension (k x k matrix)
     */
    public NttMatrix(int k) {
        this.k = k;
        this.elements = new NttPolynomial[k][k];
        for (int i = 0; i < k; i++) {
            for (int j = 0; j < k; j++) {
                this.elements[i][j] = new NttPolynomial();
            }
        }
    }

    /**
     * Returns the dimension of the matrix.
     */
    public int size() {
        return k;
    }

    /**
     * Returns the element at the specified position.
     *
     * @param i row index
     * @param j column index
     * @return the polynomial at (i, j)
     */
    public NttPolynomial get(int i, int j) {
        return elements[i][j];
    }

    /**
     * Sets the element at the specified position.
     *
     * @param i row index
     * @param j column index
     * @param poly the polynomial to set
     */
    public void set(int i, int j, NttPolynomial poly) {
        elements[i][j] = poly;
    }

    /**
     * Multiplies this matrix by a vector: result = A * v.
     *
     * @param v the vector to multiply
     * @return the resulting vector
     */
    public NttVector multiply(NttVector v) {
        if (v.size() != k) {
            throw new IllegalArgumentException("Vector size must match matrix dimension");
        }

        NttPolynomial[] result = new NttPolynomial[k];
        for (int i = 0; i < k; i++) {
            result[i] = elements[i][0].multiply(v.get(0));
            for (int j = 1; j < k; j++) {
                result[i] = result[i].add(elements[i][j].multiply(v.get(j)));
            }
        }
        return new NttVector(result);
    }

    /**
     * Multiplies this matrix transpose by a vector: result = A^T * v.
     *
     * @param v the vector to multiply
     * @return the resulting vector
     */
    public NttVector multiplyTranspose(NttVector v) {
        if (v.size() != k) {
            throw new IllegalArgumentException("Vector size must match matrix dimension");
        }

        NttPolynomial[] result = new NttPolynomial[k];
        for (int j = 0; j < k; j++) {
            result[j] = elements[0][j].multiply(v.get(0));
            for (int i = 1; i < k; i++) {
                result[j] = result[j].add(elements[i][j].multiply(v.get(i)));
            }
        }
        return new NttVector(result);
    }

    /**
     * Generates the public matrix A from a seed (ExpandA in FIPS 203).
     * Each element A[i][j] is sampled uniformly using XOF(rho, j, i).
     *
     * Per FIPS 203 Algorithm 7 (SampleNTT), the sampled coefficients are
     * already in NTT representation - no NTT transform is applied.
     *
     * @param rho the 32-byte seed
     * @param k the matrix dimension
     * @return the generated matrix in NTT domain
     */
    public static NttMatrix expandA(byte[] rho, int k) {
        NttMatrix matrix = new NttMatrix(k);

        for (int i = 0; i < k; i++) {
            for (int j = 0; j < k; j++) {
                // Note: XOF uses (j, i) order as per FIPS 203
                XOF xof = XOF.create(rho, j, i);
                // SampleNTT produces coefficients already in NTT form
                NttPolynomial nttPoly = NttPolynomial.sampleNTT(xof);
                matrix.set(i, j, nttPoly);
            }
        }

        return matrix;
    }

    @Override
    public String toString() {
        return "NttMatrix[k=" + k + "]";
    }
}
