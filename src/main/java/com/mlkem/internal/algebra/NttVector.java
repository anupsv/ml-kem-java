package com.mlkem.internal.algebra;

/**
 * Vector of NTT polynomials (used for keys and intermediate values).
 * Represents a vector of k NTT polynomials.
 */
public final class NttVector {

    private final NttPolynomial[] elements;
    private final int k;

    /**
     * Creates a zero vector of the specified size.
     *
     * @param k the number of elements
     */
    public NttVector(int k) {
        this.k = k;
        this.elements = new NttPolynomial[k];
        for (int i = 0; i < k; i++) {
            this.elements[i] = new NttPolynomial();
        }
    }

    /**
     * Creates a vector from existing polynomials.
     *
     * @param elements the polynomials
     */
    public NttVector(NttPolynomial[] elements) {
        this.k = elements.length;
        this.elements = new NttPolynomial[k];
        for (int i = 0; i < k; i++) {
            this.elements[i] = elements[i];
        }
    }

    /**
     * Returns the size of the vector.
     */
    public int size() {
        return k;
    }

    /**
     * Returns the element at the specified index.
     *
     * @param index the index
     * @return the polynomial at that index
     */
    public NttPolynomial get(int index) {
        return elements[index];
    }

    /**
     * Sets the element at the specified index.
     *
     * @param index the index
     * @param poly the polynomial to set
     */
    public void set(int index, NttPolynomial poly) {
        elements[index] = poly;
    }

    /**
     * Adds two vectors.
     *
     * @param other the vector to add
     * @return this + other
     */
    public NttVector add(NttVector other) {
        if (this.k != other.k) {
            throw new IllegalArgumentException("Vectors must have the same size");
        }
        NttPolynomial[] result = new NttPolynomial[k];
        for (int i = 0; i < k; i++) {
            result[i] = this.elements[i].add(other.elements[i]);
        }
        return new NttVector(result);
    }

    /**
     * Subtracts two vectors.
     *
     * @param other the vector to subtract
     * @return this - other
     */
    public NttVector subtract(NttVector other) {
        if (this.k != other.k) {
            throw new IllegalArgumentException("Vectors must have the same size");
        }
        NttPolynomial[] result = new NttPolynomial[k];
        for (int i = 0; i < k; i++) {
            result[i] = this.elements[i].subtract(other.elements[i]);
        }
        return new NttVector(result);
    }

    /**
     * Computes the inner product (dot product) of two vectors.
     * Returns sum of element-wise multiplications.
     *
     * @param other the other vector
     * @return dot product as a single NTT polynomial
     */
    public NttPolynomial dot(NttVector other) {
        if (this.k != other.k) {
            throw new IllegalArgumentException("Vectors must have the same size");
        }
        NttPolynomial result = this.elements[0].multiply(other.elements[0]);
        for (int i = 1; i < k; i++) {
            result = result.add(this.elements[i].multiply(other.elements[i]));
        }
        return result;
    }

    /**
     * Converts this NTT vector to coefficient representation.
     *
     * @return array of polynomials in coefficient form
     */
    public Polynomial[] fromNtt() {
        Polynomial[] result = new Polynomial[k];
        for (int i = 0; i < k; i++) {
            result[i] = elements[i].fromNtt();
        }
        return result;
    }

    /**
     * Creates an NTT vector from coefficient representation.
     *
     * @param polys array of polynomials in coefficient form
     * @return NTT vector
     */
    public static NttVector fromPolynomials(Polynomial[] polys) {
        NttPolynomial[] nttPolys = new NttPolynomial[polys.length];
        for (int i = 0; i < polys.length; i++) {
            nttPolys[i] = polys[i].toNtt();
        }
        return new NttVector(nttPolys);
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("NttVector[k=").append(k).append(", [");
        for (int i = 0; i < k; i++) {
            if (i > 0) sb.append(", ");
            sb.append(elements[i]);
        }
        sb.append("]]");
        return sb.toString();
    }
}
